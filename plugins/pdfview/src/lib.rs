//! PDF viewer plugin (`kinds = ["viewer"]`): renders pages with hayro (pure Rust, no native
//! library) for the Lister (F3) and quick view (Ctrl+Q). Rules: the `cmdr_viewer` header block.
use commander_plugin_abi::{self as abi, Handle, Status, Str};
use hayro::hayro_interpret::InterpreterSettings;
use hayro::hayro_interpret::util::TransformExt;
use hayro::hayro_syntax::{LoadPdfError, Pdf};
use hayro::kurbo::Affine;
use hayro::vello_cpu::color::palette::css::WHITE;
use hayro::vello_cpu::{Pixmap, RasterizerSettings, RenderContext, Resources, TargetInit};
use hayro::{RenderCache, RenderSettings, render_into};
use std::cell::RefCell;

/// An open document. Pdf is Send + Sync, so the host may use it from any thread.
pub struct Doc {
    pdf: Pdf,
}

const _: fn() = || {
    fn send<T: Send>() {}
    send::<Doc>();
};

impl Doc {
    pub fn open(path: &str) -> Result<Self, String> {
        let data = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let pdf = Pdf::new(data).map_err(|e| match e {
            LoadPdfError::Decryption(_) => "encrypted PDF (not supported)".to_owned(),
            LoadPdfError::Invalid => "not a valid PDF".to_owned(),
        })?;
        match pdf.pages().len() {
            0 => Err("the PDF has no pages".into()),
            _ => Ok(Self { pdf }),
        }
    }

    pub fn pages(&self) -> usize {
        self.pdf.pages().len()
    }

    /// Size in points, rotation applied.
    pub fn page_size(&self, page: usize) -> Option<(f32, f32)> {
        Some(self.pdf.pages().get(page)?.render_dimensions())
    }

    /// Page `page` as `w` x `h` RGBA8 on white (opaque, so premultiplied = straight alpha):
    /// `data_as_u8_slice` of the result.
    pub fn render(&self, page: usize, w: u32, h: u32) -> Result<Pixmap, String> {
        let p = self.pdf.pages().get(page).ok_or("no such page")?;
        let (Ok(w16), Ok(h16)) = (u16::try_from(w), u16::try_from(h)) else {
            return Err("page bitmap too large".into());
        };
        if w16 == 0 || h16 == 0 {
            return Err("empty page bitmap".into());
        }
        let (pw, ph) = p.render_dimensions();
        let scale =
            Affine::scale_non_uniform(f64::from(w) / f64::from(pw), f64::from(h) / f64::from(ph));
        let mut ctx = RenderContext::new(w16, h16);
        let settings = InterpreterSettings::default();
        let transform = scale * p.initial_transform(true).to_kurbo();
        let cache = RenderCache::new();
        render_into(
            p,
            &cache,
            &settings,
            &RenderSettings::default(),
            &mut ctx,
            transform,
        );
        ctx.flush();
        let mut pix = Pixmap::new(w16, h16);
        let raster = RasterizerSettings {
            target_init: TargetInit::Clear(WHITE),
            ..Default::default()
        };
        ctx.render_with(&mut pix, &mut Resources::default(), raster);
        Ok(pix)
    }
}

thread_local! {
    static ERR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn fail(st: Status, msg: impl Into<String>) -> Status {
    ERR.with(|e| *e.borrow_mut() = msg.into());
    st
}

/// Valid until the next failing call on this thread (the host copies it at once).
unsafe extern "C" fn last_error() -> Str {
    ERR.with(|e| {
        let e = e.borrow();
        Str {
            ptr: e.as_ptr(),
            len: e.len(),
        }
    })
}

/// Run `f`, turning a panic into INTERNAL (never unwind across `extern "C"`).
fn guard(f: impl FnOnce() -> Status) -> Status {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|_| fail(abi::INTERNAL, "pdfview: renderer panicked"))
}

unsafe extern "C" fn open(path: Str, doc_out: *mut Handle, pages: *mut u32) -> Status {
    guard(|| {
        // SAFETY: the host passes a live {ptr,len} for the call.
        let Some(path) = (unsafe { path.as_str() }) else {
            return fail(abi::INVALID, "path is not UTF-8");
        };
        match Doc::open(path) {
            Ok(d) => {
                let n = u32::try_from(d.pages()).unwrap_or(u32::MAX);
                // SAFETY: out pointers are live (header contract).
                unsafe {
                    *pages = n;
                    *doc_out = Box::into_raw(Box::new(d)).cast();
                }
                abi::OK
            }
            Err(e) => fail(abi::IO, e),
        }
    })
}

unsafe extern "C" fn close(doc: Handle) {
    if !doc.is_null() {
        // SAFETY: a handle from `open`, closed once.
        let d = unsafe { Box::from_raw(doc.cast::<Doc>()) };
        // never unwind across `extern "C"` (a panicking drop is leaked, not propagated)
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(d)));
    }
}

unsafe extern "C" fn page_size(doc: Handle, page: u32, w: *mut f32, h: *mut f32) -> Status {
    guard(|| {
        // SAFETY: a live handle from `open`, one caller at a time.
        let d = unsafe { &*doc.cast::<Doc>() };
        match d.page_size(page as usize) {
            Some((pw, ph)) => {
                // SAFETY: out pointers are live.
                unsafe { (*w, *h) = (pw, ph) };
                abi::OK
            }
            None => fail(abi::INVALID, format!("no page {page}")),
        }
    })
}

unsafe extern "C" fn render(
    doc: Handle,
    page: u32,
    w: u32,
    h: u32,
    buf: *mut u8,
    cap: usize,
    job: *const abi::Job,
) -> Status {
    guard(|| {
        // SAFETY: NULL or a live job whose cancel flag outlives the call.
        let cancelled = || !job.is_null() && unsafe { (*job).cancelled() };
        if cancelled() {
            return abi::CANCELLED;
        }
        // SAFETY: a live handle from `open`, one caller at a time.
        let d = unsafe { &*doc.cast::<Doc>() };
        let pix = match d.render(page as usize, w, h) {
            Ok(p) => p,
            Err(e) => return fail(abi::INVALID, e),
        };
        let px = pix.data_as_u8_slice();
        if cancelled() {
            return abi::CANCELLED;
        }
        if px.len() > cap {
            return fail(abi::INVALID, "buffer too small");
        }
        // SAFETY: `buf` has `cap` >= px.len() writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(px.as_ptr(), buf, px.len()) };
        abi::OK
    })
}

static VIEWER: abi::Viewer = abi::Viewer {
    size: size_of::<abi::Viewer>() as u32,
    open: Some(open),
    close: Some(close),
    last_error: Some(last_error),
    page_size: Some(page_size),
    render: Some(render),
};

struct PluginRef(abi::Plugin);
// SAFETY: only immutable pointers to statics.
unsafe impl Sync for PluginRef {}

static PLUGIN: PluginRef = PluginRef(abi::Plugin {
    size: size_of::<abi::Plugin>() as u32,
    abi: abi::CMDR_ABI,
    vfs: std::ptr::null(),
    viewer: &VIEWER,
    columns: std::ptr::null(),
    commands: std::ptr::null(),
    events: std::ptr::null(),
});

/// # Safety
/// Called by the host per the C ABI.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cmdr_plugin_entry(
    host_abi: u32,
    _host: *const abi::Host,
) -> *const abi::Plugin {
    match host_abi == abi::CMDR_ABI {
        true => &PLUGIN.0,
        false => std::ptr::null(),
    }
}

#[cfg(test)]
mod tests;

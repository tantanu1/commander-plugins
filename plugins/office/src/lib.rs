//! Office viewer plugin (`kinds = ["viewer"]`): Excel (.xlsx/.xlsm), Word (.docx) and
//! PowerPoint (.pptx) laid out as pages in points and rasterized at the size the host asks
//! (pure Rust: zip, quick-xml, ab_glyph, image). Viewing only.
//! Untrusted input: file size, every unpacked part, XML nodes/depth, cells, images are capped.
use commander_plugin_abi::{self as abi, Handle, Status, Str};
use std::cell::RefCell;
use std::collections::HashMap;
use std::io::{Read, Seek};

mod chart;
mod color;
mod docx;
mod paint;
mod pptx;
mod xlsx;
mod xml;

/// Largest file opened.
const FILE_CAP: u64 = 512 << 20;
/// Total encoded image bytes kept per document (more images are left out).
const IMAGES_CAP: usize = 128 << 20;
/// Most bytes one decoded image may allocate.
const DECODE_CAP: u64 = 256 << 20;

/// EMU (English Metric Units) -> points.
pub fn emu(v: f32) -> f32 {
    v / 12700.0
}

/// Encoded images of a document (decoded per render, so memory stays at the file's size).
#[derive(Default)]
pub struct Images {
    list: Vec<Vec<u8>>,
    /// None: missing, too big or over budget (remembered: never unpacked twice).
    by_path: HashMap<String, Option<usize>>,
    total: usize,
}

impl Images {
    /// Index of image part `path`, loading it once; None if missing, too big or over budget.
    pub fn get<R: Read + Seek>(&mut self, zip: &mut xml::Zip<R>, path: &str) -> Option<usize> {
        if let Some(&i) = self.by_path.get(path) {
            return i;
        }
        let i = match xml::part(zip, path) {
            Ok(Some(b)) if self.total + b.len() <= IMAGES_CAP => {
                self.total += b.len();
                self.list.push(b);
                Some(self.list.len() - 1)
            }
            _ => None,
        };
        self.by_path.insert(path.to_owned(), i);
        i
    }

    /// Image `i` (None: unknown format, corrupt, or over the limits).
    fn decode(&self, i: usize) -> Option<image::DynamicImage> {
        let mut r = image::ImageReader::new(std::io::Cursor::new(self.list.get(i)?))
            .with_guessed_format()
            .ok()?;
        let mut lim = image::Limits::default();
        lim.max_image_width = Some(16384);
        lim.max_image_height = Some(16384);
        lim.max_alloc = Some(DECODE_CAP);
        r.limits(lim);
        r.decode().ok()
    }
}

/// An open document: laid-out pages plus their images. Send: the host may use it from any thread.
pub struct Doc {
    pub(crate) pages: Vec<paint::Page>,
    pub(crate) images: Images,
}

const _: fn() = || {
    fn send<T: Send>() {}
    send::<Doc>();
};

impl Doc {
    pub fn open(path: &str) -> Result<Self, String> {
        let len = std::fs::metadata(path)
            .map_err(|e| format!("cannot read {path}: {e}"))?
            .len();
        if len > FILE_CAP {
            return Err(format!("file too large (over {} MiB)", FILE_CAP >> 20));
        }
        let ext = path
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        xml::reset_budget();
        let doc = match ext.as_str() {
            "xlsx" | "xlsm" => xlsx::open(path),
            "docx" | "docm" => docx::open(path),
            "pptx" | "pptm" | "ppsx" => pptx::open(path),
            _ => Err(format!("unsupported file type: .{ext}")),
        }?;
        match doc.pages.len() {
            0 => Err("nothing to show".into()),
            _ => Ok(doc),
        }
    }

    pub fn pages(&self) -> usize {
        self.pages.len()
    }

    /// Size in points.
    pub fn page_size(&self, page: usize) -> Option<(f32, f32)> {
        self.pages.get(page).map(|p| (p.w, p.h))
    }

    /// Page `page` as `w` x `h` RGBA8, opaque (white background); None once `cancel()` says so.
    pub fn render(
        &self,
        page: usize,
        w: u32,
        h: u32,
        cancel: &dyn Fn() -> bool,
    ) -> Result<Option<Vec<u8>>, String> {
        let p = self.pages.get(page).ok_or("no such page")?;
        if w == 0 || h == 0 {
            return Err("empty page bitmap".into());
        }
        if w > 16384 || h > 16384 {
            return Err("page bitmap too large".into());
        }
        // the last decoded image is kept (one image repeated on a page decodes once; at most
        // one full-size decode alive at a time)
        let mut last: Option<(usize, Option<image::DynamicImage>)> = None;
        let mut scaled = |i: usize, iw: u32, ih: u32| {
            if last.as_ref().is_none_or(|l| l.0 != i) {
                last = None; // free the previous one before decoding the next
                last = Some((i, self.images.decode(i)));
            }
            last.as_ref().and_then(|l| l.1.as_ref()).map(|d| {
                d.resize_exact(iw, ih, image::imageops::FilterType::Triangle)
                    .to_rgba8()
            })
        };
        Ok(paint::render(p, w, h, &mut scaled, cancel))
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
        .unwrap_or_else(|_| fail(abi::INTERNAL, "office: viewer panicked"))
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
        let px = match d.render(page as usize, w, h, &cancelled) {
            Ok(Some(p)) => p,
            Ok(None) => return abi::CANCELLED,
            Err(e) => return fail(abi::INVALID, e),
        };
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

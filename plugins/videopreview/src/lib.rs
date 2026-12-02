//! Video preview (libVLC): a TC lister plugin (WLX, listplug.h exports) that plays video and
//! audio files in Commander's Lister (F3) and quick view (Ctrl+Q) through libVLC 3.x, loaded
//! at run time: the copy bundled in `<plugin dir>\libvlc`, else the `vlc_dir` setting, else
//! an installed VLC media player. No libVLC = `ListLoad` returns NULL (the host shows its own
//! viewer). Windows only (an empty library elsewhere).
pub mod logic;

#[cfg(windows)]
mod libvlc;
#[cfg(windows)]
mod ui;

/// `videopreview.toml` now (missing / unreadable = defaults).
#[cfg(windows)]
fn settings() -> logic::Settings {
    logic::settings_file(|k| std::env::var(k).ok())
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map_or_else(logic::Settings::default, |t| logic::Settings::parse(&t))
}

// Every export's contract is listplug.h: valid NUL-terminated strings, the host's UI thread.
#[cfg(windows)]
#[allow(clippy::missing_safety_doc)]
mod exports {
    use crate::{logic, ui};
    use std::ffi::CStr;
    use std::panic::catch_unwind;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::HWND;

    /// `None`: the host passed no string.
    fn from_wide(p: *const u16) -> Option<PathBuf> {
        if p.is_null() {
            return None;
        }
        // SAFETY: host passes a NUL-terminated UTF-16 string.
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        // SAFETY: `len` units are readable.
        let s = unsafe { std::slice::from_raw_parts(p, len) };
        Some(PathBuf::from(String::from_utf16_lossy(s)))
    }

    fn from_ansi(p: *const u8) -> Option<PathBuf> {
        if p.is_null() {
            return None;
        }
        // SAFETY: host passes a NUL-terminated string.
        let s = unsafe { CStr::from_ptr(p.cast()) };
        Some(PathBuf::from(s.to_string_lossy().into_owned()))
    }

    fn load(parent: HWND, file: Option<PathBuf>) -> HWND {
        match file {
            Some(f) if !parent.is_null() => {
                catch_unwind(|| ui::load(parent, &f)).unwrap_or(std::ptr::null_mut())
            }
            _ => std::ptr::null_mut(),
        }
    }

    fn next(win: HWND, file: Option<PathBuf>) -> i32 {
        let Some(file) = file else { return 1 };
        match catch_unwind(|| ui::next(win, &file)) {
            Ok(true) => 0,
            _ => 1, // LISTPLUGIN_ERROR: the host loads anew
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn ListLoadW(parent: HWND, file: *const u16, _flags: i32) -> HWND {
        load(parent, from_wide(file))
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn ListLoad(parent: HWND, file: *const u8, _flags: i32) -> HWND {
        load(parent, from_ansi(file))
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn ListLoadNextW(
        _parent: HWND,
        win: HWND,
        file: *const u16,
        _flags: i32,
    ) -> i32 {
        next(win, from_wide(file))
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn ListLoadNext(
        _parent: HWND,
        win: HWND,
        file: *const u8,
        _flags: i32,
    ) -> i32 {
        next(win, from_ansi(file))
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn ListCloseWindow(win: HWND) {
        let _ = catch_unwind(|| ui::close(win));
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn ListGetDetectString(s: *mut u8, max: i32) {
        if s.is_null() || max <= 0 {
            return;
        }
        let d = logic::detect_string();
        let n = d.len().min((max - 1) as usize);
        // SAFETY: host buffer of `max` bytes: `n` bytes + NUL.
        unsafe {
            std::ptr::copy_nonoverlapping(d.as_ptr(), s, n);
            *s.add(n) = 0;
        }
    }

    #[repr(C)]
    pub struct DefaultParams {
        size: i32,
        low: u32,
        hi: u32,
        ini: [u8; 260],
    }

    /// Nothing to keep: settings live in videopreview.toml (Options > Plugins > Settings).
    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn ListSetDefaultParams(_p: *mut DefaultParams) {}
}

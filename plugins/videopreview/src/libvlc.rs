//! libVLC 3.x loaded at run time (never linked): the first folder of
//! [`crate::logic::candidates`] whose libvlc.dll + libvlccore.dll are this CPU's. One
//! instance per process (created on the first ListLoad, kept for the process: quick view
//! switches files fast without a new instance). libvlccore finds its modules in `plugins\`
//! next to itself (VLC 3 on Windows: the folder of libvlccore.dll), so VLC_PLUGIN_PATH is
//! never set: it is process-wide (Commander and every other plugin would see it) and VLC 3's
//! libvlc_new has no plugin-path option.
use crate::logic::{self, HOST_MACHINE};
use std::ffi::{c_char, c_int, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LoadLibraryExW,
};

type P = *mut c_void;

/// The libvlc.h entry points used (3.x signatures, C calling convention).
pub struct Api {
    new: unsafe extern "C" fn(c_int, *const *const c_char) -> P,
    media_new_path: unsafe extern "C" fn(P, *const c_char) -> P,
    media_release: unsafe extern "C" fn(P),
    player_new_from_media: unsafe extern "C" fn(P) -> P,
    pub player_release: unsafe extern "C" fn(P),
    pub set_hwnd: unsafe extern "C" fn(P, P),
    pub play: unsafe extern "C" fn(P) -> c_int,
    pub set_pause: unsafe extern "C" fn(P, c_int),
    pub stop: unsafe extern "C" fn(P),
    pub get_state: unsafe extern "C" fn(P) -> c_int,
    pub get_length: unsafe extern "C" fn(P) -> i64,
    pub get_time: unsafe extern "C" fn(P) -> i64,
    pub set_time: unsafe extern "C" fn(P, i64),
    pub set_position: unsafe extern "C" fn(P, f32),
    pub set_volume: unsafe extern "C" fn(P, c_int) -> c_int,
    pub set_mute: unsafe extern "C" fn(P, c_int),
    pub set_mouse_input: unsafe extern "C" fn(P, u32),
    pub set_key_input: unsafe extern "C" fn(P, u32),
}

/// `libvlc_state_t`.
pub const PLAYING: c_int = 3;
pub const PAUSED: c_int = 4;
pub const ENDED: c_int = 6;
pub const ERROR: c_int = 7;

/// The loaded library and its instance.
pub struct Vlc {
    pub api: Api,
    inst: P,
}

// SAFETY: libvlc instances and players are thread-safe (libvlc.h); the pointer is only
// passed to libvlc.
unsafe impl Send for Vlc {}
// SAFETY: as above.
unsafe impl Sync for Vlc {}

/// Options for `libvlc_new` (core options only: an unknown one fails the instance).
const ARGS: [&std::ffi::CStr; 6] = [
    c"--ignore-config",
    c"--quiet",
    c"--no-video-title-show",
    c"--no-stats",
    c"--no-snapshot-preview",
    c"--no-osd",
];

static VLC: OnceLock<Result<Vlc, String>> = OnceLock::new();

/// The process' libVLC, loaded once from the first good folder of `dirs` (a failure is kept
/// too: install VLC / fix `vlc_dir`, then restart Commander).
pub fn get(dirs: impl FnOnce() -> Vec<PathBuf>) -> Result<&'static Vlc, &'static str> {
    VLC.get_or_init(|| load_first(&dirs()))
        .as_ref()
        .map_err(String::as_str)
}

/// The loaded instance, if [`get`] succeeded before.
pub fn loaded() -> Option<&'static Vlc> {
    VLC.get().and_then(|r| r.as_ref().ok())
}

fn load_first(dirs: &[PathBuf]) -> Result<Vlc, String> {
    let mut why = Vec::new();
    for d in dirs {
        match load(d) {
            Ok(v) => return Ok(v),
            Err(e) => why.push(format!("{}: {e}", d.display())),
        }
    }
    Err(format!("libVLC not found ({})", why.join("; ")))
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain([0]).collect()
}

/// Both DLLs exist and are built for this CPU (a 32-bit VLC never loads in 64-bit Commander).
fn check(dir: &Path) -> Result<(), String> {
    for name in ["libvlc.dll", "libvlccore.dll"] {
        let p = dir.join(name);
        // The PE header is in the first page.
        let head = std::fs::File::open(&p).and_then(|f| {
            use std::io::Read;
            let mut b = Vec::new();
            f.take(4096).read_to_end(&mut b).map(|_| b)
        });
        let head = head.map_err(|e| format!("{name}: {e}"))?;
        match logic::pe_machine(&head) {
            Some(m) if m == HOST_MACHINE => {}
            Some(m) => return Err(format!("{name} is for another CPU (PE machine {m:#06x})")),
            None => return Err(format!("{name} is not a DLL")),
        }
    }
    Ok(())
}

fn load(dir: &Path) -> Result<Vlc, String> {
    check(dir)?;
    let path = wide(&dir.join("libvlc.dll"));
    // libvlccore.dll is found next to libvlc.dll (DLL_LOAD_DIR). Never freed: libVLC threads
    // may outlive any window.
    // SAFETY: NUL-terminated path; runs libVLC's initializers (trusted, checked CPU).
    let lib = unsafe {
        LoadLibraryExW(
            path.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        )
    };
    if lib.is_null() {
        return Err(format!("LoadLibrary: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: every name is a libvlc 3.x export with the field's signature.
    let api = unsafe { api(lib) }?;
    let argv: Vec<*const c_char> = ARGS.iter().map(|a| a.as_ptr()).collect();
    // SAFETY: argc/argv of NUL-terminated static strings.
    let inst = unsafe { (api.new)(argv.len() as c_int, argv.as_ptr()) };
    if inst.is_null() {
        return Err("libvlc_new failed (missing plugins folder?)".into());
    }
    Ok(Vlc { api, inst })
}

/// Export `name` of `lib` as the fn pointer type `T`.
///
/// # Safety
/// `T` is the export's exact C signature (a fn pointer).
unsafe fn sym<T: Copy>(lib: HMODULE, name: &str) -> Result<T, String> {
    let z = format!("{name}\0");
    // SAFETY: NUL-terminated name.
    let p = unsafe { GetProcAddress(lib, z.as_ptr()) }.ok_or(format!("no {name}"))?;
    const { assert!(size_of::<T>() == size_of::<usize>()) };
    // SAFETY: a fn pointer read as the caller's (same size) fn pointer type.
    Ok(unsafe { std::mem::transmute_copy(&p) })
}

/// # Safety
/// `lib` is a loaded libvlc 3.x.
unsafe fn api(lib: HMODULE) -> Result<Api, String> {
    macro_rules! f {
        ($name:literal) => {
            // SAFETY: each field's type is that export's libvlc.h signature.
            unsafe { sym(lib, $name)? }
        };
    }
    Ok(Api {
        new: f!("libvlc_new"),
        media_new_path: f!("libvlc_media_new_path"),
        media_release: f!("libvlc_media_release"),
        player_new_from_media: f!("libvlc_media_player_new_from_media"),
        player_release: f!("libvlc_media_player_release"),
        set_hwnd: f!("libvlc_media_player_set_hwnd"),
        play: f!("libvlc_media_player_play"),
        set_pause: f!("libvlc_media_player_set_pause"),
        stop: f!("libvlc_media_player_stop"),
        get_state: f!("libvlc_media_player_get_state"),
        get_length: f!("libvlc_media_player_get_length"),
        get_time: f!("libvlc_media_player_get_time"),
        set_time: f!("libvlc_media_player_set_time"),
        set_position: f!("libvlc_media_player_set_position"),
        set_volume: f!("libvlc_audio_set_volume"),
        set_mute: f!("libvlc_audio_set_mute"),
        set_mouse_input: f!("libvlc_video_set_mouse_input"),
        set_key_input: f!("libvlc_video_set_key_input"),
    })
}

impl Vlc {
    /// A new player for `file` (not started), or `None` when libVLC refuses it.
    pub fn player(&self, file: &Path) -> Option<P> {
        let path = std::ffi::CString::new(file.to_str()?).ok()?;
        // SAFETY: our instance; a NUL-terminated UTF-8 path (libVLC's path encoding).
        let media = unsafe { (self.api.media_new_path)(self.inst, path.as_ptr()) };
        if media.is_null() {
            return None;
        }
        // SAFETY: a live media; the player keeps its own reference.
        let mp = unsafe { (self.api.player_new_from_media)(media) };
        // SAFETY: our reference, released once.
        unsafe { (self.api.media_release)(media) };
        (!mp.is_null()).then_some(mp)
    }
}

/// Registry `InstallDir` of VLC (64-bit view, then the 32-bit one).
pub fn registry_dirs() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6432KEY, RRF_SUBKEY_WOW6464KEY,
        RegGetValueW,
    };
    let key: Vec<u16> = "SOFTWARE\\VideoLAN\\VLC\0".encode_utf16().collect();
    let name: Vec<u16> = "InstallDir\0".encode_utf16().collect();
    [RRF_SUBKEY_WOW6464KEY, RRF_SUBKEY_WOW6432KEY]
        .into_iter()
        .filter_map(|view| {
            let mut buf = [0u16; 1024];
            let mut len = std::mem::size_of_val(&buf) as u32;
            // SAFETY: a read into our buffer of `len` bytes.
            let rc = unsafe {
                RegGetValueW(
                    HKEY_LOCAL_MACHINE,
                    key.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ | view,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut len,
                )
            };
            let n = buf.iter().position(|&c| c == 0).unwrap_or(0);
            (rc == 0 && n > 0).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..n])))
        })
        .collect()
}

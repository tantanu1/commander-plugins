//! The plugin window: a video area (libVLC draws into it) over a control strip (play/pause,
//! seek bar, elapsed / total, mute, volume). All on the host's UI thread except the reaper:
//! `libvlc_media_player_stop` can block, so the UI thread never calls it. A closed or
//! replaced player is paused, then stopped and released on one background thread while its
//! video window waits, hidden, under a parking window; the reaper then posts that window its
//! own destroy. Replay after the end = a new player for the same file (the old one is reaped).
//!
//! Window procs never hold a `&mut Player` across a call that can re-enter them: messages
//! that may arrive nested (focus, parent notify, colors) never touch the player, children
//! are WS_EX_NOPARENTNOTIFY, and focus changes happen before the player is borrowed.
use crate::libvlc::{self, Vlc};
use crate::logic::{self, Retire};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Mutex, OnceLock, PoisonError};
use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CLEARTYPE_QUALITY, CreateFontW, CreateSolidBrush, DT_CENTER, DT_END_ELLIPSIS,
    DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteObject, DrawTextW, EndPaint, FW_NORMAL,
    FillRect, HBRUSH, HDC, HFONT, InvalidateRect, PAINTSTRUCT, SelectObject, SetBkColor, SetBkMode,
    SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW,
};
use windows_sys::Win32::UI::Controls::{
    DRAWITEMSTRUCT, ICC_BAR_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, ODS_SELECTED,
    TB_ENDTRACK, TB_THUMBTRACK, TBM_SETPOS, TBM_SETRANGEMAX, TBM_SETRANGEMIN, TBS_BOTH,
    TBS_NOTICKS,
};
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    SetFocus, VK_DOWN, VK_ESCAPE, VK_LEFT, VK_RIGHT, VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BS_OWNERDRAW, CS_DBLCLKS, CreateWindowExW, DLGC_WANTALLKEYS, DefWindowProcW, DestroyWindow,
    GA_ROOT, GWLP_USERDATA, GetAncestor, GetClientRect, GetParent, GetPropW, GetWindowLongPtrW,
    GetWindowTextW, HMENU, IDC_ARROW, IsWindow, KillTimer, LoadCursorW, PostMessageW,
    RegisterClassW, SW_HIDE, SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW, SetParent, SetTimer,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, WM_APP, WM_COMMAND,
    WM_CTLCOLORBTN, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM, WM_ERASEBKGND, WM_GETDLGCODE,
    WM_HSCROLL, WM_KEYDOWN, WM_LBUTTONDOWN, WM_NCDESTROY, WM_PAINT, WM_SETFONT, WM_SIZE, WM_TIMER,
    WNDCLASSW, WS_CHILD, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_EX_NOPARENTNOTIFY, WS_POPUP,
    WS_TABSTOP, WS_VISIBLE,
};

const VIEW_CLASS: &str = "CommanderVlcView";
const VIDEO_CLASS: &str = "CommanderVlcVideo";
/// Posted by the reaper: the player of this video window is gone, destroy it.
const WM_REAPED: u32 = WM_APP + 1;
/// Status timer and the quick view's deferred file switch.
const TIMER: usize = 1;
const TIMER_LOAD: usize = 2;
/// `TBM_GETPOS` (= WM_USER; not in windows-sys).
const TBM_GETPOS: u32 = 0x400;
const TICK_MS: u32 = 200;
/// Quick view: a new file starts playing only once the cursor rests this long (fast
/// scrolling never has many players decoding).
const SETTLE_MS: u32 = 150;
/// Control ids.
const ID_PLAY: usize = 1;
const ID_MUTE: usize = 2;
/// Seek step (Left / Right) and volume step (Up / Down).
const SEEK_MS: i64 = 5_000;
const VOL_STEP: i32 = 5;
/// The quick view property the host sets on our parent (core::wlx::QUICK_VIEW_PROP).
const QUICK_VIEW_PROP: &str = "CommanderQuickView";

const BG: COLORREF = rgb(0x1e, 0x1e, 0x1e);
const BTN: COLORREF = rgb(0x33, 0x33, 0x33);
const BTN_DOWN: COLORREF = rgb(0x4a, 0x4a, 0x4a);
const TEXT: COLORREF = rgb(0xe0, 0xe0, 0xe0);

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// A libVLC media player (`libvlc_media_player_t*`, never null).
#[derive(Clone, Copy)]
struct Mp(NonNull<c_void>);

// SAFETY: libVLC players may be used from any thread; ownership moves to the reaper whole.
unsafe impl Send for Mp {}

impl Mp {
    fn ptr(self) -> *mut c_void {
        self.0.as_ptr()
    }
}

/// A video window and the player drawing into it (none: libVLC refused the file, or the
/// quick view waits for the cursor to settle).
struct Session {
    mp: Option<Mp>,
    video: HWND,
}

struct Player {
    vlc: &'static Vlc,
    main: HWND,
    play: HWND,
    time: HWND,
    seek: HWND,
    mute: HWND,
    vol: HWND,
    session: Option<Session>,
    /// The file shown (replay after the end opens it again).
    path: PathBuf,
    muted: bool,
    volume: i32,
    playing: bool,
    /// The user drags the seek thumb (the timer leaves it alone).
    dragging: bool,
    /// Mute / volume re-applied once playback runs (libVLC may drop them before).
    applied: bool,
    quick: bool,
    font: HFONT,
    sym: HFONT,
    strip: i32,
}

/// The module (our DLL) handle and its folder.
fn module() -> (isize, Option<PathBuf>) {
    let mut h = std::ptr::null_mut();
    let flags =
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
    // SAFETY: an address inside this DLL; no reference taken.
    unsafe { GetModuleHandleExW(flags, module as *const () as _, &mut h) };
    let mut buf = [0u16; 1024];
    // SAFETY: our module, a buffer of its length.
    let n = unsafe { GetModuleFileNameW(h, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let file = PathBuf::from(String::from_utf16_lossy(&buf[..n]));
    (h as isize, file.parent().map(Path::to_path_buf))
}

/// Shared GDI objects, made once.
struct Gdi {
    bg: HBRUSH,
    btn: HBRUSH,
    btn_down: HBRUSH,
    black: HBRUSH,
}
// SAFETY: GDI brush handles are process-wide values.
unsafe impl Send for Gdi {}
// SAFETY: as above.
unsafe impl Sync for Gdi {}

fn gdi() -> &'static Gdi {
    static G: OnceLock<Gdi> = OnceLock::new();
    // SAFETY: plain brush creation, kept for the process.
    G.get_or_init(|| unsafe {
        Gdi {
            bg: CreateSolidBrush(BG),
            btn: CreateSolidBrush(BTN),
            btn_down: CreateSolidBrush(BTN_DOWN),
            black: CreateSolidBrush(0),
        }
    })
}

/// Register the window classes and load the trackbar class (once).
fn classes() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_BAR_CLASSES,
        };
        // SAFETY: a valid struct.
        unsafe { InitCommonControlsEx(&icc) };
        let inst = module().0 as _;
        let (view, video) = (w(VIEW_CLASS), w(VIDEO_CLASS));
        let reg =
            |name: &[u16],
             proc_: unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT| {
                let wc = WNDCLASSW {
                    style: CS_DBLCLKS,
                    lpfnWndProc: Some(proc_),
                    hInstance: inst,
                    // SAFETY: a system cursor.
                    hCursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) },
                    lpszClassName: name.as_ptr(),
                    ..Default::default()
                };
                // SAFETY: a valid class; the DLL (its procs) is never unloaded.
                unsafe { RegisterClassW(&wc) != 0 }
            };
        reg(&view, view_proc) && reg(&video, video_proc)
    })
}

/// A hidden top-level window holding retired video windows until the reaper is done.
fn park() -> HWND {
    static PARK: OnceLock<isize> = OnceLock::new();
    *PARK.get_or_init(|| {
        let class = w(VIDEO_CLASS);
        // SAFETY: our class; never shown, kept for the process.
        unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                std::ptr::null(),
                WS_POPUP,
                0,
                0,
                1,
                1,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                module().0 as _,
                std::ptr::null(),
            ) as isize
        }
    }) as HWND
}

/// Stops + releases players off the UI thread, then destroys their video windows.
fn reaper() -> &'static Mutex<Sender<(Mp, isize)>> {
    static R: OnceLock<Mutex<Sender<(Mp, isize)>>> = OnceLock::new();
    R.get_or_init(|| {
        let (tx, rx) = channel::<(Mp, isize)>();
        std::thread::spawn(move || {
            for (mp, video) in rx {
                if let Some(v) = libvlc::loaded() {
                    // SAFETY: a live player handed over by `retire`, used by nobody else.
                    unsafe {
                        (v.api.stop)(mp.ptr());
                        (v.api.player_release)(mp.ptr());
                    }
                }
                // SAFETY: a plain post; a dead window ignores it.
                unsafe { PostMessageW(video as HWND, WM_REAPED, 0, 0) };
            }
        });
        Mutex::new(tx)
    })
}

/// End session `s`: a window without a player goes at once; a player is paused here (no
/// more decoding) and stopped + released by the reaper, its window parked until then.
fn retire(s: Session) {
    match logic::retire_plan(s.mp) {
        // SAFETY: our window, no player draws into it.
        Retire::DestroyNow => unsafe {
            DestroyWindow(s.video);
        },
        Retire::Reap(mp) => {
            // SAFETY: our live player (pause does not wait) and our window, kept alive.
            unsafe {
                if let Some(v) = libvlc::loaded() {
                    (v.api.set_pause)(mp.ptr(), 1);
                }
                ShowWindow(s.video, SW_HIDE);
                SetParent(s.video, park());
            }
            let tx = reaper().lock().unwrap_or_else(PoisonError::into_inner);
            // No reaper thread (cannot happen): leak player and window, never free a window
            // a live player still draws into.
            let _ = tx.send((mp, s.video as isize));
        }
    }
}

/// The view's player. Callers keep the borrow short and never across a call that can send
/// the view a message that borrows it again (see the module doc).
fn player<'a>(h: HWND) -> Option<&'a mut Player> {
    // SAFETY: GWLP_USERDATA of a view window is its Box<Player> (or 0).
    let p = unsafe { GetWindowLongPtrW(h, GWLP_USERDATA) } as *mut Player;
    // SAFETY: UI thread only; no other borrow is live (module doc).
    unsafe { p.as_mut() }
}

fn child(parent: HWND, class: &str, text: &str, style: u32, id: usize) -> HWND {
    let (c, t) = (w(class), w(text));
    // SAFETY: a child of our window.
    unsafe {
        CreateWindowExW(
            WS_EX_NOPARENTNOTIFY,
            c.as_ptr(),
            t.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            10,
            10,
            parent,
            id as HMENU,
            module().0 as _,
            std::ptr::null(),
        )
    }
}

/// ListLoad: the view for `file` in `parent`, or null (no libVLC / libVLC refuses it).
pub fn load(parent: HWND, file: &Path) -> HWND {
    let settings = crate::settings();
    let Ok(vlc) = libvlc::get(|| {
        let pf = ["ProgramW6432", "ProgramFiles"]
            .iter()
            .filter_map(std::env::var_os)
            .map(Into::into)
            .collect::<Vec<_>>();
        logic::candidates(
            module().1.as_deref(),
            settings.vlc_dir.as_deref(),
            &libvlc::registry_dirs(),
            &pf,
        )
    }) else {
        return std::ptr::null_mut();
    };
    if !classes() {
        return std::ptr::null_mut();
    }
    let prop = w(QUICK_VIEW_PROP);
    // SAFETY: a property read on the host's window.
    let quick = !unsafe { GetPropW(parent, prop.as_ptr()) }.is_null();
    let class = w(VIEW_CLASS);
    let mut r = RECT::default();
    // SAFETY: the host's window, our class.
    let main = unsafe {
        GetClientRect(parent, &mut r);
        CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            0,
            0,
            r.right,
            r.bottom,
            parent,
            std::ptr::null_mut(),
            module().0 as _,
            std::ptr::null(),
        )
    };
    if main.is_null() {
        return main;
    }
    // SAFETY: our window.
    let dpi = match unsafe { GetDpiForWindow(main) } {
        0 => 96,
        d => d as i32,
    };
    let face = |name: &str, pt: i32| {
        let n = w(name);
        // SAFETY: a plain font; deleted at WM_NCDESTROY.
        unsafe {
            CreateFontW(
                -(pt * dpi / 72),
                0,
                0,
                0,
                FW_NORMAL as i32,
                0,
                0,
                0,
                0,
                0,
                0,
                CLEARTYPE_QUALITY as u32,
                0,
                n.as_ptr(),
            )
        }
    };
    let track = TBS_BOTH | TBS_NOTICKS;
    let p = Box::new(Player {
        vlc,
        main,
        play: child(main, "BUTTON", "", BS_OWNERDRAW as u32, ID_PLAY),
        time: child(
            main,
            "STATIC",
            "0:00 / 0:00",
            0x1 /* SS_CENTER */ | 0x200, /* SS_CENTERIMAGE */
            0,
        ),
        seek: child(main, "msctls_trackbar32", "", track, 3),
        mute: child(main, "BUTTON", "", BS_OWNERDRAW as u32, ID_MUTE),
        vol: child(main, "msctls_trackbar32", "", track | WS_TABSTOP, 4),
        session: None,
        path: file.to_path_buf(),
        muted: settings.muted(quick),
        volume: 80,
        playing: false,
        dragging: false,
        applied: false,
        quick,
        font: face("Segoe UI", 9),
        sym: face("Segoe UI Symbol", 11),
        strip: 34 * dpi / 96,
    });
    // SAFETY: our controls.
    unsafe {
        for (c, max) in [(p.seek, 1000), (p.vol, 100)] {
            SendMessageW(c, TBM_SETRANGEMIN, 0, 0);
            SendMessageW(c, TBM_SETRANGEMAX, 1, max);
        }
        SendMessageW(p.vol, TBM_SETPOS, 1, p.volume as isize);
        SendMessageW(p.time, WM_SETFONT, p.font as usize, 0);
        SetWindowLongPtrW(main, GWLP_USERDATA, Box::into_raw(p) as isize);
        SetTimer(main, TIMER, TICK_MS, None);
    }
    if let Some(p) = player(main) {
        p.open(file, settings.autoplay);
        p.layout();
    }
    main
}

/// ListLoadNext: `file` in the open view (a new player; the old one goes to the reaper).
/// Quick view: shown at once, played once the cursor rests ([`SETTLE_MS`]).
pub fn next(main: HWND, file: &Path) -> bool {
    let Some(p) = player(main) else {
        return false;
    };
    if p.quick {
        p.show_title(file);
        // SAFETY: our window; a pending switch restarts its wait.
        unsafe { SetTimer(main, TIMER_LOAD, SETTLE_MS, None) };
    } else {
        p.open(file, crate::settings().autoplay);
    }
    p.layout();
    true
}

/// ListCloseWindow.
pub fn close(main: HWND) {
    // SAFETY: plain window query / our window.
    if unsafe { IsWindow(main) } == 0 {
        return;
    }
    if let Some(s) = player(main).and_then(|p| p.session.take()) {
        retire(s);
    }
    // SAFETY: our window (the rest goes at WM_DESTROY / WM_NCDESTROY).
    unsafe { DestroyWindow(main) };
}

impl Player {
    fn api(&self) -> &libvlc::Api {
        &self.vlc.api
    }

    /// Replace the session: `video` with player `mp` (none: the title only).
    fn replace(&mut self, mp: Option<Mp>, video: HWND, file: &Path) {
        let old = self.session.replace(Session { mp, video });
        self.path = file.to_path_buf();
        self.applied = false;
        self.playing = false;
        if let Some(s) = old {
            retire(s);
        }
        let zero = w(&logic::time_text(0, 0));
        // SAFETY: our controls (the old file's time must not stay while the new one waits).
        unsafe {
            SetWindowTextW(self.time, zero.as_ptr());
            SendMessageW(self.seek, TBM_SETPOS, 1, 0);
        }
        self.layout(); // the new video window gets its size
        self.refresh();
    }

    fn title(file: &Path) -> String {
        file.file_name().map_or_else(
            || file.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    }

    /// A video window showing `file`'s name, no player yet (quick view while scrolling).
    fn show_title(&mut self, file: &Path) {
        let video = child(
            self.main,
            VIDEO_CLASS,
            &Self::title(file),
            WS_CLIPCHILDREN,
            0,
        );
        self.replace(None, video, file);
    }

    /// A new player for `file` in a new video window.
    fn open(&mut self, file: &Path, autoplay: bool) {
        let title = Self::title(file);
        let video = child(self.main, VIDEO_CLASS, &title, WS_CLIPCHILDREN, 0);
        let mp = self.vlc.player(file).and_then(NonNull::new).map(Mp);
        match mp {
            Some(mp) => {
                let a = self.api();
                // SAFETY: a new player of ours; its window lives until the reaper is done.
                unsafe {
                    (a.set_hwnd)(mp.ptr(), video);
                    // Clicks and keys go to our windows, not to libVLC's.
                    (a.set_mouse_input)(mp.ptr(), 0);
                    (a.set_key_input)(mp.ptr(), 0);
                    (a.set_volume)(mp.ptr(), self.volume);
                    (a.set_mute)(mp.ptr(), i32::from(self.muted));
                    if autoplay {
                        (a.play)(mp.ptr());
                    }
                }
            }
            None => {
                let t = w(&format!("{title}\n(libVLC cannot open this file)"));
                // SAFETY: our window, NUL-terminated text.
                unsafe { SetWindowTextW(video, t.as_ptr()) };
            }
        }
        self.replace(mp, video, file);
    }

    fn mp(&self) -> Option<Mp> {
        self.session.as_ref().and_then(|s| s.mp)
    }

    fn layout(&self) {
        let mut r = RECT::default();
        // SAFETY: our window.
        unsafe { GetClientRect(self.main, &mut r) };
        let (width, h) = (r.right, r.bottom);
        let strip = self.strip.min(h);
        let top = h - strip;
        let m = strip / 8;
        let bh = strip - 2 * m;
        let place = |c: HWND, x: i32, y: i32, wd: i32, ht: i32| {
            let flags = SWP_NOZORDER | SWP_NOACTIVATE;
            // SAFETY: our child.
            unsafe { SetWindowPos(c, std::ptr::null_mut(), x, y, wd.max(0), ht.max(0), flags) };
        };
        let (btn, time, vol) = (bh * 4 / 3, strip * 4, strip * 3);
        place(self.play, m, top + m, btn, bh);
        place(self.time, m + btn + m, top + m, time, bh);
        let seek_x = 3 * m + btn + time;
        let right = width - m - vol - m - btn - m;
        place(self.seek, seek_x, top + m, right - seek_x, bh);
        place(self.mute, right + m, top + m, btn, bh);
        place(self.vol, right + m + btn + m, top + m, vol, bh);
        if let Some(s) = &self.session {
            place(s.video, 0, 0, width, top);
        }
    }

    /// Timer: time text, seek bar, play/pause glyph.
    fn tick(&mut self) {
        let Some(mp) = self.mp() else { return };
        let a = self.api();
        // SAFETY: our live player (non-blocking getters).
        let (state, t, len) = unsafe {
            (
                (a.get_state)(mp.ptr()),
                (a.get_time)(mp.ptr()),
                (a.get_length)(mp.ptr()),
            )
        };
        if state == libvlc::PLAYING && !self.applied {
            // SAFETY: as above.
            unsafe {
                (a.set_volume)(mp.ptr(), self.volume);
                (a.set_mute)(mp.ptr(), i32::from(self.muted));
            }
            self.applied = true;
        }
        let text = match state {
            libvlc::ERROR => "cannot play".to_owned(),
            _ => logic::time_text(t, len),
        };
        let tw = w(&text);
        // SAFETY: our controls.
        unsafe {
            SetWindowTextW(self.time, tw.as_ptr());
            if !self.dragging {
                SendMessageW(self.seek, TBM_SETPOS, 1, logic::seek_pos(t, len) as isize);
            }
        }
        let playing = state == libvlc::PLAYING;
        if playing != self.playing {
            self.playing = playing;
            self.refresh();
        }
    }

    /// Redraw the two glyph buttons.
    fn refresh(&self) {
        // SAFETY: our controls.
        unsafe {
            InvalidateRect(self.play, std::ptr::null(), 0);
            InvalidateRect(self.mute, std::ptr::null(), 0);
        }
    }

    fn toggle_play(&mut self) {
        let Some(mp) = self.mp() else {
            // Quick view still settling, or nothing to play: start now.
            let path = self.path.clone();
            self.open(&path, true);
            return;
        };
        let a = self.api();
        // SAFETY: our live player; none of these wait for the decoder.
        let state = unsafe { (a.get_state)(mp.ptr()) };
        match state {
            // SAFETY: as above.
            libvlc::PLAYING => unsafe { (a.set_pause)(mp.ptr(), 1) },
            // SAFETY: as above.
            libvlc::PAUSED => unsafe { (a.set_pause)(mp.ptr(), 0) },
            // Replay needs a stop first, which can block: a fresh player instead (the old
            // one goes to the reaper).
            libvlc::ENDED | libvlc::ERROR => {
                let path = self.path.clone();
                self.open(&path, true);
            }
            // SAFETY: as above.
            _ => unsafe {
                (a.play)(mp.ptr());
            },
        }
        self.tick();
    }

    fn seek_by(&mut self, ms: i64) {
        let Some(mp) = self.mp() else { return };
        let a = self.api();
        // SAFETY: our live player.
        unsafe {
            let (t, len) = ((a.get_time)(mp.ptr()), (a.get_length)(mp.ptr()));
            let to = (t + ms).max(0);
            (a.set_time)(mp.ptr(), if len > 0 { to.min(len) } else { to });
        }
        self.tick();
    }

    fn set_volume(&mut self, v: i32) {
        self.volume = v.clamp(0, 100);
        // SAFETY: our control / live player.
        unsafe {
            SendMessageW(self.vol, TBM_SETPOS, 1, self.volume as isize);
            if let Some(mp) = self.mp() {
                (self.api().set_volume)(mp.ptr(), self.volume);
            }
        }
    }

    fn toggle_mute(&mut self) {
        self.muted = !self.muted;
        if let Some(mp) = self.mp() {
            // SAFETY: our live player.
            unsafe { (self.api().set_mute)(mp.ptr(), i32::from(self.muted)) };
        }
        self.refresh();
    }

    /// A key typed while the view has the focus; false = not ours. `Esc` / `Tab` in the
    /// quick view are handled by the caller (focus moves: no borrow may be live).
    fn key(&mut self, vk: u16) -> bool {
        match vk {
            VK_SPACE => self.toggle_play(),
            VK_LEFT => self.seek_by(-SEEK_MS),
            VK_RIGHT => self.seek_by(SEEK_MS),
            VK_UP => self.set_volume(self.volume + VOL_STEP),
            VK_DOWN => self.set_volume(self.volume - VOL_STEP),
            0x4D => self.toggle_mute(), // M
            _ => return false,
        }
        true
    }

    fn seek_to(&mut self, pos: i32) {
        if let Some(mp) = self.mp() {
            // SAFETY: our live player.
            unsafe { (self.api().set_position)(mp.ptr(), pos as f32 / 1000.0) };
        }
    }

    fn draw_button(&self, d: &DRAWITEMSTRUCT) {
        let glyph = match d.CtlID as usize {
            ID_PLAY if self.playing => "\u{23F8}",
            ID_PLAY => "\u{25B6}",
            _ if self.muted => "\u{1F507}",
            _ => "\u{1F50A}",
        };
        let g = gdi();
        let down = d.itemState & ODS_SELECTED != 0;
        let mut r = d.rcItem;
        let text: Vec<u16> = glyph.encode_utf16().collect();
        // SAFETY: the DC and rect the button gave us.
        unsafe {
            FillRect(d.hDC, &r, if down { g.btn_down } else { g.btn });
            SetBkMode(d.hDC, TRANSPARENT as i32);
            SetTextColor(d.hDC, TEXT);
            let old = SelectObject(d.hDC, self.sym);
            DrawTextW(
                d.hDC,
                text.as_ptr(),
                text.len() as i32,
                &mut r,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            SelectObject(d.hDC, old);
        }
    }
}

unsafe extern "system" fn view_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(|| view_msg(h, msg, wp, lp));
    // SAFETY: default handling for our window.
    r.unwrap_or(Some(0))
        .unwrap_or_else(|| unsafe { DefWindowProcW(h, msg, wp, lp) })
}

/// Give the keyboard to `to`; never called while a `&mut Player` is live (WM_SETFOCUS /
/// WM_KILLFOCUS arrive nested).
fn focus(to: HWND) {
    // SAFETY: plain window call.
    unsafe { SetFocus(to) };
}

/// `None`: default handling. Only the arms that need the player borrow it.
fn view_msg(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<LRESULT> {
    match msg {
        WM_NCDESTROY => {
            // SAFETY: the Box `load` put there, taken once.
            let p = unsafe { SetWindowLongPtrW(h, GWLP_USERDATA, 0) } as *mut Player;
            if !p.is_null() {
                // SAFETY: as above.
                let p = unsafe { Box::from_raw(p) };
                // SAFETY: our fonts.
                unsafe {
                    DeleteObject(p.font);
                    DeleteObject(p.sym);
                }
            }
            return None;
        }
        WM_GETDLGCODE => return Some(DLGC_WANTALLKEYS as LRESULT),
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let dc = wp as HDC;
            // SAFETY: the control's DC.
            unsafe {
                SetTextColor(dc, TEXT);
                SetBkColor(dc, BG);
            }
            return Some(gdi().bg as LRESULT);
        }
        WM_ERASEBKGND => {
            let mut r = RECT::default();
            // SAFETY: our window and the DC it gave us.
            unsafe {
                GetClientRect(h, &mut r);
                FillRect(wp as HDC, &r, gdi().bg);
            }
            return Some(1);
        }
        WM_LBUTTONDOWN => focus(h),
        WM_SIZE => player(h)?.layout(),
        WM_TIMER if wp == TIMER => player(h)?.tick(),
        WM_TIMER if wp == TIMER_LOAD => {
            // SAFETY: our timer, one shot.
            unsafe { KillTimer(h, TIMER_LOAD) };
            let p = player(h)?;
            let path = p.path.clone();
            p.open(&path, crate::settings().autoplay);
            p.layout();
        }
        WM_KEYDOWN => {
            let vk = wp as u16;
            if player(h)?.quick && (vk == VK_ESCAPE || vk == VK_TAB) {
                // Quick view: the keyboard goes back to Commander's panel.
                // SAFETY: plain window query.
                focus(unsafe { GetAncestor(h, GA_ROOT) });
            } else if !player(h)?.key(vk) {
                return None;
            }
        }
        WM_COMMAND => {
            // The keys come back to the view first (Space must not press the button again).
            focus(h);
            let p = player(h)?;
            match wp & 0xFFFF {
                ID_PLAY => p.toggle_play(),
                ID_MUTE => p.toggle_mute(),
                _ => return None,
            }
        }
        WM_HSCROLL => {
            let code = (wp & 0xFFFF) as i32;
            if code == TB_ENDTRACK as i32 {
                focus(h);
            }
            let bar = lp as HWND;
            // SAFETY: our trackbar.
            let pos = unsafe { SendMessageW(bar, TBM_GETPOS, 0, 0) } as i32;
            let p = player(h)?;
            if bar == p.vol {
                p.set_volume(pos);
            } else if bar == p.seek {
                p.dragging = code == TB_THUMBTRACK as i32;
                if code != TB_ENDTRACK as i32 {
                    p.seek_to(pos);
                }
            }
        }
        WM_DRAWITEM => {
            // SAFETY: lParam of WM_DRAWITEM.
            player(h)?.draw_button(unsafe { &*(lp as *const DRAWITEMSTRUCT) });
            return Some(1);
        }
        WM_DESTROY => {
            // SAFETY: our window / timers.
            unsafe {
                KillTimer(h, TIMER);
                KillTimer(h, TIMER_LOAD);
            }
            if let Some(s) = player(h)?.session.take() {
                retire(s);
            }
        }
        _ => return None,
    }
    Some(0)
}

unsafe extern "system" fn video_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(|| video_msg(h, msg));
    // SAFETY: default handling for our window.
    r.unwrap_or(None)
        .unwrap_or_else(|| unsafe { DefWindowProcW(h, msg, wp, lp) })
}

/// Video area: black with the title (audio-only files keep showing it; libVLC's own video
/// window covers it otherwise). A click focuses the view and toggles play.
fn video_msg(h: HWND, msg: u32) -> Option<LRESULT> {
    match msg {
        WM_REAPED => {
            // SAFETY: our parked window, its player is gone.
            unsafe { DestroyWindow(h) };
        }
        WM_ERASEBKGND => return Some(1),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let mut buf = [0u16; 512];
            // SAFETY: standard paint of our window; the parent's font is only read.
            unsafe {
                let dc = BeginPaint(h, &mut ps);
                let mut r = RECT::default();
                GetClientRect(h, &mut r);
                FillRect(dc, &r, gdi().black);
                let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32);
                if let Some(p) = player(GetParent(h)) {
                    SelectObject(dc, p.font);
                }
                SetBkMode(dc, TRANSPARENT as i32);
                SetTextColor(dc, TEXT);
                r.top = r.bottom / 2 - 20;
                DrawTextW(
                    dc,
                    buf.as_ptr(),
                    n,
                    &mut r,
                    DT_CENTER | DT_WORDBREAK | DT_END_ELLIPSIS,
                );
                EndPaint(h, &ps);
            }
        }
        WM_LBUTTONDOWN => {
            // SAFETY: plain window query; the parent is our view (or the park: no player).
            let main = unsafe { GetParent(h) };
            if player(main).is_some() {
                focus(main); // before the borrow: focus messages arrive nested
                player(main)?.toggle_play();
            }
        }
        _ => return None,
    }
    Some(0)
}

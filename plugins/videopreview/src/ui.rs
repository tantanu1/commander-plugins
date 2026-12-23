//! The plugin window: a video area (libVLC draws into it) under a control strip we draw
//! ourselves (seek bar with a hover time bubble, play/pause, mute + volume, time, full
//! screen). The strip lies over the bottom of the video and hides while playing once the mouse
//! rests ([`logic::show_bar`]); a play/pause icon flashes in the middle on each toggle.
//! Full screen moves the view into a borderless popup over the monitor and back.
//!
//! All on the host's UI thread except the reaper: `libvlc_media_player_stop` can block, so
//! the UI thread never calls it. A closed or replaced player is paused, then stopped and
//! released on one background thread while its video window waits, hidden, under a parking
//! window; the reaper then posts that window its own destroy. Replay after the end = a new
//! player for the same file (the old one is reaped). libVLC applies seeks and pauses later:
//! the strip shows what the user asked for until libVLC reports it ([`logic::held`]).
//!
//! Window procs never hold a `&mut Player` across a call that can re-enter them: messages
//! that may arrive nested (focus, capture, size, paint of other windows, erase) never touch
//! the player, children are WS_EX_NOPARENTNOTIFY, and focus, capture and full screen
//! changes happen while no player is borrowed.
use crate::libvlc::{self, Vlc};
use crate::logic::{self, Part, Retire};
use commander_plugin_abi::lock;
use commander_plugin_abi::wide::to_wide;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CLEARTYPE_QUALITY, CreateCompatibleBitmap, CreateCompatibleDC,
    CreateEllipticRgn, CreateFontW, CreateRoundRectRgn, CreateSolidBrush, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteDC, DeleteObject,
    DrawTextW, EndPaint, FW_NORMAL, FW_SEMIBOLD, FillRect, GetDC, GetMonitorInfoW,
    GetTextExtentPoint32W, HBRUSH, HDC, HFONT, HRGN, InvalidateRect, MONITOR_DEFAULTTONEAREST,
    MONITORINFO, MonitorFromWindow, PAINTSTRUCT, ReleaseDC, SRCCOPY, SelectObject, SetBkMode,
    SetTextColor, SetWindowRgn, TRANSPARENT,
};
use windows_sys::Win32::Graphics::GdiPlus::{
    FillModeAlternate, GdipAddPathArc, GdipClosePathFigure, GdipCreateFromHDC, GdipCreatePath,
    GdipCreatePen1, GdipCreateSolidFill, GdipDeleteBrush, GdipDeleteGraphics, GdipDeletePath,
    GdipDeletePen, GdipDrawArc, GdipDrawLine, GdipFillEllipse, GdipFillPath, GdipFillPolygon,
    GdipSetPenEndCap, GdipSetPenStartCap, GdipSetPixelOffsetMode, GdipSetSmoothingMode,
    GdiplusStartup, GdiplusStartupInput, GpBrush, GpGraphics, GpPen, LineCapRound,
    PixelOffsetModeHalf, PointF, SmoothingModeAntiAlias, UnitPixel,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW,
};
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    ReleaseCapture, SetCapture, SetFocus, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_DOWN,
    VK_ESCAPE, VK_LEFT, VK_RIGHT, VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CS_DBLCLKS, CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DLGC_WANTALLKEYS, DefWindowProcW,
    DestroyWindow, GA_ROOT, GWLP_USERDATA, GetAncestor, GetClientRect, GetCursorPos, GetParent,
    GetPropW, GetWindowLongPtrW, GetWindowRect, GetWindowTextW, HTTRANSPARENT, HWND_TOP, IDC_ARROW,
    IsWindow, KillTimer, LoadCursorW, PostMessageW, RegisterClassW, SW_HIDE, SW_SHOW, SW_SHOWNA,
    SWP_NOACTIVATE, SWP_NOZORDER, SWP_SHOWWINDOW, SetCursor, SetForegroundWindow, SetParent,
    SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, WM_APP,
    WM_CAPTURECHANGED, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_GETDLGCODE, WM_KEYDOWN,
    WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NCDESTROY, WM_NCHITTEST,
    WM_PAINT, WM_SETCURSOR, WM_SETFOCUS, WM_SIZE, WM_TIMER, WNDCLASSW, WS_CHILD, WS_CLIPCHILDREN,
    WS_CLIPSIBLINGS, WS_EX_NOPARENTNOTIFY, WS_POPUP, WS_VISIBLE,
};

const VIEW_CLASS: &str = "CommanderVlcView";
const VIDEO_CLASS: &str = "CommanderVlcVideo";
const BAR_CLASS: &str = "CommanderVlcBar";
const TIP_CLASS: &str = "CommanderVlcTip";
const FLASH_CLASS: &str = "CommanderVlcFlash";
const FULL_CLASS: &str = "CommanderVlcFull";
/// Posted by the reaper: the player of this video window is gone, destroy it.
const WM_REAPED: u32 = WM_APP + 1;
/// Status timer, the quick view's deferred file switch, the play/pause flash.
const TIMER: usize = 1;
const TIMER_LOAD: usize = 2;
const TIMER_FLASH: usize = 3;
const TICK_MS: u32 = 50;
const FLASH_MS: u32 = 500;
/// Quick view: a new file starts playing only once the cursor rests this long (fast
/// scrolling never has many players decoding).
const SETTLE_MS: u32 = 150;
/// Seek step (Left / Right) and volume step (Up / Down).
const SEEK_MS: i64 = 5_000;
const VOL_STEP: i32 = 5;
/// Dragging the seek bar seeks at most this often (libVLC stalls under a seek per pixel).
const SCRUB_EVERY: Duration = Duration::from_millis(90);
/// How long a seek / a play-pause shows before libVLC must have caught up.
const HOLD_SEEK_MS: u64 = 1_500;
const HOLD_PLAY_MS: u64 = 600;
/// The quick view property the host sets on our parent (core::wlx::QUICK_VIEW_PROP).
const QUICK_VIEW_PROP: &str = "CommanderQuickView";

const BG: COLORREF = rgb(0x12, 0x12, 0x14);
const TIP_BG: COLORREF = rgb(0x2a, 0x2b, 0x30);
const FLASH_BG: COLORREF = rgb(0x1c, 0x1c, 0x20);
const TEXT: COLORREF = rgb(0xe6, 0xe6, 0xea);
/// GDI+ colours (ARGB).
const ACCENT: u32 = 0xFF4C_8DFF;
const RAIL: u32 = 0xFF46_464A;
const RAIL_HOVER: u32 = 0xFF6E_6E73;
const HOVER_BG: u32 = 0xFF2E_2E33;
const ICON: u32 = 0xFFF2_F2F2;

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    r as u32 | (g as u32) << 8 | (b as u32) << 16
}

fn ms(at: Instant) -> u64 {
    at.elapsed().as_millis() as u64
}

/// Signed client coordinates of a mouse message.
fn xy(lp: LPARAM) -> (i32, i32) {
    (
        (lp & 0xFFFF) as i16 as i32,
        (lp >> 16 & 0xFFFF) as i16 as i32,
    )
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
    /// The control strip, the seek time bubble, the play/pause flash.
    bar: HWND,
    tip: HWND,
    flash: HWND,
    session: Option<Session>,
    /// The file shown (replay after the end opens it again).
    path: PathBuf,
    muted: bool,
    volume: i32,
    /// libVLC's last reported state, time and length (ms).
    state: i32,
    t: i64,
    len: i64,
    /// What the user asked for and when (libVLC applies pauses and seeks later).
    want_play: Option<(bool, Instant)>,
    want_pos: Option<(f32, Instant)>,
    /// Mute / volume re-applied once playback runs (libVLC may drop them before).
    applied: bool,
    quick: bool,
    /// Quick view: the shown file waits for the cursor to rest (TIMER_LOAD pending).
    settling: bool,
    font: HFONT,
    tip_font: HFONT,
    dpi: i32,
    /// Pointer on the strip, the part under it, its x (strip coordinates).
    over_bar: bool,
    hover: Option<Part>,
    hover_x: i32,
    /// The slider being dragged (Seek / Volume) and the seek drag's position.
    drag: Option<Part>,
    drag_pos: f32,
    last_seek: Instant,
    /// The last mouse move (none: the pointer left the view).
    last_move: Option<Instant>,
    last_pt: (i32, i32),
    shown: bool,
    /// Full screen: the popup and the host window to return to.
    full: Option<(HWND, HWND)>,
    /// What the strip shows (repainted only when it changes).
    drawn: (String, i32, bool),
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
    tip: HBRUSH,
    flash: HBRUSH,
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
            tip: CreateSolidBrush(TIP_BG),
            flash: CreateSolidBrush(FLASH_BG),
            black: CreateSolidBrush(0),
        }
    })
}

/// Register the window classes and start GDI+ (once).
fn classes() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            ..Default::default()
        };
        let mut token = 0;
        // SAFETY: a valid input; GDI+ stays up for the process. Failed = no anti-aliased
        // shapes (Gfx::new fails), the strip still works.
        unsafe { GdiplusStartup(&mut token, &input, std::ptr::null_mut()) };
        let inst = module().0 as _;
        type Proc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;
        let reg = |name: &str, proc_: Proc, style: u32| {
            let name = to_wide(name);
            let wc = WNDCLASSW {
                style,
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
        let redraw = CS_DBLCLKS | CS_HREDRAW | CS_VREDRAW;
        reg(VIEW_CLASS, view_proc, CS_DBLCLKS)
            && reg(VIDEO_CLASS, video_proc, CS_DBLCLKS)
            && reg(BAR_CLASS, bar_proc, redraw)
            && reg(TIP_CLASS, tip_proc, CS_HREDRAW | CS_VREDRAW)
            && reg(FLASH_CLASS, flash_proc, CS_HREDRAW | CS_VREDRAW)
            && reg(FULL_CLASS, full_proc, 0)
    })
}

/// A hidden top-level window holding retired video windows until the reaper is done.
fn park() -> HWND {
    static PARK: OnceLock<isize> = OnceLock::new();
    *PARK.get_or_init(|| {
        let class = to_wide(VIDEO_CLASS);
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
            let tx = lock(reaper());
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

/// A child window (`style` says whether it starts visible).
fn child(parent: HWND, class: &str, text: &str, style: u32) -> HWND {
    let (c, t) = (to_wide(class), to_wide(text));
    // SAFETY: a child of our window.
    unsafe {
        CreateWindowExW(
            WS_EX_NOPARENTNOTIFY,
            c.as_ptr(),
            t.as_ptr(),
            WS_CHILD | style,
            0,
            0,
            10,
            10,
            parent,
            std::ptr::null_mut(),
            module().0 as _,
            std::ptr::null(),
        )
    }
}

fn video_window(main: HWND, title: &str) -> HWND {
    child(
        main,
        VIDEO_CLASS,
        title,
        WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
    )
}

/// Give window `h` the shape `rgn` (the window owns it; freed here if refused).
fn set_region(h: HWND, rgn: HRGN) {
    // SAFETY: our window and region.
    if unsafe { SetWindowRgn(h, rgn, 0) } == 0 {
        // SAFETY: still ours.
        unsafe { DeleteObject(rgn) };
    }
}

/// Ask for a WM_MOUSELEAVE when the pointer leaves `h`.
fn track_leave(h: HWND) {
    let mut t = TRACKMOUSEEVENT {
        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
        dwFlags: TME_LEAVE,
        hwndTrack: h,
        dwHoverTime: 0,
    };
    // SAFETY: a valid struct for our window.
    unsafe { TrackMouseEvent(&mut t) };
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
    let prop = to_wide(QUICK_VIEW_PROP);
    // SAFETY: a property read on the host's window.
    let quick = !unsafe { GetPropW(parent, prop.as_ptr()) }.is_null();
    let class = to_wide(VIEW_CLASS);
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
    let face = |pt: i32, weight: i32| {
        let n = to_wide("Segoe UI");
        // SAFETY: a plain font; deleted at WM_NCDESTROY.
        unsafe {
            CreateFontW(
                -(pt * dpi / 72),
                0,
                0,
                0,
                weight,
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
    let clip = WS_CLIPSIBLINGS;
    let p = Box::new(Player {
        vlc,
        main,
        bar: child(main, BAR_CLASS, "", WS_VISIBLE | clip),
        tip: child(main, TIP_CLASS, "", clip),
        flash: child(main, FLASH_CLASS, "", clip),
        session: None,
        path: file.to_path_buf(),
        muted: settings.muted(quick),
        volume: 80,
        state: 0,
        t: 0,
        len: 0,
        want_play: None,
        want_pos: None,
        applied: false,
        quick,
        settling: false,
        font: face(10, FW_NORMAL as i32),
        tip_font: face(9, FW_SEMIBOLD as i32),
        dpi,
        over_bar: false,
        hover: None,
        hover_x: 0,
        drag: None,
        drag_pos: 0.0,
        last_seek: Instant::now(),
        last_move: Some(Instant::now()),
        last_pt: (i32::MIN, i32::MIN),
        shown: true,
        full: None,
        drawn: Default::default(),
    });
    // SAFETY: our windows; the tip draws with the player's font (it dies before it).
    unsafe {
        SetWindowLongPtrW(p.tip, GWLP_USERDATA, p.tip_font as isize);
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
        p.settling = true;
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
    if player(main).is_some_and(|p| p.full.is_some()) {
        toggle_full(main); // back under the host first: the popup goes with it
    }
    if let Some(s) = player(main).and_then(|p| p.session.take()) {
        retire(s);
    }
    // SAFETY: our window (the rest goes at WM_DESTROY / WM_NCDESTROY).
    unsafe { DestroyWindow(main) };
}

/// Full screen on / off: the view moves into a borderless popup over its monitor (owned by
/// the host's top-level window, so no taskbar button) and back into the host's window.
/// Never called while a `&mut Player` is live (parent and size changes arrive nested).
fn toggle_full(main: HWND) {
    let Some(full) = player(main).map(|p| p.full) else {
        return;
    };
    match full {
        Some((popup, host)) => {
            if let Some(p) = player(main) {
                p.full = None;
            }
            let mut r = RECT::default();
            // SAFETY: our windows and the host's window we came from.
            unsafe {
                SetParent(main, host);
                GetClientRect(host, &mut r);
                SetWindowPos(
                    main,
                    std::ptr::null_mut(),
                    0,
                    0,
                    r.right,
                    r.bottom,
                    SWP_NOZORDER,
                );
                DestroyWindow(popup);
            }
            focus(main);
        }
        None => {
            // SAFETY: plain window queries on our window.
            let (host, root, mon) = unsafe {
                (
                    GetParent(main),
                    GetAncestor(main, GA_ROOT),
                    MonitorFromWindow(main, MONITOR_DEFAULTTONEAREST),
                )
            };
            let mut mi = MONITORINFO {
                cbSize: size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            // SAFETY: a valid struct.
            unsafe { GetMonitorInfoW(mon, &mut mi) };
            let m = mi.rcMonitor;
            let class = to_wide(FULL_CLASS);
            // SAFETY: our class, owned by the host's top-level window.
            let popup = unsafe {
                CreateWindowExW(
                    0,
                    class.as_ptr(),
                    std::ptr::null(),
                    WS_POPUP | WS_CLIPCHILDREN,
                    m.left,
                    m.top,
                    m.right - m.left,
                    m.bottom - m.top,
                    root,
                    std::ptr::null_mut(),
                    module().0 as _,
                    std::ptr::null(),
                )
            };
            if popup.is_null() {
                return;
            }
            if let Some(p) = player(main) {
                p.full = Some((popup, host));
            }
            // SAFETY: our windows; the popup resizes the view to its client (full_proc).
            unsafe {
                SetWindowLongPtrW(popup, GWLP_USERDATA, main as isize);
                SetParent(main, popup);
                SetWindowPos(
                    main,
                    std::ptr::null_mut(),
                    0,
                    0,
                    m.right - m.left,
                    m.bottom - m.top,
                    SWP_NOZORDER,
                );
                ShowWindow(popup, SW_SHOW);
                SetForegroundWindow(popup);
            }
            // The popup takes the keys: the host's hook on the view would take Esc.
            focus(popup);
        }
    }
    if let Some(p) = player(main) {
        p.wake(None);
        p.redraw();
    }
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
        (self.state, self.t, self.len) = (0, 0, 0);
        self.want_pos = None;
        if let Some(s) = old {
            retire(s);
        }
        self.layout(); // the new video window gets its size, the strip stays on top
        self.set_cursor_hidden(!self.shown);
        self.redraw();
    }

    fn title(file: &Path) -> String {
        file.file_name().map_or_else(
            || file.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        )
    }

    /// A video window showing `file`'s name, no player yet (quick view while scrolling).
    fn show_title(&mut self, file: &Path) {
        let video = video_window(self.main, &Self::title(file));
        self.want_play = None;
        self.replace(None, video, file);
    }

    /// A new player for `file` in a new video window.
    fn open(&mut self, file: &Path, autoplay: bool) {
        if std::mem::take(&mut self.settling) {
            // SAFETY: our window; the pending deferred open is this one.
            unsafe { KillTimer(self.main, TIMER_LOAD) };
        }
        let title = Self::title(file);
        let video = video_window(self.main, &title);
        let mp = self.vlc.player(file).and_then(NonNull::new).map(Mp);
        self.want_play = None;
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
                if autoplay {
                    self.want_play = Some((true, Instant::now()));
                }
            }
            None => {
                let t = to_wide(format!("{title}\n(libVLC cannot open this file)"));
                // SAFETY: our window, NUL-terminated text.
                unsafe { SetWindowTextW(video, t.as_ptr()) };
            }
        }
        self.replace(mp, video, file);
    }

    fn mp(&self) -> Option<Mp> {
        self.session.as_ref().and_then(|s| s.mp)
    }

    fn client(&self) -> (i32, i32) {
        let mut r = RECT::default();
        // SAFETY: our window.
        unsafe { GetClientRect(self.main, &mut r) };
        (r.right, r.bottom)
    }

    /// The video fills the view; the strip lies over its bottom, above it in z-order.
    fn layout(&self) {
        let (width, h) = self.client();
        let bh = logic::bar_height(self.dpi).min(h);
        // SAFETY: our children.
        unsafe {
            if let Some(s) = &self.session {
                let flags = SWP_NOZORDER | SWP_NOACTIVATE;
                SetWindowPos(s.video, std::ptr::null_mut(), 0, 0, width, h, flags);
            }
            SetWindowPos(self.bar, HWND_TOP, 0, h - bh, width, bh, SWP_NOACTIVATE);
        }
    }

    fn bar_layout(&self) -> logic::Bar {
        let mut r = RECT::default();
        // SAFETY: our window.
        unsafe { GetClientRect(self.bar, &mut r) };
        let vol_open = matches!(self.hover, Some(Part::Mute | Part::Volume))
            || self.drag == Some(Part::Volume);
        logic::bar(r.right, self.dpi, vol_open)
    }

    /// Playing as shown: the user's last play / pause wins until libVLC reports it.
    fn playing(&self) -> bool {
        let hold = self.want_play.map(|(p, at)| (p, ms(at)));
        logic::held(self.state == libvlc::PLAYING, hold, HOLD_PLAY_MS, |a, b| {
            a == b
        })
        .0
    }

    /// The seek bar's position as shown, 0..=1.
    fn pos(&self) -> f32 {
        if self.drag == Some(Part::Seek) {
            return self.drag_pos;
        }
        let actual = match self.len {
            ..=0 => 0.0,
            len => (self.t.clamp(0, len) as f64 / len as f64) as f32,
        };
        let hold = self.want_pos.map(|(f, at)| (f, ms(at)));
        logic::held(actual, hold, HOLD_SEEK_MS, near).0
    }

    fn time_text(&self) -> String {
        if self.state == libvlc::ERROR {
            return "cannot play".to_owned();
        }
        let t = match self.drag == Some(Part::Seek) || self.want_pos.is_some() {
            true => (f64::from(self.pos()) * self.len as f64) as i64,
            false => self.t,
        };
        logic::time_text(t, self.len)
    }

    /// Timer: libVLC's state, the strip's visibility, a repaint when anything shown changed.
    fn tick(&mut self) {
        if let Some(mp) = self.mp() {
            let a = &self.vlc.api; // 'static: no borrow of self
            // SAFETY: our live player (non-blocking getters).
            let (state, t, len) = unsafe {
                (
                    (a.get_state)(mp.ptr()),
                    (a.get_time)(mp.ptr()),
                    (a.get_length)(mp.ptr()),
                )
            };
            (self.state, self.t, self.len) = (state, t, len);
            if state == libvlc::PLAYING && !self.applied {
                // SAFETY: as above.
                unsafe {
                    (a.set_volume)(mp.ptr(), self.volume);
                    (a.set_mute)(mp.ptr(), i32::from(self.muted));
                }
                self.applied = true;
            }
        }
        // Holds end once libVLC caught up (or gave up).
        let play = self.want_play.map(|(p, at)| (p, ms(at)));
        if !logic::held(self.state == libvlc::PLAYING, play, HOLD_PLAY_MS, |a, b| {
            a == b
        })
        .1
        {
            self.want_play = None;
        }
        if self.drag.is_none() {
            let actual = self.pos_actual();
            let pos = self.want_pos.map(|(f, at)| (f, ms(at)));
            if !logic::held(actual, pos, HOLD_SEEK_MS, near).1 {
                self.want_pos = None;
            }
        }
        self.update_bar();
        let now = (
            self.time_text(),
            (self.pos() * 10_000.0) as i32,
            self.playing(),
        );
        if now != self.drawn {
            self.drawn = now;
            self.redraw();
        }
    }

    fn pos_actual(&self) -> f32 {
        match self.len {
            ..=0 => 0.0,
            len => (self.t.clamp(0, len) as f64 / len as f64) as f32,
        }
    }

    /// Show or hide the strip (and the pointer over the video) per [`logic::show_bar`].
    fn update_bar(&mut self) {
        let idle = self.last_move.map_or(u64::MAX, ms);
        let show = logic::show_bar(self.playing(), idle, self.over_bar, self.drag.is_some());
        if show == self.shown {
            return;
        }
        self.shown = show;
        // SAFETY: our children (show / hide send them messages that never borrow the player).
        unsafe {
            ShowWindow(self.bar, if show { SW_SHOWNA } else { SW_HIDE });
            if !show {
                ShowWindow(self.tip, SW_HIDE);
            }
        }
        self.set_cursor_hidden(!show);
    }

    /// The pointer hides over the video while the strip does (video_proc reads the flag).
    fn set_cursor_hidden(&self, hide: bool) {
        let Some(s) = &self.session else { return };
        // SAFETY: our video window; its user data is only this flag.
        unsafe { SetWindowLongPtrW(s.video, GWLP_USERDATA, isize::from(hide)) };
        let mut pt = POINT::default();
        let mut r = RECT::default();
        // SAFETY: plain queries; SetCursor only changes our thread's cursor.
        unsafe {
            GetCursorPos(&mut pt);
            GetWindowRect(s.video, &mut r);
            let inside = (r.left..r.right).contains(&pt.x) && (r.top..r.bottom).contains(&pt.y);
            if hide && inside {
                SetCursor(std::ptr::null_mut());
            } else if !hide && inside {
                SetCursor(LoadCursorW(std::ptr::null_mut(), IDC_ARROW));
            }
        }
    }

    /// The mouse moved (to `pt`; none: a key or a click) or a key was typed: the strip shows.
    fn wake(&mut self, pt: Option<(i32, i32)>) {
        if let Some(pt) = pt {
            if pt == self.last_pt {
                return; // Windows sends moves when nothing moved (a window showed / hid)
            }
            self.last_pt = pt;
        }
        self.last_move = Some(Instant::now());
        self.update_bar();
    }

    /// The pointer left the video: hide soon unless it went onto the strip.
    fn left_video(&mut self) {
        let mut pt = POINT::default();
        let mut r = RECT::default();
        // SAFETY: plain queries.
        unsafe {
            GetCursorPos(&mut pt);
            GetWindowRect(self.main, &mut r);
        }
        if !((r.left..r.right).contains(&pt.x) && (r.top..r.bottom).contains(&pt.y)) {
            self.last_move = None;
        }
    }

    fn redraw(&self) {
        // SAFETY: our control.
        unsafe { InvalidateRect(self.bar, std::ptr::null(), 0) };
    }

    /// The big play / pause icon in the middle, for [`FLASH_MS`].
    fn flash(&self, playing: bool) {
        let (width, h) = self.client();
        let d = logic::px(64, self.dpi);
        // SAFETY: our child; its user data is only the icon kind.
        unsafe {
            SetWindowLongPtrW(self.flash, GWLP_USERDATA, if playing { 1 } else { 2 });
            set_region(self.flash, CreateEllipticRgn(0, 0, d + 1, d + 1));
            let flags = SWP_NOACTIVATE | SWP_SHOWWINDOW;
            SetWindowPos(
                self.flash,
                HWND_TOP,
                (width - d) / 2,
                (h - d) / 2,
                d,
                d,
                flags,
            );
            InvalidateRect(self.flash, std::ptr::null(), 0);
            SetTimer(self.main, TIMER_FLASH, FLASH_MS, None);
        }
    }

    fn toggle_play(&mut self) {
        let Some(mp) = self.mp() else {
            // Quick view still settling: start now (libVLC refused the file: nothing to do).
            if !self.settling {
                return;
            }
            let path = self.path.clone();
            self.open(&path, true);
            self.flash(true);
            return;
        };
        let a = self.api();
        let want = !self.playing();
        // SAFETY: our live player; none of these wait for the decoder.
        let state = unsafe { (a.get_state)(mp.ptr()) };
        match (want, state) {
            // SAFETY: as above.
            (false, _) => unsafe { (a.set_pause)(mp.ptr(), 1) },
            // SAFETY: as above.
            (true, libvlc::PAUSED) => unsafe { (a.set_pause)(mp.ptr(), 0) },
            // Replay needs a stop first, which can block: a fresh player instead (the old
            // one goes to the reaper).
            (true, libvlc::ENDED | libvlc::ERROR) => {
                let path = self.path.clone();
                self.open(&path, true);
            }
            // SAFETY: as above.
            (true, _) => unsafe {
                (a.play)(mp.ptr());
            },
        }
        self.want_play = Some((want, Instant::now()));
        self.flash(want);
        self.wake(None);
        self.redraw();
    }

    /// Seek to `f` (0..=1) now; the bar shows `f` until libVLC is there.
    fn seek_to(&mut self, f: f32) {
        if let Some(mp) = self.mp() {
            // SAFETY: our live player.
            unsafe { (self.api().set_position)(mp.ptr(), f) };
        }
        self.want_pos = Some((f, Instant::now()));
        self.last_seek = Instant::now();
        self.redraw();
    }

    fn seek_by(&mut self, ms: i64) {
        if self.len > 0 {
            let to = (f64::from(self.pos()) * self.len as f64) as i64 + ms;
            self.seek_to((to.clamp(0, self.len) as f64 / self.len as f64) as f32);
        }
    }

    fn set_volume(&mut self, v: i32) {
        let up = v > self.volume;
        self.volume = v.clamp(0, 100);
        if let Some(mp) = self.mp() {
            // SAFETY: our live player.
            unsafe { (self.api().set_volume)(mp.ptr(), self.volume) };
        }
        if up && self.muted {
            self.toggle_mute();
        }
        self.redraw();
    }

    fn toggle_mute(&mut self) {
        self.muted = !self.muted;
        if let Some(mp) = self.mp() {
            // SAFETY: our live player.
            unsafe { (self.api().set_mute)(mp.ptr(), i32::from(self.muted)) };
        }
        self.redraw();
    }

    /// A key typed while the view has the focus; false = not ours. `Esc` / `Tab` / `F` are
    /// handled by the caller (focus moves: no borrow may be live).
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
        self.wake(None);
        true
    }

    /// The pointer moved on the strip to `(x, y)`: hover, drags, the time bubble.
    fn bar_move(&mut self, x: i32, y: i32) {
        let b = self.bar_layout();
        self.over_bar = true;
        self.hover_x = x;
        self.hover = b.hit(x, y);
        match self.drag {
            Some(Part::Seek) => {
                self.drag_pos = logic::frac(x, b.rail_l, b.rail_r);
                if self.last_seek.elapsed() >= SCRUB_EVERY {
                    self.seek_to(self.drag_pos);
                }
            }
            Some(Part::Volume) => self.volume_at(x, &b),
            _ => {}
        }
        self.wake(None);
        self.update_tip(&b);
        self.redraw();
    }

    fn volume_at(&mut self, x: i32, b: &logic::Bar) {
        let k = logic::px(8, self.dpi);
        let f = logic::frac(x, b.vol.l + k, b.vol.r - k);
        self.set_volume((f * 100.0).round() as i32);
    }

    /// A press on the strip; true = a slider drag started (capture the mouse), and whether
    /// full screen was asked for (done by the caller: no borrow may be live).
    fn bar_down(&mut self, x: i32, y: i32) -> (bool, bool) {
        let b = self.bar_layout();
        match b.hit(x, y) {
            Some(Part::Seek) => {
                self.drag = Some(Part::Seek);
                self.drag_pos = logic::frac(x, b.rail_l, b.rail_r);
                self.seek_to(self.drag_pos);
                self.update_tip(&b);
                return (true, false);
            }
            Some(Part::Volume) => {
                self.drag = Some(Part::Volume);
                self.volume_at(x, &b);
                return (true, false);
            }
            Some(Part::Play) => self.toggle_play(),
            Some(Part::Mute) => self.toggle_mute(),
            Some(Part::Full) => return (false, true),
            None => {}
        }
        (false, false)
    }

    /// The slider drag ends (button up or capture lost): the final position applies.
    fn drag_end(&mut self) {
        if self.drag.take() == Some(Part::Seek) {
            self.seek_to(self.drag_pos);
        }
        self.redraw();
    }

    fn bar_leave(&mut self) {
        self.over_bar = false;
        self.hover = None;
        if self.drag.is_none() {
            // SAFETY: our child.
            unsafe { ShowWindow(self.tip, SW_HIDE) };
        }
        self.redraw();
    }

    /// The time bubble above the seek bar at the pointer (or the dragged position).
    fn update_tip(&self, b: &logic::Bar) {
        let on_seek = self.hover == Some(Part::Seek) || self.drag == Some(Part::Seek);
        if !on_seek || self.len <= 0 {
            // SAFETY: our child.
            unsafe { ShowWindow(self.tip, SW_HIDE) };
            return;
        }
        let f = logic::frac(self.hover_x, b.rail_l, b.rail_r);
        let text = logic::fmt_time((f64::from(f) * self.len as f64) as i64);
        let t: Vec<u16> = text.encode_utf16().collect();
        let mut sz = SIZE::default();
        // SAFETY: our child and a DC of it; the font is the player's.
        unsafe {
            let dc = GetDC(self.tip);
            let old = SelectObject(dc, self.tip_font);
            GetTextExtentPoint32W(dc, t.as_ptr(), t.len() as i32, &mut sz);
            SelectObject(dc, old);
            ReleaseDC(self.tip, dc);
        }
        let px = |v| logic::px(v, self.dpi);
        let (tw, th) = (sz.cx + px(14), sz.cy + px(6));
        let (width, h) = self.client();
        let bar_top = h - logic::bar_height(self.dpi).min(h);
        let rail_x = b.rail_l + (f * (b.rail_r - b.rail_l) as f32) as i32;
        let x = (rail_x - tw / 2).clamp(0, (width - tw).max(0));
        let y = bar_top - th - px(4);
        let wt = to_wide(&text);
        // SAFETY: our child; the region is owned by the window after SetWindowRgn.
        unsafe {
            SetWindowTextW(self.tip, wt.as_ptr());
            set_region(
                self.tip,
                CreateRoundRectRgn(0, 0, tw + 1, th + 1, px(8), px(8)),
            );
            let flags = SWP_NOACTIVATE | SWP_SHOWWINDOW;
            SetWindowPos(self.tip, HWND_TOP, x, y, tw, th, flags);
            InvalidateRect(self.tip, std::ptr::null(), 0);
        }
    }

    /// Paint the strip into `dc` (double-buffered: it repaints up to 20 times a second).
    fn paint_bar(&self, dc: HDC) {
        let mut r = RECT::default();
        // SAFETY: our window.
        unsafe { GetClientRect(self.bar, &mut r) };
        let (wd, ht) = (r.right, r.bottom);
        // SAFETY: a memory DC + bitmap of ours, freed below.
        let (mem, bmp) = unsafe {
            let mem = CreateCompatibleDC(dc);
            (mem, CreateCompatibleBitmap(dc, wd.max(1), ht.max(1)))
        };
        // SAFETY: as above.
        let old = unsafe { SelectObject(mem, bmp) };
        // SAFETY: as above.
        unsafe { FillRect(mem, &r, gdi().bg) };
        let b = self.bar_layout();
        if let Some(g) = Gfx::new(mem) {
            self.draw_shapes(&g, &b);
        }
        let text = to_wide(self.time_text());
        let mut tr = RECT {
            left: b.time.l,
            top: b.time.t,
            right: b.time.r,
            bottom: b.time.b,
        };
        // SAFETY: as above.
        unsafe {
            SetBkMode(mem, TRANSPARENT as i32);
            SetTextColor(mem, TEXT);
            let of = SelectObject(mem, self.font);
            DrawTextW(
                mem,
                text.as_ptr(),
                -1,
                &mut tr,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            SelectObject(mem, of);
            BitBlt(dc, 0, 0, wd, ht, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
        }
    }

    fn draw_shapes(&self, g: &Gfx, b: &logic::Bar) {
        let s = self.dpi as f32 / 96.0;
        // Seek rail: thicker with a knob and a hover preview while pointed at / dragged.
        let active = self.hover == Some(Part::Seek) || self.drag == Some(Part::Seek);
        let th = if active { 6.0 } else { 4.0 } * s;
        let cy = (b.seek.t + b.seek.b) as f32 / 2.0 + 2.0 * s;
        let (l, r) = (b.rail_l as f32, b.rail_r as f32);
        g.round(RAIL, l, cy - th / 2.0, r - l, th);
        if self.hover == Some(Part::Seek) {
            let hx = (self.hover_x as f32).clamp(l, r);
            g.round(RAIL_HOVER, l, cy - th / 2.0, hx - l, th);
        }
        let x = l + self.pos() * (r - l);
        g.round(ACCENT, l, cy - th / 2.0, x - l, th);
        if active {
            g.circle(ICON, x, cy, 7.0 * s);
        }
        for (part, rc) in [
            (Part::Play, b.play),
            (Part::Mute, b.mute),
            (Part::Full, b.full),
        ] {
            if self.hover == Some(part) {
                let i = 2.0 * s;
                let (x, y) = (rc.l as f32 + i, rc.t as f32 + i);
                let (rw, rh) = (
                    (rc.r - rc.l) as f32 - 2.0 * i,
                    (rc.b - rc.t) as f32 - 2.0 * i,
                );
                g.round_r(HOVER_BG, x, y, rw, rh, 8.0 * s);
            }
        }
        // Icons on a 24-unit grid, 22 px at 96 DPI, centred in their buttons.
        let grid = |rc: logic::Rect| {
            let k = 22.0 * s / 24.0;
            let (ox, oy) = (
                (rc.l + rc.r) as f32 / 2.0 - 12.0 * k,
                (rc.t + rc.b) as f32 / 2.0 - 12.0 * k,
            );
            move |x: f32, y: f32| (ox + x * k, oy + y * k, k)
        };
        let p = grid(b.play);
        let k = p(0.0, 0.0).2;
        if self.playing() {
            for x0 in [7.0, 13.5] {
                let (x, y, _) = p(x0, 5.0);
                g.round_r(ICON, x, y, 3.5 * k, 14.0 * k, 1.0 * k);
            }
        } else {
            g.poly(ICON, &[p(8.0, 5.0), p(19.5, 12.0), p(8.0, 19.0)]);
        }
        let m = grid(b.mute);
        let body = [
            (4.0, 9.0),
            (7.5, 9.0),
            (12.0, 5.0),
            (12.0, 19.0),
            (7.5, 15.0),
            (4.0, 15.0),
        ];
        g.poly(ICON, &body.map(|(x, y)| m(x, y)));
        let pen = 1.8 * k;
        if self.muted || self.volume == 0 {
            let (a, b2, c, d) = (m(16.0, 9.0), m(21.0, 15.0), m(21.0, 9.0), m(16.0, 15.0));
            g.line(ICON, pen, (a.0, a.1), (b2.0, b2.1));
            g.line(ICON, pen, (c.0, c.1), (d.0, d.1));
        } else {
            let c = m(12.0, 12.0);
            g.arc(ICON, pen, (c.0, c.1), 4.95 * k);
            if self.volume >= 50 {
                g.arc(ICON, pen, (c.0, c.1), 9.2 * k);
            }
        }
        if b.vol.r > b.vol.l {
            let kn = 8.0 * s;
            let (vl, vr) = (b.vol.l as f32 + kn, b.vol.r as f32 - kn);
            let vy = (b.vol.t + b.vol.b) as f32 / 2.0;
            let vt = 4.0 * s;
            g.round(RAIL, vl, vy - vt / 2.0, vr - vl, vt);
            let vx = vl + (vr - vl) * self.volume as f32 / 100.0;
            g.round(ACCENT, vl, vy - vt / 2.0, vx - vl, vt);
            g.circle(ICON, vx, vy, 6.0 * s);
        }
        // Full screen: corners pointing out; while full screen, pointing in.
        let f = grid(b.full);
        let corners: [[(f32, f32); 3]; 4] = if self.full.is_some() {
            [
                [(4.0, 9.0), (9.0, 9.0), (9.0, 4.0)],
                [(15.0, 4.0), (15.0, 9.0), (20.0, 9.0)],
                [(20.0, 15.0), (15.0, 15.0), (15.0, 20.0)],
                [(9.0, 20.0), (9.0, 15.0), (4.0, 15.0)],
            ]
        } else {
            [
                [(4.0, 9.0), (4.0, 4.0), (9.0, 4.0)],
                [(15.0, 4.0), (20.0, 4.0), (20.0, 9.0)],
                [(20.0, 15.0), (20.0, 20.0), (15.0, 20.0)],
                [(9.0, 20.0), (4.0, 20.0), (4.0, 15.0)],
            ]
        };
        for c in corners {
            let [a, b2, c2] = c.map(|(x, y)| {
                let q = f(x, y);
                (q.0, q.1)
            });
            g.line(ICON, 2.0 * k, a, b2);
            g.line(ICON, 2.0 * k, b2, c2);
        }
    }
}

/// libVLC reached the asked seek position (within 1%).
fn near(a: f32, b: f32) -> bool {
    (a - b).abs() < 0.01
}

/// A GDI+ drawing surface on a DC (anti-aliased); deleted on drop.
struct Gfx(*mut GpGraphics);

impl Gfx {
    fn new(dc: HDC) -> Option<Self> {
        let mut g = std::ptr::null_mut();
        // SAFETY: a valid DC; a failed GDI+ (not started) leaves `g` null.
        unsafe {
            if GdipCreateFromHDC(dc, &mut g) != 0 || g.is_null() {
                return None;
            }
            GdipSetSmoothingMode(g, SmoothingModeAntiAlias);
            GdipSetPixelOffsetMode(g, PixelOffsetModeHalf);
        }
        Some(Self(g))
    }

    /// Run `f` with a solid brush of `argb`.
    fn brush(&self, argb: u32, f: impl FnOnce(*mut GpBrush)) {
        let mut br = std::ptr::null_mut();
        // SAFETY: a brush of ours, deleted after use.
        unsafe {
            if GdipCreateSolidFill(argb, &mut br) == 0 && !br.is_null() {
                f(br.cast());
                GdipDeleteBrush(br.cast());
            }
        }
    }

    /// Run `f` with a round-capped pen of `argb`, `width` px.
    fn pen(&self, argb: u32, width: f32, f: impl FnOnce(*mut GpPen)) {
        let mut pen = std::ptr::null_mut();
        // SAFETY: a pen of ours, deleted after use.
        unsafe {
            if GdipCreatePen1(argb, width, UnitPixel, &mut pen) == 0 && !pen.is_null() {
                GdipSetPenStartCap(pen, LineCapRound);
                GdipSetPenEndCap(pen, LineCapRound);
                f(pen);
                GdipDeletePen(pen);
            }
        }
    }

    /// A pill (fully rounded ends).
    fn round(&self, argb: u32, x: f32, y: f32, w: f32, h: f32) {
        self.round_r(argb, x, y, w, h, h / 2.0);
    }

    fn round_r(&self, argb: u32, x: f32, y: f32, w: f32, h: f32, r: f32) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        let d = (2.0 * r).min(w).min(h);
        let mut path = std::ptr::null_mut();
        // SAFETY: a path of ours, deleted after use.
        unsafe {
            if GdipCreatePath(FillModeAlternate, &mut path) != 0 || path.is_null() {
                return;
            }
            GdipAddPathArc(path, x, y, d, d, 180.0, 90.0);
            GdipAddPathArc(path, x + w - d, y, d, d, 270.0, 90.0);
            GdipAddPathArc(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
            GdipAddPathArc(path, x, y + h - d, d, d, 90.0, 90.0);
            GdipClosePathFigure(path);
            self.brush(argb, |br| {
                GdipFillPath(self.0, br, path);
            });
            GdipDeletePath(path);
        }
    }

    fn circle(&self, argb: u32, cx: f32, cy: f32, r: f32) {
        // SAFETY: our graphics and brush.
        self.brush(argb, |br| unsafe {
            GdipFillEllipse(self.0, br, cx - r, cy - r, 2.0 * r, 2.0 * r);
        });
    }

    fn poly(&self, argb: u32, pts: &[(f32, f32, f32)]) {
        let pts: Vec<PointF> = pts.iter().map(|&(x, y, _)| PointF { X: x, Y: y }).collect();
        // SAFETY: our graphics and brush, a valid point array.
        self.brush(argb, |br| unsafe {
            GdipFillPolygon(
                self.0,
                br,
                pts.as_ptr(),
                pts.len() as i32,
                FillModeAlternate,
            );
        });
    }

    fn line(&self, argb: u32, width: f32, a: (f32, f32), b: (f32, f32)) {
        // SAFETY: our graphics and pen.
        self.pen(argb, width, |pen| unsafe {
            GdipDrawLine(self.0, pen, a.0, a.1, b.0, b.1);
        });
    }

    /// A sound wave: the arc of radius `r` around `c` from -45° to 45°.
    fn arc(&self, argb: u32, width: f32, c: (f32, f32), r: f32) {
        // SAFETY: our graphics and pen.
        self.pen(argb, width, |pen| unsafe {
            GdipDrawArc(self.0, pen, c.0 - r, c.1 - r, 2.0 * r, 2.0 * r, -45.0, 90.0);
        });
    }
}

impl Drop for Gfx {
    fn drop(&mut self) {
        // SAFETY: our graphics, deleted once.
        unsafe { GdipDeleteGraphics(self.0) };
    }
}

unsafe extern "system" fn view_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(|| view_msg(h, msg, wp));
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

/// The window with the keys: the view, or the popup while full screen.
fn keys_of(main: HWND) -> HWND {
    player(main)
        .and_then(|p| p.full)
        .map_or(main, |(popup, _)| popup)
}

/// A key for view `main` (typed in it, or in the full screen popup); false = not ours.
fn key_down(main: HWND, vk: u16) -> bool {
    let Some((quick, full)) = player(main).map(|p| (p.quick, p.full.is_some())) else {
        return false;
    };
    if vk == 0x46 /* F */ || (full && vk == VK_ESCAPE) {
        toggle_full(main);
    } else if quick && !full && (vk == VK_ESCAPE || vk == VK_TAB) {
        // Quick view: the keyboard goes back to Commander's panel.
        // SAFETY: plain window query.
        focus(unsafe { GetAncestor(main, GA_ROOT) });
    } else {
        return player(main).is_some_and(|p| p.key(vk));
    }
    true
}

/// `None`: default handling. Only the arms that need the player borrow it.
fn view_msg(h: HWND, msg: u32, wp: WPARAM) -> Option<LRESULT> {
    match msg {
        WM_NCDESTROY => {
            // SAFETY: the Box `load` put there, taken once.
            let p = unsafe { SetWindowLongPtrW(h, GWLP_USERDATA, 0) } as *mut Player;
            if !p.is_null() {
                // SAFETY: as above.
                let p = unsafe { Box::from_raw(p) };
                // SAFETY: our fonts (the children using them are gone).
                unsafe {
                    DeleteObject(p.font);
                    DeleteObject(p.tip_font);
                }
            }
            return None;
        }
        WM_GETDLGCODE => return Some(DLGC_WANTALLKEYS as LRESULT),
        WM_ERASEBKGND => {
            let mut r = RECT::default();
            // SAFETY: our window and the DC it gave us.
            unsafe {
                GetClientRect(h, &mut r);
                FillRect(wp as HDC, &r, gdi().black);
            }
            return Some(1);
        }
        WM_LBUTTONDOWN => focus(keys_of(h)),
        WM_SIZE => {
            // Full screen: the host may still place the view in its Lister; it fills the
            // popup (the nested WM_SIZE lays it out).
            if let Some((popup, _)) = player(h)?.full {
                let (mut r, mut v) = (RECT::default(), RECT::default());
                // SAFETY: our windows.
                unsafe {
                    GetClientRect(popup, &mut r);
                    GetClientRect(h, &mut v);
                    if (r.right, r.bottom) != (v.right, v.bottom) {
                        SetWindowPos(
                            h,
                            std::ptr::null_mut(),
                            0,
                            0,
                            r.right,
                            r.bottom,
                            SWP_NOZORDER,
                        );
                        return Some(0);
                    }
                }
            }
            let p = player(h)?;
            p.layout();
            p.redraw();
        }
        // Full screen: the keys belong to the popup (the host's hook on the view takes Esc).
        WM_SETFOCUS => {
            let k = keys_of(h);
            if k != h {
                focus(k);
            }
        }
        WM_TIMER if wp == TIMER => player(h)?.tick(),
        WM_TIMER if wp == TIMER_FLASH => {
            // SAFETY: our timer, one shot; our child.
            unsafe {
                KillTimer(h, TIMER_FLASH);
                ShowWindow(player(h)?.flash, SW_HIDE);
            }
        }
        WM_TIMER if wp == TIMER_LOAD => {
            // SAFETY: our timer, one shot.
            unsafe { KillTimer(h, TIMER_LOAD) };
            let p = player(h)?;
            let path = p.path.clone();
            p.open(&path, crate::settings().autoplay);
            p.layout();
        }
        WM_KEYDOWN => {
            if !key_down(h, wp as u16) {
                return None;
            }
        }
        WM_DESTROY => {
            // SAFETY: our window / timers.
            unsafe {
                KillTimer(h, TIMER);
                KillTimer(h, TIMER_LOAD);
                KillTimer(h, TIMER_FLASH);
            }
            let p = player(h)?;
            // Still full screen here = the popup itself is being destroyed (its owner
            // closed): it goes on its own.
            p.full = None;
            if let Some(s) = p.session.take() {
                retire(s);
            }
        }
        _ => return None,
    }
    Some(0)
}

unsafe extern "system" fn video_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(|| video_msg(h, msg, lp));
    // SAFETY: default handling for our window.
    r.unwrap_or(None)
        .unwrap_or_else(|| unsafe { DefWindowProcW(h, msg, wp, lp) })
}

/// Video area: black with the title (audio-only files keep showing it; libVLC's own video
/// window covers it otherwise). A click focuses the view and toggles play, a double click
/// toggles full screen; mouse moves show the strip.
fn video_msg(h: HWND, msg: u32, lp: LPARAM) -> Option<LRESULT> {
    // SAFETY: plain window query; the parent is our view (or the park: no player).
    let main = unsafe { GetParent(h) };
    match msg {
        WM_REAPED => {
            // SAFETY: our parked window, its player is gone.
            unsafe { DestroyWindow(h) };
        }
        WM_ERASEBKGND => return Some(1),
        WM_SETCURSOR => {
            // SAFETY: our window's flag (set by `set_cursor_hidden`).
            if unsafe { GetWindowLongPtrW(h, GWLP_USERDATA) } == 0 {
                return None;
            }
            // SAFETY: plain call.
            unsafe { SetCursor(std::ptr::null_mut()) };
            return Some(1);
        }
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
                if let Some(p) = player(main) {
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
        WM_MOUSEMOVE => {
            track_leave(h);
            player(main)?.wake(Some(xy(lp)));
        }
        WM_MOUSELEAVE => player(main)?.left_video(),
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            player(main)?;
            focus(keys_of(main)); // before the borrow: focus messages arrive nested
            // DOWN, UP, DBLCLK: the double click undoes the first click's toggle.
            player(main)?.toggle_play();
            if msg == WM_LBUTTONDBLCLK {
                toggle_full(main);
            }
        }
        _ => return None,
    }
    Some(0)
}

unsafe extern "system" fn bar_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(|| bar_msg(h, msg, lp));
    // SAFETY: default handling for our window.
    r.unwrap_or(None)
        .unwrap_or_else(|| unsafe { DefWindowProcW(h, msg, wp, lp) })
}

/// The control strip: painting, hover, clicks and slider drags.
fn bar_msg(h: HWND, msg: u32, lp: LPARAM) -> Option<LRESULT> {
    // SAFETY: plain window query; the parent is our view.
    let main = unsafe { GetParent(h) };
    match msg {
        WM_ERASEBKGND => return Some(1),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            // SAFETY: standard paint of our window.
            let dc = unsafe { BeginPaint(h, &mut ps) };
            if let Some(p) = player(main) {
                p.paint_bar(dc);
            }
            // SAFETY: as above.
            unsafe { EndPaint(h, &ps) };
        }
        WM_MOUSEMOVE => {
            track_leave(h);
            let (x, y) = xy(lp);
            player(main)?.bar_move(x, y);
        }
        WM_MOUSELEAVE => player(main)?.bar_leave(),
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            player(main)?;
            focus(keys_of(main)); // keys stay with the view
            let (x, y) = xy(lp);
            let (drag, full) = player(main)?.bar_down(x, y);
            if drag {
                // SAFETY: our window.
                unsafe { SetCapture(h) };
            }
            if full {
                toggle_full(main);
            }
        }
        WM_LBUTTONUP => {
            if player(main)?.drag.is_some() {
                // SAFETY: plain call; WM_CAPTURECHANGED (below) ends the drag.
                unsafe { ReleaseCapture() };
            }
        }
        WM_CAPTURECHANGED => player(main)?.drag_end(),
        _ => return None,
    }
    Some(0)
}

unsafe extern "system" fn tip_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(|| osd_msg(h, msg, false));
    // SAFETY: default handling for our window.
    r.unwrap_or(None)
        .unwrap_or_else(|| unsafe { DefWindowProcW(h, msg, wp, lp) })
}

unsafe extern "system" fn flash_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(|| osd_msg(h, msg, true));
    // SAFETY: default handling for our window.
    r.unwrap_or(None)
        .unwrap_or_else(|| unsafe { DefWindowProcW(h, msg, wp, lp) })
}

/// The time bubble (its text in its font, user data) and the play / pause flash (user data
/// 1 = play, 2 = pause). Never touches the player; clicks fall through to the video.
fn osd_msg(h: HWND, msg: u32, flash: bool) -> Option<LRESULT> {
    match msg {
        WM_ERASEBKGND => return Some(1),
        // Clicks go to the video below (a double click must not land on the flash).
        WM_NCHITTEST => return Some(HTTRANSPARENT as LRESULT),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let mut r = RECT::default();
            // SAFETY: standard paint of our window.
            let dc = unsafe {
                let dc = BeginPaint(h, &mut ps);
                GetClientRect(h, &mut r);
                dc
            };
            // SAFETY: our window's user data (see above).
            let data = unsafe { GetWindowLongPtrW(h, GWLP_USERDATA) };
            if flash {
                // SAFETY: the paint DC.
                unsafe { FillRect(dc, &r, gdi().flash) };
                if let Some(g) = Gfx::new(dc) {
                    let k = r.right as f32 / 24.0 * 0.5;
                    let o = r.right as f32 / 2.0 - 12.0 * k;
                    let p = |x: f32, y: f32| (o + x * k, o + y * k, k);
                    if data == 1 {
                        g.poly(ICON, &[p(8.5, 5.0), p(19.5, 12.0), p(8.5, 19.0)]);
                    } else {
                        for x0 in [7.0, 13.5] {
                            let (x, y, _) = p(x0, 5.0);
                            g.round_r(ICON, x, y, 3.5 * k, 14.0 * k, k);
                        }
                    }
                }
            } else {
                let mut buf = [0u16; 32];
                // SAFETY: the paint DC, our window's text and the player's font.
                unsafe {
                    FillRect(dc, &r, gdi().tip);
                    let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32);
                    let old = SelectObject(dc, data as HFONT);
                    SetBkMode(dc, TRANSPARENT as i32);
                    SetTextColor(dc, rgb(0xff, 0xff, 0xff));
                    DrawTextW(
                        dc,
                        buf.as_ptr(),
                        n,
                        &mut r,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                    SelectObject(dc, old);
                }
            }
            // SAFETY: as above.
            unsafe { EndPaint(h, &ps) };
        }
        _ => return None,
    }
    Some(0)
}

unsafe extern "system" fn full_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    let r = std::panic::catch_unwind(|| full_msg(h, msg, wp));
    // SAFETY: default handling for our window.
    r.unwrap_or(None)
        .unwrap_or_else(|| unsafe { DefWindowProcW(h, msg, wp, lp) })
}

/// The full screen popup: black, its client filled by the view (user data); it has the
/// keys (passed to the view's player); closing it (Alt+F4) leaves full screen.
fn full_msg(h: HWND, msg: u32, wp: WPARAM) -> Option<LRESULT> {
    // SAFETY: our window's user data: the view, or 0 while being created.
    let main = unsafe { GetWindowLongPtrW(h, GWLP_USERDATA) } as HWND;
    match msg {
        WM_ERASEBKGND => {
            let mut r = RECT::default();
            // SAFETY: our window and its DC.
            unsafe {
                GetClientRect(h, &mut r);
                FillRect(wp as HDC, &r, gdi().black);
            }
            return Some(1);
        }
        WM_SIZE if !main.is_null() => {
            let mut r = RECT::default();
            // SAFETY: our windows.
            unsafe {
                GetClientRect(h, &mut r);
                SetWindowPos(
                    main,
                    std::ptr::null_mut(),
                    0,
                    0,
                    r.right,
                    r.bottom,
                    SWP_NOZORDER,
                );
            }
        }
        WM_CLOSE if !main.is_null() => toggle_full(main),
        WM_KEYDOWN if !main.is_null() => {
            if !key_down(main, wp as u16) {
                return None;
            }
        }
        _ => return None,
    }
    Some(0)
}

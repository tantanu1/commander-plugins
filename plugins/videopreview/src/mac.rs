//! macOS: the same WLX exports over the system player (AVKit `AVPlayerView`: play/pause,
//! seek, volume and full screen are its own controls). Nothing to bundle or install.
//! `parent` / `win` are `NSView*`; paths are NUL-terminated UTF-8. Main thread only.
//! Keys the player view does not take travel up the responder chain to Commander.
// ponytail: AVFoundation formats only (logic::MAC_EXTS); mkv/avi/webm would need libVLC
// from an installed VLC.app and our own control strip.
use crate::logic;
use objc2::rc::Retained;
use objc2::{MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{NSAutoresizingMaskOptions, NSUserInterfaceItemIdentification, NSView};
use objc2_av_foundation::AVPlayer;
use objc2_av_kit::AVPlayerView;
use objc2_foundation::{NSString, NSURL};
use std::ffi::{CStr, OsStr, c_char};
use std::os::unix::ffi::OsStrExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

fn path_of(p: *const c_char) -> Option<PathBuf> {
    if p.is_null() {
        return None;
    }
    // SAFETY: the host passes a NUL-terminated string.
    let s = unsafe { CStr::from_ptr(p) };
    Some(PathBuf::from(OsStr::from_bytes(s.to_bytes())))
}

/// Play `file` in `view` as the settings say for this place (quick view or Lister).
fn show(view: &AVPlayerView, parent: &NSView, file: *const c_char, mtm: MainThreadMarker) -> bool {
    let Some(file) = path_of(file).filter(|f| f.is_file()) else {
        return false;
    };
    let Some(path) = file.to_str() else {
        return false;
    };
    let quick = (parent.identifier()).is_some_and(|i| i.to_string() == logic::QUICK_VIEW_PROP);
    let settings = crate::settings();
    let url = NSURL::fileURLWithPath(&NSString::from_str(path));
    // SAFETY: main thread (`mtm`), a valid file URL; setPlayer releases the previous one.
    unsafe {
        if let Some(old) = view.player() {
            old.pause();
        }
        let player = AVPlayer::playerWithURL(&url, mtm);
        player.setMuted(settings.muted(quick));
        view.setPlayer(Some(&player));
        // The quick view is a preview next to the panel: no full screen there.
        view.setShowsFullScreenToggleButton(!quick);
        if settings.autoplay {
            player.play();
        }
    }
    true
}

fn load(parent: *const NSView, file: *const c_char) -> Option<Retained<AVPlayerView>> {
    let mtm = MainThreadMarker::new()?;
    // SAFETY: the host passes a live NSView it keeps until ListCloseWindow.
    let parent = unsafe { parent.as_ref() }?;
    let view = AVPlayerView::alloc(mtm);
    // SAFETY: designated initializer, main thread.
    let view = unsafe { AVPlayerView::initWithFrame(view, parent.bounds()) };
    if !show(&view, parent, file, mtm) {
        return None;
    }
    view.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    parent.addSubview(&view);
    Some(view)
}

#[unsafe(no_mangle)]
pub extern "C" fn ListLoad(
    parent: *const NSView,
    file: *const c_char,
    _flags: i32,
) -> *mut AVPlayerView {
    catch_unwind(AssertUnwindSafe(|| load(parent, file)))
        .ok()
        .flatten()
        .map_or(std::ptr::null_mut(), Retained::into_raw)
}

#[unsafe(no_mangle)]
pub extern "C" fn ListLoadNext(
    parent: *const NSView,
    win: *const AVPlayerView,
    file: *const c_char,
    _flags: i32,
) -> i32 {
    let next = || {
        let mtm = MainThreadMarker::new()?;
        // SAFETY: the host passes the parent and the view `ListLoad` returned, both alive.
        let (parent, view) = unsafe { (parent.as_ref()?, win.as_ref()?) };
        show(view, parent, file, mtm).then_some(())
    };
    match catch_unwind(AssertUnwindSafe(next)) {
        Ok(Some(())) => 0,
        _ => 1, // LISTPLUGIN_ERROR: the host loads anew
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ListCloseWindow(win: *mut AVPlayerView) {
    let close = || {
        MainThreadMarker::new()?;
        // SAFETY: the pointer `ListLoad` gave up with `into_raw`, closed once.
        let view = unsafe { Retained::from_raw(win) }?;
        // SAFETY: main thread; stops the sound before the view goes.
        unsafe {
            if let Some(p) = view.player() {
                p.pause();
            }
            view.setPlayer(None);
        }
        view.removeFromSuperview();
        Some(())
    };
    let _ = catch_unwind(AssertUnwindSafe(close));
}

#[unsafe(no_mangle)]
pub extern "C" fn ListGetDetectString(s: *mut u8, max: i32) {
    // SAFETY: the host's buffer of `max` bytes.
    unsafe { logic::write_detect(&logic::detect_string("macos"), s, max) };
}

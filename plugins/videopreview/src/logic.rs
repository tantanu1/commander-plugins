//! The OS-free parts: detect string, settings, where libVLC is looked for, time text, PE CPU.
use std::path::{Path, PathBuf};

/// Extensions shown (video, then audio-only).
pub const EXTS: [&str; 20] = [
    "mp4", "mkv", "avi", "mov", "webm", "wmv", "flv", "m4v", "mpg", "mpeg", "ts", "m2ts", "3gp",
    "ogv", "mp3", "flac", "wav", "ogg", "m4a", "opus",
];

/// macOS: what AVFoundation plays (anything else falls to Commander's own view).
pub const MAC_EXTS: [&str; 8] = ["mp4", "mov", "m4v", "3gp", "mp3", "m4a", "wav", "flac"];

/// `ListGetDetectString`: `EXT="MP4" | EXT="MKV" | ...` (TC compares extensions upper case).
pub fn detect_string(os: &str) -> String {
    let exts: &[&str] = match os {
        "macos" => &MAC_EXTS,
        _ => &EXTS,
    };
    let parts: Vec<String> = exts
        .iter()
        .map(|e| format!("EXT=\"{}\"", e.to_ascii_uppercase()))
        .collect();
    parts.join(" | ")
}

/// Host marker of a quick view parent (`commander_core::wlx::QUICK_VIEW_PROP`): a window
/// property on Windows, the view's identifier on macOS.
pub const QUICK_VIEW_PROP: &str = "CommanderQuickView";

/// `ListGetDetectString`'s buffer: `d` cut to fit, NUL-terminated.
///
/// # Safety
/// `s` is null or points to `max` writable bytes.
pub unsafe fn write_detect(d: &str, s: *mut u8, max: i32) {
    if s.is_null() || max <= 0 {
        return;
    }
    let n = d.len().min((max - 1) as usize);
    // SAFETY: host buffer of `max` bytes: `n` bytes + NUL.
    unsafe {
        std::ptr::copy_nonoverlapping(d.as_ptr(), s, n);
        *s.add(n) = 0;
    }
}

/// `videopreview.toml` (Options > Plugins > Settings writes it; read at every ListLoad).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// A folder holding libvlc.dll (+ libvlccore.dll, plugins\): tried after the bundled one.
    pub vlc_dir: Option<PathBuf>,
    /// Start playing when a file opens.
    pub autoplay: bool,
    /// Sound off at the start in the quick view (Ctrl+Q) / in the Lister (F3).
    pub start_muted_quickview: bool,
    pub start_muted_lister: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            vlc_dir: None,
            autoplay: true,
            start_muted_quickview: true,
            start_muted_lister: false,
        }
    }
}

impl Settings {
    /// Lenient: not TOML, a missing key or a wrong type = that default.
    pub fn parse(text: &str) -> Self {
        let d = Self::default();
        let Ok(t) = text.parse::<toml::Table>() else {
            return d;
        };
        let flag = |k: &str, def: bool| t.get(k).and_then(toml::Value::as_bool).unwrap_or(def);
        let dir = t
            .get("vlc_dir")
            .and_then(toml::Value::as_str)
            .map(str::trim);
        Self {
            vlc_dir: dir.filter(|s| !s.is_empty()).map(PathBuf::from),
            autoplay: flag("autoplay", d.autoplay),
            start_muted_quickview: flag("start_muted_quickview", d.start_muted_quickview),
            start_muted_lister: flag("start_muted_lister", d.start_muted_lister),
        }
    }

    /// Start muted in this place?
    pub fn muted(&self, quick: bool) -> bool {
        match quick {
            true => self.start_muted_quickview,
            false => self.start_muted_lister,
        }
    }
}

/// `$COMMANDER_VIDEOPREVIEW_CONFIG`, else `videopreview.toml` next to Commander's config.toml
/// (see [`config_base`]).
pub fn settings_file(
    os: &str,
    env: impl Fn(&str) -> Option<String>,
    exists: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let var = |k: &str| env(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    var("COMMANDER_VIDEOPREVIEW_CONFIG").or_else(|| {
        config_base(
            os,
            var("APPDATA"),
            var("XDG_CONFIG_HOME"),
            var("HOME"),
            exists,
        )
        .map(|b| b.join("commander").join("videopreview.toml"))
    })
}

/// Config folder base (the parent of `commander/`) per OS. Copy of
/// `commander_plugin_abi::url::config_base` (this crate doesn't link abi; keep in sync):
/// `%APPDATA%` on Windows; `$XDG_CONFIG_HOME` or `~/.config` on Linux; macOS
/// `~/Library/Application Support` unless an old `commander` folder exists under
/// `$XDG_CONFIG_HOME` / `~/.config`.
fn config_base(
    os: &str,
    appdata: Option<PathBuf>,
    xdg: Option<PathBuf>,
    home: Option<PathBuf>,
    exists: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if os == "windows" {
        return appdata;
    }
    let dot_config = xdg.or_else(|| home.as_ref().map(|h| h.join(".config")));
    if os == "macos" {
        let old = dot_config.filter(|b| exists(&b.join("commander")));
        return old.or_else(|| home.map(|h| h.join("Library").join("Application Support")));
    }
    dot_config
}

/// Folders tried for libvlc.dll, in order, each once: the plugin's own `libvlc` folder (the
/// bundled copy), the `vlc_dir` setting, the registry's VLC install dirs, Program Files.
pub fn candidates(
    plugin_dir: Option<&Path>,
    setting: Option<&Path>,
    registry: &[PathBuf],
    program_files: &[PathBuf],
) -> Vec<PathBuf> {
    let bundled = plugin_dir.map(|d| d.join("libvlc"));
    let installs = program_files.iter().map(|p| p.join("VideoLAN").join("VLC"));
    let mut out: Vec<PathBuf> = Vec::new();
    let all = bundled
        .into_iter()
        .chain(setting.map(Path::to_path_buf))
        .chain(registry.iter().cloned())
        .chain(installs);
    // Windows paths: case-insensitive, either slash.
    let key = |p: &Path| p.to_string_lossy().to_lowercase().replace('/', "\\");
    for p in all {
        if !out.iter().any(|o| key(o) == key(&p)) {
            out.push(p);
        }
    }
    out
}

/// What happens to a closed video session.
#[derive(Debug, PartialEq, Eq)]
pub enum Retire<T> {
    /// No player draws into the window (libVLC refused the file, or the quick view was still
    /// waiting): destroy it now. Never hand libVLC a null player.
    DestroyNow,
    /// Pause it, then the reaper thread stops + releases it and destroys the window.
    Reap(T),
}

pub fn retire_plan<T>(player: Option<T>) -> Retire<T> {
    player.map_or(Retire::DestroyNow, Retire::Reap)
}

/// `1:05`, `1:02:03`; negative / unknown = `0:00`.
pub fn fmt_time(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    let (h, m, s) = (s / 3600, s / 60 % 60, s % 60);
    match h {
        0 => format!("{m}:{s:02}"),
        _ => format!("{h}:{m:02}:{s:02}"),
    }
}

/// `elapsed / total` for the control strip.
pub fn time_text(t: i64, len: i64) -> String {
    format!("{} / {}", fmt_time(t), fmt_time(len))
}

/// Seek bar position (0..=1000) of `t` in `len`.
pub fn seek_pos(t: i64, len: i64) -> i32 {
    match len {
        ..=0 => 0,
        _ => (t.clamp(0, len) * 1000 / len) as i32,
    }
}

/// The control strip hides this long after the last mouse move while playing.
pub const HIDE_AFTER_MS: u64 = 2_500;

/// Whether the control strip shows: always when not playing, while the pointer is on it
/// or a slider is dragged, and for [`HIDE_AFTER_MS`] after the mouse last moved.
pub fn show_bar(playing: bool, idle_ms: u64, over_bar: bool, dragging: bool) -> bool {
    !playing || over_bar || dragging || idle_ms < HIDE_AFTER_MS
}

/// What the user asked for wins over what libVLC still reports (it applies a seek or a pause
/// asynchronously): `hold` = the wanted value and how long ago it was asked. Shows the wanted
/// value until libVLC reports it (`near`) or `max_ms` pass; the second value = keep the hold.
pub fn held<T: Copy>(
    actual: T,
    hold: Option<(T, u64)>,
    max_ms: u64,
    near: impl Fn(T, T) -> bool,
) -> (T, bool) {
    match hold {
        Some((want, ms)) if ms < max_ms && !near(actual, want) => (want, true),
        _ => (actual, false),
    }
}

/// A rectangle, `l..r` x `t..b` (exclusive ends).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rect {
    pub l: i32,
    pub t: i32,
    pub r: i32,
    pub b: i32,
}

impl Rect {
    pub fn contains(self, x: i32, y: i32) -> bool {
        (self.l..self.r).contains(&x) && (self.t..self.b).contains(&y)
    }
}

/// A part of the control strip under the pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Seek,
    Play,
    Mute,
    Volume,
    Full,
}

/// The control strip's geometry: the seek band on top (whole width), then a row of play,
/// mute, the volume slider (only while `vol_open`: zero wide otherwise), the time text and
/// full screen at the right end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    /// Seek band (hit area); the rail runs `rail_l..rail_r` through its middle.
    pub seek: Rect,
    pub rail_l: i32,
    pub rail_r: i32,
    pub play: Rect,
    pub mute: Rect,
    /// Hit area of the volume slider; its rail runs `l + knob..r - knob`.
    pub vol: Rect,
    /// Where the time text starts (left aligned, vertically centred in the row).
    pub time: Rect,
    pub full: Rect,
}

/// `v` px at 96 DPI, scaled to `dpi`.
pub fn px(v: i32, dpi: i32) -> i32 {
    v * dpi / 96
}

/// The strip's height at `dpi`.
pub fn bar_height(dpi: i32) -> i32 {
    px(54, dpi)
}

/// The strip's layout, `w` wide at `dpi`.
pub fn bar(w: i32, dpi: i32, vol_open: bool) -> Bar {
    let p = |v| px(v, dpi);
    let (m, seek_h, btn) = (p(10), p(16), p(36));
    let (top, bottom) = (seek_h, seek_h + btn);
    let at = |l: i32, wd: i32| Rect {
        l,
        t: top,
        r: l + wd,
        b: bottom,
    };
    let play = at(m - p(4), btn);
    let mute = at(play.r, btn);
    let vol = at(mute.r, if vol_open { p(88) } else { 0 });
    let full = at((w - m + p(4) - btn).max(vol.r), btn);
    Bar {
        seek: Rect {
            l: 0,
            t: 0,
            r: w,
            b: top,
        },
        rail_l: m,
        rail_r: (w - m).max(m),
        play,
        mute,
        vol,
        time: at(vol.r + p(8), (full.l - vol.r - p(8)).max(0)),
        full,
    }
}

impl Bar {
    pub fn hit(&self, x: i32, y: i32) -> Option<Part> {
        [
            (self.seek, Part::Seek),
            (self.play, Part::Play),
            (self.mute, Part::Mute),
            (self.vol, Part::Volume),
            (self.full, Part::Full),
        ]
        .into_iter()
        .find_map(|(r, part)| r.contains(x, y).then_some(part))
    }
}

/// Where `x` falls on a rail from `l` to `r`, 0.0..=1.0.
pub fn frac(x: i32, l: i32, r: i32) -> f32 {
    match r - l {
        ..=0 => 0.0,
        w => ((x - l) as f32 / w as f32).clamp(0.0, 1.0),
    }
}

/// The PE machine field of a DLL image (`None`: not a PE file).
pub fn pe_machine(b: &[u8]) -> Option<u16> {
    let u16_at = |i: usize| Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]));
    if b.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32::from_le_bytes(b.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if b.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    u16_at(pe + 4)
}

/// This build's PE machine (x64 0x8664, arm64 0xAA64): libVLC must match it.
pub const HOST_MACHINE: u16 = if cfg!(target_arch = "aarch64") {
    0xAA64
} else if cfg!(target_arch = "x86") {
    0x014C
} else {
    0x8664
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_lists_every_extension_upper_case() {
        let d = detect_string("windows");
        assert!(d.starts_with("EXT=\"MP4\" | EXT=\"MKV\""), "{d}");
        assert!(d.ends_with("EXT=\"OPUS\""));
        assert_eq!(d.matches(" | ").count(), EXTS.len() - 1);
        let mac = detect_string("macos");
        assert_eq!(mac.matches(" | ").count(), MAC_EXTS.len() - 1);
        assert!(mac.contains("EXT=\"MP4\"") && !mac.contains("MKV"), "{mac}");
        assert!(MAC_EXTS.iter().all(|e| EXTS.contains(e)));
    }

    #[test]
    fn detect_is_cut_to_the_host_buffer() {
        let mut b = [7u8; 6];
        unsafe {
            write_detect("abcdefgh", b.as_mut_ptr(), 5);
            write_detect("abc", std::ptr::null_mut(), 5);
            write_detect("abc", b.as_mut_ptr(), 0);
        }
        assert_eq!(&b, b"abcd\0\x07");
    }

    #[test]
    fn settings_parse_leniently() {
        assert_eq!(Settings::parse(""), Settings::default());
        assert_eq!(Settings::parse("not toml ["), Settings::default());
        let s = Settings::parse(
            // TOML literal string: one backslash (a doubled one only compares equal on Windows).
            "vlc_dir = ' D:\\vlc '\nautoplay = false\nstart_muted_quickview = false\nstart_muted_lister = true\n",
        );
        assert_eq!(s.vlc_dir, Some(PathBuf::from("D:\\vlc")));
        assert!(!s.autoplay && !s.muted(true) && s.muted(false));
        let wrong = Settings::parse("vlc_dir = 3\nautoplay = 'yes'\n");
        assert_eq!(wrong, Settings::default());
        assert_eq!(Settings::parse("vlc_dir = ''").vlc_dir, None);
        let d = Settings::default();
        assert!(d.autoplay && d.muted(true) && !d.muted(false));
    }

    #[test]
    fn settings_file_env_then_config_base() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|p| p.0 == k).map(|p| p.1.to_owned())
        };
        let no = |_: &Path| false;
        let f = |base: &str| Path::new(base).join("commander").join("videopreview.toml");
        const OVER: &[(&str, &str)] = &[
            ("COMMANDER_VIDEOPREVIEW_CONFIG", "x.toml"),
            ("APPDATA", "A"),
        ];
        assert_eq!(
            settings_file("windows", env(OVER), no),
            Some(PathBuf::from("x.toml"))
        );
        const EMPTY: &[(&str, &str)] = &[("COMMANDER_VIDEOPREVIEW_CONFIG", ""), ("APPDATA", "A")];
        assert_eq!(settings_file("windows", env(EMPTY), no), Some(f("A")));
        assert_eq!(settings_file("windows", env(&[]), no), None);
        const XDG: &[(&str, &str)] = &[("XDG_CONFIG_HOME", "X"), ("HOME", "H")];
        assert_eq!(settings_file("linux", env(XDG), no), Some(f("X")));
        const HOME: &[(&str, &str)] = &[("HOME", "H")];
        let dot = Path::new("H").join(".config");
        assert_eq!(
            settings_file("linux", env(HOME), no),
            Some(dot.join("commander").join("videopreview.toml"))
        );
        let mac = Path::new("H").join("Library").join("Application Support");
        assert_eq!(
            settings_file("macos", env(HOME), no),
            Some(mac.join("commander").join("videopreview.toml"))
        );
        let old = |d: &Path| d == dot.join("commander");
        assert_eq!(
            settings_file("macos", env(HOME), old),
            Some(dot.join("commander").join("videopreview.toml"))
        );
        assert_eq!(settings_file("linux", env(&[]), no), None);
    }

    #[test]
    fn candidates_in_order_once() {
        let p = PathBuf::from;
        let got = candidates(
            Some(Path::new("plug")),
            Some(Path::new("D:/vlc")),
            &[p("C:/PF/VideoLAN/VLC"), p("d:/VLC")],
            &[p("C:/PF"), p("C:/PF2")],
        );
        assert_eq!(
            got,
            [
                p("plug").join("libvlc"),
                p("D:/vlc"),
                p("C:/PF/VideoLAN/VLC"),
                p("C:/PF2").join("VideoLAN").join("VLC"),
            ]
        );
        assert!(candidates(None, None, &[], &[]).is_empty());
    }

    /// Every source tarball the release attaches is named in the NOTICE shipped in the zip.
    #[test]
    fn notice_names_every_source_asset() {
        let notice = include_str!("../NOTICE.txt");
        let list = include_str!("../libvlc-sources.txt");
        let files: Vec<&str> = list
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| l.split('|').nth(3).unwrap())
            .collect();
        assert!(files.len() >= 18, "{files:?}");
        for f in files {
            let asset = format!("videopreview-src-{f}");
            assert!(notice.contains(&asset), "NOTICE.txt lacks {asset}");
        }
    }

    #[test]
    fn only_real_players_are_reaped() {
        assert_eq!(retire_plan::<u8>(None), Retire::DestroyNow);
        assert_eq!(retire_plan(Some(7)), Retire::Reap(7));
    }

    #[test]
    fn times() {
        assert_eq!(fmt_time(0), "0:00");
        assert_eq!(fmt_time(-5), "0:00");
        assert_eq!(fmt_time(65_999), "1:05");
        assert_eq!(fmt_time(3_723_000), "1:02:03");
        assert_eq!(time_text(5_000, 60_000), "0:05 / 1:00");
        assert_eq!(seek_pos(5, 0), 0);
        assert_eq!(seek_pos(30, 60), 500);
        assert_eq!(seek_pos(90, 60), 1000);
        assert_eq!(seek_pos(-1, 60), 0);
    }

    #[test]
    fn bar_hides_only_while_playing_and_idle() {
        assert!(show_bar(false, 99_999, false, false));
        assert!(show_bar(true, 0, false, false));
        assert!(!show_bar(true, HIDE_AFTER_MS, false, false));
        assert!(show_bar(true, HIDE_AFTER_MS, true, false));
        assert!(show_bar(true, HIDE_AFTER_MS, false, true));
    }

    #[test]
    fn a_wish_holds_until_libvlc_catches_up() {
        let near = |a: f32, b: f32| (a - b).abs() < 0.01;
        // Seek to 0.8: libVLC still reports 0.2, so 0.8 shows.
        assert_eq!(held(0.2, Some((0.8, 100)), 1500, near), (0.8, true));
        // libVLC got there: the hold ends.
        assert_eq!(held(0.805, Some((0.8, 200)), 1500, near), (0.805, false));
        // libVLC never gets there: the hold expires.
        assert_eq!(held(0.2, Some((0.8, 1500)), 1500, near), (0.2, false));
        assert_eq!(held(true, None, 500, |a, b| a == b), (true, false));
    }

    #[test]
    fn bar_layout_and_hits() {
        let b = bar(800, 96, false);
        assert_eq!(b.hit(400, 5), Some(Part::Seek));
        assert_eq!(b.hit(b.play.l + 1, b.play.t + 1), Some(Part::Play));
        assert_eq!(b.hit(b.mute.r - 1, b.mute.b - 1), Some(Part::Mute));
        assert_eq!(b.vol.r, b.vol.l, "volume closed = no width");
        assert_eq!(b.hit(b.full.r - 1, b.full.t), Some(Part::Full));
        assert_eq!(b.hit(b.time.l + 1, b.time.t + 1), None);
        assert_eq!(b.full.r, 800 - 6, "full screen at the right end");
        let open = bar(800, 96, true);
        assert_eq!(open.hit(open.vol.l + 1, open.vol.t), Some(Part::Volume));
        assert!(
            open.time.l > b.time.l,
            "the open slider pushes the time right"
        );
        // 2x DPI doubles everything; a very narrow strip never overlaps full screen.
        assert_eq!(bar(1600, 192, false).full.r, 1600 - 12);
        let tiny = bar(50, 96, true);
        assert!(tiny.full.l >= tiny.vol.r && tiny.time.r >= tiny.time.l);
        assert_eq!(frac(10, 10, 110), 0.0);
        assert_eq!(frac(60, 10, 110), 0.5);
        assert_eq!(frac(500, 10, 110), 1.0);
        assert_eq!(frac(5, 10, 10), 0.0);
    }

    #[test]
    fn pe_machine_reads_the_header() {
        let mut b = vec![0u8; 0x90];
        b[..2].copy_from_slice(b"MZ");
        b[0x3C] = 0x80;
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&0xAA64u16.to_le_bytes());
        assert_eq!(pe_machine(&b), Some(0xAA64));
        assert_eq!(pe_machine(b"MZ"), None);
        assert_eq!(pe_machine(b"XX"), None);
        b[0x80] = b'X';
        assert_eq!(pe_machine(&b), None);
        assert!([0x8664, 0xAA64, 0x014C].contains(&HOST_MACHINE));
    }
}

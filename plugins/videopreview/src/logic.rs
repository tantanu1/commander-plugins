//! The OS-free parts: detect string, settings, where libVLC is looked for, time text, PE CPU.
use std::path::{Path, PathBuf};

/// Extensions shown (video, then audio-only).
pub const EXTS: [&str; 20] = [
    "mp4", "mkv", "avi", "mov", "webm", "wmv", "flv", "m4v", "mpg", "mpeg", "ts", "m2ts", "3gp",
    "ogv", "mp3", "flac", "wav", "ogg", "m4a", "opus",
];

/// `ListGetDetectString`: `EXT="MP4" | EXT="MKV" | ...` (TC compares extensions upper case).
pub fn detect_string() -> String {
    let parts: Vec<String> = EXTS
        .iter()
        .map(|e| format!("EXT=\"{}\"", e.to_ascii_uppercase()))
        .collect();
    parts.join(" | ")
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
/// (`%APPDATA%\commander`, like the host's `config::config_path`).
pub fn settings_file(env: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let var = |k: &str| env(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    var("COMMANDER_VIDEOPREVIEW_CONFIG")
        .or_else(|| var("APPDATA").map(|a| a.join("commander").join("videopreview.toml")))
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
        let d = detect_string();
        assert!(d.starts_with("EXT=\"MP4\" | EXT=\"MKV\""), "{d}");
        assert!(d.ends_with("EXT=\"OPUS\""));
        assert_eq!(d.matches(" | ").count(), EXTS.len() - 1);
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
    fn settings_file_env_then_appdata() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|p| p.0 == k).map(|p| p.1.to_owned())
        };
        assert_eq!(
            settings_file(env(&[
                ("COMMANDER_VIDEOPREVIEW_CONFIG", "x.toml"),
                ("APPDATA", "A")
            ])),
            Some(PathBuf::from("x.toml"))
        );
        assert_eq!(
            settings_file(env(&[
                ("COMMANDER_VIDEOPREVIEW_CONFIG", ""),
                ("APPDATA", "A")
            ])),
            Some(Path::new("A").join("commander").join("videopreview.toml"))
        );
        assert_eq!(settings_file(env(&[])), None);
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

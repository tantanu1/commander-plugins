//! Copy tuning from `smb.transfer.toml` (Options > Plugins > SMB Settings edits it via plugin.toml
//! `[settings]`; bookmarks stay in `smb.toml`). Read when a copy starts: a change applies to the
//! next file.
use commander_plugin_abi::url;
use std::time::Duration;

pub const MIB: u64 = 1 << 20;
/// Most bytes the file reads of one copy job hold at once (`parallel x chunk` per file, times
/// `parallel_files` files: each file gets its share).
pub const MAX_BUFFER: u64 = 256 * MIB;
/// plugin.toml `parallel_files` default (the host reads it to size the job; we read it to size
/// each file's share of [`MAX_BUFFER`]).
const PARALLEL_FILES: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tuning {
    /// Ranged READs of `chunk` at once per file read (1 = one after the other).
    pub parallel: usize,
    /// Bytes per ranged READ.
    pub chunk: u64,
    /// WRITEs on the wire per file written; 0 = smb2's window sized to the link.
    pub up_parallel: usize,
    /// Reconnects per stalled read / write before the copy fails (0 = none).
    pub retries: u32,
    /// First wait before a retry, doubled each time (not a setting: tests set 0).
    pub pause: Duration,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            parallel: 4,
            chunk: 4 * MIB,
            up_parallel: 0,
            retries: 5,
            // smb2 keeps a failed revival's verdict for 10 s: earlier tries would only get it.
            pause: Duration::from_secs(5),
        }
    }
}

impl Tuning {
    /// Tolerant: a broken file or a bad / missing key keeps the default; values are clamped to
    /// the plugin.toml `[settings]` ranges.
    pub fn parse(text: &str) -> Self {
        let mut t = Self::default();
        let Ok(tab) = text.parse::<toml::Table>() else {
            return t;
        };
        let int = |k: &str, lo: i64, hi: i64| {
            tab.get(k)
                .and_then(toml::Value::as_integer)
                .map(|n| n.clamp(lo, hi))
        };
        if let Some(n) = int("download_parallel", 1, 16) {
            t.parallel = n as usize;
        }
        if let Some(n) = int("download_chunk_mib", 1, 64) {
            t.chunk = n as u64 * MIB;
        }
        if let Some(n) = int("upload_parallel", 0, 64) {
            t.up_parallel = n as usize;
        }
        if let Some(n) = int("retries", 0, 20) {
            t.retries = n as u32;
        }
        // Memory per file read is about parallel x chunk; the job reads `parallel_files` files
        // at once: all of them together at most MAX_BUFFER (at least one chunk per file).
        let files = int("parallel_files", 1, 64).map_or(PARALLEL_FILES, |n| n as u64);
        t.parallel = t
            .parallel
            .min((MAX_BUFFER / files / t.chunk).max(1) as usize);
        t
    }

    /// The wait before retry number `n` (1-based): `pause` doubled each time, at most 60 s.
    pub fn backoff(&self, n: u32) -> Duration {
        (self.pause * 2u32.pow(n.saturating_sub(1).min(5))).min(Duration::from_secs(60))
    }
}

/// From `$COMMANDER_SMB_TRANSFER_CONFIG`, else `smb.transfer.toml` next to Commander's config;
/// unreadable or missing = defaults. ponytail: read per file opened (a few hundred bytes).
pub fn load() -> Tuning {
    url::config_file("COMMANDER_SMB_TRANSFER_CONFIG", "smb.transfer.toml")
        .and_then(|p| url::read_optional(&p).ok().flatten())
        .map_or_else(Tuning::default, |t| Tuning::parse(&t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_files_default_matches_the_manifest() {
        let m: toml::Table = include_str!("../plugin.toml").parse().unwrap();
        let items = m["settings"]["items"].as_array().unwrap();
        let it = items
            .iter()
            .find(|i| i["key"].as_str() == Some("parallel_files"));
        let def = it.unwrap()["default"].as_integer().unwrap();
        assert_eq!(def as u64, PARALLEL_FILES);
    }

    #[test]
    fn parse_clamps_and_keeps_defaults() {
        assert_eq!(Tuning::parse("not toml ["), Tuning::default());
        let t = Tuning::parse(
            "download_parallel = 99\ndownload_chunk_mib = 0\nupload_parallel = 8\nretries = -1\n",
        );
        assert_eq!(
            (t.parallel, t.chunk, t.up_parallel, t.retries),
            (16, MIB, 8, 0)
        );
        let big = Tuning::parse(
            "download_parallel = 16
download_chunk_mib = 64
",
        );
        assert_eq!(
            big.parallel, 1,
            "16 x 64 MiB x 8 files lowered to 1 chunk per file"
        );
        let one =
            Tuning::parse("download_parallel = 16\ndownload_chunk_mib = 64\nparallel_files = 1\n");
        assert_eq!(one.parallel, 4, "one file: 4 x 64 MiB = 256 MiB");
        let many =
            Tuning::parse("download_parallel = 16\ndownload_chunk_mib = 4\nparallel_files = 4\n");
        assert_eq!(many.parallel, 16, "4 files x 16 x 4 MiB = 256 MiB");
        assert_eq!(
            Tuning::default().parallel,
            Tuning::parse("").parallel,
            "defaults fit"
        );
        assert_eq!(Tuning::parse("retries = \"x\"\n").retries, 5);
        let d = Tuning::default();
        let s = |n| d.backoff(n).as_secs();
        assert_eq!(
            [s(1), s(2), s(3), s(4), s(5), s(20)],
            [5, 10, 20, 40, 60, 60]
        );
    }
}

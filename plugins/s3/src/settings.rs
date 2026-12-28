//! Transfer / connection tuning from `s3.toml` (Options > Plugins > s3 Settings edits it via
//! plugin.toml `[settings]`). Read at use time: a changed file applies to the next request.
use crate::config::Flavor;
use commander_plugin_abi as abi;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

pub const MIB: u64 = 1 << 20;
/// Most bytes one transfer may hold: `(parallel + 1) x chunk/part` (in flight + the one being
/// read or filled).
pub const MAX_BUFFER: u64 = 1 << 30;

/// Bytes the parallel range / part buffers of ALL transfers may hold at once. The host copies
/// many files at once (plugin.toml `parallel_files`): a download gets its buffers from this or
/// streams one plain GET; an upload's extra parts come from this (its one filling part does
/// not), so 32 large files never hold 32 x (parallel + 1) chunks.
const SHARED_BUFFER: u64 = 512 * MIB;

static LEASED: Mutex<u64> = Mutex::new(0);

/// Buffers out of a budget, given back on drop.
#[derive(Debug)]
pub struct Lease {
    bytes: u64,
    /// Buffers granted (0..=wanted).
    pub n: usize,
    budget: &'static Mutex<u64>,
}

/// Up to `want` buffers of `unit` bytes each, as many as the shared budget has left.
pub fn lease(unit: u64, want: usize) -> Lease {
    lease_in(&LEASED, SHARED_BUFFER, unit, want)
}

fn lease_in(budget: &'static Mutex<u64>, cap: u64, unit: u64, want: usize) -> Lease {
    let mut used = crate::lock(budget);
    let free = cap.saturating_sub(*used) / unit.max(1);
    let n = want.min(usize::try_from(free).unwrap_or(usize::MAX));
    let bytes = n as u64 * unit;
    *used += bytes;
    Lease { bytes, n, budget }
}

impl Lease {
    /// `n` buffers outside any budget (tests).
    #[cfg(test)]
    pub fn fixed(n: usize) -> Self {
        Self {
            bytes: 0,
            n,
            budget: &LEASED,
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        *crate::lock(self.budget) -= self.bytes;
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tuning {
    /// `parallel_files` ("Files at once"): the host's files per copy job, and here the objects
    /// a folder move / rename copies (and GCS deletes) at once.
    pub files: usize,
    /// Ranged GETs in flight per read stream (1 = one plain GET).
    pub parallel: usize,
    /// Download chunk bytes (> 0); up to one chunk after the offset = a single GET.
    pub chunk: u64,
    /// Attempts in a row without progress before a download chunk fails (>= 1).
    pub tries: u32,
    /// UploadPart requests in flight per written file (1 = one after the other, no thread).
    pub up_parallel: usize,
    /// Smallest multipart part (>= 5 MiB, the S3 minimum); a file up to one part = one PUT.
    pub up_part: u64,
    /// Per request: TCP/TLS connect and wait for the response headers.
    pub connect: Duration,
    pub response: Duration,
    /// Longest silence inside a GET's body (not a setting; used through [`Tuning::silence`]).
    pub stall: Duration,
    /// Extra attempts after a 5xx / transport error ([`crate::client::Client::send`]).
    pub retries: u32,
    /// ListObjectsV2 `max-keys` for listings.
    pub page: u32,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            files: 32,
            parallel: 8,
            chunk: 8 * MIB,
            tries: 3,
            up_parallel: 8,
            up_part: 8 * MIB,
            connect: Duration::from_secs(15),
            response: Duration::from_secs(120),
            stall: Duration::from_secs(120),
            retries: 2,
            page: 1000,
        }
    }
}

impl Tuning {
    /// Longest silence taken inside an answer's body where it is limited (a GET's, an error's):
    /// never below the wait for the headers, which a GET's covers as well.
    pub fn silence(&self) -> Duration {
        self.stall.max(self.response)
    }

    /// Tolerant: a broken file or a bad / missing key keeps the default; values are clamped to
    /// the plugin.toml `[settings]` ranges, and download workers to `(parallel + 1) x chunk`
    /// <= 1 GiB (uploads: see [`Tuning::upload_parallel`]).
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
        let secs = |n: i64| Duration::from_secs(n as u64);
        if let Some(n) = int("parallel_files", 1, 64) {
            t.files = n as usize;
        }
        if let Some(n) = int("download_parallel", 1, 32) {
            t.parallel = n as usize;
        }
        if let Some(n) = int("download_chunk_mib", 1, 256) {
            t.chunk = n as u64 * MIB;
        }
        if let Some(n) = int("download_retries", 1, 10) {
            t.tries = n as u32;
        }
        if let Some(n) = int("upload_parallel", 1, 32) {
            t.up_parallel = n as usize;
        }
        if let Some(n) = int("upload_part_mib", 5, 256) {
            t.up_part = n as u64 * MIB;
        }
        if let Some(n) = int("connect_timeout_s", 1, 300) {
            t.connect = secs(n);
        }
        if let Some(n) = int("response_timeout_s", 5, 3600) {
            t.response = secs(n);
        }
        if let Some(n) = int("request_retries", 0, 10) {
            t.retries = n as u32;
        }
        if let Some(n) = int("list_page_size", 1, 1000) {
            t.page = n as u32;
        }
        t.parallel = t.parallel.min(cap(t.chunk));
        t
    }

    /// Upload parts in flight for `part`-byte parts: `(n + 1) x part` <= 1 GiB, at least 1.
    pub fn upload_parallel(&self, part: u64) -> usize {
        self.up_parallel.min(cap(part))
    }

    /// `path` parsed; unreadable or missing = defaults.
    fn from_file(path: &Path) -> Self {
        abi::url::read_optional(path)
            .ok()
            .flatten()
            .map_or_else(Self::default, |text| Self::parse(&text))
    }
}

/// What identifies one version of the file: path, mtime, size (`None` = no file).
type Stamp = (PathBuf, Option<(SystemTime, u64)>);

/// [`Tuning`] from `s3.toml`, re-parsed only when the file's path / mtime / size changed (a
/// stat per call instead of a read + parse per request).
#[derive(Default)]
pub struct Cache(Mutex<Option<(Stamp, Tuning)>>);

impl Cache {
    /// `flavor`'s file: `$COMMANDER_S3_CONFIG` / `s3.toml` (gs: `gcs`) next to config.toml.
    pub fn get(&self, flavor: Flavor) -> Tuning {
        flavor
            .settings_file()
            .map_or_else(Tuning::default, |p| self.get_at(p))
    }

    fn get_at(&self, path: PathBuf) -> Tuning {
        let meta = std::fs::metadata(&path)
            .ok()
            .and_then(|m| Some((m.modified().ok()?, m.len())));
        let stamp = (path, meta);
        let mut c = crate::lock(&self.0);
        match &*c {
            Some((s, t)) if *s == stamp => *t,
            _ => {
                let t = Tuning::from_file(&stamp.0);
                *c = Some((stamp, t));
                t
            }
        }
    }
}

/// Most transfers of `size` bytes in flight beside one more buffered within [`MAX_BUFFER`].
fn cap(size: u64) -> usize {
    (MAX_BUFFER / size).saturating_sub(1).max(1) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leases_share_one_budget_and_give_it_back() {
        static BUDGET: Mutex<u64> = Mutex::new(0);
        let a = lease_in(&BUDGET, 10, 3, 2);
        let b = lease_in(&BUDGET, 10, 3, 5);
        assert_eq!((a.n, b.n), (2, 1), "6 + 3 of 10 bytes");
        drop(a);
        let c = lease_in(&BUDGET, 10, 3, 5);
        assert_eq!(c.n, 2, "a's 6 bytes came back");
        drop((b, c));
        assert_eq!(*BUDGET.lock().unwrap(), 0);
    }

    #[test]
    fn tuning_from_s3_toml() {
        let d = Tuning::default();
        assert_eq!((d.parallel, d.chunk, d.tries), (8, 8 * MIB, 3));
        let t =
            Tuning::parse("download_parallel = 4\ndownload_chunk_mib = 16\ndownload_retries = 5");
        assert_eq!((t.parallel, t.chunk, t.tries), (4, 16 * MIB, 5));
        let t =
            Tuning::parse("download_parallel = 0\ndownload_chunk_mib = 9999\ndownload_retries = 0");
        assert_eq!((t.parallel, t.chunk, t.tries), (1, 256 * MIB, 1), "clamped");
        let t = Tuning::parse("download_parallel = 32\ndownload_chunk_mib = 256");
        assert_eq!(t.parallel, 3, "(parallel + 1) x chunk <= 1 GiB");
        let t = Tuning::parse("upload_parallel = 32\nupload_part_mib = 256");
        assert_eq!(
            t.up_parallel, 32,
            "capped per file, by the part it really uses"
        );
        assert_eq!(t.upload_parallel(256 * MIB), 3);
        assert_eq!(d.upload_parallel(d.up_part), 8, "default: like downloads");
        assert_eq!(t.upload_parallel(8 * MIB), 32);
        assert_eq!(
            t.upload_parallel(600 * MIB),
            1,
            "a 5 TiB file: one at a time"
        );
        let t = Tuning::parse("connect_timeout_s = 3\nresponse_timeout_s = 9\nrequest_retries = 0");
        assert_eq!(
            (t.connect, t.response, t.retries),
            (Duration::from_secs(3), Duration::from_secs(9), 0)
        );
        let t = Tuning::parse("download_parallel = \"x\"\nother = 1");
        assert_eq!(t, d, "bad value / unknown key: default");
        assert_eq!(Tuning::parse("[[broken"), d);
        let _ = Cache::default().get(Flavor::S3);
        let _ = Cache::default().get(Flavor::Gcs); // whatever this machine has: must not panic
    }

    #[test]
    fn tuning_follows_the_file_and_the_shipped_settings_schema() {
        // one test uses this name; no tempfile dependency in the plugin
        let p = std::env::temp_dir().join(format!("cmdr-s3-tuning-{}.toml", std::process::id()));
        assert_eq!(Tuning::from_file(&p), Tuning::default(), "missing");
        std::fs::write(&p, "download_parallel = 2\n").unwrap();
        assert_eq!(Tuning::from_file(&p).parallel, 2);
        std::fs::write(&p, "download_parallel = 5\nlist_page_size = 7\n").unwrap();
        let now = Tuning::from_file(&p);
        assert_eq!((now.parallel, now.page), (5, 7), "re-read: no cache");
        // the cache re-reads only a changed file
        let c = Cache::default();
        assert_eq!(c.get_at(p.clone()).page, 7);
        std::fs::write(&p, "list_page_size = 42\n").unwrap();
        assert_eq!(c.get_at(p.clone()).page, 42, "changed size: re-read");
        std::fs::remove_file(&p).unwrap();
        assert_eq!(c.get_at(p.clone()), Tuning::default(), "gone: defaults");
        // plugin.toml [settings] = the keys, ranges and defaults parse() uses.
        let man = include_str!("../plugin.toml")
            .parse::<toml::Table>()
            .unwrap();
        let items = man["settings"]["items"].as_array().unwrap();
        let num = |i: &toml::Value, k: &str| i[k].as_integer().unwrap();
        let mut keys = Vec::new();
        for i in items {
            let key = i["key"].as_str().unwrap();
            keys.push(key);
            let (lo, hi, def) = (num(i, "min"), num(i, "max"), num(i, "default"));
            let at = |n: i64| Tuning::parse(&format!("{key} = {n}"));
            let field = |t: Tuning| match key {
                "parallel_files" => t.files as i64,
                "download_parallel" => t.parallel as i64,
                "download_chunk_mib" => (t.chunk / MIB) as i64,
                "download_retries" => i64::from(t.tries),
                "upload_parallel" => t.up_parallel as i64,
                "upload_part_mib" => (t.up_part / MIB) as i64,
                "connect_timeout_s" => t.connect.as_secs() as i64,
                "response_timeout_s" => t.response.as_secs() as i64,
                "request_retries" => i64::from(t.retries),
                "list_page_size" => i64::from(t.page),
                k => panic!("unknown s3 setting {k}"),
            };
            assert_eq!(field(Tuning::default()), def, "{key} default");
            assert_eq!(field(at(lo - 1)), lo, "{key} min");
            assert_eq!(field(at(hi + 1)), hi, "{key} max");
        }
        assert_eq!(
            keys,
            [
                "parallel_files",
                "download_parallel",
                "download_chunk_mib",
                "download_retries",
                "upload_parallel",
                "upload_part_mib",
                "connect_timeout_s",
                "response_timeout_s",
                "request_retries",
                "list_page_size",
            ]
        );
    }
    /// gs:// mounts read `gcs.toml` with this same parser: the gcs manifest's settings page
    /// must offer the same keys, ranges and defaults.
    #[test]
    fn gcs_settings_schema_matches_s3() {
        let items = |text: &str| {
            let man = text.parse::<toml::Table>().unwrap();
            let v = man["settings"]["items"].as_array().unwrap().clone();
            v.into_iter()
                .map(|mut i| {
                    let t = i.as_table_mut().unwrap();
                    t.remove("help");
                    i
                })
                .collect::<Vec<_>>()
        };
        let gcs = include_str!("../../gcs/plugin.toml");
        assert_eq!(items(include_str!("../plugin.toml")), items(gcs));
        let man = gcs.parse::<toml::Table>().unwrap();
        assert_eq!(man["settings"]["file"].as_str(), Some("gcs.toml"));
        assert_eq!(man["vfs"]["scheme"].as_str(), Some(Flavor::Gcs.scheme()));
    }
}

//! Multipart upload resume: the upload id of a big upload (more than one part, known size) is
//! remembered in `s3-uploads.tsv` next to Commander's config.toml (`$COMMANDER_S3_UPLOADS`
//! overrides) from CreateMultipartUpload until Complete. A failed or cancelled upload keeps
//! its parts on the server; the next upload of the same key, size and part size (the host's
//! retry, or F5 again) lists them (ListParts) and skips each part whose size and ETag (the
//! part's MD5, sent with Content-MD5 when it was uploaded) match the bytes it has now; any
//! other part goes up again. Given up on (aborted): a record of another size / part size, an
//! upload the server no longer knows, and records older than [`TTL`] (at the next upload on
//! that connection). The file holds no secrets: connection (scheme, profile, endpoint),
//! bucket, key, sizes, upload id, time.
//!
//! Never two writers on one upload id, across processes too (an elevated and a normal
//! Commander): a writer holds an OS lock on `<state>.<md5 of id>.lock` ([`Held`]) for its
//! whole life; a record whose lock another writer holds is never taken, aborted or dropped.
//! Every read-modify-write of the file runs under an exclusive OS lock on `<state>.lock`.
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A remembered (failed / cancelled) upload older than this is aborted at the next sweep
/// (owner: keep cancelled uploads up to 3 days).
pub const TTL: u64 = 3 * 24 * 3600;

/// One remembered multipart upload.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// [`crate::client::Client::identity`].
    pub who: String,
    pub bucket: String,
    pub key: String,
    pub size: u64,
    pub part: u64,
    pub id: String,
    /// Unix seconds when it started.
    pub at: u64,
}

/// The state file (`None`: no config dir: nothing is remembered).
pub fn file() -> Option<PathBuf> {
    commander_plugin_abi::url::config_file("COMMANDER_S3_UPLOADS", "s3-uploads.tsv")
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `<p><suffix>` (the state file's name + a suffix, same dir).
fn beside(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// The lock file of upload `id` (its MD5: ids may hold characters no file name can).
pub fn lock_path(p: &Path, id: &str) -> PathBuf {
    use md5::Digest;
    let h: String = (md5::Md5::digest(id.as_bytes()).iter())
        .map(|b| format!("{b:02x}"))
        .collect();
    beside(p, &format!(".{h}.lock"))
}

fn open_lock(path: &Path) -> std::io::Result<File> {
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
}

/// This writer's hold on one upload id (an OS lock, any process); dropped = released.
#[derive(Debug)]
pub struct Held {
    _file: File,
    path: PathBuf,
}

/// Upload `id`'s lock, unless another writer (this or another process) holds it. An error
/// opening it counts as held: never share an id on doubt.
pub fn hold(p: &Path, id: &str) -> Option<Held> {
    let path = lock_path(p, id);
    let f = open_lock(&path).ok()?;
    match f.try_lock() {
        Ok(()) => Some(Held { _file: f, path }),
        Err(TryLockError::WouldBlock | TryLockError::Error(_)) => None,
    }
}

impl Record {
    /// Fits one TSV line (no TAB / newline / control char anywhere).
    pub fn storable(&self) -> bool {
        [&self.who, &self.bucket, &self.key, &self.id]
            .iter()
            .all(|f| !f.is_empty() && !f.contains(char::is_control))
    }

    fn line(&self) -> String {
        let r = self;
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.who, r.bucket, r.key, r.size, r.part, r.id, r.at
        )
    }

    fn parse(l: &str) -> Option<Self> {
        let f: Vec<&str> = l.split('\t').collect();
        let [who, bucket, key, size, part, id, at] = f[..] else {
            return None;
        };
        Some(Self {
            who: who.into(),
            bucket: bucket.into(),
            key: key.into(),
            size: size.parse().ok()?,
            part: part.parse().ok()?,
            id: id.into(),
            at: at.parse().ok()?,
        })
    }

    fn same_object(&self, who: &str, b: &str, k: &str) -> bool {
        self.who == who && self.bucket == b && self.key == k
    }
}

/// Every record (bad lines dropped; a missing / unreadable file = none).
fn load(p: &Path) -> Vec<Record> {
    let text = std::fs::read_to_string(p).unwrap_or_default();
    text.lines().filter_map(Record::parse).collect()
}

/// Rewrites the file (a temp of this process + rename: a crash never leaves half of it).
fn save(p: &Path, all: &[Record]) {
    let tmp = beside(p, &format!(".{}.tmp", std::process::id()));
    let text: String = all.iter().map(Record::line).collect();
    if std::fs::write(&tmp, text).is_ok() && std::fs::rename(&tmp, p).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Edits the records under the exclusive OS lock of the file (every thread and process);
/// `None`: the lock could not be had (nothing read or written).
fn edit<R>(p: &Path, f: impl FnOnce(&mut Vec<Record>) -> R) -> Option<R> {
    let lock = open_lock(&beside(p, ".lock")).ok()?;
    lock.lock().ok()?; // released when `lock` is dropped
    let mut all = load(p);
    let before = all.clone();
    let r = f(&mut all);
    if all != before {
        save(p, &all);
    }
    Some(r)
}

/// A record and this writer's hold on its id.
pub type Taken = (Record, Held);

/// The record of `who`'s `b/k` that no other writer holds, held now; plus `who`'s stale
/// records (older than [`TTL`]) no writer holds, held and dropped from the file, for the
/// caller to abort.
pub fn take(p: &Path, who: &str, b: &str, k: &str, now: u64) -> (Option<Taken>, Vec<Taken>) {
    edit(p, |all| {
        let mut stale = Vec::new();
        all.retain(|r| {
            if r.who != who || now.saturating_sub(r.at) <= TTL {
                return true;
            }
            match hold(p, &r.id) {
                Some(h) => {
                    stale.push((r.clone(), h));
                    false
                }
                None => true,
            }
        });
        let mine = (all.iter())
            .filter(|r| r.same_object(who, b, k))
            .find_map(|r| Some((r.clone(), hold(p, &r.id)?)));
        (mine, stale)
    })
    .unwrap_or_default()
}

/// Remembers `r` and holds its id. `None`: not storable, or no lock / file (not remembered:
/// the caller aborts on failure, as without a state file).
pub fn remember(p: &Path, r: &Record) -> Option<Held> {
    if !r.storable() {
        return None;
    }
    let held = hold(p, &r.id)?;
    edit(p, |all| all.push(r.clone()))?;
    Some(held)
}

/// Upload `id` completed or aborted: its record and lock file go (the lock is still held
/// meanwhile, so no one takes the record in between).
pub fn forget(p: &Path, id: &str, held: Held) {
    let _ = edit(p, |all| all.retain(|r| r.id != id));
    let _ = std::fs::remove_file(&held.path);
    drop(held);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(k: &str, id: &str, at: u64) -> Record {
        Record {
            who: "s3 p aws".into(),
            bucket: "b".into(),
            key: k.into(),
            size: 10,
            part: 5,
            id: id.into(),
            at,
        }
    }

    #[test]
    fn records_round_trip_take_and_expire() {
        let dir = std::env::temp_dir().join(format!("cmdr-s3-resume-{}", std::process::id()));
        let p = dir.join("s3-uploads.tsv");
        let _ = std::fs::remove_dir_all(&dir);
        let now = 100 * TTL;
        drop(remember(&p, &rec("k", "r1", now)).unwrap());
        drop(remember(&p, &rec("old", "r2", now - TTL - 1)).unwrap());
        assert!(
            remember(&p, &rec("a\tb", "r3", now)).is_none(),
            "a TAB in the key"
        );
        assert!(remember(&p, &rec("k", "", now)).is_none());
        assert_eq!(load(&p).len(), 2);
        std::fs::write(&p, std::fs::read_to_string(&p).unwrap() + "junk\n").unwrap();
        let (mine, stale) = take(&p, "s3 p aws", "b", "k", now);
        let (mine, held) = mine.unwrap();
        assert_eq!(mine.id, "r1");
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].0, rec("old", "r2", now - TTL - 1));
        assert_eq!(load(&p).len(), 1, "a stale record leaves the file");
        // held: not handed to a second writer (another handle = another process to the OS)
        assert!(take(&p, "s3 p aws", "b", "k", now).0.is_none());
        assert!(hold(&p, "r1").is_none());
        assert!(
            take(&p, "gs p aws", "b", "k", now).0.is_none(),
            "another connection"
        );
        drop(held);
        let (mine, _) = take(&p, "s3 p aws", "b", "k", now);
        let (_, held) = mine.unwrap();
        forget(&p, "r1", held);
        assert!(load(&p).is_empty());
        assert!(!lock_path(&p, "r1").exists());
        // a stale record another writer holds stays (never aborted under it)
        drop(remember(&p, &rec("old", "r5", 0)).unwrap());
        let other = hold(&p, "r5").unwrap();
        assert!(take(&p, "s3 p aws", "b", "x", now).1.is_empty());
        assert_eq!(load(&p).len(), 1);
        drop(other);
        assert_eq!(take(&p, "s3 p aws", "b", "x", now).1.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

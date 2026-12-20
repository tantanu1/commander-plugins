//! SMB semantics over a [`Session`]. Mount `smb://` lists bookmarks; `smb://<authority>` is one
//! server whose root lists its shares (`share/path` below), or one share when a bookmark names
//! it. Uploads go to a temp name and are renamed on finish, so an aborted upload leaves nothing
//! at the target.
use crate::config::{self, Target};
use crate::settings::{self, Tuning};
use commander_plugin_abi::glue::{Cancel, Error, Item, PART_TRIES, Result, part_name, valid_name};
use commander_plugin_abi::{self as abi, archive_url};
use std::collections::VecDeque;
use std::io::Read;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// One signed-in server. Paths are share-relative, `/`-separated ("" = share root).
pub trait Session: Send + Sync {
    /// Disk shares (no `$` admin shares).
    fn shares(&self) -> Result<Vec<String>>;
    fn list(&self, share: &str, dir: &str) -> Result<Box<dyn Batches>>;
    fn stat(&self, share: &str, path: &str) -> Result<Item>;
    /// Open a file for positioned reads.
    fn open(&self, share: &str, path: &str) -> Result<Box<dyn ReadAt>>;
    /// Create a new file (an existing name fails with `EXISTS`, never opened). `inflight` =
    /// WRITEs on the wire (0 = sized to the link).
    fn create(&self, share: &str, path: &str, inflight: usize) -> Result<Box<dyn Upload>>;
    fn mkdir(&self, share: &str, path: &str) -> Result<()>;
    fn remove_file(&self, share: &str, path: &str) -> Result<()>;
    fn remove_dir(&self, share: &str, path: &str) -> Result<()>;
    /// `replace` = atomically over an existing `to`; else an existing `to` fails.
    fn rename(&self, share: &str, from: &str, to: &str, replace: bool) -> Xfer<()>;
}

/// A failed transfer call; `lost` = the connection, session or handle went away or timed out:
/// worth reconnecting and trying again. Never for denied / not found / exists.
#[derive(Debug)]
pub struct Fail {
    pub err: Error,
    pub lost: bool,
}

impl From<Error> for Fail {
    fn from(err: Error) -> Self {
        Self { err, lost: false }
    }
}

pub type Xfer<T> = std::result::Result<T, Fail>;

/// An open file; reads may run at once from several threads (closed on drop).
pub trait ReadAt: Send + Sync {
    /// Size when opened.
    fn size(&self) -> u64;
    /// Up to `len` bytes at `off`; fewer only at the end of the file.
    fn read_at(&self, off: u64, len: u64) -> Xfer<Vec<u8>>;
    /// The same file opened again after a lost connection (fails if it changed meanwhile).
    fn reopen(&self) -> Xfer<Box<dyn ReadAt>>;
}

/// An open new file. Dropped without `finish` = abandoned (the caller deletes it).
pub trait Upload: Send {
    fn write(&mut self, data: &[u8]) -> Xfer<()>;
    /// Everything written so far is on the server's disk: where [`Upload::resume`] carries on.
    fn checkpoint(&mut self) -> Xfer<()>;
    /// After a lost connection: drop the handle, open the file again at the last checkpoint
    /// (fails if it is no longer the file being written). Later writes follow on from there;
    /// also after a `finish` that failed.
    fn resume(&mut self) -> Xfer<()>;
    /// Whether [`Upload::resume`] can work at all (the server says which file it is).
    fn resumable(&self) -> bool;
    /// Flush and close (consumes the handle; a resume reopens it).
    fn finish(&mut self) -> Xfer<()>;
}

/// A directory listing, one server batch at a time (`None` = done).
pub trait Batches: Send {
    fn next(&mut self) -> Result<Option<Vec<Item>>>;
}

impl Batches for std::vec::IntoIter<Vec<Item>> {
    fn next(&mut self) -> Result<Option<Vec<Item>>> {
        Ok(Iterator::next(self))
    }
}

/// Entries per listing before it fails (a huge or endless directory must not eat the memory).
const MAX_ENTRIES: usize = 1_000_000;

/// What `list` hands the host: batches fetched as it asks, cancel checked between them.
pub struct Listing {
    src: Option<Box<dyn Batches>>,
    buf: std::vec::IntoIter<Item>,
    seen: usize,
    max: usize,
    /// Anything showable came back / count and first of the names the host can't hold.
    shown: bool,
    dropped: (usize, String),
}

/// The server sent names but none is showable: say so instead of an empty folder.
fn none_showable(n: usize, first: &str) -> Error {
    let q: String = first.chars().take(80).collect();
    unsupported(&format!(
        "{n} entries, none with a usable name, first: {q:?}"
    ))
}

impl Listing {
    fn ready(items: Vec<Item>) -> Self {
        Self {
            src: None,
            buf: items.into_iter(),
            seen: 0,
            max: MAX_ENTRIES,
            shown: false,
            dropped: Default::default(),
        }
    }

    /// Everything (tests).
    #[cfg(test)]
    pub(crate) fn all(mut self) -> Result<Vec<Item>> {
        let mut out = Vec::new();
        loop {
            match self.next_batch(1000, &|| false)? {
                v if v.is_empty() => return Ok(out),
                v => out.extend(v),
            }
        }
    }

    /// Up to `cap` items; empty = done.
    pub fn next_batch(&mut self, cap: usize, cancelled: &dyn Fn() -> bool) -> Result<Vec<Item>> {
        loop {
            let out: Vec<Item> = self.buf.by_ref().take(cap).collect();
            let Some(src) = self.src.as_mut().filter(|_| out.is_empty()) else {
                return Ok(out);
            };
            if cancelled() {
                return Err(Error::new(abi::CANCELLED, "cancelled"));
            }
            let Some(mut v) = src.next()? else {
                self.src = None;
                if !self.shown && self.dropped.0 > 0 {
                    return Err(none_showable(self.dropped.0, &self.dropped.1));
                }
                continue;
            };
            self.seen += v.len();
            if self.seen > self.max {
                self.src = None;
                return Err(Error::new(
                    abi::IO,
                    format!("smb: more than {} entries in one folder", self.max),
                ));
            }
            // "." / ".." are harmless noise; any other dropped name counts against "none showable".
            let bad = v
                .iter()
                .filter(|i| !valid_name(&i.name) && !matches!(&*i.name, "." | ".."));
            if let Some(b) = bad.clone().next().filter(|_| self.dropped.0 == 0) {
                self.dropped.1.clone_from(&b.name);
            }
            self.dropped.0 += bad.count();
            v.retain(|i| valid_name(&i.name));
            self.shown |= !v.is_empty();
            self.buf = v.into_iter();
        }
    }
}

type Marks = fn() -> std::result::Result<config::Bookmarks, String>;

pub struct Smb {
    /// `None` = the `smb://` top (bookmark list).
    target: Option<Target>,
    sess: Option<Box<dyn Session>>,
    /// Bookmark source (`smb.toml`; injected by tests).
    marks: Marks,
    /// Copy tuning (`smb.transfer.toml`; injected by tests).
    pub(crate) tune: fn() -> Tuning,
}

fn unsupported(what: &str) -> Error {
    Error::new(abi::UNSUPPORTED, format!("smb: {what}"))
}

impl Smb {
    /// `config` = `smb://<authority>` (empty = bookmark list). A secret after
    /// `archive_url::SECRET_SEP` = the password the user typed after a `NEED_PASSPHRASE`.
    pub fn open(config: &str) -> Result<Self> {
        Self::open_with(config, config::bookmarks, &crate::client::dial)
    }

    pub(crate) fn open_with(
        config: &str,
        marks: Marks,
        dial: &dyn Fn(&Target) -> Result<Box<dyn Session>>,
    ) -> Result<Self> {
        let (config, secret) = archive_url::split_secret(config);
        let auth = config
            .strip_prefix("smb://")
            .ok_or_else(|| Error::new(abi::INVALID, "smb: mount must be smb://..."))?;
        let mut fs = Self {
            target: None,
            sess: None,
            marks,
            tune: settings::load,
        };
        if !auth.is_empty() {
            let mut t = config::resolve_in(auth, marks).map_err(|m| Error::new(abi::INVALID, m))?;
            if let Some(s) = secret {
                t.pass = Some(Zeroizing::new(s.to_owned()));
            }
            // Sign in now: a wrong host/password fails the mount (and asks), not a listing.
            fs.sess = Some(dial(&t)?);
            t.pass = None; // the client keeps the copy it reconnects with; ours goes now
            fs.target = Some(t);
        }
        Ok(fs)
    }

    fn sess(&self) -> Result<&dyn Session> {
        self.sess.as_deref().ok_or_else(|| {
            unsupported("not supported on the bookmark list (open a bookmark first)")
        })
    }

    /// `path` as (share, share-relative path); `None` = the share list (server root).
    fn split<'a>(&'a self, path: &'a str) -> Result<Option<(&'a str, &'a str)>> {
        self.sess()?;
        Ok(
            match self.target.as_ref().and_then(|t| t.share.as_deref()) {
                Some(share) => Some((share, path)),
                None if path.is_empty() => None,
                None => Some(path.split_once('/').unwrap_or((path, ""))),
            },
        )
    }

    /// Like [`Self::split`], for ops on an entry inside a share (not a share itself).
    fn inner<'a>(&'a self, path: &'a str, what: &str) -> Result<(&'a str, &'a str)> {
        match self.split(path)? {
            Some((share, p)) if !p.is_empty() => Ok((share, p)),
            _ => Err(unsupported(&format!("{what}: not on a share itself"))),
        }
    }

    pub fn list(&self, dir: &str) -> Result<Listing> {
        let dirs = |names: Vec<String>| {
            let items = names.into_iter().filter(|n| valid_name(n));
            Listing::ready(items.map(Item::dir).collect())
        };
        if self.sess.is_none() && dir.is_empty() {
            let marks = (self.marks)().map_err(|m| Error::new(abi::IO, m))?;
            return Ok(dirs(marks.into_keys().collect()));
        }
        let s = self.sess()?;
        match self.split(dir)? {
            None => {
                let shares = s.shares()?;
                if let Some(f) = shares
                    .first()
                    .filter(|_| !shares.iter().any(|n| valid_name(n)))
                {
                    return Err(none_showable(shares.len(), f));
                }
                Ok(dirs(shares))
            }
            Some((share, p)) => Ok(Listing {
                src: Some(s.list(share, p)?),
                ..Listing::ready(Vec::new())
            }),
        }
    }

    pub fn stat(&self, path: &str) -> Result<Item> {
        if self.sess.is_none() {
            let marks = (self.marks)().map_err(|m| Error::new(abi::IO, m))?;
            return match path.is_empty() || marks.contains_key(path) {
                true => Ok(Item::dir("")),
                false => Err(Error::new(
                    abi::NOT_FOUND,
                    format!("smb: no bookmark {path:?}"),
                )),
            };
        }
        match self.split(path)? {
            None => Ok(Item::dir("")),
            Some((share, p)) => self.sess()?.stat(share, p),
        }
    }

    /// Absent = `Ok(false)`; other errors pass through.
    fn exists(&self, share: &str, p: &str) -> Result<bool> {
        match self.sess()?.stat(share, p) {
            Ok(_) => Ok(true),
            Err(e) if e.status == abi::NOT_FOUND => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn exists_err(&self, share: &str, p: &str) -> Result<()> {
        match self.exists(share, p)? {
            true => Err(Error::new(abi::EXISTS, format!("smb: {share}/{p}: exists"))),
            false => Ok(()),
        }
    }

    pub fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        self.reader_job(path, offset, Box::new(|| false))
    }

    /// [`Self::reader`] whose retry waits end when `cancel` says so.
    pub fn reader_job(
        &self,
        path: &str,
        offset: u64,
        cancel: Cancel,
    ) -> Result<Box<dyn Read + Send>> {
        let (share, p) = self.inner(path, "read")?;
        let h: Arc<dyn ReadAt> = Arc::from(self.sess()?.open(share, p)?);
        Ok(Box::new(Download {
            size: h.size(),
            src: Src {
                h: Mutex::new(h),
                t: (self.tune)(),
                cancel: Mutex::new(cancel),
            },
            pos: offset,
            parts: VecDeque::new(),
            at: 0,
            warm: false,
            eof: false,
        }))
    }

    pub fn writer(self: &Arc<Self>, path: &str, overwrite: bool) -> Result<Writer> {
        self.writer_job(path, overwrite, Box::new(|| false))
    }

    /// [`Self::writer`] whose retry waits end when `cancel` says so.
    pub fn writer_job(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        cancel: Cancel,
    ) -> Result<Writer> {
        let t = (self.tune)();
        let (share, p) = self.inner(path, "write")?;
        if !overwrite {
            self.exists_err(share, p)?;
        }
        let (dir, name) = p.rsplit_once('/').map_or(("", p), |(d, n)| (d, n));
        let mut last = None;
        for _ in 0..PART_TRIES {
            let tmp = match dir {
                "" => part_name(name),
                d => format!("{d}/{}", part_name(name)),
            };
            match self.sess()?.create(share, &tmp, t.up_parallel) {
                Ok(up) => {
                    // Without one a resume could only be refused: no tail buffer, no flushes.
                    let resume = t.retries > 0 && up.resumable();
                    return Ok(Writer {
                        resume,
                        up: Some(up),
                        written: 0,
                        tail: Vec::new(),
                        t,
                        cancel: Mutex::new(cancel),
                        fs: Arc::clone(self),
                        share: share.into(),
                        tmp,
                        dest: p.into(),
                        overwrite,
                    });
                }
                Err(e) if e.status == abi::EXISTS => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        let why = last.map_or_else(String::new, |e| e.msg);
        Err(Error::new(
            abi::EXISTS,
            format!("smb: {share}/{p}: no free temp name ({why})"),
        ))
    }

    pub fn mkdir(&self, path: &str) -> Result<()> {
        let (share, p) = self.inner(path, "create folder")?;
        self.sess()?.mkdir(share, p)
    }

    pub fn remove_file(&self, path: &str) -> Result<()> {
        let (share, p) = self.inner(path, "delete")?;
        self.sess()?.remove_file(share, p)
    }

    pub fn remove_dir(&self, path: &str) -> Result<()> {
        let (share, p) = self.inner(path, "delete")?;
        self.sess()?.remove_dir(share, p)
    }

    pub fn rename(&self, from: &str, to: &str) -> Result<()> {
        let (sf, f) = self.inner(from, "rename")?;
        let (st, t) = self.inner(to, "rename")?;
        if sf != st {
            return Err(unsupported("move between shares: copy, then delete"));
        }
        // RULES: never a silent replace (SMB rename without replace refuses too). A case-only
        // rename in one folder finds itself on a case-insensitive share: not a clash (the
        // server's own no-replace rename still refuses a real other file).
        if f.to_lowercase() != t.to_lowercase() {
            self.exists_err(st, t)?;
        }
        self.sess()?.rename(sf, f, t, false).map_err(|f| f.err)
    }
}

/// The host's cancel flag; a `Mutex` makes the `Send`-only closure shareable by read workers.
type Stop = Mutex<Cancel>;

/// Wait `d` (cancel checked every 100 ms).
fn pause(d: Duration, cancel: &Stop) -> Result<()> {
    let end = Instant::now() + d;
    loop {
        if (cancel.lock().unwrap_or_else(PoisonError::into_inner))() {
            return Err(Error::new(abi::CANCELLED, "cancelled"));
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

/// One file's reads: the shared handle (replaced on reconnect) and how to fetch.
struct Src {
    h: Mutex<Arc<dyn ReadAt>>,
    t: Tuning,
    cancel: Stop,
}

impl Src {
    fn handle(&self) -> Arc<dyn ReadAt> {
        Arc::clone(&self.h.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Replace `failed` with a reopened handle, unless another worker already did.
    fn reopen(&self, failed: &Arc<dyn ReadAt>) -> Xfer<()> {
        let mut h = self.h.lock().unwrap_or_else(PoisonError::into_inner);
        if Arc::ptr_eq(&h, failed) {
            *h = Arc::from(failed.reopen()?);
        }
        Ok(())
    }

    /// Up to `len` bytes at `off` (fewer = end of file). A lost connection waits, reopens and
    /// reads on; `retries` such failures in a row without new bytes fail the read.
    fn fetch(&self, off: u64, len: u64) -> Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        let mut tries = 0;
        while (out.len() as u64) < len {
            let h = self.handle();
            let want = len - out.len() as u64;
            let mut res = h.read_at(off + out.len() as u64, want);
            loop {
                match res {
                    Ok(v) => {
                        let short = (v.len() as u64) < want;
                        tries = if v.is_empty() { tries } else { 0 };
                        if out.is_empty() {
                            out = v;
                        } else {
                            out.extend_from_slice(&v);
                        }
                        if short {
                            return Ok(out);
                        }
                        break;
                    }
                    Err(f) if !f.lost || tries >= self.t.retries => return Err(f.err),
                    Err(_) => {
                        tries += 1;
                        pause(self.t.backoff(tries), &self.cancel)?;
                        // A reopen that fails the same way is one more try.
                        res = match self.reopen(&h) {
                            Ok(()) => break,
                            Err(f) => Err(f),
                        };
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Reads from `pos` in batches of up to `parallel` chunks fetched at once (below the size seen
/// at open; past it one chunk at a time until a short read). The first batch is one chunk, so a
/// viewer that reads a header only fetches one.
/// ponytail: a batch waits for its slowest chunk; a sliding window if that ever shows.
struct Download {
    src: Src,
    size: u64,
    pos: u64,
    /// Fetched chunks, the front one read from `at`.
    parts: VecDeque<Vec<u8>>,
    at: usize,
    warm: bool,
    eof: bool,
}

impl Download {
    fn refill(&mut self) -> Result<()> {
        let chunk = self.src.t.chunk;
        let left = self.size.saturating_sub(self.pos);
        let most = if self.warm { self.src.t.parallel } else { 1 };
        self.warm = true;
        let n = left.div_ceil(chunk).clamp(1, most as u64);
        let src = &self.src;
        let pos = self.pos;
        let parts: Vec<Result<Vec<u8>>> = match n {
            1 => vec![src.fetch(pos, chunk)],
            _ => std::thread::scope(|s| {
                let jobs: Vec<_> = (0..n)
                    .map(|i| s.spawn(move || src.fetch(pos + i * chunk, chunk)))
                    .collect();
                let join = |j: std::thread::ScopedJoinHandle<'_, Result<Vec<u8>>>| {
                    j.join()
                        .unwrap_or_else(|_| Err(Error::new(abi::INTERNAL, "smb: read panicked")))
                };
                jobs.into_iter().map(join).collect()
            }),
        };
        for p in parts {
            let p = p?;
            // A short chunk is the end (a later one past it is empty).
            self.eof = (p.len() as u64) < chunk;
            self.pos += p.len() as u64;
            self.parts.push_back(p);
            if self.eof {
                break;
            }
        }
        Ok(())
    }
}

impl Read for Download {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.parts.front() {
                Some(p) if self.at < p.len() => {
                    let n = out.len().min(p.len() - self.at);
                    out[..n].copy_from_slice(&p[self.at..self.at + n]);
                    self.at += n;
                    return Ok(n);
                }
                Some(_) => {
                    self.parts.pop_front();
                    self.at = 0;
                }
                None if self.eof => return Ok(0),
                None => self.refill().map_err(|e| std::io::Error::other(e.msg))?,
            }
        }
    }
}

/// Upload into `tmp`; `finish` renames it to `dest`, drop deletes it. With retries on, the
/// bytes since the last checkpoint stay in `tail` (written again after a resume), and a
/// checkpoint (the server's flush) follows every [`CHECKPOINT`] bytes.
pub struct Writer {
    up: Option<Box<dyn Upload>>,
    /// Resume after a lost connection (retries on, the server names the file).
    resume: bool,
    /// Bytes written in all (the committed file's size).
    written: u64,
    tail: Vec<u8>,
    t: Tuning,
    cancel: Stop,
    fs: Arc<Smb>,
    share: String,
    /// Share-relative temp path; empty once committed.
    tmp: String,
    dest: String,
    overwrite: bool,
}

/// Bytes between upload checkpoints: memory per upload and how much a resume writes again.
/// ponytail: fixed; a setting if a flush every 32 MiB ever costs too much on some server.
const CHECKPOINT: usize = 32 << 20;

fn closed() -> Error {
    Error::new(abi::INTERNAL, "smb: closed")
}

impl Writer {
    fn up(&mut self) -> Result<&mut Box<dyn Upload>> {
        self.up.as_mut().ok_or_else(closed)
    }

    /// `first` failed lost: resume at the checkpoint, write the tail again, then `again`;
    /// up to `retries` times with backoff.
    fn recover(&mut self, first: Xfer<()>, again: fn(&mut dyn Upload) -> Xfer<()>) -> Result<()> {
        let mut res = first;
        let mut tries = 0;
        loop {
            match res {
                Ok(()) => return Ok(()),
                Err(f) if !f.lost || tries >= self.t.retries => return Err(f.err),
                Err(_) => {}
            }
            tries += 1;
            pause(self.t.backoff(tries), &self.cancel)?;
            let tail = std::mem::take(&mut self.tail);
            let up = self.up()?;
            res = up
                .resume()
                .and_then(|()| up.write(&tail))
                .and_then(|()| again(up.as_mut()));
            self.tail = tail;
        }
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        self.written += data.len() as u64;
        if !self.resume {
            return self.up()?.write(data).map_err(|f| f.err);
        }
        self.tail.extend_from_slice(data);
        let first = self.up()?.write(data);
        // After a resume the tail (with `data`) is already written again.
        self.recover(first, |_| Ok(()))?;
        if self.tail.len() >= CHECKPOINT {
            self.checkpoint()?;
        }
        Ok(())
    }

    fn checkpoint(&mut self) -> Result<()> {
        let first = self.up()?.checkpoint();
        self.recover(first, |u| u.checkpoint())?;
        self.tail.clear();
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        // One FLUSH: a finish lost with the connection resumes, writes the tail again and
        // finishes again (the same bytes at the same offsets).
        let first = self.up()?.finish();
        match self.resume {
            false => first.map_err(|f| f.err)?,
            true => self.recover(first, |u| u.finish())?,
        }
        self.commit()?;
        self.tmp.clear(); // committed: nothing to clean up
        Ok(())
    }

    /// Rename the temp to `dest`. A rename lost with the connection waits, checks whether it
    /// happened after all (temp gone, `dest` the written size; the stat also revives the
    /// session), else renames again. A stat failing with IO meanwhile (still away) is one more
    /// try.
    fn commit(&self) -> Result<()> {
        let mut tries = 0;
        let mut landed = false;
        loop {
            match self.try_commit(landed) {
                Ok(()) => return Ok(()),
                Err(f) if !f.lost || tries >= self.t.retries => return Err(f.err),
                Err(_) => {}
            }
            tries += 1;
            pause(self.t.backoff(tries), &self.cancel)?;
            landed = true;
        }
    }

    /// One rename; `check` = a rename before was lost: it may have happened.
    fn try_commit(&self, check: bool) -> Xfer<()> {
        let away = |err: Error| Fail {
            lost: check && err.status == abi::IO,
            err,
        };
        let (share, tmp, dest) = (&self.share, &self.tmp, &self.dest);
        if check && !self.fs.exists(share, tmp).map_err(away)? {
            let s = self.fs.sess()?.stat(share, dest).map_err(away)?;
            return match s.size == self.written {
                true => Ok(()),
                false => {
                    Err(Error::new(abi::IO, format!("smb: {share}/{tmp}: temp file gone")).into())
                }
            };
        }
        // RULES: check the target is absent right before every rename (not only at open).
        if !self.overwrite {
            self.fs.exists_err(share, dest).map_err(away)?;
        }
        // One SET_INFO: atomic, the old file stays until the new one is in place.
        self.fs.sess()?.rename(share, tmp, dest, self.overwrite)
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        drop(self.up.take()); // closes the handle
        if !self.tmp.is_empty()
            && let Ok(s) = self.fs.sess()
        {
            let _ = s.remove_file(&self.share, &self.tmp); // best effort
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Bookmarks;
    use crate::fake::{Fake, State};
    use commander_plugin_abi::Status;
    use std::sync::Mutex;

    fn no_marks() -> std::result::Result<Bookmarks, String> {
        Ok(Bookmarks::new())
    }

    fn marks() -> std::result::Result<Bookmarks, String> {
        config::parse_bookmarks(
            "[a]\nhost = \"h\"\nshare = \"pub\"\n[\"b:c\"]\nhost = \"h\"\n[srv]\nhost = \"h\"\n",
        )
    }

    fn broken_marks() -> std::result::Result<Bookmarks, String> {
        Err("smb.toml: broken".into())
    }

    fn server(url: &str, marks: Marks) -> (Arc<Mutex<State>>, Arc<Smb>) {
        let f = Fake::default();
        f.st.lock().unwrap().add_share("pub");
        f.st.lock().unwrap().add_share("docs");
        let st = Arc::clone(&f.st);
        let dial = move |_: &Target| -> Result<Box<dyn Session>> { Ok(Box::new(f.clone())) };
        let mut fs = Smb::open_with(url, marks, &dial).unwrap();
        fs.tune = tuning;
        (st, Arc::new(fs))
    }

    /// Small chunks, 3 at once, 3 retries, no waiting.
    fn tuning() -> Tuning {
        Tuning {
            parallel: 3,
            chunk: 1000,
            retries: 3,
            pause: std::time::Duration::ZERO,
            ..Tuning::default()
        }
    }

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8).collect()
    }

    fn read_all(fs: &Smb, p: &str, off: u64) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        fs.reader(p, off)?
            .read_to_end(&mut v)
            .map_err(|e| Error::new(abi::IO, e.to_string()))?;
        Ok(v)
    }

    fn names(fs: &Smb, dir: &str) -> Vec<(String, u32)> {
        let mut v: Vec<_> = fs
            .list(dir)
            .unwrap()
            .all()
            .unwrap()
            .into_iter()
            .map(|i| (i.name, i.kind))
            .collect();
        v.sort();
        v
    }

    fn put(fs: &Arc<Smb>, p: &str, data: &[u8], overwrite: bool) -> Result<()> {
        let mut w = fs.writer(p, overwrite)?;
        w.write(data)?;
        w.finish()
    }

    fn read(fs: &Smb, p: &str, off: u64) -> String {
        let mut s = String::new();
        fs.reader(p, off).unwrap().read_to_string(&mut s).unwrap();
        s
    }

    fn st(r: Result<impl Sized>) -> Status {
        r.err().map_or(abi::OK, |e| e.status)
    }

    fn files(s: &Arc<Mutex<State>>) -> Vec<String> {
        s.lock().unwrap().paths()
    }

    /// A copy job runs many files at once (plugin.toml `parallel_files`): uploads and chunked
    /// parallel reads of different files on one mount, all at the same time.
    #[test]
    fn parallel_files_on_one_mount() {
        const N: usize = 16;
        let (st, fs) = server("smb://a", marks);
        let go = std::sync::Barrier::new(N);
        std::thread::scope(|s| {
            for i in 0..N {
                let (fs, go) = (&fs, &go);
                s.spawn(move || {
                    let (p, d) = (format!("f{i}"), data(2500 + i));
                    go.wait();
                    put(fs, &p, &d, false).unwrap();
                    assert_eq!(read_all(fs, &p, 0).unwrap(), d);
                });
            }
        });
        assert_eq!(files(&st).len(), N);
    }

    #[test]
    fn bookmark_top() {
        let fs = Smb::open_with("smb://", marks, &|_| unreachable!()).unwrap();
        let want = [("a".into(), abi::KIND_DIR), ("srv".into(), abi::KIND_DIR)];
        assert_eq!(names(&fs, ""), want, "b:c is no valid name");
        assert_eq!(fs.stat("").unwrap().kind, abi::KIND_DIR);
        assert_eq!(fs.stat("a").unwrap().kind, abi::KIND_DIR);
        assert_eq!(st(fs.stat("zz")), abi::NOT_FOUND);
        assert_eq!(st(fs.list("a")), abi::UNSUPPORTED);
        assert_eq!(st(fs.remove_file("x")), abi::UNSUPPORTED);
        assert_eq!(st(fs.reader("x", 0)), abi::UNSUPPORTED);
        assert_eq!(st(Arc::new(fs).writer("x", true)), abi::UNSUPPORTED);
        let bad = Smb::open_with("smb://", broken_marks, &|_| unreachable!()).unwrap();
        assert_eq!(st(bad.list("")), abi::IO);
        assert_eq!(st(bad.stat("a")), abi::IO);
        let refuse = |_: &Target| -> Result<Box<dyn Session>> { unreachable!() };
        assert_eq!(
            st(Smb::open_with("ftp://h", no_marks, &refuse)),
            abi::INVALID
        );
        assert_eq!(
            st(Smb::open_with("smb://u:pw@h", no_marks, &refuse)),
            abi::INVALID,
            "no URL passwords"
        );
        let down = |_: &Target| -> Result<Box<dyn Session>> { Err(Error::new(abi::IO, "down")) };
        assert_eq!(st(Smb::open_with("smb://h", no_marks, &down)), abi::IO);
    }

    #[test]
    fn prompt_secret_reaches_the_dial_only() {
        let seen = Mutex::new(None);
        let dial = |t: &Target| -> Result<Box<dyn Session>> {
            *seen.lock().unwrap() = Some(t.clone());
            Ok(Box::new(Fake::default()))
        };
        Smb::open_with("smb://me@h\nsesame", no_marks, &dial).unwrap();
        let t = seen.lock().unwrap().take().unwrap();
        assert!(t.pass.as_ref().map(|p| p.as_str()) == Some("sesame"));
        assert_eq!((t.host.as_str(), t.user.as_str()), ("h", "me"));
        Smb::open_with("smb://srv", marks, &dial).unwrap();
        let t = seen.lock().unwrap().take().unwrap();
        assert!(t.pass.is_none());
    }

    #[test]
    fn server_root_lists_shares() {
        let (_st, fs) = server("smb://h", no_marks);
        let want = [
            ("docs".into(), abi::KIND_DIR),
            ("pub".into(), abi::KIND_DIR),
        ];
        assert_eq!(names(&fs, ""), want);
        assert_eq!(fs.stat("").unwrap().kind, abi::KIND_DIR);
        assert_eq!(fs.stat("pub").unwrap().kind, abi::KIND_DIR);
        assert_eq!(st(fs.stat("nope")), abi::NOT_FOUND);
        assert_eq!(st(fs.list("nope")), abi::NOT_FOUND);
        for r in [fs.mkdir("x"), fs.remove_dir("pub"), fs.remove_file("pub")] {
            assert_eq!(st(r), abi::UNSUPPORTED, "shares are not created or deleted");
        }
        assert_eq!(st(fs.reader("pub", 0)), abi::UNSUPPORTED);
        assert_eq!(st(fs.rename("pub", "pub2")), abi::UNSUPPORTED);
        put(&fs, "pub/a", b"x", false).unwrap();
        assert_eq!(
            st(fs.rename("pub/a", "docs/a")),
            abi::UNSUPPORTED,
            "across shares"
        );
        assert_eq!(names(&fs, "pub"), [("a".into(), abi::KIND_FILE)]);
    }

    #[test]
    fn roundtrip() {
        let (s, fs) = server("smb://h", no_marks);
        fs.mkdir("pub/d").unwrap();
        assert_eq!(st(fs.mkdir("pub/d")), abi::EXISTS);
        assert_eq!(st(fs.mkdir("pub/nope/x")), abi::NOT_FOUND);
        put(&fs, "pub/d/a b.txt", b"hello world", false).unwrap();
        s.lock().unwrap().put("pub", "d/bad:name", b"");
        assert_eq!(
            names(&fs, "pub/d"),
            [("a b.txt".into(), abi::KIND_FILE)],
            "host-unsafe names skipped"
        );
        let i = fs.stat("pub/d/a b.txt").unwrap();
        assert_eq!((i.kind, i.size), (abi::KIND_FILE, 11));
        assert_eq!(read(&fs, "pub/d/a b.txt", 0), "hello world");
        assert_eq!(read(&fs, "pub/d/a b.txt", 6), "world");
        assert_eq!(st(fs.reader("pub/d/zz", 0)), abi::NOT_FOUND);
        assert_eq!(st(put(&fs, "pub/d/a b.txt", b"x", false)), abi::EXISTS);
        put(&fs, "pub/d/a b.txt", b"new", true).unwrap();
        assert_eq!(read(&fs, "pub/d/a b.txt", 0), "new");
        let mut w = fs.writer("pub/d/gone", false).unwrap();
        w.write(b"partial").unwrap();
        drop(w); // abort
        assert_eq!(
            files(&s).len(),
            3,
            "aborted upload left nothing: {:?}",
            files(&s)
        );
        assert_eq!(st(fs.remove_dir("pub/d")), abi::NOT_EMPTY);
        put(&fs, "pub/c.txt", b"", false).unwrap();
        assert_eq!(st(fs.rename("pub/c.txt", "pub/d/a b.txt")), abi::EXISTS);
        fs.rename("pub/d/a b.txt", "pub/moved").unwrap();
        assert_eq!(st(fs.stat("pub/d/a b.txt")), abi::NOT_FOUND);
        assert_eq!(st(fs.rename("pub/zz", "pub/yy")), abi::NOT_FOUND);
        fs.remove_file("pub/moved").unwrap();
        s.lock()
            .unwrap()
            .shares
            .get_mut("pub")
            .unwrap()
            .remove("d/bad:name");
        fs.remove_dir("pub/d").unwrap();
        assert_eq!(st(fs.list("pub/d")), abi::NOT_FOUND);
    }

    #[test]
    fn bookmark_share_is_the_root() {
        let (s, fs) = server("smb://a", marks);
        put(&fs, "f", b"abc", false).unwrap();
        assert_eq!(names(&fs, ""), [("f".into(), abi::KIND_FILE)]);
        assert_eq!(fs.stat("").unwrap().kind, abi::KIND_DIR);
        assert!(s.lock().unwrap().paths().contains(&"pub/f".to_string()));
        assert_eq!(st(fs.mkdir("")), abi::UNSUPPORTED);
    }

    #[test]
    fn failed_replace_keeps_the_old_file() {
        let (s, fs) = server("smb://h", no_marks);
        put(&fs, "pub/a", b"old", false).unwrap();
        s.lock().unwrap().rename_fail = true;
        assert_eq!(st(put(&fs, "pub/a", b"new", true)), abi::DENIED);
        assert_eq!(read(&fs, "pub/a", 0), "old");
        assert_eq!(files(&s), ["pub/a"], "temp deleted");
    }

    #[test]
    fn existing_temp_names_are_never_written() {
        let (s, fs) = server("smb://h", no_marks);
        s.lock().unwrap().squat = 2;
        put(&fs, "pub/a", b"new", false).unwrap();
        assert_eq!(read(&fs, "pub/a", 0), "new");
        let (s, fs) = server("smb://h", no_marks);
        s.lock().unwrap().squat = PART_TRIES;
        assert_eq!(st(fs.writer("pub/a", false)), abi::EXISTS, "gives up");
        s.lock().unwrap().squat = 0;
        s.lock().unwrap().create_fail = true;
        assert_eq!(st(fs.writer("pub/a", false)), abi::DENIED);
    }

    #[test]
    fn target_created_during_upload_is_not_replaced() {
        let (s, fs) = server("smb://h", no_marks);
        let mut w = fs.writer("pub/a", false).unwrap();
        w.write(b"mine").unwrap();
        s.lock().unwrap().put("pub", "a", b"theirs");
        assert_eq!(st(w.finish()), abi::EXISTS);
        assert_eq!(read(&fs, "pub/a", 0), "theirs");
        assert_eq!(files(&s), ["pub/a"], "temp deleted");
    }

    #[test]
    fn upload_into_a_missing_dir_fails() {
        let (_s, fs) = server("smb://h", no_marks);
        assert_eq!(st(fs.writer("pub/nope/a", true)), abi::NOT_FOUND);
    }

    #[test]
    fn stat_errors_other_than_absent_abort_the_upload() {
        let (s, fs) = server("smb://h", no_marks);
        s.lock().unwrap().stat_fail = true;
        assert_eq!(st(fs.writer("pub/a", false)), abi::IO);
        assert_eq!(st(fs.rename("pub/a", "pub/b")), abi::IO);
    }

    #[test]
    fn closed_writer() {
        let (_s, fs) = server("smb://h", no_marks);
        let mut w = fs.writer("pub/a", false).unwrap();
        w.up = None;
        assert_eq!(st(w.write(b"x")), abi::INTERNAL);
        assert_eq!(st(w.finish()), abi::INTERNAL);
    }

    #[test]
    fn case_only_rename_skips_the_clash_check() {
        let (s, fs) = server("smb://h", no_marks);
        put(&fs, "pub/readme.txt", b"x", false).unwrap();
        // A case-insensitive server would say README.txt exists (it is the file itself).
        s.lock().unwrap().stat_fail = true;
        fs.rename("pub/readme.txt", "pub/README.txt").unwrap();
        assert_eq!(files(&s), ["pub/README.txt"]);
    }

    #[test]
    fn nothing_showable_is_an_error_not_an_empty_folder() {
        let (s, fs) = server("smb://h", no_marks);
        s.lock().unwrap().add_share("odd");
        for n in ["a:1", "b:2", "c:3"] {
            s.lock().unwrap().put("odd", n, b"");
        }
        let e = fs.list("odd").unwrap().all().unwrap_err();
        assert_eq!(e.status, abi::UNSUPPORTED);
        assert!(
            e.msg.contains("3 entries") && e.msg.contains("a:1"),
            "{}",
            e.msg
        );
        // Mixed: the showable ones stay, no error.
        s.lock().unwrap().put("odd", "ok", b"");
        assert_eq!(fs.list("odd").unwrap().all().unwrap().len(), 1);
        // Truly empty folder stays empty.
        s.lock().unwrap().add_share("none");
        assert!(fs.list("none").unwrap().all().unwrap().is_empty());
        // Share list with no usable name.
        let f = Fake::default();
        f.st.lock().unwrap().add_share("a:b");
        let dial = move |_: &Target| -> Result<Box<dyn Session>> { Ok(Box::new(f.clone())) };
        let fs = Smb::open_with("smb://h", no_marks, &dial).unwrap();
        assert_eq!(st(fs.list("")), abi::UNSUPPORTED);
    }

    #[test]
    fn listings_come_in_batches_and_stop() {
        let (s, fs) = server("smb://h", no_marks);
        for n in ["a", "b", "c", "bad:x"] {
            s.lock().unwrap().put("pub", n, b"");
        }
        let mut l = fs.list("pub").unwrap();
        let first = l.next_batch(10, &|| false).unwrap();
        assert_eq!(first.len(), 2, "one server batch at a time");
        assert_eq!(
            l.next_batch(10, &|| false).unwrap().len(),
            1,
            "bad:x skipped"
        );
        assert!(l.next_batch(10, &|| false).unwrap().is_empty());
        let mut l = fs.list("pub").unwrap();
        assert_eq!(st(l.next_batch(10, &|| true)), abi::CANCELLED);
        let mut l = fs.list("pub").unwrap();
        l.max = 3;
        l.next_batch(10, &|| false).unwrap();
        let e = l.next_batch(10, &|| false).unwrap_err();
        assert!(e.msg.contains("more than 3 entries"), "{}", e.msg);
        assert!(l.next_batch(10, &|| false).unwrap().is_empty(), "stopped");
    }

    #[test]
    fn parallel_chunks_reassemble() {
        let (s, fs) = server("smb://h", no_marks);
        let src = data(10_500);
        s.lock().unwrap().put("pub", "f", &src);
        assert!(read_all(&fs, "pub/f", 0).unwrap() == src);
        let mut reads = std::mem::take(&mut s.lock().unwrap().reads);
        reads.sort_unstable();
        let want: Vec<(u64, u64)> = (0..11).map(|i| (i * 1000, 1000)).collect();
        assert_eq!(reads, want, "one ranged read per chunk, none past the end");
        assert!(
            read_all(&fs, "pub/f", 4321).unwrap() == src[4321..],
            "from an offset"
        );
        assert!(read_all(&fs, "pub/f", 99_999).unwrap().is_empty());
        // Exactly whole chunks: the end shows as one empty read after them.
        s.lock().unwrap().put("pub", "g", &src[..3000]);
        assert!(read_all(&fs, "pub/g", 0).unwrap() == src[..3000]);
    }

    #[test]
    fn dropped_connection_mid_download_resumes() {
        let (s, fs) = server("smb://h", no_marks);
        let src = data(10_500);
        s.lock().unwrap().put("pub", "f", &src);
        // Mid-file, in the middle of a parallel batch, and the server is away for two tries.
        s.lock().unwrap().cut = vec![4_500];
        s.lock().unwrap().down = 2;
        assert!(read_all(&fs, "pub/f", 0).unwrap() == src, "byte-identical");
        let st = s.lock().unwrap();
        assert_eq!(st.reopens, 3, "2 refused + 1 shared by the batch's workers");
        assert!(st.cut.is_empty());
    }

    #[test]
    fn download_retries_are_bounded_and_skip_final_errors() {
        let (s, fs) = server("smb://h", no_marks);
        s.lock().unwrap().put("pub", "f", &data(5000));
        s.lock().unwrap().cut = vec![10];
        s.lock().unwrap().down = 10;
        let e = read_all(&fs, "pub/f", 0).unwrap_err();
        assert!(e.msg.contains("fake: pub/f"), "{}", e.msg);
        assert_eq!(
            s.lock().unwrap().reopens,
            3,
            "retries = 3 (the first batch is one chunk)"
        );
        // Deleted while away: NOT_FOUND on the reopen ends it at once.
        let st = |s: &Arc<Mutex<State>>| s.lock().unwrap().reopens;
        let before = st(&s);
        s.lock().unwrap().put("pub", "f", &data(5000));
        let mut g = s.lock().unwrap();
        (g.cut, g.down, g.vanish) = (vec![10], 0, true);
        drop(g);
        assert!(read_all(&fs, "pub/f", 0).is_err());
        assert_eq!(st(&s) - before, 1, "no retry after not found");
        // Changed while away (other size): refused, not read on.
        let mut g = s.lock().unwrap();
        g.vanish = false;
        g.put("pub", "f", &data(5000));
        g.cut = vec![10];
        drop(g);
        let mut r = fs.reader("pub/f", 0).unwrap();
        s.lock().unwrap().put("pub", "f", &data(6000));
        assert!(r.read_to_end(&mut Vec::new()).is_err());
        // retries = 0: the first drop fails the read.
        let (s, mut fs) = server("smb://h", no_marks);
        Arc::get_mut(&mut fs).unwrap().tune = || Tuning {
            retries: 0,
            ..tuning()
        };
        s.lock().unwrap().put("pub", "f", &data(5000));
        s.lock().unwrap().cut = vec![10];
        assert!(read_all(&fs, "pub/f", 0).is_err());
        assert_eq!(s.lock().unwrap().reopens, 0);
    }

    /// Write `src` in 1 MiB pieces.
    fn upload(fs: &Arc<Smb>, p: &str, src: &[u8]) -> Result<()> {
        let mut w = fs.writer(p, false)?;
        src.chunks(1 << 20).try_for_each(|c| w.write(c))?;
        w.finish()
    }

    #[test]
    fn dropped_connection_mid_upload_resumes() {
        let src = data(CHECKPOINT + (5 << 20) + 7);
        // Before the first checkpoint, and after it (only the tail is written again).
        for cut in [3 << 20, CHECKPOINT + (2 << 20) + 5] {
            let (s, fs) = server("smb://h", no_marks);
            s.lock().unwrap().cut = vec![cut as u64];
            s.lock().unwrap().down = 1;
            upload(&fs, "pub/f", &src).unwrap();
            let mut st = s.lock().unwrap();
            assert!(
                st.file("pub", "f").unwrap() == &src,
                "byte-identical, cut {cut}"
            );
            assert_eq!(st.reopens, 2, "cut {cut}");
            assert_eq!(st.paths(), ["pub/f"], "temp renamed");
        }
    }

    #[test]
    fn upload_retries_are_bounded_and_skip_final_errors() {
        let src = data(3 << 20);
        let (s, fs) = server("smb://h", no_marks);
        s.lock().unwrap().cut = vec![100];
        s.lock().unwrap().down = 10;
        assert_eq!(st(upload(&fs, "pub/f", &src)), abi::IO);
        assert_eq!(s.lock().unwrap().reopens, 3, "retries = 3");
        assert!(files(&s).is_empty(), "temp deleted");
        // The temp vanished while away: NOT_FOUND on the resume ends it at once.
        let (s, fs) = server("smb://h", no_marks);
        s.lock().unwrap().cut = vec![100];
        s.lock().unwrap().vanish = true;
        assert_eq!(st(upload(&fs, "pub/f", &src)), abi::NOT_FOUND);
        assert_eq!(s.lock().unwrap().reopens, 1);
        // retries = 0: no buffering, the first drop fails the upload.
        let (s, mut fs) = server("smb://h", no_marks);
        Arc::get_mut(&mut fs).unwrap().tune = || Tuning {
            retries: 0,
            ..tuning()
        };
        s.lock().unwrap().cut = vec![100];
        assert_eq!(st(upload(&fs, "pub/f", &src)), abi::IO);
        assert_eq!(s.lock().unwrap().reopens, 0);
        assert!(files(&s).is_empty());
    }

    #[test]
    fn cancel_ends_a_retry_wait() {
        let (s, mut fs) = server("smb://h", no_marks);
        Arc::get_mut(&mut fs).unwrap().tune = || Tuning {
            pause: std::time::Duration::from_secs(50),
            ..tuning()
        };
        s.lock().unwrap().put("pub", "f", &data(5000));
        s.lock().unwrap().cut = vec![10];
        let mut r = fs.reader_job("pub/f", 0, Box::new(|| true)).unwrap();
        let t = std::time::Instant::now();
        let e = r.read_to_end(&mut Vec::new()).unwrap_err();
        assert!(e.to_string().contains("cancelled"), "{e}");
        assert!(t.elapsed().as_secs() < 5);
        s.lock().unwrap().cut = vec![10];
        let mut w = fs.writer_job("pub/g", false, Box::new(|| true)).unwrap();
        assert_eq!(st(w.write(&data(100))), abi::CANCELLED);
    }

    #[test]
    fn drops_at_every_upload_step_still_land_byte_identical() {
        let src = data(CHECKPOINT + (5 << 20) + 7);
        let mib = |n: usize| (CHECKPOINT + (n << 20)) as u64;
        let cases: [(&str, Vec<u64>, Vec<&'static str>, bool); 7] = [
            ("periodic checkpoint", vec![], vec!["checkpoint"], false),
            ("finish", vec![], vec!["finish"], false),
            ("rename", vec![], vec!["rename"], true),
            ("rename answer", vec![], vec!["renamed"], false),
            ("rename answer, overwrite", vec![], vec!["renamed"], true),
            (
                "again while the tail is written again",
                vec![mib(3), mib(1)],
                vec![],
                false,
            ),
            (
                "everywhere",
                vec![5 << 20],
                vec!["checkpoint", "finish", "renamed"],
                true,
            ),
        ];
        for (what, cut, drop_on, overwrite) in cases {
            let (s, fs) = server("smb://h", no_marks);
            if overwrite {
                s.lock().unwrap().put("pub", "f", b"old");
            }
            (s.lock().unwrap().cut, s.lock().unwrap().drop_on) = (cut, drop_on);
            let mut w = fs.writer("pub/f", overwrite).unwrap();
            src.chunks(1 << 20).try_for_each(|c| w.write(c)).unwrap();
            w.finish().unwrap();
            let mut g = s.lock().unwrap();
            assert!(
                g.file("pub", "f").unwrap() == &src,
                "{what}: byte-identical"
            );
            assert_eq!(g.paths(), ["pub/f"], "{what}: temp renamed");
            assert!(
                g.cut.is_empty() && g.drop_on.is_empty(),
                "{what}: every drop hit"
            );
        }
    }

    #[test]
    fn rename_check_survives_a_server_still_away() {
        // The rename landed, its answer was lost, and the next two stats fail: 3 tries do it.
        let src = data(3 << 20);
        let (s, fs) = server("smb://h", no_marks);
        let mut w = fs.writer("pub/f", true).unwrap(); // no exists check before the rename
        (s.lock().unwrap().drop_on, s.lock().unwrap().stat_down) = (vec!["renamed"], 2);
        w.write(&src).unwrap();
        w.finish().unwrap();
        let mut g = s.lock().unwrap();
        assert!(g.file("pub", "f").unwrap() == &src);
        assert_eq!((g.stat_down, g.paths()), (0, vec!["pub/f".to_string()]));
    }
}

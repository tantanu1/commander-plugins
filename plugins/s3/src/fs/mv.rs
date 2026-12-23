//! Move / rename inside one connection (B84), like `aws s3 mv --recursive`: server-side
//! copies, `parallel_files` ("Files at once", the same setting copy jobs use) at once, fed by
//! the listing as it goes; the copied sources leave meanwhile: S3 DeleteObjects (1000 keys a
//! request), GCS single DELETEs as many at once (its XML API has no multi-object delete). A
//! source is deleted only after its copy was confirmed. An object that fails stays at its
//! source and the move goes on with the others (like the aws cli); a cancel, a failed listing,
//! rejected credentials or an outage ([`BROKEN`] failures in a row) stop it. The error says what did not move. Objects over 5 GiB (CopyObject's limit) copy in parts on S3
//! (UploadPartCopy); GCS copies any size in one request.
use super::{Flavor, Obj, Store, lock, part_size};
use crate::client::{Error, Req, Result};
use crate::settings::MIB;
use crate::xml;
use commander_plugin_abi as abi;
use commander_plugin_abi::url::pct_encode;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, PoisonError, mpsc};
use std::thread::ScopedJoinHandle;
use std::time::Duration;

/// CopyObject's limit: bigger S3 objects copy in parts.
const COPY_MAX: u64 = 5 << 30;
/// Keys per DeleteObjects request (the S3 maximum).
pub(super) const BATCH: usize = 1000;
/// Listed objects queued ahead of the copiers / copied ones ahead of the deleter.
const AHEAD: usize = 2 * BATCH;
/// How often the calling thread looks at the host's cancel flag while workers run.
pub(super) const POLL: Duration = Duration::from_millis(20);
/// Keys named in a partial-move error (the rest counted).
const NAMED: usize = 5;
/// Network / server failures in a row (no copy succeeding between) that end a folder move.
const BROKEN: usize = 20;

/// `f(item, stop)` for every item, `n` at once on scoped threads. The calling thread polls
/// `cancelled` (the host's flag: not `Sync`) and then sets `stop`; items not started once
/// `stop` is set get `None` (`f` sets it itself to end early, e.g. on an error).
pub(super) fn par_each<T: Sync, R: Send>(
    items: &[T],
    n: usize,
    stop: &AtomicBool,
    cancelled: &dyn Fn() -> bool,
    f: impl Fn(&T, &AtomicBool) -> Result<R> + Sync,
) -> Vec<Option<Result<R>>> {
    let next = AtomicUsize::new(0);
    let out: Vec<Mutex<Option<Result<R>>>> = items.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        let work = || {
            while !stop.load(Relaxed) {
                let i = next.fetch_add(1, Relaxed);
                let Some(it) = items.get(i) else { break };
                let r = f(it, stop);
                *lock(&out[i]) = Some(r);
            }
        };
        let hs: Vec<_> = (0..n.clamp(1, items.len().max(1)))
            .map(|_| s.spawn(work))
            .collect();
        poll_until_done(&hs, stop, cancelled, || ());
    });
    let done = |m: Mutex<_>| m.into_inner().unwrap_or_else(PoisonError::into_inner);
    out.into_iter().map(done).collect()
}

/// Part copies in flight across every object of one move: big objects copied at once
/// share `max(parallel_files, upload_parallel)` UploadPartCopy requests, never their product.
pub(super) struct Slots {
    free: Mutex<usize>,
    cv: Condvar,
}

/// One taken slot, given back on drop.
struct Slot<'a>(&'a Slots);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *lock(&self.0.free) += 1;
        self.0.cv.notify_one();
    }
}

impl Slots {
    pub(super) fn new(n: usize) -> Self {
        Self {
            free: Mutex::new(n.max(1)),
            cv: Condvar::new(),
        }
    }

    /// Waits for a slot; `None` once `stop` is set.
    fn take(&self, stop: &AtomicBool) -> Option<Slot<'_>> {
        let mut free = lock(&self.free);
        while *free == 0 {
            if stop.load(Relaxed) {
                return None;
            }
            free = (self.cv.wait_timeout(free, POLL))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        *free -= 1;
        Some(Slot(self))
    }
}

/// Headers of a HEAD answer a multipart copy sets on the new object (CopyObject keeps them
/// by itself): content headers, user metadata, storage class, website redirect, encryption
/// (SSE-S3 / SSE-KMS key + bucket key). Tags: [`Store::tagging`].
fn kept_headers(h: &ureq::http::HeaderMap) -> Vec<(String, String)> {
    const PLAIN: [&str; 11] = [
        "content-type",
        "cache-control",
        "content-disposition",
        "content-encoding",
        "content-language",
        "expires",
        "x-amz-storage-class",
        "x-amz-website-redirect-location",
        // encryption: SSE-S3 / SSE-KMS with the same key and bucket-key setting
        "x-amz-server-side-encryption",
        "x-amz-server-side-encryption-aws-kms-key-id",
        "x-amz-server-side-encryption-bucket-key-enabled",
    ];
    h.iter()
        .filter(|(k, _)| PLAIN.contains(&k.as_str()) || k.as_str().starts_with("x-amz-meta-"))
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect()
}

pub(super) fn cancel_error() -> Error {
    Error::new(abi::CANCELLED, "cancelled")
}

/// This server has no DeleteObjects (501, 405, or 400 NotImplemented).
fn no_multi_delete(e: &Error) -> bool {
    matches!(e.http, 501 | 405) || (e.http == 400 && e.msg.contains("NotImplemented"))
}

/// Failures of one move: all counted, the first [`NAMED`] kept (constant memory).
#[derive(Default)]
struct Failed {
    first: Vec<(String, Error)>,
    count: usize,
}

impl Failed {
    fn add(&mut self, key: String, e: Error) {
        self.count += 1;
        if self.first.len() < NAMED {
            self.first.push((key, e));
        }
    }
}

/// Every further object would fail the same way: the move stops and asks for a login.
fn is_auth(e: &Error) -> bool {
    matches!(e.status, abi::AUTH | abi::AUTH_EXPIRED)
}

/// The connection or the server failed, not this object (a refused request is not one).
fn is_outage(e: &Error) -> bool {
    e.status == abi::IO
        && (!(400..500).contains(&e.http)
            || matches!(e.http, 408 | 429)
            || e.msg.contains("RequestTimeout"))
}

/// Up to [`NAMED`] `key: why` lines of `list`, the rest of `total` counted.
pub(super) fn named(list: &[(String, Error)], total: usize) -> String {
    let mut s: String = (list.iter().take(NAMED))
        .map(|(k, e)| format!("\n  {k}: {}", e.msg))
        .collect();
    if total > NAMED {
        s += &format!("\n  (+{} more)", total - NAMED);
    }
    s
}

impl Store {
    /// `x-amz-copy-source` of `fb/fk`.
    fn copy_source(fb: &str, fk: &str) -> String {
        format!("/{fb}/{}", pct_encode(fk, true))
    }

    /// Server-side copy of `size` bytes (CopyObject, up to 5 GiB). Confirmed by its
    /// `<CopyObjectResult>` with an ETag; any other 200 (empty, a proxy's page) only when a HEAD
    /// finds the target with `size` bytes. A 200 carrying `<Error>` fails.
    pub(super) fn copy(
        &self,
        (fb, fk, size): (&str, &str, u64),
        (tb, tk): (&str, &str),
        stop: &AtomicBool,
    ) -> Result<()> {
        let r = Req::new("PUT", Some(tb), tk)
            .h("x-amz-copy-source", Self::copy_source(fb, fk))
            .stop(stop);
        if xml::copy_result(&self.c.send_text(&r)?) {
            return Ok(());
        }
        self.landed((tb, tk), size, "CopyObject answered without a result")
    }

    /// The source's tags as an `x-amz-tagging` value (GetObjectTagging), when its HEAD counts
    /// any. Fails closed: tags that cannot be read fail the copy (the source stays).
    fn tagging(
        &self,
        (fb, fk): (&str, &str),
        head: &ureq::http::HeaderMap,
        stop: &AtomicBool,
    ) -> Result<Option<String>> {
        let count = (head.get("x-amz-tagging-count"))
            .and_then(|v| v.to_str().ok()?.parse::<u32>().ok())
            .unwrap_or(0);
        if count == 0 {
            return Ok(None);
        }
        let r = Req::new("GET", Some(fb), fk).q("tagging", "").stop(stop);
        let tags = xml::tags(&self.c.send_text(&r)?).map_err(|m| Error::new(abi::IO, m))?;
        let enc = |s: &str| pct_encode(s, false);
        let pairs: Vec<String> = (tags.iter())
            .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
            .collect();
        Ok(Some(pairs.join("&")))
    }

    /// `tb/tk` exists with `size` bytes (a copy / upload is confirmed), else an IO error.
    fn landed(&self, (tb, tk): (&str, &str), size: u64, why: &str) -> Result<()> {
        match self.head(tb, tk)? {
            Some(o) if o.size == size => Ok(()),
            got => {
                let scheme = self.c.flavor().scheme();
                let got = got.map_or("no object".into(), |o| format!("{} bytes", o.size));
                let msg = format!("{scheme}: {tb}/{tk}: {why}; expected {size} bytes, found {got}");
                Err(Error::new(abi::IO, msg))
            }
        }
    }

    /// One object of `o` (its listed size) to `tb/tk`: a `dir/` marker is written (some
    /// servers - SeaweedFS - can't copy one), an S3 object over 5 GiB copies in parts (taking
    /// `slots`).
    fn copy_obj(
        &self,
        fb: &str,
        o: &Obj,
        (tb, tk): (&str, &str),
        (stop, slots): (&AtomicBool, &Slots),
    ) -> Result<()> {
        if o.key.ends_with('/') && o.size == 0 {
            let r = Req::new("PUT", Some(tb), tk).stop(stop);
            return self.c.send(&r).map(drop);
        }
        match self.c.flavor() == Flavor::S3 && o.size > COPY_MAX {
            true => self.copy_parts((fb, &o.key), o.size, (tb, tk), (stop, slots)),
            false => self.copy((fb, &o.key, o.size), (tb, tk), stop),
        }
    }

    /// Multipart copy like the aws cli: HEAD the source once (its ETag pins every part with
    /// `x-amz-copy-source-if-match`; its content headers, metadata and storage class go on the
    /// new upload), UploadPartCopy ranges `upload_parallel` at once within `slots`; aborted
    /// unless every part landed; done only when a HEAD finds the target with `size` bytes.
    fn copy_parts(
        &self,
        (fb, fk): (&str, &str),
        size: u64,
        (tb, tk): (&str, &str),
        (stop, slots): (&AtomicBool, &Slots),
    ) -> Result<()> {
        let t = self.tuning();
        let part = part_size(size, t.up_part.max(64 * MIB));
        let head = self.c.send(&Req::new("HEAD", Some(fb), fk).stop(stop))?;
        let etag = (head.headers().get("etag"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| Error::new(abi::IO, format!("s3: {fb}/{fk}: HEAD without ETag")))?;
        let mut start = Req::new("POST", Some(tb), tk).q("uploads", "").no_retry();
        for (k, v) in kept_headers(head.headers()) {
            start = start.h(k, v);
        }
        if let Some(tags) = self.tagging((fb, fk), head.headers(), stop)? {
            start = start.h("x-amz-tagging", tags);
        }
        let id = xml::upload_id(&self.c.send_text(&start.stop(stop))?)
            .map_err(|m| Error::new(abi::IO, m))?;
        let src = Self::copy_source(fb, fk);
        let parts: Vec<(u64, u64)> = (0..size.div_ceil(part))
            .map(|i| (i * part, ((i + 1) * part).min(size) - 1))
            .collect();
        let inner = AtomicBool::new(false);
        let res = par_each(
            &parts,
            t.up_parallel,
            &inner,
            &|| stop.load(Relaxed),
            |&(a, z), s| {
                let Some(_slot) = slots.take(s) else {
                    return Err(cancel_error());
                };
                let n = a / part + 1;
                let r = Req::new("PUT", Some(tb), tk)
                    .q("partNumber", n.to_string())
                    .q("uploadId", id.as_str())
                    .h("x-amz-copy-source", src.as_str())
                    .h("x-amz-copy-source-if-match", etag.as_str())
                    .h("x-amz-copy-source-range", format!("bytes={a}-{z}"))
                    .stop(s);
                let etag = (self.c.send_text(&r))
                    .and_then(|x| xml::copy_part_etag(&x).map_err(|m| Error::new(abi::IO, m)))
                    .map(|etag| xml::Part { etag, crc32: None });
                if etag.is_err() {
                    s.store(true, Relaxed);
                }
                etag
            },
        );
        // A part's own error wins over the cancels it caused.
        let failed = res.iter().find_map(|r| match r {
            Some(Err(e)) if e.status != abi::CANCELLED => Some(e.clone()),
            _ => None,
        });
        let etags: Option<Result<Vec<xml::Part>>> = res.into_iter().collect();
        let etags = match failed {
            Some(e) => Err(e),
            None => etags.unwrap_or_else(|| Err(cancel_error())),
        };
        let done = etags.and_then(|etags| {
            let body = xml::complete_body(&etags);
            let r = Req::new("POST", Some(tb), tk)
                .q("uploadId", id.as_str())
                .body(body.as_bytes());
            match self.c.send_text(&r) {
                // a retried Complete whose first answer was lost (NoSuchUpload): ours only
                // with the multipart ETag of exactly these parts
                Err(e) if e.status == abi::NOT_FOUND => {
                    let e = Error {
                        status: abi::IO,
                        ..e
                    };
                    self.proven((tb, tk), size, &etags, &e)?;
                }
                r => drop(r?),
            }
            self.landed((tb, tk), size, "multipart copy completed")
        });
        if done.is_err() {
            let _ = self
                .c
                .send(&Req::new("DELETE", Some(tb), tk).q("uploadId", id.as_str()));
        }
        done
    }

    /// Deletes `keys` of `b`: (how many went, the ones that failed with why). S3:
    /// DeleteObjects (one request; a server without it - 501, 405 or 400 NotImplemented - gets
    /// single DELETEs); GCS: single DELETEs, `n` at once, none started once `stop` is set (a
    /// move passes a flag never set: every copied source must go).
    pub(super) fn delete_keys(
        &self,
        b: &str,
        keys: &[&str],
        n: usize,
        stop: &AtomicBool,
    ) -> (usize, Vec<(String, Error)>) {
        if keys.is_empty() {
            return (0, Vec::new());
        }
        if self.c.flavor() == Flavor::S3 {
            match self.delete_objects(b, keys) {
                Err(e) if no_multi_delete(&e) => {}
                Err(e) => {
                    return (
                        0,
                        (keys.iter())
                            .map(|k| ((*k).to_owned(), e.clone()))
                            .collect(),
                    );
                }
                Ok(failed) => return (keys.len() - failed.len(), failed),
            }
        }
        let res = par_each(keys, n, stop, &|| false, |k, _| self.delete(b, k));
        let gone = res.iter().filter(|r| matches!(r, Some(Ok(())))).count();
        let failed = (keys.iter().zip(res))
            .filter_map(|(k, r)| Some(((*k).to_owned(), r?.err()?)))
            .collect();
        (gone, failed)
    }

    /// One object `fb/fk` (`size` from its HEAD) to `tb/tk`: [`Self::copy_one`], then delete.
    pub(super) fn move_obj(
        &self,
        (fb, fk, size): (&str, &str, u64),
        (tb, tk): (&str, &str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        self.copy_one((fb, fk, size), (tb, tk), cancelled)?;
        self.delete(fb, fk)?;
        self.keep_parent(fb, fk);
        Ok(())
    }

    /// Server-side copy of one object (any size) on a thread of its own, so `cancelled`
    /// (polled here) stops a multipart one.
    fn copy_one(
        &self,
        (fb, fk, size): (&str, &str, u64),
        (tb, tk): (&str, &str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let o = Obj {
            key: fk.to_owned(),
            size,
            mtime: None,
        };
        let slots = Slots::new(self.tuning().up_parallel);
        let stop = AtomicBool::new(false);
        let mut r = par_each(&[o], 1, &stop, cancelled, |o, s| {
            self.copy_obj(fb, o, (tb, tk), (s, &slots))
        });
        r.pop().flatten().unwrap_or_else(|| Err(cancel_error()))
    }

    /// F5 inside one connection (glue `copy`): file `fb/fk` to a free `tb/tk` server-side,
    /// like `aws s3 cp s3://.. s3://..` (no bytes through this machine; > 5 GiB in parts).
    /// Never replaces (EXISTS); the target's parent must exist.
    pub(super) fn copy_file(
        &self,
        (fb, fk): (&str, &str),
        (tb, tk): (&str, &str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let scheme = self.c.flavor().scheme();
        if self.kind(tb, tk)?.is_some() {
            let msg = format!("{scheme}: {tb}/{tk}: already exists");
            return Err(Error::new(abi::EXISTS, msg));
        }
        if !self.parent_exists(tb, tk)? {
            let msg = format!("{scheme}: {tb}/{tk}: parent dir missing");
            return Err(Error::new(abi::NOT_FOUND, msg));
        }
        let Some(src) = self.head(fb, fk)? else {
            return Err(self.missing(fb, fk, false));
        };
        self.copy_one((fb, fk, src.size), (tb, tk), cancelled)
    }

    /// DeleteObjects (quiet, Content-MD5 as S3 requires): the per-key errors of its 200.
    fn delete_objects(&self, b: &str, keys: &[&str]) -> Result<Vec<(String, Error)>> {
        let body = xml::delete_body(keys.iter().copied());
        let r = Req::new("POST", Some(b), "")
            .q("delete", "")
            .checked_body(body.as_bytes());
        let text = self.c.send_text(&r)?;
        let failed = xml::delete_errors(&text).map_err(|m| Error::new(abi::IO, m))?;
        let scheme = self.c.flavor().scheme();
        Ok(failed
            .into_iter()
            .map(|(k, why)| {
                let e = Error::new(abi::IO, format!("{scheme}: DELETE {b}/{k}: {why}"));
                (k, e)
            })
            .collect())
    }

    /// Every key under `pre` (`fk/`) of `fb` to the same place under `tb/tk/`, streamed like
    /// `aws s3 mv --recursive`: a lister feeds the listing pages into a bounded queue
    /// ([`AHEAD`] objects: constant memory for any count, copying starts after the first
    /// page), `parallel_files` workers copy from it, and a deleter removes the copied sources
    /// [`BATCH`] at a time while the copies go on. A source leaves only after its copy was
    /// confirmed. An object whose copy or delete fails keeps its source and the rest go on; a
    /// cancel, a listing failure, rejected credentials or [`BROKEN`] outage failures in a row
    /// stop new copies. The copies done so far still lose their sources.
    /// `progress(bytes copied, bytes listed so far)` from the calling thread while it runs.
    pub(super) fn move_dir(
        &self,
        (fb, pre): (&str, &str),
        (tb, tk): (&str, &str),
        (cancelled, progress): (&dyn Fn() -> bool, &dyn Fn(u64, u64)),
    ) -> Result<()> {
        let t = self.tuning();
        let files = t.files;
        let slots = &Slots::new(files.max(t.up_parallel));
        let stop = &AtomicBool::new(false);
        let (listed, moved) = (&AtomicUsize::new(0), &AtomicUsize::new(0));
        let (bytes_listed, bytes_copied) = (&AtomicU64::new(0), &AtomicU64::new(0));
        let listing: &Mutex<Listed> = &Mutex::default();
        let kept = &Mutex::new(Failed::default());
        let stuck = &Mutex::new(Failed::default());
        let auth: &Mutex<Option<Error>> = &Mutex::new(None);
        // the outage failures since the last copy that worked: how many, the first of them
        let streak: &Mutex<(usize, Option<Error>)> = &Mutex::default();
        let broken: &Mutex<Option<Error>> = &Mutex::new(None);
        // an auth failure ends the move; its own text (with the login command) is reported
        let check_auth = &|e: &Error| {
            if is_auth(e) {
                lock(auth).get_or_insert_with(|| e.clone());
                stop.store(true, Relaxed);
            }
        };
        let (tx, rx) = mpsc::sync_channel::<Obj>(AHEAD);
        let rx = &Mutex::new(rx);
        let (done_tx, done_rx) = mpsc::sync_channel::<String>(AHEAD);
        std::thread::scope(|s| {
            let mut hs = vec![s.spawn(move || {
                let end = self.stream_listing(fb, pre, stop, |o| {
                    listed.fetch_add(1, Relaxed);
                    bytes_listed.fetch_add(o.size, Relaxed);
                    push(&tx, o, stop)
                });
                if let Listed::Failed(e) = &end {
                    check_auth(e);
                }
                *lock(listing) = end;
            })];
            for _ in 0..files {
                let done = done_tx.clone();
                hs.push(s.spawn(move || {
                    while !stop.load(Relaxed) {
                        let Ok(o) = lock(rx).recv() else { break };
                        let dst = format!("{tk}/{}", &o.key[pre.len()..]);
                        match self.copy_obj(fb, &o, (tb, &dst), (stop, slots)) {
                            Ok(()) => {
                                *lock(streak) = Default::default();
                                bytes_copied.fetch_add(o.size, Relaxed);
                                let _ = done.send(o.key);
                            }
                            // cut short by the stop, not a failure of this object
                            Err(e) if e.status == abi::CANCELLED && stop.load(Relaxed) => {}
                            Err(e) => {
                                check_auth(&e);
                                if is_outage(&e) {
                                    let mut s = lock(streak);
                                    s.0 += 1;
                                    let first = s.1.get_or_insert_with(|| e.clone()).clone();
                                    if s.0 == BROKEN {
                                        lock(broken).get_or_insert(first);
                                        stop.store(true, Relaxed);
                                    }
                                }
                                lock(kept).add(o.key, e);
                            }
                        }
                    }
                }));
            }
            drop(done_tx);
            hs.push(s.spawn(move || {
                // never stopped: every confirmed copy loses its source
                let mut batch = Vec::with_capacity(BATCH);
                let flush = |batch: &mut Vec<String>| {
                    let keys: Vec<&str> = batch.iter().map(String::as_str).collect();
                    let never = AtomicBool::new(false);
                    let (gone, failed) = self.delete_keys(fb, &keys, files, &never);
                    moved.fetch_add(gone, Relaxed);
                    for (k, e) in failed {
                        check_auth(&e);
                        lock(stuck).add(k, e);
                    }
                    batch.clear();
                };
                for k in done_rx {
                    batch.push(k);
                    if batch.len() == BATCH {
                        flush(&mut batch);
                    }
                }
                if !batch.is_empty() {
                    flush(&mut batch);
                }
            }));
            poll_until_done(&hs, stop, cancelled, || {
                progress(bytes_copied.load(Relaxed), bytes_listed.load(Relaxed))
            });
        });
        progress(bytes_copied.load(Relaxed), bytes_listed.load(Relaxed));
        lock(&self.dirs).clear(); // a moved dir is gone from its old path
        self.keep_parent(fb, pre.trim_end_matches('/'));
        let (moved, listed) = (moved.load(Relaxed), listed.load(Relaxed));
        let (kept, stuck) = (take(kept), take(stuck));
        let (all_listed, list_err, outside) = take(listing).split();
        let failures = kept.count + stuck.count;
        if all_listed && moved == listed && failures == 0 {
            return Ok(());
        }
        let scheme = self.c.flavor().scheme();
        let of = match all_listed {
            true => format!(" of {listed}"),
            false => String::new(),
        };
        let mut summary =
            format!("{scheme}: moved {moved}{of} objects from {fb}/{pre} to {tb}/{tk}/");
        if failures > 0 {
            summary += &format!(", {failures} failed");
        }
        summary += "; the rest are still at the source";
        if let Some(e) = take(auth) {
            // the host reads line 1 as the message, then `login=` etc.: keep those lines
            let (why, rest) = e.msg.split_once('\n').unwrap_or((&e.msg, ""));
            let msg = format!("{why} [{summary}]\n{rest}");
            return Err(Error::new(e.status, msg));
        }
        let mut msg = summary;
        let broken = take(broken);
        if let Some(e) = &broken {
            msg += &format!("\nstopped after {BROKEN} failures in a row: {}", e.msg);
        }
        if let Some(e) = &list_err {
            msg += &format!("\nlisting failed: {}", e.msg);
        }
        if let Some(key) = &outside {
            msg += &format!("\n{}", outside_msg(key, pre));
        }
        if kept.count > 0 {
            msg += &format!("\nnot copied:{}", named(&kept.first, kept.count));
        }
        if stuck.count > 0 {
            msg += &format!(
                "\ncopied, but the source could not be deleted:{}",
                named(&stuck.first, stuck.count)
            );
        }
        let status = (broken.map(|e| e.status))
            .or(outside.map(|_| abi::IO))
            .or(kept
                .first
                .first()
                .or(stuck.first.first())
                .map(|(_, e)| e.status))
            .or(list_err.map(|e| e.status))
            .unwrap_or(abi::CANCELLED);
        // a partial move is a failure, never "the folder is missing"
        let status = match status {
            abi::NOT_FOUND => abi::IO,
            s => s,
        };
        Err(Error::new(status, msg))
    }
}

/// Hands `o` to the workers; `false` once `stop` is set (they no longer take any).
pub(super) fn push<T>(tx: &mpsc::SyncSender<T>, mut o: T, stop: &AtomicBool) -> bool {
    loop {
        match tx.try_send(o) {
            Ok(()) => return true,
            Err(mpsc::TrySendError::Full(back)) if !stop.load(Relaxed) => {
                o = back;
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(_) => return false,
        }
    }
}

pub(super) fn take<T: Default>(m: &Mutex<T>) -> T {
    std::mem::take(&mut *lock(m))
}

/// Waits on the calling thread until every one of `hs` ends: puts the host's cancel flag
/// (`cancelled`: not `Sync`) into `stop` and calls `progress` every [`POLL`].
pub(super) fn poll_until_done<T>(
    hs: &[ScopedJoinHandle<'_, T>],
    stop: &AtomicBool,
    cancelled: &dyn Fn() -> bool,
    progress: impl Fn(),
) {
    while !hs.iter().all(|h| h.is_finished()) {
        if cancelled() {
            stop.store(true, Relaxed);
        }
        progress();
        std::thread::sleep(POLL);
    }
}

/// How a [`Store::stream_listing`] ended.
#[derive(Default)]
pub(super) enum Listed {
    /// Every page was listed and every object handed on.
    All,
    /// `stop` was set, or the consumer took no more.
    #[default]
    Stopped,
    Failed(Error),
    /// The server listed this key, which is not under the prefix: nothing more handed on.
    Outside(String),
}

impl Listed {
    /// (all listed, the listing error, the key outside the prefix).
    pub(super) fn split(self) -> (bool, Option<Error>, Option<String>) {
        match self {
            Self::All => (true, None, None),
            Self::Stopped => (false, None, None),
            Self::Failed(e) => (false, Some(e), None),
            Self::Outside(k) => (false, None, Some(k)),
        }
    }
}

/// The error line for a listed `key` outside `pre`.
pub(super) fn outside_msg(key: &str, pre: &str) -> String {
    format!("the server listed {key:?}, which is not under {pre:?}: stopped")
}

impl Store {
    /// Every key of `b` under `pre`, page after page, each handed to `on_obj` (`false`: take
    /// no more). A failed page or a key outside `pre` (a server or proxy that ignored the
    /// prefix) sets `stop`; that key is never handed on, so a move or delete never touches
    /// anything outside the folder. Page requests (and their retries) give up once `stop` is set.
    pub(super) fn stream_listing(
        &self,
        b: &str,
        pre: &str,
        stop: &AtomicBool,
        mut on_obj: impl FnMut(Obj) -> bool,
    ) -> Listed {
        let mut token = None;
        while !stop.load(Relaxed) {
            let page = match self.page_until(b, pre, token.as_deref(), stop) {
                Ok(p) => p,
                Err(e) => {
                    stop.store(true, Relaxed);
                    return Listed::Failed(e);
                }
            };
            for o in page.files {
                if !o.key.starts_with(pre) {
                    stop.store(true, Relaxed);
                    return Listed::Outside(o.key);
                }
                if !on_obj(o) {
                    return Listed::Stopped;
                }
            }
            token = page.next;
            if token.is_none() {
                return Listed::All;
            }
        }
        Listed::Stopped
    }
}

#[cfg(test)]
mod tests;

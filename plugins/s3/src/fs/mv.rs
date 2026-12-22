//! Move / rename inside one connection (B84), like `aws s3 mv --recursive`: server-side
//! copies, `parallel_files` ("Files at once", the same setting copy jobs use) at once, fed by
//! the listing as it goes; the copied sources leave meanwhile: S3 DeleteObjects (1000 keys a
//! request), GCS single DELETEs as many at once (its XML API has no multi-object delete). A
//! source is deleted only after its copy was confirmed; after an error / cancel the rest stays
//! at the source and the error says what did not move. Objects over 5 GiB (CopyObject's limit) copy in parts on S3
//! (UploadPartCopy); GCS copies any size in one request.
use super::{Flavor, Obj, Store, lock, part_size};
use crate::client::{Error, Req, Result};
use crate::settings::MIB;
use crate::xml;
use commander_plugin_abi as abi;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, PoisonError, mpsc};
use std::time::Duration;

/// CopyObject's limit: bigger S3 objects copy in parts.
const COPY_MAX: u64 = 5 << 30;
/// Keys per DeleteObjects request (the S3 maximum).
const BATCH: usize = 1000;
/// Listed objects queued ahead of the copiers / copied ones ahead of the deleter.
const AHEAD: usize = 2 * BATCH;
/// How often the calling thread looks at the host's cancel flag while workers run.
const POLL: Duration = Duration::from_millis(20);
/// Keys named in a partial-move error (the rest counted).
const NAMED: usize = 5;

/// `f(item, stop)` for every item, `n` at once on scoped threads. The calling thread polls
/// `cancelled` (the host's flag: not `Sync`) and then sets `stop`; items not started once
/// `stop` is set get `None` (`f` sets it itself to end early, e.g. on an error).
fn par_each<T: Sync, R: Send>(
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
        while !hs.iter().all(|h| h.is_finished()) {
            if cancelled() {
                stop.store(true, Relaxed);
            }
            std::thread::sleep(POLL);
        }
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

fn cancel_error() -> Error {
    Error::new(abi::CANCELLED, "cancelled")
}

/// This server has no DeleteObjects (501, 405, or 400 NotImplemented).
fn no_multi_delete(e: &Error) -> bool {
    matches!(e.http, 501 | 405) || (e.http == 400 && e.msg.contains("NotImplemented"))
}

/// `{scheme}: what` + up to [`NAMED`] `key: why` lines, the rest counted.
fn named(list: &[(String, Error)]) -> String {
    let mut s: String = (list.iter().take(NAMED))
        .map(|(k, e)| format!("\n  {k}: {}", e.msg))
        .collect();
    if list.len() > NAMED {
        s += &format!("\n  (+{} more)", list.len() - NAMED);
    }
    s
}

impl Store {
    /// `x-amz-copy-source` of `fb/fk`.
    fn copy_source(fb: &str, fk: &str) -> String {
        format!("/{fb}/{}", crate::sign::uri_encode(fk, false))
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
        let enc = |s: &str| crate::sign::uri_encode(s, true);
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
                // a retried Complete whose first answer was lost (NoSuchUpload): the HEAD decides
                Err(e) if e.status != abi::NOT_FOUND => return Err(e),
                _ => {}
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

    /// Deletes `keys` of `b` (all of them, never stopped: their copies exist); the ones that
    /// failed, with why. S3: DeleteObjects (one request; a server without it - 501, 405 or
    /// 400 NotImplemented - gets single DELETEs); GCS: single DELETEs, `n` at once.
    fn delete_keys(&self, b: &str, keys: &[&str], n: usize) -> Vec<(String, Error)> {
        if keys.is_empty() {
            return Vec::new();
        }
        if self.c.flavor() == Flavor::S3 {
            match self.delete_objects(b, keys) {
                Err(e) if no_multi_delete(&e) => {}
                Err(e) => return keys.iter().map(|k| ((*k).to_owned(), e.clone())).collect(),
                Ok(failed) => return failed,
            }
        }
        let never = AtomicBool::new(false);
        let res = par_each(keys, n, &never, &|| false, |k, _| self.delete(b, k));
        (keys.iter().zip(res))
            .filter_map(|(k, r)| Some(((*k).to_owned(), r?.err()?)))
            .collect()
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
    /// confirmed. The first copy / delete / listing failure or a cancel stops new copies; the
    /// copies done so far still lose their sources (each object ends up at exactly one place).
    pub(super) fn move_dir(
        &self,
        (fb, pre): (&str, &str),
        (tb, tk): (&str, &str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let t = self.tuning();
        let files = t.files;
        let slots = &Slots::new(files.max(t.up_parallel));
        let stop = &AtomicBool::new(false);
        let (listed, moved) = (&AtomicUsize::new(0), &AtomicUsize::new(0));
        let listing_done = &AtomicBool::new(false);
        let list_err: &Mutex<Option<Error>> = &Mutex::new(None);
        let (kept, stuck) = (&Mutex::new(Vec::new()), &Mutex::new(Vec::new()));
        let (tx, rx) = mpsc::sync_channel::<Obj>(AHEAD);
        let rx = &Mutex::new(rx);
        let (done_tx, done_rx) = mpsc::sync_channel::<String>(AHEAD);
        std::thread::scope(|s| {
            let mut hs = vec![s.spawn(move || {
                let mut token = None;
                while !stop.load(Relaxed) {
                    let page = match self.page_until(fb, pre, token.as_deref(), stop) {
                        Ok(p) => p,
                        Err(e) => {
                            *lock(list_err) = Some(e);
                            stop.store(true, Relaxed);
                            return;
                        }
                    };
                    for o in page.files {
                        listed.fetch_add(1, Relaxed);
                        if !push(&tx, o, stop) {
                            return;
                        }
                    }
                    token = page.next;
                    if token.is_none() {
                        listing_done.store(true, Relaxed);
                        return;
                    }
                }
            })];
            for _ in 0..files {
                let done = done_tx.clone();
                hs.push(s.spawn(move || {
                    while !stop.load(Relaxed) {
                        let Ok(o) = lock(rx).recv() else { break };
                        let dst = format!("{tk}/{}", &o.key[pre.len()..]);
                        match self.copy_obj(fb, &o, (tb, &dst), (stop, slots)) {
                            Ok(()) => {
                                let _ = done.send(o.key);
                            }
                            Err(e) => {
                                if e.status != abi::CANCELLED {
                                    lock(kept).push((o.key, e));
                                }
                                stop.store(true, Relaxed);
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
                    let failed = self.delete_keys(fb, &keys, files);
                    moved.fetch_add(keys.len() - failed.len(), Relaxed);
                    if !failed.is_empty() {
                        lock(stuck).extend(failed);
                        stop.store(true, Relaxed);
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
            while !hs.iter().all(|h| h.is_finished()) {
                if cancelled() {
                    stop.store(true, Relaxed);
                }
                std::thread::sleep(POLL);
            }
        });
        lock(&self.dirs).clear(); // a moved dir is gone from its old path
        self.keep_parent(fb, pre.trim_end_matches('/'));
        let (moved, listed) = (moved.load(Relaxed), listed.load(Relaxed));
        let (kept, stuck) = (take(kept), take(stuck));
        let list_err = take(list_err);
        let all_listed = listing_done.load(Relaxed);
        if all_listed && moved == listed && kept.is_empty() && stuck.is_empty() {
            return Ok(());
        }
        let scheme = self.c.flavor().scheme();
        let of = match all_listed {
            true => format!(" of {listed}"),
            false => String::new(),
        };
        let mut msg = format!(
            "{scheme}: moved {moved}{of} objects from {fb}/{pre} to {tb}/{tk}/; the rest are still at the source"
        );
        if let Some(e) = &list_err {
            msg += &format!("\nlisting failed: {}", e.msg);
        }
        if !kept.is_empty() {
            msg += &format!("\nnot copied:{}", named(&kept));
        }
        if !stuck.is_empty() {
            msg += &format!(
                "\ncopied, but the source could not be deleted:{}",
                named(&stuck)
            );
        }
        let status = (kept.first().or(stuck.first()).map(|(_, e)| e.status))
            .or(list_err.map(|e| e.status))
            .unwrap_or(abi::CANCELLED);
        Err(Error::new(status, msg))
    }
}

/// Hands `o` to the copiers; `false` once `stop` is set (they no longer take any).
fn push(tx: &mpsc::SyncSender<Obj>, mut o: Obj, stop: &AtomicBool) -> bool {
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

fn take<T: Default>(m: &Mutex<T>) -> T {
    std::mem::take(&mut *lock(m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::tests::serve_as;
    use crate::settings::Tuning;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Instant;

    /// Fake bucket `b` with enough S3 for a move: HEAD, ListObjectsV2 (delimiter, pages),
    /// PUT (marker or `x-amz-copy-source`), DeleteObjects, DELETE. Counts what it saw.
    #[derive(Default)]
    struct Bucket {
        objs: Mutex<BTreeMap<String, u64>>,
        /// Copies in flight now / at most.
        now: AtomicUsize,
        most: AtomicUsize,
        copies: AtomicUsize,
        multi: AtomicUsize,
        deletes: AtomicUsize,
        /// Source key whose CopyObject is refused (403 AccessDenied).
        fail_copy: Option<String>,
        /// Key whose delete is refused (DeleteObjects per-key error / 403).
        fail_delete: Option<String>,
        /// Time each request takes.
        delay: Duration,
        /// Set after this many copies (the user's cancel).
        cancel_at: Option<(usize, Arc<AtomicBool>)>,
        /// UploadPartCopy ranges seen (first, last byte).
        ranges: Mutex<Vec<(u64, u64)>>,
        /// Source key whose CopyObject answers 200 + [`WS_ERROR`].
        fail_copy_200: Option<String>,
        /// CompleteMultipartUpload answers 200 + [`WS_ERROR`].
        fail_complete: bool,
        /// Source key whose CopyObject answers an empty 200; `true` = it did copy.
        empty_copy: Option<(String, bool)>,
        /// CopyObjects answered 200 + [`WS_ERROR`] (InternalError) before the real answers.
        transient_200: Mutex<usize>,
        /// CompleteMultipartUpload lands but answers 404 NoSuchUpload (its retry after a lost
        /// first answer).
        complete_lost: bool,
        /// A listing page after the first answers 500.
        fail_page2: bool,
        /// Header lines of HEAD `d/big`.
        big_head: String,
        /// Header lines of the CreateMultipartUpload / of every UploadPartCopy.
        uploads_heads: Mutex<String>,
        part_heads: Mutex<Vec<String>>,
    }

    /// A 200-with-error after S3's keep-alive whitespace (roxmltree refuses it untrimmed).
    const WS_ERROR: &str = "  \n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <Error><Code>InternalError</Code><Message>x</Message></Error>";

    fn decode(s: &str) -> String {
        let b = s.as_bytes();
        let (mut out, mut i) = (Vec::new(), 0);
        while i < b.len() {
            match b[i] {
                b'%' => {
                    out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                    i += 3;
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        String::from_utf8(out).unwrap()
    }

    fn denied() -> (u16, String, String) {
        let x = "<Error><Code>AccessDenied</Code><Message>no</Message></Error>";
        (403, String::new(), x.into())
    }

    impl Bucket {
        fn with(keys: impl IntoIterator<Item = String>) -> Self {
            Self {
                objs: Mutex::new(keys.into_iter().map(|k| (k, 3)).collect()),
                ..Self::default()
            }
        }

        fn has(&self, k: &str) -> bool {
            lock(&self.objs).contains_key(k)
        }

        fn list(&self, q: &str) -> String {
            let arg = |k: &str| {
                q.split('&')
                    .find_map(|kv| kv.strip_prefix(k)?.strip_prefix('='))
                    .map(decode)
            };
            let prefix = arg("prefix").unwrap_or_default();
            let delim = arg("delimiter").is_some();
            let start: usize = arg("continuation-token").map_or(0, |t| t.parse().unwrap());
            let max: usize = arg("max-keys").map_or(1000, |m| m.parse().unwrap());
            let mut entries: Vec<(bool, String, u64)> = Vec::new();
            for (k, n) in lock(&self.objs).range(prefix.clone()..) {
                let Some(rest) = k.strip_prefix(&prefix) else {
                    break;
                };
                match rest.split_once('/').filter(|_| delim) {
                    Some((d, _)) => {
                        let d = format!("{prefix}{d}/");
                        if entries.last().is_none_or(|e| e.1 != d) {
                            entries.push((true, d, 0));
                        }
                    }
                    None => entries.push((false, k.clone(), *n)),
                }
            }
            let end = entries.len().min(start + max);
            let mut x = String::from("<ListBucketResult>");
            for (dir, k, n) in &entries[start..end] {
                x += &match dir {
                    true => format!("<CommonPrefixes><Prefix>{k}</Prefix></CommonPrefixes>"),
                    false => format!("<Contents><Key>{k}</Key><Size>{n}</Size></Contents>"),
                };
            }
            if end < entries.len() {
                x += &format!(
                    "<IsTruncated>true</IsTruncated><NextContinuationToken>{end}</NextContinuationToken>"
                );
            }
            x + "</ListBucketResult>"
        }

        fn answer(&self, m: &str, p: &str, heads: &str, body: Vec<u8>) -> (u16, String, String) {
            std::thread::sleep(self.delay);
            let (path, q) = p.split_once('?').unwrap_or((p, ""));
            let key = decode(path.strip_prefix("/b/").unwrap_or(""));
            let ok = |x: &str| (200, String::new(), x.to_owned());
            match m {
                "HEAD" if key == "d/big" => (200, self.big_head.clone(), String::new()),
                "HEAD" if key.is_empty() => ok(""),
                "HEAD" if self.has(&key) => {
                    let n = lock(&self.objs)[&key];
                    (200, format!("Content-Length: {n}\r\n"), String::new())
                }
                "HEAD" => (404, String::new(), String::new()),
                "GET" if self.fail_page2 && q.contains("continuation-token") => {
                    (500, String::new(), String::new())
                }
                "GET" if q.starts_with("tagging") => ok("<Tagging><TagSet>\
                    <Tag><Key>team</Key><Value>a b</Value></Tag>\
                    <Tag><Key>k&amp;</Key><Value>v=</Value></Tag></TagSet></Tagging>"),
                "GET" => ok(&self.list(q)),
                "POST" if q.starts_with("uploads") => {
                    *lock(&self.uploads_heads) = heads.to_owned();
                    ok("<R><UploadId>u1</UploadId></R>")
                }
                "PUT" if q.contains("partNumber=") => {
                    let r = heads
                        .lines()
                        .find_map(|l| l.strip_prefix("x-amz-copy-source-range:"));
                    let (a, z) = r
                        .unwrap()
                        .trim()
                        .strip_prefix("bytes=")
                        .unwrap()
                        .split_once('-')
                        .unwrap();
                    lock(&self.ranges).push((a.parse().unwrap(), z.parse().unwrap()));
                    lock(&self.part_heads).push(heads.to_owned());
                    ok("<CopyPartResult><ETag>\"p\"</ETag></CopyPartResult>")
                }
                "POST" if q.contains("uploadId=") && self.fail_complete => ok(WS_ERROR),
                "POST" if q.contains("uploadId=") => {
                    let size = lock(&self.ranges).iter().map(|(a, z)| z - a + 1).sum();
                    lock(&self.objs).insert(key, size);
                    if self.complete_lost {
                        let x = "<Error><Code>NoSuchUpload</Code><Message>m</Message></Error>";
                        return (404, String::new(), x.into());
                    }
                    ok("<CompleteMultipartUploadResult/>")
                }
                "PUT" => {
                    let Some(src) = heads
                        .lines()
                        .find_map(|l| l.strip_prefix("x-amz-copy-source:"))
                    else {
                        lock(&self.objs).insert(key, body.len() as u64);
                        return ok("");
                    };
                    let src = decode(src.trim().strip_prefix("/b/").unwrap());
                    let n = self.now.fetch_add(1, Relaxed) + 1;
                    self.most.fetch_max(n, Relaxed);
                    std::thread::sleep(self.delay * 2); // a copy takes longer
                    self.now.fetch_sub(1, Relaxed);
                    let done = self.copies.fetch_add(1, Relaxed) + 1;
                    if let Some((at, flag)) = &self.cancel_at
                        && done >= *at
                    {
                        flag.store(true, Relaxed);
                    }
                    if self.fail_copy.as_deref() == Some(src.as_str()) {
                        return denied();
                    }
                    if self.fail_copy_200.as_deref() == Some(src.as_str()) {
                        return ok(WS_ERROR);
                    }
                    let mut left = lock(&self.transient_200);
                    if *left > 0 {
                        *left -= 1;
                        return ok(WS_ERROR);
                    }
                    drop(left);
                    let mut objs = lock(&self.objs);
                    let Some(&size) = objs.get(&src) else {
                        return (404, String::new(), String::new());
                    };
                    match &self.empty_copy {
                        Some((k, copied)) if *k == src => {
                            if *copied {
                                objs.insert(key, size);
                            }
                            ok("")
                        }
                        _ => {
                            objs.insert(key, size);
                            ok("<CopyObjectResult><ETag>\"x\"</ETag></CopyObjectResult>")
                        }
                    }
                }
                "POST" if q.starts_with("delete") => {
                    assert!(heads.contains("content-md5:"), "S3 requires Content-MD5");
                    self.multi.fetch_add(1, Relaxed);
                    let text = String::from_utf8(body).unwrap();
                    let doc = roxmltree::Document::parse(&text).unwrap();
                    let mut x = String::from("<DeleteResult>");
                    for k in doc.descendants().filter(|n| n.has_tag_name("Key")) {
                        let k = k.text().unwrap();
                        match self.fail_delete.as_deref() == Some(k) {
                            true => {
                                x += &format!(
                                    "<Error><Key>{k}</Key><Code>AccessDenied</Code>\
                                     <Message>no</Message></Error>"
                                )
                            }
                            false => drop(lock(&self.objs).remove(k)),
                        }
                    }
                    ok(&(x + "</DeleteResult>"))
                }
                "DELETE" => {
                    self.deletes.fetch_add(1, Relaxed);
                    if self.fail_delete.as_deref() == Some(key.as_str()) {
                        return denied();
                    }
                    lock(&self.objs).remove(&key);
                    (204, String::new(), String::new())
                }
                _ => (400, String::new(), String::new()),
            }
        }
    }

    fn keys(n: usize) -> impl Iterator<Item = String> {
        (0..n).map(|i| format!("d/k{i:04}"))
    }

    /// A store on `bucket` with `parallel_files` = `files`, no retries.
    fn store(flavor: Flavor, bucket: &Arc<Bucket>, files: usize) -> Arc<Store> {
        let b = Arc::clone(bucket);
        let t = Tuning {
            files,
            retries: 0,
            ..Tuning::default()
        };
        serve_as(flavor, move |m, p, h, body| b.answer(m, p, h, body), t)
    }

    /// Every `d/kNNNN` of `n` is at exactly one of its source / target (none lost or doubled).
    fn each_once(b: &Bucket, n: usize) -> usize {
        let mut moved = 0;
        for k in keys(n) {
            let to = k.replacen("d/", "e/", 1);
            assert!(b.has(&k) ^ b.has(&to), "{k}");
            moved += usize::from(b.has(&to));
        }
        moved
    }

    #[test]
    fn s3_folder_move_copies_files_at_once_and_batches_deletes() {
        for (n, files) in [(2000, 8), (40, 1)] {
            let b = Arc::new(Bucket {
                delay: Duration::from_millis(1), // copies overlap for real
                ..Bucket::with(keys(n).chain(["d/".into(), "x".into()]))
            });
            let st = store(Flavor::S3, &b, files);
            st.rename("b", "d", "b", "e", &|| false).unwrap();
            assert_eq!(each_once(&b, n), n);
            assert!(b.has("e/") && !b.has("d/") && b.has("x"), "marker moved");
            // at most parallel_files at once; on a busy box not always all of them
            let most = b.most.load(Relaxed);
            assert!(
                (files.min(2)..=files).contains(&most),
                "parallel_files = {files}: {most}"
            );
            assert_eq!(
                b.multi.load(Relaxed),
                (n + 1).div_ceil(BATCH),
                "DeleteObjects"
            );
            assert_eq!(b.deletes.load(Relaxed), 0);
        }
    }

    #[test]
    fn gcs_folder_move_deletes_one_by_one_at_once() {
        let n = 300;
        let b = Arc::new(Bucket {
            delay: Duration::from_millis(1),
            ..Bucket::with(keys(n))
        });
        let st = store(Flavor::Gcs, &b, 6);
        st.rename("b", "d", "b", "e", &|| false).unwrap();
        assert_eq!(each_once(&b, n), n);
        let most = b.most.load(Relaxed);
        assert!((2..=6).contains(&most), "{most}");
        assert_eq!((b.multi.load(Relaxed), b.deletes.load(Relaxed)), (0, n));
    }

    #[test]
    fn a_failed_copy_keeps_its_source_and_names_it() {
        let n = 200;
        let b = Arc::new(Bucket {
            fail_copy: Some("d/k0100".into()),
            ..Bucket::with(keys(n))
        });
        let st = store(Flavor::S3, &b, 4);
        let e = st.rename("b", "d", "b", "e", &|| false).unwrap_err();
        assert_eq!(e.status, abi::DENIED, "{}", e.msg);
        assert!(e.msg.contains("not copied:\n  d/k0100: "), "{}", e.msg);
        let moved = each_once(&b, n);
        assert!(b.has("d/k0100") && moved < n, "{moved}");
        assert!(e.msg.contains(&format!("moved {moved} ")), "{}", e.msg);
    }

    #[test]
    fn a_partial_delete_error_is_reported_per_key() {
        for flavor in [Flavor::S3, Flavor::Gcs] {
            let n = 50;
            let b = Arc::new(Bucket {
                fail_delete: Some("d/k0005".into()),
                ..Bucket::with(keys(n))
            });
            let st = store(flavor, &b, 4);
            let e = st.rename("b", "d", "b", "e", &|| false).unwrap_err();
            assert!(
                e.msg
                    .contains("copied, but the source could not be deleted:\n  d/k0005: "),
                "{}",
                e.msg
            );
            assert!(e.msg.contains(&format!("moved {} ", n - 1)), "{}", e.msg);
            assert!(b.has("d/k0005") && b.has("e/k0005"), "both: nothing lost");
        }
    }

    /// Copies start before the listing ends; a listing that fails later stops the move with
    /// what was listed so far moved and the rest at the source.
    #[test]
    fn a_listing_failure_mid_way_keeps_the_rest() {
        let n = 2500;
        let b = Arc::new(Bucket {
            fail_page2: true,
            ..Bucket::with(keys(n))
        });
        let st = store(Flavor::S3, &b, 4);
        let e = st.rename("b", "d", "b", "e", &|| false).unwrap_err();
        assert!(e.msg.contains("listing failed: "), "{}", e.msg);
        let moved = each_once(&b, n);
        assert!(moved <= 1000, "{moved}");
        assert!(
            e.msg.contains(&format!("moved {moved} objects")),
            "{}",
            e.msg
        );
    }

    #[test]
    fn cancel_mid_way_keeps_the_rest_at_the_source() {
        let n = 3000;
        let flag = Arc::new(AtomicBool::new(false));
        let b = Arc::new(Bucket {
            cancel_at: Some((300, Arc::clone(&flag))),
            ..Bucket::with(keys(n))
        });
        let st = store(Flavor::S3, &b, 4);
        let e = st
            .rename("b", "d", "b", "e", &|| flag.load(Relaxed))
            .unwrap_err();
        assert_eq!(e.status, abi::CANCELLED, "{}", e.msg);
        let moved = each_once(&b, n);
        assert!((300..1000).contains(&moved), "{moved}");
        assert!(
            b.copies.load(Relaxed) < 1000,
            "stopped within the first round"
        );
    }

    #[test]
    fn s3_objects_over_5_gib_copy_in_parts() {
        let big = 12 << 30;
        let b = Arc::new(Bucket {
            big_head: "ETag: \"big1\"\r\n".into(),
            ..Bucket::with(["d/small".to_owned()])
        });
        lock(&b.objs).insert("d/big".into(), big);
        let st = store(Flavor::S3, &b, 4);
        st.rename("b", "d", "b", "e", &|| false).unwrap();
        assert_eq!(lock(&b.objs).get("e/big"), Some(&big));
        assert!(b.has("e/small") && !b.has("d/big") && !b.has("d/small"));
        let mut r = lock(&b.ranges).clone();
        r.sort_unstable();
        assert_eq!(
            (r.len(), r[0].0, r.last().unwrap().1),
            (192, 0, big - 1),
            "64 MiB parts"
        );
        assert!(r.windows(2).all(|w| w[0].1 + 1 == w[1].0));
        assert_eq!(b.copies.load(Relaxed), 1, "the small one: CopyObject");
    }

    #[test]
    fn a_200_with_an_error_after_whitespace_keeps_the_source() {
        let n = 20;
        let b = Arc::new(Bucket {
            fail_copy_200: Some("d/k0007".into()),
            ..Bucket::with(keys(n))
        });
        let st = store(Flavor::S3, &b, 1);
        let e = st.rename("b", "d", "b", "e", &|| false).unwrap_err();
        assert!(e.msg.contains("not copied:\n  d/k0007: "), "{}", e.msg);
        assert!(e.msg.contains("InternalError"), "{}", e.msg);
        assert!(b.has("d/k0007") && !b.has("e/k0007"));
        assert_eq!(
            each_once(&b, n),
            7,
            "one at a time: stopped at the failed key"
        );
    }

    /// An empty 200 to CopyObject is not trusted: the source leaves only when a HEAD finds the
    /// copy with the source's size.
    #[test]
    fn an_empty_200_copy_is_confirmed_by_a_head() {
        for copied in [false, true] {
            let n = 10;
            let b = Arc::new(Bucket {
                empty_copy: Some(("d/k0003".into(), copied)),
                ..Bucket::with(keys(n))
            });
            let st = store(Flavor::S3, &b, 1);
            let r = st.rename("b", "d", "b", "e", &|| false);
            match copied {
                true => {
                    r.unwrap();
                    assert_eq!(each_once(&b, n), n);
                }
                false => {
                    let e = r.unwrap_err();
                    assert!(e.msg.contains("not copied:\n  d/k0003: "), "{}", e.msg);
                    assert!(e.msg.contains("found no object"), "{}", e.msg);
                    assert!(b.has("d/k0003") && !b.has("e/k0003"), "source kept");
                    each_once(&b, n);
                }
            }
        }
        // a single-object rename too
        let b = Arc::new(Bucket {
            empty_copy: Some(("d/k0000".into(), false)),
            ..Bucket::with(keys(1))
        });
        let st = store(Flavor::S3, &b, 1);
        st.rename("b", "d/k0000", "b", "d/z", &|| false)
            .unwrap_err();
        assert!(b.has("d/k0000") && !b.has("d/z"));
    }

    /// A retried Complete answering NoSuchUpload (the first answer was lost) is not a failure
    /// when a HEAD finds the whole copy.
    #[test]
    fn a_lost_complete_answer_is_decided_by_the_head() {
        let b = Arc::new(Bucket {
            big_head: "ETag: \"big1\"\r\n".into(),
            complete_lost: true,
            ..Bucket::default()
        });
        lock(&b.objs).insert("d/big".into(), 6 << 30);
        let st = store(Flavor::S3, &b, 4);
        st.rename("b", "d", "b", "e", &|| false).unwrap();
        assert!(b.has("e/big") && !b.has("d/big"));
    }

    /// A cancel ends a move whose listing is stuck in its retries at once (the lister's
    /// requests carry the stop flag).
    #[test]
    fn cancel_stops_a_retrying_listing() {
        let b = Arc::new(Bucket {
            fail_page2: true,
            ..Bucket::with(keys(1500))
        });
        let t = Tuning {
            retries: 10,
            ..Tuning::default()
        };
        let bb = Arc::clone(&b);
        let st = serve_as(Flavor::S3, move |m, p, h, body| bb.answer(m, p, h, body), t);
        let at = Instant::now();
        let e = st
            .rename("b", "d", "b", "e", &|| {
                at.elapsed() > Duration::from_millis(300)
            })
            .unwrap_err();
        assert!(at.elapsed() < Duration::from_secs(5), "{:?}", at.elapsed());
        assert_eq!(e.status, abi::CANCELLED, "{}", e.msg);
        each_once(&b, 1500);
    }

    /// A 200 carrying a retryable `<Error>` (InternalError) is retried like a 500: once = the
    /// move succeeds; every time = it fails after `request_retries` and keeps the source.
    #[test]
    fn a_200_internal_error_is_retried() {
        let b = Arc::new(Bucket {
            transient_200: Mutex::new(1),
            ..Bucket::with(keys(3))
        });
        let t = Tuning {
            files: 1,
            retries: 1,
            ..Tuning::default()
        };
        let bb = Arc::clone(&b);
        let st = serve_as(Flavor::S3, move |m, p, h, body| bb.answer(m, p, h, body), t);
        st.rename("b", "d", "b", "e", &|| false).unwrap();
        assert_eq!(each_once(&b, 3), 3);
        let b = Arc::new(Bucket {
            fail_copy_200: Some("d/k0000".into()),
            ..Bucket::with(keys(1))
        });
        let bb = Arc::clone(&b);
        let st = serve_as(Flavor::S3, move |m, p, h, body| bb.answer(m, p, h, body), t);
        let e = st.rename("b", "d", "b", "e", &|| false).unwrap_err();
        assert!(e.msg.contains("InternalError"), "{}", e.msg);
        assert_eq!(b.copies.load(Relaxed), 2, "one retry");
        assert!(b.has("d/k0000") && !b.has("e/k0000"));
    }

    #[test]
    fn multipart_copy_keeps_headers_pins_the_etag_and_fails_closed() {
        let head = "Content-Type: video/mp4\r\nCache-Control: no-cache\r\nx-amz-meta-who: me\r\n\
                    x-amz-storage-class: STANDARD_IA\r\nETag: \"big1\"\r\n\
                    x-amz-server-side-encryption: aws:kms\r\n\
                    x-amz-server-side-encryption-aws-kms-key-id: arn:k1\r\n\
                    x-amz-server-side-encryption-bucket-key-enabled: true\r\n\
                    x-amz-tagging-count: 2\r\n";
        for fail_complete in [false, true] {
            let b = Arc::new(Bucket {
                big_head: head.into(),
                fail_complete,
                ..Bucket::default()
            });
            lock(&b.objs).insert("d/big".into(), 6 << 30);
            let st = store(Flavor::S3, &b, 4);
            let r = st.rename("b", "d", "b", "e", &|| false);
            let up = lock(&b.uploads_heads).clone();
            for h in [
                "content-type: video/mp4",
                "cache-control: no-cache",
                "x-amz-meta-who: me",
                "x-amz-storage-class: standard_ia", // the fake lowercases whole lines
                "x-amz-server-side-encryption: aws:kms",
                "x-amz-server-side-encryption-aws-kms-key-id: arn:k1",
                "x-amz-server-side-encryption-bucket-key-enabled: true",
                "x-amz-tagging: team=a%20b&k%26=v%3d",
            ] {
                assert!(up.contains(h), "{h}: {up}");
            }
            let parts = lock(&b.part_heads).clone();
            assert_eq!(parts.len(), 96, "64 MiB parts");
            assert!(
                parts
                    .iter()
                    .all(|p| p.contains("x-amz-copy-source-if-match: \"big1\""))
            );
            match fail_complete {
                false => {
                    r.unwrap();
                    assert!(b.has("e/big") && !b.has("d/big"));
                }
                true => {
                    let e = r.unwrap_err();
                    assert!(e.msg.contains("not copied:\n  d/big: "), "{}", e.msg);
                    assert!(b.has("d/big") && !b.has("e/big"), "source kept");
                }
            }
        }
    }

    /// Holds a worker until `n` have been in flight at once (or 10 s): on a loaded box a
    /// short sleep alone does not make them overlap.
    fn wait_for_peak(most: &AtomicUsize, n: usize) {
        let t = std::time::Instant::now();
        while most.load(Relaxed) < n && t.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn slots_cap_part_copies_across_objects() {
        let slots = Slots::new(3);
        let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let items: Vec<usize> = (0..30).collect();
        let stop = AtomicBool::new(false);
        par_each(&items, 10, &stop, &|| false, |_, s| {
            let _slot = slots.take(s).unwrap();
            let n = now.fetch_add(1, Relaxed) + 1;
            most.fetch_max(n, Relaxed);
            wait_for_peak(&most, 3);
            std::thread::sleep(Duration::from_millis(5));
            now.fetch_sub(1, Relaxed);
            Ok(())
        });
        assert_eq!(most.load(Relaxed), 3);
        let stop = AtomicBool::new(true);
        let empty = Slots::new(1);
        let _held = empty.take(&AtomicBool::new(false)).unwrap();
        assert!(empty.take(&stop).is_none(), "a stop ends the wait");
    }

    /// F5 inside a mount: a server-side CopyObject, the source stays; an existing target or a
    /// missing source is refused.
    #[test]
    fn same_mount_copy_is_server_side() {
        let b = Arc::new(Bucket::with(keys(2).chain(["e/".into()])));
        let st = store(Flavor::S3, &b, 4);
        st.copy_file(("b", "d/k0000"), ("b", "e/x"), &|| false)
            .unwrap();
        assert!(b.has("d/k0000") && b.has("e/x"));
        assert_eq!(b.copies.load(Relaxed), 1);
        let e = st.copy_file(("b", "d/k0001"), ("b", "e/x"), &|| false);
        assert_eq!(e.unwrap_err().status, abi::EXISTS);
        let e = st.copy_file(("b", "d/gone"), ("b", "e/y"), &|| false);
        assert_eq!(e.unwrap_err().status, abi::NOT_FOUND);
        let e = st.copy_file(("b", "d/k0001"), ("b", "nodir/y"), &|| false);
        assert_eq!(e.unwrap_err().status, abi::NOT_FOUND);
    }

    #[test]
    fn no_multi_delete_answers() {
        let e = |http, msg: &str| Error {
            http,
            ..Error::new(abi::IO, msg)
        };
        assert!(no_multi_delete(&e(501, "")) && no_multi_delete(&e(405, "")));
        assert!(no_multi_delete(&e(
            400,
            "s3: POST b/: NotImplemented: no (HTTP 400)"
        )));
        assert!(!no_multi_delete(&e(400, "MalformedXML")) && !no_multi_delete(&e(403, "")));
    }

    /// Old request pattern (one copy, then one delete, after another) vs now, on a fake that
    /// takes 2 ms a request (4 ms a copy). `cargo test -p commander_s3 bench_move -- --ignored --nocapture`
    #[test]
    #[ignore = "timing"]
    fn bench_move() {
        let n = 2000;
        for (name, flavor, files) in [
            ("serial (old pattern)", Flavor::Gcs, 1),
            ("s3, parallel_files 32", Flavor::S3, 32),
            ("gcs, parallel_files 32", Flavor::Gcs, 32),
        ] {
            let b = Arc::new(Bucket {
                delay: Duration::from_millis(2),
                ..Bucket::with(keys(n))
            });
            let st = store(flavor, &b, files);
            let t = Instant::now();
            st.rename("b", "d", "b", "e", &|| false).unwrap();
            println!("{n} objects, {name}: {:?}", t.elapsed());
        }
    }

    #[test]
    fn par_each_runs_n_at_once_and_stops() {
        let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let items: Vec<usize> = (0..40).collect();
        let stop = AtomicBool::new(false);
        let res = par_each(&items, 8, &stop, &|| false, |&i, _| {
            let n = now.fetch_add(1, Relaxed) + 1;
            most.fetch_max(n, Relaxed);
            wait_for_peak(&most, 8);
            std::thread::sleep(Duration::from_millis(10));
            now.fetch_sub(1, Relaxed);
            Ok(i * 2)
        });
        assert_eq!(most.load(Relaxed), 8);
        assert!(
            res.iter()
                .enumerate()
                .all(|(i, r)| matches!(r, Some(Ok(v)) if *v == i * 2))
        );
        // A cancel seen by the calling thread: the items not started get None.
        let stop = AtomicBool::new(false);
        let t = std::time::Instant::now();
        let res = par_each(
            &items,
            2,
            &stop,
            &|| t.elapsed() > Duration::from_millis(50),
            |_, _| {
                std::thread::sleep(Duration::from_millis(20));
                Ok(())
            },
        );
        let none = res.iter().filter(|r| r.is_none()).count();
        assert!(none > 0 && none < 40, "{none}");
    }
}

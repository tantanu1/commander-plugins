//! Move / rename inside one connection (B84), like `aws s3 mv --recursive`: server-side
//! copies, `parallel_files` ("Files at once", the same setting copy jobs use) at once; then
//! the copied sources leave: S3 DeleteObjects (1000 keys a request), GCS single DELETEs as
//! many at once (its XML API has no multi-object delete). A source is deleted only after its
//! copy succeeded; after an error / cancel the rest stays at the source and the error says
//! what did not move. Objects over 5 GiB (CopyObject's limit) copy in parts on S3
//! (UploadPartCopy); GCS copies any size in one request.
use super::{Flavor, Obj, Store, lock, part_size};
use crate::client::{Error, Req, Result};
use crate::settings::MIB;
use crate::xml;
use commander_plugin_abi as abi;
use md5::{Digest, Md5};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Duration;

/// CopyObject's limit: bigger S3 objects copy in parts.
const COPY_MAX: u64 = 5 << 30;
/// Keys per DeleteObjects request (the S3 maximum) = keys per copy round.
const BATCH: usize = 1000;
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
/// by itself): content headers, user metadata, storage class.
fn kept_headers(h: &ureq::http::HeaderMap) -> Vec<(String, String)> {
    const PLAIN: [&str; 7] = [
        "content-type",
        "cache-control",
        "content-disposition",
        "content-encoding",
        "content-language",
        "expires",
        "x-amz-storage-class",
    ];
    h.iter()
        .filter(|(k, _)| PLAIN.contains(&k.as_str()) || k.as_str().starts_with("x-amz-meta-"))
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect()
}

fn cancel_error() -> Error {
    Error::new(abi::CANCELLED, "cancelled")
}

/// Standard base64 (Content-MD5).
fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c.iter().enumerate()).fold(0u32, |n, (i, &x)| n | u32::from(x) << (16 - 8 * i));
        for i in 0..4 {
            s.push(match i <= c.len() {
                true => A[(n >> (18 - 6 * i)) as usize & 63] as char,
                false => '=',
            });
        }
    }
    s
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

    /// Server-side copy (CopyObject, up to 5 GiB); a 200 carrying `<Error>` fails it.
    pub(super) fn copy(
        &self,
        (fb, fk): (&str, &str),
        (tb, tk): (&str, &str),
        stop: &AtomicBool,
    ) -> Result<()> {
        let r = Req::new("PUT", Some(tb), tk)
            .h("x-amz-copy-source", Self::copy_source(fb, fk))
            .stop(stop);
        self.c.send_text(&r).map(drop)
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
            false => self.copy((fb, &o.key), (tb, tk), stop),
        }
    }

    /// Multipart copy like the aws cli: HEAD the source once (its ETag pins every part with
    /// `x-amz-copy-source-if-match`; its content headers, metadata and storage class go on the
    /// new upload), UploadPartCopy ranges `upload_parallel` at once within `slots`; aborted
    /// unless every part landed.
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
                let etag = self
                    .c
                    .send_text(&r)
                    .and_then(|x| xml::copy_part_etag(&x).map_err(|m| Error::new(abi::IO, m)));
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
        let etags: Option<Result<Vec<String>>> = res.into_iter().collect();
        let etags = match failed {
            Some(e) => Err(e),
            None => etags.unwrap_or_else(|| Err(cancel_error())),
        };
        let done = etags.and_then(|etags| {
            let body = xml::complete_body(&etags);
            let r = Req::new("POST", Some(tb), tk)
                .q("uploadId", id.as_str())
                .body(body.as_bytes());
            self.c.send_text(&r).map(drop)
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

    /// One object `fb/fk` (`size` from its HEAD) to `tb/tk`: copy, then delete. The copy runs
    /// on a thread of its own so `cancelled` (polled here) stops a multipart one.
    pub(super) fn move_obj(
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
        r.pop().flatten().unwrap_or_else(|| Err(cancel_error()))?;
        self.delete(fb, fk)?;
        self.keep_parent(fb, fk);
        Ok(())
    }

    /// DeleteObjects (quiet, Content-MD5 as S3 requires): the per-key errors of its 200.
    fn delete_objects(&self, b: &str, keys: &[&str]) -> Result<Vec<(String, Error)>> {
        let body = xml::delete_body(keys.iter().copied());
        let md5 = base64(&Md5::digest(body.as_bytes()));
        let r = Req::new("POST", Some(b), "")
            .q("delete", "")
            .h("content-md5", md5)
            .body(body.as_bytes());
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

    /// Every key under `pre` (`fk/`) of `fb` to the same place under `tb/tk/`, in rounds of
    /// [`BATCH`]: the round's copies (`parallel_files` at once; the first failure stops new
    /// ones), then its copied sources leave. Stops after a round with a failure / cancel.
    pub(super) fn move_dir(
        &self,
        (fb, pre): (&str, &str),
        (tb, tk): (&str, &str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let keys = self.all_keys(fb, pre, cancelled)?;
        let t = self.tuning();
        let files = t.files;
        let slots = Slots::new(files.max(t.up_parallel));
        let stop = AtomicBool::new(false);
        let (mut moved, mut kept, mut stuck) = (0usize, Vec::new(), Vec::new());
        for round in keys.chunks(BATCH) {
            let res = par_each(round, files, &stop, cancelled, |o, stop| {
                let dst = format!("{tk}/{}", &o.key[pre.len()..]);
                let r = self.copy_obj(fb, o, (tb, &dst), (stop, &slots));
                if r.is_err() {
                    stop.store(true, Relaxed);
                }
                r
            });
            let mut copied = Vec::with_capacity(round.len());
            for (o, r) in round.iter().zip(res) {
                match r {
                    Some(Ok(())) => copied.push(o.key.as_str()),
                    Some(Err(e)) if e.status != abi::CANCELLED => kept.push((o.key.clone(), e)),
                    _ => {} // not started / cancelled: counted below
                }
            }
            let failed = self.delete_keys(fb, &copied, files);
            moved += copied.len() - failed.len();
            stuck.extend(failed);
            if stop.load(Relaxed) || !stuck.is_empty() {
                break;
            }
        }
        lock(&self.dirs).clear(); // a moved dir is gone from its old path
        self.keep_parent(fb, pre.trim_end_matches('/'));
        if moved == keys.len() {
            return Ok(());
        }
        let scheme = self.c.flavor().scheme();
        let mut msg = format!(
            "{scheme}: moved {moved} of {} objects from {fb}/{pre} to {tb}/{tk}/; the rest are still at the source",
            keys.len()
        );
        if !kept.is_empty() {
            msg += &format!("\nnot copied:{}", named(&kept));
        }
        if !stuck.is_empty() {
            msg += &format!(
                "\ncopied, but the source could not be deleted:{}",
                named(&stuck)
            );
        }
        let status = match kept.first().or(stuck.first()) {
            Some((_, e)) => e.status,
            None => abi::CANCELLED,
        };
        Err(Error::new(status, msg))
    }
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
                "HEAD" if key.is_empty() || self.has(&key) => ok(""),
                "HEAD" => (404, String::new(), String::new()),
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
                    let mut objs = lock(&self.objs);
                    let Some(&size) = objs.get(&src) else {
                        return (404, String::new(), String::new());
                    };
                    objs.insert(key, size);
                    ok("<CopyObjectResult><ETag>\"x\"</ETag></CopyObjectResult>")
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
            assert_eq!(b.most.load(Relaxed), files, "parallel_files = {files}");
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
        assert_eq!(b.most.load(Relaxed), 6);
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
        assert!(
            e.msg.contains(&format!("moved {moved} of {n} objects")),
            "{}",
            e.msg
        );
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
            assert!(
                e.msg.contains(&format!("moved {} of {n}", n - 1)),
                "{}",
                e.msg
            );
            assert!(b.has("d/k0005") && b.has("e/k0005"), "both: nothing lost");
        }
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

    #[test]
    fn multipart_copy_keeps_headers_pins_the_etag_and_fails_closed() {
        let head = "Content-Type: video/mp4\r\nCache-Control: no-cache\r\nx-amz-meta-who: me\r\n\
                    x-amz-storage-class: STANDARD_IA\r\nETag: \"big1\"\r\n";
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
    fn base64_of_md5() {
        assert_eq!(base64(&Md5::digest(b"")), "1B2M2Y8AsgTpgAmY7PhCfg==");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn par_each_runs_n_at_once_and_stops() {
        let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let items: Vec<usize> = (0..40).collect();
        let stop = AtomicBool::new(false);
        let res = par_each(&items, 8, &stop, &|| false, |&i, _| {
            let n = now.fetch_add(1, Relaxed) + 1;
            most.fetch_max(n, Relaxed);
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
        assert!(none > 20 && none < 40, "{none}");
    }
}

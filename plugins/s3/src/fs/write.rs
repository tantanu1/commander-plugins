//! Uploads: [`Writer`] (one PUT or a multipart upload, parts in parallel) and its parts.
use super::*;

/// UploadPart `n` of upload `id` (with Content-MD5, or CRC32 on directory buckets). `stop`
/// (writer dropped / failed) = CANCELLED before the first attempt and between retries.
fn upload_part(
    st: &Store,
    (b, k): (&str, &str),
    id: &str,
    (n, body): (usize, &[u8]),
    stop: &AtomicBool,
) -> Result<xml::Part> {
    let resp = st.c.send(
        &Req::new("PUT", Some(b), k)
            .q("partNumber", n.to_string())
            .q("uploadId", id)
            .checked_body(body)
            .stop(stop),
    )?;
    let etag = (resp.headers().get("etag"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| Error::new(abi::IO, "s3: UploadPart without ETag"))?;
    let crc32 = crate::sign::express(b).then(|| crate::sign::crc32_b64(body));
    Ok(xml::Part { etag, crc32 })
}

/// S3's ETag of a multipart object made of `parts`: MD5 of their binary MD5s + `-N`. `None`
/// when a part's ETag is not a plain MD5 (then it cannot be checked).
pub(super) fn multipart_etag(parts: &[xml::Part]) -> Option<String> {
    use md5::Digest;
    let mut all = Vec::with_capacity(16 * parts.len());
    for p in parts {
        let hex = p.etag.trim_matches('"');
        if hex.len() != 32 {
            return None;
        }
        for i in (0..32).step_by(2) {
            all.push(u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()?);
        }
    }
    let h: String = (md5::Md5::digest(&all).iter())
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(format!("{h}-{}", parts.len()))
}

type PartJob = std::thread::JoinHandle<Result<xml::Part>>;

fn join(h: PartJob) -> Result<xml::Part> {
    h.join()
        .unwrap_or_else(|_| Err(Error::new(abi::INTERNAL, "s3: upload thread panicked")))
}

/// Upload stream: buffers one part; small objects = one PUT, large = multipart with up to
/// `parallel` parts in flight (1 = sent inline, one after the other). The first error sticks:
/// later `write` / `finish` calls return it (part numbers are never reused). Dropping an
/// unfinished writer stops the parts' retries, waits for the requests on the wire, then aborts
/// the upload.
pub struct Writer {
    s3: Arc<Store>,
    bucket: String,
    key: String,
    part: usize,
    /// [`Tuning::upload_parallel`]; cut to `1 + lease.n` when the multipart upload starts.
    parallel: usize,
    /// The extra parts' share of the shared buffer budget ([`settings::lease`]).
    lease: Option<settings::Lease>,
    buf: Vec<u8>,
    /// Bytes accepted so far.
    total: u64,
    /// (upload id, the parts done, in order).
    upload: Option<(String, Vec<xml::Part>)>,
    /// Parts being sent, oldest first (they follow the ETags in `upload`).
    inflight: VecDeque<PartJob>,
    /// Set on failure / drop: parts in flight give up instead of retrying.
    stop: Arc<AtomicBool>,
    failed: Option<Error>,
    /// The host's size hint (`u64::MAX` = unknown: never resumed).
    size: u64,
    /// A resumed upload's parts on the server: number -> (size, ETag); each is used at most
    /// once, and only for the same bytes ([`Self::have`]).
    listed: HashMap<usize, (u64, String)>,
    /// The state file remembering this upload + this writer's lock on its id (any process):
    /// unfinished, it is kept for a resume.
    remembered: Option<(PathBuf, resume::Held)>,
    /// Parts the server already had (not sent again).
    pub(crate) skipped: usize,
}

impl Writer {
    pub(super) fn new(
        s3: Arc<Store>,
        (b, k): (&str, &str),
        (size, part): (u64, u64),
        parallel: usize,
    ) -> Self {
        Self {
            s3,
            bucket: b.to_owned(),
            key: k.to_owned(),
            part: part as usize,
            parallel,
            lease: None,
            buf: Vec::new(),
            total: 0,
            upload: None,
            inflight: VecDeque::new(),
            stop: Arc::default(),
            failed: None,
            size,
            listed: HashMap::new(),
            remembered: None,
            skipped: 0,
        }
    }

    /// The state file, when this upload may be remembered: a known size over one part, not
    /// a directory bucket (its parts carry CRC32s, not MD5 ETags).
    pub(super) fn resumable(&self) -> Option<PathBuf> {
        let p = self.s3.uploads.get()?;
        let big = self.size != u64::MAX && self.size > self.part as u64;
        (big && !crate::sign::express(&self.bucket)).then(|| p.clone())
    }

    /// A remembered upload of this object, size and part size whose parts the server lists
    /// (else it is aborted and forgotten); stale records of this connection are aborted.
    fn resume(&mut self) -> Option<String> {
        let p = self.resumable()?;
        let who = self.s3.c.identity();
        let (mine, stale) = resume::take(&p, &who, &self.bucket, &self.key, resume::now());
        for (r, held) in stale {
            self.s3.abort(&r.bucket, &r.key, &r.id);
            resume::forget(&p, &r.id, held);
        }
        let (r, held) = mine?;
        if (r.size, r.part) == (self.size, self.part as u64) {
            match self.list_parts(&r.id) {
                Ok(parts) => {
                    self.listed = parts;
                    self.remembered = Some((p, held));
                    return Some(r.id);
                }
                // a passing failure: keep the record for a later try, upload anew now
                Err(e) if e.status != abi::NOT_FOUND => return None,
                Err(_) => {} // NoSuchUpload: gone (expired / a lifecycle rule)
            }
        }
        self.s3.abort(&r.bucket, &r.key, &r.id); // given up: other bytes, or gone
        resume::forget(&p, &r.id, held);
        None
    }

    /// ListParts of upload `id` (paginated): number -> (size, ETag).
    fn list_parts(&self, id: &str) -> Result<HashMap<usize, (u64, String)>> {
        let mut out = HashMap::new();
        let mut marker: Option<String> = None;
        loop {
            let mut r = Req::new("GET", Some(&self.bucket), &self.key).q("uploadId", id);
            if let Some(m) = &marker {
                r = r.q("part-number-marker", m.as_str());
            }
            let text = self.s3.c.send_text(&r)?;
            let (parts, next) = xml::list_parts(&text).map_err(|m| Error::new(abi::IO, m))?;
            out.extend(parts.into_iter().map(|(n, etag, size)| (n, (size, etag))));
            match next {
                Some(m) if marker.as_ref() != Some(&m) && out.len() < MAX_PARTS => marker = Some(m),
                _ => return Ok(out),
            }
        }
    }

    /// CreateMultipartUpload; remembered when [`Self::resumable`].
    fn start(&mut self) -> Result<String> {
        let (b, k) = (Some(self.bucket.as_str()), self.key.as_str());
        let mut start = Req::new("POST", b, k).q("uploads", "").no_retry();
        if crate::sign::express(&self.bucket) {
            // the parts carry CRC32s (no Content-MD5 on directory buckets)
            start = start.h("x-amz-checksum-algorithm", "CRC32");
        }
        let text = self.s3.c.send_text(&start)?;
        let id = xml::upload_id(&text).map_err(|m| Error::new(abi::IO, m))?;
        if let Some(p) = self.resumable() {
            let r = resume::Record {
                who: self.s3.c.identity(),
                bucket: self.bucket.clone(),
                key: self.key.clone(),
                size: self.size,
                part: self.part as u64,
                id: id.clone(),
                at: resume::now(),
            };
            self.remembered = resume::remember(&p, &r).map(|held| (p, held));
        }
        Ok(id)
    }

    /// The server's ETag of part `n` when it holds exactly the bytes buffered now (size, and
    /// ETag = their MD5: the part went up with Content-MD5, so the server checked them).
    fn have(&mut self, n: usize) -> Option<String> {
        use md5::Digest;
        let (size, etag) = self.listed.remove(&n)?;
        if size != self.buf.len() as u64 {
            return None;
        }
        let md5: String = (md5::Md5::digest(&self.buf).iter())
            .map(|b| format!("{b:02x}"))
            .collect();
        etag.trim_matches('"')
            .eq_ignore_ascii_case(&md5)
            .then_some(etag)
    }

    /// The sticky error, if any.
    fn check(&self) -> Result<()> {
        self.failed.clone().map_or(Ok(()), Err)
    }

    /// Remembers `r`'s error (and stops the other parts).
    fn sticky<T>(&mut self, r: Result<T>) -> Result<T> {
        if let Err(e) = &r {
            self.stop.store(true, Relaxed);
            self.failed = Some(e.clone());
        }
        r
    }

    pub fn write(&mut self, mut data: &[u8]) -> Result<()> {
        self.check()?;
        self.total += data.len() as u64;
        while !data.is_empty() {
            let take = (self.part - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == self.part {
                let r = self.flush_part();
                self.sticky(r)?;
            }
        }
        Ok(())
    }

    /// Waits for the oldest part in flight and records its ETag.
    fn join_oldest(&mut self) -> Result<()> {
        let Some(h) = self.inflight.pop_front() else {
            return Ok(());
        };
        let etag = join(h)?;
        match self.upload.as_mut() {
            Some((_, etags)) => etags.push(etag),
            None => return Err(Error::new(abi::INTERNAL, "no upload")),
        }
        Ok(())
    }

    fn flush_part(&mut self) -> Result<()> {
        if self.upload.is_none() {
            let id = match self.resume() {
                Some(id) => id,
                None => self.start()?,
            };
            self.upload = Some((id, Vec::new()));
            // One part in flight always; more while the shared budget lasts (the part being
            // filled is outside it: `parallel_files` x part at most).
            let lease = settings::lease(self.part as u64, self.parallel.saturating_sub(1));
            self.parallel = 1 + lease.n;
            self.lease = Some(lease);
        }
        let done = self.upload.as_ref().map_or(0, |(_, etags)| etags.len());
        let n = done + self.inflight.len() + 1;
        if let Some(etag) = self.have(n) {
            // in order: the parts in flight before it first
            while !self.inflight.is_empty() {
                self.join_oldest()?;
            }
            if let Some((_, etags)) = self.upload.as_mut() {
                etags.push(xml::Part { etag, crc32: None });
            }
            self.buf.clear();
            self.skipped += 1;
            return Ok(());
        }
        let Some((id, etags)) = self.upload.as_mut() else {
            return Err(Error::new(abi::INTERNAL, "no upload"));
        };
        if n > MAX_PARTS {
            return Err(Error::new(
                abi::IO,
                "s3: object needs more than 10000 parts",
            ));
        }
        let at = (self.bucket.as_str(), self.key.as_str());
        if self.parallel <= 1 {
            let etag = upload_part(&self.s3, at, id, (n, &self.buf), &self.stop)?;
            etags.push(etag);
            self.buf.clear();
            return Ok(());
        }
        let id = id.clone();
        while self.inflight.len() >= self.parallel {
            self.join_oldest()?;
        }
        // the thread owns its part; a fresh buffer takes the next one
        let body = std::mem::replace(&mut self.buf, Vec::with_capacity(self.part));
        let (st, stop) = (Arc::clone(&self.s3), Arc::clone(&self.stop));
        let (b, k) = (self.bucket.clone(), self.key.clone());
        let h = std::thread::Builder::new()
            .name("s3-upload-part".into())
            .spawn(move || upload_part(&st, (&b, &k), &id, (n, &body), &stop))
            .map_err(|e| Error::new(abi::IO, format!("s3: upload thread: {e}")))?;
        self.inflight.push_back(h);
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        self.check()?;
        if self.upload.is_none() {
            return self.s3.put(&self.bucket, &self.key, &self.buf);
        }
        let r = self.complete();
        self.sticky(r)
    }

    /// Last part, the parts in flight, CompleteMultipartUpload.
    fn complete(&mut self) -> Result<()> {
        if !self.buf.is_empty() {
            self.flush_part()?;
        }
        while !self.inflight.is_empty() {
            self.join_oldest()?;
        }
        if let Some((id, etags)) = &self.upload {
            let body = xml::complete_body(etags);
            let r = self.s3.c.send_text(
                &Req::new("POST", Some(&self.bucket), &self.key)
                    .q("uploadId", id.as_str())
                    .body(body.as_bytes()),
            );
            // A retried Complete whose first response was lost: the upload is already gone
            // (NoSuchUpload). Ours only if the object's ETag is the multipart ETag of exactly
            // our parts (another writer may have completed this id): never from the size alone.
            // IO, not NOT_FOUND: if it cannot be proven it is a failed upload, not a missing file.
            let lost = match r {
                Err(e) if e.status == abi::NOT_FOUND => Some(Error {
                    status: abi::IO,
                    ..e
                }),
                r => r.map(|_| None)?,
            };
            if let Some(e) = &lost {
                let at = (self.bucket.as_str(), self.key.as_str());
                self.s3.proven(at, self.total, etags, e)?;
            }
            // Confirmed only when the object is there with every byte written: a host move
            // deletes its source after this.
            let size = self.s3.head(&self.bucket, &self.key)?.map(|o| o.size);
            if size != Some(self.total) {
                let scheme = self.s3.c.flavor().scheme();
                let (b, k, n) = (&self.bucket, &self.key, self.total);
                return Err(lost.unwrap_or_else(|| {
                    let msg =
                        format!("{scheme}: {b}/{k}: uploaded {n} bytes, the object has {size:?}");
                    Error::new(abi::IO, msg)
                }));
            }
        }
        // completed: nothing to abort or resume
        if let (Some((id, _)), Some((p, held))) = (self.upload.take(), self.remembered.take()) {
            resume::forget(&p, &id, held);
        }
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // no more retries; parts still on the wire could land after the abort and keep the
        // upload alive, so wait for them (at most one attempt each)
        self.stop.store(true, Relaxed);
        for h in self.inflight.drain(..) {
            let _ = h.join();
        }
        // remembered: its parts stay for the next upload of these bytes ([`resume`]); the
        // lock on its id goes with `remembered`
        if let (Some((id, _)), None) = (self.upload.take(), &self.remembered) {
            self.s3.abort(&self.bucket, &self.key, &id);
        }
    }
}

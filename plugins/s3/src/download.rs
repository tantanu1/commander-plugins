//! Parallel ranged downloads: an object with more than one chunk left after the read offset is
//! fetched by up to `download_parallel` workers (`Range` + `If-Match` per chunk) and handed to
//! the read stream in order. At most `download_parallel` chunks are in flight / buffered
//! besides the one being read (reorder window). A body that breaks off or stalls goes on where
//! it stopped, pinned to the ETag ([`Resume`]).
use crate::client::{Error, Req, Resp, Result, Stop};
use crate::fs::Store;
use crate::lock;
use crate::settings::{self, Tuning};
use commander_plugin_abi::{self as abi, glue::Cancel};
use std::collections::HashMap;
use std::io::{self, Cursor, Read};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{Receiver, RecvTimeoutError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

/// An attempt that brought less than this made no progress.
const PROGRESS: usize = 64 << 10;
/// How often a reader waiting for a chunk polls the host's cancel flag.
const POLL: Duration = Duration::from_millis(50);
const CHANGED: &str = "object changed during the download";
const NO_ETAG: &str = "the server left out the ETag, so this part may be of another version";

/// The host's cancel callback, shared by the parts of one read stream. Only called inside the
/// host's own calls (it points into its job), never from our threads.
pub type Flag = Arc<Mutex<Cancel>>;

pub fn stopped(c: Option<&Flag>) -> bool {
    c.is_some_and(|c| lock(c)())
}

fn header<'a>(resp: &'a Resp, name: &str) -> Option<&'a str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

/// `Content-Range: bytes a-b/total` -> (a, total). `None` for a total of `*` too: without the
/// size, a short body or another version's could pass for the whole object.
fn content_range(resp: &Resp) -> Option<(u64, u64)> {
    let (range, total) = header(resp, "content-range")?
        .strip_prefix("bytes ")?
        .split_once('/')?;
    Some((range.split_once('-')?.0.parse().ok()?, total.parse().ok()?))
}

/// The ETag byte ranges can be pinned to (If-Match compares strongly: never a weak one).
fn strong_etag(resp: &Resp) -> Option<String> {
    header(resp, "etag")
        .filter(|t| !t.starts_with("W/"))
        .map(str::to_owned)
}

/// Where the object ends, by a 206's Content-Range or a 200's length.
fn total(resp: &Resp) -> Option<u64> {
    match resp.status().as_u16() {
        206 => Some(content_range(resp)?.1),
        _ => header(resp, "content-length")?.parse().ok(),
    }
}

fn body(r: Resp) -> Box<dyn Read + Send> {
    Box::new(r.into_body().into_reader())
}

/// Worth another attempt: network / body errors and 5xx (permanent ones carry their status).
fn transient(e: &Error) -> bool {
    e.status == abi::IO && (e.http == 0 || e.http >= 500)
}

fn io_err(e: Error) -> io::Error {
    io::Error::other(e.msg)
}

/// The read stream for the response to `Range: bytes=<offset>-<offset + chunk - 1>`: the
/// response itself when it holds the whole rest, parallel chunks when there is more, `None`
/// when the server sent no size or strong ETag to pin the chunks to (caller: a plain GET).
pub fn stream(
    store: &Arc<Store>,
    (bucket, key): (&str, &str),
    (offset, tune): (u64, Tuning),
    resp: Resp,
    cancelled: Option<Flag>,
) -> Result<Option<Box<dyn Read + Send>>> {
    let st = resp.status().as_u16();
    let total = match (st, content_range(&resp)) {
        (206, Some((a, total))) if a == offset => total,
        (206, _) => return Ok(None),
        // Range ignored: the whole object
        _ if offset == 0 => {
            let at = (offset, tune);
            return Ok(Some(single(store, (bucket, key), at, resp, cancelled)));
        }
        _ => {
            let msg = format!("s3: {bucket}/{key}: server ignored the Range request (HTTP {st})");
            return Err(Error::new(abi::IO, msg));
        }
    };
    let plan = Plan {
        start: offset,
        total,
        chunk: tune.chunk,
    };
    if plan.count() <= 1 {
        let at = (offset, tune);
        return Ok(Some(single(store, (bucket, key), at, resp, cancelled)));
    }
    let obj = Obj::new(store, (bucket, key), tune, &resp);
    if obj.etag.is_none() {
        return Ok(None);
    }
    // Buffers from the shared budget: one per worker + the chunk being read. Less than two
    // left (many large files at once): one plain GET streams it, nothing buffered.
    let want = tune.parallel.min(plan.count() as usize - 1) + 1;
    let lease = settings::lease(plan.chunk, want);
    if lease.n < 2 {
        return Ok(None);
    }
    let first = Resume::new(obj.clone(), offset, Some(plan.range(0).1), body(resp));
    let first = Box::new(Pump::start(first, cancelled.clone()));
    let p = Parallel::start(obj, plan, lease, first, cancelled)?;
    Ok(Some(Box::new(p)))
}

/// The read stream over one GET's response (`resp`, from `offset` to the object's end).
pub fn single(
    store: &Arc<Store>,
    name: (&str, &str),
    (offset, tune): (u64, Tuning),
    resp: Resp,
    cancelled: Option<Flag>,
) -> Box<dyn Read + Send> {
    let (obj, end) = (Obj::new(store, name, tune, &resp), total(&resp));
    let mut r = Resume::new(obj, offset, end, body(resp));
    // No [`Pump`]: a thread per small file, or every byte handed over, costs speed. A cancel
    // during a stall is seen once the stall limit ends it.
    r.stop = Box::new(move || stopped(cancelled.as_ref()));
    Box::new(r)
}

/// Byte range `start..total` in `chunk`-sized pieces.
#[derive(Debug, Clone, Copy)]
struct Plan {
    start: u64,
    total: u64,
    chunk: u64,
}

impl Plan {
    fn count(&self) -> u64 {
        (self.total.saturating_sub(self.start)).div_ceil(self.chunk)
    }

    fn range(&self, i: u64) -> (u64, u64) {
        let a = self.start + i * self.chunk;
        (a, (a + self.chunk).min(self.total))
    }
}

/// One object, pinned to the ETag of the first response.
#[derive(Clone)]
struct Obj {
    store: Arc<Store>,
    bucket: String,
    key: String,
    /// `None`: the server sent no strong one, so parts of two versions could not be told apart.
    etag: Option<String>,
    /// The whole object's size, if told.
    total: Option<u64>,
    /// [`Tuning::tries`].
    tries: u32,
}

impl Obj {
    fn new(store: &Arc<Store>, (bucket, key): (&str, &str), tune: Tuning, first: &Resp) -> Self {
        Self {
            store: Arc::clone(store),
            bucket: bucket.to_owned(),
            key: key.to_owned(),
            etag: strong_etag(first),
            total: total(first),
            tries: tune.tries,
        }
    }

    fn err(&self, http: u16, why: &str) -> Error {
        Error {
            status: abi::IO,
            msg: format!("s3: {}/{}: {why}", self.bucket, self.key),
            http,
        }
    }

    /// GET bytes `a..b` (`None` = to the end), only while the object still has our ETag.
    fn get(&self, a: u64, b: Option<u64>, stop: &dyn Stop) -> Result<Resp> {
        let mut r = Req::new("GET", Some(&self.bucket), &self.key).stop(stop);
        r = match b {
            Some(b) => r.h("range", format!("bytes={a}-{}", b - 1)),
            None if a > 0 => r.h("range", format!("bytes={a}-")),
            None => r,
        };
        if let Some(t) = &self.etag {
            r = r.h("if-match", t.as_str());
        }
        let resp = match self.store.c.send(&r) {
            Err(e) if e.http == 412 => return Err(self.err(412, CHANGED)),
            r => r?,
        };
        if let Some(ours) = &self.etag {
            // The same ETag for another size: not our version either.
            let resized = total(&resp).zip(self.total).is_some_and(|(t, n)| t != n);
            match header(&resp, "etag") {
                Some(t) if t == ours && !resized => {}
                // A server that ignores If-Match. A 206 must name the ETag (RFC 9110 15.3.7);
                // a 200 without one could be another version beside the chunks as well.
                None if !resized => return Err(self.err(resp.status().as_u16(), NO_ETAG)),
                _ => return Err(self.err(412, CHANGED)),
            }
        }
        match (resp.status().as_u16(), content_range(&resp)) {
            (206, Some((s, _))) if s == a => Ok(resp),
            (200, _) if a == 0 => Ok(resp), // Range ignored: the whole object
            (st, _) => Err(self.err(st, "server ignored the Range request")),
        }
    }

    /// Bytes `a..b`. A broken or short body resumes where it stopped; fails on a permanent
    /// error, a cancel, or after `tries` attempts in a row without progress.
    fn fetch(&self, a: u64, b: u64, stop: &dyn Fn() -> bool) -> Result<Vec<u8>> {
        let len = (b - a) as usize;
        let mut buf = Vec::with_capacity(len);
        let mut idle = 0;
        loop {
            let before = buf.len();
            let got = self
                .get(a + before as u64, Some(b), &stop)
                .and_then(|resp| self.fill(resp, &mut buf, len, stop));
            if buf.len() == len {
                return Ok(buf);
            }
            if stop() {
                return Err(Error::new(abi::CANCELLED, "cancelled"));
            }
            let e = match got {
                Err(e) if !transient(&e) => return Err(e),
                Err(e) => e,
                Ok(()) => self.err(0, "connection closed early"),
            };
            idle = if buf.len() - before >= PROGRESS {
                0
            } else {
                idle + 1
            };
            if idle == self.tries {
                return Err(e);
            }
        }
    }

    /// Appends the body to `buf` (at most `len` bytes in all); stops early on `stop`.
    fn fill(
        &self,
        resp: Resp,
        buf: &mut Vec<u8>,
        len: usize,
        stop: &dyn Fn() -> bool,
    ) -> Result<()> {
        let mut body = resp.into_body().into_reader();
        let mut at = buf.len();
        buf.resize(len, 0);
        let r = loop {
            if at == len || stop() {
                break Ok(());
            }
            match body.read(&mut buf[at..]) {
                Ok(0) => break Ok(()),
                Ok(n) => at += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => break Err(self.err(0, &format!("read: {e}"))),
            }
        };
        buf.truncate(at);
        r
    }
}

/// One GET's body. When it breaks off or stalls ([`Tuning::stall`]) the rest is asked for again,
/// by the rules of [`Obj::fetch`]. Without an ETag, or a size (GCS unpacks gzip objects on the
/// way: its ranges could count other bytes), only a stream nothing was read from yet starts
/// anew; a later break is an error.
struct Resume {
    obj: Obj,
    cur: Box<dyn Read + Send>,
    /// Absolute offsets: first byte of the stream, next byte, end (`None` = not told).
    start: u64,
    pos: u64,
    end: Option<u64>,
    /// `pos` at the last break, and the breaks in a row without [`PROGRESS`].
    mark: u64,
    idle: u32,
    stop: Cancel,
}

impl Resume {
    fn new(obj: Obj, start: u64, end: Option<u64>, cur: Box<dyn Read + Send>) -> Self {
        Self {
            obj,
            cur,
            start,
            pos: start,
            end,
            mark: start,
            idle: 0,
            stop: Box::new(|| false),
        }
    }

    /// A new response from `pos` on; `why` the last one ended.
    fn reopen(&mut self, why: &str) -> Result<()> {
        let mut why = self.obj.err(0, &format!("read: {why}"));
        let pinned = self.obj.etag.is_some() && self.end.is_some();
        if !pinned && self.pos > self.start {
            why.msg += " (not resumed: the server sent no ETag or no size)";
            return Err(why);
        }
        if self.pos - self.mark >= PROGRESS as u64 {
            self.idle = 0;
        }
        self.mark = self.pos;
        while self.idle < self.obj.tries {
            if (self.stop)() {
                return Err(Error::new(abi::CANCELLED, "cancelled"));
            }
            self.idle += 1;
            match self.obj.get(self.pos, self.end, &self.stop) {
                Ok(resp) => {
                    if !pinned {
                        self.end = total(&resp); // maybe another version: its own size
                    }
                    self.cur = body(resp);
                    return Ok(());
                }
                Err(e) if !transient(&e) => return Err(e),
                Err(e) => why = e,
            }
        }
        Err(why)
    }
}

impl Read for Resume {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let why = match self.cur.read(out) {
                Ok(0) if self.end.is_none() => return Ok(0),
                Ok(0) | Err(_) if self.end.is_some_and(|e| self.pos >= e) => return Ok(0),
                Ok(0) => "connection closed early".to_owned(),
                Ok(n) => {
                    // a 200 to a chunk's range goes on past the chunk
                    let left = self.end.map_or(u64::MAX, |e| e.saturating_sub(self.pos));
                    let n = n.min(usize::try_from(left).unwrap_or(usize::MAX));
                    self.pos += n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => e.to_string(),
            };
            self.reopen(&why).map_err(io_err)?;
        }
    }
}

/// A [`Resume`] read on a thread of its own, so a cancel ends a read that waits for a silent
/// server (the thread goes when its read does). For chunk 0 of a big object.
struct Pump {
    /// Pieces in order; an empty one = the end.
    rx: Receiver<io::Result<Vec<u8>>>,
    piece: Cursor<Vec<u8>>,
    stop: Arc<AtomicBool>,
    cancelled: Option<Flag>,
    done: bool,
}

impl Pump {
    /// Bytes per piece (the first one holds what came first), and pieces read ahead.
    const PIECE: usize = 512 << 10;
    const AHEAD: usize = 2;

    fn start(mut src: Resume, cancelled: Option<Flag>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        src.stop = Box::new(move || s.load(Relaxed));
        let (tx, rx) = sync_channel(Self::AHEAD);
        // No thread: `tx` is gone, which the first read reports.
        let _ = std::thread::Builder::new()
            .name("s3-read".into())
            .spawn(move || {
                let mut first = vec![0; 64 << 10];
                let mut got = src.read(&mut first).map(|n| {
                    first.truncate(n);
                    first
                });
                loop {
                    let last = got.as_ref().map_or(true, Vec::is_empty);
                    if tx.send(got).is_err() || last {
                        return;
                    }
                    // Whole pieces from here on: few handovers between the threads.
                    let mut buf = Vec::with_capacity(Self::PIECE);
                    let mut piece = src.by_ref().take(Self::PIECE as u64);
                    got = piece.read_to_end(&mut buf).map(|_| buf);
                }
            });
        Self {
            rx,
            piece: Cursor::default(),
            stop,
            cancelled,
            done: false,
        }
    }
}

impl Read for Pump {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.piece.read(out)?;
            if n > 0 || out.is_empty() || self.done {
                return Ok(n);
            }
            if stopped(self.cancelled.as_ref()) {
                self.stop.store(true, Relaxed);
                return Err(io::Error::other("cancelled"));
            }
            match self.rx.recv_timeout(POLL) {
                Ok(p) => {
                    self.piece = Cursor::new(p?);
                    self.done = self.piece.get_ref().is_empty();
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::Error::other("s3: the read thread ended early"));
                }
            }
        }
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
    }
}

/// Window state shared by the reader and its workers.
#[derive(Default)]
struct State {
    /// Next chunk a worker takes.
    next: u64,
    /// Chunk the reader holds or waits for: workers take chunks up to `base + window`, so
    /// `window` chunks are in flight / buffered besides the one being read.
    base: u64,
    /// Fetched chunks the reader hasn't reached yet.
    done: HashMap<u64, Result<Vec<u8>>>,
}

struct Shared {
    st: Mutex<State>,
    cv: Condvar,
    stop: AtomicBool,
    window: u64,
}

impl Shared {
    /// Next chunk to fetch, waiting while it is a window ahead of the reader. None = done.
    fn claim(&self, count: u64) -> Option<u64> {
        let mut st = lock(&self.st);
        loop {
            if self.stop.load(Relaxed) || st.next >= count {
                return None;
            }
            if st.next <= st.base + self.window {
                st.next += 1;
                return Some(st.next - 1);
            }
            st = self.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Stop the workers (they quit after their current read) and drop the buffers.
    fn halt(&self) {
        self.stop.store(true, Relaxed);
        lock(&self.st).done.clear();
        self.cv.notify_all();
    }
}

fn worker(obj: &Obj, sh: &Shared, plan: Plan) {
    while let Some(i) = sh.claim(plan.count()) {
        let (a, b) = plan.range(i);
        // a panic must still deliver the chunk (as an error), or the reader waits forever
        let got = catch_unwind(AssertUnwindSafe(|| {
            obj.fetch(a, b, &|| sh.stop.load(Relaxed))
        }))
        .unwrap_or_else(|_| Err(Error::new(abi::INTERNAL, "s3: download worker panicked")));
        let mut st = lock(&sh.st);
        if sh.stop.load(Relaxed) {
            return;
        }
        st.done.insert(i, got);
        sh.cv.notify_all();
    }
}

/// In-order read stream over the chunks: chunk 0 straight from the first response, the rest
/// from the workers.
struct Parallel {
    sh: Arc<Shared>,
    plan: Plan,
    /// Current chunk, its source, next byte and end (absolute offsets).
    i: u64,
    cur: Box<dyn Read + Send>,
    pos: u64,
    end: u64,
    cancelled: Option<Flag>,
    /// First error: every later read repeats it (never skips a chunk).
    failed: Option<String>,
    /// The buffers' share of the budget: `n - 1` workers + the chunk being read.
    _lease: settings::Lease,
}

impl Parallel {
    /// `lease.n - 1` workers (`n` >= 2) for chunks 1.. ; chunk 0 is read from `first`.
    fn start(
        obj: Obj,
        plan: Plan,
        lease: settings::Lease,
        first: Box<dyn Read + Send>,
        cancelled: Option<Flag>,
    ) -> Result<Self> {
        let (obj, window) = (Arc::new(obj), lease.n.saturating_sub(1).max(1) as u64);
        let sh = Arc::new(Shared {
            st: Mutex::new(State {
                next: 1,
                ..State::default()
            }),
            cv: Condvar::new(),
            stop: AtomicBool::new(false),
            window,
        });
        for _ in 0..window.min(plan.count() - 1) {
            let (o, s) = (Arc::clone(&obj), Arc::clone(&sh));
            let spawned = std::thread::Builder::new()
                .name("s3-get".into())
                .spawn(move || worker(&o, &s, plan));
            if let Err(e) = spawned {
                sh.halt();
                return Err(Error::new(abi::IO, format!("s3: download thread: {e}")));
            }
        }
        let (pos, end) = plan.range(0);
        Ok(Self {
            sh,
            plan,
            i: 0,
            cur: first,
            pos,
            end,
            cancelled,
            failed: None,
            _lease: lease,
        })
    }

    fn cancel(&self) -> io::Error {
        self.sh.halt();
        io::Error::other("cancelled")
    }

    /// Chunk `i` once a worker has it (polls the cancel flag meanwhile).
    fn wait(&self, i: u64) -> io::Result<Vec<u8>> {
        let mut st = lock(&self.sh.st);
        st.base = i;
        self.sh.cv.notify_all();
        loop {
            if stopped(self.cancelled.as_ref()) {
                drop(st);
                return Err(self.cancel());
            }
            if let Some(r) = st.done.remove(&i) {
                return r.map_err(io_err);
            }
            st = crate::wait_timeout(&self.sh.cv, st, POLL);
        }
    }
}

impl Read for Parallel {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if let Some(m) = &self.failed {
            return Err(io::Error::other(m.clone()));
        }
        let r = self.next_bytes(out);
        if let Err(e) = &r {
            self.failed = Some(e.to_string());
            self.sh.halt();
        }
        r
    }
}

impl Parallel {
    fn next_bytes(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if stopped(self.cancelled.as_ref()) {
                return Err(self.cancel());
            }
            if self.pos < self.end {
                let n = self.cur.read(out)?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into()); // never a skipped byte
                }
                self.pos += n as u64;
                return Ok(n);
            }
            if self.i + 1 >= self.plan.count() {
                return Ok(0);
            }
            self.cur = Box::new(io::empty()); // free it before waiting
            self.i += 1;
            let data = self.wait(self.i)?;
            (self.pos, self.end) = self.plan.range(self.i);
            self.cur = Box::new(Cursor::new(data));
        }
    }
}

impl Drop for Parallel {
    fn drop(&mut self) {
        self.sh.halt();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Client;
    use crate::config::Config;
    use crate::settings::MIB;
    use crate::sign::Creds;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::Instant;

    /// What the fake does with one ranged request (after the `hook`).
    #[derive(Clone, Copy, PartialEq)]
    enum Act {
        Serve,
        /// Send half the body, then close (a connection reset mid-body).
        Cut,
        /// Send that many body bytes, then nothing more until the client leaves. One still
        /// there after 30 s has no limit: logged as a request, so that the test fails.
        Stall(usize),
        Status(u16),
    }

    type Hook = Box<dyn Fn(&Fake, u64, usize) -> Act + Send + Sync>;

    /// Fake S3 object `b/k`: one thread per connection, so parallel ranges really overlap.
    struct Fake {
        data: Vec<u8>,
        etag: Mutex<String>,
        /// Honour `If-Match` (412); off = a server that ignores it.
        if_match: bool,
        ranges: bool,
        send_etag: bool,
        send_length: bool,
        /// Content-Range claims a start one byte off.
        wrong_start: bool,
        /// Total any 206 but the first from byte 0 names (`None` = the true one).
        later_total: Option<&'static str>,
        /// Pause per 16 KiB piece sent (bench only).
        throttle: Option<Duration>,
        /// (range start, If-Match) per request; range starts fully served.
        log: Mutex<Vec<(u64, Option<String>)>>,
        served: Mutex<Vec<u64>>,
        cv: Condvar,
        /// (fake, range start, earlier requests for that start) -> action.
        hook: Hook,
    }

    fn data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 + i / 251) as u8).collect()
    }

    impl Fake {
        fn new(n: usize, hook: impl Fn(&Fake, u64, usize) -> Act + Send + Sync + 'static) -> Self {
            Self {
                data: data(n),
                etag: Mutex::new("\"v1\"".into()),
                if_match: true,
                ranges: true,
                send_etag: true,
                send_length: true,
                wrong_start: false,
                later_total: None,
                throttle: None,
                log: Mutex::default(),
                served: Mutex::default(),
                cv: Condvar::new(),
                hook: Box::new(hook),
            }
        }

        /// Blocks until `start` was served (10 s cap: then the test fails on its own).
        fn wait_served(&self, start: u64) {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut s = lock(&self.served);
            while !s.contains(&start) && Instant::now() < deadline {
                s = self.cv.wait_timeout(s, POLL).unwrap().0;
            }
        }

        fn starts(&self) -> Vec<u64> {
            lock(&self.log).iter().map(|l| l.0).collect()
        }

        fn handle(&self, s: TcpStream) {
            let mut r = BufReader::new(&s);
            let (mut range, mut im) = (None, None);
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                let (k, v) = h.split_once(':').unwrap_or_default();
                let v = v.trim().to_owned();
                match k.to_ascii_lowercase().as_str() {
                    "range" => range = Some(v),
                    "if-match" => im = Some(v),
                    _ => {}
                }
            }
            let len = self.data.len() as u64;
            let (a, b) = match range.as_deref().and_then(|r| r.strip_prefix("bytes=")) {
                Some(r) if self.ranges => {
                    let (a, b) = r.split_once('-').unwrap();
                    let a: u64 = a.parse().unwrap();
                    (a, b.parse().map_or(len, |b: u64| (b + 1).min(len)))
                }
                _ => (0, len),
            };
            let tries = {
                let mut log = lock(&self.log);
                log.push((a, im.clone()));
                log.iter().filter(|l| l.0 == a).count() - 1
            };
            let act = (self.hook)(self, a, tries);
            let etag = lock(&self.etag).clone();
            let code = match act {
                Act::Status(c) => c,
                _ if self.if_match && im.is_some_and(|m| m != etag) => 412,
                _ if a >= len => 416,
                _ if range.is_some() && self.ranges => 206,
                _ => 200,
            };
            let mut w = &s;
            let mut head = format!("HTTP/1.1 {code} X\r\nConnection: close\r\n");
            if self.send_etag && !etag.is_empty() {
                head += &format!("ETag: {etag}\r\n");
            }
            if code >= 300 {
                let _ = write!(w, "{head}Content-Length: 0\r\n\r\n");
                return;
            }
            if code == 206 {
                let s = a + u64::from(self.wrong_start);
                let total = self
                    .later_total
                    .filter(|_| a > 0 || tries > 0)
                    .map(str::to_owned);
                let total = total.unwrap_or_else(|| len.to_string());
                head += &format!("Content-Range: bytes {s}-{}/{total}\r\n", b - 1);
            }
            let body = &self.data[a as usize..b as usize];
            if self.send_length {
                head += &format!("Content-Length: {}\r\n", body.len());
            }
            let _ = write!(w, "{head}\r\n");
            let body = match act {
                Act::Cut => &body[..body.len() / 2],
                Act::Stall(n) => &body[..n],
                _ => body,
            };
            for piece in body.chunks(16 << 10) {
                if w.write_all(piece).is_err() {
                    return;
                }
                if let Some(t) = self.throttle {
                    std::thread::sleep(t);
                }
            }
            let _ = w.flush();
            if let Act::Stall(_) = act {
                let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
                let waits = [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut];
                if r.read(&mut [0]).is_err_and(|e| waits.contains(&e.kind())) {
                    lock(&self.log).push((0, Some("no limit".into())));
                }
            }
            if act == Act::Serve {
                lock(&self.served).push(a);
                self.cv.notify_all();
            }
        }
    }

    /// Starts `fake`; a store for it with `parallel` workers and `chunk`-byte chunks.
    fn store(fake: &Arc<Fake>, parallel: usize, chunk: u64) -> Arc<Store> {
        let tuning = Tuning {
            parallel,
            chunk,
            ..Tuning::default()
        };
        store_with(fake, tuning)
    }

    /// [`store`] that takes a server silent for 4 s for gone (less: a busy machine fails).
    fn hasty(fake: &Arc<Fake>, parallel: usize, chunk: u64) -> Arc<Store> {
        let limit = Duration::from_secs(4);
        let tuning = Tuning {
            parallel,
            chunk,
            response: limit,
            stall: limit,
            ..Tuning::default()
        };
        store_with(fake, tuning)
    }

    fn store_with(fake: &Arc<Fake>, tuning: Tuning) -> Arc<Store> {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let f = Arc::clone(fake);
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let f = Arc::clone(&f);
                std::thread::spawn(move || f.handle(s));
            }
        });
        let cfg = Config {
            flavor: crate::config::Flavor::S3,
            auth: crate::config::Auth::Keys(Creds {
                access_key: "a".into(),
                secret_key: "s".into(),
                token: None,
            }),
            region: "us-east-1".into(),
            endpoint: Some(url),
            path_style: true,
            profile: "p".into(),
            login: Vec::new(),
        };
        Arc::new(Store::new(Client::new(cfg, Some(tuning))))
    }

    fn never() -> Cancel {
        Box::new(|| false)
    }

    fn read_all(st: &Arc<Store>, offset: u64) -> std::result::Result<Vec<u8>, String> {
        let mut r = st
            .reader("b", "k", offset, Some(never()))
            .map_err(|e| e.msg)?;
        let mut v = Vec::new();
        r.read_to_end(&mut v).map_err(|e| e.to_string())?;
        Ok(v)
    }

    fn serve(_: &Fake, _: u64, _: usize) -> Act {
        Act::Serve
    }

    #[test]
    fn large_object_in_parallel_ranges_is_byte_identical() {
        let fake = Arc::new(Fake::new(10_000, serve));
        let st = store(&fake, 4, 1000);
        assert!(read_all(&st, 0).unwrap() == fake.data);
        let mut starts = fake.starts();
        starts.sort_unstable();
        assert_eq!(starts, (0..10).map(|i| i * 1000).collect::<Vec<_>>());
        // the first request learns the ETag; every other range is pinned to it
        for (a, im) in lock(&fake.log).iter() {
            assert_eq!(im.as_deref(), (*a > 0).then_some("\"v1\""), "range {a}");
        }
    }

    #[test]
    fn out_of_order_completion_is_reassembled() {
        // chunk 1 is answered only after chunk 3 was served
        let fake = Arc::new(Fake::new(5_000, |f, a, _| {
            if a == 1000 {
                f.wait_served(3000);
            }
            Act::Serve
        }));
        let st = store(&fake, 3, 1000);
        assert!(read_all(&st, 0).unwrap() == fake.data);
        // `served` is pushed by the server thread after its last byte is flushed, which can
        // land after the client has read everything: wait for the record, don't race it.
        fake.wait_served(1000);
        fake.wait_served(3000);
        let served = lock(&fake.served).clone();
        let pos = |a| served.iter().position(|&s| s == a).unwrap();
        assert!(pos(3000) < pos(1000), "{served:?}");
    }

    #[test]
    fn a_broken_chunk_resumes_and_a_5xx_is_retried() {
        let fake = Arc::new(Fake::new(6_000, |_, a, tries| match (a, tries) {
            (0 | 3000, 0) => Act::Cut,
            (5000, 0) => Act::Status(503),
            _ => Act::Serve,
        }));
        let st = store(&fake, 4, 1000);
        assert!(read_all(&st, 0).unwrap() == fake.data);
        let starts = fake.starts();
        // chunk 0 (streamed) and chunk 3 resumed at their halves; chunk 5 asked twice
        assert!(
            starts.contains(&500) && starts.contains(&3500),
            "{starts:?}"
        );
        assert_eq!(starts.iter().filter(|&&a| a == 5000).count(), 2);
    }

    #[test]
    fn a_chunk_that_keeps_breaking_fails() {
        let fake = Arc::new(Fake::new(3_000, |_, a, _| match a {
            0 => Act::Serve,
            _ => Act::Cut,
        }));
        let st = store(&fake, 2, 1000);
        let mut r = st.reader("b", "k", 0, Some(never())).unwrap();
        let e = r.read_to_end(&mut Vec::new()).unwrap_err().to_string();
        assert!(e.contains("s3: b/k:"), "{e}");
        let again = r.read(&mut [0; 10]).unwrap_err().to_string();
        assert_eq!(again, e, "sticky: a retried read never skips the chunk");
    }

    #[test]
    fn object_changed_mid_download_fails() {
        for if_match in [true, false] {
            let mut fake = Fake::new(4_000, |f, a, _| {
                if a == 2000 {
                    *lock(&f.etag) = "\"v2\"".into();
                }
                Act::Serve
            });
            fake.if_match = if_match;
            let fake = Arc::new(fake);
            let st = store(&fake, 2, 1000);
            let e = read_all(&st, 0).unwrap_err();
            assert!(
                e.ends_with("s3: b/k: object changed during the download"),
                "{e}"
            );
        }
    }

    /// `f` for every case, each on its own thread (they mostly wait for a stall limit).
    fn at_once<T: Send>(cases: impl IntoIterator<Item = T>, f: impl Fn(T) + Sync) {
        let f = &f;
        std::thread::scope(|s| {
            for c in cases {
                s.spawn(move || f(c));
            }
        });
    }

    const NO_RANGE: &str = "server ignored the Range request";
    /// (what, parallel, object size): chunks are 1000 bytes.
    const KINDS: [(&str, usize, usize); 3] =
        [("small", 4, 900), ("plain", 1, 3000), ("chunk 0", 4, 3000)];

    #[test]
    fn a_stalled_body_goes_on_where_it_stopped() {
        at_once(KINDS, |(what, parallel, size)| {
            let fake = Arc::new(Fake::new(size, |_, a, _| match a {
                0 => Act::Stall(400),
                _ => Act::Serve,
            }));
            let st = hasty(&fake, parallel, 1000);
            assert!(read_all(&st, 0).unwrap() == fake.data, "{what}");
            let log = lock(&fake.log);
            let rest: Vec<_> = log.iter().filter(|l| l.0 == 400).collect();
            assert_eq!(rest, [&(400, Some("\"v1\"".to_owned()))], "{what}");
            assert_eq!(log.iter().filter(|l| l.0 == 0).count(), 1, "{what}");
        });
    }

    #[test]
    fn a_stalled_body_never_goes_on_in_another_version() {
        at_once([true, false], |if_match| {
            at_once(KINDS, |(what, parallel, size)| {
                let mut fake = Fake::new(size, |f, a, _| match a {
                    0 => Act::Stall(400),
                    400 => {
                        *lock(&f.etag) = "\"v2\"".into();
                        Act::Serve
                    }
                    _ => Act::Serve,
                });
                fake.if_match = if_match;
                let fake = Arc::new(fake);
                let e = read_all(&hasty(&fake, parallel, 1000), 0).unwrap_err();
                assert!(e.ends_with(CHANGED), "{what}: {e}");
            });
        });
    }

    #[test]
    fn a_resumed_part_of_another_size_is_another_version() {
        for (what, parallel, size) in KINDS {
            for named in ["5000", "*"] {
                let mut fake = Fake::new(size, |_, a, _| match a {
                    0 => Act::Cut,
                    _ => Act::Serve,
                });
                fake.later_total = Some(named);
                let fake = Arc::new(fake);
                let got = read_all(&store(&fake, parallel, 1000), 0);
                let e = got.map(|d| d.len()).expect_err(what);
                let why = if named == "*" { NO_RANGE } else { CHANGED };
                assert!(e.ends_with(why), "{what}: {e}");
            }
        }
    }

    #[test]
    fn a_restart_of_unknown_size_never_passes_a_short_body_for_the_object() {
        at_once(["", "W/\"v1\""], |etag| {
            // nothing of the first body; then half of one, ended like a whole one
            let mut fake = Fake::new(900, |_, _, tries| match tries {
                0 => Act::Stall(0),
                _ => Act::Cut,
            });
            fake.etag = Mutex::new(etag.into());
            fake.send_length = false;
            fake.later_total = Some("*");
            let got = read_all(&hasty(&Arc::new(fake), 4, 1000), 0);
            let e = got.map(|d| d.len()).expect_err(etag);
            assert!(e.ends_with(NO_RANGE), "{etag}: {e}");
        });
    }

    #[test]
    fn a_resumed_part_without_an_etag_is_refused() {
        for (what, parallel, size) in KINDS {
            for named in [None, Some("*")] {
                // maybe another version from the break on, by a server that ignores If-Match
                let mut fake = Fake::new(size, |f, a, _| match a {
                    0 => Act::Cut,
                    _ => {
                        lock(&f.etag).clear();
                        Act::Serve
                    }
                });
                fake.if_match = false;
                fake.later_total = named;
                let got = read_all(&store(&Arc::new(fake), parallel, 1000), 0);
                let e = got.map(|d| d.len()).expect_err(what);
                assert!(e.ends_with(NO_ETAG), "{what}: {e}");
            }
        }
        // chunk 0 asked for again, answered with the whole object
        let mut fake = Fake::new(3000, serve);
        (fake.ranges, fake.send_etag, fake.if_match) = (false, false, false);
        let st = store(&Arc::new(fake), 4, 1000);
        let e = obj(&st).get(0, Some(1000), &|| false).err().unwrap();
        assert!(e.msg.ends_with(NO_ETAG), "{}", e.msg);
    }

    #[test]
    fn without_an_etag_or_a_size_only_an_unread_body_starts_anew() {
        let cases = [
            (0, 4, false),
            (0, 1, false),
            (0, 1, true),
            (400, 4, false),
            (400, 1, false),
            (400, 1, true),
        ];
        at_once(cases, |(sent, parallel, etag)| {
            let mut fake = Fake::new(900, move |_, _, tries| match tries {
                0 => Act::Stall(sent),
                _ => Act::Serve,
            });
            fake.send_etag = etag;
            fake.send_length = !etag;
            let fake = Arc::new(fake);
            let got = read_all(&hasty(&fake, parallel, 1000), 0);
            match sent {
                0 => assert!(got.unwrap() == fake.data),
                _ => assert!(got.unwrap_err().contains("not resumed"), "{parallel}"),
            }
            assert_eq!(fake.starts().len(), if sent == 0 { 2 } else { 1 });
        });
    }

    #[test]
    fn a_server_that_keeps_stalling_fails_after_the_tries() {
        let fake = Arc::new(Fake::new(900, |_, _, _| Act::Stall(0)));
        let e = read_all(&hasty(&fake, 4, 1000), 0).unwrap_err();
        assert!(e.starts_with("s3: b/k: read: "), "{e}");
        assert_eq!(fake.starts().len(), 1 + Tuning::default().tries as usize);
    }

    #[test]
    fn a_cancel_ends_a_stalled_first_chunk() {
        let mib = MIB as usize;
        // chunk 0, with the stall limit at its 120 s
        let fake = Arc::new(Fake::new(3 * mib, |_, a, _| match a {
            0 => Act::Stall(400),
            _ => Act::Serve,
        }));
        let st = store(&fake, 4, MIB);
        let cancel = Arc::new(AtomicBool::new(false));
        let c = Arc::clone(&cancel);
        let c: Cancel = Box::new(move || c.load(Relaxed));
        let mut r = st.reader("b", "k", 0, Some(c)).unwrap();
        r.read_exact(&mut [0; 400]).unwrap();
        let at = Instant::now();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200)); // the read below waits by then
            cancel.store(true, Relaxed);
        });
        let e = r.read(&mut [0; 10]).unwrap_err();
        assert_eq!(e.to_string(), "cancelled");
        assert!(at.elapsed() < Duration::from_secs(20), "{:?}", at.elapsed());
    }

    #[test]
    fn a_small_stalled_read_obeys_a_cancel_between_its_tries() {
        let cancel = Arc::new(AtomicBool::new(false));
        let c = Arc::clone(&cancel);
        let fake = Arc::new(Fake::new(900, move |_, _, tries| {
            c.store(tries == 1, Relaxed);
            Act::Stall(0)
        }));
        let c = Arc::clone(&cancel);
        let c: Cancel = Box::new(move || c.load(Relaxed));
        let mut r = hasty(&fake, 4, 1000).reader("b", "k", 0, Some(c)).unwrap();
        let e = r.read(&mut [0; 10]).unwrap_err();
        assert_eq!(e.to_string(), "cancelled");
        assert_eq!(fake.starts().len(), 2);
    }

    #[test]
    fn offsets_and_small_objects() {
        let fake = Arc::new(Fake::new(10_000, serve));
        let st = store(&fake, 4, 1000);
        for off in [1, 1500, 9000, 9500, 9999] {
            assert!(
                read_all(&st, off).unwrap() == fake.data[off as usize..],
                "{off}"
            );
        }
        assert!(read_all(&st, 10_000).unwrap().is_empty(), "416 = end");
        let n = fake.starts().len();
        read_all(&st, 9500).unwrap();
        assert_eq!(
            fake.starts().len(),
            n + 1,
            "the rest fits one chunk: one GET"
        );
        // parallel = 1: plain GETs
        let plain = store(&fake, 1, 1000);
        assert!(read_all(&plain, 0).unwrap() == fake.data);
        assert!(read_all(&plain, 9990).unwrap() == fake.data[9990..]);
        // no cancel flag from the host: one plain GET too
        let n = fake.starts().len();
        let mut v = Vec::new();
        st.reader("b", "k", 0, None)
            .unwrap()
            .read_to_end(&mut v)
            .unwrap();
        assert!(v == fake.data && fake.starts().len() == n + 1);
    }

    #[test]
    fn servers_without_ranges_or_etags() {
        // no Range support: offset 0 = the whole body, offset > 0 = an error
        let mut f = Fake::new(3_000, serve);
        f.ranges = false;
        let fake = Arc::new(f);
        let st = store(&fake, 4, 1000);
        assert!(read_all(&st, 0).unwrap() == fake.data);
        assert!(read_all(&st, 5).unwrap_err().contains("ignored the Range"));
        // no ETag to pin the chunks to: one plain GET instead
        let mut f = Fake::new(3_000, serve);
        f.send_etag = false;
        let fake = Arc::new(f);
        let st = store(&fake, 4, 1000);
        assert!(read_all(&st, 100).unwrap() == fake.data[100..]);
        assert_eq!(fake.starts(), [100, 100]);
        // a weak ETag can't pin ranges, a 206 for another start is not ours: plain GET too
        for weak in [true, false] {
            let mut f = Fake::new(3_000, serve);
            f.wrong_start = !weak;
            if weak {
                *lock(&f.etag) = "W/\"v1\"".into();
            }
            let fake = Arc::new(f);
            let st = store(&fake, 4, 1000);
            let got = read_all(&st, 100).unwrap();
            assert!(
                got == fake.data[100..] && fake.starts() == [100, 100],
                "weak {weak}"
            );
        }
    }

    fn obj(st: &Arc<Store>) -> Obj {
        Obj {
            store: Arc::clone(st),
            bucket: "b".into(),
            key: "k".into(),
            etag: Some("\"v1\"".into()),
            total: None,
            tries: 3,
        }
    }

    fn plan(total: u64) -> Plan {
        Plan {
            start: 0,
            total,
            chunk: 1000,
        }
    }

    #[test]
    fn reorder_window_holds_at_most_n_chunks() {
        let fake = Arc::new(Fake::new(10_000, serve));
        let st = store(&fake, 3, 1000);
        let first = Box::new(Cursor::new(fake.data[..1000].to_vec()));
        let mut p = Parallel::start(
            obj(&st),
            plan(10_000),
            settings::Lease::fixed(4),
            first,
            None,
        )
        .unwrap();
        let mut buf = vec![0; 1000];
        p.read_exact(&mut buf).unwrap(); // reader holds chunk 0; 1..=3 may be fetched
        let ready = |p: &Parallel| {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut s = lock(&p.sh.st);
            while s.done.len() < 3 && Instant::now() < deadline {
                s = p.sh.cv.wait_timeout(s, POLL).unwrap().0;
            }
            (s.next, s.done.len())
        };
        assert_eq!(ready(&p), (4, 3), "chunk 4 waits for the reader");
        p.read_exact(&mut buf).unwrap(); // reader on chunk 1: chunk 4 may go
        assert_eq!(ready(&p), (5, 3));
        let mut rest = Vec::new();
        p.read_to_end(&mut rest).unwrap();
        assert!(rest == fake.data[2000..]);
    }

    #[test]
    fn cancel_while_waiting_stops_and_drops_buffers() {
        let cancel = Arc::new(AtomicBool::new(false));
        let c = Arc::clone(&cancel);
        // chunk 1 is held back until the host cancels; chunk 4 is only claimed once the reader
        // waits for chunk 1 (window), and its request cancels: the cancel lands inside wait()
        let fake = Arc::new(Fake::new(6_000, move |_, a, _| {
            if a == 4000 {
                c.store(true, Relaxed);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            while a == 1000 && !c.load(Relaxed) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            Act::Serve
        }));
        let st = store(&fake, 3, 1000);
        let first = Box::new(Cursor::new(fake.data[..1000].to_vec()));
        let c = Arc::clone(&cancel);
        let flag: Cancel = Box::new(move || c.load(Relaxed));
        let mut p = Parallel::start(
            obj(&st),
            plan(6_000),
            settings::Lease::fixed(4),
            first,
            Some(Arc::new(Mutex::new(flag))),
        )
        .unwrap();
        let mut v = Vec::new();
        let e = p.read_to_end(&mut v).unwrap_err();
        assert_eq!((e.to_string().as_str(), v.len()), ("cancelled", 1000));
        let mut buf = [0; 10];
        assert!(p.sh.stop.load(Relaxed) && lock(&p.sh.st).done.is_empty());
        assert_eq!(p.read(&mut buf).unwrap_err().to_string(), "cancelled");
        // fetch: complete data wins over a late stop; an unfinished one is CANCELLED
        let got = obj(&st).fetch(0, 1000, &|| false);
        assert!(got.is_ok_and(|v| v[..] == fake.data[..1000]));
        let e = obj(&st).fetch(1000, 3000, &|| true).unwrap_err();
        assert_eq!(e.status, abi::CANCELLED);
    }

    /// Speed on a fake throttled per connection (16 KiB per ms each): plain vs parallel.
    /// `cargo test -p commander_s3 bench_parallel -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_parallel_download() {
        let mut f = Fake::new(32 << 20, serve);
        f.throttle = Some(Duration::from_millis(1));
        let fake = Arc::new(f);
        for parallel in [1, 8] {
            let st = store(&fake, parallel, MIB);
            let t = Instant::now();
            assert!(read_all(&st, 0).unwrap() == fake.data);
            println!("parallel {parallel}: {:?}", t.elapsed());
        }
    }
}

//! Throughput / memory benches against a keep-alive fake S3 with a fixed latency per request
//! (docs/BENCH.md "S3 plugin"). All `#[ignore]`: run alone, one at a time:
//! `cargo test -p commander_s3 --release bench_ -- --ignored --nocapture --test-threads 1`
//! (`S3_BENCH_GIB` / `S3_BENCH_KEYS` shrink the big-file / many-keys runs).
//! Peak heap = a counting global allocator (this test binary only).
use super::Store;
use crate::client::Client;
use crate::config::{Config, Flavor};
use crate::settings::{MIB, Tuning};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Counts live heap bytes and their peak.
struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards to System; only adds counters.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let n = LIVE.fetch_add(l.size(), Relaxed) + l.size();
        PEAK.fetch_max(n, Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Peak heap growth (bytes) while `f` runs.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let t = f();
    (t, PEAK.load(Relaxed).saturating_sub(base))
}

/// Byte `o` of every fake object.
fn pat(o: u64) -> u8 {
    (o % 251) as u8
}

enum Body {
    Text(String),
    /// Object bytes `a..a + n` (HEAD: only the length).
    Pat(u64, u64),
}

/// Fake bucket `b`: explicit objects + `synth` = `n` listed-only keys `<prefix>k{i:07}`.
#[derive(Default)]
pub struct Sim {
    objs: Mutex<BTreeMap<String, u64>>,
    synth: (String, usize),
    /// Upload key -> bytes of its parts so far.
    parts: Mutex<HashMap<String, u64>>,
    pub reqs: AtomicUsize,
    pub deletes: AtomicUsize,
    /// Requests being answered now / at most.
    now: AtomicUsize,
    pub most: AtomicUsize,
    /// When the first CopyObject arrived (ms since `t0`).
    pub first_copy: Mutex<Option<Duration>>,
    t0: Mutex<Option<Instant>>,
    delay: Duration,
}

fn arg(q: &str, k: &str) -> Option<String> {
    q.split('&')
        .find_map(|kv| kv.strip_prefix(k)?.strip_prefix('='))
        .map(|v| v.replace("%2F", "/"))
}

impl Sim {
    pub fn new(delay: Duration) -> Self {
        Self {
            delay,
            ..Self::default()
        }
    }

    fn list(&self, q: &str) -> String {
        let prefix = arg(q, "prefix").unwrap_or_default();
        let start: usize = arg(q, "continuation-token").map_or(0, |t| t.parse().unwrap());
        let max: usize = arg(q, "max-keys").map_or(1000, |m| m.parse().unwrap());
        let mut x = String::from("<ListBucketResult>");
        let (sp, n) = (&self.synth.0, self.synth.1);
        if n > 0 && prefix.starts_with(sp.as_str()) && prefix.len() == sp.len() {
            let end = n.min(start + max);
            for i in start..end {
                x += &format!("<Contents><Key>{sp}k{i:07}</Key><Size>3</Size></Contents>");
            }
            if end < n {
                x += &format!(
                    "<IsTruncated>true</IsTruncated><NextContinuationToken>{end}</NextContinuationToken>"
                );
            }
            return x + "</ListBucketResult>";
        }
        let delim = arg(q, "delimiter").is_some();
        let mut entries: Vec<(bool, String, u64)> = Vec::new();
        for (k, n) in self.objs.lock().unwrap().range(prefix.clone()..) {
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
            if entries.len() > start + max {
                break;
            }
        }
        let end = entries.len().min(start + max);
        for (dir, k, n) in &entries[start.min(end)..end] {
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

    fn answer(&self, m: &str, p: &str, heads: &str, body: &[u8]) -> (u16, String, Body) {
        std::thread::sleep(self.delay);
        self.reqs.fetch_add(1, Relaxed);
        let (path, q) = p.split_once('?').unwrap_or((p, ""));
        let key = path.strip_prefix("/b/").unwrap_or("").replace("%2F", "/");
        let h = |n: &str| {
            heads
                .lines()
                .find_map(|l| l.strip_prefix(n)?.strip_prefix(':'))
                .map(|v| v.trim().to_owned())
        };
        let ok = |x: &str| (200, String::new(), Body::Text(x.to_owned()));
        let size = self.objs.lock().unwrap().get(&key).copied();
        match m {
            "HEAD" if key.is_empty() => ok(""),
            "HEAD" => match size {
                Some(n) => (200, "ETag: \"e\"\r\n".into(), Body::Pat(0, n)),
                None => (404, String::new(), Body::Text(String::new())),
            },
            "GET" if q.contains("list-type") => ok(&self.list(q)),
            "GET" => {
                let Some(n) = size else {
                    return (404, String::new(), Body::Text(String::new()));
                };
                let (a, z) = h("range")
                    .and_then(|r| {
                        let (a, z) = r.strip_prefix("bytes=")?.split_once('-')?;
                        let a: u64 = a.parse().ok()?;
                        Some((a, z.parse().map_or(n, |z: u64| (z + 1).min(n))))
                    })
                    .unwrap_or((0, n));
                if a >= n {
                    return (416, String::new(), Body::Text(String::new()));
                }
                let cr = format!("ETag: \"e\"\r\nContent-Range: bytes {a}-{}/{n}\r\n", z - 1);
                (206, cr, Body::Pat(a, z - a))
            }
            "POST" if q.starts_with("uploads") => ok("<R><UploadId>u1</UploadId></R>"),
            "POST" if q.starts_with("delete") => {
                self.deletes.fetch_add(1, Relaxed);
                let text = String::from_utf8_lossy(body);
                let mut objs = self.objs.lock().unwrap();
                for k in text.split("<Key>").skip(1) {
                    objs.remove(k.split("</Key>").next().unwrap_or(""));
                }
                ok("<DeleteResult></DeleteResult>")
            }
            "POST" => {
                let n = self.parts.lock().unwrap().remove(&key).unwrap_or(0);
                self.objs.lock().unwrap().insert(key, n);
                ok(
                    "<CompleteMultipartUploadResult><ETag>\"x-1\"</ETag></CompleteMultipartUploadResult>",
                )
            }
            "PUT" if q.contains("partNumber=") => {
                let n = match h("x-amz-copy-source-range") {
                    Some(r) => {
                        let (a, z) = r.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
                        z.parse::<u64>().unwrap() - a.parse::<u64>().unwrap() + 1
                    }
                    None => body.len() as u64,
                };
                *self.parts.lock().unwrap().entry(key).or_default() += n;
                match h("x-amz-copy-source") {
                    Some(_) => ok("<CopyPartResult><ETag>\"p\"</ETag></CopyPartResult>"),
                    None => (200, "ETag: \"p\"\r\n".into(), Body::Text(String::new())),
                }
            }
            "PUT" => match h("x-amz-copy-source") {
                Some(src) => {
                    if let Some(t0) = *self.t0.lock().unwrap() {
                        self.first_copy.lock().unwrap().get_or_insert(t0.elapsed());
                    }
                    let src = src.strip_prefix("/b/").unwrap_or("").replace("%2F", "/");
                    let mut objs = self.objs.lock().unwrap();
                    let n = match objs.get(&src) {
                        Some(&n) => n,
                        None if src.starts_with(self.synth.0.as_str()) => 3,
                        None => return (404, String::new(), Body::Text(String::new())),
                    };
                    if !src.starts_with(self.synth.0.as_str()) || self.synth.1 == 0 {
                        objs.insert(key, n);
                    }
                    ok("<CopyObjectResult><ETag>\"e\"</ETag></CopyObjectResult>")
                }
                None => {
                    self.objs.lock().unwrap().insert(key, body.len() as u64);
                    (200, "ETag: \"e\"\r\n".into(), Body::Text(String::new()))
                }
            },
            "DELETE" => {
                self.deletes.fetch_add(1, Relaxed);
                self.objs.lock().unwrap().remove(&key);
                (204, String::new(), Body::Text(String::new()))
            }
            _ => (400, String::new(), Body::Text(String::new())),
        }
    }

    fn conn(&self, s: std::net::TcpStream) {
        let mut r = BufReader::new(&s);
        let mut w = std::io::BufWriter::with_capacity(256 << 10, &s);
        let block: Vec<u8> = (0..(1u64 << 20) + 251).map(pat).collect();
        let mut body = Vec::new();
        loop {
            let mut first = String::new();
            if r.read_line(&mut first).unwrap_or(0) == 0 {
                return;
            }
            let (mut len, mut heads) = (0usize, String::new());
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                let h = h.to_ascii_lowercase();
                if let Some(v) = h.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
                heads += &h;
            }
            body.resize(len, 0);
            if r.read_exact(&mut body).is_err() {
                return;
            }
            let mut it = first.split(' ');
            let (m, p) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            let n = self.now.fetch_add(1, Relaxed) + 1;
            self.most.fetch_max(n, Relaxed);
            let (code, extra, out) = self.answer(m, p, &heads, &body);
            self.now.fetch_sub(1, Relaxed);
            let n = match &out {
                Body::Text(t) => t.len() as u64,
                Body::Pat(_, n) => *n,
            };
            if write!(w, "HTTP/1.1 {code} X\r\n{extra}Content-Length: {n}\r\n\r\n").is_err() {
                return;
            }
            let sent = match (&out, m) {
                (_, "HEAD") => Ok(()),
                (Body::Text(t), _) => w.write_all(t.as_bytes()),
                (Body::Pat(a, n), _) => {
                    let (mut at, end) = (*a, a + n);
                    let mut r = Ok(());
                    while at < end && r.is_ok() {
                        let take = (end - at).min(1 << 20);
                        let off = (at % 251) as usize;
                        r = w.write_all(&block[off..off + take as usize]);
                        at += take;
                    }
                    r
                }
            };
            if sent.and_then(|()| w.flush()).is_err() {
                return;
            }
        }
    }
}

/// Starts `sim` (keep-alive, a thread per connection); a store for it.
pub fn start(sim: &Arc<Sim>, flavor: Flavor, t: Tuning) -> Arc<Store> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let s = Arc::clone(sim);
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            let _ = c.set_nodelay(true);
            let s = Arc::clone(&s);
            std::thread::spawn(move || s.conn(c));
        }
    });
    let cfg = Config {
        flavor,
        auth: crate::config::Auth::Keys(crate::sign::Creds {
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
    Arc::new(Store::new(Client::new(cfg, Some(t))))
}

const DELAY: Duration = Duration::from_millis(2);

/// `f(i)` for `0..n`, `threads` at once (the host's `parallel_files`).
fn each(n: usize, threads: usize, f: impl Fn(usize) + Sync) {
    let next = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Relaxed);
                    if i >= n {
                        break;
                    }
                    f(i);
                }
            });
        }
    });
}

fn report(what: &str, sim: &Sim, t: Instant, n: usize) {
    let reqs = sim.reqs.load(Relaxed);
    println!(
        "BENCH {what}: {:?}, {reqs} requests ({:.2}/item), most at once {}",
        t.elapsed(),
        reqs as f64 / n as f64,
        sim.most.load(Relaxed)
    );
}

#[test]
#[ignore = "bench"]
fn bench_small_files() {
    let n = 10_000;
    let data = vec![7u8; 4096];
    // upload (the host: parallel_files = 32 writers at once)
    let sim = Arc::new(Sim::new(DELAY));
    sim.objs.lock().unwrap().insert("d/".into(), 0);
    let st = start(&sim, Flavor::S3, Tuning::default());
    let t = Instant::now();
    each(n, 32, |i| {
        let mut w = st.writer("b", &format!("d/f{i:05}"), false, 4096).unwrap();
        w.write(&data).unwrap();
        w.finish().unwrap();
    });
    report("upload 10k x 4 KiB", &sim, t, n);
    // download
    sim.reqs.store(0, Relaxed);
    let t = Instant::now();
    each(n, 32, |i| {
        let mut r = st
            .reader("b", &format!("d/f{i:05}"), 0, Some(Box::new(|| false)))
            .unwrap();
        std::io::copy(&mut r, &mut std::io::sink()).unwrap();
    });
    report("download 10k x 4 KiB", &sim, t, n);
    // delete (the host: one remove_file after another)
    sim.reqs.store(0, Relaxed);
    let t = Instant::now();
    for i in 0..n {
        st.remove_file("b", &format!("d/f{i:05}")).unwrap();
    }
    report("delete 10k (F8, serial)", &sim, t, n);
}

#[test]
#[ignore = "bench"]
fn bench_big_file() {
    let size: u64 = std::env::var("S3_BENCH_GIB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
        << 30;
    let sim = Arc::new(Sim::new(Duration::from_millis(20)));
    sim.objs.lock().unwrap().insert("big".into(), size);
    let st = start(&sim, Flavor::S3, Tuning::default());
    let t = Instant::now();
    let mut r = st.reader("b", "big", 0, Some(Box::new(|| false))).unwrap();
    let (mut buf, mut at) = (vec![0u8; 1 << 20], 0u64);
    loop {
        let k = r.read(&mut buf).unwrap();
        if k == 0 {
            break;
        }
        assert!(buf[0] == pat(at) && buf[k - 1] == pat(at + k as u64 - 1));
        at += k as u64;
    }
    assert_eq!(at, size);
    drop(r);
    let s = t.elapsed().as_secs_f64();
    report(&format!("download {} GiB", size >> 30), &sim, t, 1);
    println!("  = {:.0} MiB/s", size as f64 / MIB as f64 / s);
    sim.reqs.store(0, Relaxed);
    let t = Instant::now();
    let mut w = st.writer("b", "up", false, size).unwrap();
    let block: Vec<u8> = (0..(1u64 << 20) + 251).map(pat).collect();
    let mut at = 0u64;
    while at < size {
        let take = (size - at).min(1 << 20);
        let off = (at % 251) as usize;
        w.write(&block[off..off + take as usize]).unwrap();
        at += take;
    }
    w.finish().unwrap();
    let s = t.elapsed().as_secs_f64();
    report(&format!("upload {} GiB", size >> 30), &sim, t, 1);
    println!("  = {:.0} MiB/s", size as f64 / MIB as f64 / s);
    assert_eq!(sim.objs.lock().unwrap().get("up"), Some(&size));
    sim.reqs.store(0, Relaxed);
    let t = Instant::now();
    st.rename("b", "big", "b", "big2", (&|| false, &|_, _| {}))
        .unwrap();
    report(
        &format!("move (server-side copy) {} GiB", size >> 30),
        &sim,
        t,
        1,
    );
}

#[test]
#[ignore = "bench"]
fn bench_move_many_keys() {
    let n: usize = std::env::var("S3_BENCH_KEYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_000_000);
    let sim = Arc::new(Sim {
        synth: ("m/".into(), n),
        ..Sim::new(Duration::ZERO)
    });
    let st = start(&sim, Flavor::S3, Tuning::default());
    let t = Instant::now();
    *sim.t0.lock().unwrap() = Some(t);
    let ((), peak) = peak_of(|| {
        st.rename("b", "m", "b", "n", (&|| false, &|_, _| {}))
            .unwrap()
    });
    report(&format!("move {n} keys"), &sim, t, n);
    println!(
        "  first copy after {:?}, peak heap {:.1} MiB, DeleteObjects {}",
        sim.first_copy.lock().unwrap().unwrap_or_default(),
        peak as f64 / MIB as f64,
        sim.deletes.load(Relaxed)
    );
}

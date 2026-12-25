//! The drive against a fake Graph + token endpoint (no network).
use crate::auth::{self, Settings};
use crate::drive::{self, At, CHUNK, OneDrive, SIGN_IN};
use crate::http::{Req, Resp};
use commander_plugin_abi::{self as abi, glue};
use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const G: &str = "https://g.test";

#[derive(Debug, Clone)]
struct Rec {
    method: &'static str,
    url: String,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

impl Rec {
    fn h(&self, k: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.as_str())
    }
}

type Log = Arc<Mutex<Vec<Rec>>>;

fn resp(status: u16, body: impl Into<Vec<u8>>) -> Resp {
    Resp {
        status,
        retry_after: None,
        location: None,
        range_end: None,
        content_range: None,
        body: Box::new(io::Cursor::new(body.into())),
    }
}

/// A 206 with the bytes from `from` to the end of a file of `size`.
fn part(from: usize, size: usize, body: &str) -> Resp {
    Resp {
        content_range: Some(format!("bytes {from}-{}/{size}", size - 1)),
        ..resp(206, body)
    }
}

thread_local! {
    static SLEPT: RefCell<Vec<Duration>> = const { RefCell::new(Vec::new()) };
}

fn settings() -> Settings {
    Settings::parse("client_id = \"cid\"")
}

struct Fake {
    d: Arc<OneDrive>,
    log: Log,
    tokens: PathBuf,
    /// Token endpoint calls so far.
    refreshes: Arc<AtomicU32>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.tokens);
    }
}

impl Fake {
    fn graph(&self) -> Vec<Rec> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !r.url.contains("login.test"))
            .cloned()
            .collect()
    }
}

/// Account `me@example.com` (refresh token `rt0`); the token endpoint answers `at<n>` / `rt<n>`;
/// every other request goes to `graph`.
fn fake(name: &str, graph: impl Fn(&Rec) -> Resp + Send + Sync + 'static) -> Fake {
    let tokens = std::env::temp_dir().join(format!("cmdr-od-{name}-{}.toml", std::process::id()));
    auth::save_accounts(
        &tokens,
        &[("me@example.com".to_owned(), "rt0".to_owned())].into(),
    )
    .unwrap();
    let log = Log::default();
    let refreshes = Arc::new(AtomicU32::new(0));
    let (l, n) = (log.clone(), refreshes.clone());
    let http = move |r: &Req| -> io::Result<Resp> {
        let rec = Rec {
            method: r.method,
            url: r.url.to_owned(),
            headers: r.headers.clone(),
            body: r.body.to_vec(),
        };
        l.lock().unwrap().push(rec.clone());
        if r.url.starts_with("https://login.test/") {
            let i = n.fetch_add(1, SeqCst) + 1;
            return Ok(resp(
                200,
                format!(r#"{{"access_token":"at{i}","refresh_token":"rt{i}","expires_in":3600}}"#),
            ));
        }
        Ok(graph(&rec))
    };
    let d = OneDrive::with(
        Arc::new(http),
        G,
        "https://login.test",
        Some(tokens.clone()),
    )
    .testing(settings, |_| Ok(()));
    let mut d = d;
    d.set_sleep(|t| SLEPT.with(|s| s.borrow_mut().push(t)));
    Fake {
        d: Arc::new(d),
        log,
        tokens,
        refreshes,
    }
}

fn all(d: &Arc<OneDrive>, dir: &str) -> glue::Result<Vec<Vec<String>>> {
    let mut l = d.list(dir)?;
    let mut batches = Vec::new();
    loop {
        let b = l.next_batch(100, &|| false)?;
        if b.is_empty() {
            return Ok(batches);
        }
        batches.push(b.into_iter().map(|i| i.name).collect());
    }
}

#[test]
fn paths_and_times() {
    assert_eq!(drive::at(""), At::Accounts);
    assert_eq!(drive::at(SIGN_IN), At::SignIn);
    assert_eq!(drive::at("a@b"), At::Drive("a@b", ""));
    assert_eq!(drive::at("a@b/x/y"), At::Drive("a@b", "x/y"));
    assert_eq!(
        drive::parse_time("1970-01-01T00:00:01Z"),
        Some(1_000_000_000)
    );
    assert_eq!(
        drive::parse_time("2024-02-29T12:00:00.5Z"),
        Some(1_709_208_000_500_000_000)
    );
    assert_eq!(drive::parse_time("bad"), None);
}

#[test]
fn listing_pages_and_refresh_token_rotation() {
    let f = fake("list", |r| {
        assert_eq!(r.h("authorization"), Some("Bearer at1"));
        match r.url.as_str() {
            u if u.starts_with("https://g.test/me/drive/root:/a%20b:/children?$top=") => resp(
                200,
                r#"{"value":[{"name":"f.txt","size":5,"lastModifiedDateTime":"1970-01-01T00:00:02Z","file":{}},
                   {"name":"sub","size":99,"folder":{"childCount":1}}],
                   "@odata.nextLink":"https://g.test/next?token=1"}"#,
            ),
            "https://g.test/next?token=1" => resp(200, r#"{"value":[{"name":"g","size":1}]}"#),
            u => panic!("{u}"),
        }
    });
    let root = all(&f.d, "").unwrap();
    assert_eq!(root, [[SIGN_IN, "me@example.com"]]);
    assert_eq!(
        all(&f.d, "me@example.com/a b").unwrap(),
        [vec!["f.txt", "sub"], vec!["g"]]
    );
    let mut l = f.d.list("me@example.com/a b").unwrap();
    let items = l.next_batch(100, &|| false).unwrap();
    assert_eq!(
        (items[0].kind, items[0].size, items[0].mtime),
        (abi::KIND_FILE, 5, Some(2_000_000_000))
    );
    assert_eq!((items[1].kind, items[1].size), (abi::KIND_DIR, 0));
    // one refresh for all of it; the rotated refresh token is saved
    assert_eq!(f.refreshes.load(SeqCst), 1);
    let first = &f.log.lock().unwrap()[0];
    let body = String::from_utf8(first.body.clone()).unwrap();
    assert!(
        body.contains("grant_type=refresh_token&refresh_token=rt0"),
        "{body}"
    );
    assert_eq!(
        auth::load_accounts(&f.tokens).unwrap()["me@example.com"],
        "rt1"
    );
}

#[test]
fn expired_token_is_refreshed_once_then_auth_expired() {
    let f = fake("401", |r| match r.h("authorization") {
        Some("Bearer at1") => resp(401, r#"{"error":{"code":"InvalidAuthenticationToken"}}"#),
        _ => resp(200, r#"{"name":"x","size":3,"file":{}}"#),
    });
    assert_eq!(f.d.stat("me@example.com/x").unwrap().size, 3);
    assert_eq!(
        f.refreshes.load(SeqCst),
        2,
        "refused token: refreshed and retried"
    );
    // an account without a sign-in: AUTH_EXPIRED, no request
    let e = f.d.stat("nobody@example.com/x").unwrap_err();
    assert_eq!(e.status, abi::AUTH_EXPIRED);
    // two refused tokens in a row: AUTH_EXPIRED
    let g = fake("401b", |_| resp(401, ""));
    assert_eq!(
        g.d.stat("me@example.com/x").unwrap_err().status,
        abi::AUTH_EXPIRED
    );
    assert_eq!(g.refreshes.load(SeqCst), 2);
}

#[test]
fn throttling_waits_retry_after_then_gives_up() {
    SLEPT.with(|s| s.borrow_mut().clear());
    let n = AtomicU32::new(0);
    let f = fake("429", move |_| match n.fetch_add(1, SeqCst) {
        0 => Resp {
            retry_after: Some(7),
            ..resp(429, "")
        },
        1 => resp(503, ""),
        _ => resp(200, r#"{"name":"x","folder":{}}"#),
    });
    assert_eq!(f.d.stat("me@example.com/x").unwrap().kind, abi::KIND_DIR);
    let slept: Duration = SLEPT.with(|s| s.borrow().iter().sum());
    assert_eq!(
        slept,
        Duration::from_secs(9),
        "Retry-After 7 s, then backoff 2 s"
    );
    // a cancel during the backoff wait stops it (cancel turns true after the first sleep step)
    SLEPT.with(|s| s.borrow_mut().clear());
    let h = fake("429c", |r| match r.method {
        "POST" => resp(200, r#"{"uploadUrl":"https://up.test/c"}"#),
        _ => Resp {
            retry_after: Some(60),
            ..resp(429, "")
        },
    });
    let cancel = Box::new(|| SLEPT.with(|s| !s.borrow().is_empty()));
    let mut w =
        h.d.writer("me@example.com/s", false, CHUNK as u64 * 2, Some(cancel))
            .unwrap();
    assert_eq!(w.write(&vec![0; CHUNK]).unwrap_err().status, abi::CANCELLED);
    assert_eq!(
        SLEPT.with(|s| s.borrow().len()),
        1,
        "stopped after one 250 ms step"
    );
    assert_eq!(h.graph().iter().filter(|r| r.method == "PUT").count(), 1);
    let g = fake("429b", |_| {
        resp(429, r#"{"error":{"code":"activityLimitReached"}}"#)
    });
    let e = g.d.stat("me@example.com/x").unwrap_err();
    assert_eq!(e.status, abi::IO);
    assert_eq!(g.graph().len(), 5, "TRIES attempts");
}

#[test]
fn upload_session_chunks_and_commit() {
    let total = CHUNK as u64 * 2 + 5;
    let f = fake("upload", move |r| match (r.method, r.url.as_str()) {
        ("POST", "https://g.test/me/drive/root:/d/big.bin:/createUploadSession") => {
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(v["item"]["@microsoft.graph.conflictBehavior"], "fail");
            resp(200, r#"{"uploadUrl":"https://up.test/s1"}"#)
        }
        ("PUT", "https://up.test/s1") => {
            assert_eq!(
                r.h("authorization"),
                None,
                "upload URLs carry their own auth"
            );
            let range = r.h("content-range").unwrap();
            match range.ends_with(&format!("-{}/{total}", total - 1)) {
                true => resp(201, r#"{"id":"1"}"#),
                false => resp(202, r#"{"nextExpectedRanges":[]}"#),
            }
        }
        ("DELETE", "https://up.test/s2") => resp(204, ""),
        (m, u) => panic!("{m} {u}"),
    });
    let mut w =
        f.d.writer("me@example.com/d/big.bin", false, total, None)
            .unwrap();
    let piece = vec![7u8; 1 << 20];
    let mut left = total as usize;
    while left > 0 {
        let n = left.min(piece.len());
        w.write(&piece[..n]).unwrap();
        left -= n;
    }
    w.finish().unwrap();
    let ranges: Vec<(String, usize)> = f
        .graph()
        .iter()
        .filter(|r| r.method == "PUT")
        .map(|r| (r.h("content-range").unwrap().to_owned(), r.body.len()))
        .collect();
    let c = CHUNK as u64;
    assert_eq!(
        ranges,
        [
            (format!("bytes 0-{}/{total}", c - 1), CHUNK),
            (format!("bytes {c}-{}/{total}", 2 * c - 1), CHUNK),
            (format!("bytes {}-{}/{total}", 2 * c, total - 1), 5),
        ]
    );
    // more than announced: refused; dropped unfinished: the session is deleted
    let g = fake("upload2", |r| match r.method {
        "POST" => resp(200, r#"{"uploadUrl":"https://up.test/s2"}"#),
        "DELETE" => resp(204, ""),
        _ => resp(202, "{}"),
    });
    let mut w =
        g.d.writer("me@example.com/big", true, drive::SIMPLE_MAX + 1, None)
            .unwrap();
    assert_eq!(
        w.write(&vec![0; drive::SIMPLE_MAX as usize + 2])
            .unwrap_err()
            .status,
        abi::IO
    );
    drop(w);
    let last = g.graph().pop().unwrap();
    assert_eq!(
        (last.method, last.url.as_str()),
        ("DELETE", "https://up.test/s2")
    );
}

#[test]
fn small_and_unknown_size_uploads_are_one_put() {
    let f = fake("put", |r| {
        assert_eq!(r.method, "PUT");
        resp(201, "{}")
    });
    let mut w = f.d.writer("me@example.com/a.txt", true, 3, None).unwrap();
    w.write(b"abc").unwrap();
    w.finish().unwrap();
    let mut w =
        f.d.writer("me@example.com/b.txt", false, u64::MAX, None)
            .unwrap();
    w.write(b"hello").unwrap();
    w.finish().unwrap();
    let puts = f.graph();
    assert_eq!(
        puts[0].url,
        "https://g.test/me/drive/root:/a.txt:/content?@microsoft.graph.conflictBehavior=replace"
    );
    assert_eq!(
        (puts[0].body.as_slice(), puts[1].body.as_slice()),
        (&b"abc"[..], &b"hello"[..])
    );
    assert!(puts[1].url.ends_with("conflictBehavior=fail"));
    // cancelled job
    let mut w =
        f.d.writer("me@example.com/c", false, 1, Some(Box::new(|| true)))
            .unwrap();
    assert_eq!(w.write(b"x").unwrap_err().status, abi::CANCELLED);
}

#[test]
fn unknown_size_big_upload_goes_through_a_session() {
    let total = CHUNK as u64 + 10;
    let f = fake("spool", move |r| match r.method {
        "POST" => resp(200, r#"{"uploadUrl":"https://up.test/s"}"#),
        _ if r.h("content-range") == Some(&format!("bytes {CHUNK}-{}/{total}", total - 1)) => {
            resp(201, "{}")
        }
        _ => resp(202, "{}"),
    });
    let mut w =
        f.d.writer("me@example.com/u", false, u64::MAX, None)
            .unwrap();
    w.write(&vec![1; total as usize]).unwrap();
    w.finish().unwrap();
    let puts: Vec<usize> = f
        .graph()
        .iter()
        .filter(|r| r.method == "PUT")
        .map(|r| r.body.len())
        .collect();
    assert_eq!(puts, [CHUNK, 10]);
}

/// A body that fails after `n` bytes.
struct Broken(io::Cursor<Vec<u8>>, usize);

impl Read for Broken {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let pos = self.0.position() as usize;
        match pos >= self.1 && pos < self.0.get_ref().len() {
            true => Err(io::Error::other("reset")),
            false => {
                let max = (self.1 - self.0.position() as usize).min(buf.len());
                self.0.read(&mut buf[..max])
            }
        }
    }
}

#[test]
fn download_is_ranged_and_resumes() {
    let data: Vec<u8> = (0..100u8).collect();
    let f = fake("down", move |r| match r.url.as_str() {
        // an item without a download URL: `/content` redirects to it
        "https://g.test/me/drive/root:/f.bin" => resp(200, r#"{"cTag":"c1"}"#),
        "https://g.test/me/drive/root:/f.bin:/content" => Resp {
            location: Some("https://dl.test/f".into()),
            ..resp(302, "")
        },
        "https://dl.test/f" => {
            assert_eq!(
                r.h("authorization"),
                None,
                "the token never goes to the download host"
            );
            let from: usize = r
                .h("range")
                .unwrap()
                .trim_start_matches("bytes=")
                .trim_end_matches('-')
                .parse()
                .unwrap();
            // the first answer breaks after 10 bytes
            let cut = if from == 5 { 10 } else { usize::MAX };
            Resp {
                body: Box::new(Broken(
                    io::Cursor::new(data[from..].to_vec()),
                    cut.min(100 - from),
                )),
                ..part(from, 100, "")
            }
        }
        u => panic!("{u}"),
    });
    let mut out = Vec::new();
    f.d.reader("me@example.com/f.bin", 5, None)
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert_eq!(out, (5..100u8).collect::<Vec<_>>());
    let ranges: Vec<String> = f
        .graph()
        .iter()
        .filter_map(|r| r.h("range").map(str::to_owned))
        .collect();
    assert_eq!(ranges, ["bytes=5-", "bytes=15-"]);
}

/// The `n`-th request for the item of `/f` answers a fresh pre-authorized URL (`...SECRET<n>`)
/// and the cTag `ctags[n]` ("" = none; the last one stays); `dl` answers at those URLs, called
/// with the request count.
fn download_fake(
    name: &str,
    ctags: &'static [&'static str],
    dl: impl Fn(u32, &Rec) -> Resp + Send + Sync + 'static,
) -> Fake {
    let (items, n) = (AtomicU32::new(0), AtomicU32::new(0));
    fake(name, move |r| match r.url.starts_with(G) {
        true => {
            assert_eq!(r.url, "https://g.test/me/drive/root:/f");
            let i = items.fetch_add(1, SeqCst) as usize;
            let mut v = serde_json::json!({"name": "f", "file": {},
                "@microsoft.graph.downloadUrl": format!("https://dl.test/f?tempauth=SECRET{i}")});
            match ctags[i.min(ctags.len() - 1)] {
                "" => {}
                h if h.starts_with("hash") => v["file"]["hashes"]["quickXorHash"] = h.into(),
                t => v["cTag"] = t.into(),
            }
            resp(200, v.to_string())
        }
        false => {
            assert_eq!(r.h("authorization"), None);
            dl(n.fetch_add(1, SeqCst), r)
        }
    })
}

/// `body`, then a broken connection.
fn breaks_after(status: u16, body: &str) -> Resp {
    struct Reset;
    impl Read for Reset {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }
    let body = io::Cursor::new(body.as_bytes().to_vec());
    Resp {
        body: Box::new(body.chain(Reset)),
        ..resp(status, "")
    }
}

#[test]
fn a_cancel_stops_the_waits_of_a_download() {
    use glue::Fs;
    let cancel = || Box::new(|| SLEPT.with(|s| !s.borrow().is_empty()));
    // the wait before the re-open of a broken stream
    let f = download_fake("dlcancel", &["c1"], |_, _| breaks_after(200, "ab"));
    SLEPT.with(|s| s.borrow_mut().clear());
    let mut r = <OneDrive as Fs>::reader_job(&f.d, "me@example.com/f", 0, cancel()).unwrap();
    let mut got = Vec::new();
    assert!(r.read_to_end(&mut got).is_err());
    assert_eq!(got, b"ab");
    assert_eq!(SLEPT.with(|s| s.borrow().len()), 1, "one 250 ms step");
    assert_eq!(f.graph().len(), 2, "never re-opened");
    // the waits of the first open: a throttled Graph, a throttled download host
    let throttled = || Resp {
        retry_after: Some(60),
        ..resp(429, "")
    };
    let g = fake("dlcancel2", move |_| throttled());
    let h = download_fake("dlcancel3", &["c1"], move |_, _| throttled());
    for (f, requests) in [(g, 1), (h, 2)] {
        SLEPT.with(|s| s.borrow_mut().clear());
        let r = <OneDrive as Fs>::reader_job(&f.d, "me@example.com/f", 0, cancel());
        assert_eq!(r.err().unwrap().status, abi::CANCELLED);
        assert_eq!(SLEPT.with(|s| s.borrow().len()), 1);
        assert_eq!(f.graph().len(), requests);
    }
}

/// Graph's cTag (else quickXorHash) tells whether a broken download may go on.
#[test]
fn a_resumed_download_never_mixes_two_versions() {
    const SAME: &str = "";
    const CHANGED: &str =
        "onedrive: download broke off and can't go on: the file changed meanwhile";
    const UNKNOWN: &str = "onedrive: download broke off and can't go on: the service doesn't tell \
                           whether the file changed meanwhile";
    // cTags of the first open, the re-open, the check after it; outcome
    let cases: [(&'static [&'static str], &str); 6] = [
        (&["c1"], SAME),
        (&["hash1"], SAME),
        (&["c1", "c2"], CHANGED),
        (&["hash1", "hash2"], CHANGED),
        // changed between the item request and the re-open
        (&["c1", "c1", "c2"], CHANGED),
        (&[""], UNKNOWN),
    ];
    for (i, (ctags, want)) in cases.into_iter().enumerate() {
        let f = download_fake(&format!("dlver{i}"), ctags, |n, r| match n {
            0 => breaks_after(200, "ab"),
            _ => {
                assert_eq!(r.h("range"), Some("bytes=2-"));
                part(2, 4, "cd")
            }
        });
        let mut got = Vec::new();
        let mut r = f.d.reader("me@example.com/f", 0, None).unwrap();
        let e = r.read_to_end(&mut got).err().map(|e| e.to_string());
        assert_eq!(e.as_deref().unwrap_or(SAME), want, "{ctags:?}");
        assert_eq!(got, if want == SAME { &b"abcd"[..] } else { b"ab" });
    }
}

/// An item answer that breaks off is asked again, at the first open and at a re-open; the
/// 416 of a stream that broke at the exact end is the end by the item's size.
#[test]
fn a_download_survives_broken_item_answers() {
    let n = AtomicU32::new(0);
    let f = fake("dlitem", move |r| match r.url.starts_with(G) {
        true => {
            let item =
                r#"{"size":2,"cTag":"c1","@microsoft.graph.downloadUrl":"https://dl.test/f"}"#;
            match n.fetch_add(1, SeqCst) % 2 {
                0 => breaks_after(200, &item[..20]),
                _ => resp(200, item),
            }
        }
        false if r.h("range").is_some() => resp(416, ""),
        false => breaks_after(200, "ab"),
    });
    let mut got = String::new();
    let mut r = f.d.reader("me@example.com/f", 0, None).unwrap();
    r.read_to_string(&mut got).unwrap();
    assert_eq!(got, "ab");
}

/// The URL of a long download expires: a re-open asks for a new one.
#[test]
fn a_resumed_download_gets_a_fresh_url() {
    let f = download_fake("dlfresh", &["c1"], |n, r| match (n, r.h("range")) {
        (0, None) => breaks_after(200, "ab"),
        (_, Some("bytes=2-")) if r.url.ends_with("SECRET1") => part(2, 4, "cd"),
        // the range ignored: skipped to the offset
        (_, Some("bytes=1-")) => resp(200, "abcd"),
        _ => resp(401, ""),
    });
    let read = |offset| {
        let mut got = String::new();
        let mut r = f.d.reader("me@example.com/f", offset, None).unwrap();
        r.read_to_string(&mut got).unwrap();
        got
    };
    assert_eq!(read(0), "abcd");
    assert_eq!(read(1), "bcd");
}

#[test]
fn a_range_past_the_end_is_the_end() {
    let f = download_fake("dl416", &["c1"], |_, _| Resp {
        content_range: Some("bytes */9".into()),
        ..resp(416, "")
    });
    let mut got = Vec::new();
    let mut r = f.d.reader("me@example.com/f", 9, None).unwrap();
    r.read_to_end(&mut got).unwrap();
    assert!(got.is_empty());
    assert_eq!(f.graph().len(), 2);
    let e = f.d.reader("me@example.com/f", 8, None).err().unwrap();
    assert_eq!(e.status, abi::IO);
}

#[test]
fn the_download_url_is_never_in_errors() {
    let refused = |_, _: &Rec| resp(401, r#"{"error":{"code":"unauthenticated"}}"#);
    let f = download_fake("dlleak", &["c1"], refused);
    let e = f.d.reader("me@example.com/f", 0, None).err().unwrap();
    // IO: the link was refused, not the sign-in
    assert_eq!(
        (e.status, e.msg.as_str()),
        (abi::IO, "onedrive: GET download: HTTP 401 unauthenticated")
    );
    // the same for a re-open
    let f = download_fake("dlleak2", &["c1"], move |n, r| match n {
        0 => breaks_after(200, "ab"),
        _ => refused(n, r),
    });
    let mut r = f.d.reader("me@example.com/f", 0, None).unwrap();
    let e = r.read_to_end(&mut Vec::new()).unwrap_err().to_string();
    assert_eq!(e, "onedrive: GET download: HTTP 401 unauthenticated");
}

#[test]
fn mkdir_delete_rename_and_errors() {
    let f = fake("ops", |r| match (r.method, r.url.as_str()) {
        ("POST", "https://g.test/me/drive/root:/a:/children") => resp(
            409,
            r#"{"error":{"code":"nameAlreadyExists","message":"x"}}"#,
        ),
        ("POST", "https://g.test/me/drive/root/children") => resp(201, "{}"),
        ("GET", "https://g.test/me/drive/root:/full?$select=folder") => {
            resp(200, r#"{"folder":{"childCount":2}}"#)
        }
        ("GET", "https://g.test/me/drive/root:/empty?$select=folder") => {
            resp(200, r#"{"folder":{"childCount":0}}"#)
        }
        ("GET", "https://g.test/me/drive/root:/to?$select=id") => resp(200, r#"{"id":"P1"}"#),
        ("GET", u) if u.contains("missing") => {
            resp(404, r#"{"error":{"code":"itemNotFound","message":"gone"}}"#)
        }
        ("DELETE", _) | ("PATCH", _) => resp(204, ""),
        (m, u) => panic!("{m} {u}"),
    });
    f.d.mkdir("me@example.com/new").unwrap();
    let body: serde_json::Value = serde_json::from_slice(&f.graph()[0].body).unwrap();
    assert_eq!(
        (
            body["name"].as_str(),
            body["@microsoft.graph.conflictBehavior"].as_str()
        ),
        (Some("new"), Some("fail"))
    );
    assert_eq!(
        f.d.mkdir("me@example.com/a/b").unwrap_err().status,
        abi::EXISTS
    );
    assert_eq!(f.d.mkdir("someone").unwrap_err().status, abi::INVALID);
    let e = f.d.stat("me@example.com/missing").unwrap_err();
    assert_eq!(
        (e.status, e.msg.as_str()),
        (
            abi::NOT_FOUND,
            "onedrive: GET https://g.test/me/drive/root:/missing: HTTP 404 itemNotFound gone"
        )
    );
    assert_eq!(
        f.d.remove_dir("me@example.com/full").unwrap_err().status,
        abi::NOT_EMPTY
    );
    f.d.remove_dir("me@example.com/empty").unwrap();
    f.d.remove_file("me@example.com/x y").unwrap();
    let del = f.graph().pop().unwrap();
    assert_eq!(
        (del.method, del.url.as_str()),
        ("DELETE", "https://g.test/me/drive/root:/x%20y")
    );
    // rename in place: name only; to another folder: its id too
    f.d.rename("me@example.com/a", "me@example.com/b").unwrap();
    let p = f.graph().pop().unwrap();
    assert_eq!(
        p.url,
        "https://g.test/me/drive/root:/a?@microsoft.graph.conflictBehavior=fail"
    );
    assert_eq!(String::from_utf8(p.body).unwrap(), r#"{"name":"b"}"#);
    f.d.rename("me@example.com/a", "me@example.com/to/c")
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&f.graph().pop().unwrap().body).unwrap();
    assert_eq!(
        (v["name"].as_str(), v["parentReference"]["id"].as_str()),
        (Some("c"), Some("P1"))
    );
    assert_eq!(
        f.d.rename("me@example.com/a", "other@example.com/a")
            .unwrap_err()
            .status,
        abi::UNSUPPORTED
    );
    // F8 on an account = sign out
    f.d.remove_dir("me@example.com").unwrap();
    assert!(auth::load_accounts(&f.tokens).unwrap().is_empty());
    assert_eq!(
        f.d.remove_dir("me@example.com").unwrap_err().status,
        abi::NOT_FOUND
    );
}

#[test]
fn sign_in_adds_the_account() {
    let tokens = std::env::temp_dir().join(format!("cmdr-od-signin-{}.toml", std::process::id()));
    let _ = std::fs::remove_file(&tokens);
    let jwt = format!(
        "e30.{}.s",
        data_encoding::BASE64URL_NOPAD.encode(br#"{"preferred_username":"new@example.com"}"#)
    );
    let http = move |_: &Req| -> io::Result<Resp> {
        Ok(resp(
            200,
            format!(r#"{{"access_token":"a","refresh_token":"r","id_token":"{jwt}"}}"#),
        ))
    };
    // the fake browser goes straight to the redirect with a code and the right state
    fn browser(url: &str) -> io::Result<()> {
        let q = |k: &str| {
            let v = url
                .split(&format!("&{k}="))
                .nth(1)
                .unwrap()
                .split('&')
                .next()
                .unwrap();
            abi::url::pct_decode(v).unwrap()
        };
        let (port, state) = (
            q("redirect_uri").rsplit(':').next().unwrap().to_owned(),
            q("state"),
        );
        std::thread::spawn(move || {
            let mut s = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
            write!(s, "GET /?code=c&state={state} HTTP/1.1\r\n\r\n").unwrap();
            let _ = s.read_to_end(&mut Vec::new());
        });
        Ok(())
    }
    let d = Arc::new(
        OneDrive::with(
            Arc::new(http),
            G,
            "https://login.test",
            Some(tokens.clone()),
        )
        .testing(settings, browser),
    );
    assert_eq!(glue::Fs::actions(&*d, SIGN_IN).unwrap()[0].id, "sign-in");
    assert!(glue::Fs::actions(&*d, "me@example.com").unwrap().is_empty());
    glue::Fs::run_action(
        &*d,
        SIGN_IN,
        "sign-in",
        &[],
        &|| false,
        &commander_plugin_abi::Job::NONE,
    )
    .unwrap()
    .unwrap();
    assert_eq!(all(&d, "").unwrap(), [[SIGN_IN, "new@example.com"]]);
    // entering <Sign in> signs in too (a second time: same account, folder stays empty)
    assert!(all(&d, SIGN_IN).unwrap().is_empty());
    std::fs::remove_file(&tokens).unwrap();
    assert_eq!(OneDrive::open("s3://x").err().unwrap().status, abi::INVALID);
}

#[test]
fn edge_cases() {
    // network errors are retried; a direct 200 download skips to the offset
    let n = AtomicU32::new(0);
    let f = fake("edge", move |r| match (r.method, r.url.as_str()) {
        ("GET", u) if u.ends_with("/root:/f") => resp(200, "{}"),
        ("GET", u) if u.ends_with("/f:/content") => resp(200, "0123456789"),
        ("GET", u) if u.contains("?$select=folder") => resp(200, r#"{"name":"file"}"#),
        ("GET", _) => match n.fetch_add(1, SeqCst) {
            0 => resp(403, r#"{"error":{"code":"accessDenied"}}"#),
            1 => resp(400, "{}"),
            _ => resp(200, r#"{"name":"x"}"#),
        },
        ("POST", _) => resp(200, "{}"),
        ("PUT", _) => resp(500, ""),
        (m, u) => panic!("{m} {u}"),
    });
    let mut s = String::new();
    f.d.reader("me@example.com/f", 4, None)
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "456789");
    s.clear();
    f.d.reader("me@example.com/f", 0, None)
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "0123456789");
    assert_eq!(
        f.d.stat("me@example.com/a").unwrap_err().status,
        abi::DENIED
    );
    assert_eq!(
        f.d.stat("me@example.com/a").unwrap_err().status,
        abi::INVALID
    );
    assert_eq!(
        f.d.remove_dir("me@example.com/file").unwrap_err().status,
        abi::INVALID
    );
    assert_eq!(
        f.d.remove_file("me@example.com").unwrap_err().status,
        abi::INVALID
    );
    assert_eq!(
        f.d.writer("me@example.com", false, 1, None)
            .err()
            .unwrap()
            .status,
        abi::INVALID
    );
    assert_eq!(
        f.d.reader(SIGN_IN, 0, None).err().unwrap().status,
        abi::UNSUPPORTED
    );
    for p in ["", SIGN_IN, "me@example.com", "<Sign in>/x"] {
        assert_eq!(f.d.stat(p).unwrap().kind, abi::KIND_DIR, "{p}");
    }
    // no uploadUrl / 5xx on every chunk / less data than announced
    let big = drive::SIMPLE_MAX + 1;
    assert_eq!(
        f.d.writer("me@example.com/b", false, big, None)
            .err()
            .unwrap()
            .status,
        abi::IO
    );
    let w = f.d.writer("me@example.com/s", false, 2, None).unwrap();
    assert_eq!(w.finish().unwrap_err().status, abi::IO, "PUT 500 x5");
    let g = fake("short", |r| match r.method {
        "POST" => resp(200, r#"{"uploadUrl":"https://up.test/x"}"#),
        _ => resp(204, ""),
    });
    let mut w = g.d.writer("me@example.com/s", false, big, None).unwrap();
    w.write(b"abc").unwrap();
    assert_eq!(
        w.finish().unwrap_err().msg,
        "onedrive: less data than the announced size"
    );
    // cancelled before a request; the network down
    let w =
        g.d.writer("me@example.com/c", false, big, Some(Box::new(|| true)));
    assert_eq!(w.err().unwrap().status, abi::CANCELLED);
    let down = OneDrive::with(
        Arc::new(|_: &Req| -> io::Result<Resp> { Err(io::ErrorKind::ConnectionReset.into()) }),
        G,
        "https://login.test",
        Some(g.tokens.clone()),
    )
    .testing(settings, |_| Ok(()));
    let e = down.stat("me@example.com/x").unwrap_err();
    assert_eq!(e.status, abi::IO);
    assert!(e.msg.starts_with("onedrive: sign-in server:"), "{}", e.msg);
}

#[test]
fn mounted_account_and_refused_refresh() {
    let f = fake("mount", |r| {
        assert!(r.url.starts_with("https://g.test/me/drive/root:/sub/x?"));
        resp(200, r#"{"name":"x","size":1,"file":{}}"#)
    });
    let mut d = OneDrive::open("onedrive://me@example.com/").unwrap();
    let http: Arc<dyn crate::http::Transport> = Arc::new({
        let log = f.log.clone();
        move |r: &Req| -> io::Result<Resp> {
            log.lock().unwrap().push(Rec {
                method: r.method,
                url: r.url.to_owned(),
                headers: r.headers.clone(),
                body: r.body.to_vec(),
            });
            Ok(match r.url.starts_with("https://login.test") {
                true => resp(
                    400,
                    r#"{"error":"invalid_grant","error_description":"revoked"}"#,
                ),
                false => resp(200, "{}"),
            })
        }
    });
    d.replace_for_test(http, G, "https://login.test", Some(f.tokens.clone()));
    let e = d.stat("sub/x").unwrap_err();
    assert_eq!(e.status, abi::AUTH_EXPIRED);
    assert!(e.msg.contains("open <Sign in>"), "{}", e.msg);
    // through the glue trait: the same calls
    let d = f.d.clone();
    use glue::Fs;
    assert_eq!(
        <OneDrive as Fs>::stat(&d, "me@example.com/sub/x")
            .unwrap()
            .size,
        1
    );
    let l = <OneDrive as Fs>::list(&d, "").unwrap();
    assert_eq!(
        <OneDrive as Fs>::icon(&l, &glue::Item::dir("me@example.com")),
        abi::ICON_ACCOUNT
    );
    assert_eq!(<OneDrive as Fs>::icon(&l, &glue::Item::dir(SIGN_IN)), 0);
    assert!(
        <OneDrive as Fs>::run_action(
            &d,
            "",
            "nope",
            &[],
            &|| false,
            &commander_plugin_abi::Job::NONE
        )
        .is_none()
    );
}

#[test]
fn glue_delegates() {
    use glue::Fs;
    let f = fake("glue", |r| match (r.method, r.url.as_str()) {
        ("GET", u) if u.contains(":/children") => resp(200, r#"{"value":[{"name":"a"}]}"#),
        ("GET", u) if u.contains("?$select=folder") => resp(200, r#"{"folder":{"childCount":0}}"#),
        ("GET", u) if u.ends_with("root:/f") => resp(200, "{}"),
        ("GET", _) => resp(200, "xyz"),
        _ => resp(201, "{}"),
    });
    let d = &f.d;
    assert!(<OneDrive as Fs>::open("onedrive://").is_ok());
    let mut l = <OneDrive as Fs>::list(d, "me@example.com/d").unwrap();
    assert_eq!(
        <OneDrive as Fs>::next_batch(&mut l, 9, &|| false).unwrap()[0].name,
        "a"
    );
    let mut s = String::new();
    <OneDrive as Fs>::reader(d, "me@example.com/f", 1)
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "yz");
    let mut w = <OneDrive as Fs>::writer(d, "me@example.com/n", false, 1).unwrap();
    <OneDrive as Fs>::write(&mut w, b"1").unwrap();
    <OneDrive as Fs>::finish(w).unwrap();
    let w =
        <OneDrive as Fs>::writer_job(d, "me@example.com/n", true, 0, Box::new(|| false)).unwrap();
    <OneDrive as Fs>::finish(w).unwrap();
    <OneDrive as Fs>::mkdir(d, "me@example.com/m").unwrap();
    <OneDrive as Fs>::remove_file(d, "me@example.com/m").unwrap();
    <OneDrive as Fs>::remove_dir(d, "me@example.com/m").unwrap();
    <OneDrive as Fs>::rename(d, "me@example.com/m", "me@example.com/k", &|| false).unwrap();
}

/// The real ureq transport against a one-shot local HTTP server. Each answer closes its
/// socket (`connection: close`), and the server drains what the client sent before the drop:
/// closing with unread bytes makes Windows send RST (flaky ConnectionAborted on CI).
#[test]
fn ureq_transport() {
    use crate::http::{Transport, Ureq};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let mut reqs = Vec::new();
        for answer in [
            "HTTP/1.1 302 Found\r\nlocation: https://dl.test/x\r\nretry-after: 3\r\n\
             connection: close\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 206 Partial Content\r\nconnection: close\r\n\
             content-range: bytes 1-2/3\r\ncontent-length: 2\r\n\r\nok",
        ] {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = vec![0; 4096];
            let n = s.read(&mut buf).unwrap();
            reqs.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            s.write_all(answer.as_bytes()).unwrap();
            s.shutdown(std::net::Shutdown::Write).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = s.read_to_end(&mut Vec::new()); // until the client closes
        }
        reqs
    });
    let t = Ureq::default();
    let url = format!("http://127.0.0.1:{port}/a");
    let r = t
        .send(&Req {
            method: "GET",
            url: &url,
            headers: vec![("x-a", "1".into())],
            body: &[],
        })
        .unwrap();
    assert_eq!(
        (r.status, r.retry_after, r.location.as_deref()),
        (302, Some(3), Some("https://dl.test/x"))
    );
    drop(r); // closes that socket: the server stops draining it
    let r = t
        .send(&Req {
            method: "POST",
            url: &url,
            headers: vec![],
            body: b"hi",
        })
        .unwrap();
    assert_eq!(r.content_range.as_deref(), Some("bytes 1-2/3"));
    assert_eq!((r.status, r.text()), (206, "ok".to_owned()));
    let reqs = h.join().unwrap();
    assert!(
        reqs[0].starts_with("GET /a ") && reqs[0].contains("x-a: 1"),
        "{}",
        reqs[0]
    );
    assert!(
        reqs[1].starts_with("POST /a ") && reqs[1].contains("content-length: 2"),
        "{}",
        reqs[1]
    );
    let bad = t.send(&Req {
        method: "GET",
        url: "http://127.0.0.1:1/",
        headers: vec![],
        body: &[],
    });
    assert!(bad.is_err());
}

#[test]
fn upload_url_never_in_errors_and_low_hint_spills() {
    let f = fake("leak", |r| match (r.method, r.url.as_str()) {
        ("POST", _) => resp(200, r#"{"uploadUrl":"https://up.test/SECRET"}"#),
        ("PUT", u) if u.contains("SECRET") => resp(500, r#"{"error":{"code":"x"}}"#),
        ("PUT", _) => resp(201, "{}"),
        _ => resp(204, ""),
    });
    let mut w =
        f.d.writer("me@example.com/big", false, CHUNK as u64 * 2, None)
            .unwrap();
    let e = w.write(&vec![0; CHUNK]).unwrap_err();
    assert!(!e.msg.contains("SECRET"), "{}", e.msg);
    assert_eq!(e.msg, "onedrive: PUT upload session: HTTP 500 x");
    drop(w);
    // hint 0, then data: one PUT with all of it (spilled past SIMPLE_MAX: a session)
    let mut w = f.d.writer("me@example.com/a", false, 0, None).unwrap();
    w.write(b"abc").unwrap();
    w.finish().unwrap();
    let put = f.graph().into_iter().rfind(|r| r.method == "PUT").unwrap();
    assert_eq!(put.body, b"abc");
    let mut w = f.d.writer("me@example.com/b", false, 1, None).unwrap();
    w.write(&vec![1; drive::SIMPLE_MAX as usize + 1]).unwrap();
    assert!(
        w.finish().is_err(),
        "spilled to a session: its chunk PUT fails here"
    );
    assert!(
        f.graph()
            .iter()
            .any(|r| r.url.ends_with("/b:/createUploadSession"))
    );
}

#[test]
fn download_3xx_without_url_is_an_error() {
    let f = fake("3xx", |r| match r.url.ends_with(":/content") {
        true => resp(302, ""),
        false => resp(200, "{}"),
    });
    assert_eq!(
        f.d.reader("me@example.com/f", 0, None)
            .err()
            .unwrap()
            .status,
        abi::IO
    );
}

/// A desktop-client folder: root entry (no <Sign in>), every op on the local folder.
#[test]
fn desktop_client_folder_is_used_without_sign_in() {
    use glue::Fs;
    let dir = std::env::temp_dir().join(format!("cmdr-od-client-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let f = fake("client", |r| panic!("no Graph call expected: {}", r.url));
    let mut d = OneDrive::with(
        Arc::new(|_: &Req| -> io::Result<Resp> { panic!("no HTTP") }),
        G,
        "https://login.test",
        Some(f.tokens.clone()),
    )
    .testing(settings, |_| Ok(()));
    d.locals = vec![("OneDrive - Org".into(), dir.clone())];
    let d = Arc::new(d);
    assert_eq!(all(&d, "").unwrap(), [["OneDrive - Org", "me@example.com"]]);
    let l = <OneDrive as Fs>::list(&d, "").unwrap();
    assert_eq!(
        <OneDrive as Fs>::icon(&l, &glue::Item::dir("OneDrive - Org")),
        abi::ICON_ACCOUNT
    );
    let root = "OneDrive - Org";
    assert_eq!(
        <OneDrive as Fs>::actions(&d, root).unwrap()[0].id,
        "sign-in"
    );
    assert!(
        <OneDrive as Fs>::actions(&d, &format!("{root}/x"))
            .unwrap()
            .is_empty()
    );
    <OneDrive as Fs>::mkdir(&d, &format!("{root}/sub")).unwrap();
    let mut w = <OneDrive as Fs>::writer_job(
        &d,
        &format!("{root}/sub/a.txt"),
        false,
        3,
        Box::new(|| false),
    )
    .unwrap();
    <OneDrive as Fs>::write(&mut w, b"abc").unwrap();
    <OneDrive as Fs>::finish(w).unwrap();
    assert_eq!(
        std::fs::read(dir.join("sub").join("a.txt")).unwrap(),
        b"abc"
    );
    let w = <OneDrive as Fs>::writer(&d, &format!("{root}/sub/a.txt"), false, 1);
    assert_eq!(w.err().unwrap().status, abi::EXISTS);
    let mut l = <OneDrive as Fs>::list(&d, &format!("{root}/sub")).unwrap();
    let items = <OneDrive as Fs>::next_batch(&mut l, 9, &|| false).unwrap();
    assert_eq!((items[0].name.as_str(), items[0].size), ("a.txt", 3));
    assert_eq!(<OneDrive as Fs>::icon(&l, &items[0]), 0);
    assert_eq!(
        <OneDrive as Fs>::stat(&d, &format!("{root}/sub/a.txt"))
            .unwrap()
            .size,
        3
    );
    let mut s = String::new();
    <OneDrive as Fs>::reader(&d, &format!("{root}/sub/a.txt"), 1)
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "bc");
    <OneDrive as Fs>::rename(
        &d,
        &format!("{root}/sub/a.txt"),
        &format!("{root}/b.txt"),
        &|| false,
    )
    .unwrap();
    let e = <OneDrive as Fs>::rename(
        &d,
        &format!("{root}/b.txt"),
        "me@example.com/b.txt",
        &|| false,
    );
    assert_eq!(e.unwrap_err().status, abi::UNSUPPORTED);
    <OneDrive as Fs>::remove_file(&d, &format!("{root}/b.txt")).unwrap();
    <OneDrive as Fs>::remove_dir(&d, &format!("{root}/sub")).unwrap();
    assert_eq!(
        <OneDrive as Fs>::remove_dir(&d, root).unwrap_err().status,
        abi::INVALID
    );
    for (a, b) in [(root, "OneDrive - Org/x"), ("OneDrive - Org/sub", root)] {
        let e = <OneDrive as Fs>::rename(&d, a, b, &|| false).unwrap_err();
        assert_eq!(e.status, abi::INVALID);
    }
    assert!(dir.is_dir(), "the client's folder stays");
    // mounted at the account itself
    let mut m = OneDrive::open(&format!("onedrive://{root}")).unwrap();
    m.locals = vec![(root.into(), dir.clone())];
    assert_eq!(m.local("x").unwrap().unwrap(), dir.join("x"));
    for bad in ["a\\..\\..\\x", "C:\\x"] {
        let e = <OneDrive as Fs>::stat(&d, &format!("{root}/{bad}")).unwrap_err();
        assert_eq!(e.status, abi::INVALID, "{bad}");
    }
    assert!(m.is_local_root(""));
    #[cfg(windows)]
    never_the_twin_of_an_odd_name(&d, root, &dir);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Without `\\?\` Windows takes `x.` for `x` and `D.\f` for `D\f` (B124).
#[cfg(windows)]
fn never_the_twin_of_an_odd_name(d: &Arc<OneDrive>, root: &str, dir: &std::path::Path) {
    use glue::Fs;
    let exact = std::path::PathBuf::from(format!(r"\\?\{}", dir.display()));
    for sub in ["D", "D."] {
        std::fs::create_dir(exact.join(sub)).unwrap();
    }
    let files = ["x", "x.", r"D\f", r"D.\f"];
    for f in files {
        std::fs::write(exact.join(f), f).unwrap();
    }
    for odd in ["x.", "D./f", "nul"] {
        let name = odd.split('/').next().unwrap();
        let (at, new) = (format!("{root}/{odd}"), format!("{root}/new"));
        let errs = [
            <OneDrive as Fs>::stat(d, &at).err(),
            <OneDrive as Fs>::reader(d, &at, 0).err(),
            <OneDrive as Fs>::writer(d, &at, true, 0).err(),
            <OneDrive as Fs>::mkdir(d, &at).err(),
            <OneDrive as Fs>::remove_file(d, &at).err(),
            <OneDrive as Fs>::remove_dir(d, &at).err(),
            <OneDrive as Fs>::rename(d, &at, &new, &|| false).err(),
            <OneDrive as Fs>::rename(d, &format!("{root}/x"), &at, &|| false).err(),
            <OneDrive as Fs>::list(d, &at).err(),
        ];
        for (i, e) in errs.into_iter().enumerate() {
            let e = e.unwrap_or_else(|| panic!("{odd}: call {i} went through"));
            assert_eq!(e.status, abi::INVALID);
            assert!(e.msg.contains(&format!("'{name}' ")), "{}", e.msg);
        }
    }
    for f in files {
        assert_eq!(std::fs::read_to_string(exact.join(f)).unwrap(), f);
    }
    // `dir` itself goes in the caller; the odd names only this way.
    for sub in ["D.", "D"] {
        std::fs::remove_dir_all(exact.join(sub)).unwrap();
    }
    for f in ["x.", "x"] {
        std::fs::remove_file(exact.join(f)).unwrap();
    }
}

/// A copy job runs many files at once (plugin.toml `parallel_files`): each request goes out on
/// its own; the cold access token is refreshed once for all of them, and so is a token the
/// server then refuses (401 on every request); idle connections are kept for that many files.
#[test]
fn parallel_requests_share_one_token_refresh() {
    const N: usize = 16;
    assert_eq!(
        crate::http::Ureq::default()
            .0
            .config()
            .max_idle_connections_per_host(),
        crate::http::IDLE
    );
    let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gone = Arc::clone(&revoked);
    let f = fake("parallel", move |r| {
        if gone.load(SeqCst) && r.h("authorization") == Some("Bearer at1") {
            return resp(401, r#"{"error":{"code":"InvalidAuthenticationToken"}}"#);
        }
        let (_, rest) = r.url.split_once("root:/").unwrap();
        let name = rest.split_once('?').unwrap().0;
        let size = name.trim_start_matches('f');
        resp(
            200,
            format!(r#"{{"name":"{name}","size":{size},"file":{{}}}}"#),
        )
    });
    let round = || {
        let go = std::sync::Barrier::new(N);
        std::thread::scope(|s| {
            for i in 0..N {
                let (d, go) = (&f.d, &go);
                s.spawn(move || {
                    go.wait();
                    let st = d.stat(&format!("me@example.com/f{i}")).unwrap();
                    assert_eq!(st.size, i as u64);
                });
            }
        });
    };
    round();
    assert_eq!(f.refreshes.load(SeqCst), 1);
    revoked.store(true, SeqCst);
    round();
    assert_eq!(f.refreshes.load(SeqCst), 2, "one refresh for all the 401s");
}

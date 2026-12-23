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
    /// Source keys (by prefix) whose CopyObject is refused (403 AccessDenied).
    fail_copy: Option<String>,
    /// Source keys whose CopyObject answers 500.
    broken: Option<fn(&str) -> bool>,
    /// ETag the HEAD of `e/big` shows.
    big_etag: String,
    /// UploadPartCopy answers ETags that are no MD5.
    opaque_parts: bool,
    /// Source key whose CopyObject answers 400 ExpiredToken.
    expired: Option<String>,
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
    /// Listings ignore `prefix` (a broken proxy): every key from the start.
    ignore_prefix: bool,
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
        let prefix = arg("prefix").filter(|_| !self.ignore_prefix);
        let prefix = prefix.unwrap_or_default();
        let delim = arg("delimiter").is_some();
        // the token = the last key sent (like S3's, it survives deletes meanwhile)
        let after = arg("continuation-token");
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
        let start = after.map_or(0, |a| entries.partition_point(|e| e.1 <= a));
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
                "<IsTruncated>true</IsTruncated><NextContinuationToken>{}</NextContinuationToken>",
                entries[end - 1].1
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
            "HEAD" if key == "e/big" && self.has(&key) => {
                let n = lock(&self.objs)[&key];
                let h = format!("Content-Length: {n}\r\nETag: \"{}\"\r\n", self.big_etag);
                (200, h, String::new())
            }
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
                let etag = match self.opaque_parts {
                    true => "p".to_owned(),
                    false => "0".repeat(32),
                };
                ok(&format!(
                    "<CopyPartResult><ETag>\"{etag}\"</ETag></CopyPartResult>"
                ))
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
                if self.fail_copy.as_ref().is_some_and(|p| src.starts_with(p)) {
                    return denied();
                }
                if self.broken.is_some_and(|f| f(&src)) {
                    return (500, String::new(), String::new());
                }
                if self.expired.as_deref() == Some(src.as_str()) {
                    let x = "<Error><Code>ExpiredToken</Code><Message>old</Message></Error>";
                    return (400, String::new(), x.into());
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
        let last = Mutex::new((0, 0));
        let progress = |d, t| *lock(&last) = (d, t);
        st.rename("b", "d", "b", "e", (&|| false, &progress))
            .unwrap();
        assert_eq!(each_once(&b, n), n);
        let all = 3 * (n as u64 + 1); // `d/` too (3 bytes in this fake)
        assert_eq!(*lock(&last), (all, all), "bytes moved");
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
    st.rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap();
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
    let e = st
        .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap_err();
    assert_eq!(e.status, abi::DENIED, "{}", e.msg);
    assert!(e.msg.contains("not copied:\n  d/k0100: "), "{}", e.msg);
    assert_eq!(each_once(&b, n), n - 1, "the others went on");
    assert!(b.has("d/k0100"));
    assert!(e.msg.contains("moved 199 of 200 objects"), "{}", e.msg);
    assert!(e.msg.contains(", 1 failed;"), "{}", e.msg);
}

/// Many failures: all counted, the first [`NAMED`] named; every other object moved.
#[test]
fn many_failed_copies_are_counted_and_the_first_named() {
    let n = 1500;
    let b = Arc::new(Bucket {
        fail_copy: Some("d/k01".into()),
        ..Bucket::with(keys(n))
    });
    let st = store(Flavor::S3, &b, 4);
    let e = st
        .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap_err();
    assert_eq!(each_once(&b, n), n - 100);
    assert!(e.msg.contains("moved 1400 of 1500 objects"), "{}", e.msg);
    assert!(e.msg.contains(", 100 failed;"), "{}", e.msg);
    assert!(e.msg.contains("\n  (+95 more)"), "{}", e.msg);
    assert_eq!(e.msg.matches("\n  d/k01").count(), NAMED, "{}", e.msg);
}

/// Rejected credentials would fail every object: the move stops, and the error stays the
/// login error the host understands.
#[test]
fn expired_credentials_stop_the_move() {
    let n = 200;
    let b = Arc::new(Bucket {
        expired: Some("d/k0007".into()),
        ..Bucket::with(keys(n))
    });
    let st = store(Flavor::S3, &b, 1);
    let e = st
        .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap_err();
    assert_eq!(e.status, abi::AUTH_EXPIRED, "{}", e.msg);
    let first = e.msg.lines().next().unwrap();
    assert!(first.contains("expired"), "{}", e.msg);
    assert!(first.contains("moved 7 of"), "{}", e.msg);
    assert_eq!(each_once(&b, n), 7);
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
        let e = st
            .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
            .unwrap_err();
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
    let e = st
        .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap_err();
    assert!(e.msg.contains("listing failed: "), "{}", e.msg);
    let moved = each_once(&b, n);
    assert!(moved <= 1000, "{moved}");
    assert!(
        e.msg.contains(&format!("moved {moved} objects")),
        "{}",
        e.msg
    );
}

/// B100: a server that ignores the prefix lists `d0/x` after the `d/` pages: the move stops
/// there - `d0/x` is never copied (to `e/0/x`) nor deleted, every `d/` key is at exactly one
/// of source / target, and no worker panics on the key.
#[test]
fn a_listed_key_outside_the_folder_stops_the_move() {
    let n = 50;
    let b = Arc::new(Bucket {
        ignore_prefix: true,
        ..Bucket::with(keys(n).chain(["d0/x".into()]))
    });
    let st = serve_as(
        Flavor::S3,
        {
            let b = Arc::clone(&b);
            move |m, p, h, body| b.answer(m, p, h, body)
        },
        Tuning {
            page: 10,
            files: 4,
            retries: 0,
            ..Tuning::default()
        },
    );
    let e = st
        .move_dir(("b", "d/"), ("b", "e"), (&|| false, &|_, _| {}))
        .unwrap_err();
    assert_eq!(e.status, abi::IO, "{}", e.msg);
    assert!(
        e.msg.contains("\"d0/x\", which is not under \"d/\""),
        "{}",
        e.msg
    );
    assert!(b.has("d0/x") && !b.has("e/0/x"), "{:?}", lock(&b.objs));
    let moved = each_once(&b, n);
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
        .rename("b", "d", "b", "e", (&|| flag.load(Relaxed), &|_, _| {}))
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
    st.rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap();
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
    let e = st
        .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap_err();
    assert!(e.msg.contains("not copied:\n  d/k0007: "), "{}", e.msg);
    assert!(e.msg.contains("InternalError"), "{}", e.msg);
    assert!(b.has("d/k0007") && !b.has("e/k0007"));
    assert_eq!(each_once(&b, n), n - 1, "the others went on");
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
        let r = st.rename("b", "d", "b", "e", (&|| false, &|_, _| {}));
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
    st.rename("b", "d/k0000", "b", "d/z", (&|| false, &|_, _| {}))
        .unwrap_err();
    assert!(b.has("d/k0000") && !b.has("d/z"));
}

/// A retried Complete answering NoSuchUpload (the first answer was lost) is not a failure
/// only when the object has the multipart ETag of exactly our parts; size alone never.
#[test]
fn a_lost_complete_copy_is_checked_by_the_multipart_etag() {
    use md5::Digest;
    // 96 parts of 64 MiB, every part ETag 16 zero bytes
    let md5: String = (md5::Md5::digest([0u8; 16 * 96]).iter())
        .map(|b| format!("{b:02x}"))
        .collect();
    let ours = format!("{md5}-96");
    let theirs = format!("{}-96", "1".repeat(32));
    for (big_etag, opaque_parts, proven) in [
        (ours.clone(), false, true),
        (theirs, false, false),
        (ours, true, false),
    ] {
        let b = Arc::new(Bucket {
            big_head: "ETag: \"big1\"\r\n".into(),
            complete_lost: true,
            big_etag,
            opaque_parts,
            ..Bucket::default()
        });
        lock(&b.objs).insert("d/big".into(), 6 << 30);
        let st = store(Flavor::S3, &b, 4);
        let r = st.rename("b", "d", "b", "e", (&|| false, &|_, _| {}));
        assert_eq!(b.has("d/big"), !proven, "source kept unless proven");
        match r {
            Ok(()) => assert!(proven),
            Err(e) => {
                assert!(!proven, "{}", e.msg);
                assert_eq!(e.status, abi::IO, "{}", e.msg);
                assert!(e.msg.contains("not proven"), "{}", e.msg);
            }
        }
    }
}

/// [`BROKEN`] server failures in a row end the move; the sources not moved stay.
#[test]
fn an_outage_stops_the_move() {
    let n = 300;
    let b = Arc::new(Bucket {
        broken: Some(|k| k >= "d/k0100"),
        ..Bucket::with(keys(n))
    });
    let st = store(Flavor::S3, &b, 1);
    let e = st
        .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap_err();
    assert_eq!(e.status, abi::IO, "{}", e.msg);
    assert!(
        e.msg
            .contains("\nstopped after 20 failures in a row: s3: PUT b/e/k0100: "),
        "{}",
        e.msg
    );
    assert!(e.msg.contains("moved 100 of"), "{}", e.msg);
    assert!(e.msg.contains(", 20 failed;"), "{}", e.msg);
    assert_eq!(each_once(&b, n), 100);
    assert_eq!(b.copies.load(Relaxed), 120, "nothing tried after");
}

/// A copy that works between them starts the count again.
#[test]
fn a_success_resets_the_outage_count() {
    let n = 100;
    let b = Arc::new(Bucket {
        // every 20th key works: 19 failures in a row at most
        broken: Some(|k| k[3..].parse::<u32>().unwrap() % 20 != 19),
        ..Bucket::with(keys(n))
    });
    let st = store(Flavor::S3, &b, 1);
    let e = st
        .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap_err();
    assert!(!e.msg.contains("stopped after"), "{}", e.msg);
    assert!(e.msg.contains(", 95 failed;"), "{}", e.msg);
    assert_eq!(each_once(&b, n), 5);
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
        .rename(
            "b",
            "d",
            "b",
            "e",
            (&|| at.elapsed() > Duration::from_millis(300), &|_, _| {}),
        )
        .unwrap_err();
    // uncancelled, page 2's 10 retries back off at least 0.15 + 0.6 + 2.4 + 7 x 9.6 s (~70 s):
    // 20 s proves the cancel cut them short and leaves a loaded machine room
    assert!(at.elapsed() < Duration::from_secs(20), "{:?}", at.elapsed());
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
    st.rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap();
    assert_eq!(each_once(&b, 3), 3);
    let b = Arc::new(Bucket {
        fail_copy_200: Some("d/k0000".into()),
        ..Bucket::with(keys(1))
    });
    let bb = Arc::clone(&b);
    let st = serve_as(Flavor::S3, move |m, p, h, body| bb.answer(m, p, h, body), t);
    let e = st
        .rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
        .unwrap_err();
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
        let r = st.rename("b", "d", "b", "e", (&|| false, &|_, _| {}));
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
    let slots = Gate::fixed(3, POLL);
    let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let items: Vec<usize> = (0..30).collect();
    let stop = AtomicBool::new(false);
    par_each(&items, 10, &stop, &|| false, |_, s| {
        let _slot = slots.enter(Some(s)).unwrap();
        let n = now.fetch_add(1, Relaxed) + 1;
        most.fetch_max(n, Relaxed);
        wait_for_peak(&most, 3);
        std::thread::sleep(Duration::from_millis(5));
        now.fetch_sub(1, Relaxed);
        Ok(())
    });
    assert_eq!(most.load(Relaxed), 3);
    let stop = AtomicBool::new(true);
    let empty = Gate::fixed(1, POLL);
    let _held = empty.enter(Some(&AtomicBool::new(false))).unwrap();
    assert!(empty.enter(Some(&stop)).is_none(), "a stop ends the wait");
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

/// `remove_tree` on `pre` of `b`: (result, last progress).
fn rm(st: &Store, pre: &str, cancelled: &dyn Fn() -> bool) -> (Result<()>, (u64, u64)) {
    let last = Mutex::new((0, 0));
    let r = st.remove_tree("b", pre, cancelled, &|d, t| *lock(&last) = (d, t));
    (r, take(&last))
}

/// B89: F8 on a folder = a streamed listing + DeleteObjects of 1000 keys (several at once);
/// only keys under `a/b/` go: `a/b` (an object), `a/bc`, `a/bc/1` stay.
#[test]
fn s3_remove_tree_batches_and_spares_siblings() {
    let n = 2500;
    let sib = ["d", "dx", "d0/a", "x", "a/b", "a/bc", "a/bc/1"].map(String::from);
    let b = Arc::new(Bucket::with(
        keys(n)
            .chain(["d/".into(), "a/b/1".into(), "a/b/2/3".into()])
            .chain(sib.clone()),
    ));
    let st = store(Flavor::S3, &b, 32);
    let (r, last) = rm(&st, "d/", &|| false);
    r.unwrap();
    assert_eq!(last, (n as u64 + 1, n as u64 + 1));
    assert!(keys(n).all(|k| !b.has(&k)) && !b.has("d/"));
    assert_eq!(
        b.multi.load(Relaxed),
        (n + 1).div_ceil(BATCH),
        "DeleteObjects"
    );
    assert_eq!(b.deletes.load(Relaxed), 0);
    rm(&st, "a/b/", &|| false).0.unwrap();
    assert!(!b.has("a/b/1") && !b.has("a/b/2/3"));
    assert!(sib.iter().all(|k| b.has(k)), "{:?}", lock(&b.objs));
    // gone already: NOT_FOUND (the host takes it as done); never "" or a non-folder
    assert_eq!(
        rm(&st, "d/", &|| false).0.unwrap_err().status,
        abi::NOT_FOUND
    );
    for bad in ["", "/", "d", "/d/"] {
        let e = rm(&st, bad, &|| false).0.unwrap_err();
        assert_eq!(e.status, abi::INVALID, "{bad:?}");
    }
    assert!(sib.iter().all(|k| b.has(k)));
}

/// GCS (no multi-object delete): single DELETEs, `parallel_files` at once.
#[test]
fn gcs_remove_tree_deletes_one_by_one() {
    let n = 300;
    let b = Arc::new(Bucket::with(keys(n).chain(["dx".into()])));
    let st = store(Flavor::Gcs, &b, 6);
    let (r, last) = rm(&st, "d/", &|| false);
    r.unwrap();
    assert_eq!(last, (n as u64, n as u64));
    assert_eq!((b.multi.load(Relaxed), b.deletes.load(Relaxed)), (0, n));
    assert!(b.has("dx"));
}

/// A refused key stops new deletes; the error counts and names it, it stays.
#[test]
fn remove_tree_failures_are_named_and_stop() {
    for flavor in [Flavor::S3, Flavor::Gcs] {
        let b = Arc::new(Bucket {
            fail_delete: Some("d/k0100".into()),
            ..Bucket::with(keys(3000))
        });
        let st = store(flavor, &b, 1);
        let (r, (gone, _)) = rm(&st, "d/", &|| false);
        let e = r.unwrap_err();
        assert!(e.msg.contains("not deleted:\n  d/k0100: "), "{}", e.msg);
        assert!(e.msg.contains(&format!("deleted {gone}")), "{}", e.msg);
        assert!(b.has("d/k0100") && gone < 3000, "{flavor:?} {gone}");
    }
}

/// Cancel: no new batches; what went stays gone, the rest stays.
#[test]
fn remove_tree_cancel_keeps_the_rest() {
    // 50 ms a request (> POLL): the cancel poll lands while a batch is on the wire; at
    // 5 ms a fast Mac runner finished every batch between two polls.
    let b = Arc::new(Bucket {
        delay: Duration::from_millis(50),
        ..Bucket::with(keys(5000))
    });
    let st = store(Flavor::S3, &b, 1);
    let (r, (gone, _)) = rm(&st, "d/", &|| b.multi.load(Relaxed) >= 1);
    let e = r.unwrap_err();
    assert_eq!(e.status, abi::CANCELLED, "{}", e.msg);
    let left = keys(5000).filter(|k| b.has(k)).count() as u64;
    assert!(left > 0 && left + gone == 5000, "{left} + {gone}");
}

/// A server that ignores the prefix (lists other keys): stopped, nothing outside goes.
#[test]
fn remove_tree_never_deletes_outside_the_prefix() {
    let b = Arc::new(Bucket {
        ignore_prefix: true,
        ..Bucket::with(["a".into(), "d/1".into(), "e/2".into()])
    });
    let st = store(Flavor::S3, &b, 4);
    let e = rm(&st, "d/", &|| false).0.unwrap_err();
    assert_eq!(e.status, abi::IO);
    assert!(
        e.msg.contains("\"a\", which is not under \"d/\""),
        "{}",
        e.msg
    );
    assert!(b.has("a") && b.has("d/1") && b.has("e/2"));
    // a listing that fails mid-way: what was listed and deleted stays deleted
    let b = Arc::new(Bucket {
        fail_page2: true,
        ..Bucket::with(keys(1500))
    });
    let st = serve_as(
        Flavor::S3,
        {
            let b = Arc::clone(&b);
            move |m, p, h, body| b.answer(m, p, h, body)
        },
        Tuning {
            page: 1000,
            retries: 0,
            ..Tuning::default()
        },
    );
    let e = rm(&st, "d/", &|| false).0.unwrap_err();
    assert!(e.msg.contains("listing failed"), "{}", e.msg);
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
        st.rename("b", "d", "b", "e", (&|| false, &|_, _| {}))
            .unwrap();
        println!("{n} objects, {name}: {:?}", t.elapsed());
    }
}

/// B89 F8 of a 10k-object folder, fake with 2 ms a request: the host's old walk (per
/// object HEAD + DELETE + parent check, one at a time; timed on 1000, x10) vs remove_tree.
/// `cargo test -p commander_s3 --release bench_remove_tree -- --ignored --nocapture`
#[test]
#[ignore = "timing"]
fn bench_remove_tree() {
    let n = 10_000;
    let delay = Duration::from_millis(2);
    let b = Arc::new(Bucket {
        delay,
        ..Bucket::with(keys(1000))
    });
    let st = store(Flavor::S3, &b, 32);
    let t = Instant::now();
    for k in keys(1000) {
        st.remove_file("b", &k).unwrap();
    }
    let old = t.elapsed() * 10;
    println!("{n} objects, walk + remove_file each (old): ~{old:?} (1000 timed x10)");
    for (name, flavor) in [
        ("s3 DeleteObjects", Flavor::S3),
        ("gcs DELETEs", Flavor::Gcs),
    ] {
        let b = Arc::new(Bucket {
            delay,
            ..Bucket::with(keys(n))
        });
        let st = store(flavor, &b, 32);
        let t = Instant::now();
        rm(&st, "d/", &|| false).0.unwrap();
        let reqs = b.multi.load(Relaxed) + b.deletes.load(Relaxed);
        println!(
            "{n} objects, remove_tree {name}: {:?}, {reqs} delete requests",
            t.elapsed()
        );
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
    // A cancel seen by the calling thread: the items not started get None. It comes once
    // both workers hold an item, and they hold it until the stop reaches them.
    let stop = AtomicBool::new(false);
    let started = AtomicUsize::new(0);
    let res = par_each(&items, 2, &stop, &|| started.load(Relaxed) == 2, |_, s| {
        started.fetch_add(1, Relaxed);
        let t = Instant::now();
        while !s.load(Relaxed) && t.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    });
    assert!(stop.load(Relaxed));
    assert_eq!(res.iter().filter(|r| r.is_none()).count(), 38);
}

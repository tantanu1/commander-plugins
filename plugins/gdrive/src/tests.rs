//! The drive against a fake Drive API + token endpoint (no network).
use crate::auth::{self, Settings};
use crate::drive::{self, At, CHUNK, DRIVES, GDrive, Kind, MY_DRIVE, Place, SHARED, SIGN_IN, Urls};
use crate::http::{Req, Resp};
use commander_plugin_abi::{self as abi, glue};
use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const API: &str = "https://g.test/drive/v3";
const UP: &str = "https://g.test/upload/drive/v3";
const ME: &str = "me@example.com";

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

    /// Query parameter `k`, decoded.
    fn param(&self, k: &str) -> String {
        let q = self.url.split_once('?').map_or("", |x| x.1);
        q.split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(n, _)| *n == k)
            .and_then(|(_, v)| abi::url::pct_decode(v))
            .unwrap_or_default()
    }

    fn q(&self) -> String {
        self.param("q")
    }

    fn body(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    /// `files.list`?
    fn is_list(&self) -> bool {
        self.method == "GET" && self.url.starts_with(&format!("{API}/files?"))
    }

    /// `files/<id>...`: the id.
    fn file_id(&self) -> Option<&str> {
        let rest = self.url.strip_prefix(&format!("{API}/files/"))?;
        rest.split(['?', '/']).next()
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

fn files(json: &str) -> Resp {
    resp(200, format!(r#"{{"files":[{json}]}}"#))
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
    Settings::parse("client_id = \"cid\"\nclient_secret = \"cs\"")
}

fn urls() -> Urls {
    Urls {
        api: API.into(),
        upload: UP.into(),
        authorize: "https://login.test/auth".into(),
        token: "https://login.test/token".into(),
    }
}

fn no_browser(_: &str) -> io::Result<()> {
    Ok(())
}

struct Fake {
    d: Arc<GDrive>,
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
    /// Drive requests so far (not the token endpoint).
    fn api(&self) -> Vec<Rec> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !r.url.contains("login.test"))
            .cloned()
            .collect()
    }

    fn clear(&self) {
        self.log.lock().unwrap().clear();
    }
}

/// Account [`ME`] (refresh token `rt0`); the token endpoint answers `at<n>`; every other
/// request goes to `api`.
fn fake(name: &str, api: impl Fn(&Rec) -> Resp + Send + Sync + 'static) -> Fake {
    fake_at(name, "", api)
}

fn fake_at(
    name: &str,
    authority: &str,
    api: impl Fn(&Rec) -> Resp + Send + Sync + 'static,
) -> Fake {
    let tokens = std::env::temp_dir().join(format!("cmdr-gd-{name}-{}.toml", std::process::id()));
    auth::save_accounts(&tokens, &[(ME.to_owned(), "rt0".to_owned())].into()).unwrap();
    let log = Log::default();
    let refreshes = Arc::new(AtomicU32::new(0));
    let (l, n) = (log.clone(), refreshes.clone());
    let ids = AtomicU32::new(0);
    let http = move |r: &Req| -> io::Result<Resp> {
        let rec = Rec {
            method: r.method,
            url: r.url.to_owned(),
            headers: r.headers.clone(),
            body: r.body.to_vec(),
        };
        l.lock().unwrap().push(rec.clone());
        if r.url == "https://login.test/token" {
            let i = n.fetch_add(1, SeqCst) + 1;
            return Ok(resp(
                200,
                format!(r#"{{"access_token":"at{i}","expires_in":3600}}"#),
            ));
        }
        if r.url.starts_with(&format!("{API}/files/generateIds?")) {
            let i = ids.fetch_add(1, SeqCst) + 1;
            return Ok(resp(200, format!(r#"{{"ids":["G{i}"]}}"#)));
        }
        if r.url.starts_with("https://net.test/") {
            return Err(io::Error::other("network down"));
        }
        Ok(api(&rec))
    };
    let d = GDrive::with(Arc::new(http), urls(), Some(tokens.clone())).testing(
        authority,
        settings,
        no_browser,
        |t| SLEPT.with(|s| s.borrow_mut().push(t)),
    );
    Fake {
        d: Arc::new(d),
        log,
        tokens,
        refreshes,
    }
}

/// Item `path` of [`ME`], from the path cache when it is there (a stat asks Drive again).
fn item(f: &Fake, path: &str) -> drive::Node {
    match f.d.resolve(ME, path, &|| false).unwrap() {
        Place::Item(n) => n,
        place => panic!("{path}: {place:?}"),
    }
}

fn all(d: &Arc<GDrive>, dir: &str) -> glue::Result<Vec<Vec<String>>> {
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

/// `b` of a `content-range: bytes a-b/...`.
fn last_byte(r: &Rec) -> Option<u64> {
    let v = r.h("content-range")?.strip_prefix("bytes ")?;
    v.split_once('/')?.0.split_once('-')?.1.parse().ok()
}

/// `v` without its `id` (a generated one).
fn no_id(mut v: serde_json::Value) -> serde_json::Value {
    v.as_object_mut().unwrap().remove("id");
    v
}

fn p(rest: &str) -> String {
    format!("{ME}/{rest}")
}

fn read_all(r: glue::Result<Box<dyn Read + Send>>) -> String {
    let mut s = String::new();
    r.unwrap().read_to_string(&mut s).unwrap();
    s
}

#[test]
fn names_and_paths() {
    assert_eq!(drive::at(""), At::Accounts);
    assert_eq!(drive::at(SIGN_IN), At::SignIn);
    assert_eq!(drive::at(&format!("{SIGN_IN}/x")), At::SignIn);
    assert_eq!(drive::at("a@b"), At::Drive("a@b", ""));
    assert_eq!(drive::at("a@b/x/y"), At::Drive("a@b", "x/y"));
    assert_eq!(drive::dup_name("a.txt", "ID-1"), "a {ID-1}.txt");
    assert_eq!(drive::dup_name(".bashrc", "X"), ".bashrc {X}");
    assert_eq!(drive::dup_name("Doc.gdoc.url", "X"), "Doc.gdoc {X}.url");
    for n in ["a.txt", ".bashrc", "Doc.gdoc.url", "noext", "a {b}.c"] {
        let d = drive::dup_name(n, "Id_9");
        assert_eq!(drive::undup(&d), Some((n.to_owned(), "Id_9")), "{n}");
    }
    assert_eq!(drive::undup("plain.txt"), None);
    assert_eq!(drive::undup("a {b c}.txt"), None, "not an id");
    assert_eq!(drive::undup("a {}.txt"), None);
    assert_eq!(
        drive::undup("a {x}.b.c"),
        None,
        "not where dup_name puts it"
    );
    assert_eq!(drive::clean("a/b:c\\d\n"), "a_b_c_d_");
    assert_eq!(drive::clean(".."), "__");
    assert_eq!(drive::clean(""), "_");
    assert_eq!(drive::clean("ok"), "ok");
    assert_eq!(
        drive::parse_time("1970-01-01T00:00:01Z"),
        Some(1_000_000_000)
    );
    assert_eq!(
        drive::parse_time("2024-02-29T12:00:00.5Z"),
        Some(1_709_208_000_500_000_000)
    );
    assert_eq!(drive::parse_time("bad"), None);
    assert!(drive::url_text("X").contains("URL=https://drive.google.com/open?id=X\r\n"));
}

#[test]
fn drive_items() {
    let node = |j: &str| drive::node_of(&serde_json::from_str(j).unwrap(), &drive::Corpus::User);
    let (n, f) = node(r#"{"id":"F","name":"a","mimeType":"text/plain","size":"12","modifiedTime":"1970-01-01T00:00:02Z"}"#).unwrap();
    assert_eq!(
        (n.as_str(), f.kind, f.size, f.mtime),
        ("a", Kind::File, 12, Some(2_000_000_000))
    );
    let (_, f) = node(r#"{"id":"F","name":"a","size":3}"#).unwrap();
    assert_eq!(f.size, 3, "a number works too");
    let (_, d) =
        node(r#"{"id":"D","name":"d","mimeType":"application/vnd.google-apps.folder"}"#).unwrap();
    assert_eq!((d.kind, d.size, d.suffix), (Kind::Dir, 0, ""));
    let (_, g) =
        node(r#"{"id":"G","name":"Doc","mimeType":"application/vnd.google-apps.document"}"#)
            .unwrap();
    assert_eq!((g.kind, g.suffix), (Kind::Url, ".gdoc.url"));
    assert_eq!(g.size, drive::url_text("G").len() as u64);
    let (_, x) =
        node(r#"{"id":"X","name":"x","mimeType":"application/vnd.google-apps.jam"}"#).unwrap();
    assert_eq!(x.suffix, ".gapp.url");
    let (_, s) = node(
        r#"{"id":"S","name":"s","mimeType":"application/vnd.google-apps.shortcut",
            "shortcutDetails":{"targetId":"T","targetMimeType":"application/vnd.google-apps.folder"}}"#,
    )
    .unwrap();
    assert_eq!(
        (s.id.as_str(), s.target.as_str(), s.kind),
        ("S", "T", Kind::Dir)
    );
    assert!(s.shortcut);
    let (_, s) = node(
        r#"{"id":"S","name":"s.pdf","mimeType":"application/vnd.google-apps.shortcut",
            "shortcutDetails":{"targetId":"T","targetMimeType":"application/pdf"}}"#,
    )
    .unwrap();
    assert_eq!((s.kind, s.suffix), (Kind::Url, ".url"));
    assert_eq!(s.size, drive::url_text("T").len() as u64);
    assert!(node(r#"{"name":"no id"}"#).is_none());
    let sc = r#"{"id":"S","name":"s","mimeType":"application/vnd.google-apps.shortcut"}"#;
    assert!(node(sc).is_none(), "a shortcut without its target");
}

#[test]
fn listing_pages_duplicates_and_cache() {
    let f = fake("list", |r| {
        assert_eq!(r.h("authorization"), Some("Bearer at1"));
        assert!(r.is_list(), "{}", r.url);
        assert_eq!(r.q(), "'root' in parents and trashed = false");
        assert_eq!(r.param("orderBy"), "createdTime");
        assert_eq!(r.param("supportsAllDrives"), "true");
        assert_eq!(r.param("includeItemsFromAllDrives"), "true");
        assert_eq!(r.param("corpora"), "");
        match r.param("pageToken").as_str() {
            "" => resp(
                200,
                r#"{"files":[
                {"id":"A1","name":"a.txt","mimeType":"text/plain","size":"5","modifiedTime":"1970-01-01T00:00:02Z"},
                {"id":"F1","name":"sub","mimeType":"application/vnd.google-apps.folder"},
                {"id":"A2","name":"a.txt","mimeType":"text/plain","size":"7"},
                {"id":"D1","name":"Doc","mimeType":"application/vnd.google-apps.document"},
                {"id":"B1","name":"b/c","mimeType":"text/plain","size":"1"}],
                "nextPageToken":"p2"}"#,
            ),
            "p2" => resp(200, r#"{"files":[],"nextPageToken":"p3"}"#),
            "p3" => files(
                r#"{"id":"S1","name":"link","mimeType":"application/vnd.google-apps.shortcut",
                "shortcutDetails":{"targetId":"F9","targetMimeType":"application/vnd.google-apps.folder"}}"#,
            ),
            t => panic!("{t}"),
        }
    });
    assert_eq!(all(&f.d, "").unwrap(), [[SIGN_IN, ME]]);
    assert_eq!(all(&f.d, ME).unwrap(), [[MY_DRIVE, SHARED, DRIVES]]);
    assert!(f.api().is_empty(), "fixed listings: no requests");
    assert_eq!(
        all(&f.d, &p(MY_DRIVE)).unwrap(),
        [
            vec!["a.txt", "sub", "a {A2}.txt", "Doc.gdoc.url", "b_c {B1}"],
            vec!["link"]
        ]
    );
    let mut l = f.d.list(&p(MY_DRIVE)).unwrap();
    let items = l.next_batch(100, &|| false).unwrap();
    assert_eq!(
        (items[0].kind, items[0].size, items[0].mtime),
        (abi::KIND_FILE, 5, Some(2_000_000_000))
    );
    assert_eq!((items[1].kind, items[1].size), (abi::KIND_DIR, 0));
    assert!(!items[1].link);
    let more = l.next_batch(100, &|| false).unwrap();
    assert!(more[0].link, "a folder shortcut is a link");
    assert_eq!(more[0].kind, abi::KIND_DIR);
    // everything listed is cached: no lookups
    f.clear();
    for (name, size) in [("a {A2}.txt", 7), ("b_c {B1}", 1), ("a.txt", 5)] {
        assert_eq!(item(&f, &format!("{MY_DRIVE}/{name}")).size, size);
    }
    assert_eq!(
        f.d.stat(&p(&format!("{MY_DRIVE}/sub"))).unwrap().kind,
        abi::KIND_DIR
    );
    assert!(f.api().is_empty());
    // one refresh for all of it
    assert_eq!(f.refreshes.load(SeqCst), 1);
    let body = f.log.lock().unwrap().clone();
    assert!(body.is_empty());
    // the virtual folders stat as folders
    for path in ["", SIGN_IN, ME, &p(SHARED), &p(DRIVES)] {
        assert_eq!(f.d.stat(path).unwrap().kind, abi::KIND_DIR, "{path}");
    }
    assert_eq!(
        f.d.list(&p("My Drive/a.txt")).err().unwrap().status,
        abi::INVALID
    );
}

#[test]
fn lookups_by_name_suffix_and_id() {
    let f = fake("lookup", |r| match (r.method, r.file_id()) {
        ("GET", None) => match r.q().as_str() {
            "'root' in parents and trashed = false and (name = 'sub')" => {
                files(r#"{"id":"F1","name":"sub","mimeType":"application/vnd.google-apps.folder"}"#)
            }
            "'F1' in parents and trashed = false and (name = 'Doc.gdoc.url' or name = 'Doc' or name = 'Doc.gdoc')" => {
                files(
                    r#"{"id":"X0","name":"Doc","mimeType":"text/plain"},
                       {"id":"D1","name":"Doc","mimeType":"application/vnd.google-apps.document"}"#,
                )
            }
            "'root' in parents and trashed = false and (name = 'it\\'s here')" => {
                files(r#"{"id":"Q1","name":"it's here","size":"2"}"#)
            }
            _ => files(""),
        },
        ("GET", Some("root")) => resp(200, r#"{"id":"0ROOT"}"#),
        ("GET", Some("A2")) => {
            assert!(r.param("fields").contains("parents,trashed"));
            resp(
                200,
                r#"{"id":"A2","name":"a.txt","size":"3","parents":["0ROOT"]}"#,
            )
        }
        ("GET", Some("W1")) => resp(200, r#"{"id":"W1","name":"a.txt","parents":["F1"]}"#),
        ("GET", Some("T1")) => resp(
            200,
            r#"{"id":"T1","name":"a.txt","parents":["root"],"trashed":true}"#,
        ),
        ("GET", Some("B1")) => resp(
            200,
            r#"{"id":"B1","name":"b/c","parents":["root"],"size":"4"}"#,
        ),
        ("GET", Some("E1")) => resp(500, ""),
        ("GET", Some(_)) => resp(404, r#"{"error":{"code":404,"message":"File not found"}}"#),
        _ => panic!("{}", r.url),
    });
    let doc = f.d.stat(&p("My Drive/sub/Doc.gdoc.url")).unwrap();
    assert_eq!(doc.size, drive::url_text("D1").len() as u64);
    assert_eq!(f.d.stat(&p("My Drive/it's here")).unwrap().size, 2);
    // a duplicate by its id: parent and name checked
    assert_eq!(f.d.stat(&p("My Drive/a {A2}.txt")).unwrap().size, 3);
    assert_eq!(f.d.stat(&p("My Drive/b_c {B1}")).unwrap().size, 4);
    for gone in ["a {W1}.txt", "a {T1}.txt", "a {Z9}.txt", "nothing"] {
        let e = f.d.stat(&p(&format!("{MY_DRIVE}/{gone}"))).unwrap_err();
        assert_eq!(e.status, abi::NOT_FOUND, "{gone}");
        assert_eq!(e.msg, format!("gdrive: {ME}/{MY_DRIVE}/{gone}: not found"));
    }
    assert_eq!(
        f.d.stat(&p("My Drive/a {E1}.txt")).unwrap_err().status,
        abi::IO
    );
    assert_eq!(f.d.stat(&p("Bogus")).unwrap_err().status, abi::NOT_FOUND);
    assert_eq!(
        f.d.stat(&p("My Drive/sub/Doc.gdoc.url/x"))
            .unwrap_err()
            .status,
        abi::NOT_FOUND,
        "a file is no folder"
    );
    // all from the cache now
    f.clear();
    item(&f, "My Drive/sub/Doc.gdoc.url");
    assert!(f.api().is_empty());
    assert!(matches!(
        f.d.resolve(ME, MY_DRIVE, &|| false).unwrap(),
        Place::Item(n) if n.id == "root"
    ));
    assert_eq!(f.d.resolve(ME, "", &|| false).unwrap(), Place::Account);
}

/// An answer without My Drive's id is an error, not "not found", and is not remembered.
#[test]
fn my_drive_without_an_id_is_an_error() {
    let n = AtomicU32::new(0);
    let f = fake("rootid", move |r| match r.file_id() {
        None => files(""),
        Some("root") => match n.fetch_add(1, SeqCst) {
            0 => resp(200, "{}"),
            _ => resp(200, r#"{"id":"0ROOT"}"#),
        },
        Some(_) => resp(
            200,
            r#"{"id":"A2","name":"a.txt","size":"3","parents":["0ROOT"]}"#,
        ),
    });
    let stat = || f.d.stat(&p("My Drive/a {A2}.txt"));
    let e = stat().unwrap_err();
    assert_eq!(
        (e.status, e.msg.as_str()),
        (abi::IO, "gdrive: Drive gave no id for My Drive")
    );
    assert_eq!(stat().unwrap().size, 3, "asked again");
}

/// A move deletes its source only if a second stat shows no change: a file edited, moved away
/// or trashed on Drive after it was listed must not be answered from the path cache. One
/// request per stat; the folders above are not asked again.
#[test]
fn a_stat_sees_what_changed_on_drive_since_the_listing() {
    type Get = (u16, String);
    let now: Arc<Mutex<Get>> = Arc::default();
    let get = now.clone();
    let f = fake("fresh", move |r| match (r.file_id(), r.q().as_str()) {
        (Some("root"), _) => resp(200, r#"{"id":"0ROOT"}"#),
        (Some("A1" | "A2"), _) => {
            let (status, body) = get.lock().unwrap().clone();
            resp(status, body)
        }
        (None, "'root' in parents and trashed = false") => files(
            r#"{"id":"F1","name":"sub","mimeType":"application/vnd.google-apps.folder"},
            {"id":"A1","name":"a","size":"4","modifiedTime":"1970-01-01T00:00:01Z"},
            {"id":"A2","name":"a","size":"4","modifiedTime":"1970-01-01T00:00:01Z"}"#,
        ),
        (None, "'F1' in parents and trashed = false") => {
            files(r#"{"id":"A1","name":"a","size":"4","modifiedTime":"1970-01-01T00:00:01Z"}"#)
        }
        (None, q) if q.contains("name = ") => files(""), // no other one of that name
        x => panic!("{x:?}"),
    });
    let set = |id: &str, name: &str, size: u32, secs: u32, parent: &str| {
        let time = format!("1970-01-01T00:00:0{secs}Z");
        let body = serde_json::json!({"id": id, "name": name, "size": size.to_string(),
            "modifiedTime": time, "parents": [parent], "trashed": secs == 9});
        *now.lock().unwrap() = (200, body.to_string());
    };
    for (path, id, name, parent) in [
        ("My Drive/a", "A1", "a", "0ROOT"),
        ("My Drive/a {A2}", "A2", "a", "0ROOT"),
        ("My Drive/sub/a", "A1", "a", "F1"),
    ] {
        let path = &p(path);
        let relist = || {
            all(&f.d, &p(MY_DRIVE)).unwrap();
            all(&f.d, &p("My Drive/sub")).unwrap();
        };
        let stat = || {
            f.d.stat(path)
                .map(|i| (i.size, i.mtime))
                .map_err(|e| e.status)
        };
        relist();
        set(id, name, 4, 1, parent);
        assert_eq!(stat(), Ok((4, Some(1_000_000_000))), "{path}");
        f.clear();
        set(id, name, 5, 1, parent);
        assert_eq!(stat(), Ok((5, Some(1_000_000_000))), "{path}: longer");
        set(id, name, 5, 2, parent);
        assert_eq!(stat(), Ok((5, Some(2_000_000_000))), "{path}: newer");
        assert_eq!(f.api().len(), 2, "one request each");
        let gone = [
            ("moved away", id, name, 1, "ELSEWHERE"),
            ("renamed", id, "b", 1, parent),
            ("trashed", id, name, 9, parent),
        ];
        for (what, id, name, secs, parent) in gone {
            relist();
            set(id, name, 4, secs, parent);
            assert_eq!(stat(), Err(abi::NOT_FOUND), "{path}: {what}");
        }
        relist();
        *now.lock().unwrap() = (404, "{}".into());
        assert_eq!(stat(), Err(abi::NOT_FOUND), "{path}: deleted");
        relist();
        *now.lock().unwrap() = (403, "{}".into());
        assert!(
            stat().is_err_and(|e| e != abi::NOT_FOUND),
            "{path}: no answer"
        );
    }
}

#[test]
fn shared_with_me_and_shared_drives() {
    let f = fake("shared", |r| {
        if r.url.starts_with(&format!("{API}/drives?")) {
            assert_eq!(r.param("pageSize"), "100");
            return match r.param("pageToken").as_str() {
                "" => resp(
                    200,
                    r#"{"drives":[{"id":"T1","name":"Team"}],"nextPageToken":"n"}"#,
                ),
                _ => resp(
                    200,
                    r#"{"drives":[{"id":"T2","name":"Team"},{"name":"bad"}]}"#,
                ),
            };
        }
        assert!(r.is_list(), "{}", r.url);
        match (r.q().as_str(), r.param("corpora").as_str()) {
            ("sharedWithMe = true and trashed = false", "") => files(
                r#"{"id":"S1","name":"from bob","mimeType":"application/vnd.google-apps.folder"}"#,
            ),
            ("sharedWithMe = true and trashed = false and (name = 'x')", "") => {
                files(r#"{"id":"X1","name":"x","size":"1"}"#)
            }
            ("'T1' in parents and trashed = false", "drive") => {
                assert_eq!(r.param("driveId"), "T1");
                files(r#"{"id":"I1","name":"in team","size":"9"}"#)
            }
            ("'T2' in parents and trashed = false and (name = 'y')", "drive") => {
                files(r#"{"id":"Y1","name":"y","size":"2"}"#)
            }
            (q, c) => panic!("{q} {c}"),
        }
    });
    assert_eq!(all(&f.d, &p(SHARED)).unwrap(), [["from bob"]]);
    assert_eq!(f.d.stat(&p("Shared with me/x")).unwrap().size, 1);
    let mut l = f.d.list(&p(DRIVES)).unwrap();
    assert_eq!(l.icon, abi::ICON_STORAGE);
    let names: Vec<String> = std::iter::from_fn(|| {
        let b = l.next_batch(100, &|| false).unwrap();
        (!b.is_empty()).then_some(b)
    })
    .flatten()
    .map(|i| i.name)
    .collect();
    assert_eq!(names, ["Team", "Team {T2}"]);
    assert_eq!(all(&f.d, &p("Shared drives/Team")).unwrap(), [["in team"]]);
    // uncached: the drives are listed to find it
    let g = fake("shared2", move |r| {
        match r.url.starts_with(&format!("{API}/drives?")) {
            true => resp(
                200,
                r#"{"drives":[{"id":"T1","name":"Team"},{"id":"T2","name":"Team"}]}"#,
            ),
            false => files(r#"{"id":"Y1","name":"y","size":"2"}"#),
        }
    });
    assert_eq!(g.d.stat(&p("Shared drives/Team {T2}/y")).unwrap().size, 2);
    assert_eq!(
        g.d.stat(&p("Shared drives/Nope")).unwrap_err().status,
        abi::NOT_FOUND
    );
    let y = g.api().into_iter().find(|r| r.is_list()).unwrap();
    assert_eq!(
        (y.param("corpora"), y.param("driveId")),
        ("drive".into(), "T2".into())
    );
}

/// A body that breaks after its bytes.
struct Broken(io::Cursor<Vec<u8>>);

impl Read for Broken {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.0.read(buf)? {
            0 => Err(io::Error::other("reset")),
            n => Ok(n),
        }
    }
}

#[test]
fn reads_are_ranged_and_resume() {
    let n = AtomicU32::new(0);
    let f = fake("read", move |r| match (r.method, r.file_id()) {
        ("GET", None) => match r.q().as_str() {
            q if q.contains("name = 'f'") => {
                files(r#"{"id":"F","name":"f","size":"10","md5Checksum":"m1"}"#)
            }
            q if q.contains("name = 'g'") => files(r#"{"id":"G","name":"g","size":"4"}"#),
            q if q.contains("name = 'Doc.gdoc.url'") => files(
                r#"{"id":"D","name":"Doc","mimeType":"application/vnd.google-apps.document"}"#,
            ),
            q if q.contains("name = 'd'") => {
                files(r#"{"id":"DD","name":"d","mimeType":"application/vnd.google-apps.folder"}"#)
            }
            _ => files(""),
        },
        ("GET", Some("F")) if r.param("fields") == "md5Checksum" => {
            resp(200, r#"{"md5Checksum":"m1"}"#)
        }
        ("GET", Some("F")) => {
            assert_eq!(r.param("alt"), "media");
            assert!(r.h("authorization").is_some());
            match (n.fetch_add(1, SeqCst), r.h("range")) {
                (0, Some("bytes=3-")) => Resp {
                    body: Box::new(Broken(io::Cursor::new(b"de".to_vec()))),
                    ..part(3, 10, "")
                },
                (1, Some("bytes=5-")) => part(5, 10, "fghij"),
                (2, None) => resp(200, "0123456789"),
                x => panic!("{x:?}"),
            }
        }
        // a server that ignores the range: skipped to the offset
        ("GET", Some("G")) => resp(200, "wxyz"),
        x => panic!("{x:?}"),
    });
    SLEPT.with(|s| s.borrow_mut().clear());
    assert_eq!(read_all(f.d.reader(&p("My Drive/f"), 3, None)), "defghij");
    assert_eq!(
        SLEPT.with(|s| s.borrow().iter().sum::<Duration>()),
        Duration::from_secs(2),
        "one pause before the re-open"
    );
    assert_eq!(
        read_all(f.d.reader(&p("My Drive/f"), 0, None)),
        "0123456789"
    );
    assert_eq!(
        read_all(f.d.reader(&p("My Drive/f"), 10, None)),
        "",
        "at the end: no request"
    );
    assert_eq!(read_all(f.d.reader(&p("My Drive/g"), 1, None)), "xyz");
    let doc = read_all(f.d.reader(&p("My Drive/Doc.gdoc.url"), 0, None));
    assert_eq!(doc, drive::url_text("D"));
    assert_eq!(
        read_all(f.d.reader(&p("My Drive/Doc.gdoc.url"), 5, None)),
        &drive::url_text("D")[5..]
    );
    assert_eq!(
        f.d.reader(&p("My Drive/d"), 0, None).err().unwrap().status,
        abi::INVALID
    );
    assert_eq!(f.d.reader(ME, 0, None).err().unwrap().status, abi::INVALID);
    assert_eq!(
        f.d.reader("", 0, None).err().unwrap().status,
        abi::UNSUPPORTED
    );
    // a cancelled job: the request is never sent
    let e = f.d.reader(&p("My Drive/f"), 0, Some(Box::new(|| true)));
    assert_eq!(e.err().unwrap().status, abi::CANCELLED);
}

#[test]
fn broken_downloads_give_up_and_cancel() {
    let n = AtomicU32::new(0);
    let f = fake("readfail", move |r| match r.file_id() {
        None => files(r#"{"id":"F","name":"f","size":"10","md5Checksum":"m1"}"#),
        Some(_) if r.param("fields") == "md5Checksum" => resp(200, r#"{"md5Checksum":"m1"}"#),
        Some(_) => match n.fetch_add(1, SeqCst) {
            0 => Resp {
                body: Box::new(Broken(io::Cursor::new(b"ab".to_vec()))),
                ..resp(200, "")
            },
            1 => part(2, 10, "cdefghij"),
            2 => Resp {
                body: Box::new(Broken(io::Cursor::new(Vec::new()))),
                ..resp(200, "")
            },
            _ => resp(403, ""),
        },
    });
    // the re-open is refused every time: the read fails after the tries
    let mut r = f.d.reader(&p("My Drive/f"), 0, None).unwrap();
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf).unwrap();
    let mut rest = Vec::new();
    // first re-open works (206), the stream then ends cleanly
    r.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"cdefghij");
    let mut r = f.d.reader(&p("My Drive/f"), 0, None).unwrap();
    let e = r.read_to_end(&mut Vec::new()).unwrap_err();
    assert_eq!(
        e.to_string(),
        "gdrive: GET https://g.test/drive/v3/files/F: HTTP 403"
    );
    // cancel between reads
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = flag.clone();
    let g = fake("readcancel", |r| match r.file_id() {
        None => files(r#"{"id":"F","name":"f","size":"10"}"#),
        Some(_) => resp(200, "0123456789"),
    });
    let mut r =
        g.d.reader(&p("My Drive/f"), 0, Some(Box::new(move || c.load(SeqCst))))
            .unwrap();
    r.read_exact(&mut [0u8; 1]).unwrap();
    flag.store(true, SeqCst);
    assert!(r.read(&mut [0u8; 1]).is_err());
}

/// The lookups before a read or a write look at the job's flag too.
#[test]
fn a_cancel_stops_the_lookups() {
    let f = fake("lookupcancel", |_| Resp {
        retry_after: Some(60),
        ..resp(429, "")
    });
    let cancel = || -> Option<drive::Cancel> {
        SLEPT.with(|s| s.borrow_mut().clear());
        Some(Box::new(|| SLEPT.with(|s| !s.borrow().is_empty())))
    };
    let e = f.d.reader(&p("My Drive/f"), 0, cancel()).err().unwrap();
    assert_eq!(e.status, abi::CANCELLED);
    let e = f.d.writer(&p("My Drive/f"), false, cancel()).err().unwrap();
    assert_eq!(e.status, abi::CANCELLED);
    let e =
        f.d.writer(&p("My Drive/sub/f"), false, cancel())
            .err()
            .unwrap();
    assert_eq!(e.status, abi::CANCELLED);
    assert_eq!(f.api().len(), 3, "one request each");
}

/// The MD5 asked after a break may break off as well: asked again. A 416 at the exact end is
/// the end.
#[test]
fn a_resume_survives_a_broken_answer_and_the_exact_end() {
    let n = AtomicU32::new(0);
    let f = fake("readagain", move |r| match (r.file_id(), r.h("range")) {
        (None, _) => files(r#"{"id":"F","name":"f","size":"2","md5Checksum":"m1"}"#),
        (_, Some("bytes=2-")) => resp(416, ""),
        _ if r.param("alt") == "media" => Resp {
            body: Box::new(Broken(io::Cursor::new(b"ab".to_vec()))),
            ..resp(200, "")
        },
        _ => match n.fetch_add(1, SeqCst) {
            0 => resp(200, r#"{"md5Check"#),
            _ => resp(200, r#"{"md5Checksum":"m1"}"#),
        },
    });
    assert_eq!(read_all(f.d.reader(&p("My Drive/f"), 0, None)), "ab");
}

#[test]
fn a_resumed_download_never_mixes_two_versions() {
    for (name, now, whole) in [
        ("same", r#"{"md5Checksum":"m1"}"#, true),
        ("changed", r#"{"md5Checksum":"m2"}"#, false),
        ("unknown", "{}", false),
    ] {
        let f = fake(&format!("readver-{name}"), move |r| {
            match (r.file_id(), r.h("range")) {
                (None, _) => {
                    assert!(r.param("fields").contains("md5Checksum"));
                    files(r#"{"id":"F","name":"f","size":"4","md5Checksum":"m1"}"#)
                }
                (_, Some("bytes=2-")) => part(2, 4, "cd"),
                _ if r.param("alt") == "media" => Resp {
                    body: Box::new(Broken(io::Cursor::new(b"ab".to_vec()))),
                    ..resp(200, "")
                },
                _ => resp(200, now),
            }
        });
        let mut got = Vec::new();
        let mut r = f.d.reader(&p("My Drive/f"), 0, None).unwrap();
        assert_eq!(r.read_to_end(&mut got).is_ok(), whole, "{name}");
        assert_eq!(got, if whole { &b"abcd"[..] } else { b"ab" }, "{name}");
    }
}

/// The multipart body's metadata JSON and media.
fn multipart(r: &Rec) -> (serde_json::Value, Vec<u8>) {
    let ct = r.h("content-type").unwrap();
    let b = ct.strip_prefix("multipart/related; boundary=").unwrap();
    let body = r.body();
    let parts: Vec<&str> = body.split(&format!("--{b}")).collect();
    assert_eq!(parts.len(), 4, "{body}");
    assert_eq!(parts[3], "--\r\n");
    let json = parts[1].split("\r\n\r\n").nth(1).unwrap().trim_end();
    let media = parts[2].split_once("\r\n\r\n").unwrap().1;
    (
        serde_json::from_str(json).unwrap(),
        media.strip_suffix("\r\n").unwrap().as_bytes().to_vec(),
    )
}

#[test]
fn small_uploads_are_one_multipart_request() {
    let f = fake("small", |r| match (r.method, r.url.starts_with(UP)) {
        ("GET", false) => match r.q().as_str() {
            q if q.contains("name = 'old'") => files(r#"{"id":"E1","name":"old","size":"1"}"#),
            q if q.contains("name = 'Doc.gdoc.url'") => files(
                r#"{"id":"D","name":"Doc","mimeType":"application/vnd.google-apps.document"}"#,
            ),
            q if q.contains("name = 'dir'") => {
                files(r#"{"id":"DD","name":"dir","mimeType":"application/vnd.google-apps.folder"}"#)
            }
            _ => files(""),
        },
        ("POST", true) => resp(
            200,
            r#"{"id":"N1","name":"new.txt","mimeType":"text/plain","size":"5"}"#,
        ),
        ("PATCH", true) => resp(200, r#"{"id":"E1","name":"old","size":"2"}"#),
        x => panic!("{x:?} {}", r.url),
    });
    let mut w = f.d.writer(&p("My Drive/new.txt"), false, None).unwrap();
    w.write(b"hel").unwrap();
    w.write(b"lo").unwrap();
    w.finish().unwrap();
    let up = f.api().into_iter().find(|r| r.method == "POST").unwrap();
    assert!(
        up.url
            .starts_with(&format!("{UP}/files?uploadType=multipart&"))
    );
    assert_eq!(up.param("supportsAllDrives"), "true");
    let (meta, media) = multipart(&up);
    assert_eq!(
        no_id(meta),
        serde_json::json!({"name": "new.txt", "parents": ["root"]})
    );
    assert_eq!(media, b"hello");
    // the new file is cached
    f.clear();
    assert_eq!(item(&f, "My Drive/new.txt").size, 5);
    assert!(f.api().is_empty());
    // overwrite: new content under the same id
    let e = f.d.writer(&p("My Drive/old"), false, None).err().unwrap();
    assert_eq!(e.status, abi::EXISTS);
    let mut w = f.d.writer(&p("My Drive/old"), true, None).unwrap();
    w.write(b"xy").unwrap();
    w.finish().unwrap();
    let up = f.api().into_iter().find(|r| r.method == "PATCH").unwrap();
    assert!(
        up.url
            .starts_with(&format!("{UP}/files/E1?uploadType=multipart&"))
    );
    let (meta, media) = multipart(&up);
    assert_eq!((meta, media), (serde_json::json!({}), b"xy".to_vec()));
    // never over a Google doc or a folder; never outside a drive folder
    let doc = f.d.writer(&p("My Drive/Doc.gdoc.url"), true, None);
    assert_eq!(doc.err().unwrap().status, abi::UNSUPPORTED);
    let dir = f.d.writer(&p("My Drive/dir"), true, None);
    assert_eq!(dir.err().unwrap().status, abi::EXISTS);
    for bad in [
        p("x"),
        p("Shared with me/x"),
        p("Shared drives/x"),
        ME.to_owned(),
    ] {
        let e = f.d.writer(&bad, false, None).err().unwrap();
        assert!(
            matches!(e.status, abi::INVALID | abi::NOT_FOUND),
            "{bad}: {e:?}"
        );
    }
    // a cancelled writer refuses data
    let flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = flag.clone();
    let mut w =
        f.d.writer(
            &p("My Drive/c"),
            false,
            Some(Box::new(move || c.load(SeqCst))),
        )
        .unwrap();
    flag.store(true, SeqCst);
    assert_eq!(w.write(b"x").unwrap_err().status, abi::CANCELLED);
    // an upload answer without an item: the cache entry is dropped
    let g = fake("small2", |r| match r.method {
        "GET" => files(""),
        _ => resp(200, "{}"),
    });
    g.d.writer(&p("My Drive/z"), false, None)
        .unwrap()
        .finish()
        .unwrap();
    let h = fake("small3", |r| match r.method {
        "GET" => files(""),
        _ => resp(204, ""),
    });
    let e = h.d.writer(&p("My Drive/z"), false, None).unwrap().finish();
    assert_eq!(e.unwrap_err().status, abi::IO);
}

#[test]
fn big_uploads_go_through_a_resumable_session() {
    let f = fake("big", |r| match (r.method, r.url.as_str()) {
        ("GET", _) => files(""),
        ("POST", u) if u.starts_with(&format!("{UP}/files?uploadType=resumable&")) => {
            assert_eq!(r.json()["parents"], serde_json::json!(["root"]));
            Resp {
                location: Some("https://up.test/s?upload_id=SECRET".into()),
                ..resp(200, "")
            }
        }
        ("PUT", "https://up.test/s?upload_id=SECRET") => {
            assert!(r.h("authorization").is_some());
            match r.h("content-range").unwrap().ends_with("/*") {
                true => Resp {
                    range_end: last_byte(r),
                    ..resp(308, "")
                },
                false => resp(201, r#"{"id":"B1","name":"big","size":"1"}"#),
            }
        }
        ("DELETE", _) => resp(499, ""),
        x => panic!("{x:?}"),
    });
    let total = CHUNK * 2 + 10;
    let mut w = f.d.writer(&p("My Drive/big"), false, None).unwrap();
    for _ in 0..(total / 1000) {
        w.write(&[7; 1000]).unwrap();
    }
    w.write(&vec![7; total % 1000]).unwrap();
    w.finish().unwrap();
    let ranges: Vec<String> = f
        .api()
        .iter()
        .filter(|r| r.method == "PUT")
        .map(|r| format!("{} {}", r.h("content-range").unwrap(), r.body.len()))
        .collect();
    assert_eq!(
        ranges,
        [
            format!("bytes 0-{}/* {CHUNK}", CHUNK - 1),
            format!("bytes {CHUNK}-{}/* {CHUNK}", 2 * CHUNK - 1),
            format!("bytes {}-{}/{total} 10", 2 * CHUNK, total - 1),
        ]
    );
    assert!(!f.api().iter().any(|r| r.method == "DELETE"), "committed");
    // dropped unfinished: the session is cancelled
    f.clear();
    let mut w = f.d.writer(&p("My Drive/big2"), false, None).unwrap();
    w.write(&vec![1; CHUNK + 1]).unwrap();
    drop(w);
    let del = f.api().into_iter().find(|r| r.method == "DELETE").unwrap();
    assert_eq!(del.url, "https://up.test/s?upload_id=SECRET");
    assert!(del.h("authorization").is_some());
}

#[test]
fn upload_errors_never_show_the_session() {
    let f = fake("bigfail", |r| match r.method {
        "GET" => files(""),
        "POST" => Resp {
            location: Some("https://up.test/s?upload_id=SECRET".into()),
            ..resp(200, "")
        },
        "PUT" => resp(
            400,
            r#"{"error":{"errors":[{"reason":"badRange"}],"message":"no"}}"#,
        ),
        _ => resp(200, ""),
    });
    let mut w = f.d.writer(&p("My Drive/big"), false, None).unwrap();
    let e = w.write(&vec![0; CHUNK + 1]).unwrap_err();
    assert_eq!(e.status, abi::INVALID);
    assert!(!e.msg.contains("SECRET"), "{}", e.msg);
    assert_eq!(e.msg, "gdrive: PUT https://up.test/s: HTTP 400 badRange no");
    // a chunk answered as if it were the last: the upload is broken
    let g = fake("early", |r| match r.method {
        "GET" => files(""),
        "POST" => Resp {
            location: Some("https://up.test/s".into()),
            ..resp(200, "")
        },
        _ => resp(200, "{}"),
    });
    let mut w = g.d.writer(&p("My Drive/big"), false, None).unwrap();
    let e = w.write(&vec![0; CHUNK + 1]).unwrap_err();
    assert_eq!(e.msg, "gdrive: upload ended early (HTTP 200)");
    // no session URL
    let h = fake("nosession", |r| match r.method {
        "GET" => files(""),
        _ => resp(200, ""),
    });
    let mut w = h.d.writer(&p("My Drive/big"), false, None).unwrap();
    let e = w.write(&vec![0; drive::SIMPLE_MAX + 1]).unwrap_err();
    assert_eq!(e.msg, "gdrive: upload session: no session URL");
}

#[test]
fn mkdir_delete_rename_copy() {
    let f = fake("ops", |r| {
        let list = |q: &str| -> Resp {
            match q {
                q if q.contains("name = 'a.txt'") => {
                    files(r#"{"id":"A1","name":"a.txt","size":"1"}"#)
                }
                q if q.contains("name = 'taken'") => {
                    files(r#"{"id":"K1","name":"taken","size":"1"}"#)
                }
                q if q.contains("name = 'Doc.gdoc.url'") => files(
                    r#"{"id":"D1","name":"Doc","mimeType":"application/vnd.google-apps.document"}"#,
                ),
                q if q.contains("name = 'sub'") => files(
                    r#"{"id":"F1","name":"sub","mimeType":"application/vnd.google-apps.folder"}"#,
                ),
                q if q.contains("name = 'full'") => files(
                    r#"{"id":"F1","name":"full","mimeType":"application/vnd.google-apps.folder"}"#,
                ),
                q if q.contains("name = 'empty'") => files(
                    r#"{"id":"E1","name":"empty","mimeType":"application/vnd.google-apps.folder"}"#,
                ),
                q if q.contains("name = 'lnk'") => files(
                    r#"{"id":"L1","name":"lnk","mimeType":"application/vnd.google-apps.shortcut",
                    "shortcutDetails":{"targetId":"F1","targetMimeType":"application/vnd.google-apps.folder"}}"#,
                ),
                "'F1' in parents and trashed = false" => files(r#"{"id":"Z"}"#),
                "'E1' in parents and trashed = false" => files(""),
                _ => files(""),
            }
        };
        match (r.method, r.url.as_str()) {
            ("GET", u) if u.starts_with(&format!("{API}/drives?")) => resp(
                200,
                r#"{"drives":[{"id":"T1","name":"Team"},{"id":"T2","name":"Other"}]}"#,
            ),
            ("GET", _) if r.is_list() => list(&r.q()),
            ("GET", _) if r.file_id() == Some("A1") => {
                assert_eq!(r.param("fields"), "parents");
                resp(200, r#"{"parents":["root","P2"]}"#)
            }
            ("POST", u) if u.starts_with(&format!("{API}/files?")) => resp(
                200,
                r#"{"id":"N1","name":"new","mimeType":"application/vnd.google-apps.folder"}"#,
            ),
            ("POST", u) if u.starts_with(&format!("{API}/drives?requestId=")) => resp(200, "{}"),
            ("POST", _) => resp(200, r#"{"id":"C1","name":"c.txt","size":"1"}"#),
            ("PATCH", _) => resp(200, "{}"),
            x => panic!("{x:?}"),
        }
    });
    let last = |m: &str| f.api().into_iter().rev().find(|r| r.method == m).unwrap();
    // mkdir
    f.d.mkdir(&p("My Drive/new")).unwrap();
    let r = last("POST");
    assert_eq!(
        no_id(r.json()),
        serde_json::json!({"name": "new", "mimeType": "application/vnd.google-apps.folder", "parents": ["root"]})
    );
    assert_eq!(
        f.d.stat(&p("My Drive/new")).unwrap().kind,
        abi::KIND_DIR,
        "cached"
    );
    assert_eq!(
        f.d.mkdir(&p("My Drive/sub")).unwrap_err().status,
        abi::EXISTS
    );
    f.d.mkdir(&p("Shared drives/New team")).unwrap();
    assert_eq!(last("POST").json(), serde_json::json!({"name": "New team"}));
    assert_eq!(
        f.d.mkdir(&p("Shared drives/Team")).unwrap_err().status,
        abi::EXISTS
    );
    for bad in [ME.to_owned(), p("x")] {
        assert_eq!(f.d.mkdir(&bad).unwrap_err().status, abi::INVALID, "{bad}");
    }
    assert_eq!(f.d.mkdir("").unwrap_err().status, abi::UNSUPPORTED);
    // delete = trash
    f.d.remove_file(&p("My Drive/a.txt")).unwrap();
    let r = last("PATCH");
    assert!(
        r.url
            .starts_with(&format!("{API}/files/A1?supportsAllDrives=true"))
    );
    assert_eq!(r.json(), serde_json::json!({"trashed": true}));
    assert_eq!(
        f.d.remove_file(&p("My Drive/sub")).unwrap_err().status,
        abi::INVALID
    );
    f.d.remove_file(&p("My Drive/lnk")).unwrap();
    assert!(
        last("PATCH").url.contains("/files/L1?"),
        "the shortcut, not its target"
    );
    assert_eq!(
        f.d.remove_dir(&p("My Drive/full")).unwrap_err().status,
        abi::NOT_EMPTY
    );
    f.d.remove_dir(&p("My Drive/empty")).unwrap();
    assert!(last("PATCH").url.contains("/files/E1?"));
    f.d.remove_dir(&p("My Drive/lnk")).unwrap();
    assert!(last("PATCH").url.contains("/files/L1?"));
    assert_eq!(
        f.d.remove_dir(&p("My Drive/a.txt")).unwrap_err().status,
        abi::INVALID
    );
    for root in [MY_DRIVE, "Shared drives/Team"] {
        assert_eq!(
            f.d.remove_dir(&p(root)).unwrap_err().status,
            abi::UNSUPPORTED,
            "{root}"
        );
    }
    assert_eq!(f.d.remove_dir(&p(DRIVES)).unwrap_err().status, abi::INVALID);
    // rename in place
    f.clear();
    f.d.rename(&p("My Drive/a.txt"), &p("My Drive/b.txt"), &|| false)
        .unwrap();
    let r = last("PATCH");
    assert_eq!(r.param("addParents"), "");
    assert_eq!(r.json(), serde_json::json!({"name": "b.txt"}));
    // move: all old parents swapped for the new one
    f.d.rename(&p("My Drive/a.txt"), &p("My Drive/sub/a.txt"), &|| false)
        .unwrap();
    let r = last("PATCH");
    assert_eq!(
        (r.param("addParents"), r.param("removeParents")),
        ("F1".into(), "root,P2".into())
    );
    // a Google doc keeps its suffix off its name
    f.d.rename(
        &p("My Drive/Doc.gdoc.url"),
        &p("My Drive/New.gdoc.url"),
        &|| false,
    )
    .unwrap();
    assert_eq!(last("PATCH").json(), serde_json::json!({"name": "New"}));
    // ... and can't lose it
    let e =
        f.d.rename(&p("My Drive/Doc.gdoc.url"), &p("My Drive/New.txt"), &|| {
            false
        });
    assert_eq!(e.unwrap_err().status, abi::INVALID);
    // a case-only rename finds itself: fine
    f.d.rename(&p("My Drive/a.txt"), &p("My Drive/a.txt"), &|| false)
        .unwrap();
    let e =
        f.d.rename(&p("My Drive/a.txt"), &p("My Drive/taken"), &|| false);
    assert_eq!(e.unwrap_err().status, abi::EXISTS);
    let e =
        f.d.rename(&p("My Drive/a.txt"), "x@example.com/My Drive/a", &|| false);
    assert_eq!(e.unwrap_err().status, abi::UNSUPPORTED);
    let e = f.d.rename(&p(MY_DRIVE), &p("Mine"), &|| false);
    assert_eq!(e.unwrap_err().status, abi::INVALID);
    // in Shared with me: a rename stays there; a move out needs a real folder
    f.d.rename(
        &p("Shared with me/a.txt"),
        &p("Shared with me/z.txt"),
        &|| false,
    )
    .unwrap();
    assert_eq!(last("PATCH").json(), serde_json::json!({"name": "z.txt"}));
    let e = f.d.rename(
        &p("Shared with me/a.txt"),
        &p("Shared drives/z.txt"),
        &|| false,
    );
    assert_eq!(e.unwrap_err().status, abi::INVALID);
    // a shared drive is renamed in place
    f.d.rename(&p("Shared drives/Team"), &p("Shared drives/Crew"), &|| {
        false
    })
    .unwrap();
    let r = last("PATCH");
    assert_eq!(r.url, format!("{API}/drives/T1"));
    assert_eq!(r.json(), serde_json::json!({"name": "Crew"}));
    let e =
        f.d.rename(&p("Shared drives/Team"), &p("Shared drives/Other"), &|| {
            false
        });
    assert_eq!(e.unwrap_err().status, abi::EXISTS);
    // server-side copy
    f.d.copy(&p("My Drive/a.txt"), &p("My Drive/sub/c.txt"), &|| false)
        .unwrap();
    let r = last("POST");
    assert!(r.url.starts_with(&format!("{API}/files/A1/copy?")));
    assert!(
        r.json()["id"].as_str().unwrap().starts_with('G'),
        "a generated id"
    );
    assert_eq!(
        no_id(r.json()),
        serde_json::json!({"name": "c.txt", "parents": ["F1"]})
    );
    f.clear();
    assert_eq!(item(&f, "My Drive/sub/c.txt").size, 1);
    assert!(f.api().is_empty(), "the copy is cached");
    f.d.copy(
        &p("My Drive/Doc.gdoc.url"),
        &p("My Drive/Copy.gdoc.url"),
        &|| false,
    )
    .unwrap();
    assert_eq!(last("POST").json()["name"], "Copy");
    for (from, to, st) in [
        ("My Drive/sub", "My Drive/x", abi::UNSUPPORTED),
        ("My Drive/lnk", "My Drive/x", abi::UNSUPPORTED),
        ("My Drive/a.txt", "My Drive/taken", abi::EXISTS),
    ] {
        let e = f.d.copy(&p(from), &p(to), &|| false).unwrap_err();
        assert_eq!(e.status, st, "{from}");
    }
    let e =
        f.d.copy(&p("My Drive/a.txt"), "x@example.com/My Drive/a", &|| false);
    assert_eq!(e.unwrap_err().status, abi::UNSUPPORTED);
}

#[test]
fn tokens_refresh_and_expire() {
    let f = fake("401", |r| match r.h("authorization") {
        Some("Bearer at1") => resp(
            401,
            r#"{"error":{"code":401,"message":"Invalid Credentials"}}"#,
        ),
        _ => files(r#"{"id":"X","name":"x","size":"3"}"#),
    });
    assert_eq!(f.d.stat(&p("My Drive/x")).unwrap().size, 3);
    assert_eq!(
        f.refreshes.load(SeqCst),
        2,
        "refused token: refreshed and retried"
    );
    // an account without a sign-in: AUTH_EXPIRED, no request
    let e = f.d.stat("nobody@example.com/My Drive/x").unwrap_err();
    assert_eq!(e.status, abi::AUTH_EXPIRED);
    // two refused tokens in a row: AUTH_EXPIRED
    let g = fake("401b", |_| resp(401, ""));
    assert_eq!(
        g.d.stat(&p("My Drive/x")).unwrap_err().status,
        abi::AUTH_EXPIRED
    );
    // a revoked refresh token
    let tokens = std::env::temp_dir().join(format!("cmdr-gd-revoked-{}.toml", std::process::id()));
    auth::save_accounts(&tokens, &[(ME.to_owned(), "rt0".to_owned())].into()).unwrap();
    let http = |r: &Req| -> io::Result<Resp> {
        assert_eq!(r.url, "https://login.test/token");
        Ok(resp(
            400,
            r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#,
        ))
    };
    let d = GDrive::with(Arc::new(http), urls(), Some(tokens.clone())).testing(
        "",
        settings,
        no_browser,
        |_| {},
    );
    let e = d.stat(&p("My Drive/x")).unwrap_err();
    assert_eq!(e.status, abi::AUTH_EXPIRED);
    assert_eq!(
        e.msg,
        format!("gdrive: {ME}: signed out or expired: open {SIGN_IN} to sign in again")
    );
    // no client id / secret: a clear error
    let d = GDrive::with(Arc::new(http), urls(), Some(tokens.clone())).testing(
        "",
        || Settings::parse(""),
        no_browser,
        |_| {},
    );
    assert_eq!(d.stat(&p("My Drive/x")).unwrap_err().status, abi::INVALID);
    // no token file location
    let d = GDrive::with(Arc::new(http), urls(), None);
    assert_eq!(d.stat(&p("My Drive/x")).unwrap_err().status, abi::IO);
    std::fs::remove_file(&tokens).unwrap();
}

#[test]
fn rate_limits_wait_then_give_up() {
    SLEPT.with(|s| s.borrow_mut().clear());
    let n = AtomicU32::new(0);
    let f = fake("429", move |_| match n.fetch_add(1, SeqCst) {
        0 => Resp {
            retry_after: Some(7),
            ..resp(429, "")
        },
        1 => resp(503, ""),
        2 => resp(
            403,
            r#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}],"message":"slow down"}}"#,
        ),
        _ => files(r#"{"id":"X","name":"x","mimeType":"application/vnd.google-apps.folder"}"#),
    });
    assert_eq!(f.d.stat(&p("My Drive/x")).unwrap().kind, abi::KIND_DIR);
    let slept: Duration = SLEPT.with(|s| s.borrow().iter().sum());
    assert_eq!(
        slept,
        Duration::from_secs(13),
        "Retry-After 7 s, then backoff 2 s and 4 s"
    );
    // other 403s fail at once
    let g = fake("403", |_| {
        resp(
            403,
            r#"{"error":{"errors":[{"reason":"insufficientFilePermissions"}],"message":"no"}}"#,
        )
    });
    let e = g.d.stat(&p("My Drive/x")).unwrap_err();
    assert_eq!(
        (e.status, e.msg.as_str()),
        (
            abi::DENIED,
            "gdrive: GET https://g.test/drive/v3/files: HTTP 403 insufficientFilePermissions no"
        )
    );
    // throttled to the end
    let h = fake("429b", |_| resp(429, ""));
    assert_eq!(h.d.stat(&p("My Drive/x")).unwrap_err().status, abi::IO);
    // network errors are retried, then IO
    let i = fake("net", |_| resp(200, ""));
    let e =
        i.d.s
            .json(ME, "GET", "https://net.test/x?secret=1", None, &|| false)
            .unwrap_err();
    assert_eq!(e.msg, "gdrive: GET https://net.test/x: network down");
    // a cancel during the backoff wait stops it (cancel turns true after the first sleep step)
    SLEPT.with(|s| s.borrow_mut().clear());
    let j = fake("429c", |_| Resp {
        retry_after: Some(60),
        ..resp(429, "")
    });
    let cancel = || SLEPT.with(|s| !s.borrow().is_empty());
    let e =
        j.d.s
            .json(ME, "GET", &format!("{API}/x"), None, &cancel)
            .unwrap_err();
    assert_eq!(e.status, abi::CANCELLED);
    assert_eq!(
        SLEPT.with(|s| s.borrow().len()),
        1,
        "stopped after one 250 ms step"
    );
    let e =
        i.d.s
            .json(ME, "GET", "https://net.test/x", None, &cancel)
            .unwrap_err();
    assert_eq!(e.status, abi::CANCELLED);
}

/// The fake browser goes straight to the redirect with a code and the right state.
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

#[test]
fn sign_in_adds_the_account_and_f8_signs_out() {
    let tokens = std::env::temp_dir().join(format!("cmdr-gd-signin-{}.toml", std::process::id()));
    let _ = std::fs::remove_file(&tokens);
    let who = Arc::new(Mutex::new(r#"{"user":{"emailAddress":"new@example.com"}}"#));
    let w = who.clone();
    let http = move |r: &Req| -> io::Result<Resp> {
        match r.url {
            "https://login.test/token" => Ok(resp(
                200,
                r#"{"access_token":"a","refresh_token":"r","expires_in":3600}"#,
            )),
            u => {
                assert_eq!(u, format!("{API}/about?fields=user%28emailAddress%29"));
                assert_eq!(r.headers[0], ("authorization", "Bearer a".to_owned()));
                let body = *w.lock().unwrap();
                Ok(resp(if body.is_empty() { 500 } else { 200 }, body))
            }
        }
    };
    let d = Arc::new(
        GDrive::with(Arc::new(http), urls(), Some(tokens.clone())).testing(
            "",
            settings,
            browser,
            |_| {},
        ),
    );
    assert_eq!(glue::Fs::actions(&*d, SIGN_IN).unwrap()[0].id, "sign-in");
    assert_eq!(glue::Fs::actions(&*d, "").unwrap().len(), 1);
    assert!(glue::Fs::actions(&*d, ME).unwrap().is_empty());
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
    assert!(
        glue::Fs::run_action(
            &*d,
            "",
            "nope",
            &[],
            &|| false,
            &commander_plugin_abi::Job::NONE
        )
        .is_none()
    );
    assert_eq!(all(&d, "").unwrap(), [[SIGN_IN, "new@example.com"]]);
    assert_eq!(
        auth::load_accounts(&tokens).unwrap()["new@example.com"],
        "r"
    );
    // entering <Sign in> signs in too (same account again; the folder stays empty)
    assert!(all(&d, SIGN_IN).unwrap().is_empty());
    // a sign-in whose account can't be named
    *who.lock().unwrap() = r#"{"user":{"emailAddress":"<x>"}}"#;
    assert_eq!(d.sign_in(&|| false).unwrap_err().status, abi::AUTH);
    *who.lock().unwrap() = "";
    assert_eq!(d.sign_in(&|| false).unwrap_err().status, abi::IO);
    // F8 on the account = sign out
    glue::Fs::remove_dir(&*d, "new@example.com").unwrap();
    assert_eq!(all(&d, "").unwrap(), [[SIGN_IN]]);
    let e = glue::Fs::remove_dir(&*d, "new@example.com").unwrap_err();
    assert_eq!(e.status, abi::NOT_FOUND);
    std::fs::remove_file(&tokens).unwrap();
    assert_eq!(GDrive::open("s3://x").err().unwrap().status, abi::INVALID);
}

#[test]
fn properties_rows() {
    let f = fake("props", |r| match r.file_id() {
        None => files(r#"{"id":"A1","name":"a.txt","size":"1"}"#),
        Some("A1") => resp(
            200,
            r#"{"id":"A1","name":"a.txt","mimeType":"text/plain","size":"1",
            "owners":[{"emailAddress":"o@example.com"},{"emailAddress":"p@example.com"}],
            "shared":true,"webViewLink":"https://drive.test/a"}"#,
        ),
        Some(_) => resp(404, ""),
    });
    let rows =
        f.d.properties(&p("My Drive/a.txt"), &|| false)
            .unwrap()
            .unwrap();
    let get = |k: &str| rows.iter().find(|r| r.0 == k).map(|r| r.1.as_str());
    assert_eq!(get("Owners"), Some("o@example.com, p@example.com"));
    assert_eq!(get("Shared"), Some("yes"));
    assert_eq!(get("Starred"), Some("no"));
    assert_eq!(get("Link"), Some("https://drive.test/a"));
    assert_eq!(get("MD5"), None, "empty rows left out");
    assert!(f.d.properties(&p(SHARED), &|| false).is_none());
    assert!(f.d.properties("", &|| false).is_none());
    let e = f.d.properties(&p("Bogus"), &|| false).unwrap().unwrap_err();
    assert_eq!(e.status, abi::NOT_FOUND);
}

#[test]
fn glue_delegates_and_mounted_account() {
    use glue::Fs;
    let f = fake_at("glue", ME, |r| match (r.method, r.file_id()) {
        ("GET", None) if r.q().contains("name = 'f'") => {
            files(r#"{"id":"F","name":"f","size":"3"}"#)
        }
        ("GET", None) if r.q().contains("name = 'd'") => {
            files(r#"{"id":"DD","name":"d","mimeType":"application/vnd.google-apps.folder"}"#)
        }
        ("GET", None) if r.q() == "'root' in parents and trashed = false" => {
            files(r#"{"id":"F","name":"f","size":"3"}"#)
        }
        ("GET", None) => files(""),
        ("GET", Some("F")) if r.param("fields") == "parents" => {
            resp(200, r#"{"parents":["root"]}"#)
        }
        ("GET", Some(_)) => resp(200, "xyz"),
        _ => resp(200, r#"{"id":"N","name":"n","size":"1"}"#),
    });
    let d = &f.d;
    assert!(<GDrive as Fs>::open("gdrive://").is_ok());
    assert_eq!(<GDrive as Fs>::stat(d, "").unwrap().kind, abi::KIND_DIR);
    let mut l = <GDrive as Fs>::list(d, MY_DRIVE).unwrap();
    let items = <GDrive as Fs>::next_batch(&mut l, 9, &|| false).unwrap();
    assert_eq!(items[0].name, "f");
    assert_eq!(<GDrive as Fs>::icon(&l, &items[0]), 0);
    let root = <GDrive as Fs>::list(d, "").unwrap();
    assert_eq!(<GDrive as Fs>::icon(&root, &glue::Item::dir(SIGN_IN)), 0);
    let mut s = String::new();
    <GDrive as Fs>::reader(d, "My Drive/f", 1)
        .unwrap()
        .read_to_string(&mut s)
        .unwrap();
    assert_eq!(s, "yz", "the fake ignores the range: skipped");
    assert!(<GDrive as Fs>::reader_job(d, "My Drive/f", 0, Box::new(|| false)).is_ok());
    let mut w = <GDrive as Fs>::writer(d, "My Drive/n", false, 1).unwrap();
    <GDrive as Fs>::write(&mut w, b"1").unwrap();
    <GDrive as Fs>::finish(w).unwrap();
    let w = <GDrive as Fs>::writer_job(d, "My Drive/m", false, 0, Box::new(|| false)).unwrap();
    <GDrive as Fs>::finish(w).unwrap();
    <GDrive as Fs>::mkdir(d, "My Drive/k").unwrap();
    <GDrive as Fs>::remove_file(d, "My Drive/f").unwrap();
    <GDrive as Fs>::rename(d, "My Drive/f", "My Drive/d/g", &|| false).unwrap();
    <GDrive as Fs>::copy(d, "My Drive/f", "My Drive/h", &|| false)
        .unwrap()
        .unwrap();
    assert!(<GDrive as Fs>::properties(d, "", &|| false).is_none());
    let e = <GDrive as Fs>::remove_dir(d, "My Drive/f").unwrap_err();
    assert_eq!(e.status, abi::INVALID);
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
            "HTTP/1.1 308 Resume Incomplete\r\nrange: bytes=0-1\r\nretry-after: 3\r\n\
             connection: close\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nlocation: https://up.test/s\r\nconnection: close\r\n\
             content-length: 2\r\n\r\nok",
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
            method: "PUT",
            url: &url,
            headers: vec![("content-range", "bytes 0-1/*".into())],
            body: b"hi",
        })
        .unwrap();
    assert_eq!(
        (r.status, r.retry_after),
        (308, Some(3)),
        "a 308 is an answer"
    );
    drop(r); // closes that socket: the server stops draining it
    let r = t
        .send(&Req {
            method: "GET",
            url: &url,
            headers: vec![],
            body: &[],
        })
        .unwrap();
    assert_eq!(r.location.as_deref(), Some("https://up.test/s"));
    assert_eq!((r.status, r.text()), (200, "ok".to_owned()));
    let reqs = h.join().unwrap();
    assert!(
        reqs[0].starts_with("PUT /a ") && reqs[0].contains("content-range: bytes 0-1/*"),
        "{}",
        reqs[0]
    );
    assert!(reqs[1].starts_with("GET /a "), "{}", reqs[1]);
    let bad = t.send(&Req {
        method: "GET",
        url: "http://127.0.0.1:1/",
        headers: vec![],
        body: &[],
    });
    assert!(bad.is_err());
}

#[test]
fn shortcuts_list_their_target_in_any_drive() {
    let f = fake("shortcut", |r| {
        if r.url.starts_with(&format!("{API}/drives?")) {
            return resp(200, r#"{"drives":[{"id":"T1","name":"Team"}]}"#);
        }
        let (q, c, d) = (r.q(), r.param("corpora"), r.param("driveId"));
        match (q.as_str(), c.as_str(), d.as_str()) {
            ("'T1' in parents and trashed = false", "drive", "T1") => files(
                r#"{"id":"S1","name":"link","mimeType":"application/vnd.google-apps.shortcut",
                "driveId":"T1","shortcutDetails":{"targetId":"F9",
                "targetMimeType":"application/vnd.google-apps.folder"}}"#,
            ),
            // the target may be in My Drive or another drive: all drives are asked
            ("'F9' in parents and trashed = false", "allDrives", "") => files(
                r#"{"id":"D2","name":"other","mimeType":"application/vnd.google-apps.folder",
                "driveId":"T9"}"#,
            ),
            // below it too: the user may not be a member of T9 (its corpus would 404)
            ("'D2' in parents and trashed = false", "allDrives", "") => {
                files(r#"{"id":"X","name":"x","size":"1"}"#)
            }
            // Shared with me: a folder in a shared drive the user is not a member of
            ("sharedWithMe = true and trashed = false", "", "") => files(
                r#"{"id":"W1","name":"w","mimeType":"application/vnd.google-apps.folder",
                "driveId":"T7"}"#,
            ),
            ("'W1' in parents and trashed = false", "allDrives", "") => files(
                r#"{"id":"W2","name":"sub","mimeType":"application/vnd.google-apps.folder",
                "driveId":"T7"}"#,
            ),
            ("'W2' in parents and trashed = false", "allDrives", "") => files(""),
            x => panic!("{x:?}"),
        }
    });
    assert_eq!(all(&f.d, &p("Shared drives/Team")).unwrap(), [["link"]]);
    assert_eq!(
        all(&f.d, &p("Shared drives/Team/link")).unwrap(),
        [["other"]]
    );
    assert_eq!(
        all(&f.d, &p("Shared drives/Team/link/other")).unwrap(),
        [["x"]]
    );
    assert_eq!(all(&f.d, &p("Shared with me")).unwrap(), [["w"]]);
    assert_eq!(all(&f.d, &p("Shared with me/w")).unwrap(), [["sub"]]);
    assert!(all(&f.d, &p("Shared with me/w/sub")).unwrap().is_empty());
}

#[test]
fn a_retried_create_makes_one_item() {
    let n = AtomicU32::new(0);
    let f = fake("retrycreate", move |r| match (r.method, r.file_id()) {
        ("GET", None) => files(""),
        // the first create worked but its answer was lost; the retry finds the id taken
        ("POST", _) => match n.fetch_add(1, SeqCst) {
            0 => resp(500, ""),
            _ => resp(
                409,
                r#"{"error":{"errors":[{"reason":"duplicate"}],"message":"exists"}}"#,
            ),
        },
        ("GET", Some("G1")) => resp(
            200,
            r#"{"id":"G1","name":"new","mimeType":"application/vnd.google-apps.folder"}"#,
        ),
        x => panic!("{x:?}"),
    });
    f.d.mkdir(&p("My Drive/new")).unwrap();
    let posts: Vec<Rec> = f.api().into_iter().filter(|r| r.method == "POST").collect();
    assert_eq!(posts.len(), 2);
    assert!(
        posts.iter().all(|r| r.json()["id"] == "G1"),
        "same id both times"
    );
    f.clear();
    assert_eq!(f.d.stat(&p("My Drive/new")).unwrap().kind, abi::KIND_DIR);
    assert!(f.api().is_empty(), "cached");
    // a 409 for an id that is not there: the error stands
    let g = fake("conflict", |r| match (r.method, r.file_id()) {
        ("GET", None) => files(""),
        ("POST", _) => resp(409, ""),
        _ => resp(404, ""),
    });
    let e = g.d.mkdir(&p("My Drive/new")).unwrap_err();
    assert_eq!(e.status, abi::EXISTS);
}

#[test]
fn resumable_upload_resends_what_drive_lacks() {
    let have = Arc::new(Mutex::new(0u64));
    let puts = Arc::new(AtomicU32::new(0));
    let (h, pc) = (have.clone(), puts.clone());
    let f = fake("partial", move |r| match r.method {
        "GET" => files(""),
        "POST" => Resp {
            location: Some("https://up.test/s".into()),
            ..resp(200, "")
        },
        "PUT" => {
            let cr = r.h("content-range").unwrap();
            let (span, total) = cr.strip_prefix("bytes ").unwrap().split_once('/').unwrap();
            let mut have = h.lock().unwrap();
            if span != "*" {
                let (a, b) = span.split_once('-').unwrap();
                let (a, b): (u64, u64) = (a.parse().unwrap(), b.parse().unwrap());
                assert_eq!(a, *have, "sent from what Drive has");
                assert_eq!(r.body.len() as u64, b - a + 1);
                match pc.fetch_add(1, SeqCst) {
                    0 => *have = (a + b) / 2 + 1, // kept half
                    1 => return resp(503, ""),    // lost on the way
                    _ => *have = b + 1,
                }
            }
            match total.parse::<u64>() {
                Ok(t) if t == *have => resp(201, r#"{"id":"B1","name":"big","size":"1"}"#),
                _ => Resp {
                    range_end: have.checked_sub(1),
                    ..resp(308, "")
                },
            }
        }
        _ => resp(200, ""),
    });
    let mut w = f.d.writer(&p("My Drive/big"), false, None).unwrap();
    w.write(&vec![1; CHUNK + 10]).unwrap();
    w.finish().unwrap();
    let ranges: Vec<String> = f
        .api()
        .iter()
        .filter(|r| r.method == "PUT")
        .map(|r| r.h("content-range").unwrap().to_owned())
        .collect();
    let half = CHUNK / 2;
    assert_eq!(
        ranges,
        [
            format!("bytes 0-{}/*", CHUNK - 1),
            format!("bytes {half}-{}/*", CHUNK - 1),
            "bytes */*".to_owned(),
            format!("bytes {half}-{}/*", CHUNK - 1),
            format!("bytes {CHUNK}-{}/{}", CHUNK + 9, CHUNK + 10),
        ]
    );
    // a Drive that claims more than was sent: refused
    let g = fake("lost", |r| match r.method {
        "GET" => files(""),
        "POST" => Resp {
            location: Some("https://up.test/s".into()),
            ..resp(200, "")
        },
        _ => Resp {
            range_end: Some(u64::MAX - 1),
            ..resp(308, "")
        },
    });
    let mut w = g.d.writer(&p("My Drive/big"), false, None).unwrap();
    let e = w.write(&vec![1; CHUNK + 10]).unwrap_err();
    assert_eq!(e.msg, "gdrive: upload: Drive lost uploaded data");
    // a Drive that never keeps anything: gives up
    let h = fake("stuck", |r| match r.method {
        "GET" => files(""),
        "POST" => Resp {
            location: Some("https://up.test/s".into()),
            ..resp(200, "")
        },
        _ => resp(308, ""),
    });
    let mut w = h.d.writer(&p("My Drive/big"), false, None).unwrap();
    let e = w.write(&vec![1; CHUNK + 10]).unwrap_err();
    assert_eq!(e.msg, "gdrive: upload makes no progress");
}

#[test]
fn downloads_refresh_their_token_and_need_200_or_206() {
    let f = fake("dltoken", |r| {
        match (r.file_id(), r.h("authorization"), r.h("range")) {
            (None, ..) if r.q().contains("'f'") => {
                files(r#"{"id":"F","name":"f","size":"4","md5Checksum":"m1"}"#)
            }
            (None, ..) => files(r#"{"id":"N","name":"n","size":"4"}"#),
            (Some("F"), Some("Bearer at1"), None) => Resp {
                body: Box::new(Broken(io::Cursor::new(b"ab".to_vec()))),
                ..resp(200, "")
            },
            // the first token expired meanwhile
            (Some("F"), Some("Bearer at1"), Some(_)) => resp(401, ""),
            (Some("F"), Some("Bearer at2"), Some("bytes=2-")) => part(2, 4, "cd"),
            (Some("F"), Some("Bearer at2"), None) => resp(200, r#"{"md5Checksum":"m1"}"#),
            (Some("N"), ..) => resp(204, ""),
            x => panic!("{x:?}"),
        }
    });
    assert_eq!(read_all(f.d.reader(&p("My Drive/f"), 0, None)), "abcd");
    assert_eq!(f.refreshes.load(SeqCst), 2, "the re-open got a fresh token");
    let e = f.d.reader(&p("My Drive/n"), 0, None).err().unwrap();
    assert_eq!(
        (e.status, e.msg.as_str()),
        (abi::IO, "gdrive: download: HTTP 204")
    );
}

#[test]
fn stale_ids_are_dropped_and_signed_out_accounts_are_missing() {
    let f = fake("stale", |r| match (r.method, r.url.starts_with(UP)) {
        ("GET", false) => files(r#"{"id":"E1","name":"old","size":"1"}"#),
        ("PATCH", true) => resp(404, r#"{"error":{"message":"File not found"}}"#),
        x => panic!("{x:?}"),
    });
    let w = f.d.writer(&p("My Drive/old"), true, None).unwrap();
    assert_eq!(w.finish().unwrap_err().status, abi::NOT_FOUND);
    f.clear();
    f.d.stat(&p("My Drive/old")).unwrap();
    assert_eq!(f.api().len(), 1, "looked up again");
    let e = f.d.stat("nobody@example.com").unwrap_err();
    assert_eq!(e.status, abi::NOT_FOUND);
    assert_eq!(
        f.d.list("nobody@example.com").err().unwrap().status,
        abi::NOT_FOUND
    );
}

/// A copy job reads many files at once (plugin.toml `parallel_files`): each read resolves and
/// downloads its own file; the cold access token is refreshed once for all of them, and so is
/// a token the server then refuses (401 on every request); idle connections are kept for that
/// many files.
#[test]
fn parallel_reads_share_one_token_refresh() {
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
    let f = fake("parallel", move |r| match (r.method, r.file_id()) {
        _ if gone.load(SeqCst) && r.h("authorization") == Some("Bearer at1") => resp(401, ""),
        ("GET", None) => {
            let q = r.q();
            let (_, rest) = q.split_once("name = '").unwrap();
            let name = rest.split_once('\'').unwrap().0;
            files(&format!(r#"{{"id":"F{name}","name":"{name}","size":"6"}}"#))
        }
        ("GET", Some(id)) => resp(200, format!("data {}", &id[2..])),
        x => panic!("{x:?}"),
    });
    let round = || {
        let go = std::sync::Barrier::new(N);
        std::thread::scope(|s| {
            for i in 0..N {
                let (d, go) = (&f.d, &go);
                s.spawn(move || {
                    go.wait();
                    let got = read_all(d.reader(&p(&format!("My Drive/f{i}")), 0, None));
                    assert_eq!(got, format!("data {i}"));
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

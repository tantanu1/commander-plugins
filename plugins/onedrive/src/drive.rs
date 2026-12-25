//! OneDrive over Microsoft Graph (`/me/drive`). Mount `onedrive://`: the signed-in accounts
//! plus [`SIGN_IN`]; `onedrive://<account>/path` = that account's drive. Path addressing
//! (`root:/a/b:`), deletes go to the OneDrive recycle bin.
use crate::auth::{self, Settings};
use crate::http::{Req, Resp, Transport, enc};
use cloudauth::auth::Accounts;
use cloudauth::cache::TokenCache;
use cloudauth::download::{Download, Opened, Source};
use cloudauth::request::{Sender, Token};
pub use cloudauth::{At, SIGN_IN, at, parse_time};
use commander_plugin_abi::{self as abi, glue::Error, glue::Item, glue::Result};
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";
/// Files up to this go in one PUT; bigger ones through an upload session.
pub const SIMPLE_MAX: u64 = 4 << 20;
/// Upload session chunk: a multiple of 320 KiB (Graph rule), < 60 MiB.
pub const CHUNK: usize = 320 * 1024 * 32;
const LIST: &str = "$top=1000&$select=name,size,folder,lastModifiedDateTime";

fn err(st: abi::Status, msg: impl Into<String>) -> Error {
    Error::new(st, msg)
}

/// HTTP error -> ABI status + Graph's message.
pub fn http_err(what: &str, status: u16, text: &str) -> Error {
    let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let code = v["error"]["code"].as_str().unwrap_or("");
    let msg = v["error"]["message"].as_str().unwrap_or("");
    let st = match (status, code) {
        (404, _) | (_, "itemNotFound") => abi::NOT_FOUND,
        (409, _) | (_, "nameAlreadyExists") => abi::EXISTS,
        (401, _) => abi::AUTH_EXPIRED,
        (403, _) | (_, "accessDenied") => abi::DENIED,
        (400, _) => abi::INVALID,
        _ => abi::IO,
    };
    err(
        st,
        format!("onedrive: {what}: HTTP {status} {code} {msg}")
            .trim_end()
            .to_owned(),
    )
}

fn item_of(v: &serde_json::Value) -> Item {
    let dir = v.get("folder").is_some();
    Item {
        name: v["name"].as_str().unwrap_or("").to_owned(),
        kind: if dir { abi::KIND_DIR } else { abi::KIND_FILE },
        size: if dir {
            0
        } else {
            v["size"].as_u64().unwrap_or(0)
        },
        mtime: v["lastModifiedDateTime"].as_str().and_then(parse_time),
        ..Item::default()
    }
}

/// Sign-ins, access tokens and requests of a mount (download streams keep it too).
struct Session {
    http: Arc<dyn Transport>,
    graph: String,
    login: String,
    auth: TokenCache,
    settings: fn() -> Settings,
    sleep: fn(Duration),
}

impl Session {
    /// Access token of `acct` ([`TokenCache::token`]).
    fn token(&self, acct: &str, refused: Option<&str>) -> Result<String> {
        self.auth.token(acct, refused, |rt| {
            auth::refresh(&*self.http, &(self.settings)(), &self.login, rt)
        })
    }

    fn sender<'a>(
        &'a self,
        token: Option<Token<'a>>,
        cancelled: &'a dyn Fn() -> bool,
    ) -> Sender<'a> {
        Sender {
            provider: &auth::PROVIDER,
            http: &*self.http,
            sleep: self.sleep,
            token,
            resend: true,
            cancelled,
        }
    }

    /// One request with retries ([`Sender::send`]); `acct` = None: no token (upload session
    /// URLs are pre-authorized).
    // ponytail: non-idempotent calls (mkdir, createUploadSession, fail-PUT, chunks) are retried
    // too: if the lost answer was a success, the retry reports EXISTS (409) / 416. Rare;
    // upgrade: re-read the session's nextExpectedRanges.
    fn send(
        &self,
        acct: Option<&str>,
        method: &'static str,
        url: &str,
        headers: &[(&'static str, String)],
        body: &[u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Resp> {
        let token = acct.map(|a| move |refused: Option<&str>| self.token(a, refused));
        self.sender(token.as_ref().map(|t| t as _), cancelled)
            .send(&Req {
                method,
                url,
                headers: headers.to_vec(),
                body,
            })
    }

    fn json(
        &self,
        acct: &str,
        method: &'static str,
        url: &str,
        body: Option<serde_json::Value>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<serde_json::Value> {
        let (h, b) = match body {
            Some(v) => (
                vec![("content-type", "application/json".to_owned())],
                v.to_string(),
            ),
            None => (Vec::new(), String::new()),
        };
        self.sender(Some(&|refused| self.token(acct, refused)), cancelled)
            .json(&Req {
                method,
                url,
                headers: h,
                body: b.as_bytes(),
            })
    }

    /// URL of drive item `p` ("" = root) + `suffix` (`/children`, `/content`, ...).
    fn url(&self, p: &str, suffix: &str) -> String {
        match p {
            "" => format!("{}/me/drive/root{suffix}", self.graph),
            p if suffix.is_empty() => format!("{}/me/drive/root:/{}", self.graph, enc(p, true)),
            p => format!("{}/me/drive/root:/{}:{suffix}", self.graph, enc(p, true)),
        }
    }
}

pub struct OneDrive {
    /// Account (or "") after `onedrive://` of the mount.
    authority: String,
    /// Sign-ins and requests (shared with download streams).
    s: Arc<Session>,
    open_browser: fn(&str) -> io::Result<()>,
    /// Desktop-client folders ([`crate::local`]), found at mount open: (root name, path).
    pub locals: Vec<(String, PathBuf)>,
}

impl OneDrive {
    pub fn open(config: &str) -> Result<Self> {
        let rest = config
            .strip_prefix("onedrive://")
            .ok_or_else(|| err(abi::INVALID, format!("{config}: not an onedrive:// mount")))?;
        Ok(Self {
            locals: crate::local::detect(),
            authority: rest.trim_end_matches('/').to_owned(),
            ..Self::with(
                Arc::new(crate::http::Ureq::default()),
                GRAPH,
                auth::LOGIN,
                auth::token_file(),
            )
        })
    }

    pub fn with(
        http: Arc<dyn Transport>,
        graph: &str,
        login: &str,
        tokens: Option<PathBuf>,
    ) -> Self {
        Self {
            authority: String::new(),
            s: Arc::new(Session {
                http,
                graph: graph.to_owned(),
                login: login.to_owned(),
                auth: TokenCache::new(&auth::PROVIDER, tokens),
                settings: Settings::load,
                sleep: std::thread::sleep,
            }),
            open_browser: auth::open_browser,
            locals: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn testing(
        mut self,
        settings: fn() -> Settings,
        browser: fn(&str) -> io::Result<()>,
    ) -> Self {
        let s = Arc::get_mut(&mut self.s).expect("not shared yet");
        (s.settings, s.sleep) = (settings, |_| {});
        self.open_browser = browser;
        self
    }

    #[cfg(test)]
    pub fn replace_for_test(
        &mut self,
        http: Arc<dyn Transport>,
        graph: &str,
        login: &str,
        tokens: Option<PathBuf>,
    ) {
        let authority = std::mem::take(&mut self.authority);
        *self = Self {
            authority,
            ..Self::with(http, graph, login, tokens)
                .testing(|| Settings::parse("client_id = \"c\""), |_| Ok(()))
        };
    }

    #[cfg(test)]
    pub fn set_sleep(&mut self, f: fn(Duration)) {
        Arc::get_mut(&mut self.s).expect("not shared yet").sleep = f;
    }

    /// Real path of `path` when it is in a desktop-client folder. Glue only refuses `.` / `..`:
    /// a `\` or `:` segment (`..\x`, `C:\x`) would leave the folder on Windows, so INVALID; so is
    /// a name Windows takes for another one (`x.`).
    pub fn local(&self, path: &str) -> Option<Result<PathBuf>> {
        let full = self.full(path);
        let At::Drive(a, p) = at(&full) else {
            return None;
        };
        let root = &self.locals.iter().find(|(n, _)| n == a)?.1;
        let real = abi::iofs::local_path(root, p);
        Some(real.map_err(|e| Error::new(abi::INVALID, format!("onedrive: {e}"))))
    }

    /// `path` is a desktop-client account folder itself.
    pub fn is_local_root(&self, path: &str) -> bool {
        let full = self.full(path);
        matches!(at(&full), At::Drive(a, "") if self.locals.iter().any(|(n, _)| n == a))
    }

    fn full(&self, path: &str) -> String {
        match (self.authority.as_str(), path) {
            (a, "") => a.to_owned(),
            ("", p) => p.to_owned(),
            (a, p) => format!("{a}/{p}"),
        }
    }

    pub fn accounts(&self) -> Result<Accounts> {
        self.s.auth.accounts()
    }

    fn drive<'a>(&self, full: &'a str) -> Result<(&'a str, &'a str)> {
        match at(full) {
            At::Drive(a, p) => Ok((a, p)),
            _ => Err(err(
                abi::UNSUPPORTED,
                format!("onedrive: {full}: not a file or folder of a drive"),
            )),
        }
    }

    pub fn stat(&self, path: &str) -> Result<Item> {
        let full = self.full(path);
        match at(&full) {
            At::Accounts | At::SignIn | At::Drive(_, "") => Ok(Item::dir("")),
            At::Drive(a, p) => {
                let v = self.s.json(
                    a,
                    "GET",
                    &format!(
                        "{}?$select=name,size,folder,lastModifiedDateTime",
                        self.s.url(p, "")
                    ),
                    None,
                    &|| false,
                )?;
                Ok(Item {
                    name: String::new(),
                    ..item_of(&v)
                })
            }
        }
    }

    pub fn list(self: &Arc<Self>, path: &str) -> Result<Lister> {
        let full = self.full(path);
        Ok(match at(&full) {
            // desktop-client folders first; <Sign in> only without them (Graph = fallback)
            At::Accounts => Lister {
                items: (self
                    .locals
                    .is_empty()
                    .then(|| SIGN_IN.to_owned())
                    .into_iter())
                .chain(self.locals.iter().map(|(n, _)| n.clone()))
                .chain(self.accounts()?.into_keys())
                .map(Item::dir)
                .collect(),
                ..Lister::new(self, "")
            },
            At::SignIn => Lister {
                sign_in: true,
                ..Lister::new(self, "")
            },
            At::Drive(a, p) => Lister {
                next: Some(format!("{}?{LIST}", self.s.url(p, "/children"))),
                ..Lister::new(self, a)
            },
        })
    }

    /// Browser sign-in; the account becomes a root folder. Returns its name.
    pub fn sign_in(&self, cancelled: &dyn Fn() -> bool) -> Result<String> {
        let t = auth::login(
            &*self.s.http,
            &(self.s.settings)(),
            &self.s.login,
            &self.open_browser,
            cancelled,
        )?;
        let (Some(user), Some(rt)) = (t.user, t.refresh) else {
            return Err(err(abi::AUTH, "onedrive: sign-in incomplete"));
        };
        self.s.auth.sign_in(&user, rt, t.access, t.expires)?;
        Ok(user)
    }

    /// Bytes of file `path` from `offset`; `cancel` = the host's job flag.
    pub fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: Option<Cancel>,
    ) -> Result<Box<dyn Read + Send>> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        let content = Content {
            s: self.s.clone(),
            acct: a.to_owned(),
            path: p.to_owned(),
        };
        let source = Box::new(content);
        let d = Download::new(&auth::PROVIDER, self.s.sleep, cancel, offset, source)?;
        Ok(Box::new(d))
    }
}

/// A file's bytes by its path.
struct Content {
    s: Arc<Session>,
    acct: String,
    path: String,
}

impl Content {
    /// The file's item, without `$select`: one that Graph refuses would break every download.
    fn item(&self, cancelled: &dyn Fn() -> bool) -> Result<serde_json::Value> {
        let url = self.s.url(&self.path, "");
        self.s.json(&self.acct, "GET", &url, None, cancelled)
    }
}

/// What changes with an item's content only.
fn version_of(item: &serde_json::Value) -> Option<String> {
    let hash = &item["file"]["hashes"]["quickXorHash"];
    item["cTag"]
        .as_str()
        .or_else(|| hash.as_str())
        .map(str::to_owned)
}

impl Source for Content {
    /// Asks the item every time: its pre-authorized download URL expires within the hour.
    fn open(&mut self, pos: u64, cancelled: &dyn Fn() -> bool) -> Result<Opened> {
        let item = self.item(cancelled)?;
        let get = |url: &str| {
            let range = (pos > 0).then(|| ("range", format!("bytes={pos}-")));
            let r = (self.s).send(None, "GET", url, range.as_slice(), &[], cancelled);
            // a refusal says nothing about the account or the path
            r.map_err(|e| match e.status {
                abi::CANCELLED => e,
                _ => err(abi::IO, e.msg),
            })
        };
        let resp = match item["@microsoft.graph.downloadUrl"].as_str() {
            Some(url) => get(url)?,
            None => {
                let url = self.s.url(&self.path, "/content");
                let r = (self.s).send(Some(&self.acct), "GET", &url, &[], &[], cancelled)?;
                match (r.status, &r.location) {
                    (300..400, Some(url)) => get(url)?,
                    // Graph streams it itself
                    (200, _) => r,
                    (s, _) => {
                        let msg = format!("onedrive: download: HTTP {s} without a URL");
                        return Err(err(abi::IO, msg));
                    }
                }
            }
        };
        Ok(Opened {
            resp,
            size: item["size"].as_u64(),
            version: version_of(&item),
        })
    }

    fn version(&mut self, cancelled: &dyn Fn() -> bool) -> Result<Option<String>> {
        Ok(version_of(&self.item(cancelled)?))
    }
}

/// Writes and the rest of the mutating calls.
impl OneDrive {
    pub fn writer(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        hint: u64,
        cancel: Option<Cancel>,
    ) -> Result<Writer> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        if p.is_empty() {
            return Err(err(abi::INVALID, "onedrive: a drive root is not a file"));
        }
        let mut w = Writer {
            d: self.clone(),
            acct: a.to_owned(),
            path: p.to_owned(),
            conflict: if overwrite { "replace" } else { "fail" },
            total: hint,
            buf: Vec::new(),
            session: None,
            sent: 0,
            cancel,
            spool: None,
        };
        match hint {
            u64::MAX => w.spool = Some(Spool::new()?),
            h if h > SIMPLE_MAX => w.session = Some(w.start_session()?),
            _ => {}
        }
        Ok(w)
    }

    pub fn mkdir(&self, path: &str) -> Result<()> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        let (parent, name) = p.rsplit_once('/').unwrap_or(("", p));
        if name.is_empty() {
            return Err(err(
                abi::INVALID,
                format!("onedrive: {full}: sign in via {SIGN_IN} to add an account"),
            ));
        }
        let body = serde_json::json!({"name": name, "folder": {}, "@microsoft.graph.conflictBehavior": "fail"});
        self.s
            .json(
                a,
                "POST",
                &self.s.url(parent, "/children"),
                Some(body),
                &|| false,
            )
            .map(drop)
    }

    pub fn remove_file(&self, path: &str) -> Result<()> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        if p.is_empty() {
            return Err(err(
                abi::INVALID,
                format!("onedrive: {full} is an account (F8 on it signs out)"),
            ));
        }
        self.s
            .json(a, "DELETE", &self.s.url(p, ""), None, &|| false)
            .map(drop)
    }

    /// An empty folder to the recycle bin; an account root = sign out (forget its token).
    pub fn remove_dir(&self, path: &str) -> Result<()> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        if p.is_empty() {
            return self.s.auth.sign_out(a);
        }
        let v = self.s.json(
            a,
            "GET",
            &format!("{}?$select=folder", self.s.url(p, "")),
            None,
            &|| false,
        )?;
        match v["folder"]["childCount"].as_u64() {
            None => Err(err(abi::INVALID, format!("onedrive: {full}: not a folder"))),
            Some(0) => self.remove_file(path),
            Some(_) => Err(err(
                abi::NOT_EMPTY,
                format!("onedrive: {full}: folder not empty"),
            )),
        }
    }

    /// Move / rename inside one account (PATCH name + parent); never replaces `to`.
    pub fn rename(&self, from: &str, to: &str) -> Result<()> {
        let (ff, ft) = (self.full(from), self.full(to));
        let ((a, p), (b, q)) = (self.drive(&ff)?, self.drive(&ft)?);
        if a != b || p.is_empty() || q.is_empty() {
            return Err(err(
                abi::UNSUPPORTED,
                "onedrive: moves only within one account: copy instead",
            ));
        }
        fn split(p: &str) -> (&str, &str) {
            p.rsplit_once('/').unwrap_or(("", p))
        }
        let ((pd, _), (qd, name)) = (split(p), split(q));
        let mut body = serde_json::json!({"name": name});
        if pd != qd {
            let parent = self.s.json(
                a,
                "GET",
                &format!("{}?$select=id", self.s.url(qd, "")),
                None,
                &|| false,
            )?;
            body["parentReference"] = serde_json::json!({"id": parent["id"]});
        }
        let url = format!(
            "{}?@microsoft.graph.conflictBehavior=fail",
            self.s.url(p, "")
        );
        self.s
            .json(a, "PATCH", &url, Some(body), &|| false)
            .map(drop)
    }
}

/// The host's cancel flag of a write job.
pub type Cancel = Box<dyn Fn() -> bool + Send>;

/// Unknown size: data goes to a private temp file first (an upload session needs the total).
struct Spool {
    /// Before `_stage`: closed first (Windows can't remove a dir with an open file).
    file: std::fs::File,
    len: u64,
    _stage: abi::stage::Stage,
}

impl Spool {
    fn new() -> Result<Self> {
        let io = |e: io::Error| err(abi::IO, format!("onedrive: temp file: {e}"));
        let stage = abi::stage::Stage::new("cmdr-onedrive").map_err(io)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(stage.path().join("up"))
            .map_err(io)?;
        Ok(Self {
            file,
            len: 0,
            _stage: stage,
        })
    }
}

/// One upload. Hint <= [`SIMPLE_MAX`]: buffered, one PUT at `finish` (more data than that
/// spills to a [`Spool`]; the hint is only a hint here); bigger: an upload
/// session made at once (an existing target fails early), [`CHUNK`]s sent as they fill;
/// unknown size: [`Spool`] then either. Dropped unfinished: the session is deleted.
pub struct Writer {
    d: Arc<OneDrive>,
    acct: String,
    path: String,
    conflict: &'static str,
    total: u64,
    buf: Vec<u8>,
    /// Upload session URL.
    session: Option<String>,
    sent: u64,
    cancel: Option<Cancel>,
    spool: Option<Spool>,
}

impl Writer {
    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|c| c())
    }

    fn start_session(&self) -> Result<String> {
        let body =
            serde_json::json!({"item": {"@microsoft.graph.conflictBehavior": self.conflict}});
        let v = self.d.s.json(
            &self.acct,
            "POST",
            &self.d.s.url(&self.path, "/createUploadSession"),
            Some(body),
            &|| self.cancelled(),
        )?;
        v["uploadUrl"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| err(abi::IO, "onedrive: upload session: no uploadUrl"))
    }

    /// Sends `buf[..n]` as the next range of the session.
    fn put_chunk(&mut self, n: usize) -> Result<Resp> {
        let url = self.session.clone().unwrap_or_default();
        let end = self.sent + n as u64;
        if end > self.total {
            return Err(err(abi::IO, "onedrive: more data than the announced size"));
        }
        let range = format!("bytes {}-{}/{}", self.sent, end - 1, self.total);
        let cancel = || self.cancelled();
        let r = self.d.s.send(
            None,
            "PUT",
            &url,
            &[("content-range", range)],
            &self.buf[..n],
            &cancel,
        )?;
        self.buf.drain(..n);
        self.sent = end;
        Ok(r)
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.cancelled() {
            return Err(err(abi::CANCELLED, "onedrive: cancelled"));
        }
        if let Some(s) = &mut self.spool {
            use std::io::Write;
            s.file
                .write_all(data)
                .map_err(|e| err(abi::IO, format!("onedrive: temp file: {e}")))?;
            s.len += data.len() as u64;
            return Ok(());
        }
        if self.session.is_none() && (self.buf.len() + data.len()) as u64 > SIMPLE_MAX {
            // the size hint was low: stage it all, size known at `finish`
            let mut s = Spool::new()?;
            s.len = self.buf.len() as u64;
            use std::io::Write;
            s.file
                .write_all(&std::mem::take(&mut self.buf))
                .map_err(|e| err(abi::IO, format!("onedrive: temp file: {e}")))?;
            self.spool = Some(s);
            return self.write(data);
        }
        if self.session.is_some() && self.sent + (self.buf.len() + data.len()) as u64 > self.total {
            return Err(err(abi::IO, "onedrive: more data than the announced size"));
        }
        self.buf.extend_from_slice(data);
        // the last chunk waits for `finish` (it commits the upload)
        while self.session.is_some()
            && self.buf.len() >= CHUNK
            && self.sent + (CHUNK as u64) < self.total
        {
            self.put_chunk(CHUNK)?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        if let Some(mut s) = self.spool.take() {
            use std::io::{Seek, SeekFrom};
            let io = |e: io::Error| err(abi::IO, format!("onedrive: temp file: {e}"));
            s.file.seek(SeekFrom::Start(0)).map_err(io)?;
            self.total = s.len;
            if s.len > SIMPLE_MAX {
                self.session = Some(self.start_session()?);
            }
            let mut chunk = vec![0; CHUNK];
            loop {
                let n = read_full(&mut s.file, &mut chunk).map_err(io)?;
                if n == 0 {
                    break;
                }
                self.buf.extend_from_slice(&chunk[..n]);
                if self.session.is_some() && self.sent + (n as u64) < self.total {
                    self.put_chunk(n)?;
                }
            }
        }
        if self.session.is_none() {
            let url = format!(
                "{}?@microsoft.graph.conflictBehavior={}",
                self.d.s.url(&self.path, "/content"),
                self.conflict
            );
            let cancel = || self.cancelled();
            let h = [("content-type", "application/octet-stream".to_owned())];
            return self
                .d
                .s
                .send(Some(&self.acct), "PUT", &url, &h, &self.buf, &cancel)
                .map(drop);
        }
        if self.sent + self.buf.len() as u64 != self.total {
            return Err(err(abi::IO, "onedrive: less data than the announced size"));
        }
        let r = self.put_chunk(self.buf.len())?;
        self.session = None; // committed: nothing to delete on drop
        match r.status {
            200 | 201 => Ok(()),
            s => Err(err(
                abi::IO,
                format!("onedrive: upload ended with HTTP {s}"),
            )),
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // one attempt, no retries: must not hold the copy thread (Graph expires it anyway)
        if let Some(url) = self.session.take() {
            let req = Req {
                method: "DELETE",
                url: &url,
                headers: Vec::new(),
                body: &[],
            };
            let _ = self.d.s.http.send(&req);
        }
    }
}

fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

pub struct Lister {
    d: Arc<OneDrive>,
    acct: String,
    items: Vec<Item>,
    next: Option<String>,
    sign_in: bool,
    pub icon: u32,
}

impl Lister {
    fn new(d: &Arc<OneDrive>, acct: &str) -> Self {
        Self {
            d: d.clone(),
            acct: acct.to_owned(),
            items: Vec::new(),
            next: None,
            sign_in: false,
            icon: if acct.is_empty() {
                abi::ICON_ACCOUNT
            } else {
                0
            },
        }
    }

    /// A listing that is already complete (desktop-client folders).
    pub fn ready(d: &Arc<OneDrive>, items: Vec<Item>) -> Self {
        Self {
            items,
            icon: 0,
            ..Self::new(d, "")
        }
    }

    /// Up to `cap` items: one Graph page per call (`@odata.nextLink`).
    pub fn next_batch(&mut self, cap: usize, cancelled: &dyn Fn() -> bool) -> Result<Vec<Item>> {
        if std::mem::take(&mut self.sign_in) {
            // Entering <Sign in> signs in; the folder stays empty (go back to see the account).
            self.d.sign_in(cancelled)?;
        }
        // an empty page with a next link is not the end
        while self.items.is_empty() {
            let Some(url) = self.next.take() else { break };
            if cancelled() {
                return Err(err(abi::CANCELLED, "onedrive: cancelled"));
            }
            let v = self.d.s.json(&self.acct, "GET", &url, None, cancelled)?;
            self.items = v["value"]
                .as_array()
                .into_iter()
                .flatten()
                .map(item_of)
                .collect();
            self.next = v["@odata.nextLink"].as_str().map(str::to_owned);
        }
        let n = cap.min(self.items.len());
        Ok(self.items.drain(..n).collect())
    }
}

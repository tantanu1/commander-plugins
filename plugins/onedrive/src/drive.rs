//! OneDrive over Microsoft Graph (`/me/drive`). Mount `onedrive://`: the signed-in accounts
//! plus [`SIGN_IN`]; `onedrive://<account>/path` = that account's drive. Path addressing
//! (`root:/a/b:`), deletes go to the OneDrive recycle bin.
use crate::auth::{self, Accounts, Settings};
use crate::http::{Req, Resp, Transport, enc};
use commander_plugin_abi::{self as abi, glue::Error, glue::Item, glue::Result};
use std::collections::HashMap;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Root pseudo folder: opening it (or its right-click action) starts a browser sign-in.
pub const SIGN_IN: &str = "<Sign in>";
pub const GRAPH: &str = "https://graph.microsoft.com/v1.0";
/// Files up to this go in one PUT; bigger ones through an upload session.
pub const SIMPLE_MAX: u64 = 4 << 20;
/// Upload session chunk: a multiple of 320 KiB (Graph rule), < 60 MiB.
pub const CHUNK: usize = 320 * 1024 * 32;
/// Attempts per request on 429 / 5xx / network errors.
const TRIES: u32 = 5;
const LIST: &str = "$top=1000&$select=name,size,folder,lastModifiedDateTime";

fn err(st: abi::Status, msg: impl Into<String>) -> Error {
    Error::new(st, msg)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// HTTP error -> ABI status + Graph's message.
fn http_err(what: &str, r: Resp) -> Error {
    let status = r.status;
    let v: serde_json::Value = serde_json::from_str(&r.text()).unwrap_or_default();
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

/// Graph ISO 8601 UTC (`2024-01-02T03:04:05[.123]Z`) -> unix ns.
pub fn parse_time(s: &str) -> Option<i64> {
    let n = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (
        n(0, 4)?,
        n(5, 7)?,
        n(8, 10)?,
        n(11, 13)?,
        n(14, 16)?,
        n(17, 19)?,
    );
    let frac = s
        .get(19..)
        .and_then(|f| f.strip_prefix('.'))
        .map_or(0, |f| {
            let digits: String = f.chars().take_while(char::is_ascii_digit).take(9).collect();
            format!("{digits:0<9}").parse().unwrap_or(0)
        });
    let days = abi::glue::days_from_civil(y, mo, d);
    Some(((days * 86_400 + h * 3600 + mi * 60 + se) * 1_000_000_000) + frac)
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

/// A cached access token.
struct Access {
    token: String,
    until: Instant,
}

/// Where a mount path points.
#[derive(Debug, PartialEq, Eq)]
pub enum At<'a> {
    Accounts,
    SignIn,
    /// (account, path in the drive; "" = its root).
    Drive(&'a str, &'a str),
}

pub fn at(full: &str) -> At<'_> {
    match full.split_once('/') {
        _ if full.is_empty() => At::Accounts,
        None if full == SIGN_IN => At::SignIn,
        Some((SIGN_IN, _)) => At::SignIn,
        None => At::Drive(full, ""),
        Some((a, p)) => At::Drive(a, p),
    }
}

pub struct OneDrive {
    /// Account (or "") after `onedrive://` of the mount.
    authority: String,
    http: Arc<dyn Transport>,
    graph: String,
    login: String,
    tokens: Option<PathBuf>,
    settings: fn() -> Settings,
    open_browser: fn(&str) -> io::Result<()>,
    sleep: fn(Duration),
    /// Access tokens (locked only to read / store one).
    access: Mutex<HashMap<String, Access>>,
    /// Held across a token refresh / sign-out (refresh token rotation stays in order).
    refreshing: Mutex<()>,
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
            http,
            graph: graph.to_owned(),
            login: login.to_owned(),
            tokens,
            settings: Settings::load,
            open_browser: auth::open_browser,
            sleep: std::thread::sleep,
            access: Mutex::default(),
            refreshing: Mutex::default(),
            locals: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn testing(
        mut self,
        settings: fn() -> Settings,
        browser: fn(&str) -> io::Result<()>,
    ) -> Self {
        self.settings = settings;
        self.open_browser = browser;
        self.sleep = |_| {};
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
        self.sleep = f;
    }

    /// Real path of `path` when it is in a desktop-client folder. Glue only refuses `.` / `..`:
    /// a `\` or `:` segment (`..\x`, `C:\x`) would leave the folder on Windows, so INVALID.
    pub fn local(&self, path: &str) -> Option<Result<PathBuf>> {
        let full = self.full(path);
        let At::Drive(a, p) = at(&full) else {
            return None;
        };
        let mut real = self.locals.iter().find(|(n, _)| n == a)?.1.clone();
        for seg in p.split('/').filter(|s| !s.is_empty()) {
            if !abi::glue::valid_name(seg) {
                return Some(Err(Error::new(
                    abi::INVALID,
                    format!("onedrive: bad name {seg:?}"),
                )));
            }
            real.push(seg);
        }
        Some(Ok(real))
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

    fn token_path(&self) -> Result<&PathBuf> {
        self.tokens
            .as_ref()
            .ok_or_else(|| err(abi::IO, "onedrive: no config folder for the sign-ins"))
    }

    pub fn accounts(&self) -> Result<Accounts> {
        auth::load_accounts(self.token_path()?)
    }

    fn cached(&self, acct: &str) -> Option<String> {
        let map = lock(&self.access);
        let a = map.get(acct).filter(|a| a.until > Instant::now())?;
        Some(a.token.clone())
    }

    /// Access token of `acct`; `refused` = the token the last try sent and got a 401 for
    /// (refresh, unless another request already did: then its new token). A refresh
    /// blocks other refreshes, not requests with a valid cached token.
    fn token(&self, acct: &str, refused: Option<&str>) -> Result<String> {
        let usable = |t: &String| refused != Some(t.as_str());
        if let Some(t) = self.cached(acct).filter(usable) {
            return Ok(t);
        }
        let _r = lock(&self.refreshing);
        if let Some(t) = self.cached(acct).filter(usable) {
            return Ok(t); // another thread just refreshed it
        }
        let expired = || {
            err(
                abi::AUTH_EXPIRED,
                format!("onedrive: {acct}: signed out or expired: open {SIGN_IN} to sign in again"),
            )
        };
        let rt = self.accounts()?.remove(acct).ok_or_else(expired)?;
        let t =
            auth::refresh(&*self.http, &(self.settings)(), &self.login, &rt).map_err(
                |e| match e.status {
                    abi::AUTH_EXPIRED => expired(),
                    _ => e,
                },
            )?;
        if let Some(new) = t.refresh.filter(|n| *n != rt) {
            auth::update_accounts(self.token_path()?, |a| {
                // signed out meanwhile: stays out
                if let Some(old) = a.get_mut(acct) {
                    *old = new;
                }
            })?;
        }
        self.remember(acct, t.access.clone(), t.expires);
        Ok(t.access)
    }

    /// Cache an access token until 2 min before it expires.
    fn remember(&self, acct: &str, token: String, expires: Instant) {
        let until = expires
            .checked_sub(Duration::from_secs(120))
            .unwrap_or(expires);
        lock(&self.access).insert(acct.to_owned(), Access { token, until });
    }

    /// Waits `d` in short steps; `false` = cancelled meanwhile.
    fn wait(&self, d: Duration, cancelled: &dyn Fn() -> bool) -> bool {
        let step = Duration::from_millis(250);
        let mut left = d;
        while !left.is_zero() {
            if cancelled() {
                return false;
            }
            (self.sleep)(left.min(step));
            left = left.saturating_sub(step);
        }
        true
    }

    /// One request with retries: 429 / 503 after `Retry-After` (else 1, 2, 4, 8 s), other 5xx
    /// and network errors the same way; a 401 refreshes the token once. `acct` = None: no
    /// token (upload session / download URLs are pre-authorized). Any non-2xx/3xx = mapped error.
    fn send(
        &self,
        acct: Option<&str>,
        method: &'static str,
        url: &str,
        headers: &[(&'static str, String)],
        body: &[u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Resp> {
        // a pre-authorized URL (upload session / download) is a secret: never in error text
        let what = match acct {
            Some(_) => format!("{method} {}", url.split('?').next().unwrap_or(url)),
            None => format!("{method} upload session"),
        };
        let mut stale = false;
        // The token a 401 refused (refreshed on the next try unless another request did).
        let mut refused: Option<String> = None;
        let mut tried: Option<String> = None;
        for n in 0..TRIES {
            if cancelled() {
                return Err(err(abi::CANCELLED, "onedrive: cancelled"));
            }
            let mut h = headers.to_vec();
            if let Some(a) = acct {
                let used = self.token(a, refused.take().as_deref())?;
                h.push(("authorization", format!("Bearer {used}")));
                tried = Some(used);
            }
            let last = n + 1 == TRIES;
            let wait = |after: Option<u64>| Duration::from_secs(after.unwrap_or(1 << n).min(120));
            match self.http.send(&Req {
                method,
                url,
                headers: h,
                body,
            }) {
                Ok(r) if r.status < 400 => return Ok(r),
                Ok(r) if r.status == 401 && acct.is_some() && !stale && !last => {
                    stale = true;
                    refused = tried.take();
                }
                // ponytail: non-idempotent calls (mkdir, createUploadSession, fail-PUT, chunks)
                // are retried too: if the lost answer was a success, the retry reports EXISTS
                // (409) / 416. Rare; upgrade: re-read the session's nextExpectedRanges.
                Ok(r) if (r.status == 429 || r.status >= 500) && !last => {
                    if !self.wait(wait(r.retry_after), cancelled) {
                        return Err(err(abi::CANCELLED, "onedrive: cancelled"));
                    }
                }
                Ok(r) => return Err(http_err(&what, r)),
                Err(_) if !last => {
                    if !self.wait(wait(None), cancelled) {
                        return Err(err(abi::CANCELLED, "onedrive: cancelled"));
                    }
                }
                Err(e) => return Err(err(abi::IO, format!("onedrive: {what}: {e}"))),
            }
        }
        unreachable!("the last try returns")
    }

    fn json(
        &self,
        acct: &str,
        method: &'static str,
        url: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let (h, b) = match body {
            Some(v) => (
                vec![("content-type", "application/json".to_owned())],
                v.to_string(),
            ),
            None => (Vec::new(), String::new()),
        };
        let r = self.send(Some(acct), method, url, &h, b.as_bytes(), &|| false)?;
        Ok(serde_json::from_str(&r.text()).unwrap_or_default())
    }

    /// URL of drive item `p` ("" = root) + `suffix` (`/children`, `/content`, ...).
    fn url(&self, p: &str, suffix: &str) -> String {
        match p {
            "" => format!("{}/me/drive/root{suffix}", self.graph),
            p if suffix.is_empty() => format!("{}/me/drive/root:/{}", self.graph, enc(p, true)),
            p => format!("{}/me/drive/root:/{}:{suffix}", self.graph, enc(p, true)),
        }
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
                let v = self.json(
                    a,
                    "GET",
                    &format!(
                        "{}?$select=name,size,folder,lastModifiedDateTime",
                        self.url(p, "")
                    ),
                    None,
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
                next: Some(format!("{}?{LIST}", self.url(p, "/children"))),
                ..Lister::new(self, a)
            },
        })
    }

    /// Browser sign-in; the account becomes a root folder. Returns its name.
    pub fn sign_in(&self, cancelled: &dyn Fn() -> bool) -> Result<String> {
        let t = auth::login(
            &*self.http,
            &(self.settings)(),
            &self.login,
            &self.open_browser,
            cancelled,
        )?;
        let (Some(user), Some(rt)) = (t.user, t.refresh) else {
            return Err(err(abi::AUTH, "onedrive: sign-in incomplete"));
        };
        let _r = lock(&self.refreshing);
        auth::update_accounts(self.token_path()?, |a| a.insert(user.clone(), rt))?;
        self.remember(&user, t.access, t.expires);
        Ok(user)
    }

    pub fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        let r = self.send(Some(a), "GET", &self.url(p, "/content"), &[], &[], &|| {
            false
        })?;
        let url = match (r.status, r.location) {
            (300..400, Some(u)) => u,
            (s, _) if s != 200 => {
                return Err(err(
                    abi::IO,
                    format!("onedrive: download: HTTP {s} without a URL"),
                ));
            }
            // ponytail: a 200 here means Graph streamed it itself: no resume, skip to offset
            _ if offset == 0 => return Ok(r.body),
            _ => {
                let mut body = r.body;
                io::copy(&mut (&mut body).take(offset), &mut io::sink())
                    .map_err(|e| err(abi::IO, format!("onedrive: download: {e}")))?;
                return Ok(body);
            }
        };
        let mut d = Download {
            http: self.http.clone(),
            sleep: self.sleep,
            url,
            pos: offset,
            body: None,
        };
        d.open()
            .map_err(|e| err(abi::IO, format!("onedrive: download: {e}")))?;
        Ok(Box::new(d))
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
        self.json(a, "POST", &self.url(parent, "/children"), Some(body))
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
        self.json(a, "DELETE", &self.url(p, ""), None).map(drop)
    }

    /// An empty folder to the recycle bin; an account root = sign out (forget its token).
    pub fn remove_dir(&self, path: &str) -> Result<()> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        if p.is_empty() {
            let _r = lock(&self.refreshing);
            lock(&self.access).remove(a);
            return match auth::update_accounts(self.token_path()?, |accts| accts.remove(a))? {
                Some(_) => Ok(()),
                None => Err(err(
                    abi::NOT_FOUND,
                    format!("onedrive: {a}: no such account"),
                )),
            };
        }
        let v = self.json(
            a,
            "GET",
            &format!("{}?$select=folder", self.url(p, "")),
            None,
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
            let parent = self.json(a, "GET", &format!("{}?$select=id", self.url(qd, "")), None)?;
            body["parentReference"] = serde_json::json!({"id": parent["id"]});
        }
        let url = format!("{}?@microsoft.graph.conflictBehavior=fail", self.url(p, ""));
        self.json(a, "PATCH", &url, Some(body)).map(drop)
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
        let v = self.d.json(
            &self.acct,
            "POST",
            &self.d.url(&self.path, "/createUploadSession"),
            Some(body),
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
        let r = self.d.send(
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
                self.d.url(&self.path, "/content"),
                self.conflict
            );
            let cancel = || self.cancelled();
            let h = [("content-type", "application/octet-stream".to_owned())];
            return self
                .d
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
            let _ = self.d.http.send(&req);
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

/// A pre-authorized download URL read from `pos`; a broken stream re-opens at the byte it
/// stopped (`Range`), up to [`TRIES`] times in a row without progress.
struct Download {
    http: Arc<dyn Transport>,
    sleep: fn(Duration),
    url: String,
    pos: u64,
    body: Option<Box<dyn Read + Send>>,
}

impl Download {
    fn open(&mut self) -> io::Result<()> {
        let mut h = Vec::new();
        if self.pos > 0 {
            h.push(("range", format!("bytes={}-", self.pos)));
        }
        let r = self.http.send(&Req {
            method: "GET",
            url: &self.url,
            headers: h,
            body: &[],
        })?;
        match r.status {
            206 => {}
            200 if self.pos == 0 => {}
            // range past the end: nothing left
            416 => {
                self.body = Some(Box::new(io::empty()));
                return Ok(());
            }
            s => return Err(io::Error::other(format!("HTTP {s}"))),
        }
        self.body = Some(r.body);
        Ok(())
    }
}

impl Read for Download {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut fails = 0;
        loop {
            let res = match &mut self.body {
                Some(b) => b.read(buf),
                None => match self.open() {
                    Ok(()) => continue,
                    Err(e) => Err(e),
                },
            };
            match res {
                Ok(n) => {
                    self.pos += n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if fails + 1 >= TRIES => return Err(e),
                Err(_) => {
                    fails += 1;
                    self.body = None;
                    (self.sleep)(Duration::from_secs(1 << fails));
                }
            }
        }
    }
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
            let v = self.d.json(&self.acct, "GET", &url, None)?;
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

//! Google Drive over the Drive API v3. Mount `gdrive://`: the signed-in accounts plus
//! [`SIGN_IN`]; `gdrive://<account>/` = [`MY_DRIVE`], [`SHARED`] and [`DRIVES`] (one folder per
//! shared drive). Drive addresses items by id, not path: paths resolve one name at a time
//! (`'<parent>' in parents and name = ...`) and every resolved / listed item is cached.
//!
//! - Duplicate names (Drive allows them): the oldest item (by `createdTime`) keeps its name,
//!   later ones show as `name {fileId}.ext` ([`dup_name`]); such a name resolves by its id.
//! - Google Docs / Sheets / Slides / ... and shortcuts to files have no bytes of their own: they
//!   show as small `.url` link files (`Report.gdoc.url`) that open the item in the browser. The
//!   host needs exact sizes up front, which an export (docx / xlsx) can't give without
//!   downloading it during the listing. Shortcuts to folders are folder links.
//! - Deletes go to the Drive trash.
use crate::auth::{self, Accounts, Endpoints, Settings};
use crate::http::{Req, Resp, Transport, enc};
use commander_plugin_abi::{self as abi, glue::Error, glue::Item, glue::Props, glue::Result};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Root pseudo folder: opening it (or its right-click action) starts a browser sign-in.
pub const SIGN_IN: &str = "<Sign in>";
/// The account folders.
pub const MY_DRIVE: &str = "My Drive";
pub const SHARED: &str = "Shared with me";
pub const DRIVES: &str = "Shared drives";
/// Files up to this go in one multipart request; bigger ones through a resumable session.
pub const SIMPLE_MAX: usize = 5 << 20;
/// Resumable upload chunk: a multiple of 256 KiB (Drive rule).
pub const CHUNK: usize = 256 * 1024 * 32;
/// Attempts per request on 429 / 403 rate limits / 5xx / network errors.
const TRIES: u32 = 5;
/// Path cache entries kept at most (then it starts over).
const CACHE_MAX: usize = 100_000;
const FOLDER: &str = "application/vnd.google-apps.folder";
const SHORTCUT: &str = "application/vnd.google-apps.shortcut";
const GAPPS: &str = "application/vnd.google-apps.";
const FIELDS: &str = "id,name,mimeType,size,modifiedTime,shortcutDetails(targetId,targetMimeType)";
/// Name suffixes of link files ([`Kind::Url`]); `.url` alone = a shortcut to a file.
const SUFFIXES: [(&str, &str); 9] = [
    ("document", ".gdoc.url"),
    ("spreadsheet", ".gsheet.url"),
    ("presentation", ".gslides.url"),
    ("drawing", ".gdraw.url"),
    ("form", ".gform.url"),
    ("site", ".gsite.url"),
    ("map", ".gmap.url"),
    ("script", ".gscript.url"),
    ("", ".gapp.url"),
];

fn err(st: abi::Status, msg: impl Into<String>) -> Error {
    Error::new(st, msg)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn cancelled_err() -> Error {
    err(abi::CANCELLED, "gdrive: cancelled")
}

/// Drive error JSON -> its first `reason`.
fn reason(v: &Value) -> &str {
    v["error"]["errors"][0]["reason"].as_str().unwrap_or("")
}

/// HTTP error -> ABI status + Drive's reason and message.
fn http_err(what: &str, status: u16, text: &str) -> Error {
    let v: Value = serde_json::from_str(text).unwrap_or_default();
    let msg = v["error"]["message"].as_str().unwrap_or("");
    let st = match status {
        404 => abi::NOT_FOUND,
        409 => abi::EXISTS,
        401 => abi::AUTH_EXPIRED,
        403 => abi::DENIED,
        400 => abi::INVALID,
        _ => abi::IO,
    };
    let parts = [format!("HTTP {status}"), reason(&v).into(), msg.into()];
    let parts: Vec<&str> = parts
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    err(st, format!("gdrive: {what}: {}", parts.join(" ")))
}

/// RFC 3339 UTC (`2024-01-02T03:04:05[.123]Z`) -> unix ns.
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

/// The bytes of a link file: a Windows internet shortcut to the item.
pub fn url_text(id: &str) -> String {
    format!("[InternetShortcut]\r\nURL=https://drive.google.com/open?id={id}\r\n")
}

fn split_ext(n: &str) -> (&str, &str) {
    match n.rfind('.') {
        Some(i) if i > 0 => n.split_at(i),
        _ => (n, ""),
    }
}

/// Shown name of a later item with an already shown name: `stem {id}.ext`.
pub fn dup_name(display: &str, id: &str) -> String {
    let (stem, ext) = split_ext(display);
    format!("{stem} {{{id}}}{ext}")
}

/// A [`dup_name`] back to (shown name, id).
pub fn undup(seg: &str) -> Option<(String, &str)> {
    let open = seg.rfind(" {")?;
    let close = open + seg[open..].find('}')?;
    let id = &seg[open + 2..close];
    let ok = !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    let display = format!("{}{}", &seg[..open], &seg[close + 1..]);
    (ok && dup_name(&display, id) == seg).then_some((display, id))
}

/// A Drive name the host can show: `/ \ :` and control chars (Drive allows them) become `_`.
/// Such a name is always shown with its id ([`dup_name`]), so it still resolves.
pub fn clean(name: &str) -> String {
    let bad = |c: char| matches!(c, '/' | '\\' | ':') || c.is_control();
    let c: String = name.chars().map(|c| if bad(c) { '_' } else { c }).collect();
    match c.as_str() {
        "" | "." | ".." => "_".repeat(c.len().max(1)),
        _ => c,
    }
}

/// Shown name of item `n` called `name` (before any [`dup_name`]).
fn shown(name: &str, n: &Node) -> String {
    format!("{}{}", clean(name), n.suffix)
}

/// `'` and `\` escaped for a Drive query string literal.
fn q_esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dir,
    /// Real bytes (`alt=media`).
    File,
    /// A generated link file ([`url_text`]): Google Docs and file shortcuts.
    Url,
}

/// A Drive item behind a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// The item itself: rename / trash / copy act on it.
    pub id: String,
    /// What it shows: a folder's children, a file's bytes, a link file's target (a shortcut's
    /// target, else `id`).
    pub target: String,
    pub kind: Kind,
    pub size: u64,
    pub mtime: Option<i64>,
    /// What a listing of this folder asks: one shared drive only below `Shared drives/` (the
    /// user is a member); through a shortcut or `Shared with me` all drives (a folder's
    /// `driveId` may name a drive the user can't list: 404).
    pub corpus: Corpus,
    pub shortcut: bool,
    /// Name suffix of a link file (`.gdoc.url`), "" otherwise.
    pub suffix: &'static str,
}

impl Node {
    fn folder(id: &str, corpus: Corpus) -> Self {
        Self {
            id: id.to_owned(),
            target: id.to_owned(),
            kind: Kind::Dir,
            size: 0,
            mtime: None,
            corpus,
            shortcut: false,
            suffix: "",
        }
    }

    /// My Drive or a shared drive itself.
    fn is_root(&self) -> bool {
        self.id == "root" || self.corpus == Corpus::Drive(self.id.clone())
    }

    fn item(&self, name: String) -> Item {
        Item {
            name,
            kind: match self.kind {
                Kind::Dir => abi::KIND_DIR,
                _ => abi::KIND_FILE,
            },
            size: self.size,
            mtime: self.mtime,
            link: self.shortcut && self.kind == Kind::Dir,
            ..Item::default()
        }
    }

    /// The Drive name for a shown `name`: a link file's suffix comes off.
    fn raw_name<'a>(&self, name: &'a str) -> &'a str {
        match self.suffix {
            "" => name,
            s => name
                .strip_suffix(s)
                .filter(|n| !n.is_empty())
                .unwrap_or(name),
        }
    }
}

/// `files.list` corpus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Corpus {
    /// My Drive and what is shared with the user.
    User,
    /// One shared drive.
    Drive(String),
    /// Everything the user can see (a shortcut's target may be anywhere).
    All,
}

/// (Drive name, item) of a `files` entry listed with `corpus` (its folder's); the shown name
/// is `name + suffix`.
pub fn node_of(v: &Value, corpus: &Corpus) -> Option<(String, Node)> {
    let id = v["id"].as_str()?.to_owned();
    let name = v["name"].as_str()?.to_owned();
    let mime = v["mimeType"].as_str().unwrap_or("");
    let (target, tmime, shortcut) = match mime {
        SHORTCUT => {
            let s = &v["shortcutDetails"];
            let t = s["targetId"].as_str()?.to_owned();
            (t, s["targetMimeType"].as_str().unwrap_or(""), true)
        }
        m => (id.clone(), m, false),
    };
    let (kind, suffix) = match tmime {
        FOLDER => (Kind::Dir, ""),
        _ if shortcut => (Kind::Url, ".url"),
        m if m.starts_with(GAPPS) => {
            let t = &m[GAPPS.len()..];
            let s = SUFFIXES.iter().find(|(k, _)| *k == t || k.is_empty());
            (Kind::Url, s.map_or(".gapp.url", |s| s.1))
        }
        _ => (Kind::File, ""),
    };
    let size = match kind {
        Kind::Dir => 0,
        Kind::Url => url_text(&target).len() as u64,
        // int64 comes as a JSON string
        Kind::File => v["size"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .or_else(|| v["size"].as_u64())
            .unwrap_or(0),
    };
    Some((
        name,
        Node {
            id,
            target,
            kind,
            size,
            mtime: v["modifiedTime"].as_str().and_then(parse_time),
            corpus: match shortcut {
                true => Corpus::All,
                false => corpus.clone(),
            },
            shortcut,
            suffix,
        },
    ))
}

/// Drive names a shown `seg` may stand for (itself, or minus a link file suffix).
fn raw_candidates(seg: &str) -> Vec<&str> {
    let mut v = vec![seg];
    let all = SUFFIXES.iter().map(|s| s.1).chain([".url"]);
    for s in all {
        if let Some(n) = seg.strip_suffix(s).filter(|n| !n.is_empty())
            && !v.contains(&n)
        {
            v.push(n);
        }
    }
    v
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
    /// (account, path in it; "" = its root).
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

/// A path inside an account.
#[derive(Debug, PartialEq, Eq)]
pub enum Place {
    /// The account folder (My Drive / Shared with me / Shared drives).
    Account,
    SharedTop,
    DrivesTop,
    Item(Node),
}

/// Where a name is looked up.
enum Scope<'a> {
    In(&'a Node),
    Shared,
}

impl Scope<'_> {
    fn clause(&self) -> String {
        match self {
            Self::In(n) => format!("'{}' in parents", q_esc(&n.target)),
            Self::Shared => "sharedWithMe = true".into(),
        }
    }

    /// (corpus the lookup asks, corpus its folders list with).
    fn corpus(&self) -> (Corpus, Corpus) {
        match self {
            Self::In(n) => (n.corpus.clone(), n.corpus.clone()),
            Self::Shared => (Corpus::User, Corpus::All),
        }
    }

    fn holds(&self, v: &Value) -> bool {
        match self {
            Self::In(n) => v["parents"]
                .as_array()
                .is_some_and(|p| p.iter().any(|x| x.as_str() == Some(&n.target))),
            Self::Shared => true,
        }
    }
}

fn split(p: &str) -> (&str, &str) {
    p.rsplit_once('/').unwrap_or(("", p))
}

/// The service URLs (Google's, or a fake in tests).
pub struct Urls {
    pub api: String,
    pub upload: String,
    pub authorize: String,
    pub token: String,
}

impl Urls {
    pub fn google() -> Self {
        Self {
            api: "https://www.googleapis.com/drive/v3".into(),
            upload: "https://www.googleapis.com/upload/drive/v3".into(),
            authorize: auth::AUTHORIZE.into(),
            token: auth::TOKEN.into(),
        }
    }
}

/// Sign-ins, access tokens and requests of a mount (download streams keep it too).
pub struct Session {
    http: Arc<dyn Transport>,
    token_url: String,
    tokens: Option<PathBuf>,
    settings: fn() -> Settings,
    sleep: fn(Duration),
    /// Access tokens (locked only to read / store one).
    access: Mutex<HashMap<String, Access>>,
    /// Held across a token refresh / sign-in / sign-out.
    refreshing: Mutex<()>,
}

impl Session {
    fn token_path(&self) -> Result<&PathBuf> {
        self.tokens
            .as_ref()
            .ok_or_else(|| err(abi::IO, "gdrive: no config folder for the sign-ins"))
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
                format!("gdrive: {acct}: signed out or expired: open {SIGN_IN} to sign in again"),
            )
        };
        let rt = self.accounts()?.remove(acct).ok_or_else(expired)?;
        let t =
            auth::refresh(&*self.http, &(self.settings)(), &self.token_url, &rt).map_err(|e| {
                match e.status {
                    abi::AUTH_EXPIRED => expired(),
                    _ => e,
                }
            })?;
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

    /// One request of `acct` with retries: 429 / 403 rate limits / 5xx / network errors wait
    /// `Retry-After` (else 1, 2, 4, 8 s); a 401 refreshes the token once. 2xx / 3xx = `Ok`,
    /// anything else a mapped error (URL query strings, e.g. upload ids, never in it).
    fn send(
        &self,
        acct: &str,
        method: &'static str,
        url: &str,
        headers: &[(&'static str, String)],
        body: &[u8],
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Resp> {
        self.send_opts(acct, method, url, headers, body, cancelled, true)
    }

    /// [`Self::send`]; `!resend`: a 5xx / network error is returned at once (IO), for a caller
    /// that must ask the server what arrived before sending again (upload chunks).
    #[expect(
        clippy::too_many_arguments,
        reason = "send's arguments plus the resend switch"
    )]
    fn send_opts(
        &self,
        acct: &str,
        method: &'static str,
        url: &str,
        headers: &[(&'static str, String)],
        body: &[u8],
        cancelled: &dyn Fn() -> bool,
        resend: bool,
    ) -> Result<Resp> {
        let what = format!("{method} {}", url.split('?').next().unwrap_or(url));
        let mut stale = false;
        // The token a 401 refused (refreshed on the next try unless another request did).
        let mut refused: Option<String> = None;
        for n in 0..TRIES {
            if cancelled() {
                return Err(cancelled_err());
            }
            let mut h = headers.to_vec();
            let used = self.token(acct, refused.take().as_deref())?;
            h.push(("authorization", format!("Bearer {used}")));
            let last = n + 1 == TRIES;
            let wait = |after: Option<u64>| Duration::from_secs(after.unwrap_or(1 << n).min(120));
            let after = match self.http.send(&Req {
                method,
                url,
                headers: h,
                body,
            }) {
                Ok(r) if r.status < 400 => return Ok(r),
                Ok(r) if r.status == 401 && !stale && !last => {
                    stale = true;
                    refused = Some(used);
                    continue;
                }
                // creates name a generated id ([`GDrive::created`]): a retry can't duplicate
                Ok(r) if (r.status == 429 || (resend && r.status >= 500)) && !last => r.retry_after,
                Ok(r) => {
                    let (status, after) = (r.status, r.retry_after);
                    let text = r.text();
                    let limited = status == 403
                        && matches!(
                            reason(&serde_json::from_str(&text).unwrap_or_default()),
                            "rateLimitExceeded" | "userRateLimitExceeded"
                        );
                    if !limited || last {
                        return Err(http_err(&what, status, &text));
                    }
                    after
                }
                Err(_) if resend && !last => None,
                Err(e) => return Err(err(abi::IO, format!("gdrive: {what}: {e}"))),
            };
            if !self.wait(wait(after), cancelled) {
                return Err(cancelled_err());
            }
        }
        unreachable!("the last try returns")
    }

    pub fn json(
        &self,
        acct: &str,
        method: &'static str,
        url: &str,
        body: Option<Value>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value> {
        let (h, b) = match body {
            Some(v) => (
                vec![("content-type", "application/json; charset=UTF-8".to_owned())],
                v.to_string(),
            ),
            None => (Vec::new(), String::new()),
        };
        let r = self.send(acct, method, url, &h, b.as_bytes(), cancelled)?;
        Ok(serde_json::from_str(&r.text()).unwrap_or_default())
    }
}

pub struct GDrive {
    /// Account (or "") after `gdrive://` of the mount.
    authority: String,
    /// Sign-ins and requests (shared with download streams).
    pub s: Arc<Session>,
    urls: Urls,
    open_browser: fn(&str) -> io::Result<()>,
    /// `<account>/<path>` -> item.
    ids: Mutex<HashMap<String, Node>>,
}

impl GDrive {
    pub fn open(config: &str) -> Result<Self> {
        let rest = config
            .strip_prefix("gdrive://")
            .ok_or_else(|| err(abi::INVALID, format!("{config}: not a gdrive:// mount")))?;
        Ok(Self {
            authority: rest.trim_end_matches('/').to_owned(),
            ..Self::with(
                Arc::new(crate::http::Ureq::default()),
                Urls::google(),
                auth::token_file(),
            )
        })
    }

    pub fn with(http: Arc<dyn Transport>, urls: Urls, tokens: Option<PathBuf>) -> Self {
        Self {
            authority: String::new(),
            s: Arc::new(Session {
                http,
                token_url: urls.token.clone(),
                tokens,
                settings: Settings::load,
                sleep: std::thread::sleep,
                access: Mutex::default(),
                refreshing: Mutex::default(),
            }),
            urls,
            open_browser: auth::open_browser,
            ids: Mutex::default(),
        }
    }

    #[cfg(test)]
    pub fn testing(
        mut self,
        authority: &str,
        settings: fn() -> Settings,
        browser: fn(&str) -> io::Result<()>,
        sleep: fn(Duration),
    ) -> Self {
        let s = Arc::get_mut(&mut self.s).expect("not shared yet");
        (s.settings, s.sleep) = (settings, sleep);
        self.authority = authority.to_owned();
        self.open_browser = browser;
        self
    }

    fn full(&self, path: &str) -> String {
        match (self.authority.as_str(), path) {
            (a, "") => a.to_owned(),
            ("", p) => p.to_owned(),
            (a, p) => format!("{a}/{p}"),
        }
    }

    /// `files.list` of query `q` (sorted by creation: the oldest of a duplicate name first).
    fn files_url(&self, q: &str, corpus: &Corpus, size: u32) -> String {
        let corpora = match corpus {
            Corpus::User => String::new(),
            Corpus::Drive(d) => format!("&corpora=drive&driveId={}", enc(d, false)),
            Corpus::All => "&corpora=allDrives".into(),
        };
        format!(
            "{}/files?q={}&fields={}&orderBy=createdTime&pageSize={size}&supportsAllDrives=true\
             &includeItemsFromAllDrives=true{corpora}",
            self.urls.api,
            enc(q, false),
            enc(&format!("nextPageToken,files({FIELDS})"), false)
        )
    }

    /// `files/<id>` + `rest` (`?...` / `/copy?...`).
    fn file_url(&self, id: &str, rest: &str) -> String {
        format!("{}/files/{}{rest}", self.urls.api, enc(id, false))
    }

    fn drives_url(&self) -> String {
        format!(
            "{}/drives?pageSize=100&fields={}",
            self.urls.api,
            enc("nextPageToken,drives(id,name)", false)
        )
    }

    fn drive<'a>(&self, full: &'a str) -> Result<(&'a str, &'a str)> {
        match at(full) {
            At::Drive(a, p) => Ok((a, p)),
            _ => Err(err(
                abi::UNSUPPORTED,
                format!("gdrive: {full}: not a file or folder of an account"),
            )),
        }
    }
}

/// The path cache.
impl GDrive {
    fn cached_node(&self, key: &str) -> Option<Node> {
        lock(&self.ids).get(key).cloned()
    }

    fn keep(&self, key: String, n: Node) {
        let mut m = lock(&self.ids);
        if m.len() >= CACHE_MAX {
            m.clear();
        }
        m.insert(key, n);
    }

    /// Drops `key` and everything under it.
    fn forget(&self, key: &str) {
        lock(&self.ids).remove(key);
        self.forget_under(key);
    }

    /// Drops everything under `key`.
    fn forget_under(&self, key: &str) {
        let sub = format!("{key}/");
        lock(&self.ids).retain(|k, _| !k.starts_with(&sub));
    }

    /// `r`, forgetting `key` when Drive no longer has it (deleted elsewhere).
    fn gone<T>(&self, key: &str, r: Result<T>) -> Result<T> {
        if matches!(&r, Err(e) if e.status == abi::NOT_FOUND) {
            self.forget(key);
        }
        r
    }

    /// Child `seg` of `scope` (cached under `key`); `None` = no such name.
    fn child(
        &self,
        acct: &str,
        key: &str,
        scope: &Scope,
        seg: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<Node>> {
        if let Some(n) = self.cached_node(key) {
            return Ok(Some(n));
        }
        let names: Vec<String> = raw_candidates(seg)
            .iter()
            .map(|n| format!("name = '{}'", q_esc(n)))
            .collect();
        let q = format!(
            "{} and trashed = false and ({})",
            scope.clause(),
            names.join(" or ")
        );
        let (ask, corpus) = scope.corpus();
        let url = self.files_url(&q, &ask, 100);
        let v = self.s.json(acct, "GET", &url, None, cancelled)?;
        let mut found = v["files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| node_of(f, &corpus))
            .find(|(name, n)| clean(name) == *name && shown(name, n) == seg)
            .map(|x| x.1);
        if found.is_none()
            && let Some((display, id)) = undup(seg)
        {
            let url = self.file_url(
                id,
                &format!(
                    "?supportsAllDrives=true&fields={}",
                    enc(&format!("{FIELDS},parents,trashed"), false)
                ),
            );
            found = match self.s.json(acct, "GET", &url, None, cancelled) {
                Ok(f) if f["trashed"] != true && scope.holds(&f) => node_of(&f, &corpus)
                    .filter(|(name, n)| shown(name, n) == display)
                    .map(|x| x.1),
                Ok(_) => None,
                Err(e) if e.status == abi::NOT_FOUND => None,
                Err(e) => return Err(e),
            };
        }
        if let Some(n) = &found {
            self.keep(key.to_owned(), n.clone());
        }
        Ok(found)
    }

    /// The shared drive at `key` (`<account>/Shared drives/<name>`).
    fn shared_drive(
        &self,
        acct: &str,
        key: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Option<Node>> {
        if let Some(n) = self.cached_node(key) {
            return Ok(Some(n));
        }
        // the drives are few: list them all (they land in the cache)
        let mut pages = Pages::new(acct, &format!("{acct}/{DRIVES}"), Src::Drives);
        while !pages.next(self, cancelled)?.is_empty() {}
        Ok(self.cached_node(key))
    }

    /// What `p` of `acct` is.
    pub fn resolve(&self, acct: &str, p: &str, cancelled: &dyn Fn() -> bool) -> Result<Place> {
        if p.is_empty() {
            return match self.s.accounts()?.contains_key(acct) {
                true => Ok(Place::Account),
                false => Err(err(
                    abi::NOT_FOUND,
                    format!("gdrive: {acct}: not signed in (open {SIGN_IN})"),
                )),
            };
        }
        let missing = || err(abi::NOT_FOUND, format!("gdrive: {acct}/{p}: not found"));
        let (area, rest) = p.split_once('/').unwrap_or((p, ""));
        let mut segs = rest.split('/').filter(|s| !s.is_empty());
        let mut key = format!("{acct}/{area}");
        let mut node = match area {
            MY_DRIVE => Node::folder("root", Corpus::User),
            SHARED | DRIVES => {
                let Some(s) = segs.next() else {
                    return Ok(match area {
                        SHARED => Place::SharedTop,
                        _ => Place::DrivesTop,
                    });
                };
                key = format!("{key}/{s}");
                let n = match area {
                    SHARED => self.child(acct, &key, &Scope::Shared, s, cancelled)?,
                    _ => self.shared_drive(acct, &key, cancelled)?,
                };
                n.ok_or_else(missing)?
            }
            _ => return Err(missing()),
        };
        for s in segs {
            if node.kind != Kind::Dir {
                return Err(missing());
            }
            key = format!("{key}/{s}");
            node = self
                .child(acct, &key, &Scope::In(&node), s, cancelled)?
                .ok_or_else(missing)?;
        }
        Ok(Place::Item(node))
    }

    /// The item at `p` (not an account / area folder).
    fn item_at(&self, acct: &str, p: &str, cancelled: &dyn Fn() -> bool) -> Result<Node> {
        match self.resolve(acct, p, cancelled)? {
            Place::Item(n) => Ok(n),
            _ => Err(err(
                abi::INVALID,
                format!("gdrive: {acct}/{p}: an account folder, not a file or folder"),
            )),
        }
    }

    /// The folder `dir` that new items go in.
    fn folder_at(&self, acct: &str, dir: &str, cancelled: &dyn Fn() -> bool) -> Result<Node> {
        match self.resolve(acct, dir, cancelled)? {
            Place::Item(n) if n.kind == Kind::Dir => Ok(n),
            Place::Item(_) => Err(err(
                abi::INVALID,
                format!("gdrive: {acct}/{dir}: not a folder"),
            )),
            _ => Err(err(
                abi::INVALID,
                format!(
                    "gdrive: {acct}/{dir}: files go in {MY_DRIVE}, a shared folder or a shared drive"
                ),
            )),
        }
    }

    /// The lookup scope of the items in `dir`.
    fn scope_place(&self, acct: &str, dir: &str, cancelled: &dyn Fn() -> bool) -> Result<Place> {
        match self.resolve(acct, dir, cancelled)? {
            Place::SharedTop => Ok(Place::SharedTop),
            _ => self.folder_at(acct, dir, cancelled).map(Place::Item),
        }
    }
}

/// Reads and listings.
impl GDrive {
    pub fn stat(&self, path: &str) -> Result<Item> {
        let full = self.full(path);
        match at(&full) {
            At::Accounts | At::SignIn => Ok(Item::dir("")),
            At::Drive(a, p) => match self.resolve(a, p, &|| false)? {
                Place::Item(n) => Ok(n.item(String::new())),
                _ => Ok(Item::dir("")),
            },
        }
    }

    pub fn list(self: &Arc<Self>, path: &str) -> Result<Lister> {
        let full = self.full(path);
        let fixed = |names: Vec<String>, icon| Lister {
            items: names.into_iter().map(Item::dir).collect(),
            icon,
            ..Lister::new(self, "", "", Src::Fixed)
        };
        let (a, p) = match at(&full) {
            At::Accounts => {
                let names = std::iter::once(SIGN_IN.to_owned());
                return Ok(fixed(
                    names.chain(self.s.accounts()?.into_keys()).collect(),
                    abi::ICON_ACCOUNT,
                ));
            }
            At::SignIn => {
                return Ok(Lister {
                    sign_in: true,
                    ..Lister::new(self, "", "", Src::Fixed)
                });
            }
            At::Drive(a, p) => (a, p),
        };
        let key = format!("{a}/{p}");
        let (src, icon) = match self.resolve(a, p, &|| false)? {
            Place::Account => {
                let areas = [MY_DRIVE, SHARED, DRIVES].map(str::to_owned);
                return Ok(fixed(areas.into(), 0));
            }
            Place::SharedTop => {
                let q = "sharedWithMe = true and trashed = false".into();
                (
                    Src::Files {
                        q,
                        corpus: Corpus::User,
                        under: Corpus::All,
                    },
                    0,
                )
            }
            Place::DrivesTop => (Src::Drives, abi::ICON_STORAGE),
            Place::Item(n) if n.kind == Kind::Dir => {
                let q = format!("'{}' in parents and trashed = false", q_esc(&n.target));
                (
                    Src::Files {
                        q,
                        corpus: n.corpus.clone(),
                        under: n.corpus,
                    },
                    0,
                )
            }
            Place::Item(_) => {
                return Err(err(abi::INVALID, format!("gdrive: {full}: not a folder")));
            }
        };
        // the listing is the fresh truth: what was cached under it may be stale
        self.forget_under(&key);
        Ok(Lister {
            icon,
            ..Lister::new(self, a, &key, src)
        })
    }

    /// Browser sign-in; the account (its e-mail address) becomes a root folder.
    pub fn sign_in(&self, cancelled: &dyn Fn() -> bool) -> Result<String> {
        let ep = Endpoints {
            authorize: &self.urls.authorize,
            token: &self.urls.token,
        };
        let t = auth::login(
            &*self.s.http,
            &(self.s.settings)(),
            &ep,
            &self.open_browser,
            cancelled,
        )?;
        let user = self.about(&t.access)?;
        let rt = t
            .refresh
            .ok_or_else(|| err(abi::AUTH, "gdrive: sign-in incomplete"))?;
        let _r = lock(&self.s.refreshing);
        auth::update_accounts(self.s.token_path()?, |a| a.insert(user.clone(), rt))?;
        self.s.remember(&user, t.access, t.expires);
        Ok(user)
    }

    /// The e-mail address of a fresh access token's user.
    fn about(&self, access: &str) -> Result<String> {
        let url = format!(
            "{}/about?fields={}",
            self.urls.api,
            enc("user(emailAddress)", false)
        );
        let r = self
            .s
            .http
            .send(&Req {
                method: "GET",
                url: &url,
                headers: vec![("authorization", format!("Bearer {access}"))],
                body: &[],
            })
            .map_err(|e| err(abi::IO, format!("gdrive: about: {e}")))?;
        let status = r.status;
        let text = r.text();
        if status != 200 {
            return Err(http_err("GET about", status, &text));
        }
        let v: Value = serde_json::from_str(&text).unwrap_or_default();
        match v["user"]["emailAddress"].as_str() {
            Some(u) if abi::glue::valid_name(u) && !u.starts_with('<') => Ok(u.to_owned()),
            _ => Err(err(
                abi::AUTH,
                "gdrive: the sign-in gave no usable account name",
            )),
        }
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
        let key = format!("{a}/{p}");
        let n = self.item_at(a, p, &|| false)?;
        let rest = |b: Vec<u8>| -> Box<dyn Read + Send> {
            let mut c = io::Cursor::new(b);
            c.set_position(offset);
            Box::new(c)
        };
        match n.kind {
            Kind::Dir => Err(err(abi::INVALID, format!("gdrive: {full}: a folder"))),
            Kind::Url => Ok(rest(url_text(&n.target).into_bytes())),
            Kind::File if offset >= n.size => Ok(Box::new(io::empty())),
            Kind::File => {
                let mut d = Download {
                    s: self.s.clone(),
                    acct: a.to_owned(),
                    url: self.file_url(&n.target, "?alt=media&supportsAllDrives=true"),
                    pos: offset,
                    body: None,
                    cancel,
                };
                let r = d.open();
                self.gone(&key, r)?;
                Ok(Box::new(d))
            }
        }
    }

    /// Properties dialog rows of `path` (`None`: an account / area folder).
    pub fn properties(&self, path: &str, cancelled: &dyn Fn() -> bool) -> Option<Result<Props>> {
        let full = self.full(path);
        let At::Drive(a, p) = at(&full) else {
            return None;
        };
        let n = match self.resolve(a, p, cancelled) {
            Ok(Place::Item(n)) => n,
            Ok(_) => return None,
            Err(e) => return Some(Err(e)),
        };
        let fields = "id,name,mimeType,size,createdTime,modifiedTime,owners(emailAddress),\
                      webViewLink,md5Checksum,shared,starred,description";
        let url = self.file_url(
            &n.id,
            &format!("?supportsAllDrives=true&fields={}", enc(fields, false)),
        );
        let v = match self.s.json(a, "GET", &url, None, cancelled) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let s = |k: &str| v[k].as_str().unwrap_or("").to_owned();
        let yes = |k: &str| if v[k] == true { "yes" } else { "no" }.to_owned();
        let owners: Vec<&str> = v["owners"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o["emailAddress"].as_str())
            .collect();
        let rows = [
            ("Name", s("name")),
            ("Type", s("mimeType")),
            ("Size", s("size")),
            ("Created", s("createdTime")),
            ("Modified", s("modifiedTime")),
            ("Owners", owners.join(", ")),
            ("Shared", yes("shared")),
            ("Starred", yes("starred")),
            ("MD5", s("md5Checksum")),
            ("Description", s("description")),
            ("Link", s("webViewLink")),
            ("ID", s("id")),
        ];
        Some(Ok(rows
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.to_owned(), v))
            .collect()))
    }
}

/// `Range` header from `offset` (none at 0).
fn range(offset: u64) -> Vec<(&'static str, String)> {
    match offset {
        0 => Vec::new(),
        o => vec![("range", format!("bytes={o}-"))],
    }
}

/// A download answer's body at `offset`: a 200 (range ignored) skips there itself.
fn skip_unranged(r: Resp, offset: u64) -> Result<Box<dyn Read + Send>> {
    let mut body = r.body;
    if r.status == 200 && offset > 0 {
        io::copy(&mut (&mut body).take(offset), &mut io::sink())
            .map_err(|e| err(abi::IO, format!("gdrive: download: {e}")))?;
    }
    Ok(body)
}

/// Writes and the rest of the mutating calls.
impl GDrive {
    pub fn writer(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        cancel: Option<Cancel>,
    ) -> Result<Writer> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        let (dir, name) = split(p);
        let parent = self.folder_at(a, dir, &|| false)?;
        let key = format!("{a}/{p}");
        let existing = match self.child(a, &key, &Scope::In(&parent), name, &|| false)? {
            None => None,
            Some(_) if !overwrite => {
                return Err(err(abi::EXISTS, format!("gdrive: {full}: exists")));
            }
            Some(n) if n.kind == Kind::Dir => {
                return Err(err(abi::EXISTS, format!("gdrive: {full}: a folder")));
            }
            Some(n) if n.kind == Kind::Url => {
                return Err(err(
                    abi::UNSUPPORTED,
                    format!("gdrive: {full}: a Google Docs file or shortcut: never overwritten"),
                ));
            }
            Some(n) => Some(n.id),
        };
        Ok(Writer {
            d: self.clone(),
            acct: a.to_owned(),
            key,
            name: name.to_owned(),
            parent: parent.target,
            corpus: parent.corpus,
            existing,
            buf: Vec::new(),
            session: None,
            sent: 0,
            cancel,
        })
    }

    pub fn mkdir(&self, path: &str) -> Result<()> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        let (dir, name) = split(p);
        let c = &|| false;
        match dir {
            _ if p.is_empty() => Err(err(
                abi::INVALID,
                format!("gdrive: {full}: sign in via {SIGN_IN} to add an account"),
            )),
            "" => Err(err(
                abi::INVALID,
                format!("gdrive: {full}: only {MY_DRIVE}, {SHARED} and {DRIVES} are here"),
            )),
            DRIVES => {
                if self.shared_drive(a, &format!("{a}/{p}"), c)?.is_some() {
                    return Err(err(abi::EXISTS, format!("gdrive: {full}: exists")));
                }
                let url = format!(
                    "{}/drives?requestId={}",
                    self.urls.api,
                    enc(&auth::random()?, false)
                );
                self.s
                    .json(a, "POST", &url, Some(json!({ "name": name })), c)
                    .map(drop)
            }
            _ => {
                let parent = self.folder_at(a, dir, c)?;
                let key = format!("{a}/{p}");
                if self.child(a, &key, &Scope::In(&parent), name, c)?.is_some() {
                    return Err(err(abi::EXISTS, format!("gdrive: {full}: exists")));
                }
                let id = self.new_id(a, c)?;
                let body =
                    json!({"id": id, "name": name, "mimeType": FOLDER, "parents": [parent.target]});
                let url = format!(
                    "{}/files?supportsAllDrives=true&fields={}",
                    self.urls.api,
                    enc(FIELDS, false)
                );
                let r = self.s.json(a, "POST", &url, Some(body), c);
                let v = self.gone(&format!("{a}/{dir}"), self.created(a, &id, r, c))?;
                if let Some((_, n)) = node_of(&v, &parent.corpus) {
                    self.keep(key, n);
                }
                Ok(())
            }
        }
    }

    /// A fresh file id: creates name it, so a retried create can't make a second item.
    fn new_id(&self, acct: &str, cancelled: &dyn Fn() -> bool) -> Result<String> {
        let url = format!(
            "{}/files/generateIds?count=1&space=drive&type=files&fields=ids",
            self.urls.api
        );
        let v = self.s.json(acct, "GET", &url, None, cancelled)?;
        v["ids"][0]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| err(abi::IO, "gdrive: Drive gave no new file id"))
    }

    /// The answer `r` to a create of item `id`: a 409 (the id exists: a retry after a lost
    /// answer to a create that worked) = that item.
    fn created(
        &self,
        acct: &str,
        id: &str,
        r: Result<Value>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value> {
        match r {
            Err(e) if e.status == abi::EXISTS => {
                let url = self.file_url(
                    id,
                    &format!("?supportsAllDrives=true&fields={}", enc(FIELDS, false)),
                );
                self.s
                    .json(acct, "GET", &url, None, cancelled)
                    .map_err(|_| e)
            }
            r => r,
        }
    }

    /// The item to the Drive trash.
    fn trash(&self, acct: &str, key: &str, n: &Node) -> Result<()> {
        let url = self.file_url(&n.id, "?supportsAllDrives=true&fields=id");
        let r = self
            .s
            .json(acct, "PATCH", &url, Some(json!({"trashed": true})), &|| {
                false
            });
        self.forget(key);
        r.map(drop)
    }

    pub fn remove_file(&self, path: &str) -> Result<()> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        let key = format!("{a}/{p}");
        let n = self.item_at(a, p, &|| false)?;
        if n.kind == Kind::Dir && !n.shortcut {
            return Err(err(abi::INVALID, format!("gdrive: {full}: a folder")));
        }
        self.trash(a, &key, &n)
    }

    /// An empty folder (or a folder shortcut) to the trash; an account root = sign out (forget
    /// its token).
    pub fn remove_dir(&self, path: &str) -> Result<()> {
        let full = self.full(path);
        let (a, p) = self.drive(&full)?;
        if p.is_empty() {
            let _r = lock(&self.s.refreshing);
            lock(&self.s.access).remove(a);
            self.forget(a);
            return match auth::update_accounts(self.s.token_path()?, |accts| accts.remove(a))? {
                Some(_) => Ok(()),
                None => Err(err(abi::NOT_FOUND, format!("gdrive: {a}: no such account"))),
            };
        }
        let key = format!("{a}/{p}");
        let n = self.item_at(a, p, &|| false)?;
        match n.kind {
            Kind::Dir if n.is_root() => Err(err(
                abi::UNSUPPORTED,
                format!("gdrive: {full}: a drive itself (shared drives: drive.google.com)"),
            )),
            Kind::Dir if n.shortcut => self.trash(a, &key, &n),
            Kind::Dir => {
                let q = format!("'{}' in parents and trashed = false", q_esc(&n.target));
                let url = self.files_url(&q, &n.corpus, 1);
                let v = self.gone(&key, self.s.json(a, "GET", &url, None, &|| false))?;
                match v["files"].as_array().is_some_and(|f| !f.is_empty()) {
                    true => Err(err(
                        abi::NOT_EMPTY,
                        format!("gdrive: {full}: folder not empty"),
                    )),
                    false => self.trash(a, &key, &n),
                }
            }
            _ => Err(err(abi::INVALID, format!("gdrive: {full}: not a folder"))),
        }
    }

    /// Move / rename inside one account (name + parents); never replaces `to`. A shared drive
    /// is renamed in place.
    pub fn rename(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let (ff, ft) = (self.full(from), self.full(to));
        let ((a, p), (b, q)) = (self.drive(&ff)?, self.drive(&ft)?);
        if a != b {
            return Err(err(
                abi::UNSUPPORTED,
                "gdrive: moves only within one account: copy instead",
            ));
        }
        let ((pd, _), (qd, qn)) = (split(p), split(q));
        let (from_key, to_key) = (format!("{a}/{p}"), format!("{a}/{q}"));
        let n = self.item_at(a, p, cancelled)?;
        if n.is_root() && n.id != "root" && pd == DRIVES && qd == DRIVES {
            if self.shared_drive(a, &to_key, cancelled)?.is_some() {
                return Err(err(abi::EXISTS, format!("gdrive: {ft}: exists")));
            }
            let url = format!("{}/drives/{}", self.urls.api, enc(&n.id, false));
            self.s
                .json(a, "PATCH", &url, Some(json!({ "name": qn })), cancelled)?;
            self.forget(&format!("{a}/{DRIVES}"));
            return Ok(());
        }
        if n.is_root() {
            return Err(err(abi::INVALID, format!("gdrive: {ff}: a drive itself")));
        }
        if !qn.ends_with(n.suffix) {
            return Err(err(
                abi::INVALID,
                format!(
                    "gdrive: {ft}: a Google Docs link file keeps its {} ending",
                    n.suffix
                ),
            ));
        }
        let parent = match pd == qd {
            true => self.scope_place(a, qd, cancelled)?,
            false => Place::Item(self.folder_at(a, qd, cancelled)?),
        };
        let scope = match &parent {
            Place::Item(f) => Scope::In(f),
            _ => Scope::Shared,
        };
        if let Some(e) = self.child(a, &to_key, &scope, qn, cancelled)?
            && e.id != n.id
        {
            return Err(err(abi::EXISTS, format!("gdrive: {ft}: exists")));
        }
        let mut url = self.file_url(
            &n.id,
            &format!("?supportsAllDrives=true&fields={}", enc(FIELDS, false)),
        );
        if let (Place::Item(f), false) = (&parent, pd == qd) {
            let cur = self.s.json(
                a,
                "GET",
                &self.file_url(&n.id, "?supportsAllDrives=true&fields=parents"),
                None,
                cancelled,
            )?;
            let old: Vec<&str> = cur["parents"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            url += &format!(
                "&addParents={}&removeParents={}",
                enc(&f.target, false),
                enc(&old.join(","), false)
            );
        }
        let body = json!({ "name": n.raw_name(qn) });
        let r = self.s.json(a, "PATCH", &url, Some(body), cancelled);
        self.forget(&from_key);
        self.forget(&to_key);
        self.gone(&from_key, r).map(drop)
    }

    /// Server-side copy of a file (Google Docs too) inside one account. Folders, shortcuts and
    /// other accounts: UNSUPPORTED (the host streams them).
    pub fn copy(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let (ff, ft) = (self.full(from), self.full(to));
        let ((a, p), (b, q)) = (self.drive(&ff)?, self.drive(&ft)?);
        let unsupported = || err(abi::UNSUPPORTED, "gdrive: copied by the host");
        if a != b {
            return Err(unsupported());
        }
        let n = self.item_at(a, p, cancelled)?;
        if n.kind == Kind::Dir || n.shortcut {
            return Err(unsupported());
        }
        let (qd, qn) = split(q);
        let parent = self.folder_at(a, qd, cancelled)?;
        let key = format!("{a}/{q}");
        if self
            .child(a, &key, &Scope::In(&parent), qn, cancelled)?
            .is_some()
        {
            return Err(err(abi::EXISTS, format!("gdrive: {ft}: exists")));
        }
        let url = self.file_url(
            &n.id,
            &format!("/copy?supportsAllDrives=true&fields={}", enc(FIELDS, false)),
        );
        let id = self.new_id(a, cancelled)?;
        let body = json!({"id": id, "name": n.raw_name(qn), "parents": [parent.target]});
        let r = self.s.json(a, "POST", &url, Some(body), cancelled);
        let v = self.gone(&format!("{a}/{p}"), self.created(a, &id, r, cancelled))?;
        if let Some((_, n)) = node_of(&v, &parent.corpus) {
            self.keep(key, n);
        }
        Ok(())
    }
}

/// The host's cancel flag of a job.
pub type Cancel = Box<dyn Fn() -> bool + Send>;

/// One upload. Up to [`SIMPLE_MAX`] bytes: buffered, one multipart request at `finish`; more:
/// a resumable session (opened when the buffer passes [`SIMPLE_MAX`], so the size hint is not
/// needed: Drive takes `bytes a-b/*` until the last chunk), [`CHUNK`]s sent as they fill, the
/// last one at `finish`. Dropped unfinished: the session is cancelled. An existing file
/// (overwrite) gets new content under its id (Drive keeps the old one as a revision).
pub struct Writer {
    d: Arc<GDrive>,
    acct: String,
    /// Path cache key of the target.
    key: String,
    name: String,
    /// Parent folder id.
    parent: String,
    /// The parent's listing corpus.
    corpus: Corpus,
    /// File id to overwrite.
    existing: Option<String>,
    buf: Vec<u8>,
    /// Resumable session URL.
    session: Option<String>,
    sent: u64,
    cancel: Option<Cancel>,
}

impl Writer {
    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|c| c())
    }

    /// Path cache key of the target's folder (dropped when Drive no longer has it).
    fn parent_key(&self) -> &str {
        self.key.rsplit_once('/').map_or("", |x| x.0)
    }

    /// (method, URL) of the upload with `kind` (`multipart` / `resumable`).
    fn target(&self, kind: &str) -> (&'static str, String) {
        let q = format!(
            "?uploadType={kind}&supportsAllDrives=true&fields={}",
            enc(FIELDS, false)
        );
        match &self.existing {
            Some(id) => (
                "PATCH",
                format!("{}/files/{}{q}", self.d.urls.upload, enc(id, false)),
            ),
            None => ("POST", format!("{}/files{q}", self.d.urls.upload)),
        }
    }

    /// Upload metadata: a new file's name, parent and (multipart) generated id.
    fn meta(&self, id: Option<&str>) -> String {
        match (&self.existing, id) {
            (Some(_), _) => "{}".into(),
            (None, None) => json!({"name": self.name, "parents": [self.parent]}).to_string(),
            (None, Some(id)) => {
                json!({"id": id, "name": self.name, "parents": [self.parent]}).to_string()
            }
        }
    }

    fn start_session(&mut self) -> Result<()> {
        let (m, url) = self.target("resumable");
        let h = [("content-type", "application/json; charset=UTF-8".to_owned())];
        let cancel = || self.cancelled();
        let r = self
            .d
            .s
            .send(&self.acct, m, &url, &h, self.meta(None).as_bytes(), &cancel);
        let r = self.d.gone(self.parent_key(), r)?;
        self.session = Some(
            r.location
                .ok_or_else(|| err(abi::IO, "gdrive: upload session: no session URL"))?,
        );
        Ok(())
    }

    /// Sends `buf[..n]` as the next range of the session; `last` = with the total (commits:
    /// its answer is returned). A 308's `Range` says how much Drive kept: the rest goes again.
    /// After a 5xx / network error Drive is asked what it has (`bytes */total`) first.
    fn put(&mut self, n: usize, last: bool) -> Result<Option<Resp>> {
        let url = self.session.clone().unwrap_or_default();
        let end = self.sent + n as u64;
        let total = match last {
            true => end.to_string(),
            false => "*".into(),
        };
        let (mut fails, mut ask) = (0, false);
        loop {
            let k = match ask {
                true => 0,
                false => (end - self.sent) as usize,
            };
            let range = match k {
                0 => format!("bytes */{total}"),
                _ => format!("bytes {}-{}/{total}", self.sent, end - 1),
            };
            let before = self.sent;
            let res = {
                let cancel = || self.cancelled();
                let h = [("content-range", range)];
                let body = &self.buf[..k];
                (self.d.s).send_opts(&self.acct, "PUT", &url, &h, body, &cancel, false)
            };
            match res {
                Ok(r) if r.status == 308 => {
                    let kept = r.range_end.map_or(0, |e| e + 1);
                    if kept < self.sent || kept > end {
                        return Err(err(abi::IO, "gdrive: upload: Drive lost uploaded data"));
                    }
                    self.buf.drain(..(kept - self.sent) as usize);
                    self.sent = kept;
                    ask = false;
                    if kept == end && !last {
                        return Ok(None);
                    }
                    if kept == before {
                        fails += 1;
                        if fails >= TRIES {
                            return Err(err(abi::IO, "gdrive: upload makes no progress"));
                        }
                    }
                }
                Ok(r) if last && matches!(r.status, 200 | 201) => {
                    self.buf.drain(..(end - self.sent) as usize);
                    self.sent = end;
                    return Ok(Some(r));
                }
                Ok(r) => {
                    return Err(err(
                        abi::IO,
                        format!("gdrive: upload ended early (HTTP {})", r.status),
                    ));
                }
                Err(e) if e.status == abi::IO && fails + 1 < TRIES => {
                    fails += 1;
                    ask = true;
                    let cancel = || self.cancelled();
                    if !self.d.s.wait(Duration::from_secs(1 << fails), &cancel) {
                        return Err(cancelled_err());
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if self.cancelled() {
            return Err(cancelled_err());
        }
        self.buf.extend_from_slice(data);
        if self.session.is_none() && self.buf.len() > SIMPLE_MAX {
            self.start_session()?;
        }
        // the last chunk waits for `finish` (it commits the upload)
        while self.session.is_some() && self.buf.len() > CHUNK {
            self.put(CHUNK, false)?;
        }
        Ok(())
    }

    /// The whole file in one request; a new one under a generated id.
    fn multipart(&self) -> Result<Value> {
        let cancel = || self.cancelled();
        let id = match self.existing {
            Some(_) => None,
            None => Some(self.d.new_id(&self.acct, &cancel)?),
        };
        let b = format!("cmdr-{}", auth::random()?);
        let mut body = format!(
            "--{b}\r\ncontent-type: application/json; charset=UTF-8\r\n\r\n{}\r\n\
             --{b}\r\ncontent-type: application/octet-stream\r\n\r\n",
            self.meta(id.as_deref())
        )
        .into_bytes();
        body.extend_from_slice(&self.buf);
        body.extend_from_slice(format!("\r\n--{b}--\r\n").as_bytes());
        let (m, url) = self.target("multipart");
        let h = [("content-type", format!("multipart/related; boundary={b}"))];
        let r = (self.d.s)
            .send(&self.acct, m, &url, &h, &body, &cancel)
            .and_then(|r| match r.status {
                200 | 201 => Ok(serde_json::from_str(&r.text()).unwrap_or_default()),
                s => Err(err(abi::IO, format!("gdrive: upload ended with HTTP {s}"))),
            });
        match &id {
            Some(id) => self.d.created(&self.acct, id, r, &cancel),
            None => r,
        }
    }

    pub fn finish(mut self) -> Result<()> {
        let r = match self.session {
            None => self.multipart(),
            Some(_) => {
                let r = self
                    .put(self.buf.len(), true)
                    .and_then(|r| r.ok_or_else(|| err(abi::IO, "gdrive: upload not committed")));
                if r.is_ok() {
                    self.session = None; // committed: nothing to cancel on drop
                }
                r.map(|r| serde_json::from_str(&r.text()).unwrap_or_default())
            }
        };
        let v = self.d.gone(self.parent_key(), r)?;
        match node_of(&v, &self.corpus) {
            Some((_, n)) => self.d.keep(self.key.clone(), n),
            None => self.d.forget(&self.key),
        }
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // one attempt, no retries: must not hold the copy thread (Drive expires it anyway)
        if let Some(url) = self.session.take() {
            let headers = (self.d.s)
                .cached(&self.acct)
                .map(|t| ("authorization", format!("Bearer {t}")))
                .into_iter()
                .collect();
            let req = Req {
                method: "DELETE",
                url: &url,
                headers,
                body: &[],
            };
            let _ = self.d.s.http.send(&req);
        }
    }
}

/// A download read from `pos`; a broken stream re-opens at the byte it stopped (`Range`, a
/// fresh token if the old one expired meanwhile), up to [`TRIES`] times in a row without
/// progress.
struct Download {
    s: Arc<Session>,
    acct: String,
    url: String,
    pos: u64,
    body: Option<Box<dyn Read + Send>>,
    cancel: Option<Cancel>,
}

impl Download {
    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|c| c())
    }

    /// (Re-)opens the stream at `pos` (retries and token refresh by [`Session::send`]).
    fn open(&mut self) -> Result<()> {
        let c = || self.cancelled();
        let r = self
            .s
            .send(&self.acct, "GET", &self.url, &range(self.pos), &[], &c)?;
        if !matches!(r.status, 200 | 206) {
            return Err(err(abi::IO, format!("gdrive: download: HTTP {}", r.status)));
        }
        self.body = Some(skip_unranged(r, self.pos)?);
        Ok(())
    }
}

impl Read for Download {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut fails = 0;
        loop {
            if self.cancelled() {
                return Err(io::Error::other("cancelled"));
            }
            let res = match &mut self.body {
                Some(b) => b.read(buf),
                None => match self.open() {
                    Ok(()) => continue,
                    Err(e) => return Err(io::Error::other(e.msg)),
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
                    let c = || self.cancelled();
                    if !self.s.wait(Duration::from_secs(1 << fails), &c) {
                        return Err(io::Error::other("cancelled"));
                    }
                }
            }
        }
    }
}

/// Where a listing's items come from.
enum Src {
    /// Already complete (accounts, account folders).
    Fixed,
    /// `files.list` pages of query `q`.
    /// `q` asked of `corpus`; the folders found list with `under`.
    Files {
        q: String,
        corpus: Corpus,
        under: Corpus,
    },
    /// The shared drives.
    Drives,
}

/// Paging state of a listing (also walked by lookups, which only have a `&GDrive`). Every
/// listed item lands in the path cache.
struct Pages {
    acct: String,
    /// Path cache key of the listed folder.
    key: String,
    src: Src,
    /// Next page token; `None` after the last page (once `started`).
    page: Option<String>,
    started: bool,
    /// Shown names so far (later duplicates get [`dup_name`]).
    seen: HashSet<String>,
}

impl Pages {
    fn new(acct: &str, key: &str, src: Src) -> Self {
        Self {
            acct: acct.to_owned(),
            key: key.to_owned(),
            src,
            page: None,
            started: false,
            seen: HashSet::new(),
        }
    }

    /// The next non-empty page (empty = done).
    fn next(&mut self, d: &GDrive, cancelled: &dyn Fn() -> bool) -> Result<Vec<Item>> {
        loop {
            let base = match &self.src {
                _ if self.started && self.page.is_none() => return Ok(Vec::new()),
                Src::Fixed => return Ok(Vec::new()),
                Src::Files { q, corpus, .. } => d.files_url(q, corpus, 1000),
                Src::Drives => d.drives_url(),
            };
            if cancelled() {
                return Err(cancelled_err());
            }
            let url = match &self.page {
                Some(t) => format!("{base}&pageToken={}", enc(t, false)),
                None => base,
            };
            let v = d.s.json(&self.acct, "GET", &url, None, cancelled)?;
            self.started = true;
            self.page = v["nextPageToken"].as_str().map(str::to_owned);
            let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
            let entries: Vec<(String, Node)> = match &self.src {
                Src::Files { under, .. } => list("files")
                    .iter()
                    .filter_map(|f| node_of(f, under))
                    .collect(),
                _ => list("drives")
                    .iter()
                    .filter_map(|v| {
                        let id = v["id"].as_str()?;
                        Some((
                            v["name"].as_str()?.to_owned(),
                            Node::folder(id, Corpus::Drive(id.to_owned())),
                        ))
                    })
                    .collect(),
            };
            let mut items = Vec::with_capacity(entries.len());
            for (name, n) in entries {
                let base = shown(&name, &n);
                let s = match clean(&name) == name && self.seen.insert(base.clone()) {
                    true => base,
                    false => {
                        // remembered too: a later item literally named so gets its id
                        let s = dup_name(&base, &n.id);
                        self.seen.insert(s.clone());
                        s
                    }
                };
                d.keep(format!("{}/{s}", self.key), n.clone());
                items.push(n.item(s));
            }
            // an empty page with a next token is not the end
            if !items.is_empty() {
                return Ok(items);
            }
        }
    }
}

pub struct Lister {
    d: Arc<GDrive>,
    pages: Pages,
    items: Vec<Item>,
    sign_in: bool,
    pub icon: u32,
}

impl Lister {
    fn new(d: &Arc<GDrive>, acct: &str, key: &str, src: Src) -> Self {
        Self {
            d: d.clone(),
            pages: Pages::new(acct, key, src),
            items: Vec::new(),
            sign_in: false,
            icon: 0,
        }
    }

    /// Up to `cap` items: one Drive page per call.
    pub fn next_batch(&mut self, cap: usize, cancelled: &dyn Fn() -> bool) -> Result<Vec<Item>> {
        if std::mem::take(&mut self.sign_in) {
            // Entering <Sign in> signs in; the folder stays empty (go back to see the account).
            self.d.sign_in(cancelled)?;
        }
        if self.items.is_empty() {
            self.items = self.pages.next(&self.d, cancelled)?;
        }
        let n = cap.min(self.items.len());
        Ok(self.items.drain(..n).collect())
    }
}

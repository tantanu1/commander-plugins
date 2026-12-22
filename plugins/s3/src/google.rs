//! Google account sign-in for `gs://` connections with `auth = gcloud` (no HMAC key): the XML
//! API takes `Authorization: Bearer <OAuth2 access token>` instead of SigV4. Token source, in
//! order: `gcloud auth print-access-token [--account=<a>]` (the account of `gcloud auth
//! login`); without gcloud, Application Default Credentials of type `authorized_user`
//! (`gcloud auth application-default login`) refreshed at Google's token endpoint. A token is
//! cached in memory (zeroized) until 5 min before it expires; it never goes to disk, logs or
//! error text. Bucket listing also needs a project id (`x-goog-project-id`).
use crate::client::Error;
use crate::config::json_str;
use commander_plugin_abi::{self as abi, auth::Expired};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Google's OAuth2 token endpoint (ADC refresh).
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// gcloud prints no expiry; its tokens last about an hour.
const GCLOUD_LIFE: Duration = Duration::from_secs(50 * 60);
/// A token is renewed this long before it expires.
const MARGIN: Duration = Duration::from_secs(5 * 60);
/// gcloud / the token endpoint get this long.
const TIMEOUT: Duration = Duration::from_secs(30);
/// A failed sign-in is answered from memory this long (parallel transfers waiting on the
/// token never run gcloud one after the other).
const FAILED_FOR: Duration = Duration::from_secs(10);

pub const NO_SDK: &str = "Google Cloud SDK not found: install it and run `gcloud auth login`";
const INSTALL: &str = "Install the Google Cloud SDK: https://cloud.google.com/sdk/docs/install";

/// Why gcloud gave no output.
#[derive(Debug)]
pub enum Run {
    NotFound,
    /// Its stderr (or why it could not run / timed out).
    Failed(String),
}

/// Runs gcloud with these arguments: its stdout.
pub type Gcloud = dyn Fn(&[&str]) -> Result<String, Run> + Send + Sync;

struct Token {
    value: Zeroizing<String>,
    until: Instant,
}

/// The token cache.
#[derive(Default)]
enum Slot {
    #[default]
    Empty,
    Ok(Token),
    /// The last fetch failed at this time.
    Failed(Instant, Error),
}

pub struct Google {
    /// Connection name (error text).
    connection: String,
    account: Option<String>,
    /// Set in the connection; else found once (gcloud config / ADC quota project).
    project: Option<String>,
    /// A project found once (a miss is looked for again next time).
    found_project: Mutex<Option<String>>,
    gcloud: Box<Gcloud>,
    /// The ADC file (`None`: no home / config dir).
    adc: Option<PathBuf>,
    token_url: String,
    cache: Mutex<Slot>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An account / project value safe as one argv item and header value.
fn plain(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "@._+-:".contains(c))
        && !s.starts_with('-')
}

impl Google {
    /// Connection `connection` (`account`, `project`: its optional keys), real gcloud / ADC.
    pub fn new(
        connection: &str,
        account: Option<String>,
        project: Option<String>,
    ) -> Result<Self, Error> {
        for (what, v) in [("account", &account), ("project", &project)] {
            if let Some(v) = v.as_deref().filter(|v| !plain(v)) {
                return Err(Error::new(
                    abi::INVALID,
                    format!("gs: connection {connection}: bad {what} {v:?}"),
                ));
            }
        }
        Ok(Self {
            connection: connection.to_owned(),
            account,
            project,
            found_project: Mutex::default(),
            gcloud: Box::new(run_gcloud),
            adc: adc_file(&|k| std::env::var_os(k).filter(|v| !v.is_empty())),
            token_url: TOKEN_URL.to_owned(),
            cache: Mutex::default(),
        })
    }

    /// Test double: this gcloud, ADC file and token endpoint.
    #[cfg(test)]
    pub fn fake(
        gcloud: impl Fn(&[&str]) -> Result<String, Run> + Send + Sync + 'static,
        adc: Option<PathBuf>,
        token_url: &str,
    ) -> Self {
        Self {
            gcloud: Box::new(gcloud),
            adc,
            token_url: token_url.to_owned(),
            ..Self::new("g", None, None).unwrap()
        }
    }

    #[cfg(test)]
    pub fn set_project(&mut self, p: Option<&str>) {
        self.project = p.map(str::to_owned);
    }

    /// An access token valid for 5 more minutes (cached; one fetch at a time). A failure is
    /// returned again for [`FAILED_FOR`] without running gcloud.
    pub fn token(&self) -> Result<Zeroizing<String>, Error> {
        let mut c = lock(&self.cache);
        match &*c {
            Slot::Ok(t) if Instant::now() + MARGIN < t.until => return Ok(t.value.clone()),
            Slot::Failed(at, e) if at.elapsed() < FAILED_FOR => return Err(e.clone()),
            _ => {}
        }
        *c = Slot::Empty;
        match self.fetch() {
            Ok(t) => {
                let v = t.value.clone();
                *c = Slot::Ok(t);
                Ok(v)
            }
            Err(e) => {
                *c = Slot::Failed(Instant::now(), e.clone());
                Err(e)
            }
        }
    }

    /// The server refused `used` (401): forget it, unless another request already renewed it.
    pub fn invalidate(&self, used: &str) {
        let mut c = lock(&self.cache);
        if matches!(&*c, Slot::Ok(t) if t.value.as_str() == used) {
            *c = Slot::Empty;
        }
    }

    /// Project id for bucket listing: the connection's, else gcloud's default project, else
    /// the ADC quota project.
    pub fn project(&self) -> Result<String, Error> {
        if let Some(p) = &self.project {
            return Ok(p.clone());
        }
        let mut found = lock(&self.found_project);
        if found.is_none() {
            let gc = (self.gcloud)(&["config", "get-value", "project"]).ok();
            let gc = gc.and_then(|o| Some(o.lines().next()?.trim().to_owned()));
            *found = gc
                .filter(|p| plain(p) && p != "(unset)")
                .or_else(|| self.adc().and_then(|j| json_str(&j, "quota_project_id")))
                .filter(|p| plain(p));
        }
        found.clone().ok_or_else(|| {
            Error::new(
                abi::INVALID,
                format!(
                    "gs: connection {c}: set a project id in the connection (needed to list \
                     buckets) or open gs://{c}/<bucket> directly",
                    c = self.connection
                ),
            )
        })
    }

    fn fetch(&self) -> Result<Token, Error> {
        let mut args = vec!["auth", "print-access-token"];
        let acc = self.account.as_ref().map(|a| format!("--account={a}"));
        args.extend(acc.as_deref());
        match (self.gcloud)(&args) {
            Ok(out) => {
                let out = Zeroizing::new(out);
                let tok = out.lines().map(str::trim).find(|l| !l.is_empty());
                match tok.filter(|t| t.chars().all(|c| c.is_ascii_graphic())) {
                    // gcloud may hand back its cached token with only a few minutes left:
                    // the server's 401 then renews it (Client::send).
                    Some(t) => Ok(Token {
                        value: Zeroizing::new(t.to_owned()),
                        until: Instant::now() + GCLOUD_LIFE,
                    }),
                    None => Err(self.expired("gcloud printed no access token")),
                }
            }
            Err(Run::Failed(why)) => Err(self.expired(&why)),
            Err(Run::NotFound) => match self.adc() {
                Some(j) => self.refresh_adc(&j),
                None => Err(self.missing_sdk()),
            },
        }
    }

    /// The ADC file's text (it holds a refresh token).
    fn adc(&self) -> Option<Zeroizing<String>> {
        Some(Zeroizing::new(
            std::fs::read_to_string(self.adc.as_ref()?).ok()?,
        ))
    }

    /// An `authorized_user` ADC file's refresh token -> access token.
    fn refresh_adc(&self, j: &str) -> Result<Token, Error> {
        if json_str(j, "type").as_deref() != Some("authorized_user") {
            return Err(self.expired(
                "application default credentials are not a user login (service account keys \
                 are not supported)",
            ));
        }
        let field = |k| json_str(j, k).map(Zeroizing::new);
        let (Some(id), Some(secret), Some(refresh)) = (
            field("client_id"),
            field("client_secret"),
            field("refresh_token"),
        ) else {
            return Err(self.expired("application default credentials file is incomplete"));
        };
        let mut body = Zeroizing::new(String::from("grant_type=refresh_token"));
        for (k, v) in [
            ("client_id", &id),
            ("client_secret", &secret),
            ("refresh_token", &refresh),
        ] {
            body.push('&');
            body.push_str(k);
            body.push('=');
            body.push_str(&crate::sign::uri_encode(v, true));
        }
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(TIMEOUT))
            .build()
            .new_agent();
        let resp = agent
            .post(&self.token_url)
            .content_type("application/x-www-form-urlencoded")
            .send(body.as_bytes());
        let mut resp = resp.map_err(|e| {
            Error::new(
                abi::IO,
                format!("gs: connection {}: Google sign-in: {e}", self.connection),
            )
        })?;
        let ok = resp.status().is_success();
        let text = Zeroizing::new(resp.body_mut().read_to_string().unwrap_or_default());
        match (ok, json_str(&text, "access_token")) {
            (true, Some(t)) => {
                let secs = json_num(&text, "expires_in").unwrap_or(GCLOUD_LIFE.as_secs());
                Ok(Token {
                    value: Zeroizing::new(t),
                    until: Instant::now() + Duration::from_secs(secs),
                })
            }
            _ => {
                let why = [
                    json_str(&text, "error"),
                    json_str(&text, "error_description"),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(": ");
                Err(self.expired(&format!(
                    "application default credentials refused ({}){}",
                    resp.status().as_u16(),
                    match why.is_empty() {
                        true => String::new(),
                        false => format!(": {why}"),
                    }
                )))
            }
        }
    }

    fn missing_sdk(&self) -> Error {
        let x = Expired {
            msg: format!("gs: connection {}: {NO_SDK}.", self.connection),
            login: Vec::new(),
            install: Some(INSTALL.to_owned()),
            edit: None,
        };
        Error::new(abi::AUTH_EXPIRED, x.detail())
    }

    /// AUTH_EXPIRED: sign in with gcloud, then Retry. `why`: gcloud's first stderr line or what
    /// failed (never a token).
    pub fn expired(&self, why: &str) -> Error {
        let first = why
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("");
        // "ERROR: (gcloud.auth.print-access-token) There was a problem ..." -> the problem.
        let first = first.strip_prefix("ERROR:").map_or(first, str::trim_start);
        let first = match first.strip_prefix("(gcloud.") {
            Some(rest) => rest.split_once(')').map_or(first, |(_, r)| r.trim_start()),
            None => first,
        };
        let why = match first {
            "" => String::new(),
            w => format!(" ({w})"),
        };
        let account = self
            .account
            .as_ref()
            .map_or(String::new(), |a| format!(" --account={a}"));
        let x = Expired {
            msg: format!(
                "gs: connection {}: Google sign-in needed: run `gcloud auth login{account}` in a \
                 terminal, then Retry.{why}",
                self.connection
            ),
            login: Vec::new(),
            install: Some(INSTALL.to_owned()),
            edit: None,
        };
        Error::new(abi::AUTH_EXPIRED, x.detail())
    }
}

/// Unsigned number value of `"key": 123` in a flat JSON object.
fn json_num(text: &str, key: &str) -> Option<u64> {
    let at = text.find(&format!("\"{key}\""))? + key.len() + 2;
    let rest = text[at..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

/// The ADC file: `GOOGLE_APPLICATION_CREDENTIALS`, else `application_default_credentials.json`
/// in gcloud's config dir (`CLOUDSDK_CONFIG`; `%APPDATA%\gcloud` on Windows, else
/// `~/.config/gcloud`).
fn adc_file(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    if let Some(f) = env("GOOGLE_APPLICATION_CREDENTIALS") {
        return Some(f.into());
    }
    let dir = match env("CLOUDSDK_CONFIG") {
        Some(d) => PathBuf::from(d),
        None if cfg!(windows) => PathBuf::from(env("APPDATA")?).join("gcloud"),
        None => PathBuf::from(env("HOME")?).join(".config").join("gcloud"),
    };
    Some(dir.join("application_default_credentials.json"))
}

/// Folders searched for gcloud: PATH, then the SDK's usual install places. Absolute ones only:
/// an empty or relative PATH entry would find a gcloud planted in the current folder.
fn search_dirs(env: &dyn Fn(&str) -> Option<std::ffi::OsString>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = env("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    let sdk = |base: PathBuf| base.join("google-cloud-sdk").join("bin");
    if cfg!(windows) {
        for var in ["LOCALAPPDATA", "ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(b) = env(var) {
                v.push(sdk(PathBuf::from(b).join("Google").join("Cloud SDK")));
            }
        }
    } else {
        for d in [
            "/opt/homebrew/bin",
            "/usr/local/bin",
            "/opt/homebrew/share/google-cloud-sdk/bin",
            "/usr/local/share/google-cloud-sdk/bin",
            "/snap/bin",
            "/usr/lib/google-cloud-sdk/bin",
            "/usr/bin",
        ] {
            v.push(d.into());
        }
        if let Some(h) = env("HOME") {
            v.push(sdk(h.into()));
        }
    }
    v.retain(|d| d.is_absolute());
    v
}

/// gcloud in `dirs` (Windows: `gcloud.cmd`, the SDK's launcher).
fn find_gcloud(dirs: &[PathBuf]) -> Option<PathBuf> {
    let names: &[&str] = match cfg!(windows) {
        true => &["gcloud.cmd", "gcloud.exe", "gcloud.bat"],
        false => &["gcloud"],
    };
    dirs.iter()
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .find(|p| is_file(p))
}

fn is_file(p: &Path) -> bool {
    p.metadata().is_ok_and(|m| m.is_file())
}

/// The real gcloud: no shell, no console window, no prompts, killed after 30 s.
fn run_gcloud(args: &[&str]) -> Result<String, Run> {
    let dirs = search_dirs(&|k| std::env::var_os(k).filter(|v| !v.is_empty()));
    let prog = find_gcloud(&dirs).ok_or(Run::NotFound)?;
    let mut cmd = std::process::Command::new(&prog);
    cmd.args(args).env("CLOUDSDK_CORE_DISABLE_PROMPTS", "1");
    // Started from Finder / a desktop menu, PATH lacks Homebrew: the gcloud script needs its
    // own folder and a python on PATH.
    #[cfg(unix)]
    {
        let mut path: Vec<PathBuf> = prog.parent().map(Path::to_path_buf).into_iter().collect();
        path.extend(["/opt/homebrew/bin", "/usr/local/bin", "/snap/bin"].map(PathBuf::from));
        path.extend(
            std::env::var_os("PATH").map_or_else(Vec::new, |p| std::env::split_paths(&p).collect()),
        );
        if let Ok(p) = std::env::join_paths(path) {
            cmd.env("PATH", p);
        }
    }
    crate::config::run(cmd, TIMEOUT).map_err(Run::Failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    fn gcloud_counting(
        out: &'static str,
    ) -> (
        impl Fn(&[&str]) -> Result<String, Run> + Send + Sync + 'static,
        Arc<AtomicUsize>,
    ) {
        let n = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&n);
        let f = move |args: &[&str]| {
            assert_eq!(args[..2], ["auth", "print-access-token"]);
            let i = seen.fetch_add(1, SeqCst);
            Ok(format!("{out}{i}\n"))
        };
        (f, n)
    }

    #[test]
    fn token_is_cached_renewed_before_expiry_and_invalidated_once() {
        let (f, n) = gcloud_counting("ya29.tok");
        let g = Google::fake(f, None, TOKEN_URL);
        assert_eq!(g.token().unwrap().as_str(), "ya29.tok0");
        assert_eq!(g.token().unwrap().as_str(), "ya29.tok0", "cached");
        assert_eq!(n.load(SeqCst), 1);
        // Another request already renewed it: a stale 401 does not drop the new one.
        g.invalidate("ya29.other");
        assert_eq!(g.token().unwrap().as_str(), "ya29.tok0");
        g.invalidate("ya29.tok0");
        assert_eq!(g.token().unwrap().as_str(), "ya29.tok1");
        // 5 min before expiry it is renewed.
        if let Slot::Ok(t) = &mut *lock(&g.cache) {
            t.until = Instant::now() + Duration::from_secs(299);
        }
        assert_eq!(g.token().unwrap().as_str(), "ya29.tok2");
        assert_eq!(n.load(SeqCst), 3);
    }

    /// Parallel transfers waiting on a failing gcloud: it runs once, all get its error; after
    /// [`FAILED_FOR`] it runs again.
    #[test]
    fn a_failed_sign_in_is_not_retried_by_every_waiting_request() {
        let n = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&n);
        let g = Arc::new(Google::fake(
            move |_: &[&str]| {
                calls.fetch_add(1, SeqCst);
                std::thread::sleep(Duration::from_millis(100));
                Err(Run::Failed(
                    "ERROR: (gcloud.auth.print-access-token) no login".into(),
                ))
            },
            None,
            TOKEN_URL,
        ));
        let errs: Vec<_> = (0..8)
            .map(|_| {
                let g = Arc::clone(&g);
                std::thread::spawn(move || g.token().unwrap_err())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        assert_eq!(n.load(SeqCst), 1);
        assert!(
            errs.iter()
                .all(|e| e.status == abi::AUTH_EXPIRED && e.msg.contains("no login"))
        );
        if let Slot::Failed(at, _) = &mut *lock(&g.cache) {
            *at -= FAILED_FOR;
        }
        g.token().unwrap_err();
        assert_eq!(n.load(SeqCst), 2, "tried again later");
    }

    #[test]
    fn account_goes_to_gcloud() {
        let mut g = Google::fake(
            |a: &[&str]| {
                assert_eq!(
                    a,
                    ["auth", "print-access-token", "--account=user@example.com"]
                );
                Ok("t\n".into())
            },
            None,
            TOKEN_URL,
        );
        g.account = Some("user@example.com".into());
        assert_eq!(g.token().unwrap().as_str(), "t");
        assert!(Google::new("c", Some("a b".into()), None).is_err());
        let e = Google::new("c", Some("-x".into()), None).err().unwrap();
        assert_eq!(e.msg, "gs: connection c: bad account \"-x\"");
        assert!(Google::new("c", None, Some("p\r\nx: y".into())).is_err());
        assert!(Google::new("c", Some("a@b.c".into()), Some("example.com:p-1".into())).is_ok());
    }

    #[test]
    fn gcloud_errors_are_surfaced() {
        let g = Google::fake(
            |_: &[&str]| {
                Err(Run::Failed(
                    "\nERROR: (gcloud.auth.print-access-token) Reauthentication failed. cannot \
                     prompt during non-interactive execution.\nPlease run:\n  $ gcloud auth login"
                        .into(),
                ))
            },
            None,
            TOKEN_URL,
        );
        let e = g.token().unwrap_err();
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        let x = Expired::parse(&e.msg);
        assert!(
            x.msg.contains("run `gcloud auth login`")
                && x.msg.ends_with(
                    "(Reauthentication failed. cannot prompt during non-interactive execution.)"
                ),
            "{}",
            x.msg
        );
        assert!(x.login.is_empty() && x.install.is_some());
        // Missing gcloud and no ADC file.
        let g = Google::fake(|_: &[&str]| Err(Run::NotFound), None, TOKEN_URL);
        let x = Expired::parse(&g.token().unwrap_err().msg);
        assert_eq!(x.msg, format!("gs: connection g: {NO_SDK}."));
        // Empty output.
        let g = Google::fake(|_: &[&str]| Ok("\n".into()), None, TOKEN_URL);
        assert_eq!(g.token().unwrap_err().status, abi::AUTH_EXPIRED);
    }

    #[test]
    fn project_from_connection_gcloud_or_adc() {
        let mut g = Google::fake(|_: &[&str]| Ok("from-gcloud\n".into()), None, TOKEN_URL);
        assert_eq!(g.project().unwrap(), "from-gcloud");
        g.set_project(Some("mine"));
        assert_eq!(g.project().unwrap(), "mine");
        let n = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&n);
        let g = Google::fake(
            move |_: &[&str]| match calls.fetch_add(1, SeqCst) {
                0 => Ok("(unset)\n".into()),
                _ => Ok("set-later\n".into()),
            },
            None,
            TOKEN_URL,
        );
        let e = g.project().unwrap_err();
        assert!(e.msg.contains("set a project id"), "{}", e.msg);
        assert_eq!(
            g.project().unwrap(),
            "set-later",
            "a miss is not remembered"
        );
        assert_eq!(g.project().unwrap(), "set-later");
        assert_eq!(n.load(SeqCst), 2, "a found one is");
        let t = tempfile();
        std::fs::write(
            &t,
            r#"{"type": "authorized_user", "quota_project_id": "q-1"}"#,
        )
        .unwrap();
        let g = Google::fake(|_: &[&str]| Err(Run::NotFound), Some(t.clone()), TOKEN_URL);
        assert_eq!(g.project().unwrap(), "q-1");
        let _ = std::fs::remove_file(t);
    }

    fn tempfile() -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        std::env::temp_dir().join(format!(
            "commander-gauth-{}-{}.json",
            std::process::id(),
            N.fetch_add(1, SeqCst)
        ))
    }

    /// Fake token endpoint: answers each POST with `reply`; the request bodies seen.
    fn token_server(reply: (u16, &'static str)) -> (String, Arc<Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", l.local_addr().unwrap());
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&bodies);
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(&s);
                let (mut len, mut line) = (0usize, String::new());
                while r.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut body = vec![0; len];
                let _ = r.read_exact(&mut body);
                lock(&seen).push(String::from_utf8_lossy(&body).into_owned());
                let (code, text) = reply;
                let _ = write!(
                    &s,
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                    text.len()
                );
            }
        });
        (url, bodies)
    }

    const ADC: &str = r#"{"client_id": "cid.apps", "client_secret": "CSECRET", "quota_project_id": "q",
        "refresh_token": "1//r+t", "type": "authorized_user"}"#;

    #[test]
    fn adc_refresh_without_gcloud() {
        let (url, bodies) = token_server((
            200,
            r#"{"access_token": "ya29.adc", "expires_in": 3599, "token_type": "Bearer"}"#,
        ));
        let f = tempfile();
        std::fs::write(&f, ADC).unwrap();
        let g = Google::fake(|_: &[&str]| Err(Run::NotFound), Some(f.clone()), &url);
        assert_eq!(g.token().unwrap().as_str(), "ya29.adc");
        assert_eq!(g.token().unwrap().as_str(), "ya29.adc");
        assert_eq!(
            *lock(&bodies),
            [
                "grant_type=refresh_token&client_id=cid.apps&client_secret=CSECRET&\
              refresh_token=1%2F%2Fr%2Bt"
            ],
            "one exchange, form-encoded"
        );
        let Slot::Ok(t) = &*lock(&g.cache) else {
            panic!("cached")
        };
        let left = t.until - Instant::now();
        assert!(left > Duration::from_secs(3500), "{left:?}");

        // Refused: the endpoint's error, never a secret.
        let (url, _) = token_server((
            400,
            r#"{"error": "invalid_grant", "error_description": "Bad Request"}"#,
        ));
        let g = Google::fake(|_: &[&str]| Err(Run::NotFound), Some(f.clone()), &url);
        let e = g.token().unwrap_err();
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        assert!(e.msg.contains("invalid_grant: Bad Request"), "{}", e.msg);
        for secret in ["CSECRET", "1//r+t", "ya29"] {
            assert!(!e.msg.contains(secret), "{secret} in {}", e.msg);
        }
        // A service account key is not a user login.
        std::fs::write(&f, r#"{"type": "service_account", "private_key": "k"}"#).unwrap();
        let g = Google::fake(|_: &[&str]| Err(Run::NotFound), Some(f.clone()), &url);
        assert!(g.token().unwrap_err().msg.contains("not supported"));
        let _ = std::fs::remove_file(f);
    }

    #[test]
    fn adc_and_gcloud_locations() {
        use std::ffi::OsString;
        let env = |vars: &'static [(&str, &str)]| {
            move |k: &str| {
                (vars.iter())
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let name = "application_default_credentials.json";
        assert_eq!(
            adc_file(&env(&[("CLOUDSDK_CONFIG", "cfg"), ("HOME", "h")])),
            Some(Path::new("cfg").join(name))
        );
        assert_eq!(
            adc_file(&env(&[("GOOGLE_APPLICATION_CREDENTIALS", "f.json")])),
            Some("f.json".into())
        );
        let home = match cfg!(windows) {
            true => adc_file(&env(&[("APPDATA", "ad")])),
            false => adc_file(&env(&[("HOME", "h")])),
        };
        let dir = match cfg!(windows) {
            true => Path::new("ad").join("gcloud"),
            false => Path::new("h").join(".config").join("gcloud"),
        };
        assert_eq!(home, Some(dir.join(name)));
        assert_eq!(adc_file(&env(&[])), None);

        // gcloud found in a later folder; nothing in an empty PATH.
        let base = std::env::temp_dir().join(format!("commander-gcloud-{}", std::process::id()));
        let (a, b) = (base.join("a"), base.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let exe = b.join(if cfg!(windows) {
            "gcloud.cmd"
        } else {
            "gcloud"
        });
        std::fs::write(&exe, "").unwrap();
        assert_eq!(find_gcloud(&[a.clone(), b.clone()]), Some(exe));
        assert_eq!(find_gcloud(&[a]), None);
        // Empty / relative PATH entries never count (a planted gcloud in the current folder).
        let abs = std::env::temp_dir();
        let path = std::env::join_paths([PathBuf::new(), "rel".into(), abs.clone()]).unwrap();
        let path = path.into_string().unwrap();
        let path: &'static str = Box::leak(path.into_boxed_str());
        let only = search_dirs(&|k| (k == "PATH").then(|| OsString::from(path)));
        assert!(only.iter().all(|d| d.is_absolute()), "{only:?}");
        assert_eq!(only.first(), Some(&abs));
        let dirs = search_dirs(&env(&[("HOME", "/h"), ("LOCALAPPDATA", "C:\\l")]));
        let sdk = match cfg!(windows) {
            true => Path::new("C:\\l").join("Google").join("Cloud SDK"),
            false => PathBuf::from("/h"),
        };
        assert!(
            dirs.contains(&sdk.join("google-cloud-sdk").join("bin")),
            "{dirs:?}"
        );
        let _ = std::fs::remove_dir_all(base);
        assert_eq!(
            json_num(r#"{"expires_in" : 3599,"#, "expires_in"),
            Some(3599)
        );
        assert_eq!(json_num(r#"{"expires_in": "x"}"#, "expires_in"), None);
    }
}

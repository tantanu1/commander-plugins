//! Google sign-in: OAuth 2.0 installed-app flow, auth code + PKCE with a loopback redirect
//! (`http://127.0.0.1:<port>`), `access_type=offline` + `prompt=consent` so a refresh token
//! always comes back. Google desktop clients need the client id AND secret (the user's own,
//! from `gdrive.toml`). Refresh tokens kept per account in `gdrive.tokens.toml` (owner-only
//! file next to Commander's config.toml). Tokens never reach error text.
use crate::http::{Req, Transport, form};
use commander_plugin_abi::{self as abi, glue::Error, glue::Result};
use data_encoding::BASE64URL_NOPAD;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SCOPE: &str = "https://www.googleapis.com/auth/drive";
pub const AUTHORIZE: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const TOKEN: &str = "https://oauth2.googleapis.com/token";
/// How long the browser sign-in may take.
const LOGIN_WAIT: Duration = Duration::from_secs(300);

/// `gdrive.toml` (plugin.toml `[settings]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub client_id: String,
    pub client_secret: String,
}

impl Settings {
    pub fn parse(text: &str) -> Self {
        let tab = text.parse::<toml::Table>().unwrap_or_default();
        let get = |k: &str| {
            tab.get(k)
                .and_then(toml::Value::as_str)
                .map(str::trim)
                .unwrap_or_default()
                .to_owned()
        };
        Self {
            client_id: get("client_id"),
            client_secret: get("client_secret"),
        }
    }

    /// The current `gdrive.toml` (missing = defaults).
    pub fn load() -> Self {
        abi::url::config_file("COMMANDER_GDRIVE_CONFIG", "gdrive.toml")
            .and_then(|p| abi::url::read_optional(&p).ok().flatten())
            .map_or_else(|| Self::parse(""), |t| Self::parse(&t))
    }

    /// (client id, client secret), both set.
    fn client(&self) -> Result<(&str, &str)> {
        match (self.client_id.as_str(), self.client_secret.as_str()) {
            ("", _) | (_, "") => Err(Error::new(
                abi::INVALID,
                "gdrive: no Google OAuth client yet: set its client ID and secret in Options > \
                 Plugins > gdrive > Settings (see the plugin README)",
            )),
            c => Ok(c),
        }
    }
}

/// Default token file: `$COMMANDER_GDRIVE_TOKENS`, else next to config.toml.
pub fn token_file() -> Option<PathBuf> {
    abi::url::config_file("COMMANDER_GDRIVE_TOKENS", "gdrive.tokens.toml")
}

/// account -> refresh token.
pub type Accounts = BTreeMap<String, String>;

pub fn load_accounts(p: &Path) -> Result<Accounts> {
    let text = abi::url::read_optional(p).map_err(|e| Error::new(abi::IO, e))?;
    let tab = text
        .unwrap_or_default()
        .parse::<toml::Table>()
        .map_err(|_| Error::new(abi::IO, format!("{}: not TOML", p.display())))?;
    let accts = tab.get("accounts").and_then(toml::Value::as_table);
    Ok(accts
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.get("refresh_token")?.as_str()?.to_owned())))
        .collect())
}

/// Serializes read-modify-write of the token file across all mounts of this process.
static FILE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `f` applied to the accounts in `p`, saved, under [`FILE`]. Returns `f`'s value.
pub fn update_accounts<T>(p: &Path, f: impl FnOnce(&mut Accounts) -> T) -> Result<T> {
    let _g = FILE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut a = load_accounts(p)?;
    let out = f(&mut a);
    save_accounts(p, &a)?;
    Ok(out)
}

/// Whole file replaced (unique temp + rename), owner-only on unix.
pub fn save_accounts(p: &Path, a: &Accounts) -> Result<()> {
    let mut accts = toml::Table::new();
    for (k, v) in a {
        let mut t = toml::Table::new();
        t.insert("refresh_token".into(), v.clone().into());
        accts.insert(k.clone(), t.into());
    }
    let mut top = toml::Table::new();
    top.insert("accounts".into(), accts.into());
    let text = format!(
        "# Google Drive sign-ins of the Commander gdrive plugin. Secret: never share this file.\n{top}"
    );
    let io = |e: io::Error| Error::new(abi::IO, format!("{}: {e}", p.display()));
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(io)?;
    }
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = p.with_extension(format!("toml.{}-{n}.tmp", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&tmp, p))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            io(e)
        })
}

/// A token endpoint answer.
pub struct Tokens {
    pub access: String,
    /// Google sends one on sign-in (`access_type=offline`), not on a refresh.
    pub refresh: Option<String>,
    pub expires: Instant,
}

/// Redacted: the tokens never reach a log or a panic message.
impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens").finish_non_exhaustive()
    }
}

fn parse_tokens(status: u16, text: &str) -> Result<Tokens> {
    let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_owned);
    match (status, s("access_token")) {
        (200, Some(access)) => Ok(Tokens {
            access,
            refresh: s("refresh_token"),
            expires: Instant::now() + Duration::from_secs(v["expires_in"].as_u64().unwrap_or(3600)),
        }),
        _ => {
            let code = s("error").unwrap_or_else(|| format!("HTTP {status}"));
            let why = s("error_description").unwrap_or_default();
            let why = why.lines().next().unwrap_or("");
            let st = match code.as_str() {
                "invalid_grant" => abi::AUTH_EXPIRED,
                _ => abi::AUTH,
            };
            Err(Error::new(
                st,
                format!("gdrive: sign-in refused: {code}: {why}")
                    .trim_end_matches([' ', ':'])
                    .to_owned(),
            ))
        }
    }
}

/// A new access token from a refresh token.
pub fn refresh(http: &dyn Transport, set: &Settings, token_url: &str, rt: &str) -> Result<Tokens> {
    let (id, secret) = set.client()?;
    let body = form(&[
        ("client_id", id),
        ("client_secret", secret),
        ("grant_type", "refresh_token"),
        ("refresh_token", rt),
    ]);
    token_post(http, token_url, &body)
}

fn token_post(http: &dyn Transport, url: &str, body: &str) -> Result<Tokens> {
    let r = http
        .send(&Req {
            method: "POST",
            url,
            headers: vec![("content-type", "application/x-www-form-urlencoded".into())],
            body: body.as_bytes(),
        })
        .map_err(|e| Error::new(abi::IO, format!("gdrive: sign-in server: {e}")))?;
    let status = r.status;
    parse_tokens(status, &r.text())
}

/// 32 random bytes, base64url.
pub fn random() -> Result<String> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| Error::new(abi::INTERNAL, "gdrive: no random numbers"))?;
    Ok(BASE64URL_NOPAD.encode(&b))
}

/// The sign-in endpoints (Google's, or a fake in tests).
pub struct Endpoints<'a> {
    pub authorize: &'a str,
    pub token: &'a str,
}

/// Browser sign-in: opens the consent page via `open`, waits on a 127.0.0.1 port for the
/// redirect, swaps the code for tokens (with a refresh token, else AUTH).
pub fn login(
    http: &dyn Transport,
    set: &Settings,
    ep: &Endpoints,
    open: &dyn Fn(&str) -> io::Result<()>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Tokens> {
    let (id, secret) = set.client()?;
    let io = |e: io::Error| Error::new(abi::IO, format!("gdrive: sign-in: {e}"));
    let l = TcpListener::bind("127.0.0.1:0").map_err(io)?;
    l.set_nonblocking(true).map_err(io)?;
    let redirect = format!("http://127.0.0.1:{}", l.local_addr().map_err(io)?.port());
    let (verifier, state) = (random()?, random()?);
    let challenge = BASE64URL_NOPAD
        .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
    let url = format!(
        "{}?{}",
        ep.authorize,
        form(&[
            ("client_id", id),
            ("response_type", "code"),
            ("redirect_uri", &redirect),
            ("scope", SCOPE),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", &state),
            ("access_type", "offline"),
            ("prompt", "consent select_account"),
        ])
    );
    open(&url).map_err(|e| Error::new(abi::IO, format!("gdrive: can't open a browser: {e}")))?;
    let end = Instant::now() + LOGIN_WAIT;
    let code = loop {
        if cancelled() {
            return Err(Error::new(abi::CANCELLED, "gdrive: sign-in cancelled"));
        }
        if Instant::now() > end {
            return Err(Error::new(abi::AUTH, "gdrive: sign-in timed out"));
        }
        match l.accept() {
            Ok((s, _)) => match redirect_code(s, &state) {
                Some(r) => break r?,
                None => continue, // favicon / stray request
            },
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(io(e)),
        }
    };
    let body = form(&[
        ("client_id", id),
        ("client_secret", secret),
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", &redirect),
        ("code_verifier", &verifier),
    ]);
    let t = token_post(http, ep.token, &body)?;
    match t.refresh {
        Some(_) => Ok(t),
        None => Err(Error::new(
            abi::AUTH,
            "gdrive: Google sent no refresh token (offline access refused?)",
        )),
    }
}

/// Reads one redirect request and answers it. `None` = not the redirect (no `code`/`error`).
fn redirect_code(s: TcpStream, state: &str) -> Option<Result<String>> {
    let _ = s.set_nonblocking(false);
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mut line = String::new();
    let _ = BufReader::new(io::Read::take(&s, 8192)).read_line(&mut line);
    let q = line.split(' ').nth(1)?.split_once('?').map_or("", |x| x.1);
    let get = |k: &str| {
        q.split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(n, _)| *n == k)
            .and_then(|(_, v)| abi::url::pct_decode(&v.replace('+', " ")))
    };
    let res = match (get("code"), get("error"), get("state")) {
        (None, None, _) => return None,
        // not our sign-in (another page / process hitting the port): answered, ignored
        (_, _, st) if st.as_deref() != Some(state) => {
            let _ = write!(&s, "HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n");
            return None;
        }
        (Some(c), _, _) => Ok(c),
        (None, Some(e), _) => Err(Error::new(
            abi::AUTH,
            format!("gdrive: sign-in refused: {e}"),
        )),
    };
    let msg = match &res {
        Ok(_) => "Signed in to Google Drive. You can close this tab and go back to Commander.",
        Err(_) => "Google Drive sign-in failed. Go back to Commander for the details.",
    };
    let _ = write!(
        &s,
        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\nconnection: close\r\n\r\n\
         <!doctype html><title>Commander</title><p>{msg}</p>"
    );
    Some(res)
}

/// The system browser on `url` (no shell, no console window).
pub fn open_browser(url: &str) -> io::Result<()> {
    #[cfg(windows)]
    let mut c = {
        let mut c = std::process::Command::new("rundll32.exe");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    };
    #[cfg(target_os = "macos")]
    let mut c = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(not(any(windows, target_os = "macos")))]
    let mut c = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    c.spawn().map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Resp;
    use std::sync::Mutex;

    #[test]
    fn settings_and_account_file() {
        let s = Settings::parse("client_id = \" abc \"\nclient_secret = \"cs\"");
        assert_eq!(s.client().unwrap(), ("abc", "cs"));
        assert_eq!(Settings::parse("[[x"), Settings::parse(""));
        let e = Settings::parse("client_id = \"a\"").client().unwrap_err();
        assert_eq!(e.status, abi::INVALID);
        let p = std::env::temp_dir().join(format!("cmdr-gd-acct-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&p);
        assert!(load_accounts(&p).unwrap().is_empty(), "missing = none");
        let a: Accounts = [("me@example.com".to_owned(), "rt\"1".to_owned())].into();
        save_accounts(&p, &a).unwrap();
        assert_eq!(load_accounts(&p).unwrap(), a);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
        std::fs::write(&p, "[[x").unwrap();
        assert_eq!(load_accounts(&p).unwrap_err().status, abi::IO);
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn token_answers() {
        let t = parse_tokens(
            200,
            r#"{"access_token":"at","refresh_token":"rt","expires_in":60}"#,
        )
        .unwrap();
        assert_eq!(
            (t.access.as_str(), t.refresh.as_deref()),
            ("at", Some("rt"))
        );
        assert!(!format!("{t:?}").contains("at"), "redacted");
        let e = parse_tokens(
            400,
            r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked.\nmore"}"#,
        )
        .unwrap_err();
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        assert_eq!(
            e.msg,
            "gdrive: sign-in refused: invalid_grant: Token has been expired or revoked."
        );
        let e = parse_tokens(500, "oops").unwrap_err();
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::AUTH, "gdrive: sign-in refused: HTTP 500")
        );
    }

    /// Full browser flow: the fake browser follows the consent URL to the loopback redirect.
    #[test]
    fn pkce_login_through_the_loopback_redirect() {
        let set = Settings::parse("client_id = \"cid\"\nclient_secret = \"cs\"");
        let ep = Endpoints {
            authorize: "https://login.test/auth",
            token: "https://login.test/token",
        };
        let sent = Mutex::new(String::new());
        let refresh_sent = std::sync::atomic::AtomicBool::new(true);
        let http = |r: &Req| {
            assert_eq!(r.url, "https://login.test/token");
            *sent.lock().unwrap() = String::from_utf8(r.body.to_vec()).unwrap();
            let body = match refresh_sent.load(std::sync::atomic::Ordering::SeqCst) {
                true => r#"{"access_token":"at","refresh_token":"rt"}"#,
                false => r#"{"access_token":"at"}"#,
            };
            Ok(Resp {
                status: 200,
                retry_after: None,
                location: None,
                range_end: None,
                body: Box::new(io::Cursor::new(body)),
            })
        };
        let browser = |url: &str| {
            assert!(url.starts_with("https://login.test/auth?client_id=cid&"));
            assert!(url.contains("code_challenge_method=S256"));
            assert!(url.contains("access_type=offline&prompt=consent%20select_account"));
            assert!(url.contains("scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive&"));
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
            let (redirect, state) = (q("redirect_uri"), q("state"));
            assert!(redirect.starts_with("http://127.0.0.1:"), "{redirect}");
            let port = redirect.rsplit(':').next().unwrap().to_owned();
            std::thread::spawn(move || {
                let get = |path: &str| {
                    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
                    write!(s, "GET {path} HTTP/1.1\r\nhost: localhost\r\n\r\n").unwrap();
                    let mut out = String::new();
                    let _ = io::Read::read_to_string(&mut s, &mut out);
                    out
                };
                get("/favicon.ico");
                let other = get("/?code=evil&state=nope");
                assert!(other.starts_with("HTTP/1.1 400"), "{other}");
                let page = get(&format!("/?code=c%2B1&state={state}"));
                assert!(page.contains("Signed in"), "{page}");
            });
            Ok(())
        };
        let t = login(&http, &set, &ep, &browser, &|| false).unwrap();
        assert_eq!(t.refresh.as_deref(), Some("rt"));
        let body = sent.lock().unwrap().clone();
        assert!(
            body.contains("client_secret=cs&grant_type=authorization_code&code=c%2B1&"),
            "{body}"
        );
        assert!(body.contains("code_verifier="));
        // no refresh token: refused
        refresh_sent.store(false, std::sync::atomic::Ordering::SeqCst);
        let e = login(&http, &set, &ep, &browser, &|| false).unwrap_err();
        assert_eq!(e.status, abi::AUTH);
        // cancel while waiting
        let none = |_: &str| Ok(());
        let e = login(&http, &set, &ep, &none, &|| true).unwrap_err();
        assert_eq!(e.status, abi::CANCELLED);
        // a browser that can't start
        let broken = |_: &str| Err(io::Error::other("no"));
        assert_eq!(
            login(&http, &set, &ep, &broken, &|| false)
                .unwrap_err()
                .status,
            abi::IO
        );
        // refresh: id + secret + refresh token
        refresh(&http, &set, ep.token, "rt0").unwrap();
        let body = sent.lock().unwrap().clone();
        assert_eq!(
            body,
            "client_id=cid&client_secret=cs&grant_type=refresh_token&refresh_token=rt0"
        );
    }

    #[test]
    fn redirect_errors() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let ask = |path: &'static str| {
            let h = std::thread::spawn(move || {
                let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                write!(s, "GET {path} HTTP/1.1\r\n\r\n").unwrap();
                let mut out = String::new();
                let _ = io::Read::read_to_string(&mut s, &mut out);
            });
            let r = redirect_code(l.accept().unwrap().0, "st");
            h.join().unwrap();
            r
        };
        let e = ask("/?error=access_denied&state=st").unwrap().unwrap_err();
        assert_eq!(e.msg, "gdrive: sign-in refused: access_denied");
        assert!(ask("/?code=x&state=bad").is_none(), "wrong state: ignored");
        assert!(ask("/?error=x").is_none(), "no state: ignored");
        assert!(ask("/").is_none());
    }
}

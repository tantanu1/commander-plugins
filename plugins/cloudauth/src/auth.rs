//! OAuth 2.0 installed-app sign-in (auth code + PKCE with a loopback redirect) and the account
//! file: refresh tokens per account, owner-only. Tokens never reach error text.
use crate::Provider;
use crate::http::{Req, Transport, form};
use commander_plugin_abi::{self as abi, glue::Error, glue::Result};
use data_encoding::BASE64URL_NOPAD;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long the browser sign-in may take.
const LOGIN_WAIT: Duration = Duration::from_secs(300);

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
pub fn update_accounts<T>(
    prov: &Provider,
    p: &Path,
    f: impl FnOnce(&mut Accounts) -> T,
) -> Result<T> {
    let _g = crate::lock(&FILE);
    let mut a = load_accounts(p)?;
    let out = f(&mut a);
    save_accounts(prov, p, &a)?;
    Ok(out)
}

/// Whole file replaced (unique temp + rename), owner-only on unix.
pub fn save_accounts(prov: &Provider, p: &Path, a: &Accounts) -> Result<()> {
    let mut accts = toml::Table::new();
    for (k, v) in a {
        let mut t = toml::Table::new();
        t.insert("refresh_token".into(), v.clone().into());
        accts.insert(k.clone(), t.into());
    }
    let mut top = toml::Table::new();
    top.insert("accounts".into(), accts.into());
    let text = format!(
        "# {} sign-ins of the Commander {} plugin. Secret: never share this file.\n{top}",
        prov.service, prov.name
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
    /// Sent on sign-in; a refresh may (Microsoft rotates it) or may not (Google) send one.
    pub refresh: Option<String>,
    pub expires: Instant,
    /// `preferred_username` of the id token (Microsoft sign-in only).
    pub user: Option<String>,
}

/// Redacted: the tokens never reach a log or a panic message.
impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

pub fn parse_tokens(prov: &Provider, status: u16, text: &str) -> Result<Tokens> {
    let v: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_owned);
    match (status, s("access_token")) {
        (200, Some(access)) => Ok(Tokens {
            access,
            refresh: s("refresh_token"),
            expires: Instant::now() + Duration::from_secs(v["expires_in"].as_u64().unwrap_or(3600)),
            user: s("id_token").as_deref().and_then(id_user),
        }),
        _ => {
            let code = s("error").unwrap_or_else(|| format!("HTTP {status}"));
            let why = s("error_description").unwrap_or_default();
            let why = why.lines().next().unwrap_or("");
            let st = match prov.expired.contains(&code.as_str()) {
                true => abi::AUTH_EXPIRED,
                false => abi::AUTH,
            };
            let mut e = prov.err(st, format_args!("sign-in refused: {code}: {why}"));
            if prov.trim_refusal {
                e.msg.truncate(e.msg.trim_end_matches([' ', ':']).len());
            }
            Err(e)
        }
    }
}

/// `preferred_username` (else `email`) of a JWT. Not verified: it came straight from the
/// token endpoint over TLS and only names the account folder.
fn id_user(jwt: &str) -> Option<String> {
    let payload = BASE64URL_NOPAD
        .decode(jwt.split('.').nth(1)?.trim_end_matches('=').as_bytes())
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    ["preferred_username", "email"]
        .iter()
        .find_map(|k| v[*k].as_str().map(str::to_owned))
}

/// `body` (form encoded) to the token endpoint.
pub fn token_post(prov: &Provider, http: &dyn Transport, url: &str, body: &str) -> Result<Tokens> {
    let r = http
        .send(&Req {
            method: "POST",
            url,
            headers: vec![("content-type", "application/x-www-form-urlencoded".into())],
            body: body.as_bytes(),
        })
        .map_err(|e| prov.err(abi::IO, format_args!("sign-in server: {e}")))?;
    let status = r.status;
    parse_tokens(prov, status, &r.text())
}

/// 32 random bytes, base64url.
pub fn random(prov: &Provider) -> Result<String> {
    let mut b = [0u8; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| prov.err(abi::INTERNAL, "no random numbers"))?;
    Ok(BASE64URL_NOPAD.encode(&b))
}

/// Form / query parameters.
pub type Params<'a> = &'a [(&'a str, &'a str)];

/// One provider's browser sign-in: endpoints and what its requests add.
pub struct Flow<'a> {
    /// Host of the redirect URI (the listener is always on 127.0.0.1).
    pub redirect_host: &'a str,
    /// Authorize page URL, without query.
    pub authorize: &'a str,
    pub token: &'a str,
    pub client_id: &'a str,
    /// Sent with the client id to the token endpoint only.
    pub client_secret: Option<&'a str>,
    /// Authorize query after `redirect_uri` (the scope).
    pub scope: Params<'a>,
    /// Authorize query after `state`.
    pub prompt: Params<'a>,
    /// Token request body after `code_verifier`.
    pub token_extra: Params<'a>,
}

/// Browser sign-in: opens the authorize page via `open`, waits on a 127.0.0.1 port for the
/// redirect, swaps the code for tokens. The caller checks what it needs of them.
pub fn login(
    prov: &Provider,
    http: &dyn Transport,
    flow: &Flow,
    open: &dyn Fn(&str) -> io::Result<()>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Tokens> {
    let io = |e: io::Error| prov.err(abi::IO, format_args!("sign-in: {e}"));
    let l = TcpListener::bind("127.0.0.1:0").map_err(io)?;
    l.set_nonblocking(true).map_err(io)?;
    let port = l.local_addr().map_err(io)?.port();
    let redirect = format!("http://{}:{port}", flow.redirect_host);
    let (verifier, state) = (random(prov)?, random(prov)?);
    let challenge = BASE64URL_NOPAD
        .encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()).as_ref());
    let mut query = vec![
        ("client_id", flow.client_id),
        ("response_type", "code"),
        ("redirect_uri", &redirect),
    ];
    query.extend_from_slice(flow.scope);
    query.extend([
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("state", &state),
    ]);
    query.extend_from_slice(flow.prompt);
    let url = format!("{}?{}", flow.authorize, form(&query));
    open(&url).map_err(|e| prov.err(abi::IO, format_args!("can't open a browser: {e}")))?;
    let end = Instant::now() + LOGIN_WAIT;
    let code = loop {
        if cancelled() {
            return Err(prov.err(abi::CANCELLED, "sign-in cancelled"));
        }
        if Instant::now() > end {
            return Err(prov.err(abi::AUTH, "sign-in timed out"));
        }
        match l.accept() {
            Ok((s, _)) => match redirect_code(prov, s, &state) {
                Some(r) => break r?,
                None => continue, // favicon / stray request
            },
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(io(e)),
        }
    };
    let mut body = vec![("client_id", flow.client_id)];
    body.extend(flow.client_secret.map(|s| ("client_secret", s)));
    body.extend([
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", &redirect),
        ("code_verifier", &verifier),
    ]);
    body.extend_from_slice(flow.token_extra);
    token_post(prov, http, flow.token, &form(&body))
}

/// Reads one redirect request and answers it. `None` = not the redirect (no `code`/`error`).
fn redirect_code(prov: &Provider, s: TcpStream, state: &str) -> Option<Result<String>> {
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
        (None, Some(mut e), _) => {
            if prov.redirect_description {
                e = format!("{e}: {}", get("error_description").unwrap_or_default());
            }
            Err(prov.err(abi::AUTH, format_args!("sign-in refused: {e}")))
        }
    };
    let msg = match &res {
        Ok(_) => format!(
            "Signed in to {}. You can close this tab and go back to Commander.",
            prov.service
        ),
        Err(_) => format!(
            "{} sign-in failed. Go back to Commander for the details.",
            prov.service
        ),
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

    const G: Provider = Provider {
        name: "gdrive",
        service: "Google Drive",
        expired: &["invalid_grant"],
        trim_refusal: true,
        redirect_description: false,
        http_err: |_, _, _| unreachable!(),
        limited: |_, _| false,
    };
    const O: Provider = Provider {
        name: "onedrive",
        service: "OneDrive",
        expired: &["invalid_grant", "interaction_required"],
        trim_refusal: false,
        redirect_description: true,
        http_err: |_, _, _| unreachable!(),
        limited: |_, _| false,
    };

    #[test]
    fn account_file() {
        let p = std::env::temp_dir().join(format!("cmdr-cloud-acct-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&p);
        assert!(load_accounts(&p).unwrap().is_empty(), "missing = none");
        let a: Accounts = [("me@example.com".to_owned(), "rt\"1".to_owned())].into();
        save_accounts(&G, &p, &a).unwrap();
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
    fn refusals_without_a_description() {
        let msg = |p| parse_tokens(p, 500, "oops").unwrap_err().msg;
        assert_eq!(msg(&G), "gdrive: sign-in refused: HTTP 500");
        assert_eq!(msg(&O), "onedrive: sign-in refused: HTTP 500: ");
        let e = parse_tokens(&O, 400, r#"{"error":"interaction_required"}"#).unwrap_err();
        assert_eq!(e.status, abi::AUTH_EXPIRED);
    }

    #[test]
    fn redirect_errors() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let ask = |prov: &Provider, path: &'static str| {
            let h = std::thread::spawn(move || {
                let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                write!(s, "GET {path} HTTP/1.1\r\n\r\n").unwrap();
                let mut out = String::new();
                let _ = io::Read::read_to_string(&mut s, &mut out);
            });
            let r = redirect_code(prov, l.accept().unwrap().0, "st");
            h.join().unwrap();
            r
        };
        let path = "/?error=access_denied&error_description=no+way&state=st";
        let e = ask(&G, path).unwrap().unwrap_err();
        assert_eq!(e.msg, "gdrive: sign-in refused: access_denied");
        let e = ask(&O, path).unwrap().unwrap_err();
        assert_eq!(e.msg, "onedrive: sign-in refused: access_denied: no way");
        assert!(
            ask(&G, "/?code=x&state=bad").is_none(),
            "wrong state: ignored"
        );
        assert!(ask(&G, "/?error=x").is_none(), "no state: ignored");
        assert!(ask(&G, "/").is_none());
    }
}

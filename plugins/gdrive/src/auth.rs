//! Google sign-in: OAuth 2.0 installed-app flow, auth code + PKCE with a loopback redirect
//! (`http://127.0.0.1:<port>`), `access_type=offline` + `prompt=consent` so a refresh token
//! always comes back. Google desktop clients need the client id AND secret (the user's own,
//! from `gdrive.toml`). Refresh tokens kept per account in `gdrive.tokens.toml` (owner-only
//! file next to Commander's config.toml). Tokens never reach error text.
use cloudauth::Provider;
#[cfg(test)]
use cloudauth::auth::Accounts;
use cloudauth::auth::{Flow, Tokens, token_post};
use cloudauth::http::{Transport, form};
use commander_plugin_abi::{self as abi, glue::Error, glue::Result};
use std::io;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

#[cfg(test)]
pub use cloudauth::auth::load_accounts;
pub use cloudauth::auth::open_browser;

pub const PROVIDER: Provider = Provider {
    name: "gdrive",
    service: "Google Drive",
    expired: &["invalid_grant"],
    trim_refusal: true,
    redirect_description: false,
    http_err: crate::drive::http_err,
    limited: crate::drive::limited,
};
pub const SCOPE: &str = "https://www.googleapis.com/auth/drive";
pub const AUTHORIZE: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const TOKEN: &str = "https://oauth2.googleapis.com/token";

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

#[cfg(test)]
pub fn save_accounts(p: &Path, a: &Accounts) -> Result<()> {
    cloudauth::auth::save_accounts(&PROVIDER, p, a)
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
    token_post(&PROVIDER, http, token_url, &body)
}

/// The sign-in endpoints (Google's, or a fake in tests).
pub struct Endpoints<'a> {
    pub authorize: &'a str,
    pub token: &'a str,
}

/// Browser sign-in ([`cloudauth::auth::login`]); tokens with a refresh token, else AUTH.
pub fn login(
    http: &dyn Transport,
    set: &Settings,
    ep: &Endpoints,
    open: &dyn Fn(&str) -> io::Result<()>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Tokens> {
    let (id, secret) = set.client()?;
    let flow = Flow {
        redirect_host: "127.0.0.1",
        authorize: ep.authorize,
        token: ep.token,
        client_id: id,
        client_secret: Some(secret),
        scope: &[("scope", SCOPE)],
        prompt: &[
            ("access_type", "offline"),
            ("prompt", "consent select_account"),
        ],
        token_extra: &[],
    };
    let t = cloudauth::auth::login(&PROVIDER, http, &flow, open, cancelled)?;
    match t.refresh {
        Some(_) => Ok(t),
        None => Err(Error::new(
            abi::AUTH,
            "gdrive: Google sent no refresh token (offline access refused?)",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudauth::auth::parse_tokens;
    use cloudauth::http::{Req, Resp};
    use std::io::Write;
    use std::net::TcpStream;
    use std::sync::Mutex;

    #[test]
    fn settings() {
        let s = Settings::parse("client_id = \" abc \"\nclient_secret = \"cs\"");
        assert_eq!(s.client().unwrap(), ("abc", "cs"));
        assert_eq!(Settings::parse("[[x"), Settings::parse(""));
        let e = Settings::parse("client_id = \"a\"").client().unwrap_err();
        assert_eq!(e.status, abi::INVALID);
    }

    #[test]
    fn token_answers() {
        let t = parse_tokens(
            &PROVIDER,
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
            &PROVIDER,
            400,
            r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked.\nmore"}"#,
        )
        .unwrap_err();
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        assert_eq!(
            e.msg,
            "gdrive: sign-in refused: invalid_grant: Token has been expired or revoked."
        );
        let e = parse_tokens(&PROVIDER, 500, "oops").unwrap_err();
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
                content_range: None,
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
}

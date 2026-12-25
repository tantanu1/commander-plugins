//! Microsoft sign-in: auth code + PKCE with a loopback redirect (public client, no secret),
//! refresh tokens kept per account in `onedrive.tokens.toml` (owner-only file next to
//! Commander's config.toml). Tokens never reach error text.
use cloudauth::Provider;
#[cfg(test)]
use cloudauth::auth::Accounts;
use cloudauth::auth::{Flow, Tokens, token_post};
use cloudauth::http::{Transport, enc, form};
use commander_plugin_abi::{self as abi, glue::Error, glue::Result};
use std::io;
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;

#[cfg(test)]
pub use cloudauth::auth::load_accounts;
pub use cloudauth::auth::open_browser;

pub const PROVIDER: Provider = Provider {
    name: "onedrive",
    service: "OneDrive",
    expired: &["invalid_grant", "interaction_required"],
    trim_refusal: false,
    redirect_description: true,
    http_err: crate::drive::http_err,
    limited: |_, _| false,
};
pub const SCOPES: &str = "Files.ReadWrite offline_access openid profile";
pub const LOGIN: &str = "https://login.microsoftonline.com";

/// `onedrive.toml` (plugin.toml `[settings]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub client_id: String,
    pub tenant: String,
}

impl Settings {
    pub fn parse(text: &str) -> Self {
        let tab = text.parse::<toml::Table>().unwrap_or_default();
        let get = |k: &str| {
            tab.get(k)
                .and_then(toml::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        Self {
            client_id: get("client_id").unwrap_or_default(),
            tenant: get("tenant").unwrap_or_else(|| "common".into()),
        }
    }

    /// The current `onedrive.toml` (missing = defaults).
    pub fn load() -> Self {
        abi::url::config_file("COMMANDER_ONEDRIVE_CONFIG", "onedrive.toml")
            .and_then(|p| abi::url::read_optional(&p).ok().flatten())
            .map_or_else(|| Self::parse(""), |t| Self::parse(&t))
    }

    fn client(&self) -> Result<&str> {
        match self.client_id.as_str() {
            "" => Err(Error::new(
                abi::INVALID,
                "onedrive: no Azure client ID yet: set it in Options > Plugins > onedrive > \
                 Settings (see the plugin README)",
            )),
            c => Ok(c),
        }
    }

    fn token_url(&self, login: &str) -> String {
        format!("{login}/{}/oauth2/v2.0/token", enc(&self.tenant, false))
    }
}

/// Default token file: `$COMMANDER_ONEDRIVE_TOKENS`, else next to config.toml.
pub fn token_file() -> Option<PathBuf> {
    abi::url::config_file("COMMANDER_ONEDRIVE_TOKENS", "onedrive.tokens.toml")
}

#[cfg(test)]
pub fn save_accounts(p: &Path, a: &Accounts) -> Result<()> {
    cloudauth::auth::save_accounts(&PROVIDER, p, a)
}

/// A new access token from a refresh token (may rotate the refresh token).
pub fn refresh(http: &dyn Transport, set: &Settings, login: &str, rt: &str) -> Result<Tokens> {
    let body = form(&[
        ("client_id", set.client()?),
        ("grant_type", "refresh_token"),
        ("refresh_token", rt),
        ("scope", SCOPES),
    ]);
    token_post(&PROVIDER, http, &set.token_url(login), &body)
}

/// Browser sign-in ([`cloudauth::auth::login`]). `Tokens::user` is the account name.
pub fn login(
    http: &dyn Transport,
    set: &Settings,
    login: &str,
    open: &dyn Fn(&str) -> io::Result<()>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Tokens> {
    let flow = Flow {
        redirect_host: "localhost",
        authorize: &format!("{login}/{}/oauth2/v2.0/authorize", enc(&set.tenant, false)),
        token: &set.token_url(login),
        client_id: set.client()?,
        client_secret: None,
        scope: &[("response_mode", "query"), ("scope", SCOPES)],
        prompt: &[("prompt", "select_account")],
        token_extra: &[("scope", SCOPES)],
    };
    let t = cloudauth::auth::login(&PROVIDER, http, &flow, open, cancelled)?;
    match (&t.refresh, &t.user) {
        (Some(_), Some(u)) if abi::glue::valid_name(u) && !u.starts_with('<') => Ok(t),
        (None, _) => Err(Error::new(
            abi::AUTH,
            "onedrive: no refresh token (offline_access refused?)",
        )),
        _ => Err(Error::new(
            abi::AUTH,
            "onedrive: the sign-in gave no usable account name",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudauth::auth::parse_tokens;
    use cloudauth::http::{Req, Resp};
    use data_encoding::BASE64URL_NOPAD;
    use std::io::Write;
    use std::net::TcpStream;
    use std::sync::Mutex;

    fn jwt(user: &str) -> String {
        let p = BASE64URL_NOPAD.encode(format!(r#"{{"preferred_username":"{user}"}}"#).as_bytes());
        format!("e30.{p}.sig")
    }

    #[test]
    fn settings() {
        let s = Settings::parse("client_id = \" abc \"\n");
        assert_eq!((s.client_id.as_str(), s.tenant.as_str()), ("abc", "common"));
        assert_eq!(Settings::parse("[[x"), Settings::parse(""));
        assert_eq!(
            Settings::parse("").client().unwrap_err().status,
            abi::INVALID
        );
    }

    #[test]
    fn token_answers() {
        let ok = format!(
            r#"{{"access_token":"at","refresh_token":"rt","expires_in":60,"id_token":"{}"}}"#,
            jwt("me@example.com")
        );
        let t = parse_tokens(&PROVIDER, 200, &ok).unwrap();
        assert_eq!(
            (t.access.as_str(), t.refresh.as_deref()),
            ("at", Some("rt"))
        );
        assert_eq!(t.user.as_deref(), Some("me@example.com"));
        let e = parse_tokens(
            &PROVIDER,
            400,
            r#"{"error":"invalid_grant","error_description":"AADSTS1: x\nmore"}"#,
        );
        let e = e.unwrap_err();
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        assert_eq!(
            e.msg,
            "onedrive: sign-in refused: invalid_grant: AADSTS1: x"
        );
        assert_eq!(
            parse_tokens(&PROVIDER, 500, "oops").unwrap_err().status,
            abi::AUTH
        );
    }

    /// Full browser flow: the fake browser follows the authorize URL to the loopback redirect.
    #[test]
    fn pkce_login_through_the_loopback_redirect() {
        let set = Settings::parse("client_id = \"cid\"\ntenant = \"consumers\"");
        let sent = Mutex::new(String::new());
        let http = |r: &Req| {
            assert_eq!(r.url, "https://login.test/consumers/oauth2/v2.0/token");
            *sent.lock().unwrap() = String::from_utf8(r.body.to_vec()).unwrap();
            let body = format!(
                r#"{{"access_token":"at","refresh_token":"rt","id_token":"{}"}}"#,
                jwt("me@example.com")
            );
            Ok(Resp {
                status: 200,
                retry_after: None,
                location: None,
                range_end: None,
                content_range: None,
                body: Box::new(io::Cursor::new(body)),
            })
        };
        let browser =
            |url: &str| {
                assert!(url.starts_with(
                    "https://login.test/consumers/oauth2/v2.0/authorize?client_id=cid&"
                ));
                assert!(url.contains("code_challenge_method=S256"));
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
                    get("/?error=access_denied");
                    let page = get(&format!("/?code=c%2B1&state={state}"));
                    assert!(page.contains("Signed in"), "{page}");
                });
                Ok(())
            };
        let t = login(&http, &set, "https://login.test", &browser, &|| false).unwrap();
        assert_eq!(t.user.as_deref(), Some("me@example.com"));
        let body = sent.lock().unwrap().clone();
        assert!(
            body.contains("grant_type=authorization_code&code=c%2B1&"),
            "{body}"
        );
        assert!(body.contains("code_verifier="));
        // cancel while waiting
        let none = |_: &str| Ok(());
        let e = login(&http, &set, "https://login.test", &none, &|| true).unwrap_err();
        assert_eq!(e.status, abi::CANCELLED);
    }
}

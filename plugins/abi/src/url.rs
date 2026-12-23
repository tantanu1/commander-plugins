//! Shared by the network plugins (feature `glue`): `[user@]host[:port]` authorities and the
//! per-plugin bookmark file next to Commander's config.toml. Errors never echo the input
//! (a mistyped `user:password` would land in it).
use std::fmt::Write;
use std::path::{Path, PathBuf};

/// `%XX` decoding for user names (`@`, `:` and `/` must be escaped in a URL).
pub fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `%XX` (uppercase) everything but RFC 3986 unreserved chars (and `/` when `keep_slash`).
pub fn pct_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if keep_slash => out.push('/'),
            _ => {
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

/// `application/x-www-form-urlencoded` body (space = `%20`).
pub fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k, false), pct_encode(v, false)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A host name or address (no brackets): non-empty, no whitespace or `/ \ [ ] @`.
pub fn valid_host(host: &str) -> bool {
    !host.is_empty() && !host.contains(|c: char| c.is_whitespace() || "/\\[]@".contains(c))
}

/// A parsed `[user@]host[:port]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// `None` = absent or empty.
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

/// `[user@]host[:port]`, host may be `[ipv6]`. `user:password@` is refused with `no_password`;
/// other errors start with `scheme: `.
pub fn parse_authority(auth: &str, scheme: &str, no_password: &str) -> Result<Authority, String> {
    let (userinfo, hostport) = match auth.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, auth),
    };
    let user = match userinfo {
        None => None,
        Some(u) => {
            let (user, pass) = u.split_once(':').unwrap_or((u, ""));
            if !pass.is_empty() {
                // A URL is shown and stored (path bar, tabs, history, config.toml).
                return Err(no_password.into());
            }
            let user = pct_decode(user)
                .filter(|u| !u.contains(char::is_control))
                .ok_or_else(|| {
                    format!("{scheme}: bad user name (%-escape or control character)")
                })?;
            Some(user).filter(|u| !u.is_empty())
        }
    };
    let (host, port) = match hostport.strip_prefix('[') {
        Some(rest) => {
            let (h, after) = rest
                .split_once(']')
                .ok_or_else(|| format!("{scheme}: unclosed '[' in the host"))?;
            (h, after.strip_prefix(':'))
        }
        None => match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        },
    };
    if !valid_host(host) {
        return Err(format!("{scheme}: bad host {host:?}"));
    }
    let port = match port {
        None => None,
        Some(p) => Some(
            p.parse()
                .ok()
                .filter(|&p| p != 0)
                // Not echoed: `user:password` without `@host` would put the password here.
                .ok_or_else(|| format!("{scheme}: bad port (want 1-65535)"))?,
        ),
    };
    Ok(Authority {
        user,
        host: host.to_owned(),
        port,
    })
}

/// Config folder base (the parent of `commander/`) per OS. Keep in sync with
/// `commander_core::config::config_base` (plugins can't depend on core): `%APPDATA%` on
/// Windows; `$XDG_CONFIG_HOME` or `~/.config` on Linux; macOS `~/Library/Application Support`
/// unless the old `commander` folder under `$XDG_CONFIG_HOME` (only if set) or `~/.config`
/// exists (never split settings; `$XDG_CONFIG_HOME` is otherwise ignored on macOS).
pub fn config_base(
    os: &str,
    appdata: Option<PathBuf>,
    xdg: Option<PathBuf>,
    home: Option<PathBuf>,
    exists: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if os == "windows" {
        return appdata;
    }
    let xdg = xdg.filter(|p| !p.as_os_str().is_empty());
    let dot_config = xdg.or_else(|| home.as_ref().map(|h| h.join(".config")));
    if os == "macos" {
        let old = dot_config.filter(|b| exists(&b.join("commander")));
        return old.or_else(|| home.map(|h| h.join("Library").join("Application Support")));
    }
    dot_config
}

/// `$<env>`, else `<file>` next to Commander's config.toml (see [`config_base`]).
pub fn config_file(env: &str, file: &str) -> Option<PathBuf> {
    let var = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    if let Some(p) = var(env) {
        return Some(p);
    }
    // Once per process, like the host: the dir must not flip mid-session.
    static BASE: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    let base = BASE.get_or_init(|| {
        config_base(
            std::env::consts::OS,
            var("APPDATA"),
            var("XDG_CONFIG_HOME"),
            var("HOME"),
            |p| p.is_dir(),
        )
    });
    base.as_ref().map(|b| b.join("commander").join(file))
}

/// File text; a missing file = `None`.
pub fn read_optional(p: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(p) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_base_per_os() {
        let p = |s: &str| Some(PathBuf::from(s));
        let none = |_: &Path| false;
        assert_eq!(config_base("windows", p("A"), p("X"), p("H"), none), p("A"));
        assert_eq!(config_base("windows", None, None, p("H"), none), None);
        assert_eq!(config_base("linux", None, p("X"), p("H"), none), p("X"));
        assert_eq!(
            config_base("linux", None, p(""), p("H"), none),
            p("H").map(|h| h.join(".config"))
        );
        assert_eq!(config_base("linux", None, None, None, none), None);
        let new = p("H").map(|h| h.join("Library").join("Application Support"));
        assert_eq!(config_base("macos", None, None, p("H"), none), new);
        let old_dir = PathBuf::from("H").join(".config").join("commander");
        let old = |d: &Path| d == old_dir;
        assert_eq!(
            config_base("macos", None, None, p("H"), old),
            p("H").map(|h| h.join(".config"))
        );
        let xdg_old = |d: &Path| d == Path::new("X").join("commander");
        assert_eq!(config_base("macos", None, p("X"), p("H"), xdg_old), p("X"));
        assert_eq!(config_base("macos", None, None, None, none), None);
    }

    #[test]
    fn pct_encode_edges() {
        let keep = "AZaz09-_.~";
        assert_eq!(pct_encode(keep, false), keep);
        assert_eq!(
            pct_encode(" !#$%&'()*+,:;=?@[]\0\n", false),
            "%20%21%23%24%25%26%27%28%29%2A%2B%2C%3A%3B%3D%3F%40%5B%5D%00%0A"
        );
        assert_eq!(pct_encode("a/b é", true), "a/b%20%C3%A9");
        assert_eq!(pct_encode("a/b é", false), "a%2Fb%20%C3%A9");
        assert_eq!(pct_encode("", true), "");
    }

    #[test]
    fn form_body() {
        assert_eq!(
            form(&[("a b", "c&d=/+"), ("e", "")]),
            "a%20b=c%26d%3D%2F%2B&e="
        );
        assert_eq!(form(&[]), "");
    }

    fn a(s: &str) -> Authority {
        parse_authority(s, "x", "NOPW").unwrap()
    }

    #[test]
    fn authority_forms() {
        let au = |user: Option<&str>, host: &str, port| Authority {
            user: user.map(Into::into),
            host: host.into(),
            port,
        };
        assert_eq!(a("h"), au(None, "h", None));
        assert_eq!(a("me@h:2121"), au(Some("me"), "h", Some(2121)));
        assert_eq!(a("a%40b.c@h"), au(Some("a@b.c"), "h", None));
        assert_eq!(
            a("me:@h"),
            au(Some("me"), "h", None),
            "empty password = none"
        );
        assert_eq!(a("[::1]:990"), au(None, "::1", Some(990)));
        assert_eq!(a("u@[fe80::1]"), au(Some("u"), "fe80::1", None));
        assert_eq!(a("@h"), au(None, "h", None));
    }

    #[test]
    fn bad_authority_never_echoes_password() {
        for bad in [
            "u:hunter2@",
            "u:hunter2@h:0",
            "u:hunter2@h:99999",
            "u:hunter2@[::1",
            "u:hunter2@h:x",
            "u:hunter2%zz@h",
            "u:hunter2@h",
            "",
        ] {
            let e = parse_authority(bad, "x", "NOPW").unwrap_err();
            assert!(!e.contains("hunter2"), "{bad}: {e}");
        }
        assert_eq!(parse_authority("u:pw@h", "x", "NOPW").unwrap_err(), "NOPW");
        for bad in ["u%0a@h", "u%00@h", "%zz@h", "a%7f@h", "[::1"] {
            let e = parse_authority(bad, "x", "NOPW").unwrap_err();
            assert!(e.starts_with("x: "), "{bad}: {e}");
        }
    }

    #[test]
    fn files() {
        let dir = std::env::temp_dir().join(format!("cmdr-abi-url-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.toml");
        assert_eq!(read_optional(&p).unwrap(), None, "missing = none");
        std::fs::write(&p, "t").unwrap();
        assert_eq!(read_optional(&p).unwrap().as_deref(), Some("t"));
        assert!(read_optional(&dir).is_err(), "a dir is not a file");
        std::fs::remove_file(&p).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        let f = config_file("CMDR_ABI_TEST_UNSET_VAR", "x.toml");
        assert!(f.is_none_or(|p| p.ends_with("commander/x.toml")));
    }
}

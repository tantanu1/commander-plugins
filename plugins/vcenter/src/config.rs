//! Where to connect: `vc.toml` bookmarks (`[name]` + host, port, user, password, insecure,
//! guest_user, guest_password) and the mount config (`vc://<name>`, `vc://@test` + a draft
//! bookmark as the secret). Secrets never reach error text or `Debug`.
use commander_plugin_abi::url;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

pub const PORT: u16 = 443;

/// Mount name of the host's "Test connection" (never a bookmark name: `@` is refused there).
pub const TEST: &str = "@test";

/// One vCenter (or ESXi host).
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: Option<Zeroizing<String>>,
    /// Accept any TLS certificate (self-signed vCenter / ESXi default).
    pub insecure: bool,
    /// Guest OS login for the VMs' own file systems (VMware Tools guest operations).
    /// ponytail: one guest login per bookmark; per-VM logins when users ask for them.
    pub guest_user: String,
    pub guest_password: Option<Zeroizing<String>>,
}

impl Target {
    /// `user@host` as prompts and errors name the account.
    pub fn account(&self) -> String {
        format!("{}@{}", self.user, self.host)
    }

    /// `https://host:port` (IPv6 in brackets).
    pub fn origin(&self) -> String {
        match self.host.contains(':') {
            true => format!("https://[{}]:{}", self.host, self.port),
            false => format!("https://{}:{}", self.host, self.port),
        }
    }
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("insecure", &self.insecure)
            .field("guest_user", &self.guest_user)
            .finish_non_exhaustive()
    }
}

/// One `[name]` table of `vc.toml`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bookmark {
    host: String,
    port: Option<u16>,
    user: Option<String>,
    password: Option<String>,
    insecure: Option<bool>,
    guest_user: Option<String>,
    guest_password: Option<String>,
}

fn secret(s: Option<String>) -> Option<Zeroizing<String>> {
    s.filter(|p| !p.is_empty()).map(Zeroizing::new)
}

fn target(name: &str, b: Bookmark) -> Result<Target, String> {
    let t = Target {
        host: b.host,
        port: b.port.filter(|&p| p != 0).unwrap_or(PORT),
        user: b.user.unwrap_or_default(),
        password: secret(b.password),
        insecure: b.insecure.unwrap_or(false),
        guest_user: b.guest_user.unwrap_or_default(),
        guest_password: secret(b.guest_password),
    };
    if !url::valid_host(&t.host) || t.host.starts_with('-') || t.host.contains(char::is_control) {
        return Err(format!("vc.toml: [{name}]: bad host"));
    }
    if t.user.is_empty() || t.user.contains(char::is_control) {
        return Err(format!(
            "vc.toml: [{name}]: bad user (want e.g. administrator@vsphere.local)"
        ));
    }
    if t.guest_user.contains(char::is_control) {
        return Err(format!("vc.toml: [{name}]: bad guest_user"));
    }
    Ok(t)
}

/// Bookmarks by name (sorted).
pub type Bookmarks = BTreeMap<String, Target>;

pub fn parse_bookmarks(text: &str) -> Result<Bookmarks, String> {
    let raw: BTreeMap<String, Bookmark> =
        toml::from_str(text).map_err(|e| format!("vc.toml: {}", e.message()))?;
    raw.into_iter()
        .map(|(name, b)| Ok((name.clone(), target(&name, b)?)))
        .collect()
}

/// The `@test` secret: one bookmark table, bare (`host = ...`) or named (`[x]` + keys).
pub fn parse_draft(text: &str) -> Result<Target, String> {
    let mut t: toml::Table =
        toml::from_str(text).map_err(|e| format!("vc test bookmark: {}", e.message()))?;
    if !t.contains_key("host")
        && t.len() == 1
        && let Some(toml::Value::Table(inner)) = t.values().next().cloned()
    {
        t = inner;
    }
    let b: Bookmark = toml::Value::Table(t)
        .try_into()
        .map_err(|e: toml::de::Error| format!("vc test bookmark: {}", e.message()))?;
    target("test", b)
}

/// `COMMANDER_VC_CONFIG`, else `vc.toml` next to Commander's config.toml; a missing file = no
/// bookmarks.
pub fn bookmarks() -> Result<Bookmarks, String> {
    match url::config_file("COMMANDER_VC_CONFIG", "vc.toml") {
        Some(p) => url::read_optional(&p)?.map_or(Ok(Bookmarks::new()), |t| parse_bookmarks(&t)),
        None => Ok(Bookmarks::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bookmarks_parse() {
        let b = parse_bookmarks(
            "[lab]\nhost = \"vc.lan\"\nuser = \"administrator@vsphere.local\"\npassword = \"pw\"\n\
             insecure = true\nguest_user = \"root\"\nguest_password = \"g\"\n\
             [esx]\nhost = \"fe80::1\"\nport = 8443\nuser = \"root\"\npassword = \"\"\n",
        )
        .unwrap();
        let l = &b["lab"];
        assert_eq!(
            (l.port, l.insecure, l.guest_user.as_str()),
            (443, true, "root")
        );
        assert_eq!(l.password.as_deref().map(String::as_str), Some("pw"));
        assert_eq!(l.guest_password.as_deref().map(String::as_str), Some("g"));
        assert_eq!(l.origin(), "https://vc.lan:443");
        assert_eq!(l.account(), "administrator@vsphere.local@vc.lan");
        let e = &b["esx"];
        assert_eq!((e.port, e.password.is_none()), (8443, true));
        assert_eq!(e.origin(), "https://[fe80::1]:8443");
        let dbg = format!("{l:?}");
        assert!(dbg.contains("vc.lan") && !dbg.contains("pw") && !dbg.contains("\"g\""));
        for bad in [
            "[a]\nhost = \"-x\"\nuser = \"u\"\n",
            "[a]\nhost = \"h\"\n",
            "[a]\nhost = \"h\"\nuser = \"u\"\nguest_user = \"a\\nb\"\n",
            "[a]\nhost = \"h\"\nuser = \"u\"\nnope = 1\n",
            "[a]\nhost = \"h h\"\nuser = \"u\"\n",
        ] {
            assert!(parse_bookmarks(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn drafts_parse_bare_or_named() {
        let bare = parse_draft("host = \"h\"\nuser = \"u\"\npassword = \"p\"\n").unwrap();
        let named = parse_draft("[x]\nhost = \"h\"\nuser = \"u\"\npassword = \"p\"\n").unwrap();
        assert_eq!(bare, named);
        assert!(parse_draft("not toml [").is_err());
        assert!(parse_draft("host = 1").is_err());
    }
}

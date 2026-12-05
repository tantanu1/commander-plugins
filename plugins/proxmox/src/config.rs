//! Where to connect: `pve.toml` bookmarks (`[name]` + host, port, user, password, insecure,
//! ssh_user) and the mount config (`pve://<name>`, `pve://@test` + a draft bookmark as the
//! secret). Secrets never reach error text or `Debug`.
use commander_plugin_abi::url;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use zeroize::Zeroizing;

pub const PORT: u16 = 8006;

/// Mount name of the host's "Test connection" (never a bookmark name: `@` is refused there).
pub const TEST: &str = "@test";

/// One server.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// `root@pam` (password login) or `root@pam!tokenid` (API token).
    pub user: String,
    /// Password, or the token secret.
    pub secret: Option<Zeroizing<String>>,
    /// Accept any TLS certificate (self-signed Proxmox default).
    pub insecure: bool,
    /// Account for raw volume access over SSH (key auth).
    pub ssh_user: String,
    /// SSH password for `ssh_user` (bookmark `ssh_password`).
    pub ssh_password: Option<Zeroizing<String>>,
    /// SSH private key for the data plane (`-i`); `None` = ssh's defaults.
    pub identity: Option<PathBuf>,
}

impl Target {
    /// The SSH password (`ssh_password` only: the API password is never reused for SSH).
    pub fn ssh_secret(&self) -> Option<Zeroizing<String>> {
        self.ssh_password.clone()
    }

    /// SSH set up for this bookmark (a key file or a password).
    pub fn ssh_configured(&self) -> bool {
        self.identity.is_some() || self.ssh_password.is_some()
    }

    /// API token user (`user@realm!tokenid`)?
    pub fn is_token(&self) -> bool {
        self.user.contains('!')
    }

    /// `user@host` as prompts and errors name the account.
    pub fn account(&self) -> String {
        format!("{}@{}", self.user, self.host)
    }

    /// `https://host:port/api2/json`.
    pub fn base(&self) -> String {
        match self.host.contains(':') {
            true => format!("https://[{}]:{}/api2/json", self.host, self.port),
            false => format!("https://{}:{}/api2/json", self.host, self.port),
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
            .field("ssh_user", &self.ssh_user)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// One `[name]` table of `pve.toml`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bookmark {
    host: String,
    port: Option<u16>,
    user: Option<String>,
    password: Option<String>,
    insecure: Option<bool>,
    ssh_user: Option<String>,
    ssh_password: Option<String>,
    identity: Option<String>,
}

/// `~/x` -> `$HOME/x` (`%USERPROFILE%` on Windows); other paths as they are.
fn expand_home(p: &str, home: Option<PathBuf>) -> PathBuf {
    match (p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")), home) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => PathBuf::from(p),
    }
}

fn home() -> Option<PathBuf> {
    let k = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(k)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// A user / ssh user we pass on: no control chars, no leading `-` (ssh option).
fn bad_user(u: &str) -> bool {
    u.is_empty() || u.starts_with('-') || u.contains(|c: char| c.is_control() || c.is_whitespace())
}

fn target(name: &str, b: Bookmark) -> Result<Target, String> {
    let t = Target {
        host: b.host,
        port: b.port.filter(|&p| p != 0).unwrap_or(PORT),
        user: b.user.unwrap_or_else(|| "root@pam".into()),
        secret: b.password.filter(|p| !p.is_empty()).map(Zeroizing::new),
        insecure: b.insecure.unwrap_or(false),
        ssh_user: b.ssh_user.unwrap_or_else(|| "root".into()),
        ssh_password: b.ssh_password.filter(|p| !p.is_empty()).map(Zeroizing::new),
        identity: b
            .identity
            .filter(|i| !i.is_empty())
            .map(|i| expand_home(&i, home())),
    };
    if t.identity
        .as_ref()
        .is_some_and(|i| i.to_string_lossy().contains(char::is_control))
    {
        return Err(format!("pve.toml: [{name}]: bad identity path"));
    }
    if !url::valid_host(&t.host) || t.host.starts_with('-') || t.host.contains(char::is_control) {
        return Err(format!("pve.toml: [{name}]: bad host"));
    }
    if bad_user(&t.user) || !t.user.contains('@') {
        return Err(format!(
            "pve.toml: [{name}]: bad user (want user@realm or user@realm!token)"
        ));
    }
    if bad_user(&t.ssh_user) || t.ssh_user.contains('@') {
        return Err(format!("pve.toml: [{name}]: bad ssh_user"));
    }
    Ok(t)
}

/// Bookmarks by name (sorted).
pub type Bookmarks = BTreeMap<String, Target>;

pub fn parse_bookmarks(text: &str) -> Result<Bookmarks, String> {
    let raw: BTreeMap<String, Bookmark> =
        toml::from_str(text).map_err(|e| format!("pve.toml: {}", e.message()))?;
    raw.into_iter()
        .map(|(name, b)| Ok((name.clone(), target(&name, b)?)))
        .collect()
}

/// The `@test` secret: one bookmark table, bare (`host = ...`) or named (`[x]` + keys).
pub fn parse_draft(text: &str) -> Result<Target, String> {
    let mut t: toml::Table =
        toml::from_str(text).map_err(|e| format!("pve test bookmark: {}", e.message()))?;
    if !t.contains_key("host")
        && t.len() == 1
        && let Some(toml::Value::Table(inner)) = t.values().next().cloned()
    {
        t = inner;
    }
    let b: Bookmark = toml::Value::Table(t)
        .try_into()
        .map_err(|e: toml::de::Error| format!("pve test bookmark: {}", e.message()))?;
    target("test", b)
}

/// `COMMANDER_PVE_CONFIG`, else `pve.toml` next to Commander's config.toml; a missing file =
/// no bookmarks.
pub fn bookmarks() -> Result<Bookmarks, String> {
    match url::config_file("COMMANDER_PVE_CONFIG", "pve.toml") {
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
            "[lab]\nhost = \"10.0.0.2\"\npassword = \"pw\"\ninsecure = true\n\
             [tok]\nhost = \"pve.example\"\nport = 443\nuser = \"api@pve!ro\"\nssh_user = \"admin\"\n\
             [six]\nhost = \"fe80::1\"\npassword = \"\"\n",
        )
        .unwrap();
        let l = &b["lab"];
        assert_eq!(
            (l.port, l.user.as_str(), l.insecure),
            (8006, "root@pam", true)
        );
        assert_eq!(l.secret.as_ref().map(|s| s.as_str()), Some("pw"));
        assert!(!l.is_token());
        assert_eq!(l.base(), "https://10.0.0.2:8006/api2/json");
        assert_eq!(l.account(), "root@pam@10.0.0.2");
        let t = &b["tok"];
        assert!(t.is_token() && t.secret.is_none() && t.ssh_user == "admin");
        assert!(l.identity.is_none());
        assert_eq!(t.base(), "https://pve.example:443/api2/json");
        assert_eq!(b["six"].base(), "https://[fe80::1]:8006/api2/json");
        assert!(b["six"].secret.is_none(), "empty password = none");
        for bad in [
            "[x]\nhots = \"h\"\n",
            "[x]\nhost = \"\"\n",
            "[x]\nhost = \"-oProxy\"\n",
            "[x]\nhost = \"h\"\nuser = \"root\"\n",
            "[x]\nhost = \"h\"\nuser = \"-x@pam\"\n",
            "[x]\nhost = \"h\"\nssh_user = \"a@b\"\n",
            "[x]\nhost = \"h\"\nssh_user = \"a b\"\n",
            "[x",
        ] {
            let e = parse_bookmarks(bad).unwrap_err();
            assert!(e.starts_with("pve.toml: "), "{bad}: {e}");
        }
    }

    #[test]
    fn identity_paths() {
        let b = parse_bookmarks(
            "[k]\nhost = \"h\"\nidentity = \"/keys/id\"\n[e]\nhost = \"h\"\nidentity = \"\"\n",
        )
        .unwrap();
        let k = b["k"].identity.as_deref();
        assert_eq!(k, Some(std::path::Path::new("/keys/id")));
        assert!(b["e"].identity.is_none());
        let e = parse_bookmarks("[x]\nhost = \"h\"\nidentity = \"a\\nb\"\n").unwrap_err();
        assert!(e.contains("bad identity"), "{e}");
        let me = PathBuf::from("/home/me");
        let h = Some(me.clone());
        assert_eq!(expand_home("~/.ssh/pve", h.clone()), me.join(".ssh/pve"));
        assert_eq!(expand_home("~\\k", h.clone()), me.join("k"));
        assert_eq!(expand_home("~/k", None), PathBuf::from("~/k"));
        assert_eq!(expand_home("~x/k", h), PathBuf::from("~x/k"));
        let _ = home();
    }

    #[test]
    fn ssh_passwords() {
        let b = parse_bookmarks(
            "[own]\nhost = \"h\"\npassword = \"pw\"\nssh_password = \"sp\"\n\
             [reuse]\nhost = \"h\"\npassword = \"pw\"\n\
             [pve_realm]\nhost = \"h\"\nuser = \"root@pve\"\npassword = \"pw\"\n\
             [other_user]\nhost = \"h\"\npassword = \"pw\"\nssh_user = \"admin\"\n\
             [token]\nhost = \"h\"\nuser = \"root@pam!t\"\npassword = \"pw\"\n\
             [key]\nhost = \"h\"\nuser = \"root@pam!t\"\nidentity = \"/k\"\n\
             [none]\nhost = \"h\"\nuser = \"root@pam!t\"\nssh_password = \"\"\n",
        )
        .unwrap();
        let sp = |n: &str| b[n].ssh_secret().map(|p| p.as_str().to_owned());
        assert_eq!(sp("own").as_deref(), Some("sp"));
        assert_eq!(
            sp("reuse"),
            None,
            "the API password is never reused for SSH"
        );
        assert_eq!(sp("pve_realm"), None);
        assert_eq!(sp("other_user"), None);
        assert_eq!(sp("token"), None);
        assert!(b["key"].ssh_configured() && b["own"].ssh_configured());
        assert!(!b["reuse"].ssh_configured());
        assert!(!b["none"].ssh_configured() && !b["token"].ssh_configured());
        assert!(!format!("{:?}", b["own"]).contains("sp\""));
    }

    #[test]
    fn draft_forms() {
        let bare = parse_draft("host = \"h\"\npassword = \"hunter2\"\n").unwrap();
        assert_eq!((bare.host.as_str(), bare.port), ("h", 8006));
        let named = parse_draft("[new]\nhost = \"h2\"\nport = 8007\n").unwrap();
        assert_eq!((named.host.as_str(), named.port), ("h2", 8007));
        let e = parse_draft("host = 5\npassword = \"hunter2\"\n").unwrap_err();
        assert!(
            e.starts_with("pve test bookmark: ") && !e.contains("hunter2"),
            "{e}"
        );
        assert!(parse_draft("not toml").is_err());
        assert!(parse_draft("[a]\nhost = \"h\"\n[b]\nhost = \"h\"\n").is_err());
        // Debug never shows the secret.
        let s = format!("{bare:?}");
        assert!(!s.contains("hunter2") && s.contains("\"h\""), "{s}");
        assert!(bookmarks().is_ok() || std::env::var_os("COMMANDER_PVE_CONFIG").is_some());
    }
}

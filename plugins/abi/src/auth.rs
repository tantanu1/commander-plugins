//! `AUTH_EXPIRED` detail text (header: CMDR_AUTH_EXPIRED). Line 1 = message for the user; then
//! optional `key=value` lines: `login=` a tab-separated argv the host may run (no shell,
//! detached) when the user presses "Log in", `install=` a hint shown when `argv[0]` is not on
//! PATH, `edit=` a `<scheme>://<bookmark>` whose connection settings would fix it (the host
//! offers to edit that bookmark). Unknown keys are ignored. Never put a secret in it.
//! `NEED_PASSPHRASE` detail ([`Passphrase`]): line 1 = message; `key=<path>`; `wrong=1`;
//! `password=1` (the secret is an account password for `key` = `user@host`, not a key file's).
use alloc::string::String;
use alloc::vec::Vec;

/// Parsed `AUTH_EXPIRED` detail.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expired {
    pub msg: String,
    /// Login argv (empty = no login command: the message says what to do).
    pub login: Vec<String>,
    pub install: Option<String>,
    /// `<scheme>://<bookmark>` to edit (its credentials are missing or wrong).
    pub edit: Option<String>,
}

/// Tabs / line breaks would break the format: spaces instead.
fn clean(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

impl Expired {
    /// Plugin side: the detail text.
    pub fn detail(&self) -> String {
        let mut out = clean(&self.msg);
        if !self.login.is_empty() {
            let argv: Vec<String> = self.login.iter().map(|a| clean(a)).collect();
            out.push_str("\nlogin=");
            out.push_str(&argv.join("\t"));
        }
        if let Some(i) = &self.install {
            out.push_str("\ninstall=");
            out.push_str(&clean(i));
        }
        if let Some(e) = &self.edit {
            out.push_str("\nedit=");
            out.push_str(&clean(e));
        }
        out
    }

    /// Host side: parse a detail text (a plain message is just `msg`).
    pub fn parse(detail: &str) -> Self {
        let mut lines = detail.lines();
        let mut e = Self {
            msg: lines.next().unwrap_or("").into(),
            ..Self::default()
        };
        for l in lines {
            match l.split_once('=') {
                Some(("login", v)) => {
                    e.login = v
                        .split('\t')
                        .filter(|a| !a.is_empty())
                        .map(Into::into)
                        .collect()
                }
                Some(("install", v)) => e.install = Some(v.into()),
                Some(("edit", v)) => e.edit = Some(v.into()),
                _ => {}
            }
        }
        e
    }
}

impl core::fmt::Display for Expired {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl core::error::Error for Expired {}

/// Parsed `NEED_PASSPHRASE` detail: which key file needs its passphrase. Never the passphrase.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Passphrase {
    pub msg: String,
    /// The key file (as the plugin names it; shown to the user).
    pub key: String,
    /// The last passphrase given for it was refused.
    pub wrong: bool,
    /// An account password for `key` (`user@host`), not a key file passphrase.
    pub password: bool,
}

impl Passphrase {
    /// Plugin side: the detail text.
    pub fn detail(&self) -> String {
        let mut out = clean(&self.msg);
        out.push_str("\nkey=");
        out.push_str(&clean(&self.key));
        if self.wrong {
            out.push_str("\nwrong=1");
        }
        if self.password {
            out.push_str("\npassword=1");
        }
        out
    }

    /// Host side: parse a detail text.
    pub fn parse(detail: &str) -> Self {
        let mut lines = detail.lines();
        let mut p = Self {
            msg: lines.next().unwrap_or("").into(),
            ..Self::default()
        };
        for l in lines {
            match l.split_once('=') {
                Some(("key", v)) => p.key = v.into(),
                Some(("wrong", v)) => p.wrong = v == "1",
                Some(("password", v)) => p.password = v == "1",
                _ => {}
            }
        }
        p
    }
}

impl core::fmt::Display for Passphrase {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl core::error::Error for Passphrase {}

/// Parsed `UNKNOWN_HOST_KEY` detail: a server host key nobody trusted yet (first connect).
/// The host asks "trust it?"; yes = reopen with [`HostKey::trust_secret`] as the `open` secret.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostKey {
    pub msg: String,
    /// The server as its known-hosts entry names it (`host`, `[host]:port`).
    pub host: String,
    /// Key type (`ssh-ed25519`, ...).
    pub key_type: String,
    /// `SHA256:<base64>`.
    pub fingerprint: String,
}

/// `open` secret prefix: "the user trusts this fingerprint". Starts with a control char no
/// typed passphrase has (the prompts take one line of text).
const TRUST: &str = "\u{1}trust-host-key=";

impl HostKey {
    /// Plugin side: the detail text.
    pub fn detail(&self) -> String {
        alloc::format!(
            "{}\nhost={}\ntype={}\nfp={}",
            clean(&self.msg),
            clean(&self.host),
            clean(&self.key_type),
            clean(&self.fingerprint)
        )
    }

    /// Host side: parse a detail text.
    pub fn parse(detail: &str) -> Self {
        let mut lines = detail.lines();
        let mut k = Self {
            msg: lines.next().unwrap_or("").into(),
            ..Self::default()
        };
        for l in lines {
            match l.split_once('=') {
                Some(("host", v)) => k.host = v.into(),
                Some(("type", v)) => k.key_type = v.into(),
                Some(("fp", v)) => k.fingerprint = v.into(),
                _ => {}
            }
        }
        k
    }

    /// Host side: the `open` secret saying the user trusts this key.
    pub fn trust_secret(&self) -> String {
        alloc::format!("{TRUST}{}", self.fingerprint)
    }

    /// Plugin side: the fingerprint an `open` secret trusts (None: a passphrase / password).
    pub fn trusted(secret: &str) -> Option<&str> {
        secret.strip_prefix(TRUST)
    }
}

impl core::fmt::Display for HostKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl core::error::Error for HostKey {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn host_key_round_trip() {
        let k = HostKey {
            msg: "unknown\thost key".into(),
            host: "[h]:2222".into(),
            key_type: "ssh-ed25519".into(),
            fingerprint: "SHA256:abc\n".into(),
        };
        let d = k.detail();
        assert_eq!(
            d,
            "unknown host key\nhost=[h]:2222\ntype=ssh-ed25519\nfp=SHA256:abc "
        );
        let back = HostKey::parse(&d);
        assert_eq!(back.fingerprint, "SHA256:abc ");
        assert_eq!(alloc::format!("{back}"), "unknown host key");
        assert_eq!(HostKey::trusted(&back.trust_secret()), Some("SHA256:abc "));
        assert_eq!(HostKey::trusted("my passphrase"), None);
        let plain = HostKey {
            msg: "m".into(),
            ..HostKey::default()
        };
        assert_eq!(HostKey::parse("m\nx=1"), plain);
    }

    #[test]
    fn round_trip_and_plain() {
        let e = Expired {
            msg: "creds for p\texpired".into(),
            login: vec!["aws".into(), "sso".into(), "login".into(), "a\nb".into()],
            install: Some("get it".into()),
            edit: None,
        };
        let d = e.detail();
        assert_eq!(
            d,
            "creds for p expired\nlogin=aws\tsso\tlogin\ta b\ninstall=get it"
        );
        let back = Expired::parse(&d);
        assert_eq!(back.msg, "creds for p expired");
        assert_eq!(back.login, ["aws", "sso", "login", "a b"]);
        assert_eq!(back.install.as_deref(), Some("get it"));
        assert_eq!(back.edit, None);
        // edit= (a bookmark to fix), alone or with the rest; old parsers ignore the key.
        let fix = Expired {
            msg: "ssh login refused".into(),
            edit: Some("pve://lab\nx".into()),
            ..Default::default()
        };
        assert_eq!(fix.detail(), "ssh login refused\nedit=pve://lab x");
        let back = Expired::parse(&fix.detail());
        assert_eq!(back.edit.as_deref(), Some("pve://lab x"));
        assert!(back.login.is_empty() && back.install.is_none());
        let all = Expired {
            edit: Some("pve://lab".into()),
            ..e
        };
        assert_eq!(
            Expired::parse(&all.detail()),
            Expired {
                msg: "creds for p expired".into(),
                login: vec!["aws".into(), "sso".into(), "login".into(), "a b".into()],
                ..all.clone()
            }
        );
        let plain = Expired::parse("just text\nother=1");
        assert_eq!((plain.msg.as_str(), plain.login.len()), ("just text", 0));
        assert_eq!(Expired::parse(""), Expired::default());
        let bare = Expired {
            msg: "m".into(),
            ..Default::default()
        };
        assert_eq!(bare.detail(), "m");
        assert_eq!(alloc::format!("{bare}"), "m");
    }

    #[test]
    fn passphrase_round_trip() {
        let p = Passphrase {
            msg: "key\tencrypted".into(),
            key: "C:\\k\nx".into(),
            wrong: true,
            password: false,
        };
        let d = p.detail();
        assert_eq!(d, "key encrypted\nkey=C:\\k x\nwrong=1");
        let back = Passphrase::parse(&d);
        assert_eq!((back.key.as_str(), back.wrong), ("C:\\k x", true));
        assert_eq!(alloc::format!("{back}"), "key encrypted");
        let first = Passphrase {
            wrong: false,
            ..back
        };
        assert_eq!(Passphrase::parse(&first.detail()), first);
        assert!(!Passphrase::parse("m\nwrong=0\nx=1").wrong);
        let login = Passphrase {
            password: true,
            ..first
        };
        assert!(login.detail().ends_with("\npassword=1"));
        assert_eq!(Passphrase::parse(&login.detail()), login);
    }
}

//! Per-container SSH logins (`SSH login...` on a CT folder): `pve-logins.toml` next to
//! `pve.toml` (env `COMMANDER_PVE_LOGINS`), `[<bookmark>.<vmid>]` + `user`, `password`. Written
//! atomically (temp file + rename), 0600 on unix. Passwords are `Zeroizing` and never reach
//! errors or `Debug`.
use commander_plugin_abi::url;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use zeroize::Zeroizing;

/// One container's login.
#[derive(Clone, PartialEq, Eq)]
pub struct Login {
    pub user: String,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Login")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// A POSIX portable user name: `[A-Za-z0-9._][A-Za-z0-9._-]*` with an optional trailing `$`
/// (safe in an ssh destination and in the Windows askpass helper's prompt match).
pub fn valid_user(u: &str) -> bool {
    let name = u.strip_suffix('$').unwrap_or(u);
    let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'_';
    match name.as_bytes() {
        [first, rest @ ..] => ok(*first) && rest.iter().all(|&b| ok(b) || b == b'-'),
        [] => false,
    }
}

/// The logins file.
#[derive(Debug, Clone)]
pub struct Logins {
    path: PathBuf,
}

/// One writer at a time in this process (read-modify-write).
static WRITE: Mutex<()> = Mutex::new(());

impl Logins {
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// `COMMANDER_PVE_LOGINS`, else `pve-logins.toml` next to Commander's config.toml.
    pub fn default_file() -> Option<Self> {
        url::config_file("COMMANDER_PVE_LOGINS", "pve-logins.toml").map(Self::at)
    }

    fn table(&self) -> Result<toml::Table, String> {
        let name = self.path.display();
        match url::read_optional(&self.path)? {
            None => Ok(toml::Table::new()),
            Some(t) => toml::from_str(&t).map_err(|e| format!("{name}: {}", e.message())),
        }
    }

    /// The login of `<bookmark>.<vmid>`.
    pub fn get(&self, bookmark: &str, vmid: u32) -> Result<Option<Login>, String> {
        let t = self.table()?;
        let Some(e) = t
            .get(bookmark)
            .and_then(|b| b.get(vmid.to_string()))
            .and_then(|e| e.as_table())
        else {
            return Ok(None);
        };
        let s = |k: &str| e.get(k).and_then(|v| v.as_str()).unwrap_or("");
        let user = s("user");
        Ok(valid_user(user).then(|| Login {
            user: user.to_owned(),
            password: Zeroizing::new(s("password").to_owned()),
        }))
    }

    /// Sets (`Some`) or clears (`None`) the login of `<bookmark>.<vmid>`.
    pub fn set(&self, bookmark: &str, vmid: u32, login: Option<&Login>) -> Result<(), String> {
        let _w = WRITE.lock().unwrap_or_else(PoisonError::into_inner);
        let mut t = self.table()?;
        let id = vmid.to_string();
        match login {
            Some(l) => {
                let b = t
                    .entry(bookmark)
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                let Some(b) = b.as_table_mut() else {
                    return Err(format!(
                        "{}: [{bookmark}] is not a table",
                        self.path.display()
                    ));
                };
                let mut e = toml::Table::new();
                e.insert("user".into(), l.user.clone().into());
                e.insert("password".into(), l.password.as_str().into());
                b.insert(id, e.into());
            }
            None => {
                if let Some(b) = t.get_mut(bookmark).and_then(|b| b.as_table_mut()) {
                    b.remove(&id);
                    if b.is_empty() {
                        t.remove(bookmark);
                    }
                }
            }
        }
        let text = Zeroizing::new(toml::to_string(&t).map_err(|e| e.to_string())?);
        write_private(&self.path, text.as_bytes())
            .map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

/// `data` into `path` atomically (a temp file in the same dir, then rename over it); the file
/// is created 0600 on unix.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    let dir = dir.unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".pve-logins.")
        .suffix(".tmp")
        .tempfile_in(dir)?;
    std::io::Write::write_all(&mut tmp, data)?;
    tmp.as_file().sync_all()?;
    // tempfile creates 0600 on unix; persist = rename (replaces an existing file).
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(u: &str, p: &str) -> Login {
        Login {
            user: u.into(),
            password: Zeroizing::new(p.into()),
        }
    }

    #[test]
    fn set_get_clear() {
        let d = tempfile::tempdir().unwrap();
        let l = Logins::at(d.path().join("sub").join("pve-logins.toml"));
        assert_eq!(l.get("lab", 201).unwrap(), None, "no file = none");
        l.set("lab", 201, Some(&login("app", "p\"w'=#\n"))).unwrap();
        l.set("lab", 202, Some(&login("b", "x"))).unwrap();
        l.set("other", 201, Some(&login("c", "y"))).unwrap();
        assert_eq!(l.get("lab", 201).unwrap(), Some(login("app", "p\"w'=#\n")));
        assert_eq!(l.get("other", 201).unwrap(), Some(login("c", "y")));
        l.set("lab", 201, Some(&login("app2", "z"))).unwrap();
        assert_eq!(l.get("lab", 201).unwrap().unwrap().user, "app2", "replaced");
        l.set("lab", 201, None).unwrap();
        l.set("lab", 202, None).unwrap();
        assert_eq!(l.get("lab", 201).unwrap(), None);
        let text = std::fs::read_to_string(&l.path).unwrap();
        assert!(
            !text.contains("[lab"),
            "empty bookmark table dropped: {text}"
        );
        l.set("nope", 1, None).unwrap();
        // No temp files left behind.
        let left: Vec<_> = std::fs::read_dir(d.path().join("sub"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left, ["pve-logins.toml"], "{left:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(&l.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o600);
        }
        // Debug never shows the password.
        let s = format!("{:?}", login("u", "hunter2"));
        assert!(!s.contains("hunter2") && s.contains("\"u\""), "{s}");
    }

    #[test]
    fn bad_files_and_users() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("l.toml");
        std::fs::write(&p, "[lab\n").unwrap();
        let l = Logins::at(p.clone());
        assert!(l.get("lab", 1).is_err());
        assert!(
            l.set("lab", 1, None).is_err(),
            "a broken file is never overwritten"
        );
        std::fs::write(&p, "lab = 5\n[x.7]\nuser = \"-oProxy\"\n").unwrap();
        assert_eq!(l.get("lab", 1).unwrap(), None);
        assert_eq!(l.get("x", 7).unwrap(), None, "an unusable user is no login");
        assert!(
            l.set("lab", 1, Some(&login("u", "p"))).is_err(),
            "lab is no table"
        );
        for ok in ["root", "app_user", "a.b-c", "_svc", "host$", "9x"] {
            assert!(valid_user(ok), "{ok}");
        }
        for bad in [
            "", "-x", "a b", "a@b", "a\nb", "a&b", "a|b", "a(b", "a)b", "a%b", "a!b", "a=b", "a^b",
            "a\"b", "a<b", "a>b", "$", "a$b", "ä", "a/b", "a:b",
        ] {
            assert!(!valid_user(bad), "{bad:?}");
        }
        assert!(
            Logins::default_file().is_none_or(|l| l.path.ends_with("pve-logins.toml")
                || std::env::var_os("COMMANDER_PVE_LOGINS").is_some())
        );
    }
}

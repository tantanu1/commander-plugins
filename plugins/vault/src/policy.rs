//! Vault rules (pure, no I/O): passphrase rule, idle auto-lock, default vault folder.
//! Keeping vault-inner paths out of everything persisted is the host's (`[vfs] sensitive`).
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Shortest passphrase (design 6: a simple length rule).
pub const MIN_PASS: usize = 12;

/// What is wrong with a new passphrase typed twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassProblem {
    TooShort,
    Mismatch,
}

/// `None` when `pass` (typed again as `again`) may become a passphrase.
pub fn new_pass_problem(pass: &str, again: &str) -> Option<PassProblem> {
    if pass.chars().count() < MIN_PASS {
        Some(PassProblem::TooShort)
    } else if pass != again {
        Some(PassProblem::Mismatch)
    } else {
        None
    }
}

/// Auto-lock is due: the last vault operation (`last`) is at least `limit` ago.
pub fn idle_expired(last: Option<Instant>, now: Instant, limit: Duration) -> bool {
    idle_left(last, now, limit) == Some(Duration::ZERO)
}

/// Time until the auto-lock (zero: due now); `None` without any vault operation yet.
pub fn idle_left(last: Option<Instant>, now: Instant, limit: Duration) -> Option<Duration> {
    last.map(|l| limit.saturating_sub(now.saturating_duration_since(l)))
}

/// Default parent folder for new vaults (design 4b), from environment lookup `env`.
pub fn default_parent_in(env: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let var = |k| env(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        var("APPDATA")?
    } else if cfg!(target_os = "macos") {
        var("HOME")?.join("Library").join("Application Support")
    } else {
        var("XDG_DATA_HOME").or_else(|| Some(var("HOME")?.join(".local").join("share")))?
    };
    Some(base.join("commander").join("vaults"))
}

/// [`default_parent_in`] for this process.
pub fn default_parent() -> Option<PathBuf> {
    default_parent_in(|k| std::env::var_os(k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn passphrase_rule() {
        assert_eq!(
            new_pass_problem("short", "short"),
            Some(PassProblem::TooShort)
        );
        assert_eq!(
            new_pass_problem("ünïcödé-chars", "ünïcödé-chars"),
            None,
            "chars, not bytes"
        );
        assert_eq!(
            new_pass_problem("ünïcödé", "ünïcödé"),
            Some(PassProblem::TooShort)
        );
        assert_eq!(
            new_pass_problem("twelve chars", "twelve charz"),
            Some(PassProblem::Mismatch)
        );
        assert_eq!(new_pass_problem("twelve chars", "twelve chars"), None);
    }

    #[test]
    fn idle_timer() {
        let t0 = Instant::now();
        let h = Duration::from_secs(3600);
        assert!(!idle_expired(None, t0, h), "no vault op yet");
        assert_eq!(idle_left(None, t0, h), None);
        assert!(!idle_expired(
            Some(t0),
            t0 + Duration::from_secs(59 * 60),
            h
        ));
        assert_eq!(
            idle_left(Some(t0), t0 + Duration::from_secs(59 * 60), h),
            Some(Duration::from_secs(60))
        );
        assert!(idle_expired(Some(t0), t0 + h, h));
        assert!(idle_expired(Some(t0), t0 + 2 * h, h));
        // A clock that reads earlier than `last` (another thread stamped it after `now`).
        assert!(!idle_expired(Some(t0 + h), t0, h));
    }

    #[test]
    fn default_parent_per_os() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| OsString::from(v))
            }
        };
        let all = env(&[("APPDATA", "/ad"), ("HOME", "/h"), ("XDG_DATA_HOME", "/x")]);
        let want = if cfg!(windows) {
            Path::new("/ad").to_path_buf()
        } else if cfg!(target_os = "macos") {
            Path::new("/h").join("Library").join("Application Support")
        } else {
            Path::new("/x").to_path_buf()
        };
        let want = want.join("commander").join("vaults");
        assert_eq!(default_parent_in(all), Some(want));
        assert_eq!(default_parent_in(env(&[])), None);
        if cfg!(all(unix, not(target_os = "macos"))) {
            let home = env(&[("HOME", "/h"), ("XDG_DATA_HOME", "")]);
            let want = Path::new("/h/.local/share/commander/vaults");
            assert_eq!(default_parent_in(home).as_deref(), Some(want));
        }
        assert!(default_parent().is_none_or(|p| p.ends_with("vaults")));
    }
}

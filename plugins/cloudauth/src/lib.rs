//! What the cloud drive plugins (gdrive, onedrive) share: the HTTP layer ([`http`]), OAuth
//! loopback sign-in and the account file ([`auth`]), the access token cache ([`cache`]).
//! Each plugin's strings come in through its [`Provider`].
pub mod auth;
pub mod cache;
pub mod http;

use commander_plugin_abi::{self as abi, glue::Error};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Root pseudo folder: opening it (or its right-click action) starts a browser sign-in.
pub const SIGN_IN: &str = "<Sign in>";

/// What differs between the plugins in the shared messages and sign-in handling.
pub struct Provider {
    /// Plugin id: message prefix (`gdrive: ...`).
    pub name: &'static str,
    /// Product name (`Google Drive`).
    pub service: &'static str,
    /// Token endpoint error codes that mean "sign in again".
    pub expired: &'static [&'static str],
    /// Drop the trailing `: ` of a refusal without a description.
    pub trim_refusal: bool,
    /// Add the redirect's `error_description` to its refusal.
    pub redirect_description: bool,
}

impl Provider {
    /// `<name>: <msg>` with status `st`.
    fn err(&self, st: abi::Status, msg: impl std::fmt::Display) -> Error {
        Error::new(st, format!("{}: {msg}", self.name))
    }
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// RFC 3339 / ISO 8601 UTC (`2024-01-02T03:04:05[.123]Z`) -> unix ns.
pub fn parse_time(s: &str) -> Option<i64> {
    let n = |a: usize, b: usize| s.get(a..b)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, se) = (
        n(0, 4)?,
        n(5, 7)?,
        n(8, 10)?,
        n(11, 13)?,
        n(14, 16)?,
        n(17, 19)?,
    );
    let frac = s
        .get(19..)
        .and_then(|f| f.strip_prefix('.'))
        .map_or(0, |f| {
            let digits: String = f.chars().take_while(char::is_ascii_digit).take(9).collect();
            format!("{digits:0<9}").parse().unwrap_or(0)
        });
    let days = abi::time::days_from_civil(y, mo, d);
    Some(((days * 86_400 + h * 3600 + mi * 60 + se) * 1_000_000_000) + frac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert_eq!(parse_time("1970-01-01T00:00:01Z"), Some(1_000_000_000));
        assert_eq!(
            parse_time("1970-01-01T00:00:00.5Z"),
            Some(500_000_000),
            "fraction"
        );
        assert_eq!(parse_time("bad"), None);
    }
}

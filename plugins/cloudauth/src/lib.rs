//! What the cloud drive plugins (gdrive, onedrive) share: the HTTP layer ([`http`]), OAuth
//! loopback sign-in and the account file ([`auth`]), the access token cache ([`cache`]), request
//! retries ([`request`]), resuming downloads ([`download`]).
//! Each plugin's strings come in through its [`Provider`].
pub mod auth;
pub mod cache;
pub mod download;
pub mod http;
pub mod request;

use commander_plugin_abi::{self as abi, glue::Error};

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
    /// The error for a refused request: (what was asked, HTTP status, answer text).
    pub http_err: fn(&str, u16, &str) -> Error,
    /// An answer (HTTP status, text) besides 429 that means "too fast, try again later".
    pub limited: fn(u16, &str) -> bool,
}

impl Provider {
    /// `<name>: <msg>` with status `st`.
    fn err(&self, st: abi::Status, msg: impl std::fmt::Display) -> Error {
        Error::new(st, format!("{}: {msg}", self.name))
    }
}

/// Where a mount path points.
#[derive(Debug, PartialEq, Eq)]
pub enum At<'a> {
    Accounts,
    SignIn,
    /// (account, path in it; "" = its root).
    Drive(&'a str, &'a str),
}

pub fn at(full: &str) -> At<'_> {
    match full.split_once('/') {
        _ if full.is_empty() => At::Accounts,
        None if full == SIGN_IN => At::SignIn,
        Some((SIGN_IN, _)) => At::SignIn,
        None => At::Drive(full, ""),
        Some((a, p)) => At::Drive(a, p),
    }
}

pub use abi::lock;
pub use abi::time::parse_rfc3339 as parse_time;

/// A service without anything special.
#[cfg(test)]
const TEST: Provider = Provider {
    name: "p",
    service: "P",
    expired: &[],
    trim_refusal: false,
    redirect_description: false,
    http_err: |what, status, _| Error::new(abi::IO, format!("{what}: {status}")),
    limited: |_, _| false,
};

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

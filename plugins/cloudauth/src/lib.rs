//! What the cloud drive plugins (gdrive, onedrive) share: the HTTP layer ([`http`]), OAuth
//! loopback sign-in and the account file ([`auth`]), the access token cache ([`cache`]).
//! Each plugin's strings come in through its [`Provider`].
pub mod auth;
pub mod cache;
pub mod http;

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
}

impl Provider {
    /// `<name>: <msg>` with status `st`.
    fn err(&self, st: abi::Status, msg: impl std::fmt::Display) -> Error {
        Error::new(st, format!("{}: {msg}", self.name))
    }
}

pub use abi::lock;
pub use abi::time::parse_rfc3339 as parse_time;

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

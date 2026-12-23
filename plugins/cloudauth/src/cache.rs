//! Access tokens per account over the account file, refreshed once however many ask.
use crate::auth::{self, Accounts, Tokens};
use crate::{Provider, SIGN_IN, lock};
use commander_plugin_abi::{self as abi, glue::Result};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A cached access token.
struct Access {
    token: String,
    until: Instant,
}

/// The sign-ins of one mount.
pub struct TokenCache {
    provider: &'static Provider,
    /// The account file.
    file: Option<PathBuf>,
    /// Access tokens (locked only to read / store one).
    access: Mutex<HashMap<String, Access>>,
    /// Held across a token refresh / sign-in / sign-out (refresh token rotation stays in order).
    refreshing: Mutex<()>,
}

impl TokenCache {
    pub fn new(provider: &'static Provider, file: Option<PathBuf>) -> Self {
        Self {
            provider,
            file,
            access: Mutex::default(),
            refreshing: Mutex::default(),
        }
    }

    fn path(&self) -> Result<&PathBuf> {
        self.file.as_ref().ok_or_else(|| {
            self.provider
                .err(abi::IO, "no config folder for the sign-ins")
        })
    }

    pub fn accounts(&self) -> Result<Accounts> {
        auth::load_accounts(self.path()?)
    }

    pub fn cached(&self, acct: &str) -> Option<String> {
        let map = lock(&self.access);
        let a = map.get(acct).filter(|a| a.until > Instant::now())?;
        Some(a.token.clone())
    }

    /// Access token of `acct`; `refused` = the token the last try sent and got a 401 for
    /// (refresh, unless another request already did: then its new token). `refresh` swaps the
    /// refresh token for new tokens. A refresh blocks other refreshes, not requests with a
    /// valid cached token.
    pub fn token(
        &self,
        acct: &str,
        refused: Option<&str>,
        refresh: impl FnOnce(&str) -> Result<Tokens>,
    ) -> Result<String> {
        let usable = |t: &String| refused != Some(t.as_str());
        if let Some(t) = self.cached(acct).filter(usable) {
            return Ok(t);
        }
        let _r = lock(&self.refreshing);
        if let Some(t) = self.cached(acct).filter(usable) {
            return Ok(t); // another thread just refreshed it
        }
        let expired = || {
            self.provider.err(
                abi::AUTH_EXPIRED,
                format_args!("{acct}: signed out or expired: open {SIGN_IN} to sign in again"),
            )
        };
        let rt = self.accounts()?.remove(acct).ok_or_else(expired)?;
        let t = refresh(&rt).map_err(|e| match e.status {
            abi::AUTH_EXPIRED => expired(),
            _ => e,
        })?;
        if let Some(new) = t.refresh.filter(|n| *n != rt) {
            auth::update_accounts(self.provider, self.path()?, |a| {
                // signed out meanwhile: stays out
                if let Some(old) = a.get_mut(acct) {
                    *old = new;
                }
            })?;
        }
        self.remember(acct, t.access.clone(), t.expires);
        Ok(t.access)
    }

    /// Cache an access token until 2 min before it expires.
    fn remember(&self, acct: &str, token: String, expires: Instant) {
        let until = expires
            .checked_sub(Duration::from_secs(120))
            .unwrap_or(expires);
        lock(&self.access).insert(acct.to_owned(), Access { token, until });
    }

    /// Store a sign-in of `acct`.
    pub fn sign_in(
        &self,
        acct: &str,
        refresh: String,
        access: String,
        expires: Instant,
    ) -> Result<()> {
        let _r = lock(&self.refreshing);
        auth::update_accounts(self.provider, self.path()?, |a| {
            a.insert(acct.to_owned(), refresh)
        })?;
        self.remember(acct, access, expires);
        Ok(())
    }

    /// Forget `acct`'s tokens; NOT_FOUND if it has none stored.
    pub fn sign_out(&self, acct: &str) -> Result<()> {
        let _r = lock(&self.refreshing);
        lock(&self.access).remove(acct);
        match auth::update_accounts(self.provider, self.path()?, |a| a.remove(acct))? {
            Some(_) => Ok(()),
            None => Err(self
                .provider
                .err(abi::NOT_FOUND, format_args!("{acct}: no such account"))),
        }
    }
}

/// Waits `d` in short `sleep`s; `false` = cancelled meanwhile.
pub fn wait(sleep: fn(Duration), d: Duration, cancelled: &dyn Fn() -> bool) -> bool {
    let step = Duration::from_millis(250);
    let mut left = d;
    while !left.is_zero() {
        if cancelled() {
            return false;
        }
        sleep(left.min(step));
        left = left.saturating_sub(step);
    }
    true
}

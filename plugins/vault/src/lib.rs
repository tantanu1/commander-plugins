//! Vault plugin (`vault://`, docs/VAULT-PLUGIN-DESIGN.md): encrypted folders browsed like
//! any panel, an official in-process plugin with `[vfs] sensitive = true`. Threat model:
//! docs/VAULT-DESIGN.md. The on-disk format, crypto constants, HKDF info strings and the
//! `Commander-Vault-<hex>` TPM key names are byte-identical to the built-in vault it
//! replaces (golden fixtures: tests/fixtures).
//!
//! Layers: [`UnlockedVault`] (one open vault folder: crypto, catalog, crash-safe commits),
//! the process-wide [`registry`] (known vaults from [`list`], unlocked vaults by name, last
//! activity), [`fs::VaultFs`] (the glue `Fs`: one per mount, `vault://` or `vault://<name>`),
//! [`actions`] (forms through the host's secure UI) and [`life`] (idle timer, host events,
//! process hardening). Everything blocks: worker threads only (except `life::Ev`).
//!
//! Secrets: passphrases and plaintext only ever pass as borrowed host buffers (`&str` /
//! `&[u8]` of the open config, form values and read / write streams) or in `Zeroizing` /
//! locked memory; never a `String`, `format!` or plain `Vec` (design Risks 3).
pub mod actions;
mod backup;
mod crypto;
mod format;
pub mod fs;
pub mod life;
pub mod list;
mod manage;
pub mod platform;
mod policy;
pub mod registry;
mod store;
#[cfg(test)]
mod tests;

use commander_plugin_abi::{self as abi, glue};
pub use crypto::{KdfParams, base32_decode, base32_encode, padme};
pub use manage::{Deleted, HeaderInfo, header_info};
pub use policy::{
    MIN_PASS, PassProblem, default_parent, idle_expired, idle_left, new_pass_problem,
};
pub use registry::{
    KnownVault, add_known, any_unlocked, copy, create, delete_vault, export, export_backup,
    folder_of, forget, import, import_backup, is_unlocked, known, last_activity, lock, lock_all,
    unlock, unlock_with_recovery, valid_name, with,
};
pub use store::{EDIT_CAP, UnlockedVault, VIEW_CAP};

use std::io;
use zeroize::Zeroizing;

/// `list_next` with the pinned row: the glue has no attrs field for it, so [`fs::VaultFs`]
/// marks `<New vault>` with the icon hint [`fs::PINNED_ICON`] and this wrapper turns that
/// into `ATTR_PINNED` (icon cleared) in the entries the glue just wrote.
unsafe extern "C" fn list_next(
    it: abi::Handle,
    buf: *mut abi::Entry,
    entry_size: usize,
    cap: usize,
    n: *mut usize,
) -> abi::Status {
    let inner = BASE.list_next.expect("glue list_next");
    // SAFETY: forwarded host call (same contract).
    let st = unsafe { inner(it, buf, entry_size, cap, n) };
    let attrs_end = core::mem::offset_of!(abi::Entry, attrs) + size_of::<u32>();
    if st != abi::OK || n.is_null() || buf.is_null() || entry_size < attrs_end {
        return st;
    }
    let pinned = fs::PINNED_ICON << abi::ATTR_ICON_SHIFT;
    // SAFETY: OK = `*n` entries of `entry_size` bytes were just written to `buf` (each covers
    // `attrs`, checked above); unaligned access as the stride may be any size.
    unsafe {
        for i in 0..*n {
            let e = buf.cast::<u8>().add(i * entry_size).cast::<abi::Entry>();
            let attrs = (&raw mut (*e).attrs).read_unaligned();
            if attrs & abi::ATTR_ICON_MASK == pinned {
                let a = (attrs & !abi::ATTR_ICON_MASK) | abi::ATTR_PINNED;
                (&raw mut (*e).attrs).write_unaligned(a);
            }
        }
    }
    st
}

const BASE: abi::Vfs = glue::vtable_ext::<fs::VaultFs>();

commander_plugin_abi::export_vfs!(
    fs::VaultFs,
    abi::Vfs {
        list_next: Some(list_next),
        ..BASE
    },
    glue::commands::<fs::VaultFs>(),
    glue::events::<life::Ev>(),
    requires = abi::HOST_SECURE_UI
);

/// A line in the host log (never a secret or a vault-inner path).
pub(crate) fn log(level: i32, msg: &str) {
    if let Some(h) = abi::host::host()
        && let Some(f) = h.log
    {
        // SAFETY: host fn; `msg` lives for the call.
        unsafe { f(h.ctx, level, abi::Str::new(msg)) };
    }
}

/// What went wrong. Wrong passphrase and a missing device key are one variant on purpose
/// (no oracle); a device factor that can't be read at all is [`Error::DeviceKey`] (it fails
/// before the passphrase is tried, so it says nothing about the passphrase).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wrong passphrase or not {}", platform::DEVICE)]
    WrongKey,
    /// The device factor (TPM key / Keychain item) can't be read: retyping won't help.
    #[error(
        "can't read the binding to {dev} ({0}); use \"Unlock with recovery key\"",
        dev = platform::DEVICE
    )]
    DeviceKey(io::Error),
    #[error("vault data is damaged or was tampered with")]
    Corrupt,
    #[error("not a vault")]
    NotAVault,
    #[error("vault format from a newer Commander")]
    Version,
    #[error("vault {0} is locked")]
    Locked(String),
    #[error("not found in the vault")]
    NotFound,
    #[error("already exists")]
    Exists,
    #[error("invalid name")]
    BadName,
    #[error("not a folder")]
    NotADir,
    #[error("is a folder")]
    IsADir,
    #[error("folder not empty")]
    NotEmpty,
    #[error("file too large ({size} bytes; limit {cap})")]
    TooLarge { size: u64, cap: u64 },
    #[error("cancelled")]
    Cancelled,
    #[error("vault is open in another Commander window")]
    InUse,
    /// A concurrent passphrase change / recovery rewrote the header first.
    #[error("the vault's passphrase changed meanwhile; try again")]
    PassChanged,
    /// Commander's config.toml does not parse: the legacy vault list is not imported yet.
    #[error(
        "config.toml has an error: your vaults from it will be imported once it is fixed ({0})"
    )]
    LegacyConfig(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl From<Error> for io::Error {
    /// Keeps the vault error as the payload.
    fn from(e: Error) -> Self {
        use io::ErrorKind as K;
        let kind = match &e {
            Error::Io(io) => return io::Error::new(io.kind(), e),
            Error::WrongKey | Error::Locked(_) | Error::DeviceKey(_) => K::PermissionDenied,
            Error::Corrupt | Error::NotAVault | Error::Version => K::InvalidData,
            Error::NotFound => K::NotFound,
            Error::Exists => K::AlreadyExists,
            Error::BadName => K::InvalidInput,
            Error::NotADir => K::NotADirectory,
            Error::IsADir => K::IsADirectory,
            Error::NotEmpty => K::DirectoryNotEmpty,
            Error::TooLarge { .. } => K::FileTooLarge,
            Error::Cancelled => K::Interrupted,
            Error::InUse | Error::PassChanged => K::ResourceBusy,
            Error::LegacyConfig(_) => K::InvalidData,
        };
        io::Error::new(kind, e)
    }
}

/// The `NEED_PASSPHRASE` detail for vault `name` (header: message, `key=`, `wrong=1`,
/// `alt=<action>\t<label>`: the password dialog's "Forgot passphrase?" link).
pub(crate) fn need_passphrase(name: &str, wrong: bool) -> glue::Error {
    let mut d = abi::auth::Passphrase {
        msg: format!("Vault {name} is locked"),
        key: name.to_owned(),
        wrong,
        password: false,
    }
    .detail();
    d.push_str("\nalt=recover\tForgot passphrase?");
    glue::Error::new(abi::NEED_PASSPHRASE, d)
}

impl From<Error> for glue::Error {
    /// docs/VAULT-PLUGIN-DESIGN.md 5. `WrongKey` without a vault name (the mount knows it and
    /// maps to `NEED_PASSPHRASE wrong=1` itself) is AUTH.
    fn from(e: Error) -> Self {
        let st = match &e {
            Error::Locked(name) => return need_passphrase(name, false),
            Error::WrongKey => abi::AUTH,
            // Not AUTH: the host must show it, not ask for the passphrase again.
            Error::InUse | Error::DeviceKey(_) => abi::DENIED,
            Error::TooLarge { .. } | Error::BadName | Error::NotADir | Error::IsADir => {
                abi::INVALID
            }
            Error::Corrupt
            | Error::NotAVault
            | Error::Version
            | Error::PassChanged
            | Error::LegacyConfig(_) => abi::IO,
            Error::NotFound => abi::NOT_FOUND,
            Error::NotEmpty => abi::NOT_EMPTY,
            Error::Exists => abi::EXISTS,
            Error::Cancelled => abi::CANCELLED,
            Error::Io(io) => match io.kind() {
                io::ErrorKind::NotFound => abi::NOT_FOUND,
                io::ErrorKind::PermissionDenied => abi::DENIED,
                io::ErrorKind::AlreadyExists => abi::EXISTS,
                _ => abi::IO,
            },
        };
        glue::Error::new(st, e.to_string())
    }
}

/// 256-bit recovery key; shown once as grouped base32 (`ABCD-EFGH-...`, 13 groups).
pub struct RecoveryKey(Zeroizing<[u8; 32]>);

impl RecoveryKey {
    fn random() -> Result<Self, Error> {
        Ok(Self(crypto::random_key()?))
    }

    fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Grouped base32 for display / copy.
    pub fn display(&self) -> Zeroizing<String> {
        let s = Zeroizing::new(base32_encode(&self.0[..]));
        let mut out = Zeroizing::new(String::with_capacity(s.len() + s.len() / 4));
        for (i, c) in s.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    /// The last group of [`Self::display`] (the "type it to confirm" check).
    pub fn last_group(&self) -> Zeroizing<String> {
        let d = self.display();
        Zeroizing::new(d.rsplit('-').next().unwrap_or_default().to_owned())
    }

    /// Parse what the user typed (case, `-` and spaces ignored). [`Error::WrongKey`] if it
    /// is not 32 bytes of base32.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let b = base32_decode(s).ok_or(Error::WrongKey)?;
        let arr: [u8; 32] = b[..].try_into().map_err(|_| Error::WrongKey)?;
        Ok(Self(Zeroizing::new(arr)))
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

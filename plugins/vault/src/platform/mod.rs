//! OS hooks of the vault plugin (docs/VAULT-DESIGN.md 2): the TPM device secret and locked
//! key memory (`commander_plugin_abi::secmem`). Process hardening and the sleep / screen-lock
//! signals are host services now (`host::secure_session`, `cmdr_events`). The OS code lives
//! behind `#[cfg]` in the submodules.
use std::io;
use std::sync::OnceLock;
use zeroize::Zeroizing;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as sys;

#[cfg(not(any(unix, windows)))]
mod other;
#[cfg(not(any(unix, windows)))]
use other as sys;

/// A TPM can seal a device secret here (Windows: Platform Crypto Provider). False elsewhere.
pub fn tpm_available() -> bool {
    static AVAILABLE: OnceLock<bool> = OnceLock::new();
    *AVAILABLE.get_or_init(sys::tpm_available)
}

/// Create the per-user, non-exportable TPM key `key_name` and seal `secret` to it.
/// Returns the wrapped blob stored in the vault header.
pub fn tpm_seal(key_name: &str, secret: &[u8; 32]) -> io::Result<Vec<u8>> {
    check_key_name(key_name)?;
    sys::tpm_seal(key_name, secret)
}

/// Unseal a blob from [`tpm_seal`] with TPM key `key_name`.
pub fn tpm_unseal(key_name: &str, wrapped: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    check_key_name(key_name)?;
    sys::tpm_unseal(key_name, wrapped)
}

/// Delete TPM key `key_name` (vault deleted / re-bound). Missing key = Ok.
pub fn tpm_delete(key_name: &str) -> io::Result<()> {
    check_key_name(key_name)?;
    if !tpm_available() {
        return Ok(()); // no TPM: the key cannot exist
    }
    sys::tpm_delete(key_name)
}

/// An empty name would make NCrypt create / open an ephemeral or default key.
fn check_key_name(key_name: &str) -> io::Result<()> {
    if key_name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty TPM key name",
        ));
    }
    Ok(())
}

#[cfg(not(windows))]
fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "not available on this system")
}

/// Locked, no-dump, zeroized key memory: one implementation, shared with the host
/// (`commander_plugin_abi::secmem`).
pub use commander_plugin_abi::secmem::SecretBytes;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tpm_empty_key_name_rejected() {
        let invalid = |e: io::Error| e.kind() == io::ErrorKind::InvalidInput;
        assert!(tpm_seal("", &[0; 32]).is_err_and(invalid));
        assert!(tpm_unseal("", b"x").is_err_and(invalid));
        assert!(tpm_delete("").is_err_and(invalid));
    }

    #[test]
    fn tpm_unseal_garbage_errors() {
        assert!(tpm_unseal("commander-vault-test-missing-key", b"garbage").is_err());
    }

    #[test]
    fn tpm_delete_missing_ok() {
        tpm_delete("commander-vault-test-missing-key").unwrap();
    }

    #[test]
    fn tpm_round_trip() {
        if !tpm_available() {
            return; // no TPM here (CI, Linux, macOS)
        }
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("commander-vault-test-{t:x}-{}", std::process::id());
        let secret = [7u8; 32];
        let wrapped = tpm_seal(&name, &secret);
        let unsealed = wrapped.as_ref().ok().map(|w| tpm_unseal(&name, w));
        tpm_delete(&name).unwrap();
        let wrapped = wrapped.unwrap();
        assert_ne!(&wrapped[..], &secret[..]);
        assert_eq!(*unsealed.expect("sealed").unwrap(), secret);
        assert!(
            tpm_unseal(&name, &wrapped).is_err(),
            "deleted key still unseals"
        );
    }
}

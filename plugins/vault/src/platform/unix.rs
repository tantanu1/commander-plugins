//! Unix: no TPM in v1 (Linux TPM2 / macOS Secure Enclave are v2).
use super::unsupported;
use std::io;
use zeroize::Zeroizing;

pub(super) fn tpm_available() -> bool {
    false
}

pub(super) fn tpm_seal(_key_name: &str, _secret: &[u8; 32]) -> io::Result<Vec<u8>> {
    Err(unsupported())
}

pub(super) fn tpm_unseal(_key_name: &str, _wrapped: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    Err(unsupported())
}

pub(super) fn tpm_delete(_key_name: &str) -> io::Result<()> {
    Ok(())
}

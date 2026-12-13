//! Windows: TPM via CNG (Platform Crypto Provider). Process hardening and the session-lock /
//! suspend events are the host's (docs/VAULT-PLUGIN-DESIGN.md 2).
use commander_plugin_abi as abi;
use std::ffi::c_void;
use std::io;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{NTE_BAD_KEYSET, NTE_NOT_FOUND};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_OAEP_PADDING_INFO, BCRYPT_SHA256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER,
    NCRYPT_KEY_HANDLE, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_OAEP_FLAG, NCRYPT_RSA_ALGORITHM,
    NCRYPT_SILENT_FLAG, NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt,
    NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty,
};
use windows_sys::core::HRESULT;
use zeroize::Zeroizing;

// ---- TPM (CNG Platform Crypto Provider) ----

/// An NCrypt provider or key handle, freed on drop.
struct Handle(usize);

impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: a live handle from NCryptOpenStorageProvider / NCryptOpenKey /
            // NCryptCreatePersistedKey, freed exactly once.
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

fn check(status: HRESULT) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}

fn is_missing_key(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(c) if c == NTE_BAD_KEYSET || c == NTE_NOT_FOUND)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn provider() -> io::Result<Handle> {
    let mut h = 0;
    // SAFETY: valid out pointer and a static NUL-terminated provider name.
    check(unsafe { NCryptOpenStorageProvider(&mut h, MS_PLATFORM_CRYPTO_PROVIDER, 0) })?;
    Ok(Handle(h))
}

fn open_key(prov: &Handle, name: &[u16]) -> io::Result<Handle> {
    let mut k: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: live provider handle, NUL-terminated name, valid out pointer.
    check(unsafe { NCryptOpenKey(prov.0, &mut k, name.as_ptr(), 0, NCRYPT_SILENT_FLAG) })?;
    Ok(Handle(k))
}

/// New persisted, per-user (no machine flag), non-exportable (the PCP default) RSA 2048 key.
fn create_key(prov: &Handle, name: &[u16]) -> io::Result<Handle> {
    let mut k: NCRYPT_KEY_HANDLE = 0;
    // SAFETY: live provider handle, static algorithm id, NUL-terminated name, out pointer.
    check(unsafe {
        NCryptCreatePersistedKey(prov.0, &mut k, NCRYPT_RSA_ALGORITHM, name.as_ptr(), 0, 0)
    })?;
    let key = Handle(k);
    let bits: u32 = 2048;
    // SAFETY: live key handle; the property value is a 4-byte DWORD that outlives the call.
    check(unsafe {
        NCryptSetProperty(
            key.0,
            NCRYPT_LENGTH_PROPERTY,
            (&raw const bits).cast(),
            4,
            0,
        )
    })?;
    // SAFETY: live, not yet finalized key handle.
    check(unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) })?;
    Ok(key)
}

fn oaep() -> BCRYPT_OAEP_PADDING_INFO {
    BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: null_mut(),
        cbLabel: 0,
    }
}

pub(super) fn tpm_available() -> bool {
    provider().is_ok()
}

pub(super) fn tpm_seal(key_name: &str, secret: &[u8; 32]) -> io::Result<Vec<u8>> {
    let prov = provider()?;
    let name = wide(key_name);
    let (key, created) = match open_key(&prov, &name) {
        Err(e) if is_missing_key(&e) => (create_key(&prov, &name)?, true),
        other => (other?, false),
    };
    let sealed = encrypt(&key, secret);
    if sealed.is_err() && created {
        // Don't leave a fresh, unused key behind in the TPM store.
        if let Err(e) = delete_key(key) {
            crate::log(
                abi::LOG_DEBUG,
                &format!("vault: cannot delete the unused TPM key: {e}"),
            );
        }
    }
    sealed
}

fn encrypt(key: &Handle, secret: &[u8; 32]) -> io::Result<Vec<u8>> {
    let pad = oaep();
    let pad_ptr: *const c_void = (&raw const pad).cast();
    let mut n = 0u32;
    // SAFETY: size query (null output) on a live key; input is 32 readable bytes.
    check(unsafe {
        NCryptEncrypt(
            key.0,
            secret.as_ptr(),
            32,
            pad_ptr,
            null_mut(),
            0,
            &mut n,
            NCRYPT_PAD_OAEP_FLAG,
        )
    })?;
    let mut out = vec![0u8; n as usize];
    // SAFETY: `out` has `n` writable bytes; `pad` outlives the call.
    check(unsafe {
        NCryptEncrypt(
            key.0,
            secret.as_ptr(),
            32,
            pad_ptr,
            out.as_mut_ptr(),
            n,
            &mut n,
            NCRYPT_PAD_OAEP_FLAG,
        )
    })?;
    out.truncate(n as usize);
    Ok(out)
}

pub(super) fn tpm_unseal(key_name: &str, wrapped: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    let len = u32::try_from(wrapped.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "wrapped secret too large"))?;
    let prov = provider()?;
    let key = open_key(&prov, &wide(key_name))?;
    let pad = oaep();
    let pad_ptr: *const c_void = (&raw const pad).cast();
    let flags = NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG;
    // An RSA 2048 plaintext is at most 256 bytes; big enough, wiped on drop.
    let mut out = Zeroizing::new([0u8; 512]);
    let mut n = 0u32;
    // SAFETY: `wrapped` has `len` readable bytes, `out` 512 writable ones; `pad` outlives
    // the call; live key handle.
    check(unsafe {
        NCryptDecrypt(
            key.0,
            wrapped.as_ptr(),
            len,
            pad_ptr,
            out.as_mut_ptr(),
            512,
            &mut n,
            flags,
        )
    })?;
    if n != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsealed secret has the wrong size",
        ));
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&out[..32]);
    Ok(secret)
}

pub(super) fn tpm_delete(key_name: &str) -> io::Result<()> {
    let prov = provider()?;
    let key = match open_key(&prov, &wide(key_name)) {
        Err(e) if is_missing_key(&e) => return Ok(()),
        other => other?,
    };
    delete_key(key)
}

fn delete_key(key: Handle) -> io::Result<()> {
    // Flags 0, not NCRYPT_SILENT_FLAG: the Platform Crypto Provider rejects the silent flag
    // here with NTE_BAD_FLAGS (verified on a real TPM); deleting shows no UI anyway.
    // SAFETY: live key handle. On success NCryptDeleteKey also frees it, so it must not
    // be freed again; on failure it stays ours and `Handle` frees it.
    check(unsafe { NCryptDeleteKey(key.0, 0) })?;
    std::mem::forget(key);
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn missing_key_codes() {
        use super::*;
        assert!(is_missing_key(&io::Error::from_raw_os_error(
            NTE_BAD_KEYSET
        )));
        assert!(is_missing_key(&io::Error::from_raw_os_error(NTE_NOT_FOUND)));
        assert!(!is_missing_key(&io::Error::from_raw_os_error(5)));
        assert!(check(0).is_ok());
        assert_eq!(wide("ab"), [97, 98, 0]);
    }
}

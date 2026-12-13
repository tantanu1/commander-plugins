//! Vault housekeeping that never needs the key: the plaintext header facts (Properties,
//! readable while locked) and deleting a vault folder (only the files a vault is made of).
use super::Error;
use super::crypto::KdfParams;
use super::format::{self, Header};
use super::store::{self, BLOBS, HDR, HDR_TMP, INDEX, INDEX_TMP, LOCK};
use commander_plugin_abi as abi;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Plaintext `vault.hdr` facts. The header MAC is not checked (that needs the key): for
/// display only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderInfo {
    pub version: u16,
    pub kdf: KdfParams,
    pub device_bound: bool,
}

/// `<folder>/vault.hdr` bytes; a missing header is [`Error::NotAVault`].
fn read_header(folder: &Path) -> Result<Vec<u8>, Error> {
    fs::read(folder.join(HDR)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Error::NotAVault,
        _ => Error::Io(e),
    })
}

/// The header facts of the vault in `folder`, without unlocking it.
pub fn header_info(folder: &Path) -> Result<HeaderInfo, Error> {
    let bytes = read_header(folder)?;
    let (h, _, _) = Header::parse(&bytes)?;
    Ok(HeaderInfo {
        // `Header::parse` refuses every other version, so the constant is the file's.
        version: format::VERSION,
        kdf: h.kdf,
        device_bound: h.device.is_some(),
    })
}

/// What [`delete_folder`] left behind.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Deleted {
    /// The folder itself is gone (it held only vault files).
    pub folder_removed: bool,
    /// Entries that are not part of a vault, kept where they are.
    pub kept: Vec<PathBuf>,
}

/// Only a key this module could have made (`Commander-Vault-<32 hex>`): the header is not
/// authenticated here, so a tampered one must not name some other TPM key.
fn ours(key_name: &str) -> bool {
    key_name
        .strip_prefix("Commander-Vault-")
        .is_some_and(|h| store::unhex(h).is_some())
}

fn remove_if_there(p: &Path) -> io::Result<()> {
    match fs::remove_file(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// `dir` holds a vault header (magic checked; the rest may be damaged): its bytes.
pub(super) fn vault_header(dir: &Path) -> Result<Vec<u8>, Error> {
    let bytes = read_header(dir)?;
    match bytes.starts_with(format::MAGIC) {
        true => Ok(bytes),
        false => Err(Error::NotAVault),
    }
}

/// `vault.lock`, held for the delete. Unlike opening a vault, a filesystem without file
/// locks is refused: nothing could then tell that another window has the vault open.
fn lock_for_delete(dir: &Path) -> Result<fs::File, Error> {
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK))?;
    strict_lock(f.try_lock()).map(|()| f)
}

/// A `try_lock` result for a delete: held elsewhere = [`Error::InUse`]; no locks on this
/// filesystem = an error too (never an unguarded delete).
pub(super) fn strict_lock(r: Result<(), fs::TryLockError>) -> Result<(), Error> {
    match r {
        Ok(()) => Ok(()),
        Err(fs::TryLockError::WouldBlock) => Err(Error::InUse),
        Err(fs::TryLockError::Error(e)) if e.kind() == io::ErrorKind::Unsupported => {
            Err(Error::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "no file locks on this drive: can't confirm the vault is not open elsewhere",
            )))
        }
        Err(fs::TryLockError::Error(e)) => Err(Error::Io(e)),
    }
}

/// A real folder, not a link (a link named `blobs` is never followed).
/// A real folder: not a file, a symlink or a junction.
pub(super) fn real_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// Delete the vault in `dir` for good: its TPM key (`tpm_delete`), then only the files a
/// vault consists of (blobs with hex names, the catalog, the header, the lock file), then the
/// folder if nothing else is in it. Never a recursive delete. Refuses a folder without a
/// vault header ([`Error::NotAVault`]) and a vault open elsewhere ([`Error::InUse`]).
pub(super) fn delete_folder(
    dir: &Path,
    tpm_delete: impl FnOnce(&str) -> io::Result<()>,
) -> Result<Deleted, Error> {
    let bytes = vault_header(dir)?;
    let lock = lock_for_delete(dir)?;
    // A damaged header still gets its files removed; only the TPM key is then unknown.
    let key = Header::parse(&bytes).ok().and_then(|(h, _, _)| h.device);
    if let Some(d) = key.filter(|d| ours(&d.key_name))
        && let Err(e) = tpm_delete(&d.key_name)
    {
        crate::log(abi::LOG_WARN, &format!("vault: TPM key not deleted: {e}"));
    }
    let blobs = dir.join(BLOBS);
    let mut kept = Vec::new();
    // A real folder only: a link is kept, not emptied. Checked again before every removal:
    // this narrows (does not close) the window for a folder swapped for a link.
    let mut real = real_dir(&blobs);
    if real {
        for e in fs::read_dir(&blobs)? {
            let e = e?;
            if !real_dir(&blobs) {
                real = false;
                break;
            }
            let hexed = e.file_name().to_str().and_then(store::unhex).is_some();
            match hexed && e.file_type()?.is_file() {
                true => fs::remove_file(e.path())?,
                false => kept.push(e.path()),
            }
        }
        if real && kept.is_empty() {
            fs::remove_dir(&blobs)?;
        }
    }
    // The header goes last: a delete that fails midway can be run again.
    for f in [INDEX, INDEX_TMP, HDR_TMP, HDR] {
        remove_if_there(&dir.join(f))?;
    }
    drop(lock); // Windows can't delete a file that is still open
    remove_if_there(&dir.join(LOCK))?;
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if !(real && p == blobs) {
            kept.push(p);
        }
    }
    kept.sort();
    let folder_removed = kept.is_empty() && fs::remove_dir(dir).is_ok();
    Ok(Deleted {
        folder_removed,
        kept,
    })
}

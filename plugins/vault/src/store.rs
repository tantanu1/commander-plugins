//! An unlocked vault folder: unlock / create, the catalog operations and crash-safe commits
//! (docs/VAULT-DESIGN.md 4). Paths inside a vault are '/'-separated, relative ("" = root).
use super::crypto::{self, KEY_LEN, KdfParams, Key, Stop};
use super::format::{self, BlobId, Device, Header, Keys, Node, Slot, Tree};
use super::{Error, RecoveryKey, platform};
use crate::platform::SecretBytes;
use commander_plugin_abi as abi;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

pub(super) const HDR: &str = "vault.hdr";
pub(super) const INDEX: &str = "index.bin";
pub(super) const INDEX_TMP: &str = "index.tmp";
pub(super) const HDR_TMP: &str = "vault.hdr.tmp";
/// Held by the open instance ([`UnlockedVault`]).
pub(super) const LOCK: &str = "vault.lock";
/// Unreferenced blobs younger than this are kept at unlock (see `sweep`).
const ORPHAN_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
pub(super) const BLOBS: &str = "blobs";

/// Most bytes [`UnlockedVault::read`] hands the viewer (design 5).
pub const VIEW_CAP: u64 = 256 << 20;
/// Most bytes the secure editor loads (design 5).
pub const EDIT_CAP: u64 = 16 << 20;

/// A catalog entry (from the catalog: nothing is decrypted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Unix ms.
    pub mtime: u64,
}

/// Normalize a vault-inner path: `/` or `\` separated, `.` dropped; `..` is refused.
pub(super) fn norm(p: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(p.len());
    for seg in p.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => return Err(Error::BadName),
            s if s.chars().any(char::is_control) => return Err(Error::BadName),
            s => {
                if !out.is_empty() {
                    out.push('/');
                }
                out.push_str(s);
            }
        }
    }
    Ok(out)
}

fn parent_of(p: &str) -> &str {
    p.rsplit_once('/').map_or("", |(a, _)| a)
}

pub(crate) fn now_ms() -> u64 {
    to_ms(SystemTime::now())
}

fn to_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(super) fn hex(id: &BlobId) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn unhex(s: &str) -> Option<BlobId> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut id = [0; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(id)
}

/// Write `bytes` to `dir/tmp`, fsync, rename over `dir/name`, fsync the dir (best effort).
pub(super) fn write_durable(dir: &Path, tmp: &str, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = dir.join(tmp);
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, dir.join(name))?;
    sync_dir(dir);
    Ok(())
}

/// Make a rename durable (Unix needs the dir fsynced; Windows can't open a dir this way).
fn sync_dir(_dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(_dir) {
        let _ = d.sync_all();
    }
}

/// KEK = HKDF(argon2id(pass, salt) || device_secret, "commander-vault kek v1").
fn kek(
    pass: &str,
    salt: &[u8; 16],
    kdf: KdfParams,
    device: Option<&[u8; 32]>,
) -> Result<Key, Error> {
    let a = crypto::argon2(pass.as_bytes(), salt, kdf)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(&a[..]);
    if let Some(d) = device {
        ikm.extend_from_slice(d);
    }
    Ok(crypto::hkdf(&ikm, format::INFO_KEK))
}

fn recovery_kek(rk: &RecoveryKey) -> Key {
    crypto::hkdf(rk.bytes(), format::INFO_RECOVERY)
}

/// A new device secret sealed by the TPM, if `bind` and a TPM is there.
/// A device secret (TPM-unsealed or new).
type DeviceSecret = Zeroizing<[u8; 32]>;

fn bind_device(bind: bool) -> Result<Option<(Device, DeviceSecret)>, Error> {
    if !bind || !platform::tpm_available() {
        return Ok(None);
    }
    let secret = Zeroizing::new(crypto::random::<32>()?);
    let key_name = format!("Commander-Vault-{}", hex(&crypto::random::<16>()?));
    let wrapped = platform::tpm_seal(&key_name, &secret)?;
    Ok(Some((Device { key_name, wrapped }, secret)))
}

/// The pass slot's device secret; any TPM / Keychain failure is [`Error::DeviceKey`].
fn unseal(device: Option<&Device>) -> Result<Option<DeviceSecret>, Error> {
    device
        .map(|d| platform::tpm_unseal(&d.key_name, &d.wrapped).map_err(Error::DeviceKey))
        .transpose()
}

/// Best effort: delete TPM key `name` (one this same call just bound and nothing uses).
fn delete_tpm_key(name: Option<&str>) {
    if let Some(k) = name {
        let _ = platform::tpm_delete(k);
    }
}

/// After a failed header write in `dir`: delete TPM key `new` (bound by this same call) only
/// if the header on disk provably does not name it (no header, or it reads back another /
/// no key). Unreadable, unparsable or naming it: kept and logged (a leaked unused key is
/// harmless; a deleted key the header needs would lock the vault to its recovery key).
fn drop_key_unless_on_disk(dir: &Path, new: Option<&str>) {
    let Some(k) = new else { return };
    let on_disk = match fs::read(dir.join(HDR)) {
        Ok(b) => Header::parse(&b)
            .ok()
            .map(|(h, _, _)| h.device.map(|d| d.key_name)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    };
    match on_disk {
        Some(name) if name.as_deref() != Some(k) => delete_tpm_key(Some(k)),
        _ => crate::log(
            abi::LOG_WARN,
            "vault: a new TPM key was kept (the header on disk may name it)",
        ),
    }
}

fn mk_array(mk: &SecretBytes) -> &[u8; KEY_LEN] {
    mk.as_slice().try_into().expect("master key is 32 bytes")
}

/// A fresh header for master key `mk`: new salt, pass slot, optional device binding.
/// `recovery`: keep this slot, else make a new recovery key.
fn new_header(
    mk: &SecretBytes,
    pass: &str,
    bind: bool,
    kdf: KdfParams,
    recovery: Option<Slot>,
) -> Result<(Header, Option<RecoveryKey>), Error> {
    let (device, secret) = bind_device(bind)?.unzip();
    let key = device.as_ref().map(|d| d.key_name.clone());
    let run = || -> Result<(Header, Option<RecoveryKey>), Error> {
        let (recovery, rk) = match recovery {
            Some(s) => (s, None),
            None => {
                let rk = RecoveryKey::random()?;
                let slot = Slot::wrap(&recovery_kek(&rk), format::RECOVERY_AAD, mk.as_slice())?;
                (slot, Some(rk))
            }
        };
        let salt = crypto::random()?;
        let kek = kek(pass, &salt, kdf, secret.as_deref())?;
        let aad = format::fixed(kdf, &salt, device.as_ref());
        let h = Header {
            kdf,
            salt,
            device,
            pass: Slot::wrap(&kek, &aad, mk.as_slice())?,
            recovery,
        };
        Ok((h, rk))
    };
    // Failed after the TPM key was made: delete it again (nothing refers to it).
    run().inspect_err(|_| delete_tpm_key(key.as_deref()))
}

/// A file's blob: where it is and its key (copied out so the vault lock can be released
/// while it streams).
pub(super) struct BlobRef {
    pub path: PathBuf,
    pub id: BlobId,
    pub key: Key,
    pub size: u64,
}

/// A blob written but not yet in the catalog ([`UnlockedVault::attach`]).
pub(super) struct NewBlob {
    pub id: BlobId,
    pub key: Key,
    pub size: u64,
    pub mtime: u64,
}

/// Encrypt `src` into a new blob of vault `dir` (fsynced). The blob is removed on failure.
pub(super) fn write_blob(
    dir: &Path,
    src: &mut dyn Read,
    mtime: u64,
    stop: Stop<'_>,
) -> Result<NewBlob, Error> {
    let (id, key) = (crypto::random::<16>()?, crypto::random_key()?);
    let path = dir.join(BLOBS).join(hex(&id));
    let mut run = || -> Result<u64, Error> {
        let f = File::create_new(&path)?;
        let (w, size) = crypto::encrypt_stream(
            &key,
            &id,
            src,
            io::BufWriter::with_capacity(1 << 16, f),
            stop,
        )?;
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        Ok(size)
    };
    match run() {
        Ok(size) => Ok(NewBlob {
            id,
            key,
            size,
            mtime,
        }),
        Err(e) => {
            let _ = fs::remove_file(&path);
            Err(e)
        }
    }
}

/// A new blob written piece by piece (the host's write stream: secure editor save, copy-in).
/// The plaintext is STREAM-encrypted as it arrives (at most one 64 KiB chunk, in
/// [`crypto::StreamEnc`]'s zeroized buffer), never held whole: the same encryptor
/// [`write_blob`] uses, so the reader ([`read_blob`]) is unchanged. New file key and blob
/// id per writer. Dropped without [`Self::finish`]: the blob file is removed.
pub(crate) struct BlobWriter {
    path: PathBuf,
    id: BlobId,
    key: Key,
    /// `None` once finished.
    enc: Option<crypto::StreamEnc<io::BufWriter<File>>>,
}

impl BlobWriter {
    /// A fresh blob file in vault folder `dir` (`blobs/<new id>`, never an existing one).
    pub(crate) fn new(dir: &Path) -> Result<Self, Error> {
        let (id, key) = (crypto::random::<16>()?, crypto::random_key()?);
        let path = dir.join(BLOBS).join(hex(&id));
        let f = File::create_new(&path)?;
        let enc = crypto::StreamEnc::new(&key, &id, io::BufWriter::with_capacity(1 << 16, f))
            .inspect_err(|_| {
                let _ = fs::remove_file(&path);
            })?;
        Ok(Self {
            path,
            id,
            key,
            enc: Some(enc),
        })
    }

    /// A failed write poisons the writer (the encryptor's state is undefined after a partial
    /// chunk): every later write and [`Self::finish`] fail, and drop removes the blob.
    pub(crate) fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let r = self.enc.as_mut().ok_or(Error::Cancelled)?.write(data);
        #[cfg(test)]
        let r = r.and_then(|()| fail_write::check());
        r.inspect_err(|_| self.enc = None)
    }

    /// Give up: the encryptor (its buffered plaintext and file key) is dropped and wiped
    /// now; [`Self::finish`] fails and drop removes the blob.
    pub(crate) fn abort(&mut self) {
        self.enc = None;
    }

    /// Pad, write the last chunk, fsync: the blob to [`UnlockedVault::attach`] (which
    /// commits the catalog: blob fsync -> index.tmp -> rename).
    pub(crate) fn finish(mut self, mtime: u64) -> Result<NewBlob, Error> {
        let enc = self.enc.take().ok_or(Error::Cancelled)?;
        let run = || -> Result<u64, Error> {
            let (w, size) = enc.finish()?;
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok(size)
        };
        match run() {
            Ok(size) => {
                let nb = NewBlob {
                    id: self.id,
                    key: Zeroizing::new(*self.key),
                    size,
                    mtime,
                };
                self.path = PathBuf::new(); // committed to the caller: nothing to remove
                Ok(nb)
            }
            Err(e) => Err(e), // Drop removes the blob
        }
    }
}

impl Drop for BlobWriter {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            drop(self.enc.take()); // close the file first (Windows can't delete it open)
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Decrypt a blob: the first `max` plaintext bytes (all of a file when `max >= size`,
/// then the whole stream is verified) to `sink`.
pub(super) fn read_blob(
    b: &BlobRef,
    max: u64,
    stop: Stop<'_>,
    sink: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
) -> Result<(), Error> {
    let f = File::open(&b.path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Error::Corrupt,
        _ => Error::Io(e),
    })?;
    let total = f.metadata()?.len();
    let dec = crypto::StreamDec::new(
        &b.key,
        &b.id,
        io::BufReader::with_capacity(1 << 16, f),
        total,
    )?;
    let all = max >= b.size;
    dec.drain(b.size.min(max), all, stop, sink)
}

/// A blob's plaintext as a [`Read`] stream (the host's read stream: F3, quick view,
/// copy-out): one STREAM chunk at a time is decrypted into a zeroized buffer and copied out
/// from there, never the whole file. At the end the rest (padding, last-chunk flag) is read
/// and verified too. `stop` (cancel / vault locked) is checked per call.
pub(crate) struct BlobReader {
    /// `None` after an error / stop: the decryptor (its file key) is dropped and wiped.
    dec: Option<crypto::StreamDec<io::BufReader<File>>>,
    chunk: Zeroizing<Vec<u8>>,
    pos: usize,
    /// Plaintext bytes not yet handed out (or skipped) from `chunk[pos..]` on.
    left: u64,
    /// Bytes before the requested offset still to skip.
    skip: u64,
    verified: bool,
    stop: Box<dyn Fn() -> bool + Send>,
}

impl BlobReader {
    /// Reads blob `b` from plaintext `offset` (past the end: nothing).
    pub(crate) fn new(
        b: &BlobRef,
        offset: u64,
        stop: Box<dyn Fn() -> bool + Send>,
    ) -> Result<Self, Error> {
        let f = File::open(&b.path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Corrupt,
            _ => Error::Io(e),
        })?;
        let total = f.metadata()?.len();
        let dec = crypto::StreamDec::new(
            &b.key,
            &b.id,
            io::BufReader::with_capacity(1 << 16, f),
            total,
        )?;
        Ok(Self {
            dec: Some(dec),
            chunk: Zeroizing::new(Vec::with_capacity(crypto::CHUNK + crypto::TAG_LEN)),
            pos: 0,
            left: b.size,
            skip: offset.min(b.size),
            verified: false,
            stop,
        })
    }

    /// Stop for good: plaintext chunk zeroed, decryptor (file key) dropped.
    fn wipe(&mut self) {
        self.chunk.zeroize();
        self.dec = None;
    }

    fn next_bytes(&mut self, dst: &mut [u8]) -> Result<usize, Error> {
        loop {
            if (self.stop)() {
                return Err(Error::Cancelled);
            }
            let dec = self.dec.as_mut().ok_or(Error::Cancelled)?;
            if self.left == 0 {
                if !self.verified {
                    while dec.next(&mut self.chunk)? {}
                    self.chunk.clear();
                    self.verified = true;
                }
                return Ok(0);
            }
            let have = (self.chunk.len() - self.pos) as u64;
            if have == 0 {
                match dec.next(&mut self.chunk)? {
                    true => self.pos = 0,
                    false => return Err(Error::Corrupt), // shorter than the catalog says
                }
                continue;
            }
            let n = have.min(self.left);
            if self.skip > 0 {
                let k = n.min(self.skip) as usize;
                self.pos += k;
                self.skip -= k as u64;
                self.left -= k as u64;
                continue;
            }
            let k = (n as usize).min(dst.len());
            dst[..k].copy_from_slice(&self.chunk[self.pos..self.pos + k]);
            self.pos += k;
            self.left -= k as u64;
            return Ok(k);
        }
    }
}

impl Read for BlobReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        self.next_bytes(dst)
            .inspect_err(|_| self.wipe())
            .map_err(io::Error::from)
    }
}

/// A passphrase change worked out from a header snapshot, away from the vault mutex: the
/// TPM unseal and both Argon2 runs are done; applying it is a header write.
pub(super) struct PassChange {
    from: Header,
    to: Header,
}

impl PassChange {
    /// Check `old` against `from` and wrap its master key under `new` (fresh salt).
    pub(super) fn prepare(from: Header, old: &str, new: &str) -> Result<Self, Error> {
        let secret = unseal(from.device.as_ref())?;
        let k = kek(old, &from.salt, from.kdf, secret.as_deref())?;
        let mk = (from.pass)
            .unwrap(&k, &from.fixed())
            .map_err(|_| Error::WrongKey)?;
        let mut to = from.clone();
        to.salt = crypto::random()?;
        let k = kek(new, &to.salt, to.kdf, secret.as_deref())?;
        to.pass = Slot::wrap(&k, &to.fixed(), mk.as_slice())?;
        Ok(Self { from, to })
    }
}

/// An open vault: master key, header and catalog. Every method is blocking I/O.
pub struct UnlockedVault {
    dir: PathBuf,
    mk: SecretBytes,
    header: Header,
    generation: u64,
    tree: Tree,
    keys: Keys,
    /// `vault.lock`, exclusively locked while this instance lives (released on drop or
    /// crash): one writer per vault folder across windows and processes.
    _lock: File,
}

/// [`take_lock`] for an existing vault (no `vault.lock` dropped into a non-vault folder).
fn take_lock_existing(dir: &Path) -> Result<File, Error> {
    fs::metadata(dir.join(HDR))?;
    take_lock(dir)
}

/// Lock `<dir>/vault.lock` or fail with [`Error::InUse`].
fn take_lock(dir: &Path) -> Result<File, Error> {
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(fs::TryLockError::WouldBlock) => Err(Error::InUse),
        Err(fs::TryLockError::Error(e)) => lock_unsupported(f, e),
    }
}

/// `try_lock` failed with `e`: a filesystem without locks (some network / FUSE mounts)
/// opens unguarded (warned); any other error is returned.
pub(super) fn lock_unsupported(f: File, e: io::Error) -> Result<File, Error> {
    if e.kind() != io::ErrorKind::Unsupported {
        return Err(Error::Io(e));
    }
    crate::log(
        abi::LOG_WARN,
        "vault: no file locks on this filesystem; second-window guard off",
    );
    Ok(f)
}

/// Age of a blob file: since the newer of its creation and modification time. A sync client
/// (OneDrive) keeps the original mtime on download, so a just-downloaded blob looks old by
/// mtime alone. `None` when neither time is known or the newest lies in the future.
pub(super) fn blob_age(
    created: Option<SystemTime>,
    modified: Option<SystemTime>,
    now: SystemTime,
) -> Option<Duration> {
    let newest = created.into_iter().chain(modified).max()?;
    now.duration_since(newest).ok()
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("files", &self.tree.len())
            .finish_non_exhaustive()
    }
}

impl UnlockedVault {
    /// Create a new vault in folder `dir` (must not exist, or be empty). Device-bound when
    /// `bind_device` and a TPM is available ([`Self::device_bound`] says which).
    /// Returns the open vault and its recovery key (show once).
    pub fn create(dir: &Path, pass: &str, bind_device: bool) -> Result<(Self, RecoveryKey), Error> {
        Self::create_with(dir, pass, bind_device, KdfParams::for_new())
    }

    pub(super) fn create_with(
        dir: &Path,
        pass: &str,
        bind: bool,
        kdf: KdfParams,
    ) -> Result<(Self, RecoveryKey), Error> {
        // Made here or refused (as backup import): an existing folder, even an empty one, is
        // never taken over, so a rollback of this vault may delete what it holds.
        fs::create_dir(dir).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => Error::Exists,
            _ => Error::Io(e),
        })?;
        let mut tpm_key = None;
        let mut run = || -> Result<(Self, RecoveryKey), Error> {
            fs::create_dir(dir.join(BLOBS))?;
            let lock = take_lock(dir)?;
            let mut mk = SecretBytes::new(KEY_LEN);
            mk.as_mut_slice()
                .copy_from_slice(&crypto::random_key()?[..]);
            let (header, rk) = new_header(&mk, pass, bind, kdf, None)?;
            tpm_key = header.device.as_ref().map(|d| d.key_name.clone());
            let v = Self {
                dir: dir.to_path_buf(),
                mk,
                header,
                generation: 0,
                tree: Tree::new(),
                keys: Keys::new(),
                _lock: lock,
            };
            v.write_index(&v.tree, 0)?;
            v.write_header()?;
            #[cfg(test)]
            fail_write::check()?;
            Ok((v, rk.expect("a new recovery key was made")))
        };
        // Failed: remove what this call made (the vault, its lock released, is dropped by
        // now): its TPM key, its files, then blobs/ and the folder, each only if empty.
        let r = run();
        r.inspect_err(|_| {
            drop_key_unless_on_disk(dir, tpm_key.as_deref());
            for f in [INDEX, INDEX_TMP, HDR_TMP, HDR, LOCK] {
                let _ = fs::remove_file(dir.join(f));
            }
            let _ = fs::remove_dir(dir.join(BLOBS));
            let _ = fs::remove_dir(dir);
        })
    }

    /// Unlock folder `dir` with the passphrase (and the TPM / Keychain key if bound).
    /// Wrong passphrase: [`Error::WrongKey`]; unreadable device key: [`Error::DeviceKey`].
    pub fn unlock(dir: &Path, pass: &str) -> Result<Self, Error> {
        let lock = take_lock_existing(dir)?;
        let bytes = fs::read(dir.join(HDR))?;
        let (h, signed, mac) = Header::parse(&bytes)?;
        let secret = unseal(h.device.as_ref())?;
        let kek = kek(pass, &h.salt, h.kdf, secret.as_deref())?;
        let mk = h
            .pass
            .unwrap(&kek, &h.fixed())
            .map_err(|_| Error::WrongKey)?;
        Self::open(dir, h, signed, &mac, mk, lock)
    }

    /// Unlock with the recovery key and set a new passphrase (re-binding to this PC when
    /// `bind_device`). The recovery key stays valid.
    pub fn unlock_with_recovery(
        dir: &Path,
        rk: &RecoveryKey,
        new_pass: &str,
        bind_device: bool,
    ) -> Result<Self, Error> {
        let lock = take_lock_existing(dir)?;
        let bytes = fs::read(dir.join(HDR))?;
        let (h, signed, mac) = Header::parse(&bytes)?;
        let mk = h
            .recovery
            .unwrap(&recovery_kek(rk), format::RECOVERY_AAD)
            .map_err(|_| Error::WrongKey)?;
        let old_device = h.device.clone();
        let mut v = Self::open(dir, h, signed, &mac, mk, lock)?;
        let (header, _) = new_header(
            &v.mk,
            new_pass,
            bind_device,
            v.header.kdf,
            Some(v.header.recovery.clone()),
        )?;
        let new_key = header.device.as_ref().map(|d| d.key_name.clone());
        let old_header = std::mem::replace(&mut v.header, header);
        if let Err(e) = v.write_header() {
            // The old header stays: drop only the TPM key this call just bound.
            v.header = old_header;
            drop_key_unless_on_disk(dir, new_key.as_deref());
            return Err(e);
        }
        if let Some(d) = old_device {
            let _ = platform::tpm_delete(&d.key_name);
        }
        Ok(v)
    }

    /// Verify the header MAC, load the catalog, clean up after a crash.
    fn open(
        dir: &Path,
        header: Header,
        signed: &[u8],
        mac: &[u8],
        mk: SecretBytes,
        lock: File,
    ) -> Result<Self, Error> {
        crypto::mac_verify(&crypto::hkdf(mk_array(&mk), format::INFO_HDR), signed, mac)?;
        Self::load(dir, header, mk, lock)
    }

    /// A restored backup in `dir` (index sealed under `mk`, blobs in place): new header for
    /// master key `mk` with passphrase `pass`, new recovery key.
    pub(super) fn adopt(
        dir: &Path,
        mk: SecretBytes,
        pass: &str,
        bind: bool,
    ) -> Result<(Self, RecoveryKey), Error> {
        let lock = take_lock(dir)?;
        let (header, rk) = new_header(&mk, pass, bind, KdfParams::for_new(), None)?;
        let new_key = header.device.as_ref().map(|d| d.key_name.clone());
        let run = || -> Result<Self, Error> {
            write_durable(dir, HDR_TMP, HDR, &header.to_bytes(mk_array(&mk)))?;
            Self::load(dir, header, mk, lock)
        };
        // Failed after binding: drop only the TPM key this call just bound (the caller
        // removes the restored folder).
        let v = run().inspect_err(|_| drop_key_unless_on_disk(dir, new_key.as_deref()))?;
        Ok((v, rk.expect("a new recovery key was made")))
    }

    fn load(dir: &Path, header: Header, mk: SecretBytes, lock: File) -> Result<Self, Error> {
        let raw = fs::read(dir.join(INDEX)).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => Error::Corrupt,
            _ => Error::Io(e),
        })?;
        let (generation, tree, keys) = format::open_index(mk_array(&mk), &raw)?;
        let v = Self {
            dir: dir.to_path_buf(),
            mk,
            header,
            generation,
            tree,
            keys,
            _lock: lock,
        };
        v.sweep();
        Ok(v)
    }

    /// Crash leftovers: a stale `index.tmp`, and blobs no catalog entry references that are
    /// older than [`ORPHAN_AGE`]. A younger one may be live: a sync client (OneDrive) can
    /// deliver a blob before the index that references it, and a stale index restored from
    /// a backup must not take newer files with it. Commits delete what they supersede.
    fn sweep(&self) {
        let _ = fs::remove_file(self.dir.join(INDEX_TMP));
        let _ = fs::remove_file(self.dir.join(HDR_TMP));
        let live: HashSet<BlobId> = self
            .tree
            .values()
            .filter(|n| !n.is_dir)
            .map(|n| n.blob)
            .collect();
        let Ok(rd) = fs::read_dir(self.dir.join(BLOBS)) else {
            return;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            let id = name.to_str().and_then(unhex);
            // Creation time only where sync clients rewrite it on download and it can be
            // set (Windows, macOS); Linux btime can't be set and has no such client.
            let created = |m: &fs::Metadata| {
                (cfg!(any(windows, target_os = "macos")))
                    .then(|| m.created().ok())
                    .flatten()
            };
            let age = (e.metadata().ok())
                .and_then(|m| blob_age(created(&m), m.modified().ok(), SystemTime::now()));
            let old = age.is_some_and(|age| age > ORPHAN_AGE);
            if old && id.is_none_or(|id| !live.contains(&id)) {
                let _ = fs::remove_file(e.path());
            }
        }
    }

    /// The vault folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Bound to this device (TPM / Keychain).
    pub fn device_bound(&self) -> bool {
        self.header.device.is_some()
    }

    /// Files in the catalog and their total size (from the catalog: nothing is decrypted).
    pub fn stats(&self) -> (u64, u64) {
        (self.tree.values())
            .filter(|n| !n.is_dir)
            .fold((0, 0), |(n, size), f| (n + 1, size + f.size))
    }

    /// New passphrase (re-wraps the master key only). Needs the current one. Both Argon2
    /// runs happen here; with a shared vault use [`PassChange`] so they run without its mutex.
    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<(), Error> {
        let c = PassChange::prepare(self.header.clone(), old, new)?;
        self.apply_pass_change(c)
    }

    /// The header as it is now (a [`PassChange`] starts from it).
    pub(super) fn header_snapshot(&self) -> Header {
        self.header.clone()
    }

    /// Commit a prepared passphrase change: only if the header is still the one it was
    /// prepared from (another change in between: [`Error::PassChanged`], nothing written).
    pub(super) fn apply_pass_change(&mut self, c: PassChange) -> Result<(), Error> {
        if self.header != c.from {
            return Err(Error::PassChanged);
        }
        let old_h = std::mem::replace(&mut self.header, c.to);
        self.write_header().inspect_err(|_| self.header = old_h)
    }
    fn write_header(&self) -> Result<(), Error> {
        let bytes = self.header.to_bytes(mk_array(&self.mk));
        Ok(write_durable(&self.dir, HDR_TMP, HDR, &bytes)?)
    }

    fn write_index(&self, tree: &Tree, generation: u64) -> Result<(), Error> {
        let bytes = format::seal_index(mk_array(&self.mk), generation, tree, &self.keys)?;
        Ok(write_durable(&self.dir, INDEX_TMP, INDEX, &bytes)?)
    }

    pub(super) fn mk(&self) -> &[u8; KEY_LEN] {
        mk_array(&self.mk)
    }

    pub(super) fn tree(&self) -> &Tree {
        &self.tree
    }

    /// Commit `new` as the catalog: index.tmp -> fsync -> rename, then drop superseded
    /// blobs and keys. On failure the old catalog stays and the keys / blobs only `new`
    /// referenced are wiped.
    fn commit(&mut self, new: Tree) -> Result<(), Error> {
        let slots = |t: &Tree| -> HashSet<(u32, BlobId)> {
            t.values()
                .filter(|n| !n.is_dir)
                .map(|n| (n.key, n.blob))
                .collect()
        };
        let (old_set, new_set) = (slots(&self.tree), slots(&new));
        let generation = self.generation + 1;
        if let Err(e) = self.write_index(&new, generation) {
            for (k, b) in new_set.difference(&old_set) {
                self.keys.release(*k);
                let _ = fs::remove_file(self.blob_path(b));
            }
            return Err(e);
        }
        for (k, b) in old_set.difference(&new_set) {
            self.keys.release(*k);
            let _ = fs::remove_file(self.blob_path(b));
        }
        self.tree = new;
        self.generation = generation;
        Ok(())
    }

    fn blob_path(&self, id: &BlobId) -> PathBuf {
        self.dir.join(BLOBS).join(hex(id))
    }

    fn node(&self, path: &str) -> Result<(String, Node), Error> {
        let p = norm(path)?;
        let n = self.tree.get(&p).copied().ok_or(Error::NotFound)?;
        Ok((p, n))
    }

    fn is_dir(&self, p: &str) -> bool {
        p.is_empty() || self.tree.get(p).is_some_and(|n| n.is_dir)
    }

    /// `p` (normalized) may be created: not the root, parent is a dir, nothing there yet.
    fn check_new(&self, p: &str) -> Result<(), Error> {
        if p.is_empty() {
            return Err(Error::BadName);
        }
        if !self.is_dir(parent_of(p)) {
            return Err(Error::NotFound);
        }
        if self.tree.contains_key(p) {
            return Err(Error::Exists);
        }
        Ok(())
    }

    /// `p` and everything below it.
    fn subtree<'a>(&'a self, p: &'a str) -> impl Iterator<Item = (&'a String, &'a Node)> + 'a {
        self.tree
            .range(p.to_owned()..)
            .take_while(move |(k, _)| k.starts_with(p))
            .filter(move |(k, _)| k.len() == p.len() || k.as_bytes()[p.len()] == b'/')
    }

    /// Entries of dir `dir` (unsorted).
    pub fn list(&self, dir: &str) -> Result<Vec<Entry>, Error> {
        let d = norm(dir)?;
        if !self.is_dir(&d) {
            return Err(match self.tree.contains_key(&d) {
                true => Error::NotADir,
                false => Error::NotFound,
            });
        }
        let prefix = if d.is_empty() {
            String::new()
        } else {
            format!("{d}/")
        };
        Ok(self
            .tree
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter(|(k, _)| !k[prefix.len()..].contains('/'))
            .map(|(k, n)| Entry {
                name: k[prefix.len()..].into(),
                is_dir: n.is_dir,
                size: n.size,
                mtime: n.mtime,
            })
            .collect())
    }

    /// `path` and everything below it: (vault path, is_dir, size), parents first.
    pub fn walk(&self, path: &str) -> Result<Vec<(String, bool, u64)>, Error> {
        let (p, _) = self.node(path)?;
        Ok(self
            .subtree(&p)
            .map(|(k, n)| (k.clone(), n.is_dir, n.size))
            .collect())
    }

    /// The entry at `path` (not the root).
    pub fn stat(&self, path: &str) -> Result<Entry, Error> {
        let (p, n) = self.node(path)?;
        Ok(Entry {
            name: p.rsplit('/').next().unwrap_or_default().into(),
            is_dir: n.is_dir,
            size: n.size,
            mtime: n.mtime,
        })
    }

    pub(super) fn blob_ref(&self, path: &str) -> Result<BlobRef, Error> {
        let (_, n) = self.node(path)?;
        if n.is_dir {
            return Err(Error::IsADir);
        }
        Ok(BlobRef {
            path: self.blob_path(&n.blob),
            id: n.blob,
            key: Zeroizing::new(*self.keys.get(n.key)),
            size: n.size,
        })
    }

    /// Whole file into memory; [`Error::TooLarge`] above `cap` ([`VIEW_CAP`], [`EDIT_CAP`]).
    pub fn read(&self, path: &str, cap: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
        let b = self.blob_ref(path)?;
        if b.size > cap {
            return Err(Error::TooLarge { size: b.size, cap });
        }
        self.read_upto(&b, b.size)
    }

    /// First `max` bytes of a file.
    pub fn read_head(&self, path: &str, max: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
        let b = self.blob_ref(path)?;
        self.read_upto(&b, max)
    }

    fn read_upto(&self, b: &BlobRef, max: u64) -> Result<Zeroizing<Vec<u8>>, Error> {
        let n = usize::try_from(b.size.min(max)).map_err(|_| Error::TooLarge {
            size: b.size,
            cap: max,
        })?;
        let mut out = Zeroizing::new(Vec::with_capacity(n));
        read_blob(b, max, Stop::user(&AtomicBool::new(false)), &mut |c| {
            out.extend_from_slice(c);
            Ok(())
        })?;
        Ok(out)
    }

    /// Create or replace file `path` with `bytes` (new key + new blob; the old blob is
    /// deleted after the catalog commit).
    pub fn write(&mut self, path: &str, bytes: &[u8]) -> Result<(), Error> {
        let p = norm(path)?;
        self.check_write(&p)?;
        let nb = write_blob(
            &self.dir,
            &mut &bytes[..],
            now_ms(),
            Stop::user(&AtomicBool::new(false)),
        )?;
        self.attach(&p, nb)
    }

    /// `p` may be written: parent is a dir, `p` is no dir.
    pub(crate) fn check_write(&self, p: &str) -> Result<(), Error> {
        match self.tree.get(p) {
            Some(n) if n.is_dir => Err(Error::IsADir),
            Some(_) => Ok(()),
            None => self.check_new(p),
        }
    }

    /// Put blob `nb` at `path` (replacing a file there) and commit. The blob is removed if
    /// that fails.
    pub(super) fn attach(&mut self, path: &str, nb: NewBlob) -> Result<(), Error> {
        // The blob may have been swept meanwhile (vault locked and unlocked mid-import).
        let res = norm(path)
            .and_then(|p| self.check_write(&p).map(|()| p))
            .and_then(|p| match self.blob_path(&nb.id).is_file() {
                true => Ok(p),
                false => Err(Error::Corrupt),
            });
        let p = match res {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_file(self.blob_path(&nb.id));
                return Err(e);
            }
        };
        let key = self.keys.add(&nb.key);
        let mut t = self.tree.clone();
        t.insert(
            p,
            Node {
                is_dir: false,
                size: nb.size,
                mtime: nb.mtime,
                blob: nb.id,
                key,
            },
        );
        self.commit(t)
    }

    /// Encrypt fs file `src` into `dest` (streaming; no plaintext on disk). `src` is never
    /// deleted (owner decision).
    pub fn import(&mut self, src: &Path, dest: &str, cancel: &AtomicBool) -> Result<(), Error> {
        let p = norm(dest)?;
        self.check_write(&p)?;
        let nb = import_blob(&self.dir, src, Stop::user(cancel))?;
        self.attach(&p, nb)
    }

    /// Decrypt `path` to new fs file `dest` (must not exist). A partial file is removed.
    pub fn export(&self, path: &str, dest: &Path, cancel: &AtomicBool) -> Result<(), Error> {
        export_blob(&self.blob_ref(path)?, dest, Stop::user(cancel))
    }

    /// Create dir `path` (parent must exist).
    pub fn mkdir(&mut self, path: &str) -> Result<(), Error> {
        let p = norm(path)?;
        self.check_new(&p)?;
        let mut t = self.tree.clone();
        t.insert(
            p,
            Node {
                is_dir: true,
                size: 0,
                mtime: now_ms(),
                blob: [0; 16],
                key: 0,
            },
        );
        self.commit(t)
    }

    /// Delete file or dir `path` (dirs recursively).
    pub fn remove(&mut self, path: &str) -> Result<(), Error> {
        let (p, _) = self.node(path)?;
        let gone: Vec<String> = self.subtree(&p).map(|(k, _)| k.clone()).collect();
        let mut t = self.tree.clone();
        for k in gone {
            t.remove(&k);
        }
        self.commit(t)
    }

    /// Rename / move `from` to `to` inside the vault (`to` must not exist; a dir can't move
    /// into itself).
    pub fn rename(&mut self, from: &str, to: &str) -> Result<(), Error> {
        let (f, _) = self.node(from)?;
        let t_ = norm(to)?;
        if t_ == f {
            return Ok(());
        }
        if t_.starts_with(&f) && t_.as_bytes().get(f.len()) == Some(&b'/') {
            return Err(Error::BadName);
        }
        self.check_new(&t_)?;
        let moved: Vec<(String, Node)> = self.subtree(&f).map(|(k, n)| (k.clone(), *n)).collect();
        let mut t = self.tree.clone();
        for (k, n) in moved {
            t.remove(&k);
            t.insert(format!("{t_}{}", &k[f.len()..]), n);
        }
        self.commit(t)
    }

    /// Copy file or dir `from` to `to` inside the vault (re-encrypted: new keys, new blobs).
    pub fn copy(&mut self, from: &str, to: &str, cancel: &AtomicBool) -> Result<(), Error> {
        self.copy_until(from, to, Stop::user(cancel))
    }

    /// [`Self::copy`] that also stops on the vault's abort flag (registry: a lock never
    /// waits for a big copy to end).
    pub(super) fn copy_until(&mut self, from: &str, to: &str, stop: Stop<'_>) -> Result<(), Error> {
        let (f, _) = self.node(from)?;
        let t_ = norm(to)?;
        if t_.starts_with(&f) && (t_.len() == f.len() || t_.as_bytes()[f.len()] == b'/') {
            return Err(Error::BadName);
        }
        self.check_new(&t_)?;
        let items: Vec<(String, Node)> = self.subtree(&f).map(|(k, n)| (k.clone(), *n)).collect();
        let mut t = self.tree.clone();
        let mut made: Vec<(u32, BlobId)> = Vec::new();
        let mut run = |v: &mut Self| -> Result<(), Error> {
            for (k, n) in &items {
                let dest = format!("{t_}{}", &k[f.len()..]);
                let node = match n.is_dir {
                    true => *n,
                    false => {
                        let nb = v.reencrypt(k, stop)?;
                        let key = v.keys.add(&nb.key);
                        made.push((key, nb.id));
                        Node {
                            key,
                            blob: nb.id,
                            ..*n
                        }
                    }
                };
                t.insert(dest, node);
            }
            Ok(())
        };
        if let Err(e) = run(self) {
            for (k, b) in made {
                self.keys.release(k);
                let _ = fs::remove_file(self.blob_path(&b));
            }
            return Err(e);
        }
        self.commit(t)
    }

    /// Decrypt `path` and encrypt it into a new blob (plaintext only in memory, chunk-wise).
    fn reencrypt(&self, path: &str, stop: Stop<'_>) -> Result<NewBlob, Error> {
        let b = self.blob_ref(path)?;
        let (id, key) = (crypto::random::<16>()?, crypto::random_key()?);
        let dest = self.blob_path(&id);
        let run = || -> Result<u64, Error> {
            let f = File::create_new(&dest)?;
            let mut enc =
                crypto::StreamEnc::new(&key, &id, io::BufWriter::with_capacity(1 << 16, f))?;
            read_blob(&b, b.size, stop, &mut |c| enc.write(c))?;
            let (w, size) = enc.finish()?;
            w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            Ok(size)
        };
        match run() {
            Ok(size) => Ok(NewBlob {
                id,
                key,
                size,
                mtime: now_ms(),
            }),
            Err(e) => {
                let _ = fs::remove_file(&dest);
                Err(e)
            }
        }
    }
}

/// Blob from fs file `src` (mtime kept).
pub(super) fn import_blob(dir: &Path, src: &Path, stop: Stop<'_>) -> Result<NewBlob, Error> {
    if fs::metadata(src)?.is_dir() {
        return Err(Error::IsADir); // (Windows can't even open a dir as a file)
    }
    let mut f = File::open(src)?;
    let meta = f.metadata()?;
    let mtime = meta.modified().map_or_else(|_| now_ms(), to_ms);
    write_blob(dir, &mut f, mtime, stop)
}

/// Decrypt blob `b` into new fs file `dest`.
pub(super) fn export_blob(b: &BlobRef, dest: &Path, stop: Stop<'_>) -> Result<(), Error> {
    let f = File::create_new(dest)?; // only a file we created is removed below
    let mut w = io::BufWriter::with_capacity(1 << 16, f);
    let res = read_blob(b, b.size, stop, &mut |c| Ok(w.write_all(c)?))
        .and_then(|()| w.flush().map_err(Error::Io));
    drop(w);
    if res.is_err() {
        let _ = fs::remove_file(dest);
    }
    res
}

/// Test seam: make this thread's next [`BlobWriter::write`] (after it wrote) or
/// [`UnlockedVault::create`] (after the header) fail.
#[cfg(test)]
pub(crate) mod fail_write {
    use std::cell::Cell;
    thread_local!(static NEXT: Cell<bool> = const { Cell::new(false) });
    pub(crate) fn arm() {
        NEXT.set(true);
    }
    pub(super) fn check() -> Result<(), super::Error> {
        match NEXT.replace(false) {
            true => Err(super::Error::Io(std::io::Error::other(
                "injected write error",
            ))),
            false => Ok(()),
        }
    }
}

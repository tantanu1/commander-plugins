//! Encrypted backup `.cvbak` (docs/VAULT-DESIGN.md 6): one file, openable on any PC with
//! the backup password. Layout:
//! `magic "CMDVBAK1" | ver u16 | argon2 m,t,p | salt[16] | slot{AEAD(KEK_bak, MK)} |
//!  index_len u64 | index.bin | blob_count u32 | {id[16] | len u64 | blob}... |
//!  HMAC(HKDF(MK, "bak"), all before)`.
//! Index and blobs are copied as they are (already encrypted under MK): no plaintext.
use super::crypto::{self, HmacSha256, KEY_LEN, KdfParams, Stop};
use super::format::{self, BlobId, Rd, Slot};
use super::platform::SecretBytes;
use super::store::{self, BLOBS, INDEX, UnlockedVault};
use super::{Error, RecoveryKey};
use hmac::Mac;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"CMDVBAK1";
const VERSION: u16 = 1;
const INFO_BAK: &[u8] = b"bak";
const INFO_BAK_KEK: &[u8] = b"commander-vault backup v1";
/// magic | ver | m,t,p | salt.
const FIXED_LEN: usize = 8 + 2 + 12 + 16;
const MAX_INDEX: u64 = 1 << 30;

/// Writer that MACs everything it writes.
struct MacW<W: Write> {
    w: W,
    mac: HmacSha256,
}

impl<W: Write> Write for MacW<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.w.write(b)?;
        self.mac.update(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// Reader that MACs everything it reads.
struct MacR<R: Read> {
    r: R,
    mac: HmacSha256,
}

impl<R: Read> Read for MacR<R> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = self.r.read(b)?;
        self.mac.update(&b[..n]);
        Ok(n)
    }
}

fn fixed(kdf: KdfParams, salt: &[u8; 16]) -> Vec<u8> {
    let mut o = Vec::with_capacity(FIXED_LEN);
    o.extend_from_slice(MAGIC);
    o.extend_from_slice(&VERSION.to_le_bytes());
    for v in [kdf.m_kib, kdf.t, kdf.p] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(salt);
    o
}

fn bak_kek(pass: &str, salt: &[u8; 16], kdf: KdfParams) -> Result<crypto::Key, Error> {
    Ok(crypto::hkdf(
        &crypto::argon2(pass.as_bytes(), salt, kdf)?[..],
        INFO_BAK_KEK,
    ))
}

/// What a backup needs, taken under the vault lock so the copy runs without it: blobs are
/// immutable, so the index bytes + the ids it references are a consistent snapshot.
pub(super) struct Snapshot {
    dir: PathBuf,
    mk: crypto::Key,
    index: Vec<u8>,
    ids: Vec<BlobId>,
}

impl Snapshot {
    pub(super) fn of(v: &UnlockedVault) -> Result<Self, Error> {
        let mut ids: Vec<_> = v
            .tree()
            .values()
            .filter(|n| !n.is_dir)
            .map(|n| n.blob)
            .collect();
        ids.sort_unstable();
        ids.dedup();
        Ok(Self {
            dir: v.dir().to_path_buf(),
            mk: Zeroizing::new(*v.mk()),
            index: fs::read(v.dir().join(INDEX))?,
            ids,
        })
    }
}

/// Write backup `snap` to new file `dest` (written as `<dest>.part`, renamed when done). A
/// blob that vanished meanwhile (the file was rewritten) fails the backup.
pub(super) fn export(snap: Snapshot, dest: &Path, pass: &str, stop: Stop<'_>) -> Result<(), Error> {
    export_with(snap, dest, pass, KdfParams::for_new(), stop)
}

/// [`export`] with Argon2 cost `kdf` (the golden fixtures use a release-valid minimum).
pub(super) fn export_with(
    snap: Snapshot,
    dest: &Path,
    pass: &str,
    kdf: KdfParams,
    stop: Stop<'_>,
) -> Result<(), Error> {
    let mut part = dest.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    if dest.exists() {
        return Err(Error::Exists);
    }
    let file = File::create_new(&part)?; // only a `.part` we created is removed below
    let run = || -> Result<(), Error> {
        let salt = crypto::random()?;
        let head = fixed(kdf, &salt);
        let slot = Slot::wrap(&*bak_kek(pass, &salt, kdf)?, &head, &snap.mk[..])?;
        let mut w = MacW {
            w: BufWriter::with_capacity(1 << 16, file),
            mac: crypto::hmac(&crypto::hkdf(&snap.mk[..], INFO_BAK)),
        };
        w.write_all(&head)?;
        let mut s = Vec::with_capacity(Slot::LEN);
        slot.put(&mut s);
        w.write_all(&s)?;
        w.write_all(&(snap.index.len() as u64).to_le_bytes())?;
        w.write_all(&snap.index)?;
        w.write_all(&(snap.ids.len() as u32).to_le_bytes())?;
        let mut buf = vec![0u8; 1 << 16];
        for id in &snap.ids {
            stop.check()?;
            let mut f =
                File::open(snap.dir.join(BLOBS).join(store::hex(id))).map_err(|e| {
                    match e.kind() {
                        io::ErrorKind::NotFound => Error::Io(io::Error::other(
                            "the vault changed during the backup; try again",
                        )),
                        _ => Error::Io(e),
                    }
                })?;
            let len = f.metadata()?.len();
            w.write_all(id)?;
            w.write_all(&len.to_le_bytes())?;
            let mut left = len;
            while left > 0 {
                stop.check()?;
                let n = left.min(buf.len() as u64) as usize;
                f.read_exact(&mut buf[..n]).map_err(eof)?;
                w.write_all(&buf[..n])?;
                left -= n as u64;
            }
        }
        let tag = w.mac.finalize().into_bytes();
        let mut f = w.w.into_inner().map_err(|e| e.into_error())?;
        f.write_all(&tag)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&part, dest)?;
        Ok(())
    };
    run().inspect_err(|_| {
        let _ = fs::remove_file(&part);
    })
}

/// Restore backup `src` into new vault folder `dir` with passphrase `new_pass` (TPM-bound
/// when `bind_device` and available) and a new recovery key. `dir` is removed again if
/// anything fails (it must not exist before).
pub(super) fn import(
    src: &Path,
    pass: &str,
    dir: &Path,
    new_pass: &str,
    bind_device: bool,
    stop: Stop<'_>,
) -> Result<(UnlockedVault, RecoveryKey), Error> {
    let mut r = BufReader::with_capacity(1 << 16, File::open(src)?);
    let total = r.get_ref().metadata()?.len();
    let mut head = [0u8; FIXED_LEN + Slot::LEN];
    r.read_exact(&mut head).map_err(|_| Error::NotAVault)?;
    let mut rd = Rd(&head);
    if rd.take(8)? != MAGIC {
        return Err(Error::NotAVault);
    }
    if rd.u16()? != VERSION {
        return Err(Error::Version);
    }
    let kdf = KdfParams {
        m_kib: rd.u32()?,
        t: rd.u32()?,
        p: rd.u32()?,
    }
    .check()?;
    let salt = rd.arr()?;
    let slot = Slot::get(&mut rd)?;
    let mk = slot
        .unwrap(&*bak_kek(pass, &salt, kdf)?, &head[..FIXED_LEN])
        .map_err(|_| Error::WrongKey)?;
    let mk_arr: &[u8; 32] = mk.as_slice().try_into().expect("master key is 32 bytes");
    let mut mac = crypto::hmac(&crypto::hkdf(mk_arr, INFO_BAK));
    mac.update(&head);
    let mut r = MacR { r, mac };

    fs::create_dir(dir)?; // fails if it exists: never touch an existing folder
    let run = |r: &mut MacR<BufReader<File>>| -> Result<SecretBytes, Error> {
        fs::create_dir(dir.join(BLOBS))?;
        let mut left = total.saturating_sub(head.len() as u64);
        let ilen = read_u64(r)?;
        if ilen > MAX_INDEX || ilen > left {
            return Err(Error::Corrupt);
        }
        left -= ilen;
        let mut index = vec![0u8; ilen as usize];
        r.read_exact(&mut index).map_err(eof)?;
        let mut cnt = [0u8; 4];
        r.read_exact(&mut cnt).map_err(eof)?;
        for _ in 0..u32::from_le_bytes(cnt) {
            stop.check()?;
            let mut id = [0u8; 16];
            r.read_exact(&mut id).map_err(eof)?;
            let len = read_u64(r)?;
            left = len
                .checked_add(24)
                .and_then(|n| left.checked_sub(n))
                .ok_or(Error::Corrupt)?;
            let mut f = File::create_new(dir.join(BLOBS).join(store::hex(&id))).map_err(|e| {
                match e.kind() {
                    io::ErrorKind::AlreadyExists => Error::Corrupt, // duplicate id
                    _ => Error::Io(e),
                }
            })?;
            let mut buf = vec![0u8; 1 << 16];
            let mut rest = len;
            while rest > 0 {
                stop.check()?;
                let n = rest.min(buf.len() as u64) as usize;
                r.read_exact(&mut buf[..n]).map_err(eof)?;
                f.write_all(&buf[..n])?;
                rest -= n as u64;
            }
            f.sync_all()?;
        }
        let mut tag = [0u8; 32];
        r.r.read_exact(&mut tag).map_err(eof)?;
        let mut rest = [0u8; 1];
        if r.r.read(&mut rest)? != 0 {
            return Err(Error::Corrupt);
        }
        r.mac
            .clone()
            .verify_slice(&tag)
            .map_err(|_| Error::Corrupt)?;
        // Authentic. Re-key: a fresh master key, so the source vault's header (old passphrase
        // or recovery key) can't open the restored copy. Blobs keep their per-file keys.
        let (_, tree, keys) = format::open_index(mk_arr, &index)?;
        let missing = tree
            .values()
            .filter(|n| !n.is_dir)
            .any(|n| !dir.join(BLOBS).join(store::hex(&n.blob)).is_file());
        if missing {
            return Err(Error::Corrupt);
        }
        let mut new_mk = SecretBytes::new(KEY_LEN);
        new_mk
            .as_mut_slice()
            .copy_from_slice(&crypto::random_key()?[..]);
        let mk_new: &[u8; KEY_LEN] = new_mk.as_slice().try_into().expect("32-byte key");
        let sealed = format::seal_index(mk_new, 0, &tree, &keys)?;
        store::write_durable(dir, store::INDEX_TMP, INDEX, &sealed)?;
        Ok(new_mk)
    };
    let res = run(&mut r).and_then(|mk| UnlockedVault::adopt(dir, mk, new_pass, bind_device));
    if res.is_err() {
        let _ = fs::remove_dir_all(dir);
    }
    res
}

fn read_u64(r: &mut impl Read) -> Result<u64, Error> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b).map_err(eof)?;
    Ok(u64::from_le_bytes(b))
}

fn eof(e: io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::UnexpectedEof => Error::Corrupt,
        _ => Error::Io(e),
    }
}

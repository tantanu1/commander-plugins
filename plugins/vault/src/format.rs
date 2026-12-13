//! On-disk format (docs/VAULT-DESIGN.md 4): `vault.hdr`, the `index.bin` catalog, and the
//! in-memory file-key arena. Little-endian throughout.
use super::Error;
use super::crypto::{self, KEY_LEN, KdfParams, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::platform::SecretBytes;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(super) const MAGIC: &[u8; 8] = b"CMDVAULT";
pub(super) const VERSION: u16 = 1;
const FLAG_DEVICE: u8 = 1;
const MAX_KEY_NAME: usize = 256;
const MAX_WRAPPED: usize = 4096;
/// Blob id: random, names nothing.
pub(super) type BlobId = [u8; 16];

pub(super) const INFO_KEK: &[u8] = b"commander-vault kek v1";
pub(super) const INFO_RECOVERY: &[u8] = b"commander-vault recovery v1";
pub(super) const INFO_HDR: &[u8] = b"hdr";
pub(super) const INFO_INDEX: &[u8] = b"index";
/// Recovery slot AAD: fixed, so a passphrase change (new salt) or re-binding the device
/// keeps the recovery slot valid without the recovery key. The header MAC covers the rest.
pub(super) const RECOVERY_AAD: &[u8] = b"CMDVAULT recovery slot v1";

/// Bounds-checked reader over untrusted bytes; running off the end is [`Error::Corrupt`].
pub(super) struct Rd<'a>(pub &'a [u8]);

impl<'a> Rd<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.0.len() {
            return Err(Error::Corrupt);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn arr<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("take returned N bytes"))
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.arr::<1>()?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.arr()?))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.arr()?))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.arr()?))
    }
}

/// A key wrapped by AEAD: `nonce | AEAD(kek, aad, key)`.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Slot {
    nonce: [u8; NONCE_LEN],
    ct: [u8; KEY_LEN + TAG_LEN],
}

impl Slot {
    pub const LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;

    pub fn wrap(kek: &[u8; KEY_LEN], aad: &[u8], key: &[u8]) -> Result<Self, Error> {
        let nonce = crypto::random()?;
        let mut buf = Vec::with_capacity(KEY_LEN + TAG_LEN);
        buf.extend_from_slice(key);
        crypto::seal(kek, &nonce, aad, &mut buf);
        Ok(Self {
            nonce,
            ct: buf.try_into().expect("32-byte key + 16-byte tag"),
        })
    }

    /// The wrapped key into a fresh [`SecretBytes`]; [`Error::Corrupt`] on a bad kek / aad.
    pub fn unwrap(&self, kek: &[u8; KEY_LEN], aad: &[u8]) -> Result<SecretBytes, Error> {
        let mut buf = Zeroizing::new(self.ct.to_vec());
        crypto::open(kek, &self.nonce, aad, &mut buf)?;
        let mut mk = SecretBytes::new(KEY_LEN);
        mk.as_mut_slice().copy_from_slice(&buf);
        Ok(mk)
    }

    pub fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ct);
    }

    pub fn get(r: &mut Rd) -> Result<Self, Error> {
        Ok(Self {
            nonce: r.arr()?,
            ct: r.arr()?,
        })
    }
}

/// TPM binding: key name + the TPM-wrapped device secret.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Device {
    pub key_name: String,
    pub wrapped: Vec<u8>,
}

/// `vault.hdr`.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Header {
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub device: Option<Device>,
    pub pass: Slot,
    pub recovery: Slot,
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Header")
            .field("kdf", &self.kdf)
            .field("device_bound", &self.device.is_some())
            .finish_non_exhaustive()
    }
}

/// Header fixed fields: magic | ver | argon2 m,t,p | salt | flags | TPM key name | TPM
/// wrapped secret.
pub(super) fn fixed(kdf: KdfParams, salt: &[u8; SALT_LEN], device: Option<&Device>) -> Vec<u8> {
    let mut o = Vec::with_capacity(128);
    o.extend_from_slice(MAGIC);
    o.extend_from_slice(&VERSION.to_le_bytes());
    for v in [kdf.m_kib, kdf.t, kdf.p] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(salt);
    o.push(if device.is_some() { FLAG_DEVICE } else { 0 });
    let (name, wrapped) = device.map_or((&[][..], &[][..]), |d| {
        (d.key_name.as_bytes(), &d.wrapped[..])
    });
    o.extend_from_slice(&(name.len() as u16).to_le_bytes());
    o.extend_from_slice(name);
    o.extend_from_slice(&(wrapped.len() as u32).to_le_bytes());
    o.extend_from_slice(wrapped);
    o
}

impl Header {
    /// Fixed fields (the pass slot's AAD): magic .. TPM wrapped secret.
    pub fn fixed(&self) -> Vec<u8> {
        fixed(self.kdf, &self.salt, self.device.as_ref())
    }

    /// Whole file: fixed | pass slot | recovery slot | HMAC(HKDF(MK, "hdr"), all before).
    pub fn to_bytes(&self, mk: &[u8; KEY_LEN]) -> Vec<u8> {
        let mut o = self.fixed();
        self.pass.put(&mut o);
        self.recovery.put(&mut o);
        let tag = crypto::mac(&crypto::hkdf(mk, INFO_HDR), &o);
        o.extend_from_slice(&tag);
        o
    }

    /// Parse; returns the header, the MAC'd bytes and the MAC (checked after the unwrap).
    pub fn parse(b: &[u8]) -> Result<(Self, &[u8], [u8; 32]), Error> {
        let mut r = Rd(b);
        if r.take(8)? != MAGIC {
            return Err(Error::NotAVault);
        }
        if r.u16()? != VERSION {
            return Err(Error::Version);
        }
        let kdf = KdfParams {
            m_kib: r.u32()?,
            t: r.u32()?,
            p: r.u32()?,
        }
        .check()?;
        let salt = r.arr()?;
        let flags = r.u8()?;
        let name_len = r.u16()? as usize;
        if name_len > MAX_KEY_NAME {
            return Err(Error::Corrupt);
        }
        let name = std::str::from_utf8(r.take(name_len)?).map_err(|_| Error::Corrupt)?;
        let wrapped_len = r.u32()? as usize;
        if wrapped_len > MAX_WRAPPED {
            return Err(Error::Corrupt);
        }
        let wrapped = r.take(wrapped_len)?;
        let device = match flags {
            0 if name.is_empty() && wrapped.is_empty() => None,
            FLAG_DEVICE if !name.is_empty() && !wrapped.is_empty() => Some(Device {
                key_name: name.to_owned(),
                wrapped: wrapped.to_vec(),
            }),
            _ => return Err(Error::Corrupt),
        };
        let pass = Slot::get(&mut r)?;
        let recovery = Slot::get(&mut r)?;
        let signed = &b[..b.len() - r.0.len()];
        let mac = r.arr()?;
        if !r.0.is_empty() {
            return Err(Error::Corrupt);
        }
        let h = Self {
            kdf,
            salt,
            device,
            pass,
            recovery,
        };
        Ok((h, signed, mac))
    }
}

/// One catalog entry. `key` is a slot in the [`Keys`] arena (files only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Node {
    pub is_dir: bool,
    pub size: u64,
    /// Unix milliseconds.
    pub mtime: u64,
    pub blob: BlobId,
    pub key: u32,
}

/// File keys in one locked buffer ([`SecretBytes`]), 32 bytes per slot.
pub(super) struct Keys {
    buf: SecretBytes,
    used: u32,
    free: Vec<u32>,
}

impl Keys {
    pub fn new() -> Self {
        Self {
            buf: SecretBytes::new(64 * KEY_LEN),
            used: 0,
            free: Vec::new(),
        }
    }

    pub fn get(&self, slot: u32) -> &[u8; KEY_LEN] {
        let at = slot as usize * KEY_LEN;
        self.buf.as_slice()[at..at + KEY_LEN]
            .try_into()
            .expect("slot within the arena")
    }

    /// Store `key`, return its slot.
    pub fn add(&mut self, key: &[u8; KEY_LEN]) -> u32 {
        let slot = match self.free.pop() {
            Some(s) => s,
            None => {
                let cap = self.buf.as_slice().len() / KEY_LEN;
                if self.used as usize == cap {
                    let mut bigger = SecretBytes::new(cap * 2 * KEY_LEN);
                    bigger.as_mut_slice()[..cap * KEY_LEN].copy_from_slice(self.buf.as_slice());
                    self.buf = bigger; // the old buffer zeroizes on drop
                }
                self.used += 1;
                self.used - 1
            }
        };
        let at = slot as usize * KEY_LEN;
        self.buf.as_mut_slice()[at..at + KEY_LEN].copy_from_slice(key);
        slot
    }

    /// Wipe and free `slot`.
    pub fn release(&mut self, slot: u32) {
        let at = slot as usize * KEY_LEN;
        self.buf.as_mut_slice()[at..at + KEY_LEN].fill(0);
        self.free.push(slot);
    }
}

/// Paths ('/'-separated, relative) -> nodes. Flat: listing a dir is a range scan.
pub(super) type Tree = BTreeMap<String, Node>;

const CAT_MAGIC: &[u8; 4] = b"CAT1";

/// Plaintext catalog, padded to a power-of-two KiB bucket.
pub(super) fn catalog_bytes(tree: &Tree, keys: &Keys) -> Zeroizing<Vec<u8>> {
    let len: usize = 8 + tree
        .iter()
        .map(|(p, n)| 4 + p.len() + 17 + if n.is_dir { 0 } else { 16 + KEY_LEN })
        .sum::<usize>();
    let bucket = len.max(1024).next_power_of_two();
    // Sized once (+ tag room for the in-place seal): a realloc would leave a key-bearing copy.
    let mut o = Zeroizing::new(Vec::with_capacity(bucket + TAG_LEN));
    o.extend_from_slice(CAT_MAGIC);
    o.extend_from_slice(&(tree.len() as u32).to_le_bytes());
    for (path, n) in tree {
        o.extend_from_slice(&(path.len() as u32).to_le_bytes());
        o.extend_from_slice(path.as_bytes());
        o.push(n.is_dir.into());
        o.extend_from_slice(&n.size.to_le_bytes());
        o.extend_from_slice(&n.mtime.to_le_bytes());
        if !n.is_dir {
            o.extend_from_slice(&n.blob);
            o.extend_from_slice(keys.get(n.key));
        }
    }
    debug_assert_eq!(o.len(), len);
    o.resize(bucket, 0);
    o
}

/// Inverse of [`catalog_bytes`] (keys land in a new arena).
pub(super) fn parse_catalog(b: &[u8]) -> Result<(Tree, Keys), Error> {
    let mut r = Rd(b);
    if r.take(4)? != CAT_MAGIC {
        return Err(Error::Corrupt);
    }
    let count = r.u32()?;
    let (mut tree, mut keys) = (Tree::new(), Keys::new());
    for _ in 0..count {
        let len = r.u32()? as usize;
        let path = std::str::from_utf8(r.take(len)?).map_err(|_| Error::Corrupt)?;
        let is_dir = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Corrupt),
        };
        let (size, mtime) = (r.u64()?, r.u64()?);
        let (blob, key) = match is_dir {
            true => ([0; 16], 0),
            false => (r.arr()?, keys.add(&Zeroizing::new(r.arr::<KEY_LEN>()?))),
        };
        let node = Node {
            is_dir,
            size,
            mtime,
            blob,
            key,
        };
        if super::store::norm(path).ok().as_deref() != Some(path)
            || path.is_empty()
            || tree.insert(path.to_owned(), node).is_some()
        {
            return Err(Error::Corrupt);
        }
    }
    Ok((tree, keys))
}

/// `index.bin` AAD: "index" | version | generation.
pub(super) fn index_aad(generation: u64) -> Vec<u8> {
    let mut a = b"index".to_vec();
    a.extend_from_slice(&VERSION.to_le_bytes());
    a.extend_from_slice(&generation.to_le_bytes());
    a
}

/// `index.bin` = generation u64 | nonce | AEAD(HKDF(MK, "index"), aad, padded catalog).
pub(super) fn seal_index(
    mk: &[u8; KEY_LEN],
    generation: u64,
    tree: &Tree,
    keys: &Keys,
) -> Result<Vec<u8>, Error> {
    let mut buf = catalog_bytes(tree, keys);
    let nonce = crypto::random()?;
    crypto::seal(
        &crypto::hkdf(mk, INFO_INDEX),
        &nonce,
        &index_aad(generation),
        &mut buf,
    );
    let mut o = Vec::with_capacity(8 + NONCE_LEN + buf.len());
    o.extend_from_slice(&generation.to_le_bytes());
    o.extend_from_slice(&nonce);
    o.extend_from_slice(&buf);
    Ok(o)
}

/// Decrypt `index.bin`: (generation, tree, keys).
pub(super) fn open_index(mk: &[u8; KEY_LEN], b: &[u8]) -> Result<(u64, Tree, Keys), Error> {
    let mut r = Rd(b);
    let generation = r.u64()?;
    let nonce = r.arr()?;
    let mut buf = Zeroizing::new(r.0.to_vec());
    crypto::open(
        &crypto::hkdf(mk, INFO_INDEX),
        &nonce,
        &index_aad(generation),
        &mut buf,
    )?;
    let (tree, keys) = parse_catalog(&buf)?;
    Ok((generation, tree, keys))
}

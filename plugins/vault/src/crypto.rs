//! Vault primitives (docs/VAULT-DESIGN.md 2, 4): Argon2id, HKDF-SHA256, XChaCha20-Poly1305
//! (one-shot and STREAM), HMAC-SHA256, Padmé padding, base32 recovery keys.
use super::Error;
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

pub(super) const KEY_LEN: usize = 32;
pub(super) const NONCE_LEN: usize = 24;
pub(super) const TAG_LEN: usize = 16;
pub(super) const SALT_LEN: usize = 16;
/// STREAM plaintext chunk.
pub(super) const CHUNK: usize = 64 * 1024;
/// STREAM nonce prefix: 24-byte nonce = prefix | counter u32 BE | last-chunk flag.
const PREFIX_LEN: usize = NONCE_LEN - 5;
const BLOB_VER: u8 = 1;

pub(super) type Key = Zeroizing<[u8; KEY_LEN]>;
pub(super) type HmacSha256 = Hmac<Sha256>;

/// When a stream stops: the caller's cancel, or the vault being locked meanwhile.
#[derive(Clone, Copy)]
pub(super) struct Stop<'a> {
    user: &'a AtomicBool,
    abort: Option<&'a AtomicBool>,
    /// The host job's cancel (glue `cancelled` closure), polled per chunk.
    poll: Option<&'a dyn Fn() -> bool>,
}

impl<'a> Stop<'a> {
    pub fn user(user: &'a AtomicBool) -> Self {
        Self {
            user,
            abort: None,
            poll: None,
        }
    }
    pub fn both(user: &'a AtomicBool, abort: &'a AtomicBool) -> Self {
        Self {
            user,
            abort: Some(abort),
            poll: None,
        }
    }
    /// Stops on the vault's `abort` flag or when `poll` says so.
    pub fn polled(abort: &'a AtomicBool, poll: &'a dyn Fn() -> bool) -> Self {
        Self {
            user: abort,
            abort: None,
            poll: Some(poll),
        }
    }
    /// [`Error::Cancelled`] once a flag is set (or `poll` says so).
    pub fn check(self) -> Result<(), Error> {
        let hit = |f: &AtomicBool| f.load(Ordering::Relaxed);
        match hit(self.user) || self.abort.is_some_and(hit) || self.poll.is_some_and(|p| p()) {
            true => Err(Error::Cancelled),
            false => Ok(()),
        }
    }
}

/// `N` bytes from the OS CSPRNG.
pub(super) fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
    Ok(b)
}

/// A fresh random secret key.
pub(super) fn random_key() -> Result<Key, Error> {
    let mut k = Key::default();
    getrandom::fill(&mut k[..]).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
    Ok(k)
}

/// Argon2id cost, stored in the header so it can be raised later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    /// m = 256 MiB, t = 3, p = 4 (design 2).
    pub const DEFAULT: Self = Self {
        m_kib: 256 * 1024,
        t: 3,
        p: 4,
    };
    /// Tiny cost for unit tests only.
    pub(crate) const TEST: Self = Self {
        m_kib: 8,
        t: 1,
        p: 1,
    };
    /// Least memory cost accepted from a header outside tests (a weak header is refused).
    const MIN_M_KIB: u32 = 64 * 1024;

    /// Params for a new vault or backup ([`Self::DEFAULT`]; tiny in unit tests).
    pub(super) fn for_new() -> Self {
        match test_kdf() {
            true => Self::TEST,
            false => Self::DEFAULT,
        }
    }

    /// Bounds for params read from an untrusted file: Argon2 runs before any MAC can be
    /// checked, so a crafted header must not ask for 4 GiB or a million passes; and outside
    /// tests it must not be weak either (at least 64 MiB).
    pub(super) fn check(self) -> Result<Self, Error> {
        self.check_in(test_kdf())
    }

    /// [`Self::check`]; `test`: the tiny test cost is allowed.
    pub(super) fn check_in(self, test: bool) -> Result<Self, Error> {
        let min_m = match test {
            true => 8 * self.p,
            false => Self::MIN_M_KIB.max(8 * self.p),
        };
        let ok = (1..=16).contains(&self.p)
            && (min_m..=1024 * 1024).contains(&self.m_kib)
            && (1..=16).contains(&self.t);
        ok.then_some(self).ok_or(Error::Corrupt)
    }
}

/// Unit tests make vaults with the tiny [`KdfParams::TEST`] cost; never a shipped build.
fn test_kdf() -> bool {
    cfg!(test)
}

/// Argon2id(pass, salt) -> 32 bytes.
pub(super) fn argon2(pass: &[u8], salt: &[u8; SALT_LEN], p: KdfParams) -> Result<Key, Error> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(p.m_kib, p.t, p.p, Some(KEY_LEN)).map_err(|_| Error::Corrupt)?;
    let mut out = Key::default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass, salt, &mut out[..])
        .map_err(|e| match e {
            argon2::Error::OutOfMemory => Error::Io(std::io::ErrorKind::OutOfMemory.into()),
            _ => Error::Corrupt,
        })?;
    Ok(out)
}

/// HKDF-SHA256(ikm, info) -> 32 bytes (no salt: every ikm here is already uniform or
/// Argon2 output).
pub(super) fn hkdf(ikm: &[u8], info: &[u8]) -> Key {
    let mut out = Key::default();
    hkdf::Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut out[..])
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

fn cipher(key: &[u8; KEY_LEN]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*key).into())
}

/// Encrypt `buf` in place (tag appended). `buf` should have `TAG_LEN` spare capacity so a
/// plaintext buffer is never reallocated (which would leave an unwiped copy).
pub(super) fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], aad: &[u8], buf: &mut Vec<u8>) {
    buf.reserve_exact(TAG_LEN);
    cipher(key)
        .encrypt_in_place(&XNonce::from(*nonce), aad, buf)
        .expect("XChaCha20-Poly1305 encrypts any message below 256 GiB");
}

/// Decrypt + verify `buf` in place. Any failure is [`Error::Corrupt`].
pub(super) fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    buf: &mut Vec<u8>,
) -> Result<(), Error> {
    cipher(key)
        .decrypt_in_place(&XNonce::from(*nonce), aad, buf)
        .map_err(|_| Error::Corrupt)
}

/// HMAC-SHA256 keyed with `key`.
pub(super) fn hmac(key: &[u8; KEY_LEN]) -> HmacSha256 {
    <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC takes any key length")
}

/// HMAC-SHA256(key, data).
pub(super) fn mac(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; 32] {
    let mut m = hmac(key);
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Constant-time check of `tag` = HMAC(key, data).
pub(super) fn mac_verify(key: &[u8; KEY_LEN], data: &[u8], tag: &[u8]) -> Result<(), Error> {
    let mut m = hmac(key);
    m.update(data);
    m.verify_slice(tag).map_err(|_| Error::Corrupt)
}

/// Padmé (Nikitin et al. 2019): round `len` up so that only O(log log len) bits of it leak;
/// overhead <= 12%.
pub fn padme(len: u64) -> u64 {
    if len < 2 {
        return len;
    }
    let e = 63 - len.leading_zeros(); // floor(log2 len)
    let s = 32 - e.leading_zeros(); // floor(log2 e) + 1
    let mask = (1u64 << (e - s)) - 1;
    len.checked_add(mask).map_or(len, |l| l & !mask)
}

fn stream_nonce(prefix: &[u8; PREFIX_LEN], ctr: u32, last: bool) -> [u8; NONCE_LEN] {
    let mut n = [0; NONCE_LEN];
    n[..PREFIX_LEN].copy_from_slice(prefix);
    n[PREFIX_LEN..NONCE_LEN - 1].copy_from_slice(&ctr.to_be_bytes());
    n[NONCE_LEN - 1] = last.into();
    n
}

/// STREAM encryptor (Hoang-Reyhanitabar-Rogaway-Vizár, the `aead::stream` BE32 layout):
/// `ver u8 | prefix[19] | chunks`, each chunk `CHUNK` plaintext bytes + tag except the last,
/// which carries the last flag in its nonce (truncation / reordering fail to decrypt).
/// The plaintext is zero-padded to [`padme`] of its length at [`StreamEnc::finish`].
pub(super) struct StreamEnc<W: Write> {
    key: Key,
    prefix: [u8; PREFIX_LEN],
    ctr: u32,
    aad: Vec<u8>,
    buf: Zeroizing<Vec<u8>>,
    len: u64,
    out: W,
}

impl<W: Write> StreamEnc<W> {
    pub(super) fn new(key: &[u8; KEY_LEN], aad: &[u8], mut out: W) -> Result<Self, Error> {
        let prefix = random::<PREFIX_LEN>()?;
        out.write_all(&[BLOB_VER])?;
        out.write_all(&prefix)?;
        Ok(Self {
            key: Zeroizing::new(*key),
            prefix,
            ctr: 0,
            aad: aad.to_vec(),
            buf: Zeroizing::new(Vec::with_capacity(CHUNK + TAG_LEN)),
            len: 0,
            out,
        })
    }

    fn push(&mut self, mut data: &[u8]) -> Result<(), Error> {
        while !data.is_empty() {
            if self.buf.len() == CHUNK {
                self.flush(false)?;
            }
            let n = (CHUNK - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        Ok(())
    }

    pub(super) fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        self.push(data)?;
        self.len += data.len() as u64;
        Ok(())
    }

    fn flush(&mut self, last: bool) -> Result<(), Error> {
        let nonce = stream_nonce(&self.prefix, self.ctr, last);
        self.ctr = self
            .ctr
            .checked_add(1)
            .ok_or_else(|| Error::Io(std::io::Error::other("file too large")))?;
        seal(&self.key, &nonce, &self.aad, &mut self.buf);
        self.out.write_all(&self.buf)?;
        self.buf.clear();
        Ok(())
    }

    /// Pad, write the last chunk, return the sink and the plaintext length.
    pub(super) fn finish(mut self) -> Result<(W, u64), Error> {
        let zeros = [0u8; 4096];
        let mut pad = padme(self.len) - self.len;
        while pad > 0 {
            let n = pad.min(zeros.len() as u64) as usize;
            self.push(&zeros[..n])?;
            pad -= n as u64;
        }
        self.flush(true)?;
        self.out.flush()?;
        let len = self.len;
        Ok((self.out, len))
    }
}

/// Encrypt all of `src` into `out` (see [`StreamEnc`]); stops with [`Error::Cancelled`].
pub(super) fn encrypt_stream<W: Write>(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    src: &mut dyn Read,
    out: W,
    stop: Stop<'_>,
) -> Result<(W, u64), Error> {
    let mut enc = StreamEnc::new(key, aad, out)?;
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    loop {
        stop.check()?;
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        enc.write(&buf[..n])?;
    }
    enc.finish()
}

/// STREAM decryptor for a blob of `total` bytes read from `input`.
pub(super) struct StreamDec<R: Read> {
    key: Key,
    prefix: [u8; PREFIX_LEN],
    ctr: u32,
    aad: Vec<u8>,
    remaining: u64,
    input: R,
}

impl<R: Read> StreamDec<R> {
    pub(super) fn new(
        key: &[u8; KEY_LEN],
        aad: &[u8],
        mut input: R,
        total: u64,
    ) -> Result<Self, Error> {
        let mut head = [0u8; 1 + PREFIX_LEN];
        input.read_exact(&mut head).map_err(eof_corrupt)?;
        let remaining = total.checked_sub(head.len() as u64).ok_or(Error::Corrupt)?;
        if head[0] != BLOB_VER || remaining < TAG_LEN as u64 {
            return Err(Error::Corrupt);
        }
        let mut prefix = [0; PREFIX_LEN];
        prefix.copy_from_slice(&head[1..]);
        Ok(Self {
            key: Zeroizing::new(*key),
            prefix,
            ctr: 0,
            aad: aad.to_vec(),
            remaining,
            input,
        })
    }

    /// Next plaintext chunk into `out` (replaced); false once the last chunk was read.
    pub(super) fn next(&mut self, out: &mut Zeroizing<Vec<u8>>) -> Result<bool, Error> {
        if self.remaining == 0 {
            return Ok(false);
        }
        let n = self.remaining.min((CHUNK + TAG_LEN) as u64);
        let last = n == self.remaining;
        if n < TAG_LEN as u64 {
            return Err(Error::Corrupt);
        }
        out.clear();
        out.resize(n as usize, 0);
        self.input.read_exact(out).map_err(eof_corrupt)?;
        let nonce = stream_nonce(&self.prefix, self.ctr, last);
        open(&self.key, &nonce, &self.aad, out)?;
        self.ctr = self.ctr.checked_add(1).ok_or(Error::Corrupt)?;
        self.remaining -= n;
        Ok(true)
    }

    /// Feed the first `size` plaintext bytes to `sink` (the rest is padding). `all`: read to
    /// the end (verifies the last chunk); else stop once `size` bytes were delivered.
    pub(super) fn drain(
        mut self,
        size: u64,
        all: bool,
        stop: Stop<'_>,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut chunk = Zeroizing::new(Vec::with_capacity(CHUNK + TAG_LEN));
        let mut left = size;
        while (all || left > 0) && self.next(&mut chunk)? {
            stop.check()?;
            let n = left.min(chunk.len() as u64) as usize;
            sink(&chunk[..n])?;
            left -= n as u64;
        }
        if left > 0 {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}

fn eof_corrupt(e: std::io::Error) -> Error {
    match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Error::Corrupt,
        _ => Error::Io(e),
    }
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Inverse of [`base32_encode`]; case-insensitive, `-` and whitespace ignored. `None` on a
/// bad character or non-zero trailing bits. Zeroizing: it decodes recovery keys (sized up
/// front so no partial copy is left behind by a realloc or an early return).
pub fn base32_decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8 + 1));
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes().filter(|c| *c != b'-' && !c.is_ascii_whitespace()) {
        let v = B32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (bits < 5 && acc == 0).then_some(out)
}

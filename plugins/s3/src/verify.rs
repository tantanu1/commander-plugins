//! Download integrity: a whole-object read stream is hashed as it goes and checked at its end
//! against what the server stored (S3 single-part ETag = MD5, GCS `x-goog-hash` md5 / crc32c).
//! A mismatch (or a short stream) fails the last `read` instead of returning EOF, so the
//! host drops the partial target and a move keeps its source.
use crate::config::Flavor;
use md5::{Digest, Md5};
use std::io::{self, Read};
use ureq::http::HeaderMap;

/// What the object's bytes must hash to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    Md5([u8; 16]),
    Crc32c(u32),
}

fn hex16(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Standard base64 decode (GCS hashes); `None` on bad input.
fn unbase64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
    let s = s.trim().trim_end_matches('=');
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        acc = acc << 6 | u32::from(val(c)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// The check for a response that carries the whole object (or its first range):
/// - GCS: `x-goog-hash` md5 (else crc32c, composite objects); none when GCS may transcode
///   (`x-goog-stored-content-encoding` other than identity: the bytes sent differ).
/// - S3 (`md5_etags`: AWS itself, where the rule is documented): a plain 32-hex ETag = MD5,
///   unless the object is SSE-KMS / SSE-C encrypted (ETag not an MD5) or multipart (`-N`).
pub fn expected(h: &HeaderMap, flavor: Flavor, md5_etags: bool) -> Option<Want> {
    let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok());
    match flavor {
        Flavor::Gcs => {
            if get("x-goog-stored-content-encoding").is_some_and(|e| e != "identity") {
                return None;
            }
            let hashes: Vec<(&str, &str)> = (h.get_all("x-goog-hash").iter())
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .filter_map(|kv| kv.trim().split_once('='))
                .collect();
            let find = |k: &str| hashes.iter().find(|(n, _)| *n == k).map(|(_, v)| *v);
            if let Some(m) = find("md5").and_then(unbase64) {
                return m.try_into().ok().map(Want::Md5);
            }
            let c = unbase64(find("crc32c")?)?;
            Some(Want::Crc32c(u32::from_be_bytes(c.try_into().ok()?)))
        }
        Flavor::S3 if md5_etags => {
            let kms = get("x-amz-server-side-encryption").is_some_and(|e| e.starts_with("aws:kms"));
            if kms || get("x-amz-server-side-encryption-customer-algorithm").is_some() {
                return None;
            }
            hex16(get("etag")?.trim_matches('"')).map(Want::Md5)
        }
        Flavor::S3 => None,
    }
}

/// Reflected CRC-32 table for `poly`.
fn table(poly: u32) -> [u32; 256] {
    std::array::from_fn(|i| {
        (0..8).fold(i as u32, |c, _| match c & 1 {
            1 => (c >> 1) ^ poly,
            _ => c >> 1,
        })
    })
}

/// Slicing-by-8 tables: `t[k][i]` = the CRC of byte `i` followed by `k` zero bytes.
type Tables = [[u32; 256]; 8];

fn tables(poly: u32) -> Box<Tables> {
    let mut t = Box::new([table(poly); 8]);
    for k in 1..8 {
        for i in 0..256 {
            let p = t[k - 1][i];
            t[k][i] = (p >> 8) ^ t[0][(p & 0xFF) as usize];
        }
    }
    t
}

/// CRC continued over `data`, 8 bytes a step (several times the byte-at-a-time speed: the
/// whole-object check runs on the host's copy thread, so this bounds big downloads).
fn crc(t: &Tables, crc: u32, data: &[u8]) -> u32 {
    let mut c = !crc;
    let (words, rest) = data.as_chunks::<8>();
    for w in words {
        let lo = u32::from_le_bytes([w[0], w[1], w[2], w[3]]) ^ c;
        let hi = u32::from_le_bytes([w[4], w[5], w[6], w[7]]);
        let at = |k: usize, v: u32, s: u32| t[k][((v >> s) & 0xFF) as usize];
        c = at(7, lo, 0)
            ^ at(6, lo, 8)
            ^ at(5, lo, 16)
            ^ at(4, lo, 24)
            ^ at(3, hi, 0)
            ^ at(2, hi, 8)
            ^ at(1, hi, 16)
            ^ at(0, hi, 24);
    }
    for &b in rest {
        c = t[0][((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8);
    }
    !c
}

/// CRC-32C (Castagnoli), as GCS stores it.
pub(crate) fn crc32c(c: u32, data: &[u8]) -> u32 {
    static T: std::sync::LazyLock<Box<Tables>> = std::sync::LazyLock::new(|| tables(0x82F6_3B78));
    crc(&T, c, data)
}

/// CRC-32 (IEEE, zlib), S3's `x-amz-checksum-crc32`.
pub fn crc32(data: &[u8]) -> u32 {
    static T: std::sync::LazyLock<Box<Tables>> = std::sync::LazyLock::new(|| tables(0xEDB8_8320));
    crc(&T, 0, data)
}

enum Hasher {
    Md5(Box<Md5>),
    Crc32c(u32),
}

/// Read stream that checks the whole object's hash at its end.
pub struct Verify {
    inner: Box<dyn Read + Send>,
    want: Want,
    h: Hasher,
    /// `scheme: bucket/key` for the error.
    what: String,
    /// The mismatch, repeated by every later read.
    failed: Option<String>,
    /// Checked at a good EOF.
    done: bool,
}

/// `inner` checked against `want` (`None` = nothing to check: `inner` itself).
pub fn wrap(inner: Box<dyn Read + Send>, want: Option<Want>, what: String) -> Box<dyn Read + Send> {
    let Some(want) = want else { return inner };
    let h = match want {
        Want::Md5(_) => Hasher::Md5(Box::default()),
        Want::Crc32c(_) => Hasher::Crc32c(0),
    };
    Box::new(Verify {
        inner,
        want,
        h,
        what,
        failed: None,
        done: false,
    })
}

impl Read for Verify {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(m) = &self.failed {
            return Err(io::Error::new(io::ErrorKind::InvalidData, m.clone()));
        }
        if self.done {
            return self.inner.read(buf);
        }
        let n = self.inner.read(buf)?;
        if n > 0 || buf.is_empty() {
            match &mut self.h {
                Hasher::Md5(m) => m.update(&buf[..n]),
                Hasher::Crc32c(c) => *c = crc32c(*c, &buf[..n]),
            }
            return Ok(n);
        }
        let got = match &mut self.h {
            Hasher::Md5(m) => Want::Md5(std::mem::take(m.as_mut()).finalize().into()),
            Hasher::Crc32c(c) => Want::Crc32c(*c),
        };
        if got == self.want {
            self.done = true;
            return Ok(0);
        }
        let m = format!(
            "{}: checksum mismatch: the server stored {:?}, the bytes read give {got:?} \
             (nothing written; a move keeps the source)",
            self.what, self.want
        );
        self.failed = Some(m.clone());
        Err(io::Error::new(io::ErrorKind::InvalidData, m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ureq::http::HeaderValue;

    fn read_all(r: &mut dyn Read) -> io::Result<Vec<u8>> {
        let mut v = Vec::new();
        r.read_to_end(&mut v).map(|_| v)
    }

    fn headers(list: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in list {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    /// The byte-at-a-time CRC the 8-byte steps must equal.
    fn slow(poly: u32, crc: u32, data: &[u8]) -> u32 {
        let t = table(poly);
        !data.iter().fold(!crc, |c, &b| {
            t[((c ^ u32::from(b)) & 0xFF) as usize] ^ (c >> 8)
        })
    }

    #[test]
    fn eight_bytes_a_step_equals_byte_at_a_time() {
        let data: Vec<u8> = (0..4099u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        for (a, z) in [(0, 0), (0, 7), (3, 11), (1, 4099), (5, 4000), (0, 4099)] {
            let d = &data[a..z];
            assert_eq!(crc32c(0, d), slow(0x82F6_3B78, 0, d), "{a}..{z}");
            assert_eq!(crc32c(9, d), slow(0x82F6_3B78, 9, d), "{a}..{z} continued");
            assert_eq!(crc32(d), slow(0xEDB8_8320, 0, d), "{a}..{z}");
        }
    }

    /// Not a gate: `cargo test -p commander_s3 --release bench_crc -- --ignored --nocapture`
    #[test]
    #[ignore = "timing"]
    fn bench_crc() {
        let data = vec![0x5au8; 256 << 20];
        let t = std::time::Instant::now();
        let a = slow(0x82F6_3B78, 0, &data);
        let one = t.elapsed();
        let t = std::time::Instant::now();
        assert_eq!(crc32c(0, &data), a);
        let eight = t.elapsed();
        let mbs = |d: std::time::Duration| 256.0 / d.as_secs_f64();
        println!(
            "crc32c 256 MiB: byte a step {:.0} MiB/s, 8 bytes a step {:.0} MiB/s",
            mbs(one),
            mbs(eight)
        );
    }

    #[test]
    fn crc32c_known_values() {
        assert_eq!(crc32c(0, b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(0, b""), 0);
        // in pieces = at once
        assert_eq!(crc32c(crc32c(0, b"1234"), b"56789"), 0xE306_9283);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn expected_hashes_from_headers() {
        let md5 = "1B2M2Y8AsgTpgAmY7PhCfg=="; // md5("")
        let e: [u8; 16] = Md5::digest(b"").into();
        let gcs = headers(&[
            ("x-goog-hash", "crc32c=AAAAAA=="),
            ("x-goog-hash", &format!("md5={md5}")),
        ]);
        assert_eq!(expected(&gcs, Flavor::Gcs, false), Some(Want::Md5(e)));
        let one = headers(&[("x-goog-hash", &format!("crc32c=4waSgw==,md5={md5}"))]);
        assert_eq!(expected(&one, Flavor::Gcs, false), Some(Want::Md5(e)));
        let composite = headers(&[("x-goog-hash", "crc32c=4waSgw==")]);
        assert_eq!(
            expected(&composite, Flavor::Gcs, false),
            Some(Want::Crc32c(0xE306_9283))
        );
        let gz = headers(&[
            ("x-goog-hash", "crc32c=4waSgw=="),
            ("x-goog-stored-content-encoding", "gzip"),
        ]);
        assert_eq!(expected(&gz, Flavor::Gcs, false), None, "transcoded");
        let etag = "\"d41d8cd98f00b204e9800998ecf8427e\"";
        let s3 = headers(&[("etag", etag)]);
        assert_eq!(expected(&s3, Flavor::S3, true), Some(Want::Md5(e)));
        assert_eq!(
            expected(&s3, Flavor::S3, false),
            None,
            "not AWS: ETag rules vary"
        );
        for (k, v) in [
            ("x-amz-server-side-encryption", "aws:kms"),
            ("x-amz-server-side-encryption", "aws:kms:dsse"),
            ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        ] {
            let h = headers(&[("etag", etag), (k, v)]);
            assert_eq!(expected(&h, Flavor::S3, true), None, "{v}");
        }
        let sse_s3 = headers(&[("etag", etag), ("x-amz-server-side-encryption", "AES256")]);
        assert!(expected(&sse_s3, Flavor::S3, true).is_some());
        let multi = headers(&[("etag", "\"d41d8cd98f00b204e9800998ecf8427e-3\"")]);
        assert_eq!(expected(&multi, Flavor::S3, true), None);
        assert_eq!(expected(&headers(&[]), Flavor::S3, true), None);
    }

    #[test]
    fn a_mismatch_fails_the_end_of_the_stream_and_stays_failed() {
        let data = b"hello world".to_vec();
        let good = Want::Md5(Md5::digest(&data).into());
        let mut r = wrap(
            Box::new(io::Cursor::new(data.clone())),
            Some(good),
            "s3: b/k".into(),
        );
        assert_eq!(read_all(&mut r).unwrap(), data);
        assert_eq!(r.read(&mut [0; 4]).unwrap(), 0, "EOF again is fine");
        for want in [Want::Md5([0; 16]), Want::Crc32c(1)] {
            let mut r = wrap(
                Box::new(io::Cursor::new(data.clone())),
                Some(want),
                "s3: b/k".into(),
            );
            let e = read_all(&mut r).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
            assert!(e.to_string().contains("s3: b/k: checksum mismatch"), "{e}");
            assert!(r.read(&mut [0; 4]).is_err(), "sticky");
        }
        // a short stream (connection cut) fails too
        let cut = Want::Crc32c(crc32c(0, b"hello world"));
        let mut r = wrap(
            Box::new(io::Cursor::new(b"hello".to_vec())),
            Some(cut),
            "s3: b/k".into(),
        );
        assert!(read_all(&mut r).is_err());
        let mut r = wrap(
            Box::new(io::Cursor::new(data.clone())),
            Some(cut),
            "x".into(),
        );
        assert_eq!(read_all(&mut r).unwrap(), data, "crc32c match");
        let mut plain = wrap(Box::new(io::Cursor::new(data.clone())), None, "x".into());
        assert_eq!(read_all(&mut plain).unwrap(), data);
    }

    #[test]
    fn base64_decoding() {
        assert_eq!(unbase64("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(unbase64("Zm8=").unwrap(), b"fo");
        assert_eq!(unbase64("Zg==").unwrap(), b"f");
        assert!(unbase64("Z*==").is_none());
        assert!(hex16("zz").is_none() && hex16(&"g".repeat(32)).is_none());
    }
}

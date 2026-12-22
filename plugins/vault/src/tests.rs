//! Vault tests: format, crypto, tamper, crash safety, backup, registry, VFS. Argon2 runs with
//! `KdfParams::TEST` (tiny) here.
use super::crypto::{CHUNK, KdfParams, Stop};
use super::format::{Device, Header};
use super::store::{BLOBS, HDR, INDEX, INDEX_TMP};
use super::*;
use crate::fs::{NEW_VAULT, PINNED_ICON, VaultFs};
use commander_plugin_abi::glue;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

mod flows;

pub(crate) const PASS: &str = "correct horse battery";

fn no() -> AtomicBool {
    AtomicBool::new(false)
}

fn new_vault(tmp: &Path) -> (PathBuf, UnlockedVault, RecoveryKey) {
    let dir = tmp.join("v.cvault");
    let (v, rk) = UnlockedVault::create(&dir, PASS, false).unwrap();
    (dir, v, rk)
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

fn blob_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir.join(BLOBS))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect()
}

fn snap(v: &UnlockedVault) -> backup::Snapshot {
    backup::Snapshot::of(v).unwrap()
}

/// Set `path`'s mtime `days` back.
fn age(path: &Path, days: u64) {
    let t = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 24 * 3600);
    let times = fs::FileTimes::new().set_modified(t);
    // The sweep also looks at the creation time there (see store::blob_age).
    #[cfg(windows)]
    let times = std::os::windows::fs::FileTimesExt::set_created(times, t);
    #[cfg(target_os = "macos")]
    let times = std::os::macos::fs::FileTimesExt::set_created(times, t);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_times(times)
        .unwrap();
}

#[test]
fn blob_age_takes_the_newer_of_created_and_modified() {
    use std::time::{Duration, UNIX_EPOCH};
    let t = |s| Some(UNIX_EPOCH + Duration::from_secs(s));
    let now = UNIX_EPOCH + Duration::from_secs(100);
    let age = |c, m| store::blob_age(c, m, now);
    // Downloaded today (created), original mtime long ago: young.
    assert_eq!(age(t(90), t(1)), Some(Duration::from_secs(10)));
    assert_eq!(age(t(1), t(90)), Some(Duration::from_secs(10)));
    assert_eq!(age(None, t(40)), Some(Duration::from_secs(60)));
    assert_eq!(age(t(40), None), Some(Duration::from_secs(60)));
    assert_eq!(age(None, None), None);
    assert_eq!(age(t(200), t(1)), None, "future time: unknown, kept");
}

#[test]
fn lock_unsupported_opens_unguarded_other_errors_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let f = || fs::File::create(tmp.path().join("l")).unwrap();
    let e = |k| std::io::Error::new(k, "x");
    assert!(store::lock_unsupported(f(), e(std::io::ErrorKind::Unsupported)).is_ok());
    let r = store::lock_unsupported(f(), e(std::io::ErrorKind::PermissionDenied));
    assert!(matches!(r, Err(Error::Io(_))));
}

fn flip(path: &Path, at: usize) {
    let mut b = fs::read(path).unwrap();
    b[at] ^= 0x01;
    fs::write(path, b).unwrap();
}

#[test]
fn padme_matches_the_paper_and_bounds_overhead() {
    assert_eq!(padme(0), 0);
    assert_eq!(padme(1), 1);
    assert_eq!(padme(3), 3);
    assert_eq!(padme(9), 10);
    assert_eq!(padme(1000), 1024);
    assert_eq!(padme(u64::MAX), u64::MAX);
    let mut prev = 0;
    for l in 1..200_000u64 {
        let p = padme(l);
        assert!(p >= l && (p - l) * 100 <= l * 12, "{l} -> {p}");
        assert_eq!(padme(p), p, "idempotent at {l}");
        assert!(p >= prev);
        prev = p;
    }
}

#[test]
fn base32_rfc4648_vectors_and_lenient_decode() {
    let v = [
        ("", ""),
        ("f", "MY"),
        ("fo", "MZXQ"),
        ("foo", "MZXW6"),
        ("foob", "MZXW6YQ"),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI"),
    ];
    for (plain, enc) in v {
        assert_eq!(base32_encode(plain.as_bytes()), enc);
        assert_eq!(base32_decode(enc).unwrap().as_slice(), plain.as_bytes());
    }
    assert_eq!(base32_decode("mzxw-6ytb oi").unwrap().as_slice(), b"foobar");
    assert!(base32_decode("MZ1").is_none(), "bad char");
    assert!(base32_decode("MZ").is_none(), "non-zero trailing bits");
    assert!(base32_decode("MYA").is_none(), "a dangling 5-bit group");
}

#[test]
fn recovery_key_text_round_trips() {
    let rk = RecoveryKey::random().unwrap();
    let d = rk.display();
    assert_eq!(d.split('-').count(), 13);
    assert!(d.split('-').take(12).all(|g| g.len() == 4));
    assert_eq!(*rk.last_group(), *d.rsplit('-').next().unwrap());
    let back = RecoveryKey::parse(&d.to_lowercase().replace('-', " ")).unwrap();
    assert_eq!(back.bytes(), rk.bytes());
    assert!(matches!(RecoveryKey::parse("ABCD"), Err(Error::WrongKey)));
    assert!(matches!(RecoveryKey::parse("!!"), Err(Error::WrongKey)));
    assert_eq!(format!("{rk:?}"), "RecoveryKey(..)");
}

#[test]
fn files_round_trip_across_lock_and_unlock() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    let cases = [
        ("empty", data(0)),
        ("small.txt", b"hello vault".to_vec()),
        ("chunk", data(CHUNK)),
        ("multi.bin", data(CHUNK * 2 + 123)),
    ];
    for (n, d) in &cases {
        v.write(n, d).unwrap();
        assert_eq!(&*v.read(n, VIEW_CAP).unwrap(), d, "{n}");
    }
    drop(v);
    let v = UnlockedVault::unlock(&dir, PASS).unwrap();
    for (n, d) in &cases {
        assert_eq!(&*v.read(n, VIEW_CAP).unwrap(), d, "{n} after unlock");
        assert_eq!(v.stat(n).unwrap().size, d.len() as u64);
    }
    let head = v.read_head("multi.bin", 10).unwrap();
    assert_eq!(&*head, &cases[3].1[..10]);
    let mut names: Vec<_> = v.list("").unwrap().into_iter().map(|e| e.name).collect();
    names.sort();
    assert_eq!(names, ["chunk", "empty", "multi.bin", "small.txt"]);
    assert!(matches!(
        v.read("multi.bin", 10),
        Err(Error::TooLarge { .. })
    ));
    assert!(!v.device_bound());
    assert_eq!(v.dir(), dir);
    assert!(!format!("{v:?}").contains("hello"));
}

#[test]
fn blobs_are_padded_and_rewrites_use_new_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.write("a", &data(1000)).unwrap();
    let first = blob_files(&dir);
    assert_eq!(first.len(), 1);
    // 1 + 19 header, padme(1000) = 1024 plaintext + one tag.
    assert_eq!(fs::metadata(&first[0]).unwrap().len(), 20 + 1024 + 16);
    v.write("a", b"new").unwrap();
    let second = blob_files(&dir);
    assert_eq!(second.len(), 1, "old blob deleted after the commit");
    assert_ne!(first, second);
    assert_eq!(&*v.read("a", 10).unwrap(), b"new");
}

#[test]
fn wrong_passphrase_is_one_generic_error() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, v, _) = new_vault(tmp.path());
    drop(v);
    let e = UnlockedVault::unlock(&dir, "nope").unwrap_err();
    assert!(matches!(e, Error::WrongKey));
    assert_eq!(
        e.to_string(),
        format!("wrong passphrase or not {}", platform::DEVICE)
    );
}

#[test]
fn an_unreadable_device_key_says_use_the_recovery_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, v, _) = new_vault(tmp.path());
    let bytes = fs::read(dir.join(HDR)).unwrap();
    let (mut h, _, _) = Header::parse(&bytes).unwrap();
    h.device = Some(Device {
        key_name: "Commander-Vault-test".into(),
        wrapped: vec![1, 2, 3],
    });
    fs::write(dir.join(HDR), h.to_bytes(v.mk())).unwrap();
    assert!(!format!("{h:?}").contains("Commander-Vault-test"));
    drop(v);
    // Fails before the passphrase is tried (no TPM / no such key / not the Keychain marker).
    let e = UnlockedVault::unlock(&dir, "any passphrase").unwrap_err();
    assert!(matches!(e, Error::DeviceKey(_)), "{e:?}");
    assert!(e.to_string().contains("Unlock with recovery key"));
    assert_eq!(
        glue::Error::from(e).status,
        abi::DENIED,
        "never a re-prompt"
    );
}

#[test]
fn bind_device_without_a_tpm_is_passphrase_only() {
    if platform::tpm_available() {
        return; // would create a real TPM key
    }
    let tmp = tempfile::tempdir().unwrap();
    let (v, _) = UnlockedVault::create(&tmp.path().join("b"), PASS, true).unwrap();
    assert!(!v.device_bound());
}

#[test]
fn recovery_key_unlocks_and_sets_a_new_passphrase() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, rk) = new_vault(tmp.path());
    v.write("f", b"data").unwrap();
    drop(v);
    let typed = RecoveryKey::parse(&rk.display()).unwrap();
    let v = UnlockedVault::unlock_with_recovery(&dir, &typed, "brand new pass", false).unwrap();
    assert_eq!(&*v.read("f", 10).unwrap(), b"data");
    drop(v);
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::WrongKey)
    ));
    UnlockedVault::unlock(&dir, "brand new pass").unwrap();
    // The recovery key keeps working; a wrong one does not.
    UnlockedVault::unlock_with_recovery(&dir, &rk, "third", false).unwrap();
    let other = RecoveryKey::random().unwrap();
    let e = UnlockedVault::unlock_with_recovery(&dir, &other, "x", false).unwrap_err();
    assert!(matches!(e, Error::WrongKey));
}

#[test]
fn change_passphrase_needs_the_old_one() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, rk) = new_vault(tmp.path());
    v.write("f", b"x").unwrap();
    assert!(matches!(
        v.change_passphrase("bad", "new pass"),
        Err(Error::WrongKey)
    ));
    v.change_passphrase(PASS, "new pass").unwrap();
    assert_eq!(&*v.read("f", 1).unwrap(), b"x", "still open");
    drop(v);
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::WrongKey)
    ));
    UnlockedVault::unlock(&dir, "new pass").unwrap();
    UnlockedVault::unlock_with_recovery(&dir, &rk, "again", false).unwrap();
}

#[test]
fn any_flipped_header_byte_refuses_unlock() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, v, _) = new_vault(tmp.path());
    drop(v);
    let hdr = dir.join(HDR);
    let good = fs::read(&hdr).unwrap();
    for at in 0..good.len() {
        flip(&hdr, at);
        assert!(UnlockedVault::unlock(&dir, PASS).is_err(), "byte {at}");
        fs::write(&hdr, &good).unwrap();
    }
    let mut longer = good.clone();
    longer.push(0);
    fs::write(&hdr, &longer).unwrap();
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::Corrupt)
    ));
    fs::write(&hdr, &good[..good.len() - 1]).unwrap();
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::Corrupt)
    ));
    fs::write(&hdr, b"NOTAVAULT-at-all").unwrap();
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::NotAVault)
    ));
    let mut newer = good.clone();
    newer[8] = 9;
    fs::write(&hdr, &newer).unwrap();
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::Version)
    ));
    fs::write(&hdr, &good).unwrap();
    UnlockedVault::unlock(&dir, PASS).unwrap();
}

#[test]
fn hostile_kdf_params_are_refused_before_hashing() {
    assert!(KdfParams::DEFAULT.check().is_ok());
    // Outside tests a weak header is refused (the tiny test cost included).
    assert!(KdfParams::TEST.check_in(false).is_err() && KdfParams::TEST.check_in(true).is_ok());
    let weak = KdfParams {
        m_kib: 32 * 1024,
        ..KdfParams::DEFAULT
    };
    assert!(weak.check_in(false).is_err() && KdfParams::DEFAULT.check_in(false).is_ok());
    assert_eq!(KdfParams::for_new(), KdfParams::TEST);
    let huge = KdfParams {
        m_kib: u32::MAX,
        ..KdfParams::DEFAULT
    };
    assert!(huge.check().is_err());
    let slow = KdfParams {
        t: 1_000_000,
        ..KdfParams::DEFAULT
    };
    assert!(slow.check().is_err());
    let zero_lanes = KdfParams {
        p: 0,
        ..KdfParams::DEFAULT
    };
    assert!(zero_lanes.check().is_err());
}

#[test]
fn a_flipped_index_byte_refuses_unlock() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.write("f", b"x").unwrap();
    drop(v);
    let idx = dir.join(INDEX);
    let good = fs::read(&idx).unwrap();
    for at in (0..good.len()).step_by(37).chain([good.len() - 1]) {
        flip(&idx, at);
        assert!(UnlockedVault::unlock(&dir, PASS).is_err(), "byte {at}");
        fs::write(&idx, &good).unwrap();
    }
    fs::remove_file(&idx).unwrap();
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::Corrupt)
    ));
}

#[test]
fn tampered_blobs_never_give_wrong_plaintext() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    let d = data(CHUNK * 2 + 5);
    v.write("big", &d).unwrap();
    v.write("other", b"other file").unwrap();
    let blobs = blob_files(&dir);
    let big = blobs
        .iter()
        .find(|p| fs::metadata(p).unwrap().len() > 1000)
        .unwrap()
        .clone();
    let small = blobs.iter().find(|p| **p != big).unwrap().clone();
    let good = fs::read(&big).unwrap();
    for at in [0, 1, 20, 100, CHUNK + 20, good.len() - 1] {
        flip(&big, at);
        assert!(v.read("big", VIEW_CAP).is_err(), "byte {at}");
        fs::write(&big, &good).unwrap();
    }
    // Truncated: drop the last chunk; or cut mid-chunk.
    fs::write(&big, &good[..20 + 2 * (CHUNK + 16)]).unwrap();
    assert!(v.read("big", VIEW_CAP).is_err());
    fs::write(&big, &good[..good.len() - 3]).unwrap();
    assert!(v.read("big", VIEW_CAP).is_err());
    fs::write(&big, &good[..10]).unwrap();
    assert!(v.read("big", VIEW_CAP).is_err());
    // Another file's blob swapped in.
    fs::copy(&small, &big).unwrap();
    assert!(v.read("big", VIEW_CAP).is_err());
    fs::remove_file(&big).unwrap();
    assert!(matches!(v.read("big", VIEW_CAP), Err(Error::Corrupt)));
    assert_eq!(&*v.read("other", 100).unwrap(), b"other file");
}

#[test]
fn unlock_sweeps_crash_leftovers() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.write("keep", b"kept").unwrap();
    // Crash after a blob was written, before the index commit.
    let orphan = store::write_blob(&dir, &mut &b"orphan"[..], 0, Stop::user(&no())).unwrap();
    drop(v);
    let orphan_path = dir.join(BLOBS).join(store::hex(&orphan.id));
    let stray = dir.join(BLOBS).join("not-a-blob-id");
    fs::write(&stray, b"x").unwrap();
    // A fresh unreferenced blob may be live (synced before its index): kept.
    let fresh = store::write_blob(&dir, &mut &b"fresh"[..], 0, Stop::user(&no())).unwrap();
    let fresh_path = dir.join(BLOBS).join(store::hex(&fresh.id));
    age(&orphan_path, 8);
    age(&stray, 30);
    age(&fresh_path, 6);
    fs::write(dir.join(INDEX_TMP), b"half-written index").unwrap();
    fs::write(dir.join("vault.hdr.tmp"), b"half-written header").unwrap();
    assert_eq!(blob_files(&dir).len(), 4);
    let v = UnlockedVault::unlock(&dir, PASS).unwrap();
    assert_eq!(blob_files(&dir).len(), 2, "kept + fresh");
    assert!(!orphan_path.exists() && !stray.exists() && fresh_path.exists());
    assert!(dir.join(store::LOCK).exists(), "vault.lock is no orphan");
    assert!(!dir.join(INDEX_TMP).exists() && !dir.join("vault.hdr.tmp").exists());
    assert_eq!(&*v.read("keep", 10).unwrap(), b"kept");
}

#[test]
fn a_failed_commit_keeps_the_old_catalog_and_drops_the_new_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.write("f", b"old").unwrap();
    fs::create_dir(dir.join(INDEX_TMP)).unwrap(); // index.tmp can't be created
    assert!(v.write("f", b"new").is_err());
    assert!(v.mkdir("d").is_err());
    assert_eq!(blob_files(&dir).len(), 1);
    assert_eq!(&*v.read("f", 10).unwrap(), b"old");
    fs::remove_dir(dir.join(INDEX_TMP)).unwrap();
    v.write("g", b"after").unwrap();
    drop(v);
    let v = UnlockedVault::unlock(&dir, PASS).unwrap();
    assert_eq!(&*v.read("f", 10).unwrap(), b"old");
    assert_eq!(&*v.read("g", 10).unwrap(), b"after");
    // A blob swept away before it was attached is refused.
    let mut v = v;
    let nb = store::write_blob(&dir, &mut &b"x"[..], 0, Stop::user(&no())).unwrap();
    fs::remove_file(dir.join(BLOBS).join(store::hex(&nb.id))).unwrap();
    assert!(matches!(v.attach("h", nb), Err(Error::Corrupt)));
    assert!(v.stat("h").is_err());
}

#[test]
fn names_and_contents_never_hit_the_disk_in_plaintext() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.mkdir("HiddenDirNameQ").unwrap();
    v.write("HiddenDirNameQ/SecretFileNameZ.txt", b"PlainContentMarkerW")
        .unwrap();
    let src = tmp.path().join("ImportedNameK.txt");
    fs::write(&src, b"ImportedContentMarkerJ").unwrap();
    v.import(&src, "ImportedNameK.txt", &no()).unwrap();
    let needles: [&[u8]; 5] = [
        b"HiddenDirNameQ",
        b"SecretFileNameZ",
        b"PlainContentMarkerW",
        b"ImportedNameK",
        b"ImportedContentMarkerJ",
    ];
    let mut files = vec![dir.join(HDR), dir.join(INDEX)];
    files.extend(blob_files(&dir));
    for f in files {
        let bytes = fs::read(&f).unwrap();
        for n in needles {
            assert!(
                !bytes.windows(n.len()).any(|w| w == n),
                "{} leaks {}",
                f.display(),
                String::from_utf8_lossy(n)
            );
        }
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            needles
                .iter()
                .all(|n| !name.contains(&*String::from_utf8_lossy(n)))
        );
    }
}

#[test]
fn tree_operations() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.mkdir("a").unwrap();
    v.mkdir("a/b").unwrap();
    v.write("a/b/f", b"deep").unwrap();
    v.write("a/g", b"g").unwrap();
    v.write("ab", b"sibling with a common prefix").unwrap();
    assert!(matches!(v.mkdir("a"), Err(Error::Exists)));
    assert!(matches!(v.mkdir("x/y"), Err(Error::NotFound)));
    assert!(matches!(v.mkdir(""), Err(Error::BadName)));
    assert!(matches!(v.write("a", b"x"), Err(Error::IsADir)));
    assert!(matches!(v.write("../evil", b"x"), Err(Error::BadName)));
    assert!(matches!(v.write("ab/x", b"x"), Err(Error::NotFound)));
    assert!(matches!(v.read("a", 10), Err(Error::IsADir)));
    assert!(matches!(v.list("ab"), Err(Error::NotADir)));
    assert!(matches!(v.list("zz"), Err(Error::NotFound)));
    assert!(matches!(v.read("nope", 10), Err(Error::NotFound)));
    assert_eq!(v.list("a").unwrap().len(), 2);
    assert_eq!(v.walk("a").unwrap().len(), 4, "a, a/b, a/b/f, a/g");
    assert_eq!(v.stat("a\\b").unwrap().name, "b");

    // Rename a dir: children move along; the prefix sibling stays.
    v.rename("a", "c").unwrap();
    assert_eq!(&*v.read("c/b/f", 10).unwrap(), b"deep");
    assert!(v.stat("a").is_err() && v.stat("ab").is_ok());
    assert!(matches!(v.rename("c", "c/b/x"), Err(Error::BadName)));
    assert!(matches!(v.rename("c", "ab"), Err(Error::Exists)));
    assert!(matches!(v.rename("nope", "z"), Err(Error::NotFound)));
    v.rename("c", "c").unwrap();
    v.rename("ab", "c/moved").unwrap();
    assert_eq!(
        &*v.read("c/moved", 100).unwrap(),
        b"sibling with a common prefix"
    );

    // Copy re-encrypts: new blobs, same plaintext.
    let before = blob_files(&dir).len();
    v.copy("c", "d", &no()).unwrap();
    assert_eq!(blob_files(&dir).len(), before * 2);
    assert_eq!(&*v.read("d/b/f", 10).unwrap(), b"deep");
    assert!(matches!(v.copy("c", "c/x", &no()), Err(Error::BadName)));
    assert!(matches!(v.copy("c", "d", &no()), Err(Error::Exists)));
    let stop = AtomicBool::new(true);
    assert!(matches!(v.copy("c", "e", &stop), Err(Error::Cancelled)));
    assert_eq!(
        blob_files(&dir).len(),
        before * 2,
        "a cancelled copy leaves no blobs"
    );
    assert!(v.stat("e").is_err());

    // Remove is recursive and drops the blobs.
    v.remove("d").unwrap();
    assert_eq!(blob_files(&dir).len(), before);
    assert!(matches!(v.remove("d"), Err(Error::NotFound)));
    drop(v);
    let v = UnlockedVault::unlock(&dir, PASS).unwrap();
    assert_eq!(&*v.read("c/g", 10).unwrap(), b"g");
    assert!(v.stat("d").is_err());
}

#[test]
fn import_streams_in_and_keeps_the_source_export_decrypts_out() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    let src = tmp.path().join("in.bin");
    let d = data(CHUNK * 3 + 7);
    fs::write(&src, &d).unwrap();
    v.import(&src, "in.bin", &no()).unwrap();
    assert!(src.exists(), "the original is never deleted");
    assert_eq!(&*v.read("in.bin", VIEW_CAP).unwrap(), &d[..]);
    let out = tmp.path().join("out.bin");
    v.export("in.bin", &out, &no()).unwrap();
    assert_eq!(fs::read(&out).unwrap(), d);
    // No overwrite; a cancelled export leaves no partial file.
    assert!(v.export("in.bin", &out, &no()).is_err());
    let out2 = tmp.path().join("out2.bin");
    let stop = AtomicBool::new(true);
    assert!(matches!(
        v.export("in.bin", &out2, &stop),
        Err(Error::Cancelled)
    ));
    assert!(!out2.exists());
    // A cancelled import leaves no blob.
    let n = blob_files(&dir).len();
    assert!(matches!(v.import(&src, "x", &stop), Err(Error::Cancelled)));
    assert_eq!(blob_files(&dir).len(), n);
    assert!(matches!(
        v.import(tmp.path(), "dir", &no()),
        Err(Error::IsADir)
    ));
    assert!(v.import(&tmp.path().join("missing"), "m", &no()).is_err());
}

#[test]
fn backup_round_trip_wrong_password_and_tamper() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, mut v, _) = new_vault(tmp.path());
    v.mkdir("docs").unwrap();
    v.write("docs/a.txt", b"alpha").unwrap();
    v.write("big", &data(CHUNK + 1)).unwrap();
    let bak = tmp.path().join("v.cvbak");
    backup::export(snap(&v), &bak, "backup pw", Stop::user(&no())).unwrap();
    assert!(matches!(
        backup::export(snap(&v), &bak, "pw", Stop::user(&no())),
        Err(Error::Exists)
    ));

    let to = tmp.path().join("restored.cvault");
    let (r, rk) = backup::import(
        &bak,
        "backup pw",
        &to,
        "fresh pass",
        false,
        Stop::user(&no()),
    )
    .unwrap();
    assert_eq!(&*r.read("docs/a.txt", 10).unwrap(), b"alpha");
    assert_eq!(&*r.read("big", VIEW_CAP).unwrap(), &data(CHUNK + 1)[..]);
    drop(r);
    UnlockedVault::unlock(&to, "fresh pass").unwrap();
    UnlockedVault::unlock_with_recovery(&to, &rk, "via recovery", false).unwrap();
    assert!(matches!(
        UnlockedVault::unlock(&to, PASS),
        Err(Error::WrongKey)
    ));
    // The target must not exist.
    let e = backup::import(&bak, "backup pw", &to, "p", false, Stop::user(&no())).unwrap_err();
    assert!(matches!(e, Error::Io(_)));
    assert!(to.join(HDR).exists(), "an existing folder is never touched");

    let to2 = tmp.path().join("r2.cvault");
    let e = backup::import(&bak, "wrong", &to2, "p", false, Stop::user(&no())).unwrap_err();
    assert!(matches!(e, Error::WrongKey));
    assert!(!to2.exists());

    let good = fs::read(&bak).unwrap();
    for at in [
        0,
        9,
        40,
        100,
        good.len() / 2,
        good.len() - 40,
        good.len() - 1,
    ] {
        flip(&bak, at);
        assert!(
            backup::import(&bak, "backup pw", &to2, "p", false, Stop::user(&no())).is_err(),
            "byte {at}"
        );
        assert!(!to2.exists(), "byte {at}: partial vault removed");
        fs::write(&bak, &good).unwrap();
    }
    for cut in [5, 120, good.len() - 1] {
        fs::write(&bak, &good[..cut]).unwrap();
        assert!(backup::import(&bak, "backup pw", &to2, "p", false, Stop::user(&no())).is_err());
        assert!(!to2.exists());
    }
    let mut longer = good.clone();
    longer.push(7);
    fs::write(&bak, &longer).unwrap();
    assert!(matches!(
        backup::import(&bak, "backup pw", &to2, "p", false, Stop::user(&no())),
        Err(Error::Corrupt)
    ));
    // Cancelled export leaves nothing.
    let bak2 = tmp.path().join("c.cvbak");
    let stop = AtomicBool::new(true);
    assert!(matches!(
        backup::export(snap(&v), &bak2, "pw", Stop::user(&stop)),
        Err(Error::Cancelled)
    ));
    assert!(!bak2.exists() && !tmp.path().join("c.cvbak.part").exists());
}

#[test]
fn names_are_validated() {
    for ok in ["Docs", "My vault 2", "ü"] {
        assert!(valid_name(ok), "{ok}");
    }
    for bad in [
        "",
        " x",
        "x ",
        ".",
        "..",
        "a/b",
        "a\\b",
        "a:b",
        "a\nb",
        &"x".repeat(65),
    ] {
        assert!(!valid_name(bad), "{bad:?}");
    }
}

#[test]
fn errors_map_to_io_kinds_and_locked_is_recognised() {
    use std::io::ErrorKind as K;
    let cases: [(Error, K); 6] = [
        (Error::NotFound, K::NotFound),
        (Error::Exists, K::AlreadyExists),
        (Error::Locked("v".into()), K::PermissionDenied),
        (Error::Corrupt, K::InvalidData),
        (Error::Cancelled, K::Interrupted),
        (Error::Io(K::TimedOut.into()), K::TimedOut),
    ];
    for (e, k) in cases {
        assert_eq!(std::io::Error::from(e).kind(), k);
    }
}

#[test]
fn one_instance_per_vault_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, v, _) = new_vault(tmp.path());
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::InUse)
    ));
    drop(v);
    let a = UnlockedVault::unlock(&dir, PASS).unwrap();
    assert!(matches!(
        UnlockedVault::unlock(&dir, PASS),
        Err(Error::InUse)
    ));
    let rk = RecoveryKey::random().unwrap();
    assert!(matches!(
        UnlockedVault::unlock_with_recovery(&dir, &rk, "x", false),
        Err(Error::InUse)
    ));
    drop(a);
    UnlockedVault::unlock(&dir, PASS).unwrap();
    assert_eq!(
        std::io::Error::from(Error::InUse).to_string(),
        "vault is open in another Commander window"
    );
    // No lock file is dropped into a folder that is not a vault.
    assert!(UnlockedVault::unlock(tmp.path(), PASS).is_err());
    assert!(!tmp.path().join(store::LOCK).exists());
}

#[test]
fn oversized_kdf_params_in_a_header_fail_fast() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, v, _) = new_vault(tmp.path());
    drop(v);
    let hdr = dir.join(HDR);
    let good = fs::read(&hdr).unwrap();
    // magic 8 | ver 2 | m 4 | t 4 | p 4
    for (at, val) in [(10, 2 * 1024 * 1024u32), (14, 17), (18, 17), (18, 0)] {
        let mut b = good.clone();
        b[at..at + 4].copy_from_slice(&val.to_le_bytes());
        fs::write(&hdr, &b).unwrap();
        let t = std::time::Instant::now();
        assert!(matches!(
            UnlockedVault::unlock(&dir, PASS),
            Err(Error::Corrupt)
        ));
        assert!(
            t.elapsed() < std::time::Duration::from_secs(2),
            "no Argon2 ran"
        );
    }
    let max = KdfParams {
        m_kib: 1024 * 1024,
        t: 16,
        p: 16,
    };
    assert!(max.check().is_ok());
}

#[test]
fn empty_file_blob_is_one_tag_and_reordered_chunks_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.write("empty", b"").unwrap();
    let blobs = blob_files(&dir);
    assert_eq!(fs::metadata(&blobs[0]).unwrap().len(), 20 + 16);
    assert!(v.read("empty", 0).unwrap().is_empty());
    v.remove("empty").unwrap();
    // Three chunks; swap the first two.
    let d = data(CHUNK * 2 + 10);
    v.write("three", &d).unwrap();
    let blob = blob_files(&dir).pop().unwrap();
    let mut b = fs::read(&blob).unwrap();
    let c = CHUNK + 16;
    let (first, second) = (b[20..20 + c].to_vec(), b[20 + c..20 + 2 * c].to_vec());
    b[20..20 + c].copy_from_slice(&second);
    b[20 + c..20 + 2 * c].copy_from_slice(&first);
    fs::write(&blob, &b).unwrap();
    assert!(matches!(v.read("three", VIEW_CAP), Err(Error::Corrupt)));
}

#[test]
fn a_restored_backup_has_its_own_master_key() {
    let tmp = tempfile::tempdir().unwrap();
    let (src, mut v, src_rk) = new_vault(tmp.path());
    v.write("f", b"secret").unwrap();
    let bak = tmp.path().join("b.cvbak");
    backup::export(snap(&v), &bak, "bpw", Stop::user(&no())).unwrap();
    let to = tmp.path().join("r.cvault");
    let (r, _) = backup::import(&bak, "bpw", &to, "new", false, Stop::user(&no())).unwrap();
    assert_eq!(&*r.read("f", 10).unwrap(), b"secret");
    assert_ne!(r.mk(), v.mk());
    drop(r);
    // The source's header (old passphrase / recovery key) does not open the copy.
    fs::copy(src.join(HDR), to.join(HDR)).unwrap();
    assert!(UnlockedVault::unlock(&to, PASS).is_err());
    assert!(UnlockedVault::unlock_with_recovery(&to, &src_rk, "x", false).is_err());
}

#[test]
fn backup_export_keeps_a_foreign_part_file_and_fails_on_a_vanished_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.write("f", b"x").unwrap();
    let bak = tmp.path().join("b.cvbak");
    let part = tmp.path().join("b.cvbak.part");
    fs::write(&part, b"someone else's").unwrap();
    assert!(backup::export(snap(&v), &bak, "pw", Stop::user(&no())).is_err());
    assert_eq!(fs::read(&part).unwrap(), b"someone else's");
    fs::remove_file(&part).unwrap();
    let s = snap(&v);
    for b in blob_files(&dir) {
        fs::remove_file(b).unwrap();
    }
    assert!(backup::export(s, &bak, "pw", Stop::user(&no())).is_err());
    assert!(!bak.exists() && !part.exists());
}

#[test]
fn an_abort_flag_stops_streams() {
    let tmp = tempfile::tempdir().unwrap();
    let (_, mut v, _) = new_vault(tmp.path());
    v.write("f", &data(CHUNK * 2)).unwrap();
    let (user, abort) = (no(), AtomicBool::new(true));
    let b = v.blob_ref("f").unwrap();
    let out = tmp.path().join("out");
    let e = store::export_blob(&b, &out, Stop::both(&user, &abort)).unwrap_err();
    assert!(matches!(e, Error::Cancelled));
    assert!(!out.exists());
    let e = backup::export(
        snap(&v),
        &tmp.path().join("b"),
        "pw",
        Stop::both(&user, &abort),
    );
    assert!(matches!(e, Err(Error::Cancelled)));
}

/// Tests here that drive the process-global registry run one at a time.
pub(crate) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Lists a mount through the glue `Fs` (all batches).
pub(crate) fn ls(fs: &std::sync::Arc<VaultFs>, dir: &str) -> glue::Result<Vec<(String, u32)>> {
    use glue::Fs;
    let mut l = fs.list(dir)?;
    let mut out = Vec::new();
    loop {
        let b = VaultFs::next_batch(&mut l, 2, &|| false)?;
        if b.is_empty() {
            return Ok(out);
        }
        out.extend(b.iter().map(|i| (i.name.clone(), VaultFs::icon(&l, i))));
    }
}

/// The registry is process-global: one test drives it end to end (unique names).
#[test]
fn registry_and_vfs_end_to_end() {
    use commander_plugin_abi as abi;
    use glue::Fs;
    use std::io::Read;
    use std::sync::Arc;
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let name = "RegTestVault";
    let rk = create(tmp.path(), name, PASS, false).unwrap();
    let folder = tmp.path().join(format!("{name}.cvault"));
    assert!(folder.join(HDR).is_file());
    assert!(is_unlocked(name));
    assert!(known().iter().any(|k| k.name == name && k.folder == folder));
    assert!(matches!(
        create(tmp.path(), name, PASS, false),
        Err(Error::Exists)
    ));
    assert!(matches!(
        create(tmp.path(), "a/b", PASS, false),
        Err(Error::BadName)
    ));

    with(name, |v| v.write("hello.txt", b"hi there")).unwrap();
    let src = tmp.path().join("src.txt");
    fs::write(&src, b"imported").unwrap();
    import(name, &src, "in.txt", &no()).unwrap();
    assert!(matches!(import(name, &src, "", &no()), Err(Error::BadName)));
    with(name, |v| v.mkdir("sub")).unwrap();
    assert!(matches!(
        import(name, &src, "sub", &no()),
        Err(Error::IsADir)
    ));
    let out = tmp.path().join("out.txt");
    export(name, "in.txt", &out, &no()).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"imported");
    assert!(last_activity().is_some());

    // Glue fs: the vault list (pinned row first, padlocks), a vault, a file stream.
    let root = Arc::new(VaultFs::open("vault://").unwrap());
    let rows = ls(&root, "").unwrap();
    assert_eq!(rows[0], (NEW_VAULT.to_owned(), PINNED_ICON));
    assert!(rows.contains(&(name.to_owned(), abi::ICON_UNLOCKED)));
    let vfs = Arc::new(VaultFs::open(&format!("vault://{name}")).unwrap());
    assert_eq!(ls(&vfs, "").unwrap().len(), 3);
    let mut body = Vec::new();
    vfs.reader("hello.txt", 3)
        .unwrap()
        .read_to_end(&mut body)
        .unwrap();
    assert_eq!(body, b"there");
    unlock(name, PASS).unwrap(); // already unlocked: no-op, no second instance
    assert_eq!(
        VaultFs::open("vault://NoSuchVault").unwrap_err().status,
        abi::NOT_FOUND
    );

    // Backup through the registry.
    let bak = tmp.path().join("r.cvbak");
    export_backup(name, &bak, "bpw", &|| false).unwrap();
    let rk2 = import_backup(
        &bak,
        "bpw",
        tmp.path(),
        "RegTestRestored",
        "p2",
        false,
        &|| false,
    )
    .unwrap();
    assert!(is_unlocked("RegTestRestored"));
    assert_eq!(
        with("RegTestRestored", |v| v.read("hello.txt", 100))
            .unwrap()
            .as_slice(),
        b"hi there"
    );
    drop(rk2);

    // Lock: keys gone, in-flight streams aborted, the mount asks for the passphrase.
    let mut reader = vfs.reader("hello.txt", 0).unwrap();
    let held = registry::slot(name).unwrap();
    assert!(lock(name));
    assert!(held.abort.load(std::sync::atomic::Ordering::Relaxed));
    assert!(held.vault.lock().unwrap().is_none());
    drop(held);
    assert!(reader.read(&mut [0; 4]).is_err(), "a stream stops on lock");
    assert!(!lock(name));
    assert!(!is_unlocked(name));
    let e = vfs.list("sub").err().unwrap();
    assert_eq!(e.status, abi::NEED_PASSPHRASE);
    let p = abi::auth::Passphrase::parse(&e.msg);
    assert_eq!((p.key.as_str(), p.wrong), (name, false));
    assert!(e.msg.contains("\nalt=recover\tForgot passphrase?"));
    assert!(matches!(with(name, |_| Ok(())), Err(Error::Locked(_))));
    assert!(matches!(
        export(name, "in.txt", &out, &no()),
        Err(Error::Locked(_))
    ));
    assert!(
        ls(&root, "")
            .unwrap()
            .contains(&(name.to_owned(), abi::ICON_LOCKED)),
        "locked vaults stay listed"
    );
    // Open: no secret = a lazy mount whose data ops say NEED_PASSPHRASE, a wrong one =
    // wrong=1, the right one unlocks.
    let mount = format!("vault://{name}");
    let lazy = Arc::new(VaultFs::open(&mount).unwrap());
    assert!(!is_unlocked(name));
    for e in [
        lazy.list("").err().unwrap(),
        lazy.stat("hello.txt").unwrap_err(),
        lazy.reader("hello.txt", 0).err().unwrap(),
        lazy.writer("new.txt", false, 0).err().unwrap(),
        lazy.mkdir("d").unwrap_err(),
        lazy.rename("hello.txt", "x", &|| false).unwrap_err(),
        lazy.remove_file("hello.txt").unwrap_err(),
        lazy.remove_dir("sub").unwrap_err(),
        lazy.copy("hello.txt", "y", &|| false).unwrap().unwrap_err(),
        lazy.dir_size("", &|| false, &|_| {}).unwrap().unwrap_err(),
    ] {
        assert_eq!(e.status, abi::NEED_PASSPHRASE, "{}", e.msg);
        let p = abi::auth::Passphrase::parse(&e.msg);
        assert_eq!((p.key.as_str(), p.wrong), (name, false));
        assert!(e.msg.contains("\nalt=recover\tForgot passphrase?"));
    }
    let e = VaultFs::open(&format!("{mount}\nbad")).unwrap_err();
    assert_eq!(e.status, abi::NEED_PASSPHRASE);
    assert!(abi::auth::Passphrase::parse(&e.msg).wrong);
    assert!(!e.msg.contains("bad"), "the secret never lands in an error");
    // The host's one-time open with the secret unlocks for every mount: the cached lazy one
    // now lists (the panel re-read).
    drop(VaultFs::open(&format!("{mount}\n{PASS}")).unwrap());
    assert!(is_unlocked(name));
    assert_eq!(ls(&lazy, "").unwrap().len(), 3);

    unlock_with_recovery(name, &rk, "newer pass", false).unwrap();
    lock_all();
    assert!(!is_unlocked(name) && !is_unlocked("RegTestRestored"));
    unlock(name, "newer pass").unwrap();

    // Known list management (persisted in the list file).
    assert!(matches!(unlock("NoSuchVault", PASS), Err(Error::NotFound)));
    assert!(matches!(add_known(name, &folder), Err(Error::Exists)));
    assert!(matches!(
        add_known("Other", tmp.path()),
        Err(Error::NotAVault)
    ));
    assert!(matches!(add_known("a:b", &folder), Err(Error::BadName)));
    forget(name).unwrap();
    assert!(!is_unlocked(name) && !known().iter().any(|k| k.name == name));
    assert!(
        !registry::refresh().iter().any(|k| k.name == name),
        "the list file has it removed too"
    );
    add_known(name, &folder).unwrap();
    assert!(registry::refresh().iter().any(|k| k.name == name));
    forget(name).unwrap();
    forget("RegTestRestored").unwrap();
}

/// A lock never waits for a big copy inside the vault: the copy sees the vault's abort flag
/// and stops (re-encrypting chunk by chunk), so `lock` returns promptly.
#[test]
fn lock_aborts_a_running_copy() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let (_, mut v, _) = new_vault(tmp.path());
    v.write("small", b"x").unwrap();
    let abort = AtomicBool::new(true);
    let r = v.copy_until("small", "other", Stop::both(&no(), &abort));
    assert!(matches!(r, Err(Error::Cancelled)), "abort flag stops it");
    drop(v);
    let name = "AbortCopyVault";
    create(tmp.path(), name, PASS, false).unwrap();
    let big = tmp.path().join("big.bin");
    fs::write(&big, data(24 << 20)).unwrap();
    import(name, &big, "big", &no()).unwrap();
    let job = std::thread::spawn(move || copy(name, "big", "big2", &no()));
    std::thread::sleep(std::time::Duration::from_millis(30));
    let t = std::time::Instant::now();
    assert!(lock(name));
    assert!(
        t.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        t.elapsed()
    );
    let r = job.join().unwrap();
    assert!(
        matches!(r, Ok(()) | Err(Error::Cancelled | Error::Locked(_))),
        "{r:?}"
    );
    forget(name).unwrap();
}

#[test]
fn header_info_reads_the_plain_fields_while_locked() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    v.write("a", b"12345").unwrap();
    v.mkdir("d").unwrap();
    v.write("d/b", b"xy").unwrap();
    assert_eq!(v.stats(), (2, 7));
    drop(v);
    let info = header_info(&dir).unwrap();
    assert_eq!(
        info,
        HeaderInfo {
            version: format::VERSION,
            kdf: KdfParams::TEST,
            device_bound: false,
        }
    );
    assert!(matches!(header_info(tmp.path()), Err(Error::NotAVault)));
    fs::write(dir.join(HDR), b"CMDVAULT\x01").unwrap();
    assert!(matches!(header_info(&dir), Err(Error::Corrupt)));
    fs::write(dir.join(HDR), b"NOTAVAULT header").unwrap();
    assert!(matches!(header_info(&dir), Err(Error::NotAVault)));
}

/// Rewrite `dir`'s header as bound to TPM key `key` (the MAC stays valid: `mk` signs it).
fn bind_header(dir: &Path, mk: &[u8; 32], key: &str) {
    let (mut h, _, _) = Header::parse(&fs::read(dir.join(HDR)).unwrap()).unwrap();
    h.device = Some(Device {
        key_name: key.into(),
        wrapped: vec![1, 2, 3],
    });
    fs::write(dir.join(HDR), h.to_bytes(mk)).unwrap();
}

#[test]
fn delete_vault_removes_only_vault_files_and_its_tpm_key() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let name = "DelTestVault";
    let folder = tmp.path().join(format!("{name}.cvault"));
    let deleted = std::cell::RefCell::new(Vec::<String>::new());
    let seam = |k: &str| {
        deleted.borrow_mut().push(k.into());
        Ok(())
    };
    // Foreign files (top level and in blobs/) stay, the folder with them; TPM key deleted.
    create(tmp.path(), name, PASS, false).unwrap();
    with(name, |v| v.write("f", b"secret")).unwrap();
    let key = format!("Commander-Vault-{}", "ab".repeat(16));
    with(name, |v| {
        bind_header(&folder, v.mk(), &key);
        Ok(())
    })
    .unwrap();
    fs::write(folder.join("notes.txt"), b"mine").unwrap();
    fs::write(folder.join(BLOBS).join("readme"), b"mine too").unwrap();
    fs::write(folder.join(INDEX_TMP), b"crash leftover").unwrap();
    let d = registry::delete_vault_with(name, seam).unwrap();
    assert_eq!(*deleted.borrow(), [key]);
    assert!(!d.folder_removed);
    let kept = vec![folder.join(BLOBS).join("readme"), folder.join("notes.txt")];
    assert_eq!(d.kept, kept);
    let mut left: Vec<_> = fs::read_dir(&folder)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    left.sort();
    assert_eq!(left, [folder.join(BLOBS), folder.join("notes.txt")]);
    assert_eq!(blob_files(&folder), [folder.join(BLOBS).join("readme")]);
    assert!(!is_unlocked(name) && !known().iter().any(|k| k.name == name));
    assert!(matches!(delete_vault(name), Err(Error::NotFound)));
    fs::remove_dir_all(&folder).unwrap();
    // A clean vault: everything goes, the folder too; a header naming a key that is not
    // ours (tampered) never reaches the TPM.
    create(tmp.path(), name, PASS, false).unwrap();
    with(name, |v| {
        bind_header(&folder, v.mk(), "Some-Other-Key");
        Ok(())
    })
    .unwrap();
    lock(name);
    let d = registry::delete_vault_with(name, seam).unwrap();
    assert_eq!(
        d,
        Deleted {
            folder_removed: true,
            kept: vec![]
        }
    );
    assert!(!folder.exists());
    assert_eq!(deleted.borrow().len(), 1, "no second TPM delete");
}

#[test]
fn delete_vault_refuses_a_non_vault_and_a_vault_open_elsewhere() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let name = "DelRefuseVault";
    let folder = tmp.path().join(format!("{name}.cvault"));
    let never = |_: &str| -> std::io::Result<()> { panic!("TPM delete") };
    create(tmp.path(), name, PASS, false).unwrap();
    lock(name);
    // Open in another window (it holds vault.lock): nothing is touched, still known.
    let other = UnlockedVault::unlock(&folder, PASS).unwrap();
    assert!(matches!(
        registry::delete_vault_with(name, never),
        Err(Error::InUse)
    ));
    drop(other);
    assert!(folder.join(HDR).is_file() && folder.join(INDEX).is_file());
    assert!(known().iter().any(|k| k.name == name));
    // No vault header (or not ours): refused, foreign files untouched, an unlocked vault
    // stays unlocked.
    unlock(name, PASS).unwrap();
    fs::rename(folder.join(HDR), folder.join("hdr.bak")).unwrap();
    assert!(matches!(
        registry::delete_vault_with(name, never),
        Err(Error::NotAVault)
    ));
    assert!(
        is_unlocked(name),
        "a refused delete leaves the vault as it was"
    );
    lock(name);
    fs::write(folder.join(HDR), b"not a vault header").unwrap();
    assert!(matches!(
        registry::delete_vault_with(name, never),
        Err(Error::NotAVault)
    ));
    assert!(folder.join(INDEX).is_file() && folder.join("hdr.bak").is_file());
    assert!(known().iter().any(|k| k.name == name));
    // A damaged header that is still ours: files go, no TPM key to delete.
    fs::write(folder.join(HDR), b"CMDVAULT\x01\x00").unwrap();
    let d = registry::delete_vault_with(name, never).unwrap();
    assert_eq!(d.kept, [folder.join("hdr.bak")]);
    assert!(!known().iter().any(|k| k.name == name));
}

/// A `blobs` link is never followed: the files it points at stay, the link is reported.
#[cfg(unix)]
#[test]
fn delete_never_follows_a_blobs_link() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, v, _) = new_vault(tmp.path());
    drop(v);
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let hexed = elsewhere.join("ab".repeat(16));
    fs::write(&hexed, b"not a blob").unwrap();
    fs::remove_dir_all(dir.join(BLOBS)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.join(BLOBS)).unwrap();
    let d = manage::delete_folder(&dir, |_| Ok(())).unwrap();
    assert!(hexed.is_file());
    assert_eq!(d.kept, [dir.join(BLOBS)]);
}

/// A `blobs` junction is never followed (Windows twin of the link test).
#[cfg(windows)]
#[test]
fn delete_never_follows_a_blobs_junction() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, v, _) = new_vault(tmp.path());
    drop(v);
    let elsewhere = tmp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    let hexed = elsewhere.join("ab".repeat(16));
    fs::write(&hexed, b"not a blob").unwrap();
    fs::remove_dir_all(dir.join(BLOBS)).unwrap();
    let ok = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(dir.join(BLOBS))
        .arg(&elsewhere)
        .output()
        .unwrap()
        .status
        .success();
    assert!(ok, "mklink /J");
    let d = manage::delete_folder(&dir, |_| Ok(())).unwrap();
    assert!(hexed.is_file());
    assert_eq!(d.kept, [dir.join(BLOBS)]);
}

/// Delete never runs unguarded: no file locks on the drive is an error, not a pass.
#[test]
fn delete_needs_a_working_file_lock() {
    use std::fs::TryLockError;
    assert!(manage::strict_lock(Ok(())).is_ok());
    assert!(matches!(
        manage::strict_lock(Err(TryLockError::WouldBlock)),
        Err(Error::InUse)
    ));
    let e = |k| TryLockError::Error(std::io::Error::new(k, "x"));
    let r = manage::strict_lock(Err(e(std::io::ErrorKind::Unsupported)));
    assert!(matches!(&r, Err(Error::Io(io)) if io.to_string().contains("can't confirm")));
    let r = manage::strict_lock(Err(e(std::io::ErrorKind::PermissionDenied)));
    assert!(matches!(r, Err(Error::Io(io)) if io.kind() == std::io::ErrorKind::PermissionDenied));
}

// ---- Golden fixtures (docs/VAULT-PLUGIN-DESIGN.md 6): made once by today's built-in vault
// code; the vault plugin must open them byte-for-byte. Fake test secrets only.

const GOLDEN_PASS: &str = "golden-fixture-passphrase";
const GOLDEN_BAK_PASS: &str = "golden-fixture-backup-password";
/// The cheapest Argon2 cost a release build accepts (`KdfParams::check`: m >= 64 MiB).
const GOLDEN_KDF: KdfParams = KdfParams {
    m_kib: 64 * 1024,
    t: 1,
    p: 1,
};
const GOLDEN_VAULT: &str = "golden.cvault";
const GOLDEN_BAK: &str = "golden.cvbak";
const GOLDEN_RK: &str = "recovery-key.txt";
const GOLDEN_DIRS: [&str; 2] = ["docs", "docs/nested"];

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// (vault path, content). `big.bin` spans 3 STREAM chunks (2 full + 1 partial).
fn golden_files() -> Vec<(&'static str, Vec<u8>)> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15; // xorshift64, fixed seed
    let big = (0..2 * CHUNK + 12_345)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    vec![
        ("empty.txt", Vec::new()),
        ("hello.txt", b"Hello from the golden vault.\n".to_vec()),
        ("big.bin", big),
        ("docs/nested/note.txt", b"nested file\nline 2\n".to_vec()),
        (
            "\u{dc}n\u{ef}c\u{f6}d\u{e9} \u{65e5}\u{672c} \u{444}\u{430}\u{439}\u{43b}.txt",
            "non-ASCII name \u{2713}\n".as_bytes().to_vec(),
        ),
    ]
}

/// Copy folder `from` into new folder `to` (opening a vault writes `vault.lock`, recovery
/// rewrites the header: never touch the committed fixture).
fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dst = to.join(e.file_name());
        match e.file_type().unwrap().is_dir() {
            true => copy_dir(&e.path(), &dst),
            false => {
                fs::copy(e.path(), dst).unwrap();
            }
        }
    }
}

/// `v` holds exactly the golden tree, each file equal to `expected/<path>`.
fn assert_golden(v: &UnlockedVault) {
    let exp = golden_dir().join("expected");
    let mut want: Vec<(String, bool)> = GOLDEN_DIRS.iter().map(|d| (d.to_string(), true)).collect();
    want.extend(golden_files().iter().map(|(p, _)| (p.to_string(), false)));
    want.sort();
    let mut got: Vec<(String, bool)> = (v.list("").unwrap().iter())
        .flat_map(|e| v.walk(&e.name).unwrap())
        .map(|(p, d, _)| (p, d))
        .collect();
    got.sort();
    assert_eq!(got, want);
    for (p, _) in golden_files() {
        let plain = fs::read(exp.join(p)).unwrap();
        assert_eq!(v.stat(p).unwrap().size, plain.len() as u64, "{p}");
        assert!(*v.read(p, VIEW_CAP).unwrap() == plain, "{p} differs");
    }
}

/// The committed golden fixtures open with today's code: passphrase, recovery key, backup.
#[test]
fn golden_fixtures_open() {
    let root = golden_dir();
    let tmp = tempfile::tempdir().unwrap();
    let hdr = fs::read(root.join(GOLDEN_VAULT).join(HDR)).unwrap();
    let (h, ..) = Header::parse(&hdr).unwrap();
    assert_eq!(h.kdf, GOLDEN_KDF);
    assert!(h.device.is_none());
    h.kdf.check_in(false).unwrap(); // valid in a release build

    // Passphrase (and a wrong one).
    let dir = tmp.path().join("pass.cvault");
    copy_dir(&root.join(GOLDEN_VAULT), &dir);
    assert!(matches!(
        UnlockedVault::unlock(&dir, "not the passphrase"),
        Err(Error::WrongKey)
    ));
    assert_golden(&UnlockedVault::unlock(&dir, GOLDEN_PASS).unwrap());

    // Recovery key.
    let dir = tmp.path().join("rk.cvault");
    copy_dir(&root.join(GOLDEN_VAULT), &dir);
    let rk = RecoveryKey::parse(fs::read_to_string(root.join(GOLDEN_RK)).unwrap().trim()).unwrap();
    assert_golden(&UnlockedVault::unlock_with_recovery(&dir, &rk, "new pass", false).unwrap());

    // Backup.
    let bak = root.join(GOLDEN_BAK);
    let raw = fs::read(&bak).unwrap();
    let kdf = |i: usize| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
    let bkdf = KdfParams {
        m_kib: kdf(10),
        t: kdf(14),
        p: kdf(18),
    };
    assert_eq!(bkdf, GOLDEN_KDF);
    let to = tmp.path().join("restored.cvault");
    let (r, _) =
        backup::import(&bak, GOLDEN_BAK_PASS, &to, "new", false, Stop::user(&no())).unwrap();
    assert_golden(&r);
}

// ---- Streaming writer / reader (the host's write / read streams) ----

/// `data` written through a [`store::BlobWriter`] in pieces of `split` bytes, attached at
/// `path`.
fn stream_write(v: &mut UnlockedVault, path: &str, data: &[u8], split: usize) {
    let mut w = store::BlobWriter::new(v.dir()).unwrap();
    for piece in data.chunks(split.max(1)) {
        w.write(piece).unwrap();
    }
    let nb = w.finish(store::now_ms()).unwrap();
    v.attach(path, nb).unwrap();
}

/// The streaming writer's blobs open with the UNCHANGED reader (`read_blob` / `StreamDec`),
/// for every size around the chunk edges and any write split; and they are the same size
/// as the whole-buffer writer's (same STREAM layout, same Padmé padding).
#[test]
fn streaming_writer_output_opens_with_the_unchanged_reader() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    let sizes = [
        0,
        1,
        100,
        CHUNK - 1,
        CHUNK,
        CHUNK + 1,
        2 * CHUNK,
        3 * CHUNK + 77,
    ];
    for (i, &n) in sizes.iter().enumerate() {
        let d = data(n);
        for (j, split) in [1usize, 7, 4096, CHUNK - 3, CHUNK, CHUNK + 5, 1 << 20]
            .into_iter()
            .enumerate()
        {
            if n > 300_000 && split < 4096 {
                continue; // byte-by-byte on big inputs: slow, nothing new
            }
            let (s, w) = (format!("s{i}-{j}"), format!("w{i}-{j}"));
            stream_write(&mut v, &s, &d, split);
            v.write(&w, &d).unwrap(); // the whole-buffer writer
            assert!(
                *v.read(&s, VIEW_CAP).unwrap() == d,
                "{n} bytes, split {split}"
            );
            let blob_len = |p: &str| {
                let b = v.blob_ref(p).unwrap();
                fs::metadata(b.path).unwrap().len()
            };
            assert_eq!(blob_len(&s), blob_len(&w), "{n} bytes: same layout");
            assert_eq!(v.stat(&s).unwrap().size, n as u64);
        }
    }
    // Every blob has its own id and key: no two blob files are equal.
    let mut all: Vec<Vec<u8>> = blob_files(&dir)
        .iter()
        .map(|p| fs::read(p).unwrap())
        .collect();
    let count = all.len();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), count);
    // Across a lock: the committed catalog holds them.
    drop(v);
    let v = UnlockedVault::unlock(&dir, PASS).unwrap();
    assert!(*v.read("s7-2", VIEW_CAP).unwrap() == data(3 * CHUNK + 77));
}

/// An unfinished writer leaves nothing behind; a failed attach removes its blob.
#[test]
fn streaming_writer_abort_leaves_no_blob() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    let mut w = store::BlobWriter::new(v.dir()).unwrap();
    w.write(&data(CHUNK * 2)).unwrap();
    assert_eq!(blob_files(&dir).len(), 1);
    drop(w);
    assert!(blob_files(&dir).is_empty(), "dropped = aborted");
    v.mkdir("d").unwrap();
    let w = store::BlobWriter::new(v.dir()).unwrap();
    let nb = w.finish(0).unwrap();
    assert!(matches!(v.attach("d", nb), Err(Error::IsADir)));
    assert!(
        blob_files(&dir).is_empty(),
        "refused attach removed the blob"
    );
}

/// A passphrase change prepared from a header another change already replaced is refused
/// with its own error (not "open in another window"), and writes nothing.
#[test]
fn a_stale_passphrase_change_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, _) = new_vault(tmp.path());
    let c = store::PassChange::prepare(v.header_snapshot(), PASS, "first new passphrase").unwrap();
    v.change_passphrase(PASS, "second new passphrase").unwrap();
    let e = v.apply_pass_change(c).unwrap_err();
    assert!(matches!(e, Error::PassChanged));
    assert!(e.to_string().contains("changed meanwhile"));
    drop(v);
    UnlockedVault::unlock(&dir, "second new passphrase").unwrap();
}

/// A new vault is only made in a folder this call creates: an existing one, even empty,
/// is refused and left as it was.
#[test]
fn create_refuses_an_existing_empty_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("e.cvault");
    fs::create_dir(&dir).unwrap();
    assert!(matches!(
        UnlockedVault::create(&dir, PASS, false),
        Err(Error::Exists)
    ));
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
}

/// A create that fails after making its folder removes what it made (and only that).
#[test]
fn a_failed_create_removes_its_folder() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("f.cvault");
    store::fail_write::arm();
    assert!(UnlockedVault::create(&dir, PASS, false).is_err());
    assert!(!dir.exists(), "folder removed");
    assert!(tmp.path().is_dir(), "the parent stays");
    UnlockedVault::create(&dir, PASS, false).unwrap(); // and the name is free again
}

/// Recovery sets a new passphrase and keeps the recovery key; a passphrase change never
/// touches the recovery slot.
#[test]
fn recovery_key_survives_recover_and_passwd() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, mut v, rk) = new_vault(tmp.path());
    let slot = v.header_snapshot().recovery;
    v.change_passphrase(PASS, "changed passphrase 1").unwrap();
    assert!(
        v.header_snapshot().recovery == slot,
        "passwd keeps the recovery slot"
    );
    drop(v);
    let v = UnlockedVault::unlock_with_recovery(&dir, &rk, "recovered pass 1", false).unwrap();
    assert!(v.header_snapshot().recovery == slot);
    drop(v);
    // The same (old) key again, then the passphrase it set.
    drop(UnlockedVault::unlock_with_recovery(&dir, &rk, "recovered pass 2", false).unwrap());
    UnlockedVault::unlock(&dir, "recovered pass 2").unwrap();
}

/// A failed write poisons the writer: later writes and finish fail, the blob is removed.
#[test]
fn streaming_writer_poisoned_by_a_failed_write() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, v, _) = new_vault(tmp.path());
    let mut w = store::BlobWriter::new(v.dir()).unwrap();
    w.write(&data(CHUNK + 10)).unwrap();
    store::fail_write::arm();
    assert!(w.write(&data(100)).is_err());
    assert!(w.write(b"more").is_err(), "poisoned");
    assert!(w.finish(0).is_err());
    assert!(blob_files(&dir).is_empty(), "the broken blob is removed");
}

/// [`store::BlobReader`]: offsets, small reads, tail verification, tampering.
#[test]
fn blob_reader_streams_offsets_and_verifies() {
    use std::io::Read;
    let tmp = tempfile::tempdir().unwrap();
    let (_, mut v, _) = new_vault(tmp.path());
    let d = data(2 * CHUNK + 999);
    v.write("f", &d).unwrap();
    v.write("e", b"").unwrap();
    let never = || Box::new(|| false) as Box<dyn Fn() -> bool + Send>;
    for off in [
        0,
        1,
        CHUNK as u64 - 1,
        CHUNK as u64,
        2 * CHUNK as u64 + 998,
        1 << 40,
    ] {
        let b = v.blob_ref("f").unwrap();
        let mut r = store::BlobReader::new(&b, off, never()).unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 777];
        loop {
            match r.read(&mut buf).unwrap() {
                0 => break,
                n => got.extend_from_slice(&buf[..n]),
            }
        }
        let start = (off as usize).min(d.len());
        assert!(got == d[start..], "offset {off}");
    }
    let mut out = Vec::new();
    store::BlobReader::new(&v.blob_ref("e").unwrap(), 0, never())
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    assert!(out.is_empty());
    // A stop request ends the stream.
    let b = v.blob_ref("f").unwrap();
    let mut r = store::BlobReader::new(&b, 0, Box::new(|| true)).unwrap();
    assert!(r.read(&mut [0; 8]).is_err());
    // A flipped byte in the padding tail fails at the end (the whole stream is verified).
    let path = v.blob_ref("f").unwrap().path;
    let len = fs::metadata(&path).unwrap().len() as usize;
    flip(&path, len - 1);
    let mut r = store::BlobReader::new(&v.blob_ref("f").unwrap(), 0, never()).unwrap();
    assert!(r.read_to_end(&mut Vec::new()).is_err());
}

/// The golden vault's files stream out byte-equal through the plugin's reader too.
#[test]
fn golden_fixtures_stream_through_the_reader() {
    use std::io::Read;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("g.cvault");
    copy_dir(&golden_dir().join(GOLDEN_VAULT), &dir);
    let v = UnlockedVault::unlock(&dir, GOLDEN_PASS).unwrap();
    for (p, _) in golden_files() {
        let plain = fs::read(golden_dir().join("expected").join(p)).unwrap();
        let mut got = Vec::new();
        store::BlobReader::new(&v.blob_ref(p).unwrap(), 0, Box::new(|| false))
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert!(got == plain, "{p}");
    }
}

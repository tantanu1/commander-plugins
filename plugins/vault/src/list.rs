//! The vault list `vault.vaults.toml` and the settings file `vault.toml`, next to Commander's
//! config.toml. Only names and folders are ever stored, never anything about the contents.
//!
//! Several Commander windows (processes) share the list: every change re-reads the file,
//! applies just that change (add one name / remove one name) and writes it atomically (temp
//! file + rename). Never a union of an in-memory list with the file: a name another window
//! removed stays removed. A file that does not parse is never written over.
//!
//! First run (no list file): `vaults` and `vault_lock_minutes` are imported from Commander's
//! config.toml (the built-in vault's legacy fields, docs/VAULT-PLUGIN-DESIGN.md 6).
use crate::Error;
use crate::registry::{KnownVault, valid_name};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

/// Serializes this process's list writes (first-run import, [`update`]): two threads never
/// re-read + write over each other. Other processes: the atomic rename (last one wins, each
/// applying only its own change to a fresh read).
static WRITE: Mutex<()> = Mutex::new(());

fn write_lock() -> MutexGuard<'static, ()> {
    WRITE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Auto-lock default and bounds (plugin.toml `[settings]` `lock_minutes`).
pub const LOCK_MINUTES: u32 = 60;
const LOCK_MIN: u32 = 1;
const LOCK_MAX: u32 = 1440;

/// Where the plugin's files live.
#[derive(Debug, Clone, Default)]
pub(crate) struct Paths {
    /// `vault.vaults.toml`.
    pub list: Option<PathBuf>,
    /// `vault.toml` (`[settings]`).
    pub settings: Option<PathBuf>,
    /// Commander's config.toml (legacy import only; never written).
    pub legacy: Option<PathBuf>,
}

impl Paths {
    /// Under `dir` (tests).
    #[cfg(test)]
    pub(crate) fn under(dir: &Path) -> Self {
        Self {
            list: Some(dir.join("vault.vaults.toml")),
            settings: Some(dir.join("vault.toml")),
            legacy: Some(dir.join("config.toml")),
        }
    }
}

/// This process's paths: next to config.toml (`COMMANDER_VAULT_LIST` /
/// `COMMANDER_VAULT_CONFIG` override). Unit tests use a private temp dir instead, never the
/// real config dir.
pub(crate) fn paths() -> &'static Paths {
    static P: OnceLock<Paths> = OnceLock::new();
    P.get_or_init(|| {
        #[cfg(test)]
        {
            let dir = std::env::temp_dir().join(format!("cmdr-vault-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Paths::under(&dir)
        }
        #[cfg(not(test))]
        {
            use commander_plugin_abi::url::config_file;
            Paths {
                list: config_file("COMMANDER_VAULT_LIST", "vault.vaults.toml"),
                settings: config_file("COMMANDER_VAULT_CONFIG", "vault.toml"),
                legacy: config_file("COMMANDER_VAULT_LEGACY_CONFIG", "config.toml"),
            }
        }
    })
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ListFile {
    #[serde(default)]
    vaults: Vec<KnownVault>,
}

/// The legacy fields of Commander's config.toml (everything else is ignored).
#[derive(Debug, Default)]
struct Legacy {
    vaults: Vec<KnownVault>,
    vault_lock_minutes: Option<i64>,
}

impl Legacy {
    /// From config.toml's text. A file that does not parse at all: [`Error::LegacyConfig`].
    /// A wrongly typed `vaults` entry or `vault_lock_minutes` is skipped (logged); the rest
    /// is imported.
    fn parse(text: &str) -> Result<Self, Error> {
        let t: toml::Table = text
            .parse()
            .map_err(|e: toml::de::Error| Error::LegacyConfig(e.message().to_owned()))?;
        let skip = |what: &str| {
            crate::log(
                commander_plugin_abi::LOG_WARN,
                &format!("vault: config.toml {what} has the wrong type; skipped"),
            );
        };
        let vaults = match t.get("vaults") {
            None => Vec::new(),
            Some(toml::Value::Array(a)) => (a.iter())
                .filter_map(|v| {
                    let k = v.clone().try_into::<KnownVault>();
                    k.inspect_err(|_| skip("a vaults entry")).ok()
                })
                .collect(),
            Some(_) => {
                skip("vaults");
                Vec::new()
            }
        };
        let vault_lock_minutes = match t.get("vault_lock_minutes") {
            None => None,
            Some(v) => v.as_integer().or_else(|| {
                skip("vault_lock_minutes");
                None
            }),
        };
        Ok(Self {
            vaults,
            vault_lock_minutes,
        })
    }
}

fn bad_file(p: &Path, e: impl std::fmt::Display) -> Error {
    Error::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("{}: {e}", p.display()),
    ))
}

/// Valid names only, first of each name kept.
fn clean(list: Vec<KnownVault>) -> Vec<KnownVault> {
    let mut out: Vec<KnownVault> = Vec::with_capacity(list.len());
    for k in list {
        if valid_name(&k.name) && !out.iter().any(|x| x.name == k.name) {
            out.push(k);
        }
    }
    out
}

fn read_text(p: &Path) -> Result<Option<String>, Error> {
    match std::fs::read_to_string(p) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::Io(e)),
    }
}

/// `text` written to `p` atomically: `<p>.<pid>.tmp`, fsync, rename (parent created).
fn write_atomic(p: &Path, text: &str) -> Result<(), Error> {
    let dir = p.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("vault");
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = format!("{name}.{}-{seq}.tmp", std::process::id());
    let fname = p.file_name().map(|n| n.to_owned()).unwrap_or_default();
    crate::store::write_durable(dir, &tmp, &fname.to_string_lossy(), text.as_bytes()).inspect_err(
        |_| {
            let _ = std::fs::remove_file(dir.join(&tmp));
        },
    )?;
    Ok(())
}

/// The list in file `p`; `None` = no file yet.
fn read_list(p: &Path) -> Result<Option<Vec<KnownVault>>, Error> {
    let Some(text) = read_text(p)? else {
        return Ok(None);
    };
    let f: ListFile = toml::from_str(&text).map_err(|e| bad_file(p, e))?;
    Ok(Some(clean(f.vaults)))
}

fn write_list(p: &Path, list: &[KnownVault]) -> Result<(), Error> {
    let f = ListFile {
        vaults: list.to_vec(),
    };
    let text = toml::to_string_pretty(&f).map_err(|e| bad_file(p, e))?;
    write_atomic(
        p,
        &format!("# Commander vault list (names and folders only)\n{text}"),
    )
}

/// The known vaults. No list file yet: imports the legacy config.toml fields once (and
/// writes the list file, and `lock_minutes` into the settings file if it has none). A
/// config.toml that does not parse: one notify, an empty list, nothing written (the import
/// runs once it is fixed).
pub(crate) fn load(paths: &Paths) -> Result<Vec<KnownVault>, Error> {
    load_strict(paths).or_else(|e| match e {
        Error::LegacyConfig(_) => {
            static TOLD: std::sync::Once = std::sync::Once::new();
            TOLD.call_once(|| {
                commander_plugin_abi::host::notify(
                    commander_plugin_abi::LOG_WARN,
                    "config.toml has an error: your vaults from it will be imported once it is fixed",
                );
            });
            crate::log(commander_plugin_abi::LOG_WARN, &format!("vault: {e}"));
            Ok(Vec::new())
        }
        e => Err(e),
    })
}

/// [`load`], but a config.toml that does not parse is [`Error::LegacyConfig`] (before
/// anything is written: creating a vault then would skip its import for good).
pub(crate) fn load_strict(paths: &Paths) -> Result<Vec<KnownVault>, Error> {
    let Some(list_path) = &paths.list else {
        return Ok(Vec::new()); // no config dir: nothing persisted
    };
    if let Some(list) = read_list(list_path)? {
        return Ok(list);
    }
    let _w = write_lock();
    load_locked(paths, list_path)
}

/// [`load_strict`] with [`WRITE`] held (the first-run import writes the list file).
fn load_locked(paths: &Paths, list_path: &Path) -> Result<Vec<KnownVault>, Error> {
    if let Some(list) = read_list(list_path)? {
        return Ok(list); // another thread imported meanwhile
    }
    let legacy = match paths.legacy.as_deref().map(read_text).transpose()? {
        Some(Some(text)) => Legacy::parse(&text)?,
        _ => Legacy::default(),
    };
    let list = clean(legacy.vaults);
    write_list(list_path, &list)?;
    if let (Some(min), Some(s)) = (legacy.vault_lock_minutes, &paths.settings) {
        let _ = import_lock_minutes(s, min); // best effort: the default applies otherwise
    }
    Ok(list)
}

/// `lock_minutes = min` into settings file `p` unless it has one (other keys kept).
fn import_lock_minutes(p: &Path, min: i64) -> Result<(), Error> {
    let mut t: toml::Table = match read_text(p)? {
        Some(text) => text.parse().map_err(|e| bad_file(p, e))?,
        None => toml::Table::new(),
    };
    if t.contains_key("lock_minutes") {
        return Ok(());
    }
    let min = min.clamp(i64::from(LOCK_MIN), i64::from(LOCK_MAX));
    t.insert("lock_minutes".into(), toml::Value::Integer(min));
    write_atomic(p, &toml::to_string(&t).map_err(|e| bad_file(p, e))?)
}

/// Re-read the list, apply `change` to it and write it back; returns `change`'s result
/// and the list as written. The file is never written when `change` fails.
pub(crate) fn update<R>(
    paths: &Paths,
    change: impl FnOnce(&mut Vec<KnownVault>) -> Result<R, Error>,
) -> Result<(R, Vec<KnownVault>), Error> {
    let Some(p) = &paths.list else {
        let mut list = Vec::new();
        return Ok((change(&mut list)?, list));
    };
    let _w = write_lock();
    // A legacy config.toml that does not parse fails the change (writing the list now would
    // skip its import for good).
    let mut list = load_locked(paths, p)?;
    let r = change(&mut list)?;
    write_list(p, &list)?;
    Ok((r, list))
}

/// Auto-lock minutes from the settings file (re-read on every call: edits apply without a
/// restart); missing / bad = [`LOCK_MINUTES`], out of range = clamped.
pub(crate) fn lock_minutes(paths: &Paths) -> u32 {
    let read = || -> Option<i64> {
        let text = std::fs::read_to_string(paths.settings.as_ref()?).ok()?;
        text.parse::<toml::Table>()
            .ok()?
            .get("lock_minutes")?
            .as_integer()
    };
    read().map_or(LOCK_MINUTES, |m| {
        m.clamp(i64::from(LOCK_MIN), i64::from(LOCK_MAX)) as u32
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kv(name: &str) -> KnownVault {
        KnownVault {
            name: name.into(),
            folder: PathBuf::from(format!("/v/{name}.cvault")),
        }
    }

    #[test]
    fn first_load_imports_the_legacy_config_once() {
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths::under(tmp.path());
        std::fs::write(
            p.legacy.as_ref().unwrap(),
            "left_dir = 'C:/x'\nvault_lock_minutes = 15\n\
             [[vaults]]\nname = 'Bank'\nfolder = '/v/Bank.cvault'\n\
             [[vaults]]\nname = 'bad/name'\nfolder = '/v/x'\n\
             [[vaults]]\nname = 'Bank'\nfolder = '/v/dup'\n",
        )
        .unwrap();
        assert_eq!(load(&p).unwrap(), [kv("Bank")]);
        assert!(p.list.as_ref().unwrap().is_file(), "list file written");
        assert_eq!(lock_minutes(&p), 15);
        // The legacy file is never read again: a later edit there changes nothing.
        std::fs::write(p.legacy.as_ref().unwrap(), "vaults = []\n").unwrap();
        assert_eq!(load(&p).unwrap(), [kv("Bank")]);
        // A settings file that already has lock_minutes keeps it.
        let tmp2 = tempfile::tempdir().unwrap();
        let p2 = Paths::under(tmp2.path());
        std::fs::write(p2.settings.as_ref().unwrap(), "lock_minutes = 5\nx = 1\n").unwrap();
        std::fs::write(p2.legacy.as_ref().unwrap(), "vault_lock_minutes = 99999\n").unwrap();
        assert_eq!(load(&p2).unwrap(), []);
        assert_eq!(lock_minutes(&p2), 5);
    }

    #[test]
    fn no_legacy_config_is_an_empty_list() {
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths::under(tmp.path());
        assert_eq!(load(&p).unwrap(), []);
        assert_eq!(lock_minutes(&p), LOCK_MINUTES);
        assert!(load(&Paths::default()).unwrap().is_empty());
    }

    /// Two windows: each change re-reads the file, so a removal by one is never undone by
    /// the other's next write (the union bug), and both additions survive.
    #[test]
    fn changes_merge_and_a_removed_name_stays_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths::under(tmp.path());
        update(&p, |l| {
            l.extend([kv("A"), kv("B")]);
            Ok(())
        })
        .unwrap();
        // Window 1 still believes [A, B]; window 2 removes A.
        let window1 = load(&p).unwrap();
        update(&p, |l| {
            l.retain(|k| k.name != "A");
            Ok(())
        })
        .unwrap();
        // Window 1 adds C: A must not come back.
        let ((), now) = update(&p, |l| {
            l.push(kv("C"));
            Ok(())
        })
        .unwrap();
        assert_eq!(window1.len(), 2);
        assert_eq!(now, [kv("B"), kv("C")]);
        assert_eq!(load(&p).unwrap(), now);
        // A failing change writes nothing.
        let e = update(&p, |l| {
            l.clear();
            Err::<(), _>(Error::Exists)
        });
        assert!(matches!(e, Err(Error::Exists)));
        assert_eq!(load(&p).unwrap(), now);
    }

    #[test]
    fn a_broken_list_file_is_never_written_over() {
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths::under(tmp.path());
        let lp = p.list.clone().unwrap();
        std::fs::write(&lp, "this is [not toml").unwrap();
        assert!(load(&p).is_err());
        let add = |l: &mut Vec<KnownVault>| {
            l.push(kv("A"));
            Ok(())
        };
        assert!(update(&p, add).is_err());
        assert_eq!(std::fs::read_to_string(&lp).unwrap(), "this is [not toml");
    }

    /// A config.toml that does not parse: nothing imported, no list file, changes refused;
    /// once it parses the import runs.
    #[test]
    fn a_broken_legacy_config_is_imported_later() {
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths::under(tmp.path());
        let legacy = p.legacy.clone().unwrap();
        std::fs::write(&legacy, "[[vaults]\nname = 'Bank'").unwrap();
        assert_eq!(load(&p).unwrap(), []);
        assert!(matches!(load_strict(&p), Err(Error::LegacyConfig(_))));
        assert!(!p.list.as_ref().unwrap().exists(), "no list file written");
        assert!(update(&p, |_| Ok(())).is_err());
        std::fs::write(
            &legacy,
            "[[vaults]]\nname = 'Bank'\nfolder = '/v/Bank.cvault'\n",
        )
        .unwrap();
        assert_eq!(load(&p).unwrap(), [kv("Bank")]);
    }

    /// Wrongly typed legacy fields are skipped, the rest imported.
    #[test]
    fn legacy_fields_of_the_wrong_type_are_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths::under(tmp.path());
        std::fs::write(
            p.legacy.as_ref().unwrap(),
            "vault_lock_minutes = 'soon'\n\
             [[vaults]]\nname = 'Bank'\nfolder = '/v/Bank.cvault'\n\
             [[vaults]]\nname = 7\nfolder = '/v/x'\n",
        )
        .unwrap();
        assert_eq!(load(&p).unwrap(), [kv("Bank")]);
        assert_eq!(lock_minutes(&p), LOCK_MINUTES);
        let tmp2 = tempfile::tempdir().unwrap();
        let p2 = Paths::under(tmp2.path());
        std::fs::write(
            p2.legacy.as_ref().unwrap(),
            "vaults = 'x'\nvault_lock_minutes = 9\n",
        )
        .unwrap();
        assert_eq!(load(&p2).unwrap(), []);
        assert_eq!(lock_minutes(&p2), 9);
    }

    /// Threads of one process: every change survives (serialized re-read + write, unique
    /// temp names).
    #[test]
    fn concurrent_updates_all_land() {
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths::under(tmp.path());
        std::thread::scope(|s| {
            for i in 0..8 {
                let p = &p;
                s.spawn(move || {
                    update(p, |l| {
                        l.push(kv(&format!("V{i}")));
                        Ok(())
                    })
                    .unwrap()
                });
            }
        });
        let mut names: Vec<String> = load(&p).unwrap().into_iter().map(|k| k.name).collect();
        names.sort();
        assert_eq!(names, (0..8).map(|i| format!("V{i}")).collect::<Vec<_>>());
    }

    #[test]
    fn lock_minutes_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let p = Paths::under(tmp.path());
        let s = p.settings.clone().unwrap();
        for (text, want) in [
            ("lock_minutes = 0", 1),
            ("lock_minutes = 5000", 1440),
            ("lock_minutes = 'x'", 60),
            ("not toml [", 60),
            ("lock_minutes = 30", 30),
        ] {
            std::fs::write(&s, text).unwrap();
            assert_eq!(lock_minutes(&p), want, "{text}");
        }
    }
}

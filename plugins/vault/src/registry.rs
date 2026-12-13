//! Process-wide registry: known vaults (name -> folder; persisted in `vault.vaults.toml`,
//! [`crate::list`]), unlocked vaults by name, and the last vault-operation time (the idle
//! auto-lock, [`crate::life`]). Thread-safe; vault ops run on worker threads.
use super::crypto::Stop;
use super::manage::{self, Deleted};
use super::store::{self, UnlockedVault};
use super::{Error, RecoveryKey, backup, list, platform};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// A vault the user created or opened: only its name and folder are ever persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownVault {
    pub name: String,
    pub folder: PathBuf,
}

/// One unlocked vault. `vault` is `None` once locked: [`lock`] takes it out (wiping its
/// keys) even while another thread still holds the `Arc`; `abort` stops the streams
/// ([`import`], [`export`], backups, copy-out) that run without the vault mutex.
pub(super) struct Open {
    pub(super) vault: Mutex<Option<UnlockedVault>>,
    pub(super) abort: AtomicBool,
}

pub(super) type Slot = Arc<Open>;

struct Reg {
    /// The list file as last read / written (`None`: not read yet).
    known: Option<Vec<KnownVault>>,
    open: BTreeMap<String, Slot>,
    last: Option<Instant>,
}

static REG: Mutex<Reg> = Mutex::new(Reg {
    known: None,
    open: BTreeMap::new(),
    last: None,
});

/// Bumped by [`lock_all`] (sleep, screen lock, exit, idle...): an unlock whose Argon2 ran
/// across one is dropped by [`put`] instead of registered (the user asked for "all locked").
static LOCK_EPOCH: AtomicU64 = AtomicU64::new(0);

pub(super) fn epoch() -> u64 {
    LOCK_EPOCH.load(Ordering::Acquire)
}

/// Start of an unlock (unlock / recover / create / import): counts as vault use first, so
/// the idle check can't lock all on an old timestamp while Argon2 runs; then the [`epoch`]
/// for [`put`].
fn begin_unlock() -> u64 {
    reg().last = Some(Instant::now());
    epoch()
}

fn reg() -> MutexGuard<'static, Reg> {
    REG.lock().unwrap_or_else(PoisonError::into_inner)
}

fn guard(s: &Slot) -> MutexGuard<'_, Option<UnlockedVault>> {
    s.vault.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Abort `s`'s streams, then wait for its running op and wipe it.
fn close(s: &Slot) -> bool {
    s.abort.store(true, Ordering::Relaxed);
    guard(s).take().is_some()
}

/// A vault name: 1..=64 chars, no path separators, `:` or control chars, not `.` / `..`,
/// no leading / trailing space (it is a `vault://` path segment and a folder name).
pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.chars().count())
        && name.trim() == name
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || "/\\:*?\"<>|".contains(c))
}

/// Known vaults (the `vault://` root), from the list file (read once; [`refresh`] re-reads).
/// An unreadable list file lists nothing (and is never written over).
pub fn known() -> Vec<KnownVault> {
    if let Some(k) = &reg().known {
        return k.clone();
    }
    refresh()
}

/// Re-read the list file (another window may have changed it).
pub fn refresh() -> Vec<KnownVault> {
    let list = list::load(list::paths()).unwrap_or_else(|e| {
        crate::log(
            commander_plugin_abi::LOG_WARN,
            &format!("vault: list not read: {e}"),
        );
        Vec::new()
    });
    reg().known = Some(list.clone());
    list
}

/// Apply `change` to the list file (re-read first: multi-window safe) and cache the result.
fn change_list<R>(
    change: impl FnOnce(&mut Vec<KnownVault>) -> Result<R, Error>,
) -> Result<R, Error> {
    let (r, list) = list::update(list::paths(), change)?;
    reg().known = Some(list);
    Ok(r)
}

/// Remember an existing vault folder under `name` (Add existing vault). It must hold a
/// vault header; the name must be free.
pub fn add_known(name: &str, folder: &Path) -> Result<(), Error> {
    if !valid_name(name) {
        return Err(Error::BadName);
    }
    if !folder.join(store::HDR).is_file() {
        return Err(Error::NotAVault);
    }
    change_list(|l| {
        if l.iter().any(|k| k.name == name) {
            return Err(Error::Exists);
        }
        l.push(KnownVault {
            name: name.to_owned(),
            folder: folder.to_path_buf(),
        });
        Ok(())
    })
}

/// Lock and drop `name` from the known list (its folder stays on disk).
pub fn forget(name: &str) -> Result<(), Error> {
    lock(name);
    change_list(|l| {
        l.retain(|k| k.name != name);
        Ok(())
    })
}

/// Delete known vault `name` for good (design 6): lock it, delete its TPM key, remove only
/// the vault's own files and then its folder if empty, forget it. Foreign files stay (see
/// [`Deleted::kept`]). [`Error::InUse`]: open in another Commander window; [`Error::NotAVault`]:
/// its folder holds no vault (nothing is touched, it stays in the list).
pub fn delete_vault(name: &str) -> Result<Deleted, Error> {
    delete_vault_with(name, platform::tpm_delete)
}

/// [`delete_vault`] with the TPM key deletion as a seam (tests).
pub(super) fn delete_vault_with(
    name: &str,
    tpm_delete: impl FnOnce(&str) -> std::io::Result<()>,
) -> Result<Deleted, Error> {
    let folder = folder_of(name)?;
    manage::vault_header(&folder)?; // refused: the vault stays as it was (unlocked too)
    crate::life::lock_one(name); // revoked even if the delete below fails
    let d = manage::delete_folder(&folder, tpm_delete)?;
    forget(name)?;
    Ok(d)
}

/// Undo a new vault whose recovery key was never confirmed (new / import): lock and forget
/// it; when `fresh` (its folder was made by that run: `create_dir`, refused if it existed)
/// also delete the vault's own files and its TPM key ([`manage::delete_folder`]: never
/// recursive, links kept, the folder removed only if then empty, the parent never touched).
/// Not fresh: only forgotten, nothing on disk changes.
///
/// Only the vault at `folder`: unlocked here at `folder` -> locked; listed as `name` ->
/// `folder` -> removed from the list (one re-read + write). If the name points elsewhere now
/// (another window forgot it and added another vault under it), that vault is left alone and
/// nothing is deleted. A `folder` that is not a real directory (link, junction) is refused.
pub fn discard_new(name: &str, folder: &Path, fresh: bool) -> Result<Discarded, Error> {
    if with(name, |v| Ok(v.dir() == folder)).unwrap_or(false) {
        crate::life::lock_one(name);
    }
    let listed = change_list(|l| {
        let ours = l.iter().any(|k| k.name == name && k.folder == folder);
        if ours {
            l.retain(|k| k.name != name);
        }
        Ok(ours)
    })?;
    if !(fresh && listed) {
        return Ok(Discarded::LeftOver);
    }
    if !manage::real_dir(folder) {
        return Err(Error::Io(std::io::Error::other(
            "not a real folder (a link or junction): not deleted",
        )));
    }
    let d = manage::delete_folder(folder, platform::tpm_delete)?;
    Ok(match d.folder_removed {
        true => Discarded::Deleted,
        false => Discarded::LeftOver,
    })
}

/// What [`discard_new`] did on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discarded {
    /// The vault's files and its folder are gone.
    Deleted,
    /// The folder is still there (not provably ours any more, or other files in it).
    LeftOver,
}

/// The folder a new vault `name` gets in `parent` (new / import).
pub fn folder_for(parent: &Path, name: &str) -> PathBuf {
    parent.join(format!("{name}.cvault"))
}

/// The folder of known vault `name`.
pub fn folder_of(name: &str) -> Result<PathBuf, Error> {
    let find = |l: Vec<KnownVault>| l.into_iter().find(|k| k.name == name).map(|k| k.folder);
    // Not in the cached list: another window may have added it since.
    find(known())
        .or_else(|| find(refresh()))
        .ok_or(Error::NotFound)
}

/// Register an unlocked vault (the first one hardens the process: [`crate::life`]), unless
/// a [`lock_all`] ran since `since` (the [`epoch`] before its Argon2): then `v` is dropped
/// (wiped) and [`Error::Locked`] returned.
pub(super) fn put(name: &str, v: UnlockedVault, since: u64) -> Result<(), Error> {
    let mut r = reg();
    if epoch() != since {
        drop(r);
        drop(v);
        return Err(Error::Locked(name.to_owned()));
    }
    r.last = Some(Instant::now());
    let open = Arc::new(Open {
        vault: Mutex::new(Some(v)),
        abort: AtomicBool::new(false),
    });
    let old = r.open.insert(name.to_owned(), open);
    drop(r);
    if let Some(old) = old {
        close(&old);
    }
    crate::life::on_unlocked();
    Ok(())
}

/// New vault `name` in `<parent>/<name>.cvault`, unlocked and known. Returns the recovery
/// key (show it once). Device-bound when `bind_device` and a TPM is available.
pub fn create(
    parent: &Path,
    name: &str,
    pass: &str,
    bind_device: bool,
) -> Result<RecoveryKey, Error> {
    let since = begin_unlock();
    let folder = new_folder(parent, name)?;
    let (v, rk) = UnlockedVault::create(&folder, pass, bind_device)?;
    remember(name, folder)?;
    // A lock-all meanwhile: created and known, but locked; the recovery key still counts.
    let _ = put(name, v, since);
    Ok(rk)
}

/// `<parent>/<name>.cvault` for a new vault: valid, unused name; folder not there yet.
fn new_folder(parent: &Path, name: &str) -> Result<PathBuf, Error> {
    if !valid_name(name) {
        return Err(Error::BadName);
    }
    // The list (and a legacy config.toml still to import) must be readable before a folder
    // is made: it is written right after.
    let list = list::load_strict(list::paths())?;
    reg().known = Some(list.clone());
    if list.iter().any(|k| k.name == name) {
        return Err(Error::Exists);
    }
    let folder = folder_for(parent, name);
    if folder.exists() {
        return Err(Error::Exists);
    }
    Ok(folder)
}

fn remember(name: &str, folder: PathBuf) -> Result<(), Error> {
    change_list(|l| {
        l.retain(|k| k.name != name);
        l.push(KnownVault {
            name: name.to_owned(),
            folder,
        });
        Ok(())
    })
}

/// Unlock known vault `name` (already unlocked: nothing to do). Wrong passphrase or PC:
/// [`Error::WrongKey`]; open in another window / process: [`Error::InUse`].
///
/// An already-unlocked vault returns `Ok` WITHOUT checking `pass`: never use this as a
/// "confirm your passphrase" check (`UnlockedVault::change_passphrase` checks the old one).
pub fn unlock(name: &str, pass: &str) -> Result<(), Error> {
    if is_unlocked(name) {
        return Ok(());
    }
    let since = begin_unlock();
    let v = UnlockedVault::unlock(&folder_of(name)?, pass)?;
    put(name, v, since)
}

/// Unlock `name` with its recovery key, setting a new passphrase (re-bound to this PC when
/// `bind_device`). The recovery key stays the same. Locks `name` first if it is unlocked
/// (one instance per vault folder).
pub fn unlock_with_recovery(
    name: &str,
    rk: &RecoveryKey,
    new_pass: &str,
    bind_device: bool,
) -> Result<(), Error> {
    crate::life::lock_one(name); // revoked even if the recovery fails
    let since = begin_unlock();
    let v = UnlockedVault::unlock_with_recovery(&folder_of(name)?, rk, new_pass, bind_device)?;
    put(name, v, since)
}

/// Lock `name`: wipe its keys, drop it. Waits for a running op on it to finish. False if it
/// was not unlocked.
pub fn lock(name: &str) -> bool {
    let slot = reg().open.remove(name);
    slot.is_some_and(|s| close(&s))
}

/// Lock every vault (idle, sleep, screen lock, exit, unload); returns the names locked.
pub fn lock_all() -> Vec<String> {
    LOCK_EPOCH.fetch_add(1, Ordering::AcqRel);
    let all: Vec<String> = reg().open.keys().cloned().collect();
    all.into_iter().filter(|n| lock(n)).collect()
}

/// Count `name`'s use as activity (host `EV_ACTIVITY`: the user types in a secure editor).
pub fn touch(name: &str) {
    let mut r = reg();
    if r.open.contains_key(name) {
        r.last = Some(Instant::now());
    }
}

pub fn is_unlocked(name: &str) -> bool {
    reg().open.contains_key(name)
}

/// Some vault is unlocked (the app's auto-lock has something to do).
pub fn any_unlocked() -> bool {
    !reg().open.is_empty()
}

/// When the last vault operation ran (`None`: none since start). The app locks all vaults
/// one hour after it.
pub fn last_activity() -> Option<Instant> {
    reg().last
}

pub(super) fn slot(name: &str) -> Result<Slot, Error> {
    let mut r = reg();
    r.last = Some(Instant::now());
    r.open
        .get(name)
        .cloned()
        .ok_or_else(|| Error::Locked(name.to_owned()))
}

/// Run `f` on unlocked vault `name` ([`Error::Locked`] if it is not). Holds that vault's
/// lock while `f` runs: keep `f` short; stream big files with [`import`] / [`export`].
pub fn with<R>(
    name: &str,
    f: impl FnOnce(&mut UnlockedVault) -> Result<R, Error>,
) -> Result<R, Error> {
    let s = slot(name)?;
    let mut g = guard(&s);
    let v = g.as_mut().ok_or_else(|| Error::Locked(name.to_owned()))?;
    f(v)
}

/// Change the passphrase of unlocked vault `name`. The TPM unseal and Argon2 run on a header
/// snapshot without the vault mutex (a lock never waits for them); the mutex is held only to
/// re-check the header and write it.
pub fn change_passphrase(name: &str, old: &str, new: &str) -> Result<(), Error> {
    let from = with(name, |v| Ok(v.header_snapshot()))?;
    let c = store::PassChange::prepare(from, old, new)?;
    with(name, |v| v.apply_pass_change(c))
}

/// Copy (re-encrypt) `from` to `to` inside vault `name`. Holds the vault lock, but stops
/// on `cancel` or as soon as the vault is being locked ([`lock`] / [`lock_all`] never wait
/// for a big copy to finish).
pub fn copy(name: &str, from: &str, to: &str, cancel: &AtomicBool) -> Result<(), Error> {
    let s = slot(name)?;
    with(name, |v| {
        v.copy_until(from, to, Stop::both(cancel, &s.abort))
    })
}

/// [`copy`] for the host's same-mount copy: stops when `cancelled()` (the job) says so.
pub fn copy_polled(
    name: &str,
    from: &str,
    to: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), Error> {
    let s = slot(name)?;
    with(name, |v| {
        v.copy_until(from, to, Stop::polled(&s.abort, cancelled))
    })
}

/// Encrypt fs file `src` into `dest` of vault `name`. Streams without holding the vault
/// lock; `src` is never deleted (owner decision).
pub fn import(name: &str, src: &Path, dest: &str, cancel: &AtomicBool) -> Result<(), Error> {
    let s = slot(name)?;
    let dir = with(name, |v| {
        let p = store::norm(dest)?;
        v.stat(&p).map_or(Ok(()), |e| match e.is_dir {
            true => Err(Error::IsADir),
            false => Ok(()),
        })?;
        Ok(v.dir().to_path_buf())
    })?;
    let nb = store::import_blob(&dir, src, Stop::both(cancel, &s.abort))?;
    let id = nb.id;
    with(name, |v| v.attach(dest, nb)).inspect_err(|e| {
        if matches!(e, Error::Locked(_)) {
            let _ = std::fs::remove_file(dir.join(store::BLOBS).join(store::hex(&id)));
        }
    })
}

/// Decrypt `path` of vault `name` to new fs file `dest` (the user's explicit choice).
/// Streams without holding the vault lock.
pub fn export(name: &str, path: &str, dest: &Path, cancel: &AtomicBool) -> Result<(), Error> {
    let s = slot(name)?;
    let b = with(name, |v| v.blob_ref(path))?;
    store::export_blob(&b, dest, Stop::both(cancel, &s.abort))
}

/// Encrypted backup of vault `name` to new file `dest` (design 6). No plaintext. Copies
/// without holding the vault mutex (a snapshot of the index + blob list); locking the
/// vault aborts it.
pub fn export_backup(
    name: &str,
    dest: &Path,
    backup_pass: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), Error> {
    let s = slot(name)?;
    let snap = with(name, |v| backup::Snapshot::of(v))?;
    backup::export(snap, dest, backup_pass, Stop::polled(&s.abort, cancelled))
}

/// Restore backup `src` as new vault `name` in `<parent>/<name>.cvault`, with passphrase
/// `new_pass` (TPM-bound when `bind_device` and available). Unlocked and known afterwards;
/// returns its new recovery key.
pub fn import_backup(
    src: &Path,
    backup_pass: &str,
    parent: &Path,
    name: &str,
    new_pass: &str,
    bind_device: bool,
    cancelled: &dyn Fn() -> bool,
) -> Result<RecoveryKey, Error> {
    let since = begin_unlock();
    let folder = new_folder(parent, name)?;
    let never = AtomicBool::new(false);
    let stop = Stop::polled(&never, cancelled);
    let (v, rk) = backup::import(src, backup_pass, &folder, new_pass, bind_device, stop)?;
    remember(name, folder)?;
    let _ = put(name, v, since); // as in `create`
    Ok(rk)
}

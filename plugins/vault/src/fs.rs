//! The glue [`Fs`]: one [`VaultFs`] per mount. Mount config `vault://` = the vault list,
//! `vault://<name>` = one vault, + `"\n" + passphrase` after the host's password dialog
//! (`NEED_PASSPHRASE`). The passphrase is a borrowed host buffer: it goes to Argon2 as is and
//! is never copied or kept (the host uses it once and never stores it either).
//!
//! Read / write streams: plaintext only in the host's (locked) buffers and one zeroized
//! 64 KiB chunk here ([`store::BlobReader`], [`store::BlobWriter`]).
use crate::store::{self, BlobReader, BlobWriter, NewBlob};
use crate::{Error, actions, need_passphrase, platform, registry};
use commander_plugin_abi::glue::{self, Action, Cancel, Item, Props};
use commander_plugin_abi::{self as abi, Job};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// The vault list.
pub const ROOT: &str = "vault://";
/// The vault list's pseudo row (`ATTR_PINNED`): Enter runs its first action, `new`. `<>` never
/// pass [`registry::valid_name`], so no vault can be called that.
pub const NEW_VAULT: &str = "<New vault>";
/// Icon hint marking the pinned row; `crate::list_next` turns it into `ATTR_PINNED`.
pub(crate) const PINNED_ICON: u32 = 0xff;

/// One mount: `name` "" = the vault list.
#[derive(Debug)]
pub struct VaultFs {
    name: String,
}

/// `vault://<name>` (`vault:` any case, any `/` count) + the optional secret line. The name
/// is "" for the list.
pub(crate) fn parse_config(cfg: &str) -> glue::Result<(&str, Option<&str>)> {
    let (mount, secret) = match cfg.split_once('\n') {
        Some((m, s)) => (m, Some(s)),
        None => (cfg, None),
    };
    let bad = || glue::Error::new(abi::INVALID, "vault: not a vault:// path");
    let rest = mount
        .get(..6)
        .filter(|h| h.eq_ignore_ascii_case("vault:"))
        .map(|_| &mount[6..])
        .ok_or_else(bad)?;
    let name = rest.trim_matches(['/', '\\']);
    if name.contains(['/', '\\']) {
        return Err(bad());
    }
    Ok((name, secret))
}

/// Unix ms -> the glue's ns.
fn ns(ms: u64) -> Option<i64> {
    i64::try_from(ms).ok()?.checked_mul(1_000_000)
}

fn item(e: store::Entry) -> Item {
    Item {
        name: e.name,
        kind: if e.is_dir {
            abi::KIND_DIR
        } else {
            abi::KIND_FILE
        },
        size: e.size,
        mtime: ns(e.mtime),
        ..Item::default()
    }
}

fn invalid(msg: &str) -> glue::Error {
    glue::Error::new(abi::INVALID, msg)
}

impl VaultFs {
    /// The vault this mount shows ("" = the list).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// For tests and actions: a mount without opening (no unlock).
    pub(crate) fn mount(name: &str) -> Self {
        Self { name: name.into() }
    }

    /// A vault error on this mount: locked / wrong key ask for the passphrase again.
    fn err(&self, e: Error) -> glue::Error {
        match e {
            Error::Locked(_) => need_passphrase(&self.name, false),
            Error::WrongKey => need_passphrase(&self.name, true),
            e => e.into(),
        }
    }

    /// This mount's vault, for the ops that need one (not the list, not `<New vault>`).
    fn vault(&self) -> glue::Result<&str> {
        match self.name.as_str() {
            "" => Err(invalid("vault: not inside a vault")),
            NEW_VAULT => Err(invalid("vault: Enter creates a new vault")),
            n => Ok(n),
        }
    }

    fn with<R>(
        &self,
        f: impl FnOnce(&mut store::UnlockedVault) -> Result<R, Error>,
    ) -> glue::Result<R> {
        registry::with(self.vault()?, f).map_err(|e| self.err(e))
    }

    /// The vault an action on `path` is about: this mount's, else the list row `path` names.
    pub(crate) fn target(&self, path: &str) -> Option<String> {
        match self.name.as_str() {
            "" => {}
            NEW_VAULT => return None,
            n => return Some(n.to_owned()),
        }
        let row = path.split('/').next().unwrap_or_default();
        registry::known()
            .into_iter()
            .find(|k| k.name == row)
            .map(|k| k.name)
    }

    /// Properties of vault `name` (readable while locked: the plain header facts).
    pub(crate) fn vault_props(name: &str) -> Result<Props, Error> {
        let folder = registry::folder_of(name)?;
        let info = crate::header_info(&folder)?;
        let unlocked = registry::is_unlocked(name);
        let yes = |b: bool| if b { "yes" } else { "no" }.to_owned();
        let mut rows = vec![
            ("Name".into(), name.to_owned()),
            ("Folder".into(), folder.display().to_string()),
            (
                "State".into(),
                if unlocked { "unlocked" } else { "locked" }.into(),
            ),
            (
                format!("Bound to {}", platform::DEVICE),
                yes(info.device_bound),
            ),
        ];
        if unlocked && let Ok((files, bytes)) = registry::with(name, |v| Ok(v.stats())) {
            rows.push(("Files".into(), files.to_string()));
            rows.push(("Size".into(), format!("{bytes} bytes")));
        }
        rows.push(("Format version".into(), info.version.to_string()));
        let k = info.kdf;
        rows.push((
            "Argon2id".into(),
            format!("{} MiB, {} passes, {} lanes", k.m_kib / 1024, k.t, k.p),
        ));
        if let Ok(t) = std::fs::metadata(folder.join(store::INDEX)).and_then(|m| m.modified()) {
            rows.push(("Last change".into(), utc(t)));
        }
        Ok(rows)
    }
}

/// `YYYY-MM-DD HH:MM UTC`.
fn utc(t: std::time::SystemTime) -> String {
    let s = t
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let (days, rem) = (s.div_euclid(86_400), s.rem_euclid(86_400));
    // civil_from_days (H. Hinnant), inverse of glue::days_from_civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// A listing: the items left, and whether it is the vault list (icons).
pub struct Listing {
    items: std::vec::IntoIter<Item>,
    root: bool,
}

/// A write stream: a new blob filled chunk by chunk, put into the catalog by `finish`.
pub struct Writer {
    vault: String,
    path: String,
    overwrite: bool,
    dir: PathBuf,
    blob: BlobWriter,
    slot: registry::Slot,
    cancelled: Cancel,
}

impl Writer {
    fn stopped(&self) -> bool {
        (self.cancelled)() || self.slot.abort.load(Ordering::Relaxed)
    }
}

/// `p` (normalized) may be written: no dir there; with `!overwrite`, nothing at all.
fn check_target(v: &store::UnlockedVault, p: &str, overwrite: bool) -> Result<(), Error> {
    match v.stat(p) {
        Ok(e) if e.is_dir => Err(Error::IsADir),
        Ok(_) if !overwrite => Err(Error::Exists),
        _ => v.check_write(p),
    }
}

impl glue::Fs for VaultFs {
    type Error = glue::Error;
    type Lister = Listing;
    type Writer = Writer;
    const NAME: &'static str = "vault";

    /// The host lists and runs a row's actions on the row's OWN mount (`vault://<name>`,
    /// path ""), so `<New vault>` and a locked vault open without a secret: the pseudo row
    /// has no data, a locked vault answers each data op with `NEED_PASSPHRASE` (`Locked`,
    /// [`Self::err`]). A secret unlocks here (Argon2; the host shows its spinner).
    fn open(config: &str) -> glue::Result<Self> {
        let (name, secret) = parse_config(config)?;
        let fs = Self::mount(name);
        if name.is_empty() || name == NEW_VAULT {
            return Ok(fs);
        }
        registry::folder_of(name).map_err(|e| fs.err(e))?;
        if let Some(pass) = secret {
            // Already unlocked: nothing checked (`registry::unlock`). The secret is never kept.
            registry::unlock(name, pass).map_err(|e| fs.err(e))?;
        }
        Ok(fs)
    }

    fn list(self: &Arc<Self>, dir: &str) -> glue::Result<Listing> {
        let items = match self.name.is_empty() {
            true if dir.is_empty() => std::iter::once(Item::dir(NEW_VAULT))
                .chain(registry::refresh().into_iter().map(|k| Item::dir(k.name)))
                .collect(),
            true if dir == NEW_VAULT => return Err(invalid("vault: Enter creates a new vault")),
            true => return Err(Error::NotFound.into()),
            false => {
                let entries = self.with(|v| v.list(dir))?;
                entries.into_iter().map(item).collect::<Vec<_>>()
            }
        };
        Ok(Listing {
            items: items.into_iter(),
            root: self.name.is_empty(),
        })
    }

    fn next_batch(l: &mut Listing, cap: usize, _: &dyn Fn() -> bool) -> glue::Result<Vec<Item>> {
        Ok(l.items.by_ref().take(cap).collect())
    }

    fn icon(l: &Listing, item: &Item) -> u32 {
        match (l.root, item.name.as_str()) {
            (false, _) => 0,
            (true, NEW_VAULT) => PINNED_ICON,
            (true, n) if registry::is_unlocked(n) => abi::ICON_UNLOCKED,
            (true, _) => abi::ICON_LOCKED,
        }
    }

    fn stat(&self, path: &str) -> glue::Result<Item> {
        if path.is_empty() {
            return Ok(Item::dir(""));
        }
        if self.name.is_empty() {
            let known = path == NEW_VAULT || registry::known().iter().any(|k| k.name == path);
            return match known {
                true => Ok(Item::dir("")),
                false => Err(Error::NotFound.into()),
            };
        }
        let mut it = item(self.with(|v| v.stat(path))?);
        it.name.clear();
        Ok(it)
    }

    fn reader(&self, path: &str, offset: u64) -> glue::Result<Box<dyn Read + Send>> {
        self.reader_job(path, offset, Box::new(|| false))
    }

    fn reader_job(
        &self,
        path: &str,
        offset: u64,
        cancelled: Cancel,
    ) -> glue::Result<Box<dyn Read + Send>> {
        let slot = registry::slot(self.vault()?).map_err(|e| self.err(e))?;
        let b = self.with(|v| v.blob_ref(path))?;
        let stop = Box::new(move || cancelled() || slot.abort.load(Ordering::Relaxed));
        let r = BlobReader::new(&b, offset, stop).map_err(|e| self.err(e))?;
        Ok(Box::new(r))
    }

    fn writer(self: &Arc<Self>, path: &str, overwrite: bool, hint: u64) -> glue::Result<Writer> {
        self.writer_job(path, overwrite, hint, Box::new(|| false))
    }

    fn writer_job(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        _size_hint: u64,
        cancelled: Cancel,
    ) -> glue::Result<Writer> {
        let vault = self.vault()?;
        let slot = registry::slot(vault).map_err(|e| self.err(e))?;
        let (path, dir) = self.with(|v| {
            let p = store::norm(path)?;
            check_target(v, &p, overwrite)?;
            Ok((p, v.dir().to_path_buf()))
        })?;
        let blob = BlobWriter::new(&dir).map_err(|e| self.err(e))?;
        Ok(Writer {
            vault: vault.to_owned(),
            path,
            overwrite,
            dir,
            blob,
            slot,
            cancelled,
        })
    }

    fn write(w: &mut Writer, data: &[u8]) -> glue::Result<()> {
        if w.stopped() {
            w.blob.abort(); // wipe the buffered plaintext chunk and the file key now
            return Err(Error::Cancelled.into());
        }
        w.blob.write(data).map_err(Into::into)
    }

    fn finish(w: Writer) -> glue::Result<()> {
        if w.stopped() {
            return Err(Error::Cancelled.into()); // drop: the blob file goes
        }
        let nb: NewBlob = w.blob.finish(store::now_ms())?;
        let blob = w.dir.join(store::BLOBS).join(store::hex(&nb.id));
        let res = registry::with(&w.vault, |v| {
            check_target(v, &w.path, w.overwrite)?;
            v.attach(&w.path, nb)
        });
        if res.is_err() {
            let _ = std::fs::remove_file(blob); // not in the catalog: never referenced
        }
        res.map_err(|e| match e {
            Error::Locked(_) => Error::Cancelled.into(), // locked meanwhile: nothing written
            e => e.into(),
        })
    }

    fn mkdir(&self, path: &str) -> glue::Result<()> {
        self.with(|v| v.mkdir(path))
    }

    fn remove_file(&self, path: &str) -> glue::Result<()> {
        self.vault()?;
        self.with(|v| match v.stat(path)?.is_dir {
            true => Err(Error::IsADir),
            false => v.remove(path),
        })
    }

    fn remove_dir(&self, path: &str) -> glue::Result<()> {
        if self.name.is_empty() {
            return Err(invalid("use Delete vault (or Remove from list)"));
        }
        if path.is_empty() {
            return Err(invalid("vault: cannot remove the vault root"));
        }
        self.with(|v| {
            if !v.stat(path)?.is_dir {
                return Err(Error::NotADir);
            }
            match v.list(path)?.is_empty() {
                true => v.remove(path),
                false => Err(Error::NotEmpty),
            }
        })
    }

    fn rename(&self, from: &str, to: &str, _: &dyn Fn() -> bool) -> glue::Result<()> {
        self.with(|v| v.rename(from, to))
    }

    fn copy(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Option<glue::Result<()>> {
        let r = self
            .vault()
            .and_then(|n| registry::copy_polled(n, from, to, cancelled).map_err(|e| self.err(e)));
        Some(r)
    }

    fn dir_size(
        &self,
        path: &str,
        _: &dyn Fn() -> bool,
        _: &dyn Fn(u64),
    ) -> Option<glue::Result<(u64, u64)>> {
        if matches!(self.name.as_str(), "" | NEW_VAULT) {
            return None;
        }
        Some(self.with(|v| {
            let all = match path {
                "" => v.stats(),
                p => (v.walk(p)?.iter())
                    .filter(|(_, d, _)| !d)
                    .fold((0, 0), |(n, b), (_, _, s)| (n + 1, b + s)),
            };
            Ok(all)
        }))
    }

    fn properties(&self, path: &str, _: &dyn Fn() -> bool) -> Option<glue::Result<Props>> {
        let name = match (self.name.as_str(), path) {
            ("", NEW_VAULT | "") | (NEW_VAULT, _) => return None,
            ("", row) => row,
            (n, "") => n,
            _ => return None, // a file / folder inside: the host's own rows
        };
        Some(Self::vault_props(name).map_err(|e| self.err(e)))
    }

    fn actions(&self, path: &str) -> glue::Result<Vec<Action>> {
        Ok(actions::list(self, path))
    }

    fn run_action(
        &self,
        path: &str,
        id: &str,
        _args: &[&str],
        _: &dyn Fn() -> bool,
        job: &Job,
    ) -> Option<glue::Result<()>> {
        actions::run(self, path, id, job)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_forms() {
        assert_eq!(parse_config("vault://").unwrap(), ("", None));
        assert_eq!(parse_config("VAULT:\\\\Bank\\").unwrap(), ("Bank", None));
        assert_eq!(
            parse_config("vault://My Bank\npass word").unwrap(),
            ("My Bank", Some("pass word"))
        );
        assert_eq!(parse_config("vault://B\n").unwrap(), ("B", Some("")));
        for bad in ["s3://x", "vault://a/b", "vau", ""] {
            assert_eq!(parse_config(bad).unwrap_err().status, abi::INVALID, "{bad}");
        }
    }

    #[test]
    fn utc_dates() {
        let t = |s| std::time::UNIX_EPOCH + std::time::Duration::from_secs(s);
        assert_eq!(utc(t(0)), "1970-01-01 00:00 UTC");
        assert_eq!(utc(t(951_782_400 + 3_660)), "2000-02-29 01:01 UTC");
        assert_eq!(utc(t(1_765_584_000)), "2025-12-13 00:00 UTC");
    }
}

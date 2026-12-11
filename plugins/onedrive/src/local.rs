//! The OneDrive desktop client's synced folders. When the client is installed and signed in,
//! each of its folders is a root folder of `onedrive://` and every op goes straight to
//! std::fs there (the client syncs it): no Azure app, no sign-in. Same shape as the wsl plugin.
use commander_plugin_abi::{self as abi, glue::Error, glue::Item, glue::Result};
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use commander_plugin_abi::glue::Cancel;

/// (root folder name, synced folder) of every client account found on this machine.
pub fn detect() -> Vec<(String, PathBuf)> {
    let var = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let mut c: Vec<PathBuf> = Vec::new();
    if cfg!(windows) {
        // the client sets these per account; business folders beyond the first one
        // (`OneDrive - <org>`) sit next to them in the profile
        c.extend(
            ["OneDriveConsumer", "OneDriveCommercial", "OneDrive"]
                .iter()
                .filter_map(|k| var(k)),
        );
        // only while the client is set up (its vars): a leftover folder after sign-out must not
        // hide <Sign in>
        if let Some(home) = var("USERPROFILE").filter(|_| !c.is_empty()) {
            c.extend(children(&home, |n| {
                n == "OneDrive" || n.starts_with("OneDrive - ")
            }));
        }
    } else if cfg!(target_os = "macos") {
        if let Some(home) = var("HOME") {
            c.extend(children(&home.join("Library/CloudStorage"), |n| {
                n.starts_with("OneDrive")
            }));
        }
    } else if let Some(home) = var("HOME") {
        // abraunegg/onedrive: ~/OneDrive, only with its config folder
        let cfg = var("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        if cfg.join("onedrive").is_dir() {
            c.push(home.join("OneDrive"));
        }
    }
    named(c)
}

/// Dirs in `dir` whose name passes `keep`.
fn children(dir: &Path, keep: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| e.file_name().to_str().is_some_and(&keep))
        .map(|e| e.path())
        .collect()
}

/// Existing dirs, each once, named after its folder (a clash gets ` (2)`...), sorted.
fn named(cands: Vec<PathBuf>) -> Vec<(String, PathBuf)> {
    let mut seen = Vec::new();
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    for p in cands {
        let Ok(real) = fs::canonicalize(&p) else {
            continue;
        };
        if !real.is_dir() || seen.contains(&real) {
            continue;
        }
        seen.push(real);
        let Some(base) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !abi::glue::valid_name(base) || base.starts_with('<') {
            continue;
        }
        let mut name = base.to_owned();
        let mut n = 2;
        while out.iter().any(|(o, _)| *o == name) {
            name = format!("{base} ({n})");
            n += 1;
        }
        out.push((name, p));
    }
    out.sort();
    out
}

fn err(p: &Path, e: io::Error) -> Error {
    Error::new(
        abi::iofs::status(&e),
        format!("onedrive: {}: {e}", p.display()),
    )
}

fn item(name: String, md: &fs::Metadata) -> Item {
    let dir = md.is_dir();
    Item {
        name,
        kind: if dir { abi::KIND_DIR } else { abi::KIND_FILE },
        size: if dir { 0 } else { md.len() },
        mtime: md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_nanos()).ok()),
        ..Item::default()
    }
}

pub fn list(dir: &Path) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    for de in fs::read_dir(dir).map_err(|e| err(dir, e))? {
        let de = de.map_err(|e| err(dir, e))?;
        let Some(name) = de.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        // a link's target (a broken one: skipped)
        let Ok(md) = fs::metadata(de.path()) else {
            continue;
        };
        if abi::glue::valid_name(&name) {
            out.push(item(name, &md));
        }
    }
    Ok(out)
}

pub fn stat(p: &Path) -> Result<Item> {
    fs::metadata(p)
        .map(|m| item(String::new(), &m))
        .map_err(|e| err(p, e))
}

pub fn reader(p: &Path, offset: u64) -> Result<Box<dyn Read + Send>> {
    let mut f = fs::File::open(p).map_err(|e| err(p, e))?;
    if f.metadata().is_ok_and(|m| m.is_dir()) {
        return Err(err(p, io::ErrorKind::IsADirectory.into()));
    }
    f.seek(io::SeekFrom::Start(offset)).map_err(|e| err(p, e))?;
    Ok(Box::new(f))
}

/// Writes `<target>.cmdr-part`, renamed onto the target at `finish`; dropped = removed.
pub struct PartWriter {
    file: Option<fs::File>,
    part: PathBuf,
    target: PathBuf,
    overwrite: bool,
    cancel: Option<Cancel>,
}

pub fn writer(target: &Path, overwrite: bool, cancel: Option<Cancel>) -> Result<PartWriter> {
    if !overwrite && fs::symlink_metadata(target).is_ok() {
        return Err(err(target, io::ErrorKind::AlreadyExists.into()));
    }
    let mut part = target.as_os_str().to_owned();
    part.push(".cmdr-part");
    let part = PathBuf::from(part);
    // create_new: never clobbers a user's `x.cmdr-part` or a concurrent writer's
    let file = fs::File::options()
        .write(true)
        .create_new(true)
        .open(&part)
        .map_err(|e| err(&part, e))?;
    Ok(PartWriter {
        file: Some(file),
        part,
        target: target.to_owned(),
        overwrite,
        cancel,
    })
}

impl PartWriter {
    fn cancelled(&self) -> Result<()> {
        match self.cancel.as_ref().is_some_and(|c| c()) {
            true => Err(Error::new(abi::CANCELLED, "onedrive: cancelled")),
            false => Ok(()),
        }
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        self.cancelled()?;
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| Error::new(abi::IO, "onedrive: write after finish"))?;
        f.write_all(data).map_err(|e| err(&self.part, e))
    }

    pub fn finish(mut self) -> Result<()> {
        let f = self
            .file
            .take()
            .ok_or_else(|| Error::new(abi::IO, "onedrive: finished twice"))?;
        f.sync_all().map_err(|e| err(&self.part, e))?;
        drop(f);
        self.cancelled()?;
        // check-then-rename (std::fs::rename replaces on Windows): a racing writer can slip
        // in between; accepted, same as local copies
        if !self.overwrite && fs::symlink_metadata(&self.target).is_ok() {
            return Err(err(&self.target, io::ErrorKind::AlreadyExists.into()));
        }
        fs::rename(&self.part, &self.target).map_err(|e| err(&self.target, e))?;
        self.part = PathBuf::new(); // renamed: nothing to clean up
        Ok(())
    }
}

impl Drop for PartWriter {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.part.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.part);
        }
    }
}

pub fn mkdir(p: &Path) -> Result<()> {
    fs::create_dir(p).map_err(|e| err(p, e))
}

/// The client moves deletes to the OneDrive recycle bin online; locally the file is gone.
pub fn remove_file(p: &Path) -> Result<()> {
    fs::remove_file(p).map_err(|e| err(p, e))
}

pub fn remove_dir(p: &Path) -> Result<()> {
    fs::remove_dir(p).map_err(|e| err(p, e))
}

/// Never replaces `to` (check-then-act, as `finish`).
pub fn rename(from: &Path, to: &Path) -> Result<()> {
    if fs::symlink_metadata(to).is_ok() {
        return Err(err(to, io::ErrorKind::AlreadyExists.into()));
    }
    fs::rename(from, to).map_err(|e| err(from, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_ops() {
        let t = std::env::temp_dir().join(format!("cmdr-od-local-{}", std::process::id()));
        let _ = fs::remove_dir_all(&t);
        let (a, b) = (t.join("x").join("OneDrive"), t.join("y").join("OneDrive"));
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::create_dir_all(t.join("OneDrive - Org")).unwrap();
        let n = named(vec![
            a.clone(),
            b.clone(),
            a.clone(),
            t.join("gone"),
            t.join("OneDrive - Org"),
        ]);
        let names: Vec<&str> = n.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["OneDrive", "OneDrive (2)", "OneDrive - Org"],
            "deduped, clash renamed"
        );
        let kids = children(&t, |n| n.starts_with("OneDrive - "));
        assert_eq!(kids, [t.join("OneDrive - Org")]);
        assert!(children(&t.join("none"), |_| true).is_empty());

        // write (no replace), list, stat, read from an offset, rename, delete
        let f = a.join("f.txt");
        let mut w = writer(&f, false, None).unwrap();
        w.write(b"hello").unwrap();
        w.finish().unwrap();
        assert_eq!(writer(&f, false, None).err().unwrap().status, abi::EXISTS);
        let mut w = writer(&f, true, Some(Box::new(|| true))).unwrap();
        assert_eq!(w.write(b"x").unwrap_err().status, abi::CANCELLED);
        drop(w);
        assert!(!a.join("f.txt.cmdr-part").exists(), "dropped: part removed");
        mkdir(&a.join("d")).unwrap();
        let mut l = list(&a).unwrap();
        l.sort_by(|x, y| x.name.cmp(&y.name));
        assert_eq!((l[0].name.as_str(), l[0].kind), ("d", abi::KIND_DIR));
        assert_eq!((l[1].name.as_str(), l[1].size), ("f.txt", 5));
        assert!(l[1].mtime.is_some());
        assert_eq!(stat(&f).unwrap().size, 5);
        let mut s = String::new();
        reader(&f, 2).unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "llo");
        assert!(reader(&a.join("d"), 0).is_err());
        assert_eq!(rename(&f, &a.join("d")).unwrap_err().status, abi::EXISTS);
        rename(&f, &a.join("d").join("g")).unwrap();
        assert_eq!(remove_dir(&a.join("d")).unwrap_err().status, abi::NOT_EMPTY);
        remove_file(&a.join("d").join("g")).unwrap();
        remove_dir(&a.join("d")).unwrap();
        assert_eq!(stat(&f).unwrap_err().status, abi::NOT_FOUND);
        assert_eq!(list(&t.join("none")).unwrap_err().status, abi::NOT_FOUND);
        let _ = detect(); // whatever this machine has: must not panic
        fs::remove_dir_all(&t).unwrap();
    }
}

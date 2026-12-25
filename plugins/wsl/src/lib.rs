//! WSL vfs plugin (id/scheme `wsl`; Windows only: elsewhere `wsl://` lists nothing). `wsl://` lists the
//! installed distros, `wsl://Ubuntu/etc` is `\\wsl.localhost\Ubuntu\etc`: every op goes
//! through std::fs on the WSL 9P share, so read/write/mkdir/delete/rename all work.
use commander_plugin_abi::glue::valid_name;
use commander_plugin_abi::iofs::{
    Entry, Flag, Mount, PluginFs, PluginWrite, SharedFlag, cancelled, local_path,
};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub const ID: &str = "wsl";
pub const SCHEME: &str = "wsl";

commander_plugin_abi::export_iofs!(WslPlugin, commander_plugin_abi::iofs::Caps::ALL);
const SHARE: &str = r"\\wsl.localhost";

pub struct WslPlugin;

impl Mount for WslPlugin {
    const NAME: &'static str = "wsl";
    fn open(config: &str) -> io::Result<Box<dyn PluginFs>> {
        let distro = config
            .strip_prefix("wsl://")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a wsl:// url"))?;
        Ok(match distro {
            "" => Box::new(Distros),
            d if valid_name(d) => Box::new(Distro(Path::new(SHARE).join(d))),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "bad distro name",
                ));
            }
        })
    }
}

/// Installed distro names (empty when WSL is absent). Spawns `wsl.exe` without a console.
#[cfg(windows)]
pub fn distros() -> io::Result<Vec<String>> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("wsl.exe")
        .args(["-l", "-q"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()?;
    match out.status.success() {
        true => Ok(parse_list(&out.stdout)),
        false => Ok(Vec::new()),
    }
}

#[cfg(not(windows))]
pub fn distros() -> io::Result<Vec<String>> {
    Ok(Vec::new())
}

/// `wsl -l -q` prints UTF-16LE lines (BOM / NULs tolerated).
#[cfg(any(windows, test))]
fn parse_list(raw: &[u8]) -> Vec<String> {
    let w: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&w)
        .lines()
        .map(|l| l.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}' || c == '\0'))
        .filter(|l| valid_name(l))
        .map(str::to_owned)
        .collect()
}

fn ro() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the WSL distro list is read-only",
    )
}

fn dir_entry(name: String) -> Entry {
    Entry {
        name: name.into(),
        is_dir: true,
        size: 0,
        modified: None,
        exec: false,
        hidden: false,
    }
}

/// `wsl://`: one dir per distro.
struct Distros;

impl PluginFs for Distros {
    fn list_links(
        &self,
        dir: &str,
        _cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()> {
        if !dir.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        let names = distros()?;
        if names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no WSL distros installed",
            ));
        }
        names.into_iter().for_each(|n| sink(dir_entry(n), false));
        Ok(())
    }
    fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
        match path.is_empty() || distros()?.iter().any(|d| d == path) {
            true => Ok((dir_entry(String::new()), false)),
            false => Err(io::ErrorKind::NotFound.into()),
        }
    }
    fn reader(&self, _: &str, _: u64, _: &SharedFlag) -> io::Result<Box<dyn io::Read + Send>> {
        Err(io::ErrorKind::IsADirectory.into())
    }
    fn writer(
        &self,
        _: &str,
        _: bool,
        _: Option<u64>,
        _: &SharedFlag,
    ) -> io::Result<Box<dyn PluginWrite>> {
        Err(ro())
    }
    fn mkdir(&self, _: &str) -> io::Result<()> {
        Err(ro())
    }
    fn remove_file(&self, _: &str) -> io::Result<()> {
        Err(ro())
    }
    fn remove_dir(&self, _: &str) -> io::Result<()> {
        Err(ro())
    }
    fn rename(&self, _: &str, _: &str) -> io::Result<()> {
        Err(ro())
    }
}

/// `wsl://<distro>`: rooted at `\\wsl.localhost\<distro>`.
struct Distro(PathBuf);

impl Distro {
    /// Mount-relative '/' path -> UNC path; refuses `..` and names Windows misreads.
    fn real(&self, path: &str) -> io::Result<PathBuf> {
        local_path(&self.0, path)
    }
}

/// (entry, is link) from a path's own metadata; a link's `is_dir`/size are its target's.
fn entry_of(name: std::ffi::OsString, p: &Path, own: fs::Metadata) -> (Entry, bool) {
    let link = own.file_type().is_symlink();
    let md = if link {
        fs::metadata(p).unwrap_or(own)
    } else {
        own
    };
    let is_dir = md.is_dir();
    let hidden = name.to_string_lossy().starts_with('.');
    (
        Entry {
            name,
            is_dir,
            size: if is_dir { 0 } else { md.len() },
            modified: md.modified().ok(),
            exec: false,
            hidden,
        },
        link,
    )
}

/// File read that stops with [`cancelled`] once `cancel` is set (a hung WSL VM).
struct CancelRead(fs::File, SharedFlag);

impl Read for CancelRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        self.0.read(buf)
    }
}

/// Write to `<target>.cmdr-part`, renamed over the target on `finish`; dropped = removed.
struct PartWriter {
    file: Option<fs::File>,
    part: PathBuf,
    target: PathBuf,
    overwrite: bool,
    cancel: SharedFlag,
    /// Renamed onto the target: the part file is gone, nothing to clean up.
    done: bool,
}

impl Write for PartWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        self.file.as_mut().ok_or_else(cancelled)?.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.as_mut().map_or(Ok(()), Write::flush)
    }
}

impl PluginWrite for PartWriter {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        let f = self.file.take().ok_or_else(cancelled)?;
        f.sync_all()?;
        drop(f);
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        // Check-then-rename (std::fs::rename replaces on Windows): a racing writer on the
        // share can slip in between; accepted, same as local copies.
        if !self.overwrite && fs::symlink_metadata(&self.target).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::rename(&self.part, &self.target)?;
        self.done = true;
        Ok(())
    }
}

impl Drop for PartWriter {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.done {
            let _ = fs::remove_file(&self.part);
        }
    }
}

impl PluginFs for Distro {
    fn list_links(
        &self,
        dir: &str,
        cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()> {
        for de in fs::read_dir(self.real(dir)?)? {
            if cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            let de = de?;
            let name = de.file_name();
            if !valid_name(&name.to_string_lossy()) {
                continue;
            }
            let Ok(own) = de.metadata() else { continue };
            let (e, link) = entry_of(name, &de.path(), own);
            sink(e, link);
        }
        Ok(())
    }
    fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
        let p = self.real(path)?;
        let own = fs::symlink_metadata(&p)?;
        Ok(entry_of(Default::default(), &p, own))
    }
    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn io::Read + Send>> {
        use std::io::Seek;
        let mut f = fs::File::open(self.real(path)?)?;
        if f.metadata()?.is_dir() {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        f.seek(io::SeekFrom::Start(offset))?;
        Ok(Box::new(CancelRead(f, Arc::clone(cancel))))
    }
    fn writer(
        &self,
        path: &str,
        overwrite: bool,
        _size_hint: Option<u64>,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn PluginWrite>> {
        let target = self.real(path)?;
        if !overwrite && fs::symlink_metadata(&target).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut part = target.clone().into_os_string();
        part.push(".cmdr-part");
        let part = PathBuf::from(part);
        // create_new: never clobber a user's `x.cmdr-part` or a concurrent writer's.
        let file = fs::File::options()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => io::Error::new(
                    e.kind(),
                    format!("{} exists (leftover of an aborted write?)", part.display()),
                ),
                _ => e,
            })?;
        Ok(Box::new(PartWriter {
            file: Some(file),
            part,
            target,
            overwrite,
            cancel: Arc::clone(cancel),
            done: false,
        }))
    }
    fn mkdir(&self, path: &str) -> io::Result<()> {
        fs::create_dir(self.real(path)?)
    }
    fn remove_file(&self, path: &str) -> io::Result<()> {
        fs::remove_file(self.real(path)?)
    }
    fn remove_dir(&self, path: &str) -> io::Result<()> {
        fs::remove_dir(self.real(path)?)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (from, to) = (self.real(from)?, self.real(to)?);
        // Check-then-act (see `finish`): a race on the share can still replace `to`.
        if fs::symlink_metadata(&to).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        fs::rename(from, to)
    }
    fn public_url(&self, path: &str) -> Option<String> {
        self.real(path)
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn parse_utf16_list() {
        let s = "\u{feff}Ubuntu\r\ndocker-desktop\r\n\r\n";
        let raw: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(parse_list(&raw), ["Ubuntu", "docker-desktop"]);
        assert!(parse_list(&[]).is_empty());
    }

    #[test]
    fn open_rejects_bad_config() {
        assert!(WslPlugin::open("ftp://x").is_err());
        assert!(WslPlugin::open("wsl://..").is_err());
        let d = Distro(PathBuf::from("base"));
        assert!(d.real("a/../../x").is_err());
        assert_eq!(
            d.real("a/b").unwrap(),
            Path::new("base").join("a").join("b")
        );
    }

    /// Full read/write cycle on a plain dir (the share is just a path to std::fs).
    #[test]
    fn distro_ops_round_trip() {
        let t = tempfile::tempdir().unwrap();
        let d = Distro(t.path().to_path_buf());
        let c: SharedFlag = Arc::new(AtomicBool::new(false));
        d.mkdir("sub").unwrap();
        let mut w = d.writer("sub/f.txt", false, None, &c).unwrap();
        w.write_all(b"hello").unwrap();
        w.finish().unwrap();
        assert!(d.writer("sub/f.txt", false, None, &c).is_err());
        // Dropped without finish: nothing appears.
        drop(d.writer("sub/g.txt", false, None, &c).unwrap());
        // A failed finish (target appeared meanwhile) leaves no part file either.
        let w = d.writer("sub/r.txt", false, None, &c).unwrap();
        std::fs::write(t.path().join("sub").join("r.txt"), "x").unwrap();
        assert!(w.finish().is_err());
        std::fs::remove_file(t.path().join("sub").join("r.txt")).unwrap();
        // An existing part file is never clobbered.
        std::fs::write(t.path().join("sub").join("k.cmdr-part"), "mine").unwrap();
        assert!(d.writer("sub/k", false, None, &c).is_err());
        std::fs::remove_file(t.path().join("sub").join("k.cmdr-part")).unwrap();
        let mut names = Vec::new();
        d.list("sub", &c, &mut |e| names.push(e.name_str().into_owned()))
            .unwrap();
        assert_eq!(names, ["f.txt"]);
        let mut s = String::new();
        d.reader("sub/f.txt", 1, &c)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "ello");
        assert_eq!(d.stat("sub/f.txt").unwrap().size, 5);
        d.rename("sub/f.txt", "sub/h.txt").unwrap();
        d.writer("sub/x", false, None, &c)
            .unwrap()
            .finish()
            .unwrap();
        assert_eq!(
            d.rename("sub/h.txt", "sub/x").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(d.remove_dir("sub").is_err()); // not empty
        d.remove_file("sub/h.txt").unwrap();
        d.remove_file("sub/x").unwrap();
        d.remove_dir("sub").unwrap();
        assert!(d.stat("sub").is_err());
    }

    /// On Linux `x.` and `x` are two items; without `\\?\` Windows takes one for the other (B124).
    #[cfg(windows)]
    #[test]
    fn never_the_twin_of_an_odd_name() {
        let t = tempfile::tempdir().unwrap();
        let exact = PathBuf::from(format!(r"\\?\{}", t.path().display()));
        for d in ["D", "D."] {
            fs::create_dir(exact.join(d)).unwrap();
        }
        let files = ["x", "x.", "x ", r"D\f", r"D.\f"];
        for f in files {
            fs::write(exact.join(f), f).unwrap();
        }
        let d = Distro(t.path().to_path_buf());
        let c: SharedFlag = Arc::new(AtomicBool::new(false));
        for odd in ["x.", "x ", "D./f", "nul"] {
            let name = odd.split('/').next().unwrap();
            let errs = [
                d.stat(odd).err(),
                d.reader(odd, 0, &c).err(),
                d.writer(odd, true, None, &c).err(),
                d.mkdir(odd).err(),
                d.remove_file(odd).err(),
                d.remove_dir(odd).err(),
                d.rename(odd, "new").err(),
                d.rename("x", odd).err(),
                d.list(odd, &c, &mut |_| {}).err(),
            ];
            for (i, e) in errs.into_iter().enumerate() {
                let e = e.unwrap_or_else(|| panic!("{odd}: call {i} went through"));
                assert!(e.to_string().starts_with(&format!("'{name}' ")), "{e}");
            }
        }
        for f in files {
            assert_eq!(fs::read_to_string(exact.join(f)).unwrap(), f);
        }
        d.remove_file("D/f").unwrap();
        assert!(exact.join(r"D.\f").exists());
        fs::remove_dir_all(exact).unwrap();
    }

    /// A copy job runs many files at once (plugin.toml `parallel_files`): writes and reads of
    /// different files on one distro, all at the same time.
    #[test]
    fn parallel_files_on_one_distro() {
        const N: usize = 16;
        let t = tempfile::tempdir().unwrap();
        let d = Distro(t.path().to_path_buf());
        let go = std::sync::Barrier::new(N);
        std::thread::scope(|s| {
            for i in 0..N {
                let (d, go) = (&d, &go);
                s.spawn(move || {
                    let c: SharedFlag = Arc::new(AtomicBool::new(false));
                    let (p, data) = (format!("f{i}"), format!("data {i}"));
                    go.wait();
                    let mut w = d.writer(&p, false, None, &c).unwrap();
                    w.write_all(data.as_bytes()).unwrap();
                    w.finish().unwrap();
                    let mut got = String::new();
                    d.reader(&p, 0, &c)
                        .unwrap()
                        .read_to_string(&mut got)
                        .unwrap();
                    assert_eq!(got, data);
                });
            }
        });
        let c = AtomicBool::new(false);
        let mut n = 0;
        d.list("", &c, &mut |_| n += 1).unwrap();
        assert_eq!(n, N, "no part files left");
    }

    #[test]
    fn manifest_matches_ids() {
        let has = |l: String| {
            include_str!("../plugin.toml")
                .lines()
                .any(|x| x.trim_end() == l)
        };
        assert!(has(format!("id = \"{ID}\"")));
        assert!(has(format!("scheme = \"{SCHEME}\"")));
        assert!(has(format!("root = \"{SCHEME}://\"")));
        // Copy jobs run this many files at once (read by Commander, plugin.toml [settings]).
        assert!(has("key = \"parallel_files\"".into()));
    }

    /// Live: runs only where WSL has distros.
    #[cfg(windows)]
    #[test]
    #[ignore = "live (real system): cargo test -p commander_wsl -- --ignored"]
    fn live_distros() {
        let names = distros().unwrap();
        let Some(first) = names.first() else { return };
        let c = AtomicBool::new(false);
        let mut n = 0;
        WslPlugin::open("wsl://")
            .unwrap()
            .list("", &c, &mut |_| n += 1)
            .unwrap();
        assert_eq!(n, names.len());
        let fs = WslPlugin::open(&format!("wsl://{first}")).unwrap();
        let mut root = 0;
        fs.list("", &c, &mut |_| root += 1).unwrap();
        assert!(root > 0);
    }

    /// Live: write ops on a real distro's share.
    #[cfg(windows)]
    #[test]
    #[ignore = "live (real system): cargo test -p commander_wsl -- --ignored"]
    fn live_panel_paths() {
        let Some(first) = distros().unwrap().into_iter().next() else {
            return;
        };
        let root = format!("wsl://{first}");
        // Write ops on the real share (/tmp).
        let fs = WslPlugin::open(&root).unwrap();
        let d = format!("tmp/cmdr-wsl-test-{}", std::process::id());
        let ac: SharedFlag = Arc::new(AtomicBool::new(false));
        fs.mkdir(&d).unwrap();
        let mut w = fs.writer(&format!("{d}/a"), false, None, &ac).unwrap();
        w.write_all(b"wsl").unwrap();
        w.finish().unwrap();
        fs.rename(&format!("{d}/a"), &format!("{d}/b")).unwrap();
        let mut s = String::new();
        fs.reader(&format!("{d}/b"), 0, &ac)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "wsl");
        fs.remove_file(&format!("{d}/b")).unwrap();
        fs.remove_dir(&d).unwrap();
    }
}

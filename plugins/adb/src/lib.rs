//! Android ADB vfs plugin (id/scheme `adb`). `adb://` lists connected
//! devices (`adb devices -l`, state `device`), `adb://<serial>/sdcard/x` browses one. Every op
//! is one `adb` spawn (no console window); paths reach the device shell single-quoted only.
//! A serial's ':' (`192.0.2.5:5555`) shows as '_' (':' is never a valid name).
use commander_plugin_abi::glue::valid_name;
use commander_plugin_abi::iofs::{
    Entry, Flag, Mount, PluginFs, PluginWrite, SharedFlag, cancelled,
};
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

pub const ID: &str = "adb";
pub const SCHEME: &str = "adb";

commander_plugin_abi::export_iofs!(AdbPlugin, commander_plugin_abi::iofs::Caps::ALL);

/// Remote exit codes our scripts use.
const EXIT_NOT_FOUND: i32 = 3;
const EXIT_EXISTS: i32 = 17;
const EXIT_DENIED: i32 = 13;
const EXIT_IS_DIR: i32 = 21;

pub struct AdbPlugin;

impl Mount for AdbPlugin {
    const NAME: &'static str = "adb";
    fn open(config: &str) -> io::Result<Box<dyn PluginFs>> {
        let name = config
            .strip_prefix("adb://")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not an adb:// url"))?;
        if name.is_empty() {
            return Ok(Box::new(Devices));
        }
        if !valid_name(name) || !name.chars().all(serial_char) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bad device serial",
            ));
        }
        let serial = devices()?
            .into_iter()
            .find(|s| s == name || dir_name(s) == name)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("Android device {name} is not connected"),
                )
            })?;
        Ok(Box::new(Device { serial }))
    }
}

fn serial_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._-:".contains(c)
}

/// Panel dir name of a serial.
fn dir_name(serial: &str) -> String {
    serial.replace(':', "_")
}

/// `adb` binary: PATH, then ANDROID_HOME / ANDROID_SDK_ROOT, then the default SDK dir.
fn find_adb() -> io::Result<PathBuf> {
    let exe = if cfg!(windows) { "adb.exe" } else { "adb" };
    let path = std::env::var_os("PATH").unwrap_or_default();
    let sdk = ["ANDROID_HOME", "ANDROID_SDK_ROOT"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|r| PathBuf::from(r).join("platform-tools"));
    let local = std::env::var_os("LOCALAPPDATA")
        .filter(|_| cfg!(windows))
        .map(|l| PathBuf::from(l).join(r"Android\Sdk\platform-tools"));
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .chain(sdk)
        .chain(local)
        .map(|d| d.join(exe))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "adb not found (install Android platform-tools: PATH or ANDROID_HOME)",
            )
        })
}

/// `adb <args>` without a console window; stdin closed.
fn adb(args: &[&str]) -> io::Result<Command> {
    let mut c = Command::new(find_adb()?);
    c.args(args).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    Ok(c)
}

/// Serials of devices in state `device` (unauthorized / offline skipped).
pub fn devices() -> io::Result<Vec<String>> {
    let out = adb(&["devices", "-l"])?.stderr(Stdio::null()).output()?;
    if !out.status.success() {
        return Err(io::Error::other("adb devices failed"));
    }
    Ok(parse_devices(&String::from_utf8_lossy(&out.stdout)))
}

fn parse_devices(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let serial = w.next()?;
            (w.next() == Some("device")
                && valid_name(&dir_name(serial))
                && serial.chars().all(serial_char))
            .then(|| serial.to_owned())
        })
        .collect()
}

/// `s` as one single-quoted POSIX shell word (`'` -> `'\''`).
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Device script: exit [`EXIT_EXISTS`] if `part` exists. Every path is [`quote`]d (a raw one
/// inside `'...'` broke on a name with `'`: "no closing quote").
fn part_free_script(part: &str) -> String {
    let qp = quote(part);
    format!("[ -e {qp} ] || [ -L {qp} ] && {{ echo {qp} exists >&2; exit {EXIT_EXISTS}; }}; exit 0")
}

/// Mount-relative path -> absolute device path; refuses `..` and other non-plain segments.
fn remote(path: &str) -> io::Result<String> {
    let mut p = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if !valid_name(seg) || seg.contains('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad name {seg:?}"),
            ));
        }
        p.push('/');
        p.push_str(seg);
    }
    if p.is_empty() {
        p.push('/');
    }
    Ok(p)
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

fn ro() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the Android device list is read-only",
    )
}

/// `adb://`: one dir per connected device.
struct Devices;

impl PluginFs for Devices {
    fn list_links(
        &self,
        dir: &str,
        _cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()> {
        if !dir.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        let names = devices()?;
        if names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no Android device connected (enable USB debugging and authorize this PC)",
            ));
        }
        names
            .iter()
            .for_each(|n| sink(dir_entry(dir_name(n)), false));
        Ok(())
    }
    fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
        match path.is_empty() || devices()?.iter().any(|d| dir_name(d) == path) {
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

/// `stat` format: raw mode (hex), size, mtime, name (last: may hold spaces).
const STAT_FMT: &str = "'%f %s %Y %n'";

/// Script printing `L <name>` for each link in `.`, then `--`, then one stat line per entry
/// (link targets followed; a dangling link has only its `L` line).
const LIST_SCRIPT: &str = "for f in * .*; do [ -L \"$f\" ] && printf 'L %s\\n' \"$f\"; done; echo --; \
     stat -L -c FMT -- * .* 2>/dev/null; exit 0";

/// One stat line -> (name, is_dir, size, mtime, exec).
fn parse_stat(line: &str) -> Option<(&str, Entry)> {
    let mut it = line.splitn(4, ' ');
    let mode = u32::from_str_radix(it.next()?, 16).ok()?;
    let size: u64 = it.next()?.parse().ok()?;
    let mtime: u64 = it.next()?.parse().ok()?;
    let name = it.next()?;
    let is_dir = mode & 0o170_000 == 0o040_000;
    Some((
        name,
        Entry {
            name: name.into(),
            is_dir,
            size: if is_dir { 0 } else { size },
            modified: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(mtime)),
            exec: !is_dir && mode & 0o111 != 0,
            hidden: name.starts_with('.'),
        },
    ))
}

/// [`LIST_SCRIPT`] output -> (entry, is link), `.`/`..`/invalid names dropped.
fn parse_list(out: &str) -> Vec<(Entry, bool)> {
    let mut lines = out.lines();
    let links: Vec<&str> = lines
        .by_ref()
        .take_while(|l| *l != "--")
        .filter_map(|l| l.strip_prefix("L "))
        .collect();
    let mut seen = Vec::new();
    let mut v: Vec<(Entry, bool)> = lines
        .filter_map(parse_stat)
        .filter(|(n, _)| {
            valid_name(n) && !seen.contains(n) && {
                seen.push(n);
                true
            }
        })
        .map(|(n, e)| (e, links.contains(&n)))
        .collect();
    // Dangling links: no stat line.
    v.extend(
        links
            .iter()
            .filter(|n| valid_name(n) && !seen.contains(n))
            .map(|n| {
                (
                    Entry {
                        name: (*n).into(),
                        is_dir: false,
                        size: 0,
                        modified: None,
                        exec: false,
                        hidden: n.starts_with('.'),
                    },
                    true,
                )
            }),
    );
    v
}

/// stderr / exit code of a device shell command -> io::Error.
fn shell_error(code: Option<i32>, stderr: &str) -> io::Error {
    let msg = stderr.trim();
    let kind = match code {
        Some(EXIT_NOT_FOUND) => io::ErrorKind::NotFound,
        Some(EXIT_EXISTS) => io::ErrorKind::AlreadyExists,
        Some(EXIT_DENIED) => io::ErrorKind::PermissionDenied,
        Some(EXIT_IS_DIR) => io::ErrorKind::IsADirectory,
        _ if msg.contains("No such file") => io::ErrorKind::NotFound,
        _ if msg.contains("Permission denied") => io::ErrorKind::PermissionDenied,
        _ if msg.contains("exists") => io::ErrorKind::AlreadyExists,
        _ if msg.contains("not empty") => io::ErrorKind::DirectoryNotEmpty,
        _ if msg.contains("not found") || msg.contains("offline") => io::ErrorKind::NotFound,
        _ => io::ErrorKind::Other,
    };
    match msg.is_empty() {
        true => kind.into(),
        false => io::Error::new(kind, msg.to_owned()),
    }
}

/// `adb://<serial>`: the device's file system from `/`.
struct Device {
    serial: String,
}

impl Device {
    /// Runs `script` in the device shell; stdout on exit 0.
    fn sh(&self, script: &str) -> io::Result<String> {
        let out = adb(&["-s", &self.serial, "shell", script])?.output()?;
        match out.status.success() {
            true => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
            false => Err(shell_error(
                out.status.code(),
                &String::from_utf8_lossy(&out.stderr),
            )),
        }
    }
}

/// Child stdout that stops with [`cancelled`] once `cancel` is set; killed on drop.
struct ChildRead(Child, SharedFlag);

impl Read for ChildRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        let n = self.0.stdout.as_mut().ok_or_else(cancelled)?.read(buf)?;
        if n == 0 && !self.0.wait()?.success() {
            return Err(io::Error::other("adb read failed"));
        }
        Ok(n)
    }
}

impl Drop for ChildRead {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Local temp file, pushed to `<target>.cmdr-part` then moved over the target on `finish`.
struct PushWriter {
    file: Option<fs::File>,
    staged: PathBuf,
    serial: String,
    target: String,
    overwrite: bool,
    cancel: SharedFlag,
}

impl Write for PushWriter {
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

impl PluginWrite for PushWriter {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        let f = self.file.take().ok_or_else(cancelled)?;
        f.sync_all()?;
        drop(f);
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        let dev = Device {
            serial: self.serial.clone(),
        };
        let part = format!("{}.cmdr-part", self.target);
        let (qp, qt) = (quote(&part), quote(&self.target));
        // Never clobber a user's `x.cmdr-part`.
        dev.sh(&part_free_script(&part))?;
        let local = self.staged.to_string_lossy().into_owned();
        let mut child = adb(&["-s", &self.serial, "push", &local, &part])?
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let status = loop {
            if self.cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = dev.sh(&format!("rm -f -- {qp}"));
                return Err(cancelled());
            }
            match child.try_wait()? {
                Some(st) => break st,
                None => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        };
        if !status.success() || self.cancel.load(Ordering::Relaxed) {
            let _ = dev.sh(&format!("rm -f -- {qp}"));
            return Err(match status.success() {
                true => cancelled(),
                false => io::Error::other("adb push failed"),
            });
        }
        // Check-then-move: a racing writer on the device can slip in; same as local copies.
        let mv = match self.overwrite {
            true => format!(
                "if [ -d {qt} ]; then rm -f -- {qp}; echo 'is a directory' >&2; exit {EXIT_IS_DIR}; fi; mv -f -- {qp} {qt}"
            ),
            false => format!(
                "if [ -e {qt} ] || [ -L {qt} ]; then rm -f -- {qp}; exit {EXIT_EXISTS}; fi; mv -n -- {qp} {qt}; [ -e {qp} ] && {{ rm -f -- {qp}; exit {EXIT_EXISTS}; }}; exit 0"
            ),
        };
        dev.sh(&mv).inspect_err(|_| {
            let _ = dev.sh(&format!("rm -f -- {qp}"));
        })?;
        Ok(())
    }
}

impl Drop for PushWriter {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.staged);
    }
}

impl PluginFs for Device {
    fn list_links(
        &self,
        dir: &str,
        cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()> {
        let q = quote(&remote(dir)?);
        let script = format!(
            "cd -- {q} 2>/dev/null || exit {EXIT_NOT_FOUND}; {}",
            LIST_SCRIPT.replace("FMT", STAT_FMT)
        );
        let out = self.sh(&script)?;
        for (e, link) in parse_list(&out) {
            if cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            sink(e, link);
        }
        Ok(())
    }
    fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
        let q = quote(&remote(path)?);
        let out = self.sh(&format!(
            "[ -e {q} ] || [ -L {q} ] || exit {EXIT_NOT_FOUND}; \
             [ -L {q} ] && echo L || echo F; stat -L -c {STAT_FMT} -- {q} 2>/dev/null; exit 0"
        ))?;
        let mut lines = out.lines();
        let link = lines.next() == Some("L");
        let mut e = lines
            .next()
            .and_then(parse_stat)
            .map(|(_, e)| e)
            .unwrap_or_else(|| Entry {
                is_dir: false,
                ..dir_entry(String::new())
            });
        e.name = Default::default();
        e.hidden = false;
        Ok((e, link))
    }
    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn io::Read + Send>> {
        let p = remote(path)?;
        if self.stat(path)?.is_dir {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        let q = quote(&p);
        self.sh(&format!("[ -r {q} ] || exit {EXIT_DENIED}; exit 0"))?;
        let script = match offset {
            0 => format!("cat -- {q}"),
            n => format!("tail -c +{} -- {q}", n + 1),
        };
        let child = adb(&["-s", &self.serial, "shell", "-T", &script])?
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        Ok(Box::new(ChildRead(child, Arc::clone(cancel))))
    }
    fn writer(
        &self,
        path: &str,
        overwrite: bool,
        _size_hint: Option<u64>,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn PluginWrite>> {
        let target = remote(path)?;
        if !overwrite && self.stat_link(path).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        static N: AtomicU64 = AtomicU64::new(0);
        let local = std::env::temp_dir().join(format!(
            "cmdr-adb-{}-{}.part",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let file = fs::File::options()
            .write(true)
            .create_new(true)
            .open(&local)?;
        Ok(Box::new(PushWriter {
            file: Some(file),
            staged: local,
            serial: self.serial.clone(),
            target,
            overwrite,
            cancel: Arc::clone(cancel),
        }))
    }
    fn mkdir(&self, path: &str) -> io::Result<()> {
        self.sh(&format!("mkdir -- {}", quote(&remote(path)?)))
            .map(drop)
    }
    fn remove_file(&self, path: &str) -> io::Result<()> {
        self.sh(&format!("rm -- {}", quote(&remote(path)?)))
            .map(drop)
    }
    fn remove_dir(&self, path: &str) -> io::Result<()> {
        self.sh(&format!("rmdir -- {}", quote(&remote(path)?)))
            .map(drop)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let (f, t) = (quote(&remote(from)?), quote(&remote(to)?));
        self.sh(&format!(
            "[ -e {f} ] || [ -L {f} ] || exit {EXIT_NOT_FOUND}; \
             if [ -e {t} ] || [ -L {t} ]; then exit {EXIT_EXISTS}; fi; mv -n -- {f} {t}"
        ))
        .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn parse_devices_output() {
        let out = "List of devices attached\n\
            R58M123ABC             device usb:1-1 product:beyond1 model:SM_G973F device:beyond1 transport_id:1\n\
            192.0.2.5:5555       device product:x model:Pixel_7 transport_id:2\n\
            emulator-5554          offline transport_id:3\n\
            ZX1G22                 unauthorized usb:1-2 transport_id:4\n\
            bad/serial             device\n\n";
        assert_eq!(parse_devices(out), ["R58M123ABC", "192.0.2.5:5555"]);
        assert!(parse_devices("List of devices attached\n\n").is_empty());
        assert_eq!(dir_name("192.0.2.5:5555"), "192.0.2.5_5555");
    }

    #[test]
    fn quoting_is_one_shell_word() {
        assert_eq!(quote("a b"), "'a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        assert_eq!(quote("$(rm -rf /)`x`"), "'$(rm -rf /)`x`'");
        assert_eq!(quote(""), "''");
    }

    #[test]
    fn path_mapping() {
        assert_eq!(remote("").unwrap(), "/");
        assert_eq!(
            remote("sdcard/My Docs/ä.txt").unwrap(),
            "/sdcard/My Docs/ä.txt"
        );
        assert_eq!(remote("/sdcard//x/").unwrap(), "/sdcard/x");
        for bad in ["a/../b", "..", "a/./b", r"a\b", "a:b", "x\ny"] {
            assert!(remote(bad).is_err(), "{bad:?}");
        }
        assert!(AdbPlugin::open("wsl://x").is_err());
        assert!(AdbPlugin::open("adb://..").is_err());
        assert!(AdbPlugin::open("adb://a b").is_err());
    }

    #[test]
    fn parse_listing() {
        let out = "L link to dir\nL dangling\n--\n\
            41f9 3452 1700000000 .\n\
            41ed 4096 1700000000 ..\n\
            41f9 3452 1700000100 Download\n\
            81b0 12345 1700000200 my photo (1).jpg\n\
            81ed 10 1700000300 run.sh\n\
            41f9 3452 1700000400 link to dir\n\
            81b0 3 1700000500 日本語 ü.txt\n\
            81b0 1 1700000600 .nomedia\n\
            garbage line\n";
        let v = parse_list(out);
        let names: Vec<_> = v.iter().map(|(e, _)| e.name_str().into_owned()).collect();
        assert_eq!(
            names,
            [
                "Download",
                "my photo (1).jpg",
                "run.sh",
                "link to dir",
                "日本語 ü.txt",
                ".nomedia",
                "dangling"
            ]
        );
        let get = |n: &str| v.iter().find(|(e, _)| e.name_str() == n).unwrap();
        assert!(get("Download").0.is_dir && !get("Download").1);
        let (photo, l) = get("my photo (1).jpg");
        assert_eq!(
            (photo.size, photo.is_dir, photo.exec, *l),
            (12345, false, false, false)
        );
        assert_eq!(
            photo.modified,
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_200))
        );
        assert!(get("run.sh").0.exec);
        assert!(get("link to dir").0.is_dir && get("link to dir").1);
        assert!(get("dangling").1 && !get("dangling").0.is_dir);
        assert!(get(".nomedia").0.hidden);
        assert!(parse_list("--\n").is_empty());
    }

    #[test]
    fn shell_errors_map_to_kinds() {
        use io::ErrorKind as K;
        assert_eq!(shell_error(Some(3), "").kind(), K::NotFound);
        assert_eq!(shell_error(Some(17), "").kind(), K::AlreadyExists);
        let k = |s| shell_error(Some(1), s).kind();
        assert_eq!(k("rm: /x: No such file or directory"), K::NotFound);
        assert_eq!(
            k("mkdir: '/system/x': Permission denied"),
            K::PermissionDenied
        );
        assert_eq!(
            k("rmdir: '/sdcard/d': Directory not empty"),
            K::DirectoryNotEmpty
        );
        assert_eq!(k("mkdir: '/sdcard/d': File exists"), K::AlreadyExists);
    }

    /// `'` balance as sh sees it (`'\''` = close, escaped quote, open).
    fn quotes_balanced(script: &str) -> bool {
        script
            .replace(r"'\''", "")
            .matches('\'')
            .count()
            .is_multiple_of(2)
    }

    #[test]
    fn part_check_quotes_every_path() {
        for part in ["sdcard/d/it's \u{fc}.txt.cmdr-part", "a b'c'd", "plain"] {
            let s = part_free_script(part);
            assert!(quotes_balanced(&s), "{s}");
            assert_eq!(s.matches(&quote(part)).count(), 3, "{s}");
            assert!(s.contains(&format!("exit {EXIT_EXISTS}")));
        }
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

    /// Live: runs only with adb and a connected device (scratch dir under /sdcard).
    #[test]
    #[ignore = "live (real system): cargo test -p commander_adb -- --ignored"]
    fn live_device_round_trip() {
        let Some(serial) = devices().ok().and_then(|d| d.into_iter().next()) else {
            return;
        };
        let c = AtomicBool::new(false);
        let mut top = Vec::new();
        AdbPlugin::open("adb://")
            .unwrap()
            .list("", &c, &mut |e| top.push(e.name_str().into_owned()))
            .unwrap();
        assert!(top.contains(&dir_name(&serial)));
        let fs = AdbPlugin::open(&format!("adb://{}", dir_name(&serial))).unwrap();
        let mut root = 0;
        fs.list("", &c, &mut |_| root += 1).unwrap();
        assert!(root > 0);
        let ac: SharedFlag = Arc::new(AtomicBool::new(false));
        let d = format!("sdcard/cmdr adb test {}", std::process::id());
        fs.mkdir(&d).unwrap();
        let a = format!("{d}/it's ü.txt");
        let mut w = fs.writer(&a, false, None, &ac).unwrap();
        w.write_all(b"hello adb").unwrap();
        w.finish().unwrap();
        assert_eq!(
            fs.writer(&a, false, None, &ac).err().unwrap().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(
            fs.writer(&format!("{d}/aborted"), false, None, &ac)
                .unwrap(),
        );
        let mut names = Vec::new();
        fs.list(&d, &c, &mut |e| names.push(e.name_str().into_owned()))
            .unwrap();
        assert_eq!(names, ["it's ü.txt"]);
        assert_eq!(fs.stat(&a).unwrap().size, 9);
        let mut s = String::new();
        fs.reader(&a, 6, &ac)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "adb");
        let b = format!("{d}/b");
        fs.rename(&a, &b).unwrap();
        fs.writer(&a, false, None, &ac).unwrap().finish().unwrap();
        assert_eq!(
            fs.rename(&a, &b).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(fs.remove_dir(&d).is_err());
        fs.remove_file(&a).unwrap();
        fs.remove_file(&b).unwrap();
        fs.remove_dir(&d).unwrap();
        assert_eq!(fs.stat(&d).unwrap_err().kind(), io::ErrorKind::NotFound);
    }
}

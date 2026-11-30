//! Docker vfs plugin (id/scheme `docker`). `docker://` lists running
//! containers, `docker://web/etc` is `/etc` inside container `web`. Every op is one
//! `docker exec <c> sh -c <fixed script> sh <args...>`: paths travel as argv (never through a
//! host or container shell parser), so no quoting is involved. Works with busybox images.
use commander_plugin_abi::glue::valid_name;
use commander_plugin_abi::iofs::{
    Entry, Flag, Mount, PluginFs, PluginWrite, SharedFlag, cancelled,
};
use std::io::{self, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

pub const ID: &str = "docker";
pub const SCHEME: &str = "docker";

commander_plugin_abi::export_iofs!(DockerPlugin, commander_plugin_abi::iofs::Caps::ALL);

/// Script exit code meaning "target exists".
const EXISTS: i32 = 17;
/// Writer script exit code: the part file already existed (not ours: never remove it).
const PART_TAKEN: i32 = 18;
/// Finish script exit code: the target is a directory.
const IS_DIR: i32 = 21;

pub struct DockerPlugin;

impl Mount for DockerPlugin {
    const NAME: &'static str = "docker";
    fn open(config: &str) -> io::Result<Box<dyn PluginFs>> {
        let name = config
            .strip_prefix("docker://")
            .ok_or_else(|| invalid("not a docker:// url"))?;
        Ok(match name {
            "" => Box::new(Containers),
            c if valid_container(c) => Box::new(Container(c.to_owned())),
            _ => return Err(invalid("bad container name")),
        })
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned())
}

/// A container name docker accepts as a positional arg (a leading '-' would be a flag).
fn valid_container(c: &str) -> bool {
    valid_name(c) && !c.starts_with('-')
}

/// `docker` without a console window.
fn docker() -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new("docker");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        c.creation_flags(CREATE_NO_WINDOW);
    }
    c
}

fn spawn_err(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::NotFound => io::Error::new(
            io::ErrorKind::NotFound,
            "docker not found (install Docker and put it on PATH)",
        ),
        _ => e,
    }
}

/// Failed docker run -> error with a readable kind and docker's own message.
fn status_err(code: Option<i32>, stderr: &[u8]) -> io::Error {
    let msg = String::from_utf8_lossy(stderr).trim().to_owned();
    let low = msg.to_ascii_lowercase();
    let kind = if code == Some(EXISTS) {
        return io::ErrorKind::AlreadyExists.into();
    } else if code == Some(IS_DIR) {
        return io::ErrorKind::IsADirectory.into();
    } else if low.contains("error during connect")
        || low.contains("cannot connect to the docker daemon")
        || low.contains("is the docker daemon running")
    {
        return io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "Docker daemon is not running (start Docker Desktop / dockerd)",
        );
    } else if low.contains("no such file")
        || low.contains("can't cd")
        || low.contains("can't open")
        || low.contains("no such container")
        || low.contains("is not running")
    {
        io::ErrorKind::NotFound
    } else if low.contains("permission denied") || low.contains("read-only") {
        io::ErrorKind::PermissionDenied
    } else if low.contains("not empty") {
        io::ErrorKind::DirectoryNotEmpty
    } else if low.contains("is a directory") {
        io::ErrorKind::IsADirectory
    } else if low.contains("exists") {
        io::ErrorKind::AlreadyExists
    } else {
        io::ErrorKind::Other
    };
    match msg.is_empty() {
        true => kind.into(),
        false => io::Error::new(kind, msg),
    }
}

fn checked(out: Output) -> io::Result<Vec<u8>> {
    match out.status.success() {
        true => Ok(out.stdout),
        false => Err(status_err(out.status.code(), &out.stderr)),
    }
}

/// Running container names.
pub fn containers() -> io::Result<Vec<String>> {
    let out = docker()
        .args(["ps", "--format", "{{.Names}}"])
        .stdin(Stdio::null())
        .output()
        .map_err(spawn_err)?;
    Ok(parse_ps(&checked(out)?))
}

fn parse_ps(raw: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(raw)
        .lines()
        .map(str::trim)
        .filter(|l| valid_container(l))
        .map(str::to_owned)
        .collect()
}

fn ro() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the Docker container list is read-only",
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

/// `docker://`: one dir per running container.
struct Containers;

impl PluginFs for Containers {
    fn list_links(
        &self,
        dir: &str,
        _cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()> {
        if !dir.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        let names = containers()?;
        if names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no running Docker containers",
            ));
        }
        names.into_iter().for_each(|n| sink(dir_entry(n), false));
        Ok(())
    }
    fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
        match path.is_empty() || containers()?.iter().any(|d| d == path) {
            true => Ok((dir_entry(String::new()), false)),
            false => Err(io::ErrorKind::NotFound.into()),
        }
    }
    fn reader(&self, _: &str, _: u64, _: &SharedFlag) -> io::Result<Box<dyn Read + Send>> {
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

/// Mount-relative '/' path -> absolute container path; refuses `..` and other odd segments.
fn abs(path: &str) -> io::Result<String> {
    let mut p = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if !valid_name(seg) {
            return Err(invalid(&format!("bad name {seg:?}")));
        }
        p.push('/');
        p.push_str(seg);
    }
    if p.is_empty() {
        p.push('/');
    }
    Ok(p)
}

/// Per arg: `<link><dir><exec> <size> <mtime> <name>\0` (size/mtime of the link target when
/// it resolves). POSIX sh + `stat -c` (coreutils and busybox).
const STAT_SH: &str = r#"for f in "$@"; do
[ -e "$f" ] || [ -L "$f" ] || continue
l=0; [ -L "$f" ] && l=1; d=0; [ -d "$f" ] && d=1; x=0; [ -f "$f" ] && [ -x "$f" ] && x=1
m=$(stat -L -c '%s %Y' -- "$f" 2>/dev/null || stat -c '%s %Y' -- "$f" 2>/dev/null || echo '0 0')
printf '%s%s%s %s %s\0' "$l" "$d" "$x" "$m" "${f##*/}"
done"#;

/// `$1` = dir: list it (dot files included, `.`/`..` skipped).
fn list_script() -> String {
    format!(
        "cd -- \"$1\" || exit 1; shift; set -- .* *; for f; do case $f in .|..) ;; *) set -- \"$@\" \"$f\";; esac; shift; done; {STAT_SH}"
    )
}

/// Parses [`STAT_SH`] output; bad records/names are skipped.
fn parse_stat(raw: &[u8], check_names: bool) -> Vec<(Entry, bool)> {
    raw.split(|&b| b == 0)
        .filter_map(|rec| {
            let rec = String::from_utf8_lossy(rec);
            let mut it = rec.splitn(4, ' ');
            let flags = it.next()?.as_bytes();
            let size: u64 = it.next()?.parse().ok()?;
            // Negative (pre-1970) mtimes: kept, time unknown.
            let mtime: i64 = it.next()?.parse().ok()?;
            let name = it.next()?;
            let [l, d, x] = flags else { return None };
            if check_names && !valid_name(name) {
                return None;
            }
            let is_dir = *d == b'1';
            Some((
                Entry {
                    name: name.into(),
                    is_dir,
                    size: if is_dir { 0 } else { size },
                    modified: u64::try_from(mtime)
                        .ok()
                        .map(|t| SystemTime::UNIX_EPOCH + Duration::from_secs(t)),
                    exec: *x == b'1',
                    hidden: name.starts_with('.'),
                },
                *l == b'1',
            ))
        })
        .collect()
}

/// `docker://<name>`: inside a running container.
struct Container(String);

impl Container {
    /// `docker exec [-i] <c> sh -c <script> sh <args...>`.
    fn cmd(&self, stdin: bool, script: &str, args: &[&str]) -> Command {
        let mut c = docker();
        c.arg("exec");
        if stdin {
            c.arg("-i");
        }
        c.args([self.0.as_str(), "sh", "-c", script, "sh"])
            .args(args);
        c
    }
    fn run(&self, script: &str, args: &[&str]) -> io::Result<Vec<u8>> {
        let out = self
            .cmd(false, script, args)
            .stdin(Stdio::null())
            .output()
            .map_err(spawn_err)?;
        checked(out)
    }
}

/// Child stdout; stops with [`cancelled`] on `cancel` (checked between reads: a read blocked
/// on a hung docker is not interrupted, same as wsl.rs); kills the child when dropped early.
struct ChildRead {
    child: Child,
    out: ChildStdout,
    /// stderr drained on a thread so a chatty child never blocks on a full pipe.
    err: Option<std::thread::JoinHandle<Vec<u8>>>,
    cancel: SharedFlag,
    done: bool,
}

impl Read for ChildRead {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        if self.done {
            return Ok(0);
        }
        let n = self.out.read(buf)?;
        if n == 0 && !buf.is_empty() {
            self.done = true;
            let err = self
                .err
                .take()
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let st = self.child.wait()?;
            if !st.success() {
                return Err(status_err(st.code(), &err));
            }
        }
        Ok(n)
    }
}

impl Drop for ChildRead {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Streams into a unique `<target>.cmdr-part.<id>` in the container (`cat` on stdin);
/// `finish` moves it onto the target. Dropped = child killed + part removed, but only a part
/// this writer created (noclobber open failed = [`PART_TAKEN`], left alone).
struct PartWriter {
    c: String,
    child: Option<(Child, ChildStdin)>,
    part: String,
    target: String,
    overwrite: bool,
    cancel: SharedFlag,
}

impl PartWriter {
    fn container(&self) -> Container {
        Container(self.c.clone())
    }
}

impl Write for PartWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        self.child.as_mut().ok_or_else(cancelled)?.1.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.child.as_mut().map_or(Ok(()), |(_, s)| s.flush())
    }
}

impl PluginWrite for PartWriter {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        let (child, stdin) = self.child.take().ok_or_else(cancelled)?;
        drop(stdin);
        let out = child.wait_with_output()?;
        if out.status.code() == Some(PART_TAKEN) {
            self.part.clear();
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "part file exists (another writer?)",
            ));
        }
        checked(out)?;
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        // Check-then-move inside one script; a racing writer can still slip in (as WSL).
        let ow = if self.overwrite { "1" } else { "0" };
        self.container().run(
            r#"if [ -d "$2" ] && [ ! -L "$2" ]; then exit 21; fi
if [ "$3" = 0 ] && { [ -e "$2" ] || [ -L "$2" ]; }; then exit 17; fi
mv -f -- "$1" "$2""#,
            &[&self.part, &self.target, ow],
        )?;
        self.part.clear();
        Ok(())
    }
}

impl Drop for PartWriter {
    fn drop(&mut self) {
        if let Some((mut child, stdin)) = self.child.take() {
            drop(stdin);
            let _ = child.kill();
            if child.wait().ok().and_then(|s| s.code()) == Some(PART_TAKEN) {
                return;
            }
        }
        if !self.part.is_empty() {
            let _ = self.container().run(r#"rm -f -- "$1""#, &[&self.part]);
        }
    }
}

impl PluginFs for Container {
    fn list_links(
        &self,
        dir: &str,
        cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()> {
        let out = self.run(&list_script(), &[&abs(dir)?])?;
        for (e, l) in parse_stat(&out, true) {
            if cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            sink(e, l);
        }
        Ok(())
    }
    fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
        let p = abs(path)?;
        // `/` has no basename: stat it as `/.`.
        let arg = if p == "/" { "/." } else { p.as_str() };
        let (mut e, l) = parse_stat(&self.run(STAT_SH, &[arg])?, false)
            .into_iter()
            .next()
            .ok_or(io::ErrorKind::NotFound)?;
        e.name = Default::default();
        Ok((e, l))
    }
    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn Read + Send>> {
        let p = abs(path)?;
        let off = (offset + 1).to_string();
        let mut child = self
            .cmd(
                false,
                r#"[ -d "$1" ] && { echo "$1: Is a directory" >&2; exit 1; }; exec tail -c "+$2" -- "$1""#,
                &[&p, &off],
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(spawn_err)?;
        let out = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("no pipe"))?;
        let err = child.stderr.take().map(|mut e| {
            std::thread::spawn(move || {
                let mut v = Vec::new();
                let _ = e.read_to_end(&mut v);
                v
            })
        });
        Ok(Box::new(ChildRead {
            child,
            out,
            err,
            cancel: Arc::clone(cancel),
            done: false,
        }))
    }
    fn writer(
        &self,
        path: &str,
        overwrite: bool,
        _size_hint: Option<u64>,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn PluginWrite>> {
        let target = abs(path)?;
        if !overwrite && self.stat_link(path).is_ok() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let part = format!("{target}.cmdr-part.{}-{nanos}-{seq}", std::process::id());
        // Unique name + noclobber: never overwrite (or later remove) a part we didn't create.
        let mut child = self
            .cmd(
                true,
                r#"set -C; { exec 3>"$1"; } 2>/dev/null || exit 18; exec cat >&3"#,
                &[&part],
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(spawn_err)?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("no pipe"))?;
        Ok(Box::new(PartWriter {
            c: self.0.clone(),
            child: Some((child, stdin)),
            part,
            target,
            overwrite,
            cancel: Arc::clone(cancel),
        }))
    }
    fn mkdir(&self, path: &str) -> io::Result<()> {
        self.run(r#"mkdir -- "$1""#, &[&abs(path)?]).map(drop)
    }
    fn remove_file(&self, path: &str) -> io::Result<()> {
        self.run(
            r#"[ -d "$1" ] && [ ! -L "$1" ] && { echo "$1: Is a directory" >&2; exit 1; }; rm -- "$1""#,
            &[&abs(path)?],
        )
        .map(drop)
    }
    fn remove_dir(&self, path: &str) -> io::Result<()> {
        self.run(r#"rmdir -- "$1""#, &[&abs(path)?]).map(drop)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.run(
            r#"if [ -e "$2" ] || [ -L "$2" ]; then exit 17; fi; mv -n -- "$1" "$2""#,
            &[&abs(from)?, &abs(to)?],
        )
        .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn parse_ps_output() {
        assert_eq!(parse_ps(b"web\r\ndb-1\n\n-bad\n../x\n"), ["web", "db-1"]);
        assert!(parse_ps(b"").is_empty());
    }

    #[test]
    fn parse_stat_records() {
        let raw = "000 5 1700000000 my file.txt\0\
                   110 4096 1700000001 link to dir\0\
                   100 3 1700000002 dangling\0\
                   001 9 0 run.sh\0\
                   010 4096 0 .hidden\0\
                   000 7 -100 old\0\
                   000 2 0 \u{65e5}\u{672c}.txt\0\
                   000 x 0 bad\0\x30\x30\x30 1 0 ..\0garbage\0";
        let got = parse_stat(raw.as_bytes(), true);
        let names: Vec<_> = got.iter().map(|(e, _)| e.name_str().into_owned()).collect();
        assert_eq!(
            names,
            [
                "my file.txt",
                "link to dir",
                "dangling",
                "run.sh",
                ".hidden",
                "old",
                "\u{65e5}\u{672c}.txt"
            ]
        );
        assert_eq!(
            (got[0].0.size, got[0].1, got[0].0.is_dir),
            (5, false, false)
        );
        assert!(got[1].1 && got[1].0.is_dir && got[1].0.size == 0);
        assert!(got[2].1 && !got[2].0.is_dir);
        assert!(got[3].0.exec);
        assert!(got[4].0.hidden && got[4].0.is_dir);
        assert!(got[5].0.modified.is_none() && got[5].0.size == 7);
        assert_eq!(
            got[0].0.modified,
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        );
    }

    #[test]
    fn path_mapping() {
        assert_eq!(abs("").unwrap(), "/");
        assert_eq!(abs("etc/x y").unwrap(), "/etc/x y");
        assert_eq!(abs("/a//b/").unwrap(), "/a/b");
        assert!(abs("a/../../x").is_err());
        assert!(abs("a/b:c").is_err());
    }

    #[test]
    fn open_rejects_bad_config() {
        assert!(DockerPlugin::open("wsl://x").is_err());
        assert!(DockerPlugin::open("docker://..").is_err());
        assert!(DockerPlugin::open("docker://-it").is_err());
        assert!(DockerPlugin::open("docker://web").is_ok());
    }

    #[test]
    fn error_mapping() {
        assert_eq!(
            status_err(Some(1), b"error during connect: pipe").kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(
            status_err(Some(EXISTS), b"").kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            status_err(Some(1), b"cd: can't cd to /nope").kind(),
            io::ErrorKind::NotFound
        );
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
    }

    /// Live: needs a running container named `cmdr-test` (busybox `alpine` is fine):
    /// `docker run -d --rm --name cmdr-test alpine sleep 600`. Skips otherwise.
    #[test]
    #[ignore = "live (real system): cargo test -p commander_docker -- --ignored"]
    fn live_container() {
        let Ok(names) = containers() else { return };
        if !names.iter().any(|n| n == "cmdr-test") {
            return;
        }
        let c = AtomicBool::new(false);
        let ac: SharedFlag = Arc::new(AtomicBool::new(false));
        let mut top = Vec::new();
        DockerPlugin::open("docker://")
            .unwrap()
            .list("", &c, &mut |e| top.push(e))
            .unwrap();
        assert!(top.iter().any(|e| e.name_str() == "cmdr-test" && e.is_dir));
        let fs = DockerPlugin::open("docker://cmdr-test").unwrap();
        assert!(fs.stat("").unwrap().is_dir);
        let mut etc = Vec::new();
        fs.list("etc", &c, &mut |e| etc.push(e.name_str().into_owned()))
            .unwrap();
        assert!(etc.iter().any(|n| n == "passwd"));
        let d = "tmp/cmdr dir \u{65e5}";
        fs.mkdir(d).unwrap();
        let f = format!("{d}/a b");
        let mut w = fs.writer(&f, false, None, &ac).unwrap();
        w.write_all(b"docker").unwrap();
        w.finish().unwrap();
        assert_eq!(
            fs.writer(&f, false, None, &ac).err().unwrap().kind(),
            io::ErrorKind::AlreadyExists
        );
        drop(fs.writer(&format!("{d}/gone"), false, None, &ac).unwrap());
        let mut s = String::new();
        fs.reader(&f, 2, &ac)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "cker");
        assert_eq!(fs.stat(&f).unwrap().size, 6);
        // Symlinks via the container shell (no vfs op creates them).
        let raw = Container("cmdr-test".into());
        raw.run("ln -sf /etc /tmp/cmdr-ln", &[]).unwrap();
        let (e, l) = raw.stat_link("tmp/cmdr-ln").unwrap();
        assert!(l && e.is_dir);
        raw.remove_file("tmp/cmdr-ln").unwrap();
        let g = format!("{d}/c");
        fs.rename(&f, &g).unwrap();
        fs.writer(&f, false, None, &ac).unwrap().finish().unwrap();
        assert_eq!(
            fs.rename(&g, &f).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut names = Vec::new();
        fs.list(d, &c, &mut |e| names.push(e.name_str().into_owned()))
            .unwrap();
        names.sort();
        assert_eq!(names, ["a b", "c"]);
        // Target appears while a writer is open: refused, no part file left behind.
        let r = format!("{d}/race");
        let mut w = fs.writer(&r, false, None, &ac).unwrap();
        w.write_all(b"x").unwrap();
        fs.writer(&r, false, None, &ac).unwrap().finish().unwrap();
        assert_eq!(w.finish().unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        fs.remove_file(&r).unwrap();
        // overwrite=true onto a dir is refused, never nested inside it.
        fs.mkdir(&r).unwrap();
        let w = fs.writer(&r, true, None, &ac).unwrap();
        assert_eq!(w.finish().unwrap_err().kind(), io::ErrorKind::IsADirectory);
        fs.remove_dir(&r).unwrap();
        // A user's part-like file is never touched.
        raw.run(r#"echo mine > "$1""#, &[&format!("/{d}/c.cmdr-part")])
            .unwrap();
        assert!(fs.remove_dir(d).is_err());
        assert!(
            fs.reader(d, 0, &ac)
                .unwrap()
                .read_to_end(&mut Vec::new())
                .is_err()
        );
        fs.remove_file(&f).unwrap();
        fs.remove_file(&g).unwrap();
        fs.remove_file(&format!("{d}/c.cmdr-part")).unwrap();
        fs.remove_dir(d).unwrap();
        assert!(fs.stat(d).is_err());
    }
}

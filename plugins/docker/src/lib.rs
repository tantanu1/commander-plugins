//! Docker vfs plugin (id/scheme `docker`). `docker://` lists running
//! containers, `docker://web/etc` is `/etc` inside container `web`. Every op is one
//! `docker exec <c> sh -c <fixed script> sh <args...>`: paths travel as argv (never through a
//! host or container shell parser), so no quoting is involved. Works with busybox images.
//! The scripts and the fs on top of them are shared ([`commander_plugin_abi::shfs`]).
use commander_plugin_abi::glue::valid_name;
use commander_plugin_abi::iofs::{Entry, Flag, Mount, PluginFs, PluginWrite, SharedFlag};
use commander_plugin_abi::shfs::{self, ChildRead, ChildSink, Shell, ShellFs, Sink};
use std::io::{self, Read};
use std::process::{Command, Output, Stdio};

pub const ID: &str = "docker";
pub const SCHEME: &str = "docker";

commander_plugin_abi::export_iofs!(DockerPlugin, commander_plugin_abi::iofs::Caps::ALL);

pub struct DockerPlugin;

impl Mount for DockerPlugin {
    const NAME: &'static str = "docker";
    fn open(config: &str) -> io::Result<Box<dyn PluginFs>> {
        let name = config
            .strip_prefix("docker://")
            .ok_or_else(|| invalid("not a docker:// url"))?;
        Ok(match name {
            "" => Box::new(Containers),
            c if valid_container(c) => Box::new(ShellFs::new(Container(c.to_owned()))),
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
    let low = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if low.contains("error during connect")
        || low.contains("cannot connect to the docker daemon")
        || low.contains("is the docker daemon running")
    {
        return io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "Docker daemon is not running (start Docker Desktop / dockerd)",
        );
    }
    shfs::script_error(code, stderr)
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
}

impl Shell for Container {
    fn run(&self, script: &str, args: &[&str]) -> io::Result<Vec<u8>> {
        let out = self
            .cmd(false, script, args)
            .stdin(Stdio::null())
            .output()
            .map_err(spawn_err)?;
        checked(out)
    }
    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn Read + Send>> {
        let off = (offset + 1).to_string();
        let child = self
            .cmd(false, shfs::READ_SH, &[path, &off])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(spawn_err)?;
        Ok(Box::new(ChildRead::new(child, cancel, status_err)?))
    }
    fn sink(&self, part: &str) -> io::Result<Box<dyn Sink>> {
        let child = self
            .cmd(true, shfs::PART_SH, &[part])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(spawn_err)?;
        Ok(Box::new(ChildSink::new(child, status_err)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn parse_ps_output() {
        assert_eq!(parse_ps(b"web\r\ndb-1\n\n-bad\n../x\n"), ["web", "db-1"]);
        assert!(parse_ps(b"").is_empty());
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
            status_err(Some(shfs::EXISTS), b"").kind(),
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
        // Copy jobs run this many files at once (read by Commander, plugin.toml [settings]).
        assert!(has("key = \"parallel_files\"".into()));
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
        let raw = ShellFs::new(Container("cmdr-test".into()));
        raw.0.run("ln -sf /etc /tmp/cmdr-ln", &[]).unwrap();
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
        raw.0
            .run(r#"echo mine > "$1""#, &[&format!("/{d}/c.cmdr-part")])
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

//! A whole file system through a POSIX shell (feature `shfs`): fixed `sh -c <script> sh
//! <args...>` scripts (paths travel as argv, never pasted into a command), `stat -c` listings,
//! uploads into a unique `.cmdr-part` moved over the target on finish (noclobber). Works with
//! busybox. A [`Shell`] says how a script runs (docker exec, pct exec over ssh, the QEMU guest
//! agent...); [`ShellFs`] is the [`PluginFs`] on top. Used by the docker and proxmox plugins.
use crate::glue::valid_name;
use crate::iofs::{Entry, Flag, PluginFs, PluginWrite, SharedFlag, cancelled};
use std::io::{self, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

/// Script exit code: target exists.
pub const EXISTS: i32 = 17;
/// Part script exit code: the part file already exists (not ours: never removed).
pub const PART_TAKEN: i32 = 18;
/// Finish script exit code: the target is a directory.
pub const IS_DIR: i32 = 21;

/// Per arg: `<link><dir><exec> <size> <mtime> <name>\0` (size/mtime of the link target when
/// it resolves). POSIX sh + `stat -c` (coreutils and busybox).
pub const STAT_SH: &str = r#"for f in "$@"; do
[ -e "$f" ] || [ -L "$f" ] || continue
l=0; [ -L "$f" ] && l=1; d=0; [ -d "$f" ] && d=1; x=0; [ -f "$f" ] && [ -x "$f" ] && x=1
m=$(stat -L -c '%s %Y' -- "$f" 2>/dev/null || stat -c '%s %Y' -- "$f" 2>/dev/null || echo '0 0')
printf '%s%s%s %s %s\0' "$l" "$d" "$x" "$m" "${f##*/}"
done"#;

/// `$1` = file, `$2` = 1-based start byte: the rest of the file.
pub const READ_SH: &str =
    r#"[ -d "$1" ] && { echo "$1: Is a directory" >&2; exit 1; }; exec tail -c "+$2" -- "$1""#;

/// [`READ_SH`] with `$3` = at most that many bytes (for transports without streaming).
/// ponytail: busybox `tail -c +N` reads from the file start (GNU tail seeks), so reading a big
/// file in chunks is O(n^2) on busybox guests.
pub const READ_RANGE_SH: &str = r#"[ -d "$1" ] && { echo "$1: Is a directory" >&2; exit 1; }
[ -e "$1" ] || { echo "$1: No such file or directory" >&2; exit 1; }
tail -c "+$2" -- "$1" | head -c "$3""#;

/// `$1` = part file: created (never an existing one: [`PART_TAKEN`]), stdin copied into it.
/// Other create failures (permissions, read-only fs) keep their own error.
pub const PART_SH: &str = r#"if [ -e "$1" ] || [ -L "$1" ]; then exit 18; fi
set -C; exec 3>"$1" && exec cat >&3"#;

/// [`PART_SH`] for base64 text on stdin.
pub const PART_B64_SH: &str = r#"if [ -e "$1" ] || [ -L "$1" ]; then exit 18; fi
set -C; exec 3>"$1" && exec base64 -d >&3"#;

/// Appends base64 text on stdin to `$1`.
/// Only onto the regular part file a [`PART_B64_SH`] created (never a link put in its place).
pub const APPEND_B64_SH: &str = r#"[ -f "$1" ] && [ ! -L "$1" ] || { echo "$1: part file is gone" >&2; exit 1; }
exec base64 -d >> "$1""#;

/// `$1` part -> `$2` target; `$3` = 1 to replace a file ([`IS_DIR`] / [`EXISTS`] otherwise).
/// A replaced file's owner and mode carry over where `--reference` exists (coreutils; busybox
/// has none: the new file keeps the writer's defaults).
// Check-then-move inside one script; a racing writer can still slip in.
pub const FINISH_SH: &str = r#"if [ -d "$2" ]; then exit 21; fi
if [ "$3" = 0 ] && { [ -e "$2" ] || [ -L "$2" ]; }; then exit 17; fi
if [ -e "$2" ]; then
chown --reference="$2" -- "$1" 2>/dev/null; chmod --reference="$2" -- "$1" 2>/dev/null
fi
mv -f -- "$1" "$2""#;

pub const RM_PART_SH: &str = r#"rm -f -- "$1""#;
pub const MKDIR_SH: &str = r#"mkdir -- "$1""#;
pub const RM_SH: &str =
    r#"[ -d "$1" ] && [ ! -L "$1" ] && { echo "$1: Is a directory" >&2; exit 1; }; rm -- "$1""#;
pub const RMDIR_SH: &str = r#"rmdir -- "$1""#;
pub const RENAME_SH: &str =
    r#"if [ -e "$2" ] || [ -L "$2" ]; then exit 17; fi; mv -n -- "$1" "$2""#;

/// `$1` = dir: `<files> <bytes>` of the regular files under it (this file system only, links
/// not followed, unreadable parts skipped). find + stat + awk: busybox is fine.
/// Prints `<files> <bytes> <find exit>`. Hard links count once per link; unreadable parts are
/// skipped (an undercount, find exit 1). A find without `-exec ... {} +` fails (exit 2), and
/// `timeout 600` bounds it when `timeout SECS` works (busybox < 1.30 has only `-t`: no bound):
/// exit 124 = gave up.
pub const DU_SH: &str = r#"[ -d "$1" ] || { echo "$1: Not a directory" >&2; exit 1; }
find "$1" -prune -exec true {} + >/dev/null 2>&1 || { echo "find: no -exec ... {} + support" >&2; exit 2; }
t=; timeout 1 true >/dev/null 2>&1 && t="timeout 600"
{ $t find "$1" -xdev -type f -exec stat -c %s {} + 2>/dev/null; echo "rc $?"; } |
awk '/^rc /{rc=$2; next} {n++; s+=$1} END {printf "%.0f %.0f %d\n", n, s, rc}'"#;

/// `$1` = path: `<type>|<size>|<mtime>|<user>:<group>|<octal> <mode>`, then `link|<target>` for
/// a link.
pub const PROPS_SH: &str = r#"stat -c '%F|%s|%Y|%U:%G|%a %A' -- "$1" || exit 1
if [ -L "$1" ]; then printf 'link|%s\n' "$(readlink -- "$1")"; fi"#;

/// `YYYY-MM-DD HH:MM:SS UTC` of unix seconds.
pub fn utc_text(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's civil_from_days.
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
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// Files and bytes under absolute dir `path` ([`DU_SH`]): find exit 0 or 1 (some parts
/// unreadable: an undercount) is a size; a timeout or another find failure is an error.
pub fn dir_size(sh: &dyn Shell, path: &str) -> io::Result<(u64, u64)> {
    let out = sh.run(DU_SH, &[path])?;
    du_result(&String::from_utf8_lossy(&out))
}

/// [`DU_SH`]'s output -> (files, bytes).
fn du_result(text: &str) -> io::Result<(u64, u64)> {
    let mut it = text.split_whitespace().map(|n| n.parse::<u64>());
    match (it.next(), it.next(), it.next()) {
        (Some(Ok(f)), Some(Ok(b)), Some(Ok(0 | 1))) => Ok((f, b)),
        (_, _, Some(Ok(124))) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "folder size: gave up after 600 s (too big to size)",
        )),
        (_, _, Some(Ok(rc))) => Err(io::Error::other(format!(
            "folder size: find failed (exit {rc})"
        ))),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("folder size: unexpected output {text:?}"),
        )),
    }
}

/// Properties rows of absolute `path` ([`PROPS_SH`]): path, type, size, modified, owner, mode,
/// link target.
pub fn properties(sh: &dyn Shell, path: &str) -> io::Result<Vec<(String, String)>> {
    let out = sh.run(PROPS_SH, &[path])?;
    let text = String::from_utf8_lossy(&out);
    let mut lines = text.lines();
    let f: Vec<&str> = lines.next().unwrap_or("").splitn(5, '|').collect();
    let [kind, size, mtime, owner, mode] = f[..] else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("properties: unexpected output {text:?}"),
        ));
    };
    let row = |n: &str, v: String| (n.to_owned(), v);
    let mut rows = vec![row("Path", path.into()), row("Type", kind.into())];
    if kind != "directory" {
        rows.push(row("Size", format!("{size} bytes")));
    }
    if let Ok(t) = mtime.parse::<i64>() {
        rows.push(row("Modified", utc_text(t)));
    }
    rows.push(row("Owner", owner.into()));
    rows.push(row("Mode", mode.into()));
    if let Some(t) = lines.find_map(|l| l.strip_prefix("link|")) {
        rows.push(row("Link target", t.into()));
    }
    Ok(rows)
}

/// `$1` = dir: list it (dot files included, `.`/`..` skipped).
pub fn list_script() -> String {
    format!(
        "cd -- \"$1\" || exit 1; shift; set -- .* *; for f; do case $f in .|..) ;; *) set -- \"$@\" \"$f\";; esac; shift; done; {STAT_SH}"
    )
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned())
}

/// Mount-relative '/' path -> absolute path; refuses `..` and other odd segments.
pub fn abs(path: &str) -> io::Result<String> {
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

/// Parses [`STAT_SH`] output; bad records (and, with `check_names`, bad names) are skipped.
pub fn parse_stat(raw: &[u8], check_names: bool) -> Vec<(Entry, bool)> {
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

/// Payload of the [`PART_TAKEN`] error (the part file is someone else's).
#[derive(Debug)]
pub struct PartTaken;

impl std::fmt::Display for PartTaken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a temporary .cmdr-part file of this upload already exists (another writer?)")
    }
}

impl std::error::Error for PartTaken {}

/// A failed script (exit `code`, its stderr) as an io error with a readable kind.
pub fn script_error(code: Option<i32>, stderr: &[u8]) -> io::Error {
    let msg = String::from_utf8_lossy(stderr).trim().to_owned();
    let low = msg.to_ascii_lowercase();
    let kind = match code {
        Some(EXISTS) => return io::ErrorKind::AlreadyExists.into(),
        Some(IS_DIR) => return io::ErrorKind::IsADirectory.into(),
        Some(PART_TAKEN) => return io::Error::other(PartTaken),
        // First: "can't open / can't create X: Permission denied" is no missing file.
        _ if low.contains("permission denied") || low.contains("read-only") => {
            io::ErrorKind::PermissionDenied
        }
        // dash / busybox ash: a missing parent dir on create.
        _ if low.contains("no such file")
            || low.contains("directory nonexistent")
            || low.contains("nonexistent directory")
            || low.contains("can't cd")
            || low.contains("can't open")
            || low.contains("no such container")
            || low.contains("is not running") =>
        {
            io::ErrorKind::NotFound
        }
        _ if low.contains("not empty") => io::ErrorKind::DirectoryNotEmpty,
        _ if low.contains("is a directory") => io::ErrorKind::IsADirectory,
        _ if low.contains("exists") => io::ErrorKind::AlreadyExists,
        _ => io::ErrorKind::Other,
    };
    match msg.is_empty() {
        true => kind.into(),
        false => io::Error::new(kind, msg),
    }
}

/// `true` for the [`PART_TAKEN`] error.
pub fn is_part_taken(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|x| x.is::<PartTaken>())
}

/// Unique part name next to `target` (`<target>.cmdr-part.<pid>-<nanos>-<seq>`).
pub fn part_name(target: &str) -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{target}.cmdr-part.{}-{nanos}-{seq}", std::process::id())
}

/// Where the bytes of an upload go (stdin of [`PART_SH`] or an equivalent).
pub trait Sink: Send {
    fn write(&mut self, data: &[u8]) -> io::Result<()>;
    /// All written: the part file is complete.
    fn close(self: Box<Self>) -> io::Result<()>;
    /// Give up; `true` = the part file may exist and is ours (remove it).
    fn abort(self: Box<Self>) -> bool;
}

/// How scripts run. `run`/`reader`/`sink` errors come from [`script_error`] (or the
/// transport's own).
pub trait Shell: Send + Sync + 'static {
    /// `sh -c <script> sh <args...>`, no stdin; stdout on success.
    fn run(&self, script: &str, args: &[&str]) -> io::Result<Vec<u8>>;
    /// Bytes of absolute `path` from `offset`.
    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn Read + Send>>;
    /// A sink into a new part file `part` ([`PART_SH`] semantics).
    fn sink(&self, part: &str) -> io::Result<Box<dyn Sink>>;
}

/// A child's stdout; stops on `cancel` (checked between reads); kills the child when dropped
/// early. A failed exit becomes `map_err(code, stderr)`.
pub struct ChildRead {
    child: Child,
    out: ChildStdout,
    /// stderr drained on a thread so a chatty child never blocks on a full pipe.
    err: Option<std::thread::JoinHandle<Vec<u8>>>,
    cancel: SharedFlag,
    map_err: fn(Option<i32>, &[u8]) -> io::Error,
    done: bool,
}

impl ChildRead {
    /// `child` must have piped stdout and stderr.
    pub fn new(
        mut child: Child,
        cancel: &SharedFlag,
        map_err: fn(Option<i32>, &[u8]) -> io::Error,
    ) -> io::Result<Self> {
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
        Ok(Self {
            child,
            out,
            err,
            cancel: Arc::clone(cancel),
            map_err,
            done: false,
        })
    }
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
                return Err((self.map_err)(st.code(), &err));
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

/// A child running [`PART_SH`]: writes go to its stdin.
pub struct ChildSink {
    child: Child,
    stdin: Option<ChildStdin>,
    map_err: fn(Option<i32>, &[u8]) -> io::Error,
}

impl ChildSink {
    /// `child` must have piped stdin and stderr.
    pub fn new(mut child: Child, map_err: fn(Option<i32>, &[u8]) -> io::Error) -> Self {
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            map_err,
        }
    }
}

impl Sink for ChildSink {
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.stdin
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?
            .write_all(data)
    }

    fn close(mut self: Box<Self>) -> io::Result<()> {
        drop(self.stdin.take());
        let mut err = Vec::new();
        if let Some(mut e) = self.child.stderr.take() {
            let _ = e.read_to_end(&mut err);
        }
        let st = self.child.wait()?;
        match st.success() {
            true => Ok(()),
            false => Err((self.map_err)(st.code(), &err)),
        }
    }

    fn abort(mut self: Box<Self>) -> bool {
        drop(self.stdin.take());
        let _ = self.child.kill();
        self.child.wait().ok().and_then(|s| s.code()) != Some(PART_TAKEN)
    }
}

/// A boxed shell is a shell (one [`ShellFs`] type for several transports).
impl Shell for Box<dyn Shell> {
    fn run(&self, script: &str, args: &[&str]) -> io::Result<Vec<u8>> {
        (**self).run(script, args)
    }
    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn Read + Send>> {
        (**self).reader(path, offset, cancel)
    }
    fn sink(&self, part: &str) -> io::Result<Box<dyn Sink>> {
        (**self).sink(part)
    }
}

/// The file system behind a [`Shell`].
pub struct ShellFs<S>(pub Arc<S>);

impl<S: Shell> ShellFs<S> {
    pub fn new(sh: S) -> Self {
        Self(Arc::new(sh))
    }
}

/// Streams into a unique part file; `finish` moves it onto the target. Dropped = sink aborted
/// + part removed, but only a part this writer created.
struct PartWriter<S: Shell> {
    sh: Arc<S>,
    sink: Option<Box<dyn Sink>>,
    part: String,
    target: String,
    overwrite: bool,
    cancel: SharedFlag,
}

impl<S: Shell> Write for PartWriter<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        self.sink
            .as_mut()
            .ok_or_else(cancelled)?
            .write(buf)
            .map(|()| buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<S: Shell> PluginWrite for PartWriter<S> {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        let sink = self.sink.take().ok_or_else(cancelled)?;
        if let Err(e) = sink.close() {
            if is_part_taken(&e) {
                self.part.clear();
            }
            return Err(e);
        }
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        let ow = if self.overwrite { "1" } else { "0" };
        self.sh.run(FINISH_SH, &[&self.part, &self.target, ow])?;
        self.part.clear();
        Ok(())
    }
}

impl<S: Shell> Drop for PartWriter<S> {
    fn drop(&mut self) {
        if let Some(sink) = self.sink.take()
            && !sink.abort()
        {
            return;
        }
        if !self.part.is_empty() {
            let _ = self.sh.run(RM_PART_SH, &[&self.part]);
        }
    }
}

impl<S: Shell> PluginFs for ShellFs<S> {
    fn list_links(
        &self,
        dir: &str,
        cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()> {
        let out = self.0.run(&list_script(), &[&abs(dir)?])?;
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
        let (mut e, l) = parse_stat(&self.0.run(STAT_SH, &[arg])?, false)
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
        self.0.reader(&abs(path)?, offset, cancel)
    }
    fn writer(
        &self,
        path: &str,
        overwrite: bool,
        _size_hint: Option<u64>,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn PluginWrite>> {
        let target = abs(path)?;
        if !overwrite {
            match self.stat_link(path) {
                Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                // The shell itself failed (login refused, ...): say so now.
                Err(e) => return Err(e),
            }
        }
        let part = part_name(&target);
        let sink = self.0.sink(&part)?;
        Ok(Box::new(PartWriter {
            sh: Arc::clone(&self.0),
            sink: Some(sink),
            part,
            target,
            overwrite,
            cancel: Arc::clone(cancel),
        }))
    }
    fn mkdir(&self, path: &str) -> io::Result<()> {
        self.0.run(MKDIR_SH, &[&abs(path)?]).map(drop)
    }
    fn remove_file(&self, path: &str) -> io::Result<()> {
        self.0.run(RM_SH, &[&abs(path)?]).map(drop)
    }
    fn remove_dir(&self, path: &str) -> io::Result<()> {
        self.0.run(RMDIR_SH, &[&abs(path)?]).map(drop)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.run(RENAME_SH, &[&abs(from)?, &abs(to)?]).map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;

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
        assert_eq!(parse_stat(b"000 1 0 ..\0", false).len(), 1);
    }

    #[test]
    fn du_results() {
        assert_eq!(du_result("3 10 0\n").unwrap(), (3, 10));
        assert_eq!(
            du_result("3 10 1\n").unwrap(),
            (3, 10),
            "unreadable parts: undercount"
        );
        assert_eq!(
            du_result("0 0 124").unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(
            du_result("0 0 2")
                .unwrap_err()
                .to_string()
                .contains("exit 2")
        );
        assert!(du_result("0 0").is_err(), "no find status");
        assert!(du_result("x").is_err());
    }

    #[test]
    fn utc_texts() {
        assert_eq!(utc_text(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc_text(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(utc_text(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(utc_text(-1), "1969-12-31 23:59:59 UTC");
    }

    #[test]
    fn path_mapping() {
        assert_eq!(abs("").unwrap(), "/");
        assert_eq!(abs("etc/x y").unwrap(), "/etc/x y");
        assert_eq!(abs("/a//b/").unwrap(), "/a/b");
        assert!(abs("a/../../x").is_err());
        assert!(abs("a/b:c").is_err());
        let (a, b) = (part_name("/t/x"), part_name("/t/x"));
        assert!(a != b && a.starts_with("/t/x.cmdr-part."));
    }

    #[test]
    fn error_mapping() {
        let k = |c, s: &str| script_error(c, s.as_bytes()).kind();
        assert_eq!(k(Some(EXISTS), ""), io::ErrorKind::AlreadyExists);
        assert_eq!(k(Some(IS_DIR), ""), io::ErrorKind::IsADirectory);
        assert!(is_part_taken(&script_error(Some(PART_TAKEN), b"")));
        assert!(!is_part_taken(&script_error(Some(1), b"x")));
        assert_eq!(k(Some(1), "cd: can't cd to /nope"), io::ErrorKind::NotFound);
        let nf = [
            "sh: 2: cannot create d/x: Directory nonexistent", // dash
            "sh: can't create d/x: nonexistent directory",     // busybox ash
        ];
        for m in nf {
            assert_eq!(k(Some(2), m), io::ErrorKind::NotFound, "{m}");
        }
        assert_eq!(
            k(Some(1), "sh: can't open x: Permission denied"),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            k(Some(1), "rm: x: Permission denied"),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            k(Some(1), "rmdir: d: Directory not empty"),
            io::ErrorKind::DirectoryNotEmpty
        );
        assert_eq!(k(Some(1), "x: Is a directory"), io::ErrorKind::IsADirectory);
        assert_eq!(
            k(Some(1), "mkdir: x: File exists"),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(k(Some(1), "boom"), io::ErrorKind::Other);
        assert_eq!(k(None, ""), io::ErrorKind::Other);
        assert!(PartTaken.to_string().contains("cmdr-part"));
    }

    /// A shell that records scripts; its sink's part is "taken" when `.1`.
    struct Fake(std::sync::Mutex<Vec<String>>, bool);

    struct FakeSink(bool);

    impl Sink for FakeSink {
        fn write(&mut self, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn close(self: Box<Self>) -> io::Result<()> {
            match self.0 {
                true => Err(script_error(Some(PART_TAKEN), b"")),
                false => Ok(()),
            }
        }
        fn abort(self: Box<Self>) -> bool {
            !self.0
        }
    }

    impl Shell for Fake {
        fn run(&self, script: &str, _: &[&str]) -> io::Result<Vec<u8>> {
            self.0.lock().unwrap().push(script.to_owned());
            Ok(b"000 1 0 x\x00000 2 0 y\x00".to_vec())
        }
        fn reader(&self, _: &str, _: u64, _: &SharedFlag) -> io::Result<Box<dyn Read + Send>> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn sink(&self, _: &str) -> io::Result<Box<dyn Sink>> {
            Ok(Box::new(FakeSink(self.1)))
        }
    }

    #[test]
    fn part_writer_edges() {
        let no: SharedFlag = Arc::new(AtomicBool::new(false));
        let rm = |f: &ShellFs<Fake>| {
            f.0.0
                .lock()
                .unwrap()
                .iter()
                .filter(|s| *s == RM_PART_SH)
                .count()
        };
        // A taken part: finish fails, nothing removed (finish or drop).
        let taken = ShellFs::new(Fake(Default::default(), true));
        let w = taken.writer("x", true, None, &no).unwrap();
        assert!(is_part_taken(&w.finish().unwrap_err()));
        drop(taken.writer("y", true, None, &no).unwrap());
        assert_eq!(rm(&taken), 0);
        // Cancelled between close and the move: the part goes.
        let fs = ShellFs::new(Fake(Default::default(), false));
        let flag = Arc::new(AtomicBool::new(false));
        let shared: SharedFlag = flag.clone();
        let mut w = fs.writer("z", true, None, &shared).unwrap();
        w.write_all(b"a").unwrap();
        flag.store(true, Ordering::Relaxed);
        assert!(w.finish().is_err());
        assert_eq!(rm(&fs), 1);
        // A listing stops on cancel.
        let yes = AtomicBool::new(true);
        assert!(fs.list_links("", &yes, &mut |_, _| {}).is_err());
        let mut n = 0;
        fs.list_links("", &AtomicBool::new(false), &mut |_, _| n += 1)
            .unwrap();
        assert_eq!(n, 2);
        assert!(fs.reader("a", 0, &no).is_err());
    }

    /// The local `sh` as the shell (Linux, Git Bash on Windows; skipped without `sh`).
    struct Local;

    fn sh(script: &str, args: &[&str]) -> Command {
        let mut c = Command::new("sh");
        c.args(["-c", script, "sh"]).args(args);
        c
    }

    impl Shell for Local {
        fn run(&self, script: &str, args: &[&str]) -> io::Result<Vec<u8>> {
            let out = sh(script, args).stdin(Stdio::null()).output()?;
            match out.status.success() {
                true => Ok(out.stdout),
                false => Err(script_error(out.status.code(), &out.stderr)),
            }
        }
        fn reader(
            &self,
            path: &str,
            offset: u64,
            cancel: &SharedFlag,
        ) -> io::Result<Box<dyn Read + Send>> {
            let child = sh(READ_SH, &[path, &(offset + 1).to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            Ok(Box::new(ChildRead::new(child, cancel, script_error)?))
        }
        fn sink(&self, part: &str) -> io::Result<Box<dyn Sink>> {
            let child = sh(PART_SH, &[part])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()?;
            Ok(Box::new(ChildSink::new(child, script_error)))
        }
    }

    /// The whole PluginFs over the local `sh`, in a temp dir (mount root = that dir via
    /// absolute paths: the test uses the dir's path as the mount-relative prefix).
    #[test]
    fn shell_fs_over_local_sh() {
        if Local.run("stat -c %s /dev/null", &[]).is_err() {
            eprintln!("skipped: no sh with stat -c");
            return;
        }
        let d = std::env::temp_dir().join(format!("cmdr-shfs-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // Mount-relative prefix: Git Bash takes /c/..., unix the path itself.
        let s = d.to_str().unwrap().replace('\\', "/");
        let root = match s.as_bytes() {
            [l, b':', b'/', ..] => format!("{}{}", (*l as char).to_ascii_lowercase(), &s[2..]),
            _ => s.trim_start_matches('/').to_owned(),
        };
        let fs = ShellFs::new(Local);
        let no: SharedFlag = Arc::new(AtomicBool::new(false));
        let p = |n: &str| format!("{root}/{n}");
        fs.mkdir(&p("dir")).unwrap();
        let mut w = fs.writer(&p("dir/a b"), false, None, &no).unwrap();
        w.write_all(b"hello").unwrap();
        w.finish().unwrap();
        assert_eq!(
            fs.writer(&p("dir/a b"), false, None, &no)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        let mut got = String::new();
        fs.reader(&p("dir/a b"), 1, &no)
            .unwrap()
            .read_to_string(&mut got)
            .unwrap();
        assert_eq!(got, "ello");
        assert_eq!(fs.stat(&p("dir/a b")).unwrap().size, 5);
        assert!(fs.stat(&p("dir")).unwrap().is_dir);
        assert!(fs.stat("").unwrap().is_dir);
        let mut names = Vec::new();
        let c = AtomicBool::new(false);
        fs.list(&p("dir"), &c, &mut |e| {
            names.push(e.name_str().into_owned())
        })
        .unwrap();
        assert_eq!(names, ["a b"]);
        // dropped writer: no part left; overwrite onto a dir refused
        drop(fs.writer(&p("dir/gone"), false, None, &no).unwrap());
        let w = fs.writer(&p("dir"), true, None, &no).unwrap();
        assert_eq!(w.finish().unwrap_err().kind(), io::ErrorKind::IsADirectory);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let f = d.join("dir/a b");
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
            let mut w = fs.writer(&p("dir/a b"), true, None, &no).unwrap();
            w.write_all(b"hello").unwrap();
            w.finish().unwrap();
            let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640, "mode kept on overwrite");
            // A link to a dir is a dir too: mv would drop the part file inside it.
            std::os::unix::fs::symlink(d.join("dir"), d.join("ln")).unwrap();
            let w = fs.writer(&p("ln"), true, None, &no).unwrap();
            assert_eq!(w.finish().unwrap_err().kind(), io::ErrorKind::IsADirectory);
            std::fs::remove_file(d.join("ln")).unwrap();
        }
        // Appending needs the regular part file.
        let gone = format!("/{}", p("dir/nopart"));
        let e = Local.run(APPEND_B64_SH, &[&gone]).unwrap_err();
        assert!(e.to_string().contains("part file is gone"), "{e}");
        // Folder size and properties over the shell (also through a boxed shell).
        let boxed: Box<dyn Shell> = Box::new(Local);
        let abs_dir = format!("/{}", p("dir"));
        assert_eq!(dir_size(&boxed, &abs_dir).unwrap(), (1, 5));
        assert!(dir_size(&boxed, &format!("/{}", p("dir/a b"))).is_err());
        let rows = properties(&boxed, &format!("/{}", p("dir/a b"))).unwrap();
        let get = |n: &str| rows.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        assert_eq!(get("Type").as_deref(), Some("regular file"), "{rows:?}");
        assert_eq!(get("Size").as_deref(), Some("5 bytes"));
        assert!(get("Modified").is_some_and(|m| m.ends_with(" UTC")));
        assert!(get("Owner").is_some() && get("Mode").is_some());
        let rows = properties(&boxed, &abs_dir).unwrap();
        assert!(
            rows.iter().all(|(k, _)| k != "Size"),
            "no size row for a dir"
        );
        assert!(properties(&boxed, &format!("/{}", p("dir/none"))).is_err());
        fs.rename(&p("dir/a b"), &p("dir/c")).unwrap();
        let mut w = fs.writer(&p("dir/a b"), false, None, &no).unwrap();
        w.write_all(b"2").unwrap();
        w.finish().unwrap();
        assert_eq!(
            fs.rename(&p("dir/c"), &p("dir/a b")).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(fs.remove_dir(&p("dir")).is_err());
        assert!(fs.remove_file(&p("dir")).is_err());
        let mut v = Vec::new();
        assert!(
            fs.reader(&p("dir"), 0, &no)
                .unwrap()
                .read_to_end(&mut v)
                .is_err()
        );
        // a taken part file is never touched
        let mut taken = Local.sink(&format!("/{}", p("dir/c"))).unwrap();
        let _ = taken.write(b"x");
        assert!(is_part_taken(&taken.close().unwrap_err()));
        assert_eq!(std::fs::read(d.join("dir/c")).unwrap(), b"hello");
        let mine = format!("/{}", p("dir/mine"));
        assert!(
            Local.sink(&mine).unwrap().abort(),
            "an aborted sink's part is ours"
        );
        Local.run(RM_PART_SH, &[&mine]).unwrap();
        let mut names = Vec::new();
        fs.list(&p("dir"), &c, &mut |e| {
            names.push(e.name_str().into_owned())
        })
        .unwrap();
        names.sort();
        assert_eq!(names, ["a b", "c"]);
        // cancel
        let yes: SharedFlag = Arc::new(AtomicBool::new(true));
        let mut r = fs.reader(&p("dir/c"), 0, &yes).unwrap();
        assert!(r.read(&mut [0; 4]).is_err());
        let mut w = fs.writer(&p("dir/z"), false, None, &yes).unwrap();
        assert!(w.write(b"x").is_err());
        assert!(w.flush().is_ok());
        drop(w);
        fs.remove_file(&p("dir/a b")).unwrap();
        fs.remove_file(&p("dir/c")).unwrap();
        fs.remove_dir(&p("dir")).unwrap();
        std::fs::remove_dir(&d).unwrap();
    }
}

//! Raw volume bytes over the system `ssh` binary: the API cannot stream volumes. Key auth
//! (`BatchMode`), or with a password: keys first, then the password through an `SSH_ASKPASS`
//! helper that prints `$CMDR_SSH_PASS` (the password lives only in the child's environment,
//! never in argv, logs or errors). Remote commands get only [`crate::path::safe_path`] /
//! `safe_name` text, single-quoted.
use crate::path::sq;
use commander_plugin_abi as abi;
use commander_plugin_abi::auth::Expired;
use commander_plugin_abi::glue::{Cancel, Error, Result};
use commander_plugin_abi::iofs::{self, Flag, SharedFlag};
use commander_plugin_abi::shfs::{self, ChildRead, ChildSink, EXISTS, Sink, script_error};
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use zeroize::Zeroizing;

/// Payload of an SSH login refusal (ssh's own reason): becomes `AUTH_EXPIRED` with a link to
/// the bookmark's SSH settings.
#[derive(Debug)]
pub(crate) struct SshAuth(pub(crate) String);

impl std::fmt::Display for SshAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SshAuth {}

/// What the refused SSH access was for (named in the message).
pub(crate) const FOR_CONTAINERS: &str = "browse container files";
pub(crate) const FOR_VOLUMES: &str = "read/write raw volumes";

/// `AUTH_EXPIRED`: SSH credentials missing or refused; `edit` = the bookmark that fixes it.
pub(crate) fn ssh_expired(reason: &str, purpose: &str, edit: Option<String>) -> Error {
    let x = Expired {
        msg: format!(
            "An SSH user and password for the nodes is needed to {purpose} ({}).",
            reason.trim_end_matches('.')
        ),
        edit,
        ..Expired::default()
    };
    Error::new(abi::AUTH_EXPIRED, x.detail())
}

/// The helper's text: prints `$CMDR_SSH_PASS` (Windows: UTF-8 code page, delayed expansion so
/// `& | < > ^ !` stay literal).
/// With `CMDR_SSH_CT_PROMPT` set (a container login through the node: `<user>@<ip>'s password`,
/// `CMDR_SSH_CT_PROMPT_LEN` its length) a prompt STARTING with exactly that gets
/// `CMDR_SSH_CT_PASS`, any other (the node's) `CMDR_SSH_PASS`. User names are portable
/// ([`crate::logins::valid_user`]) and IPs plain, so the text is safe in cmd.
#[cfg(windows)]
const ASKPASS: (&str, &str) = (
    "askpass.cmd",
    "@echo off\r\nchcp 65001>nul\r\nsetlocal EnableDelayedExpansion\r\nset \"p=%~1\"\r\n\
     if defined CMDR_SSH_CT_PROMPT (\r\n  set \"h=!p:~0,%CMDR_SSH_CT_PROMPT_LEN%!\"\r\n\
     if \"!h!\"==\"!CMDR_SSH_CT_PROMPT!\" (\r\n    echo(!CMDR_SSH_CT_PASS!\r\n    exit /b 0\r\n  )\r\n)\r\n\
     echo(!CMDR_SSH_PASS!\r\n",
);
#[cfg(not(windows))]
const ASKPASS: (&str, &str) = (
    "askpass.sh",
    "#!/bin/sh\nif [ -n \"$CMDR_SSH_CT_PROMPT\" ]; then case \"$1\" in \"$CMDR_SSH_CT_PROMPT\"*) \
     printf '%s\\n' \"$CMDR_SSH_CT_PASS\"; exit 0;; esac; fi\nprintf '%s\\n' \"$CMDR_SSH_PASS\"\n",
);

/// The password prompt ssh shows for `target` (`user@host`).
fn password_prompt(target: &str) -> String {
    format!("{target}'s password")
}

/// The `SSH_ASKPASS` helper in one fixed per-user dir (`<temp>/commander-pve-<user>`, 0700 on
/// unix; refused when it is a link or open to others), (re)written once per process.
fn askpass() -> Option<&'static Path> {
    static HELPER: OnceLock<Option<PathBuf>> = OnceLock::new();
    HELPER
        .get_or_init(|| {
            let user = std::env::var("USERNAME")
                .or_else(|_| std::env::var("USER"))
                .unwrap_or_default();
            let user: String = user
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
                .collect();
            write_helper(&helper_base()?.join(format!("commander-pve-{user}")))
        })
        .as_deref()
}

/// Where the helper dir goes: `%LOCALAPPDATA%` on Windows (always per-user; TEMP may be
/// shared), the temp dir on unix (the dir checks make it safe there).
fn helper_base() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    } else {
        Some(std::env::temp_dir())
    }
}

/// `{note}; {reason}` (`note` = why a configured SSH password wasn't used).
pub(crate) fn noted(note: Option<&str>, reason: &str) -> String {
    match note {
        Some(n) => format!("{n}; {reason}"),
        None => reason.to_owned(),
    }
}

/// [`ASKPASS`] into `dir` (created private); `None` when the dir isn't safely ours.
fn write_helper(dir: &Path) -> Option<PathBuf> {
    let b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    let b = {
        let mut b = b;
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b
    };
    if let Err(e) = b.create(dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return None;
    }
    let m = std::fs::symlink_metadata(dir).ok()?;
    if !m.is_dir() || m.file_type().is_symlink() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // Ours and closed to others: a dir we may write but don't own (or 0777) is refused.
        let probe = tempfile::tempfile_in(dir).ok()?;
        if m.mode() & 0o077 != 0 || probe.metadata().ok()?.uid() != m.uid() {
            return None;
        }
        let p = dir.join(ASKPASS.0);
        if std::fs::symlink_metadata(&p).is_ok_and(|f| f.file_type().is_symlink()) {
            return None;
        }
        std::fs::write(&p, ASKPASS.1).ok()?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).ok()?;
        Some(p)
    }
    #[cfg(not(unix))]
    {
        let p = dir.join(ASKPASS.0);
        // A running ssh may be executing it: an identical helper is fine as it is.
        if std::fs::read(&p).ok().as_deref() != Some(ASKPASS.1.as_bytes()) {
            std::fs::write(&p, ASKPASS.1).ok()?;
        }
        Some(p)
    }
}

/// `ssh -V` of `prog` (no console window).
fn version_text(prog: &Path) -> Option<String> {
    let mut c = Command::new(prog);
    c.arg("-V").stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let out = c.output().ok()?;
    Some(String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout))
}

/// Which ssh to run on Windows, from `ssh -V` of the PATH ssh and of System32's: a Win32-OpenSSH
/// on PATH when it is at least as new as System32's (Windows 10 ships 8.1, too old for password
/// mode); Git / MSYS ssh (no ACL check on key files) or none falls back to System32.
fn use_system_ssh(path: Option<&str>, system: Option<&str>) -> bool {
    let win32 = path.filter(|t| t.contains("OpenSSH_for_Windows_"));
    match (win32, system) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(p), Some(s)) => parse_openssh_version(p) < parse_openssh_version(s),
    }
}

/// The ssh Commander runs and its version (decided once). Unix: `ssh` on PATH.
fn ssh_choice() -> &'static (PathBuf, Option<(u32, u32)>) {
    static C: OnceLock<(PathBuf, Option<(u32, u32)>)> = OnceLock::new();
    C.get_or_init(|| {
        let on_path = PathBuf::from("ssh");
        let path_v = version_text(&on_path);
        let system = std::env::var_os("SystemRoot")
            .map(|r| {
                PathBuf::from(r)
                    .join("System32")
                    .join("OpenSSH")
                    .join("ssh.exe")
            })
            .filter(|p| cfg!(windows) && p.is_file());
        let system_v = system.as_deref().and_then(version_text);
        match system {
            Some(p) if use_system_ssh(path_v.as_deref(), system_v.as_deref()) => {
                (p, system_v.as_deref().and_then(parse_openssh_version))
            }
            _ => (on_path, path_v.as_deref().and_then(parse_openssh_version)),
        }
    })
}

fn ssh_program() -> &'static Path {
    &ssh_choice().0
}

/// Payload of a key file ssh ignored for its permissions: [`SshCtx::error`] decides whether
/// that is the cause (`AUTH`, fix the file) or a side note to a refused login.
#[derive(Debug)]
pub(crate) struct KeyPermissions {
    /// The key file ssh named.
    pub(crate) path: Option<String>,
    /// The refusal (`ssh: <last line>`).
    pub(crate) refused: String,
}

impl std::fmt::Display for KeyPermissions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&key_permissions_msg(self.path.as_deref()))
    }
}

impl std::error::Error for KeyPermissions {}

/// The key file named in ssh's bad-permissions text (up to the line end).
fn key_path(msg: &str) -> Option<String> {
    let quoted = |start: &str, end: char| {
        let at = msg.find(start)? + start.len();
        let p = msg[at..].split(['\r', '\n']).next()?.split(end).next()?;
        Some(p.to_owned()).filter(|p| !p.is_empty())
    };
    quoted("Permissions for '", '\'').or_else(|| quoted("Load key \"", '"'))
}

/// What to do about a key file ssh refused for its permissions.
fn key_permissions_msg(path: Option<&str>) -> String {
    let p = path.unwrap_or("(the key file)");
    format!(
        "SSH key file {p} is readable by other users, so ssh ignores it. Windows: icacls \"{p}\" /inheritance:r /grant:r \"%USERNAME%:F\" (cmd) or icacls \"{p}\" /inheritance:r /grant:r \"${{env:USERNAME}}:F\" (PowerShell); unix: chmod 600 \"{p}\""
    )
}

/// Same key file? (`/` vs `\`, and case on Windows.)
fn same_path(a: &str, b: &str) -> bool {
    let norm = |p: &str| {
        let p = p.replace('\\', "/");
        match cfg!(windows) {
            true => p.to_lowercase(),
            false => p,
        }
    };
    norm(a) == norm(b)
}

/// What a refused / failed SSH login needs to explain itself.
#[derive(Debug, Clone, Default)]
pub(crate) struct SshCtx {
    /// `pve://<bookmark>` whose SSH settings fix a refused login (none for `@test`).
    pub(crate) edit: Option<String>,
    /// Why a configured password isn't used ([`password_note`]).
    pub(crate) note: Option<String>,
    /// The bookmark's key file.
    pub(crate) identity: Option<String>,
    /// A password is configured (used or not).
    pub(crate) password: bool,
    /// A container login (`user@ip`) whose refusal means "set the login again", not the node's.
    pub(crate) ct_target: Option<String>,
}

impl SshCtx {
    /// `AUTH_EXPIRED` (refused, with the Configure link) or `AUTH` (a key file to fix) for an
    /// SSH failure; `None` for any other error.
    pub(crate) fn error(&self, e: &io::Error, purpose: &str) -> Option<Error> {
        let x = e.get_ref()?;
        if let Some(a) = x.downcast_ref::<SshAuth>() {
            if let Some(t) = self.ct_target.as_deref().filter(|t| a.0.contains(t)) {
                let x = Expired {
                    msg: format!(
                        "The container login {t} was refused ({}): set it again with SSH login... on the container.",
                        a.0.trim_end_matches('.')
                    ),
                    ..Expired::default()
                };
                return Some(Error::new(abi::AUTH_EXPIRED, x.detail()));
            }
            let reason = noted(self.note.as_deref(), &a.0);
            return Some(ssh_expired(&reason, purpose, self.edit.clone()));
        }
        let k = x.downcast_ref::<KeyPermissions>()?;
        // The bookmark's own key, or no password that could have got in: the key is the
        // cause. Else an unrelated default key was skipped: the login itself was refused.
        let ours = match (&self.identity, &k.path) {
            (Some(i), Some(p)) => same_path(i, p),
            _ => false,
        };
        if ours || !self.password {
            return Some(Error::new(abi::AUTH, format!("pve: {k}")));
        }
        let reason = format!("{} (also: {k})", k.refused.trim_end_matches('.'));
        let reason = noted(self.note.as_deref(), &reason);
        Some(ssh_expired(&reason, purpose, self.edit.clone()))
    }
}

/// A `ProxyCommand` line of `args`: unix = single-quoted for the shell ssh runs it with;
/// Windows = double-quoted where needed (OpenSSH starts it without a shell). `%h:%p` stays for
/// ssh to fill in.
fn proxy_command(args: &[OsString]) -> String {
    let quote = |a: &OsString| {
        // ssh expands %-tokens in the whole line: a literal % (a key path) must be %%.
        let a = match a.to_string_lossy() {
            a if a == "%h:%p" => a,
            a => a.replace('%', "%%").into(),
        };
        if cfg!(windows) {
            match a.contains([' ', '"', '\t']) || a.is_empty() {
                true => format!("\"{}\"", a.replace('"', "\\\"")),
                false => a.into_owned(),
            }
        } else {
            match a
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-=:,%@+".contains(&b))
            {
                true => a.into_owned(),
                false => shq(&a),
            }
        }
    };
    args.iter().map(quote).collect::<Vec<_>>().join(" ")
}

/// `OpenSSH_9.5p1, ...` / `OpenSSH_for_Windows_9.5p1, ...` -> (9, 5).
fn parse_openssh_version(v: &str) -> Option<(u32, u32)> {
    let at = v.find("OpenSSH_")? + "OpenSSH_".len();
    let rest = v[at..].trim_start_matches("for_Windows_");
    let num: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let (a, b) = num.split_once('.')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// The system ssh's version (`ssh -V`, once).
fn openssh_version() -> Option<(u32, u32)> {
    ssh_choice().1
}

/// Can ssh take the password from the helper without ever prompting? Needs the helper and
/// `SSH_ASKPASS_REQUIRE` (OpenSSH 8.4+); else the reason, and keys only (`BatchMode`).
fn password_mode(helper: bool, version: Option<(u32, u32)>) -> std::result::Result<(), String> {
    match version {
        _ if !helper => {
            Err("SSH password login needs its askpass helper (temp dir not usable)".into())
        }
        Some(v) if v >= (8, 4) => Ok(()),
        Some((a, b)) => Err(format!(
            "SSH password login needs OpenSSH 8.4+ (found {a}.{b})"
        )),
        None => Err("SSH password login needs OpenSSH 8.4+ (found none)".into()),
    }
}

/// Why a configured SSH password can't be used here (`None` = it can).
pub(crate) fn password_note() -> Option<String> {
    password_mode(askpass().is_some(), openssh_version()).err()
}

/// `'...'` for a POSIX shell, any text.
pub(crate) fn shq(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The host's cancel callback as an iofs flag.
struct FnFlag(Mutex<Cancel>);

impl Flag for FnFlag {
    fn load(&self, _: Ordering) -> bool {
        (self.0.lock().unwrap_or_else(PoisonError::into_inner))()
    }
}

/// `cancel` (none = never) as a shareable flag.
pub(crate) fn flag(cancel: Option<Cancel>) -> SharedFlag {
    Arc::new(FnFlag(Mutex::new(
        cancel.unwrap_or_else(|| Box::new(|| false)),
    )))
}

/// stderr without ssh's own `Warning:` lines (new host key added, ...).
fn ssh_stderr(stderr: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|l| !l.trim_start().starts_with("Warning:"))
        .collect();
    lines.join("\n").trim().to_owned()
}

/// Its last non-empty line (ssh's reason comes last).
fn last_line(msg: &str) -> &str {
    msg.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
}

/// How ssh itself failed (exit 255).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SshFail {
    /// No key / password accepted.
    Refused,
    /// The server gave up after too many offered keys (usually an agent full of keys).
    AgentKeys,
    /// ssh ignored the key file: readable by others (Windows OpenSSH checks the ACL).
    KeyPermissions,
    HostKey,
    Other,
}

impl SshFail {
    fn of(msg: &str) -> Self {
        let low = msg.to_ascii_lowercase();
        if low.contains("unprotected private key file")
            || low.contains("are too open")
            || low.contains("bad permissions")
        {
            SshFail::KeyPermissions
        } else if low.contains("too many authentication") {
            SshFail::AgentKeys
        } else if low.contains("permission denied") {
            SshFail::Refused
        } else if low.contains("host key") {
            SshFail::HostKey
        } else {
            SshFail::Other
        }
    }

    /// Credentials missing / refused (the user should fix the bookmark's SSH settings).
    fn credentials(self) -> bool {
        matches!(self, SshFail::Refused | SshFail::AgentKeys)
    }

    /// The refusal reason for the message.
    fn reason(self, last: &str) -> String {
        match self {
            SshFail::AgentKeys => {
                format!("too many authentication failures (agent keys): {last}")
            }
            _ => last.to_owned(),
        }
    }

    fn kind(self) -> (io::ErrorKind, &'static str) {
        match self {
            SshFail::HostKey => (io::ErrorKind::PermissionDenied, "SSH host key check failed"),
            SshFail::KeyPermissions => (io::ErrorKind::PermissionDenied, "SSH key file refused"),
            SshFail::Refused | SshFail::AgentKeys => {
                (io::ErrorKind::PermissionDenied, "SSH login refused")
            }
            SshFail::Other => (io::ErrorKind::Other, "ssh to the node failed"),
        }
    }
}

/// A command over ssh failed: ssh itself (255) or the remote command.
pub(crate) fn ssh_io_error(code: Option<i32>, stderr: &[u8]) -> io::Error {
    let msg = ssh_stderr(&String::from_utf8_lossy(stderr));
    let last = last_line(&msg);
    match code {
        Some(255) => match SshFail::of(&msg) {
            SshFail::KeyPermissions => io::Error::new(
                io::ErrorKind::PermissionDenied,
                KeyPermissions {
                    path: key_path(&msg),
                    refused: format!("ssh: {last}"),
                },
            ),
            f if f.credentials() => io::Error::new(
                io::ErrorKind::PermissionDenied,
                SshAuth(format!("ssh: {}", f.reason(last))),
            ),
            f => {
                let (kind, why) = f.kind();
                io::Error::new(kind, format!("{why}: {last}"))
            }
        },
        _ => script_error(code, msg.as_bytes()),
    }
}

#[derive(Clone)]
pub struct Ssh {
    /// Program + args; the remote command is appended as one argument.
    argv: Vec<OsString>,
    /// `ssh_user@host` for errors.
    who: String,
    /// Password for the askpass helper (child env only).
    pass: Option<Arc<Zeroizing<String>>>,
    /// A container login through the node: its `user@ip` and password (askpass picks it for a
    /// prompt naming that target).
    ct: Option<(String, Arc<Zeroizing<String>>)>,
    /// How refusals explain themselves.
    ctx: SshCtx,
}

impl Ssh {
    /// `identity` = private key file for `-i` (with `IdentitiesOnly`: the user's default,
    /// maybe passphrase-protected, keys can't be used under `BatchMode`). `pass` = password
    /// login after the keys (no `BatchMode` then: ssh asks the askpass helper).
    pub fn new(
        user: &str,
        host: &str,
        identity: Option<&Path>,
        pass: Option<Zeroizing<String>>,
    ) -> Self {
        let who = format!("{user}@{host}");
        // Password login only when ssh can never prompt on a console (else keys only).
        let password = pass.is_some();
        let (pass, note) = match pass {
            Some(p) => match password_note() {
                None => (Some(p), None),
                note => (None, note),
            },
            None => (None, None),
        };
        let auth: &[&str] = match pass {
            None => &["-o", "BatchMode=yes"],
            Some(_) => &[
                "-o",
                "NumberOfPasswordPrompts=1",
                "-o",
                "PreferredAuthentications=publickey,password",
            ],
        };
        let mut argv: Vec<OsString> = vec![ssh_program().into()];
        argv.extend(
            auth.iter()
                .chain(&[
                    "-o",
                    "StrictHostKeyChecking=accept-new",
                    "-o",
                    "ConnectTimeout=15",
                    // ponytail: port fixed at 22; a bookmark field when someone needs another.
                    "-p",
                    "22",
                ])
                .map(OsString::from),
        );
        if let Some(key) = identity {
            // ssh expands %-tokens in IdentityFile: a literal % is %%.
            let key = key.to_string_lossy().replace('%', "%%");
            argv.extend([
                "-i".into(),
                key.into(),
                "-o".into(),
                "IdentitiesOnly=yes".into(),
            ]);
        }
        argv.extend([OsString::from(&who), "--".into()]);
        Self {
            argv,
            who,
            pass: pass.map(Arc::new),
            ct: None,
            ctx: SshCtx {
                edit: None,
                note,
                identity: identity.map(|p| p.to_string_lossy().into_owned()),
                password,
                ct_target: None,
            },
        }
    }

    /// Can we log in? (`true` on the host.) Err = ssh's reason (the key-file fix for an
    /// ignored key), plus why a configured password wasn't used.
    pub fn check_login(&self) -> std::result::Result<(), String> {
        let out = self
            .command("true")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| self.spawn_error(e).msg)?;
        if out.status.success() {
            return Ok(());
        }
        let msg = ssh_stderr(&String::from_utf8_lossy(&out.stderr));
        let reason = match (SshFail::of(&msg), last_line(&msg)) {
            (SshFail::KeyPermissions, _) => key_permissions_msg(key_path(&msg).as_deref()),
            (_, "") => format!("exit code {:?}", out.status.code()),
            (_, last) => last.to_owned(),
        };
        Err(noted(self.ctx.note.as_deref(), &reason))
    }

    /// The bookmark a refused login points at.
    pub fn with_edit(mut self, edit: Option<String>) -> Self {
        self.ctx.edit = edit;
        self
    }

    /// A refused login as `AUTH_EXPIRED` (a key file to fix: `AUTH`) for `purpose`, else the
    /// plain error.
    pub(crate) fn expired_or(&self, e: io::Error, purpose: &str) -> Error {
        self.ctx
            .error(&e, purpose)
            .unwrap_or_else(|| Error::new(iofs::status(&e), format!("pve: ssh {}: {e}", self.who)))
    }

    /// Runs the "remote" command with the local `sh -c` (tests).
    #[cfg(test)]
    pub fn local() -> Self {
        Self::script(&["sh", "-c"])
    }

    /// `argv` + the remote command as the last argument (tests).
    #[cfg(test)]
    pub fn script(argv: &[&str]) -> Self {
        Self {
            argv: argv.iter().map(OsString::from).collect(),
            who: "test@local".into(),
            pass: None,
            ct: None,
            ctx: SshCtx::default(),
        }
    }

    /// With the password env of [`Ssh::new`] (tests).
    #[cfg(test)]
    pub fn with_pass(mut self, pass: &str) -> Self {
        self.pass = Some(Arc::new(Zeroizing::new(pass.into())));
        self
    }

    /// The local `sh` with a fake `pct` (`pct exec <id> -- cmd...` runs `cmd...`): tests.
    #[cfg(test)]
    pub fn local_pct() -> Self {
        Self::script(&["sh", "-c", r#"pct() { shift 3; "$@"; }; eval "$1""#, "sh"])
    }

    /// `ssh_user@host`.
    #[cfg(test)]
    pub fn who(&self) -> &str {
        &self.who
    }

    pub(crate) fn command(&self, remote: &str) -> Command {
        let mut c = Command::new(&self.argv[0]);
        c.args(&self.argv[1..])
            .arg(remote)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            c.creation_flags(CREATE_NO_WINDOW);
        }
        if let (true, Some(helper)) = (self.pass.is_some() || self.ct.is_some(), askpass()) {
            c.env("SSH_ASKPASS", helper)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", "x");
            if let Some(pass) = &self.pass {
                c.env("CMDR_SSH_PASS", pass.as_str());
            }
            if let Some((target, pass)) = &self.ct {
                let prompt = password_prompt(target);
                c.env("CMDR_SSH_CT_PROMPT_LEN", prompt.chars().count().to_string())
                    .env("CMDR_SSH_CT_PROMPT", prompt)
                    .env("CMDR_SSH_CT_PASS", pass.as_str());
            }
        }
        c
    }

    /// SSH to a container's own sshd as `user@ip`, reached through this (node) ssh as a
    /// `ProxyCommand` (`ssh <node opts> -W %h:%p <node>`): the node keeps its key / password,
    /// the container gets `pass` (askpass answers per prompt). Needs password mode (OpenSSH
    /// 8.4+ and the helper).
    pub fn via_jump(
        &self,
        user: &str,
        ip: &str,
        pass: Zeroizing<String>,
    ) -> std::result::Result<Ssh, String> {
        if let Some(n) = password_note() {
            return Err(format!("container SSH login: {n}"));
        }
        let target = format!("{user}@{ip}");
        let n = self.argv.len().saturating_sub(2);
        let mut proxy: Vec<OsString> = self.argv[..n].to_vec();
        proxy.extend(["-W".into(), "%h:%p".into(), OsString::from(&self.who)]);
        let mut argv: Vec<OsString> = vec![ssh_program().into()];
        argv.extend(
            [
                "-o",
                "NumberOfPasswordPrompts=1",
                "-o",
                "PreferredAuthentications=publickey,password",
                "-o",
                "StrictHostKeyChecking=accept-new",
                "-o",
                "ConnectTimeout=15",
                "-o",
            ]
            .map(OsString::from),
        );
        argv.push(format!("ProxyCommand={}", proxy_command(&proxy)).into());
        argv.extend([OsString::from(&target), "--".into()]);
        Ok(Ssh {
            argv,
            who: target.clone(),
            pass: self.pass.clone(),
            ct: Some((target.clone(), Arc::new(pass))),
            ctx: SshCtx {
                ct_target: Some(target),
                ..self.ctx.clone()
            },
        })
    }

    pub(crate) fn spawn_error(&self, e: io::Error) -> Error {
        match e.kind() {
            io::ErrorKind::NotFound => Error::new(
                abi::IO,
                format!(
                    "pve: no ssh client found: raw data access needs OpenSSH (ssh on PATH) and SSH key auth to {}",
                    self.who
                ),
            ),
            _ => Error::new(abi::IO, format!("pve: ssh {}: {e}", self.who)),
        }
    }

    fn spawn(&self, remote: &str, stdin: Stdio) -> Result<Child> {
        self.command(remote)
            .stdin(stdin)
            .spawn()
            .map_err(|e| self.spawn_error(e))
    }

    /// A failed remote command (exit `code`, its stderr) as a plugin error.
    fn error(&self, code: Option<i32>, stderr: &str) -> Error {
        let msg = ssh_stderr(stderr);
        let msg = msg.as_str();
        let low = msg.to_ascii_lowercase();
        let who = &self.who;
        let status = match code {
            Some(EXISTS) => return Error::new(abi::EXISTS, "pve: the target already exists"),
            Some(255) => {
                let f = SshFail::of(msg);
                let last = last_line(msg);
                if f == SshFail::KeyPermissions || f.credentials() {
                    let e = ssh_io_error(code, msg.as_bytes());
                    if let Some(x) = self.ctx.error(&e, FOR_VOLUMES) {
                        return x;
                    }
                }
                let (kind, why) = f.kind();
                let status = match kind {
                    io::ErrorKind::PermissionDenied => abi::AUTH,
                    _ => abi::IO,
                };
                return Error::new(status, format!("pve: {why} ({who}): {last}"));
            }
            // dash (Debian / Proxmox `sh`) says "Directory nonexistent" for a missing parent.
            _ if low.contains("no such file")
                || low.contains("directory nonexistent")
                || low.contains("nonexistent directory") =>
            {
                abi::NOT_FOUND
            }
            _ if low.contains("permission denied") || low.contains("read-only") => abi::DENIED,
            _ => abi::IO,
        };
        let detail = match (msg.is_empty(), code) {
            (false, _) => msg.to_owned(),
            (true, Some(c)) => format!("exit code {c}"),
            (true, None) => "killed".to_owned(),
        };
        Error::new(status, format!("pve: ssh {who}: {detail}"))
    }

    /// A stream / sink failure as a plugin error.
    fn io_err(&self, e: io::Error) -> Error {
        self.expired_or(e, FOR_VOLUMES)
    }

    /// Run a remote command to its end.
    pub fn run(&self, remote: &str) -> Result<()> {
        let out = self
            .command(remote)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| self.spawn_error(e))?;
        match out.status.success() {
            true => Ok(()),
            false => Err(self.error(out.status.code(), &String::from_utf8_lossy(&out.stderr))),
        }
    }

    /// `path` from byte `offset` (`dd`), streamed. The first chunk is read here, so a refused
    /// login or a missing file fails the open with its own status.
    pub fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> Result<Box<dyn Read + Send>> {
        // A stopped guest's LVM / LVM-thin volume is inactive (no /dev node): activate it for
        // the read and deactivate it again after (a running guest's volume is always active,
        // so only stopped guests' volumes are touched). lvchange's own error is passed on.
        // ponytail: a cancelled read (ssh killed) leaves it active; Proxmox doesn't mind. On
        // shared LVM another node may have it active too (read-only use: no harm).
        let cmd = format!(
            "p={}; a=0; if [ ! -e \"$p\" ] && command -v lvchange >/dev/null 2>&1; then \
             if e=$(lvchange -ay -K \"$p\" 2>&1); then a=1; else echo \"$e\" >&2; fi; fi; \
             dd if=\"$p\" bs=1M iflag=skip_bytes skip={offset} status=none; r=$?; \
             if [ $a = 1 ]; then lvchange -an \"$p\" >/dev/null 2>&1; fi; exit $r",
            sq(path)
        );
        let child = self.spawn(&cmd, Stdio::null())?;
        let read = ChildRead::new(child, cancel, ssh_io_error).map_err(|e| self.io_err(e))?;
        let mut r = BufReader::with_capacity(1 << 20, read);
        r.fill_buf().map_err(|e| self.io_err(e))?;
        Ok(Box::new(r))
    }

    /// Stream a new file into `dir` as `part` (shfs `PART_SH`: never an existing file);
    /// finish moves it to `name`.
    pub fn writer(&self, dir: &str, part: &str, name: &str, overwrite: bool) -> Result<SshWriter> {
        let cmd = format!(
            "cd {} && sh -c {} sh {}",
            sq(dir),
            shq(shfs::PART_SH),
            sq(part)
        );
        let child = self.spawn(&cmd, Stdio::piped())?;
        Ok(SshWriter {
            ssh: self.clone(),
            sink: Some(Box::new(ChildSink::new(child, ssh_io_error))),
            dir: dir.into(),
            part: part.into(),
            name: name.into(),
            overwrite,
        })
    }

    /// `from` -> `to` inside `dir`; without `overwrite` an existing `to` is EXISTS.
    // ponytail: test-then-mv, not atomic; a file created in between is replaced.
    pub fn mv(&self, dir: &str, from: &str, to: &str, overwrite: bool) -> Result<()> {
        let (d, f, t) = (sq(dir), sq(from), sq(to));
        self.run(&match overwrite {
            true => format!("cd {d} && mv -f -- {f} {t}"),
            false => format!("cd {d} && if [ -e {t} ]; then exit {EXISTS}; fi && mv -- {f} {t}"),
        })
    }
}

/// An upload over SSH; dropped without `finish` = killed and the part file removed.
pub struct SshWriter {
    ssh: Ssh,
    sink: Option<Box<dyn Sink>>,
    dir: String,
    part: String,
    name: String,
    overwrite: bool,
}

impl SshWriter {
    /// Close stdin and wait for `cat`; a failure (not a clash with an existing part file,
    /// which is not ours) removes the part file.
    fn end(&mut self) -> Result<()> {
        let sink = self
            .sink
            .take()
            .ok_or_else(|| Error::new(abi::IO, "pve: the upload already failed"))?;
        sink.close().map_err(|e| {
            if !shfs::is_part_taken(&e) {
                let _ = self.ssh.run(&rm(&self.dir, &self.part));
            }
            self.ssh.io_err(e)
        })
    }

    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        let r = match self.sink.as_mut() {
            Some(s) => s.write(data),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        };
        r.map_err(|e| match self.end() {
            Err(x) => x,
            Ok(()) => self.ssh.io_err(e),
        })
    }

    pub fn finish(mut self) -> Result<()> {
        self.end()?;
        let r = self
            .ssh
            .mv(&self.dir, &self.part, &self.name, self.overwrite);
        if r.is_err() {
            let _ = self.ssh.run(&rm(&self.dir, &self.part));
        }
        r
    }
}

fn rm(dir: &str, part: &str) -> String {
    format!("cd {} && rm -f -- {}", sq(dir), sq(part))
}

impl Drop for SshWriter {
    fn drop(&mut self) {
        if let Some(s) = self.sink.take()
            && s.abort()
        {
            let _ = self.ssh.run(&rm(&self.dir, &self.part));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sh` + GNU `dd` (skip_bytes): Linux, Git Bash on Windows; not BSD dd (macOS).
    fn local() -> Option<Ssh> {
        let s = Ssh::local();
        s.run("dd if=/dev/null iflag=skip_bytes skip=0 status=none")
            .ok()
            .map(|_| s)
    }

    fn tmp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    /// `sh`-side path of a local dir (Git Bash takes `C:/x`).
    fn sh_path(p: &std::path::Path) -> String {
        p.to_str().unwrap().replace('\\', "/")
    }

    #[test]
    fn error_mapping() {
        let k = Ssh::new("root", "pve", Some(Path::new("/k/id")), None);
        let k: Vec<&str> = k.argv.iter().map(|a| a.to_str().unwrap()).collect();
        assert!(k.ends_with(&["-i", "/k/id", "-o", "IdentitiesOnly=yes", "root@pve", "--"]));
        assert!(k.contains(&"ConnectTimeout=15"));
        let s = Ssh::new("root", "pve", None, None);
        assert!(
            s.argv
                .ends_with(&["22".into(), "root@pve".into(), "--".into()])
        );
        assert!(s.argv.contains(&"BatchMode=yes".into()));
        assert!(s.argv.contains(&"ConnectTimeout=15".into()));
        // ssh's "Warning:" lines are skipped; its reason is the last line.
        let e = s.error(
            Some(255),
            "Warning: Permanently added 'pve' (ED25519) to the list of known hosts.\r\nroot@pve: Permission denied (publickey,password).\r\n",
        );
        // A refused login: AUTH_EXPIRED, with the bookmark to edit when there is one.
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        let x = Expired::parse(&e.msg);
        assert_eq!(
            x.msg,
            "An SSH user and password for the nodes is needed to read/write raw volumes (ssh: root@pve: Permission denied (publickey,password))."
        );
        assert_eq!(x.edit, None);
        let lab = s.clone().with_edit(Some("pve://lab".into()));
        let e = lab.error(Some(255), "u@h: Permission denied (publickey).");
        assert_eq!(Expired::parse(&e.msg).edit.as_deref(), Some("pve://lab"));
        let io = io::Error::new(io::ErrorKind::PermissionDenied, SshAuth("ssh: r".into()));
        let e = lab.expired_or(io, FOR_CONTAINERS);
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        assert!(
            Expired::parse(&e.msg)
                .msg
                .contains("browse container files (ssh: r)")
        );
        let e = lab.expired_or(io::ErrorKind::NotFound.into(), FOR_CONTAINERS);
        assert_eq!(e.status, abi::NOT_FOUND);
        // Too many keys offered (agent): also a credentials problem, said as such.
        let e = s.error(
            Some(255),
            "Received disconnect from 1.2.3.4 port 22:2: Too many authentication failures",
        );
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        assert!(
            Expired::parse(&e.msg)
                .msg
                .contains("too many authentication failures (agent keys)"),
            "{}",
            e.msg
        );
        // A configured password that can't be used is named with the refusal.
        let mut noted = s.clone();
        noted.ctx.note = Some("SSH password login needs OpenSSH 8.4+ (found 7.4)".into());
        let e = noted.error(Some(255), "u@h: Permission denied (publickey).");
        assert!(
            Expired::parse(&e.msg)
                .msg
                .contains("(SSH password login needs OpenSSH 8.4+ (found 7.4); ssh: u@h"),
            "{}",
            e.msg
        );
        assert_eq!(
            s.error(Some(255), "Host key verification failed.").status,
            abi::AUTH
        );
        let e = s.error(
            Some(255),
            "ssh: connect to host pve port 22: No route to host",
        );
        assert_eq!(e.status, abi::IO, "a network failure is no auth problem");
        assert!(e.msg.contains("ssh to the node failed") && e.msg.ends_with("No route to host"));
        assert_eq!(s.error(Some(17), "").status, abi::EXISTS);
        assert_eq!(
            s.error(Some(1), "dd: x: No such file or directory").status,
            abi::NOT_FOUND
        );
        assert_eq!(
            s.error(Some(2), "sh: 2: cannot create d/x: Directory nonexistent")
                .status,
            abi::NOT_FOUND,
            "dash's wording"
        );
        // The io form (streams, guests).
        let k = |c, e: &str| ssh_io_error(c, e.as_bytes());
        let e = k(
            Some(255),
            "Warning: x\nroot@n: Permission denied (publickey).\n\n",
        );
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            e.to_string().ends_with("Permission denied (publickey)."),
            "{e}"
        );
        let e = k(
            Some(255),
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed.",
        );
        assert!(e.kind() == io::ErrorKind::PermissionDenied && e.to_string().contains("host key"));
        assert_eq!(
            k(Some(255), "Connection timed out").kind(),
            io::ErrorKind::Other
        );
        assert_eq!(k(Some(17), "").kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            k(Some(1), "Warning: a\nx: No such file").kind(),
            io::ErrorKind::NotFound
        );
        assert!(!flag(None).load(Ordering::Relaxed));
        assert!(flag(Some(Box::new(|| true))).load(Ordering::Relaxed));
        assert_eq!(shq("a'b c"), r"'a'\''b c'");
        assert_eq!(s.error(Some(1), "x: File exists").status, abi::IO);
        assert_eq!(
            s.error(Some(1), "mv: Permission denied").status,
            abi::DENIED
        );
        assert_eq!(s.error(Some(3), "").msg, "pve: ssh root@pve: exit code 3");
        assert_eq!(s.error(None, "").msg, "pve: ssh root@pve: killed");
        let none = Ssh::script(&["cmdr-no-such-ssh-binary"]);
        let e = none.run("true").unwrap_err();
        assert!(
            e.msg.contains("no ssh client found") && e.msg.contains("test@local"),
            "{}",
            e.msg
        );
    }

    /// Windows OpenSSH ignores a key file others can read: AUTH with the fix, not
    /// AUTH_EXPIRED (editing the bookmark won't help).
    #[test]
    fn key_file_permissions() {
        let stderr = "Bad permissions. Try removing permissions for user: NT AUTHORITY\\\\Authenticated Users (S-1-5-11) on file D:/VMs/demo/id_ed25519.\r\n\
            @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n\
            @         WARNING: UNPROTECTED PRIVATE KEY FILE!          @\r\n\
            @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\r\n\
            Permissions for 'D:/VMs/demo/id_ed25519' are too open.\r\n\
            It is required that your private key files are NOT accessible by others.\r\n\
            This private key will be ignored.\r\n\
            Load key \"D:/VMs/demo/id_ed25519\": bad permissions\r\n\
            root@pve: Permission denied (publickey,password).\r\n";
        let p = "D:/VMs/demo/id_ed25519";
        let want = format!(
            "SSH key file {p} is readable by other users, so ssh ignores it. Windows: icacls \"{p}\" /inheritance:r /grant:r \"%USERNAME%:F\" (cmd) or icacls \"{p}\" /inheritance:r /grant:r \"${{env:USERNAME}}:F\" (PowerShell); unix: chmod 600 \"{p}\""
        );
        // No password configured: the ignored key is the cause, AUTH (fix the file).
        let s = Ssh::new("root", "pve", None, None).with_edit(Some("pve://lab".into()));
        let e = s.error(Some(255), stderr);
        assert_eq!(
            (e.status, e.msg.clone()),
            (abi::AUTH, format!("pve: {want}"))
        );
        let io = ssh_io_error(Some(255), stderr.as_bytes());
        assert_eq!(io.to_string(), want);
        let e = s.expired_or(io, FOR_CONTAINERS);
        assert_eq!(e.status, abi::AUTH);
        let ctx = SshCtx {
            edit: Some("pve://lab".into()),
            ..SshCtx::default()
        };
        let e = crate::top::guest_error(ssh_io_error(Some(255), stderr.as_bytes()), &ctx);
        assert_eq!(e.status, abi::AUTH);
        // A password configured, and the ignored key is some default key, not the bookmark's:
        // the password was refused (AUTH_EXPIRED + Configure), the key named on the side.
        let pw = SshCtx {
            password: true,
            ..ctx.clone()
        };
        let e = pw
            .error(&ssh_io_error(Some(255), stderr.as_bytes()), FOR_CONTAINERS)
            .unwrap();
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        let x = Expired::parse(&e.msg);
        assert_eq!(x.edit.as_deref(), Some("pve://lab"));
        assert!(
            x.msg.contains("(ssh: root@pve: Permission denied (publickey,password) (also: SSH key file D:/VMs/demo/id_ed25519 is readable"),
            "{}",
            x.msg
        );
        // ... unless that key is the bookmark's own key file (any slash, any case on Windows).
        let own = SshCtx {
            identity: Some(
                if cfg!(windows) {
                    r"d:\VMs\demo\ID_ED25519"
                } else {
                    p
                }
                .into(),
            ),
            ..pw.clone()
        };
        let e = own
            .error(&ssh_io_error(Some(255), stderr.as_bytes()), FOR_VOLUMES)
            .unwrap();
        assert_eq!(e.status, abi::AUTH);
        // The path ends at the line end; "Load key" alone works; else a placeholder.
        assert_eq!(
            key_path("Permissions for 'a b\r\nc' are too open"),
            Some("a b".into())
        );
        assert_eq!(
            key_path("Load key \"/k\": bad permissions"),
            Some("/k".into())
        );
        assert_eq!(key_path("bad permissions"), None);
        assert!(key_permissions_msg(None).contains("(the key file)"));
        assert!(
            SshCtx::default()
                .error(&io::ErrorKind::NotFound.into(), FOR_VOLUMES)
                .is_none()
        );
        // The ssh Commander runs (System32's or a newer Win32-OpenSSH on PATH on Windows).
        let prog = ssh_program();
        assert_eq!(Ssh::new("u", "h", None, None).argv[0], prog.as_os_str());
    }

    /// Windows: a Win32-OpenSSH on PATH wins when not older than System32's; Git / MSYS ssh
    /// (ACL-blind) or none uses System32.
    #[test]
    fn ssh_program_choice() {
        let sys = Some("OpenSSH_for_Windows_8.1p1, LibreSSL 3.0.2");
        let new = Some("OpenSSH_for_Windows_9.8p1 Win32-OpenSSH-GitHub, LibreSSL 3.9.2");
        let old = Some("OpenSSH_for_Windows_7.7p1, LibreSSL 2.6.5");
        let git = Some("OpenSSH_9.9p1, OpenSSL 3.2.3 3 Sep 2024");
        assert!(!use_system_ssh(new, sys), "newer Win32-OpenSSH on PATH");
        assert!(!use_system_ssh(sys, sys), "the same one");
        assert!(use_system_ssh(old, sys), "older on PATH");
        assert!(use_system_ssh(git, sys), "Git's ssh skips the ACL check");
        assert!(use_system_ssh(None, sys), "no ssh on PATH");
        assert!(!use_system_ssh(git, None), "no System32 ssh: PATH");
        assert!(!use_system_ssh(None, None));
    }

    /// Password mode only with the helper and OpenSSH 8.4+ (`SSH_ASKPASS_REQUIRE`): else keys
    /// only, with the reason.
    #[test]
    fn password_mode_needs_openssh_8_4() {
        assert_eq!(
            parse_openssh_version("OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2"),
            Some((9, 5))
        );
        assert_eq!(
            parse_openssh_version("OpenSSH_8.4p1 Debian-5, OpenSSL 1.1.1"),
            Some((8, 4))
        );
        assert_eq!(parse_openssh_version("OpenSSH_10.0p2"), Some((10, 0)));
        assert_eq!(parse_openssh_version("Sun_SSH_1.1"), None);
        assert_eq!(parse_openssh_version("OpenSSH_x"), None);
        assert_eq!(password_mode(true, Some((8, 4))), Ok(()));
        assert_eq!(password_mode(true, Some((9, 5))), Ok(()));
        assert_eq!(
            password_mode(true, Some((8, 3))),
            Err("SSH password login needs OpenSSH 8.4+ (found 8.3)".into())
        );
        assert_eq!(
            password_mode(true, None),
            Err("SSH password login needs OpenSSH 8.4+ (found none)".into())
        );
        assert!(
            password_mode(false, Some((9, 5)))
                .unwrap_err()
                .contains("askpass helper")
        );
    }

    /// The helper dir must be a real dir we own; a file in its place is refused.
    #[test]
    fn helper_dir_checks() {
        assert_eq!(noted(None, "r"), "r");
        assert_eq!(noted(Some("n"), "r"), "n; r");
        let base = helper_base().unwrap();
        if cfg!(windows) {
            assert_eq!(
                Some(base.into_os_string()),
                std::env::var_os("LOCALAPPDATA")
            );
        }
        let d = tempfile::tempdir().unwrap();
        let not_dir = d.path().join("file");
        std::fs::write(&not_dir, "x").unwrap();
        assert!(write_helper(&not_dir).is_none());
        let ok = d.path().join("helper");
        let p = write_helper(&ok).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), ASKPASS.1.as_bytes());
        assert_eq!(write_helper(&ok), Some(p), "an existing helper is reused");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open = d.path().join("open");
            std::fs::create_dir(&open).unwrap();
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(write_helper(&open).is_none(), "open to others");
            let link = d.path().join("link");
            std::os::unix::fs::symlink(&ok, &link).unwrap();
            assert!(write_helper(&link).is_none(), "a link");
        }
    }

    /// A password: no BatchMode, keys then one password prompt; the password only in the
    /// child's env, handed out by the askpass helper (Windows: `& | < > ^ !` intact).
    #[test]
    fn container_login_via_the_node() {
        let node = Ssh::new("root", "pve1", Some(Path::new("/k id")), None);
        let ct = node
            .via_jump("cmdr", "10.0.0.5", Zeroizing::new("ctpw".into()))
            .unwrap_or_else(|e| panic!("{e}"));
        let argv: Vec<String> = ct
            .argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            argv.ends_with(&["cmdr@10.0.0.5".into(), "--".into()]),
            "{argv:?}"
        );
        let proxy = argv
            .iter()
            .find_map(|a| a.strip_prefix("ProxyCommand="))
            .unwrap();
        assert!(
            proxy.contains("-W %h:%p root@pve1") && proxy.contains("BatchMode=yes"),
            "{proxy}"
        );
        let pct = proxy_command(&["a%b".into(), "%h:%p".into()]);
        assert_eq!(pct, "a%%b %h:%p");
        // A key path with a %: %% for the node's own ssh, %%%% inside the ProxyCommand line
        // (expanded once there, once more by the inner ssh).
        let pk = Ssh::new("root", "n", Some(Path::new("/k/100%")), None);
        assert!(pk.argv.contains(&"/k/100%%".into()), "{:?}", pk.argv);
        let pj = pk
            .via_jump("u", "1.2.3.4", Zeroizing::new("p".into()))
            .unwrap();
        assert!(
            pj.argv
                .iter()
                .any(|a| a.to_string_lossy().contains("/k/100%%%%")),
            "{:?}",
            pj.argv
        );
        let quoted = if cfg!(windows) {
            "\"/k id\""
        } else {
            "'/k id'"
        };
        assert!(proxy.contains(quoted), "{proxy}");
        assert!(!argv.iter().any(|a| a.contains("ctpw")), "never in argv");
        let envs: Vec<(String, String)> = ct
            .command("x")
            .get_envs()
            .filter_map(|(k, v)| {
                Some((
                    k.to_string_lossy().into_owned(),
                    v?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        let get = |k: &str| envs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        assert_eq!(
            get("CMDR_SSH_CT_PROMPT").as_deref(),
            Some("cmdr@10.0.0.5's password")
        );
        assert_eq!(get("CMDR_SSH_CT_PROMPT_LEN").as_deref(), Some("24"));
        assert_eq!(get("CMDR_SSH_CT_PASS").as_deref(), Some("ctpw"));
        assert_eq!(get("CMDR_SSH_PASS"), None, "the node uses its key");
        // A refused container login: AUTH_EXPIRED without a Configure link.
        let io = ssh_io_error(Some(255), b"cmdr@10.0.0.5: Permission denied (password).");
        let e = ct.expired_or(io, FOR_CONTAINERS);
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        let x = Expired::parse(&e.msg);
        assert!(
            x.msg
                .starts_with("The container login cmdr@10.0.0.5 was refused"),
            "{}",
            x.msg
        );
        assert_eq!(x.edit, None);
        // The node refusing still points at the bookmark.
        let io = ssh_io_error(Some(255), b"root@pve1: Permission denied (publickey).");
        let e = ct
            .clone()
            .with_edit(Some("pve://lab".into()))
            .expired_or(io, FOR_CONTAINERS);
        assert_eq!(Expired::parse(&e.msg).edit.as_deref(), Some("pve://lab"));
    }

    /// The helper answers per prompt: the container's password for its `user@ip`, else the
    /// node's.
    #[test]
    fn askpass_per_prompt() {
        let Some(helper) = askpass() else { return };
        let ask = |prompt: &str| {
            let want = password_prompt("root@10.0.0.5");
            let out = Command::new(helper)
                .arg(prompt)
                .env("CMDR_SSH_PASS", "node&pw")
                .env("CMDR_SSH_CT_PROMPT_LEN", want.len().to_string())
                .env("CMDR_SSH_CT_PROMPT", want)
                .env("CMDR_SSH_CT_PASS", "ct|pw!")
                .output()
                .unwrap();
            String::from_utf8(out.stdout)
                .unwrap()
                .trim_end_matches(['\r', '\n'])
                .to_owned()
        };
        assert_eq!(ask("root@10.0.0.5's password: "), "ct|pw!");
        assert_eq!(
            ask("root@10.0.0.50's password: "),
            "node&pw",
            "a longer IP"
        );
        assert_eq!(
            ask("xroot@10.0.0.5's password: "),
            "node&pw",
            "a longer user"
        );
        assert_eq!(
            ask("Enter passphrase for key 'root@10.0.0.5's password': "),
            "node&pw"
        );
        let plain = Command::new(helper)
            .arg("root@h's password: ")
            .env("CMDR_SSH_PASS", "only")
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&plain.stdout).trim_end(), "only");
    }

    #[test]
    fn password_login() {
        let pw = r#"a&b|c<d>e^f!g %x% 'q" z pässwört€"#;
        let s = Ssh::new("root", "pve", None, Some(Zeroizing::new(pw.into())));
        let argv: Vec<&str> = s.argv.iter().map(|a| a.to_str().unwrap()).collect();
        assert!(argv.contains(&"ConnectTimeout=15"));
        assert!(!argv.iter().any(|a| a.contains("a&b")), "never in argv");
        // Password mode only with this machine's ssh at 8.4+ (and the helper); else keys only.
        let usable = askpass().is_some() && openssh_version().is_some_and(|v| v >= (8, 4));
        if !usable {
            assert!(argv.contains(&"BatchMode=yes"), "{argv:?}");
            assert!(
                s.ctx
                    .note
                    .as_deref()
                    .is_some_and(|n| n.starts_with("SSH password login needs"))
            );
            assert!(!s.command("x").get_envs().any(|(k, _)| k == "CMDR_SSH_PASS"));
            eprintln!("password mode off here: {:?}", s.ctx.note);
            return;
        }
        assert!(s.ctx.note.is_none());
        assert!(!argv.contains(&"BatchMode=yes"), "{argv:?}");
        assert!(argv.contains(&"NumberOfPasswordPrompts=1"));
        assert!(argv.contains(&"PreferredAuthentications=publickey,password"));
        let c = s.command("x");
        let envs: Vec<_> = c.get_envs().map(|(k, _)| k.to_owned()).collect();
        for k in [
            "SSH_ASKPASS",
            "SSH_ASKPASS_REQUIRE",
            "DISPLAY",
            "CMDR_SSH_PASS",
        ] {
            assert!(envs.iter().any(|e| e == k), "{k}");
        }
        assert!(
            !Ssh::new("root", "pve", None, None)
                .command("x")
                .get_envs()
                .any(|(k, _)| k == "CMDR_SSH_PASS")
        );
        // The helper prints the password as is.
        let helper = askpass().expect("askpass helper written");
        let out = Command::new(helper)
            .env("CMDR_SSH_PASS", pw)
            .output()
            .unwrap();
        assert!(out.status.success());
        let got = String::from_utf8(out.stdout).unwrap();
        assert_eq!(got.trim_end_matches(['\r', '\n']), pw);
        // The env reaches the child (local sh as ssh).
        let Some(local) = local() else { return };
        let out = local
            .with_pass(pw)
            .command(r#"printf '%s|%s|%s' "$SSH_ASKPASS_REQUIRE" "$DISPLAY" "$CMDR_SSH_PASS""#)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("force|x|{pw}")
        );
    }

    #[test]
    fn read_write_move_over_local_sh() {
        let Some(s) = local() else {
            eprintln!("skipped: no sh + GNU dd");
            return;
        };
        let d = tmp();
        let no = flag(None);
        let dir = sh_path(d.path());
        // write + finish
        let mut w = s.writer(&dir, ".a.part", "a.bin", false).unwrap();
        w.write(b"hello ").unwrap();
        w.write(b"world").unwrap();
        w.finish().unwrap();
        assert_eq!(
            std::fs::read(d.path().join("a.bin")).unwrap(),
            b"hello world"
        );
        assert!(!d.path().join(".a.part").exists());
        // read with offset, to the end
        let mut got = String::new();
        s.reader(&format!("{dir}/a.bin"), 6, &no)
            .unwrap()
            .read_to_string(&mut got)
            .unwrap();
        assert_eq!(got, "world");
        // empty tail: open succeeds, reads nothing
        let mut r = s.reader(&format!("{dir}/a.bin"), 11, &no).unwrap();
        assert_eq!(r.read(&mut [0; 4]).unwrap(), 0);
        // missing file fails the open
        let e = s.reader(&format!("{dir}/nope"), 0, &no).err().unwrap();
        assert_eq!(e.status, abi::NOT_FOUND, "{}", e.msg);
        // cancel
        let yes = flag(Some(Box::new(|| true)));
        assert_eq!(
            s.reader(&format!("{dir}/a.bin"), 0, &yes)
                .err()
                .unwrap()
                .status,
            abi::CANCELLED
        );
        // no clobber, then overwrite
        let mut w = s.writer(&dir, ".b.part", "a.bin", false).unwrap();
        w.write(b"x").unwrap();
        assert_eq!(w.finish().unwrap_err().status, abi::EXISTS);
        assert!(!d.path().join(".b.part").exists(), "part removed");
        let mut w = s.writer(&dir, ".c.part", "a.bin", true).unwrap();
        w.write(b"new").unwrap();
        w.finish().unwrap();
        assert_eq!(std::fs::read(d.path().join("a.bin")).unwrap(), b"new");
        // dropped = aborted, part gone
        let mut w = s.writer(&dir, ".d.part", "d.bin", false).unwrap();
        w.write(b"zz").unwrap();
        drop(w);
        assert!(!d.path().join(".d.part").exists() && !d.path().join("d.bin").exists());
        // an existing part (not ours) refuses the upload
        std::fs::write(d.path().join(".e.part"), "theirs").unwrap();
        let mut w = s.writer(&dir, ".e.part", "e.bin", false).unwrap();
        let e = match w.write(b"x") {
            Err(e) => e,
            Ok(()) => w.finish().unwrap_err(),
        };
        assert!(
            e.status == abi::IO && e.msg.contains("temporary"),
            "{}",
            e.msg
        );
        assert_eq!(std::fs::read(d.path().join(".e.part")).unwrap(), b"theirs");
        // A create failure that is no clash keeps its own error (not "temporary file").
        let mut w = s.writer(&dir, "nodir/g.part", "g", false).unwrap();
        let e = match w.write(b"x") {
            Err(e) => e,
            Ok(()) => w.finish().unwrap_err(),
        };
        assert!(
            e.status == abi::NOT_FOUND && !e.msg.contains("temporary"),
            "{}",
            e.msg
        );
        // run(): failing command keeps its stderr; names starting with '-' are not options
        let e = s.run("echo boom >&2; exit 3").unwrap_err();
        assert!(e.msg.ends_with("boom"), "{}", e.msg);
        std::fs::write(d.path().join("-n"), "dash").unwrap();
        s.mv(&dir, "-n", "dash.bin", false).unwrap();
        assert!(d.path().join("dash.bin").exists());
        // writer whose remote side died: write fails with its stderr
        let mut w = s
            .writer(&format!("{dir}/nodir"), ".f.part", "f", false)
            .unwrap();
        let big = vec![0u8; 1 << 20];
        let e = (0..64).find_map(|_| w.write(&big).err()).unwrap();
        assert_eq!(e.status, abi::NOT_FOUND, "{}", e.msg);
        assert!(w.write(b"x").is_err());
        drop(w);
        // mv
        s.mv(&dir, "a.bin", "m.bin", false).unwrap();
        std::fs::write(d.path().join("n.bin"), "n").unwrap();
        assert_eq!(
            s.mv(&dir, "n.bin", "m.bin", false).unwrap_err().status,
            abi::EXISTS
        );
        s.mv(&dir, "n.bin", "m.bin", true).unwrap();
        assert_eq!(std::fs::read(d.path().join("m.bin")).unwrap(), b"n");
    }
}

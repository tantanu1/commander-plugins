//! The mount top: `pve://<server>/` = one folder per guest of the cluster (`<vmid>-<name>`,
//! VMs and containers, templates skipped) + `_storage` (nodes, storage content, guest disks:
//! [`crate::fs`]). Inside a guest folder is the guest's own file system, through the shared
//! POSIX sh scripts of [`shfs`]: containers via `pct exec` over SSH to their node, VMs via the
//! QEMU guest agent API (no SSH, no guest network needed).
//!
//! ponytail: the guest agent buffers output and caps `input-data` at 64 KiB, so VM reads go
//! in 4 MiB `tail | head | base64` execs and writes in 48 KB base64 chunks appended to the
//! part file (one exec per chunk: slow for big files; containers stream). On busybox guests
//! `tail -c +N` reads from the file start every chunk: big VM files read in O(n^2). Each exec
//! waits at most 120 s and stops on cancel (the started command still finishes in the guest). Linux guests only
//! (`/bin/sh`, `stat -c`, `base64`, `mktemp`; busybox is fine): a Windows VM has no `/bin/sh`
//! and is UNSUPPORTED. The guest is looked up in `/cluster/resources` on every op (no cache:
//! guests migrate); only guest-folder Properties reuse a 10 s snapshot.
use crate::api::Api;
use crate::fs::{
    GuestInfo, Listed, Lister, Pve, Writer, is_new_connection, new_connection_error, no_folders,
    not_found, plain, unsupported,
};
use crate::guests;
use crate::logins::{self, Login};
use crate::path::{self, Guest, enc};
use crate::ssh::{FOR_CONTAINERS, Ssh, SshCtx, flag, shq, ssh_io_error};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use commander_plugin_abi as abi;
use commander_plugin_abi::glue::{Action, Cancel, Error, Item, Result, valid_name};
use commander_plugin_abi::iofs::{self, Flag, PluginFs, SharedFlag, cancelled};
use commander_plugin_abi::shfs::{
    self, APPEND_B64_SH, ChildRead, ChildSink, PART_B64_SH, Shell, ShellFs, Sink, script_error,
};
use std::io::{self, BufRead, BufReader, Read};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

/// The node / storage view's folder at the top.
pub(crate) const STORAGE: &str = "_storage";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route<'a> {
    Top,
    Storage(&'a str),
    /// vmid, its folder name, the path inside the guest ("" = its root).
    Guest(u32, &'a str, &'a str),
}

fn route(p: &str) -> Option<Route<'_>> {
    if p.is_empty() {
        return Some(Route::Top);
    }
    let (first, rest) = p.split_once('/').unwrap_or((p, ""));
    match first {
        STORAGE => Some(Route::Storage(rest)),
        _ => Some(Route::Guest(path::guest_vmid(first)?, first, rest)),
    }
}

/// A guest fs error as a plugin error.
pub(crate) fn io_error(e: io::Error) -> Error {
    Error::new(iofs::status(&e), format!("pve: {e}"))
}

/// [`io_error`], but SSH failures explain themselves ([`SshCtx::error`]: refused =
/// `AUTH_EXPIRED` pointing at the bookmark, a key file to fix = `AUTH`).
pub(crate) fn guest_error(e: io::Error, ctx: &SshCtx) -> Error {
    ctx.error(&e, FOR_CONTAINERS).unwrap_or_else(|| io_error(e))
}

fn guest_icon(g: Guest) -> u32 {
    match g {
        Guest::Qemu => abi::ICON_VM,
        Guest::Lxc => abi::ICON_CONTAINER,
    }
}

fn kind_name(g: Guest) -> &'static str {
    match g {
        Guest::Qemu => "VM",
        Guest::Lxc => "CT",
    }
}

/// A container: `pct exec <vmid> -- sh -c <script> sh <args...>` over SSH to its node.
struct Lxc {
    ssh: Ssh,
    /// `Some` = `pct exec` on the node; `None` = the container's own sshd (a saved login).
    vmid: Option<u32>,
    /// Kills a running command (cleanup of a part file excepted).
    cancel: SharedFlag,
}

impl Lxc {
    fn spawn(&self, script: &str, args: &[&str], stdin: Stdio, stdout: Stdio) -> io::Result<Child> {
        let mut remote = match self.vmid {
            Some(id) => format!("pct exec {id} -- sh -c {} sh", shq(script)),
            None => format!("sh -c {} sh", shq(script)),
        };
        for a in args {
            remote.push(' ');
            remote.push_str(&shq(a));
        }
        self.ssh
            .command(&remote)
            .stdin(stdin)
            .stdout(stdout)
            .spawn()
            .map_err(|e| io::Error::other(self.ssh.spawn_error(e).msg))
    }
}

impl Shell for Lxc {
    fn run(&self, script: &str, args: &[&str]) -> io::Result<Vec<u8>> {
        let mut child = self.spawn(script, args, Stdio::null(), Stdio::piped())?;
        // Output drained on threads (a full pipe never blocks it); exit + cancel polled.
        let drain = |r: Option<Box<dyn Read + Send>>| {
            std::thread::spawn(move || {
                let mut v = Vec::new();
                if let Some(mut r) = r {
                    let _ = r.read_to_end(&mut v);
                }
                v
            })
        };
        let out = drain(
            child
                .stdout
                .take()
                .map(|o| Box::new(o) as Box<dyn Read + Send>),
        );
        let err = drain(
            child
                .stderr
                .take()
                .map(|e| Box::new(e) as Box<dyn Read + Send>),
        );
        // Removing an abandoned part file runs even after a cancel.
        let cancellable = script != shfs::RM_PART_SH;
        let st = loop {
            if let Some(st) = child.try_wait()? {
                break st;
            }
            if cancellable && self.cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(cancelled());
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let (out, err) = (
            out.join().unwrap_or_default(),
            err.join().unwrap_or_default(),
        );
        match st.success() {
            true => Ok(out),
            false => Err(ssh_io_error(st.code(), &err)),
        }
    }

    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn Read + Send>> {
        let off = (offset + 1).to_string();
        let child = self.spawn(shfs::READ_SH, &[path, &off], Stdio::null(), Stdio::piped())?;
        // First chunk now: a missing file or a refused login fails the open, not a read.
        let mut r = BufReader::with_capacity(1 << 20, ChildRead::new(child, cancel, ssh_io_error)?);
        r.fill_buf()?;
        Ok(Box::new(r))
    }

    fn sink(&self, part: &str) -> io::Result<Box<dyn Sink>> {
        let child = self.spawn(shfs::PART_SH, &[part], Stdio::piped(), Stdio::null())?;
        Ok(Box::new(ChildSink::new(child, ssh_io_error)))
    }
}

/// Runs the script with stdout into a temp file, then prints that as base64 (the agent's
/// output is text): `$0` = script, `$@` = its args; the script's exit code is kept.
const WRAP: &str = r#"t=$(mktemp) || exit 125; sh -c "$0" sh "$@" > "$t"; r=$?; base64 < "$t"; rm -f "$t"; exit $r"#;

/// Bytes per read exec.
const READ_CHUNK: u64 = if cfg!(test) { 50_000 } else { 4 << 20 };
/// Bytes per write exec: 64000 base64 chars, under Proxmox's 64 KiB `input-data` limit.
const WRITE_CHUNK: usize = 48_000;
/// Form-encoded `input-data` bytes per exec (`+ / =` become `%2B`...: up to 3x the base64).
const MAX_INPUT: usize = 60 << 10;
/// Longest wait for one agent exec (the command may still run on in the guest).
pub(crate) const AGENT_DEADLINE: Duration = Duration::from_secs(120);

/// A VM through the QEMU guest agent (`agent/exec` + `agent/exec-status`).
#[derive(Clone)]
struct Agent {
    api: Arc<Api>,
    node: String,
    vmid: u32,
    /// Stops waiting for an exec (the started command still finishes in the guest).
    cancel: SharedFlag,
    /// [`AGENT_DEADLINE`] (shorter in tests).
    deadline: Duration,
}

/// A finished agent exec.
struct Done {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
}

fn decode(text: &str) -> io::Result<Vec<u8>> {
    let t: String = text.split_whitespace().collect();
    STANDARD.decode(t).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("guest agent output: {e}"),
        )
    })
}

fn truthy(v: &serde_json::Value) -> bool {
    v.as_u64().is_some_and(|n| n != 0) || v.as_bool() == Some(true)
}

impl Agent {
    fn base(&self) -> String {
        format!("/nodes/{}/qemu/{}/agent", enc(&self.node), self.vmid)
    }

    fn agent_error(&self, e: Error) -> io::Error {
        let low = e.msg.to_ascii_lowercase();
        let id = self.vmid;
        if low.contains("/bin/sh") || low.contains("failed to execute") {
            return io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "VM {id} has no /bin/sh: only Linux guests can be browsed ({})",
                    e.msg
                ),
            );
        }
        if low.contains("not running") || low.contains("guest agent") {
            return io::Error::other(format!(
                "VM {id}: the QEMU guest agent does not answer: start the VM and install qemu-guest-agent ({})",
                e.msg
            ));
        }
        let kind = match e.status {
            abi::DENIED | abi::AUTH => io::ErrorKind::PermissionDenied,
            abi::NOT_FOUND => io::ErrorKind::NotFound,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, e.msg)
    }

    /// `sh -c <script> sh <args...>` in the guest, `input` (text) on stdin; waits for it
    /// (until cancelled or the deadline).
    fn exec(&self, script: &str, args: &[&str], input: Option<&str>) -> io::Result<Done> {
        let mut p: Vec<(&str, &str)> = ["/bin/sh", "-c", WRAP, script]
            .into_iter()
            .chain(args.iter().copied())
            .map(|a| ("command", a))
            .collect();
        if let Some(i) = input.filter(|i| !i.is_empty()) {
            p.push(("input-data", i));
        }
        let started = self
            .api
            .post(&format!("{}/exec", self.base()), &p)
            .map_err(|e| self.agent_error(e))?;
        let pid = started["pid"]
            .as_u64()
            .ok_or_else(|| io::Error::other("guest agent exec: no pid in the reply"))?;
        let mut pause = Duration::from_millis(10);
        let start = std::time::Instant::now();
        loop {
            let st = self
                .api
                .get(&format!("{}/exec-status?pid={pid}", self.base()))
                .map_err(|e| self.agent_error(e))?;
            if truthy(&st["exited"]) {
                if truthy(&st["out-truncated"]) {
                    return Err(io::Error::other("guest agent: output too large"));
                }
                return Ok(Done {
                    code: st["exitcode"]
                        .as_i64()
                        .and_then(|c| i32::try_from(c).ok())
                        .unwrap_or(-1),
                    stdout: decode(st["out-data"].as_str().unwrap_or(""))?,
                    stderr: st["err-data"].as_str().unwrap_or("").to_owned(),
                });
            }
            if self.cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            if start.elapsed() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "VM {}: no answer from the guest agent within {} s",
                        self.vmid,
                        self.deadline.as_secs()
                    ),
                ));
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(500));
        }
    }

    fn checked(&self, script: &str, args: &[&str], input: Option<&str>) -> io::Result<Vec<u8>> {
        let d = self.exec(script, args, input)?;
        match d.code {
            0 => Ok(d.stdout),
            c => Err(script_error(Some(c), d.stderr.as_bytes())),
        }
    }
}

/// A file read in [`READ_CHUNK`] execs.
struct AgentRead {
    sh: Agent,
    path: String,
    /// Next byte to fetch.
    pos: u64,
    buf: Vec<u8>,
    at: usize,
    eof: bool,
    cancel: SharedFlag,
}

impl AgentRead {
    fn fetch(&mut self) -> io::Result<()> {
        let (from, n) = ((self.pos + 1).to_string(), READ_CHUNK.to_string());
        self.buf = self
            .sh
            .checked(shfs::READ_RANGE_SH, &[&self.path, &from, &n], None)?;
        self.at = 0;
        self.eof = (self.buf.len() as u64) < READ_CHUNK;
        self.pos += self.buf.len() as u64;
        Ok(())
    }
}

impl Read for AgentRead {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(cancelled());
        }
        if self.at == self.buf.len() {
            if self.eof {
                return Ok(0);
            }
            self.fetch()?;
        }
        let n = out.len().min(self.buf.len() - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Upload in [`WRITE_CHUNK`] base64 execs: the first creates the part file, the rest append.
struct AgentSink {
    sh: Agent,
    part: String,
    pending: Vec<u8>,
    created: bool,
}

impl AgentSink {
    /// Up to `max` pending bytes in one exec, fewer when their form-encoded base64 would pass
    /// [`MAX_INPUT`] (each chunk is decoded on its own: any size works).
    fn send(&mut self, max: usize) -> io::Result<()> {
        let mut n = max.min(self.pending.len());
        let b64 = loop {
            let b64 = STANDARD.encode(&self.pending[..n]);
            let len = enc(&b64).len();
            if len <= MAX_INPUT {
                break b64;
            }
            n = (n * MAX_INPUT / len).max(1);
        };
        let script = match self.created {
            true => APPEND_B64_SH,
            false => PART_B64_SH,
        };
        self.sh.checked(script, &[&self.part], Some(&b64))?;
        self.pending.drain(..n);
        self.created = true;
        Ok(())
    }
}

impl Sink for AgentSink {
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.pending.extend_from_slice(data);
        while self.pending.len() >= WRITE_CHUNK {
            self.send(WRITE_CHUNK)?;
        }
        Ok(())
    }

    fn close(mut self: Box<Self>) -> io::Result<()> {
        while !self.pending.is_empty() || !self.created {
            self.send(self.pending.len())?;
        }
        Ok(())
    }

    fn abort(self: Box<Self>) -> bool {
        self.created
    }
}

impl Shell for Agent {
    fn run(&self, script: &str, args: &[&str]) -> io::Result<Vec<u8>> {
        self.checked(script, args, None)
    }

    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn Read + Send>> {
        let mut r = AgentRead {
            sh: self.clone(),
            path: path.to_owned(),
            pos: offset,
            buf: Vec::new(),
            at: 0,
            eof: false,
            cancel: Arc::clone(cancel),
        };
        r.fetch()?;
        Ok(Box::new(r))
    }

    fn sink(&self, part: &str) -> io::Result<Box<dyn Sink>> {
        Ok(Box::new(AgentSink {
            sh: self.clone(),
            part: part.to_owned(),
            pending: Vec::new(),
            created: false,
        }))
    }
}

impl Pve {
    /// How this bookmark's SSH failures explain themselves.
    fn ssh_ctx(&self) -> SshCtx {
        self.conn.as_ref().map(|c| c.ssh_ctx()).unwrap_or_default()
    }

    /// [`Pve::ssh_ctx`] + the container login target of `vmid` (if its shell used one).
    fn ssh_ctx_for(&self, vmid: u32) -> SshCtx {
        let mut ctx = self.ssh_ctx();
        if let Some(c) = &self.conn {
            ctx.ct_target = c.ct_target(vmid);
        }
        ctx
    }

    fn guest_err(&self, vmid: u32, e: io::Error) -> Error {
        guest_error(e, &self.ssh_ctx_for(vmid))
    }

    /// The saved SSH login of container `vmid` (bookmark mounts only).
    fn ct_login(&self, vmid: u32) -> Result<Option<Login>> {
        let c = self.conn()?;
        match (&c.bookmark, &c.logins) {
            (Some(b), Some(l)) => l.get(b, vmid).map_err(|m| Error::new(abi::IO, m)),
            _ => Ok(None),
        }
    }

    /// A container's IPv4 for SSH (`/nodes/{n}/lxc/{id}/interfaces`).
    fn ct_ip(&self, node: &str, vmid: u32) -> Result<String> {
        let v = self
            .conn()?
            .api
            .get(&format!("/nodes/{}/lxc/{vmid}/interfaces", enc(node)))?;
        guests::ct_ipv4(&v).ok_or_else(|| {
            Error::new(
                abi::IO,
                format!("pve: CT {vmid} has no IPv4 address to SSH to (is its network up?)"),
            )
        })
    }

    /// Where `p` goes; without a connection everything is the bookmark list.
    fn route<'a>(&self, p: &'a str) -> Result<Route<'a>> {
        if self.conn.is_none() {
            if is_new_connection(p) {
                return Err(new_connection_error());
            }
            return Ok(Route::Storage(p));
        }
        route(p).ok_or_else(|| not_found(p))
    }

    /// Guest `vmid`, running (its fs needs it).
    fn running(&self, vmid: u32) -> Result<GuestInfo> {
        let g = self
            .guests()?
            .into_iter()
            .find(|g| g.vmid == vmid && !g.template)
            .ok_or_else(|| not_found(&vmid.to_string()))?;
        match g.status.as_str() {
            "running" => Ok(g),
            st => Err(unsupported(format!(
                "pve: {} {vmid} is {st}: start it to browse its files",
                kind_name(g.kind)
            ))),
        }
    }

    /// The guest's fs; `cancel` stops VM agent waits (CT streams take theirs per op).
    /// The running guest's shell (CT: `pct exec` over SSH, VM: the guest agent).
    fn guest_shell(&self, vmid: u32, cancel: SharedFlag) -> Result<Box<dyn Shell>> {
        self.guest_shell_waiting(vmid, cancel, 1)
    }

    /// [`Pve::guest_shell`] whose VM agent waits `wait`x the usual deadline (folder size).
    fn guest_shell_waiting(
        &self,
        vmid: u32,
        cancel: SharedFlag,
        wait: u32,
    ) -> Result<Box<dyn Shell>> {
        let g = self.running(vmid)?;
        let c = self.conn()?;
        Ok(match g.kind {
            Guest::Lxc => match self.ct_login(vmid)? {
                // Its own sshd as that user, through the node (CT IPs are often unreachable).
                Some(l) => {
                    let ip = self.ct_ip(&g.node, vmid)?;
                    let ssh = c
                        .ssh(&g.node)?
                        .via_jump(&l.user, &ip, l.password)
                        .map_err(|m| Error::new(abi::UNSUPPORTED, format!("pve: {m}")))?;
                    c.set_ct_target(vmid, Some(format!("{}@{ip}", l.user)));
                    Box::new(Lxc {
                        ssh,
                        vmid: None,
                        cancel,
                    })
                }
                None => {
                    c.set_ct_target(vmid, None);
                    Box::new(Lxc {
                        ssh: c.ssh(&g.node)?,
                        vmid: Some(vmid),
                        cancel,
                    })
                }
            },
            Guest::Qemu => Box::new(Agent {
                api: Arc::clone(&c.api),
                node: g.node,
                vmid,
                cancel,
                deadline: c.agent_deadline * wait,
            }),
        })
    }

    fn guest_fs(&self, vmid: u32, cancel: SharedFlag) -> Result<Box<dyn PluginFs>> {
        Ok(Box::new(ShellFs::new(self.guest_shell(vmid, cancel)?)))
    }

    /// Folder size: inside a guest one `find | stat | awk` there (its own file system only);
    /// `_storage` content folders sum their listing ([`Pve::storage_dir_size`]). The mount top
    /// is refused (INVALID: never let the host walk every guest).
    pub fn dir_size(&self, p: &str, cancel: SharedFlag) -> Option<Result<(u64, u64)>> {
        let whole = || {
            Some(Err(Error::new(
                abi::INVALID,
                "pve: size a folder inside a guest or a storage folder, not the whole server",
            )))
        };
        if self.conn.is_none() {
            return whole();
        }
        match self.route(p) {
            Err(e) => Some(Err(e)),
            Ok(Route::Top) => whole(),
            Ok(Route::Storage(s)) => self.storage_dir_size(s, &|| cancel.load(Ordering::Relaxed)),
            Ok(Route::Guest(vmid, _, rest)) => Some((|| {
                // One exec without progress: a VM root can take minutes (find is bounded by
                // `timeout 600` in the guest; the agent wait by 6x its deadline; cancel works).
                let sh = self.guest_shell_waiting(vmid, cancel, 6)?;
                let abs = shfs::abs(rest).map_err(io_error)?;
                shfs::dir_size(&sh, &abs).map_err(|e| self.guest_err(vmid, e))
            })()),
        }
    }

    /// Properties rows: a guest folder = the guest (type, node, status, resources); inside a
    /// guest = `stat` there; `_storage` = [`Pve::storage_properties`]. The top: host rows.
    pub fn properties(&self, p: &str, cancel: SharedFlag) -> Option<Result<Vec<(String, String)>>> {
        if self.conn.is_none() && is_new_connection(p) {
            return Some(Err(new_connection_error()));
        }
        self.conn.as_ref()?;
        match self.route(p) {
            Err(e) => Some(Err(e)),
            Ok(Route::Top) => None,
            Ok(Route::Storage(s)) => self.storage_properties(s),
            Ok(Route::Guest(vmid, _, "")) => Some(self.guest_rows(vmid)),
            Ok(Route::Guest(vmid, dir, rest)) => Some((|| {
                let sh = self.guest_shell(vmid, cancel)?;
                let abs = shfs::abs(rest).map_err(io_error)?;
                let mut rows = shfs::properties(&sh, &abs).map_err(|e| self.guest_err(vmid, e))?;
                rows.insert(0, ("Guest".into(), dir.into()));
                Ok(rows)
            })()),
        }
    }

    /// `_storage` + one folder per guest (VM / container icon, the status / CPU / memory /
    /// uptime / network columns), from one `/cluster/resources` call.
    fn top_items(&self) -> Result<Listed> {
        let mut gs: Vec<GuestInfo> = self.guests()?.into_iter().filter(|g| !g.template).collect();
        gs.sort_by_key(|g| g.vmid);
        let storage = (Item::dir(STORAGE), abi::ICON_STORAGE);
        let rows = gs
            .iter()
            .map(|g| {
                let it = Item {
                    cols: guests::cols(g),
                    ..Item::dir(g.dir())
                };
                (it, guest_icon(g.kind))
            })
            .filter(|(i, _)| valid_name(&i.name));
        Ok(std::iter::once(storage).chain(rows).collect())
    }

    /// Right-click actions: a guest folder's power actions for its status (+ a container's SSH
    /// login); nothing elsewhere.
    pub fn actions(&self, p: &str) -> Result<Vec<Action>> {
        if self.conn.is_none() {
            return Ok(Vec::new());
        }
        let Ok(Route::Guest(vmid, _, "")) = self.route(p) else {
            return Ok(Vec::new());
        };
        let g = self.guest(vmid)?;
        let login = g.kind == Guest::Lxc && self.ct_login(vmid)?.is_some();
        let mut v = guests::actions(&g, login);
        if self.conn.as_ref().is_some_and(|c| c.bookmark.is_none()) {
            v.retain(|a| a.id != guests::SSH_LOGIN && a.id != guests::SSH_LOGOUT);
        }
        Ok(v)
    }

    pub(crate) fn guest(&self, vmid: u32) -> Result<GuestInfo> {
        self.guests()?
            .into_iter()
            .find(|g| g.vmid == vmid)
            .ok_or_else(|| not_found(&vmid.to_string()))
    }

    /// Run action `id` on a guest folder: a power action (if valid for its status now; waits
    /// for the Proxmox task) or the container SSH login (`args` = user, password) / clearing
    /// it. `None` = unknown action.
    pub fn run_action(
        &self,
        p: &str,
        id: &str,
        args: &[&str],
        cancelled: &dyn Fn() -> bool,
    ) -> Option<Result<()>> {
        let vmid = match self.route(p) {
            Ok(Route::Guest(vmid, _, "")) if self.conn.is_some() => vmid,
            Ok(_) => return None,
            Err(e) => return Some(Err(e)),
        };
        if id == guests::SSH_LOGIN || id == guests::SSH_LOGOUT {
            return Some(self.set_ct_login(vmid, id, args));
        }
        let (cmd, params) = guests::power_call(id)?;
        Some((|| {
            let g = self.guest(vmid)?;
            if !guests::actions(&g, false).iter().any(|a| a.id == id) {
                return Err(Error::new(
                    abi::INVALID,
                    format!(
                        "pve: {} {vmid} is {}: can't {id} it now",
                        kind_name(g.kind),
                        g.status
                    ),
                ));
            }
            let api = &self.conn()?.api;
            let path = format!(
                "/nodes/{}/{}/{vmid}/status/{cmd}",
                enc(&g.node),
                g.kind.api()
            );
            let task = api.post(&path, params)?;
            api.wait(&task, cancelled)
        })())
    }

    /// Save (`args` = user, password) or clear a container's SSH login.
    fn set_ct_login(&self, vmid: u32, id: &str, args: &[&str]) -> Result<()> {
        let c = self.conn()?;
        let (Some(b), Some(l)) = (&c.bookmark, &c.logins) else {
            return Err(unsupported(
                "pve: container logins are kept per saved server (not for a connection test)",
            ));
        };
        let g = self.guest(vmid)?;
        if g.kind != Guest::Lxc {
            return Err(unsupported("pve: SSH logins are for containers"));
        }
        let login = match (id, args) {
            (guests::SSH_LOGOUT, _) => None,
            (_, [user, password]) if logins::valid_user(user) => Some(Login {
                user: (*user).to_owned(),
                password: Zeroizing::new((*password).to_owned()),
            }),
            _ => {
                return Err(Error::new(
                    abi::INVALID,
                    "pve: an SSH user (no spaces, @ or leading -) and a password",
                ));
            }
        };
        c.set_ct_target(vmid, None);
        l.set(b, vmid, login.as_ref())
            .map_err(|m| Error::new(abi::IO, format!("pve: {m}")))
    }

    pub fn list(&self, dir: &str) -> Result<Lister> {
        let items = match self.route(dir)? {
            Route::Top => self.top_items()?,
            Route::Storage(p) => self.items(p)?,
            Route::Guest(vmid, _, rest) => {
                let mut v = Vec::new();
                let no = AtomicBool::new(false);
                self.guest_fs(vmid, flag(None))?
                    .list_links(rest, &no, &mut |e, l| v.extend(iofs::item(e, l)))
                    .map_err(|e| self.guest_err(vmid, e))?;
                plain(v)
            }
        };
        Ok(Lister::new(items))
    }

    pub fn stat(&self, p: &str) -> Result<Item> {
        match self.route(p)? {
            Route::Top | Route::Storage("") => Ok(Item::dir("")),
            Route::Storage(s) => self.storage_stat(s),
            Route::Guest(_, dir, "") => self
                .top_items()?
                .into_iter()
                .map(|(i, _)| i)
                .find(|i| i.name == dir)
                .ok_or_else(|| not_found(p)),
            Route::Guest(vmid, _, rest) => {
                let (e, l) = self
                    .guest_fs(vmid, flag(None))?
                    .stat_link(rest)
                    .map_err(|e| self.guest_err(vmid, e))?;
                iofs::item(e, l).ok_or_else(|| not_found(p))
            }
        }
    }

    pub fn reader(
        &self,
        p: &str,
        offset: u64,
        cancel: Option<Cancel>,
    ) -> Result<Box<dyn Read + Send>> {
        match self.route(p)? {
            Route::Storage(s) => self.storage_reader(s, offset, cancel),
            Route::Guest(vmid, _, rest) if !rest.is_empty() => {
                let cancel = flag(cancel);
                self.guest_fs(vmid, Arc::clone(&cancel))?
                    .reader(rest, offset, &cancel)
                    .map_err(|e| self.guest_err(vmid, e))
            }
            _ => Err(unsupported(format!("pve: {p} is a folder"))),
        }
    }

    pub fn writer(self: &Arc<Self>, p: &str, overwrite: bool, cancel: Cancel) -> Result<Writer> {
        match self.route(p)? {
            Route::Storage(s) => self.storage_writer(s, overwrite, cancel),
            Route::Guest(vmid, _, rest) if !rest.is_empty() => {
                let cancel = flag(Some(cancel));
                self.guest_fs(vmid, Arc::clone(&cancel))?
                    .writer(rest, overwrite, None, &cancel)
                    .map(|w| Writer::Guest(w, self.ssh_ctx_for(vmid)))
                    .map_err(|e| self.guest_err(vmid, e))
            }
            _ => Err(unsupported(
                "pve: files go inside a guest folder or into _storage",
            )),
        }
    }

    pub fn mkdir(&self, p: &str) -> Result<()> {
        match self.route(p)? {
            Route::Guest(vmid, _, rest) if !rest.is_empty() => self
                .guest_fs(vmid, flag(None))?
                .mkdir(rest)
                .map_err(|e| self.guest_err(vmid, e)),
            _ => Err(no_folders()),
        }
    }

    pub fn remove_dir(&self, p: &str) -> Result<()> {
        match self.route(p)? {
            Route::Guest(vmid, _, rest) if !rest.is_empty() => self
                .guest_fs(vmid, flag(None))?
                .remove_dir(rest)
                .map_err(|e| self.guest_err(vmid, e)),
            _ => Err(no_folders()),
        }
    }

    pub fn remove_file(&self, p: &str) -> Result<()> {
        match self.route(p)? {
            Route::Storage(s) => self.storage_remove_file(s),
            Route::Guest(vmid, _, rest) if !rest.is_empty() => self
                .guest_fs(vmid, flag(None))?
                .remove_file(rest)
                .map_err(|e| self.guest_err(vmid, e)),
            _ => Err(unsupported("pve: only files can be deleted here")),
        }
    }

    pub fn rename(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        match (self.route(from)?, self.route(to)?) {
            (Route::Storage(a), Route::Storage(b)) => self.storage_rename(a, b, cancelled),
            (Route::Guest(x, _, a), Route::Guest(y, _, b))
                if x == y && !a.is_empty() && !b.is_empty() =>
            {
                self.guest_fs(x, flag(None))?
                    .rename(a, b)
                    .map_err(|e| self.guest_err(x, e))
            }
            _ => Err(unsupported(
                "pve: rename works inside one guest, or inside _storage",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert_eq!(route(""), Some(Route::Top));
        assert_eq!(route("_storage"), Some(Route::Storage("")));
        assert_eq!(route("_storage/pve/qemu"), Some(Route::Storage("pve/qemu")));
        assert_eq!(route("101-ct"), Some(Route::Guest(101, "101-ct", "")));
        assert_eq!(
            route("101-ct/etc/hosts"),
            Some(Route::Guest(101, "101-ct", "etc/hosts"))
        );
        assert_eq!(route("ct"), None);
        assert_eq!(shq("a'b c"), r"'a'\''b c'");
        assert_eq!(kind_name(Guest::Lxc), "CT");
        assert!(decode("!!").is_err());
        assert_eq!(decode("aGk=\n").unwrap(), b"hi");
        assert!(!flag(None).load(Ordering::Relaxed));
        assert!(flag(Some(Box::new(|| true))).load(Ordering::Relaxed));
        let e = io_error(io::ErrorKind::NotFound.into());
        assert_eq!(e.status, abi::NOT_FOUND);
    }

    /// A container command stops on cancel (ssh killed); removing a part file does not.
    #[test]
    fn lxc_run_cancel() {
        let yes: SharedFlag = Arc::new(AtomicBool::new(true));
        let ct = Lxc {
            ssh: Ssh::local_pct(),
            vmid: Some(1),
            cancel: Arc::clone(&yes),
        };
        if ct.run("true", &[]).is_ok() {
            eprintln!("(raced: `true` was done before the first poll)");
        }
        let t = std::time::Instant::now();
        let e = ct.run("sleep 5", &[]).unwrap_err();
        assert_eq!(iofs::status(&e), abi::CANCELLED);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        let d = tempfile::tempdir().unwrap();
        let part = d.path().join("p.cmdr-part");
        std::fs::write(&part, "x").unwrap();
        let p = part.to_str().unwrap().replace('\\', "/");
        let p = match p.as_bytes() {
            [l, b':', b'/', ..] => format!("/{}{}", (*l as char).to_ascii_lowercase(), &p[2..]),
            _ => p,
        };
        if ct.run(shfs::RM_PART_SH, &[&p]).is_ok() {
            assert!(!part.exists(), "cleanup ran despite the cancel");
        }
        let no = Lxc {
            cancel: Arc::new(AtomicBool::new(false)),
            ..ct
        };
        assert_eq!(no.run("printf hi", &[]).unwrap(), b"hi");
        let e = no.run("echo boom >&2; exit 3", &[]).unwrap_err();
        assert!(e.to_string().contains("boom"), "{e}");
    }

    /// The agent wrapper: the script's stdout as base64, its exit code kept.
    #[test]
    fn wrap_script() {
        let run = |script: &str| {
            std::process::Command::new("sh")
                .args(["-c", WRAP, script, "a b"])
                .output()
        };
        let Ok(out) = run(r#"printf '%s\0' "$1"; exit 3"#) else {
            eprintln!("skipped: no sh");
            return;
        };
        if !out.status.success() && out.status.code() != Some(3) {
            eprintln!("skipped: no mktemp / base64");
            return;
        }
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(
            decode(&String::from_utf8_lossy(&out.stdout)).unwrap(),
            b"a b\0"
        );
    }
}

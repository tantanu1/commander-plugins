//! The `_storage` view of a Proxmox VE server (layout: [`crate::path`]): nodes, storage content,
//! guest disks. Metadata and writes go through the API, raw bytes through SSH
//! ([`crate::ssh`]). The mount top and the guests' own file systems: [`crate::top`].
//!
//! ponytail: what the Proxmox API can't do, and what we do instead (or refuse):
//! - No API download of volumes: reads are `dd` over SSH (key auth to `ssh_user@<node>`; the
//!   bookmark host for the node it is, else the node's IP from `/cluster/status`), so they
//!   work only for volumes with a plain path (dir / NFS / CIFS / LVM / ZFS; not RBD / iSCSI).
//! - Raw reads of a running VM's / container's disk are crash-inconsistent (no snapshot taken).
//! - Uploads exist only for iso / vztmpl / import (spooled to a temp file first: the API wants
//!   the whole multipart body); snippets and backups go over SSH into the storage directory.
//!   VM / container disks are never written (that would overwrite live disks). The API can't
//!   replace a file: an overwrite uploads under a temp name, then `mv -f` over SSH.
//! - No rename in the API: renames inside one directory storage are `mv` over SSH; a guest
//!   disk "renamed" to another storage's images folder is a move_disk / move_volume (Proxmox
//!   picks the new volume name). Backups are never renamed (their .notes / .log / .protected
//!   side files would be orphaned). Anything else is UNSUPPORTED.
//! - Disk resize and folder create / remove have no file-tree meaning: UNSUPPORTED.
use crate::api::Api;
use crate::config::{self, Bookmarks};
use crate::path::{self, Disk, Guest, Loc, Route, Vol, enc};
use crate::ssh::{Ssh, SshWriter};
use commander_plugin_abi::glue::{self, Cancel, Error, Item, Result, part_name, valid_name};
use commander_plugin_abi::shfs;
use commander_plugin_abi::{self as abi, archive_url};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{Read, Seek, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::Zeroizing;

/// Listed entries with their icon hints (`abi::ICON_*`, 0 = plain).
pub(crate) type Listed = Vec<(Item, u32)>;

/// A listing: items handed out in batches, each one's icon hint kept beside it.
pub struct Lister {
    items: std::vec::IntoIter<Item>,
    icons: HashMap<String, u32>,
}

impl Lister {
    pub(crate) fn new(v: Listed) -> Self {
        let icons = v
            .iter()
            .filter(|(_, i)| *i != 0)
            .map(|(it, i)| (it.name.clone(), *i))
            .collect();
        let items: Vec<Item> = v.into_iter().map(|(it, _)| it).collect();
        Self {
            items: items.into_iter(),
            icons,
        }
    }

    pub(crate) fn next_batch(&mut self, cap: usize) -> Vec<Item> {
        self.items.by_ref().take(cap).collect()
    }

    /// The icon hint of a listed item (0 = plain).
    pub(crate) fn icon(&self, item: &Item) -> u32 {
        self.icons.get(&item.name).copied().unwrap_or(0)
    }
}

type Marks = fn() -> std::result::Result<Bookmarks, String>;

/// One logged-in server.
pub(crate) struct Conn {
    pub(crate) api: Arc<Api>,
    /// Bookmark host: the SSH address of the node it is.
    host: String,
    ssh_user: String,
    identity: Option<PathBuf>,
    /// SSH password ([`crate::config::Target::ssh_secret`]).
    ssh_pass: Option<Zeroizing<String>>,
    /// `pve://<bookmark>` to edit when SSH is refused (none for `@test`).
    pub(crate) edit: Option<String>,
    /// Why the bookmark's SSH password can't be used here (told with a refusal).
    pub(crate) ssh_note: Option<String>,
    /// Node -> its SSH (raw bytes must come from the node the path names).
    pub(crate) ssh: Mutex<HashMap<String, Ssh>>,
    /// Longest wait for one guest agent exec.
    pub(crate) agent_deadline: std::time::Duration,
    /// The bookmark name (`None` for `@test`): key of the container logins.
    pub(crate) bookmark: Option<String>,
    /// Per-container SSH logins (`pve-logins.toml`).
    pub(crate) logins: Option<crate::logins::Logins>,
    /// vmid -> `user@ip` of the container login its last shell used (to tell a refused
    /// container login from a refused node login when the error reaches the top).
    // ponytail: shared per vmid, not carried per op: two concurrent ops on one CT while its
    // login is changed could name the old target in a refusal message (cosmetic).
    ct_targets: Mutex<HashMap<u32, String>>,
    /// The last `/cluster/resources` guests: guest-folder Properties (one per row when the
    /// host shows property columns) reuse them for [`SNAP_TTL`].
    guests_snap: Snap<Vec<GuestInfo>>,
    /// HA sid (`vm:100`) -> group, from `/cluster/ha/resources`, for [`SNAP_TTL`].
    ha_snap: Snap<HashMap<String, String>>,
}

/// How long a cluster snapshot serves Properties.
// ponytail: fixed 10 s; a guest's Properties can lag a change made elsewhere by that much.
const SNAP_TTL: std::time::Duration = std::time::Duration::from_secs(10);

type Snap<T> = Mutex<Option<(std::time::Instant, T)>>;

/// `m`'s value if younger than [`SNAP_TTL`], else `f()` (stored).
fn cached<T: Clone>(m: &Snap<T>, f: impl FnOnce() -> Result<T>) -> Result<T> {
    if let Some((at, v)) = &*m.lock().unwrap_or_else(PoisonError::into_inner)
        && at.elapsed() < SNAP_TTL
    {
        return Ok(v.clone());
    }
    let v = f()?;
    store(m, v.clone());
    Ok(v)
}

fn store<T>(m: &Snap<T>, v: T) {
    *m.lock().unwrap_or_else(PoisonError::into_inner) = Some((std::time::Instant::now(), v));
}

impl Conn {
    /// How this bookmark's SSH failures explain themselves.
    pub(crate) fn ssh_ctx(&self) -> crate::ssh::SshCtx {
        crate::ssh::SshCtx {
            edit: self.edit.clone(),
            note: self.ssh_note.clone(),
            identity: self
                .identity
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            password: self.ssh_pass.is_some(),
            ct_target: None,
        }
    }

    pub(crate) fn ct_target(&self, vmid: u32) -> Option<String> {
        self.ct_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&vmid)
            .cloned()
    }

    pub(crate) fn set_ct_target(&self, vmid: u32, t: Option<String>) {
        let mut m = self
            .ct_targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match t {
            Some(t) => m.insert(vmid, t),
            None => m.remove(&vmid),
        };
    }

    fn new_ssh(&self, host: &str) -> Ssh {
        Ssh::new(
            &self.ssh_user,
            host,
            self.identity.as_deref(),
            self.ssh_pass.clone(),
        )
        .with_edit(self.edit.clone())
    }

    /// SSH to `node`: the bookmark host for the node it is, else its `/cluster/status` IP.
    pub(crate) fn ssh(&self, node: &str) -> Result<Ssh> {
        let cache = || self.ssh.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = cache().get(node) {
            return Ok(s.clone());
        }
        let st = match self.api.get("/cluster/status") {
            Ok(v) => arr(v),
            // Needs Sys.Audit: without it a single-node server is the bookmark host itself.
            Err(e) if matches!(e.status, abi::DENIED | abi::AUTH) => {
                let nodes = arr(self.api.get("/nodes")?);
                match nodes.as_slice() {
                    [one] if one["node"] == node => {
                        let s = self.new_ssh(&self.host);
                        cache().insert(node.to_owned(), s.clone());
                        return Ok(s);
                    }
                    _ => return Err(e),
                }
            }
            Err(e) => return Err(e),
        };
        let e = st
            .iter()
            .find(|e| e["type"] == "node" && e["name"] == node)
            .ok_or_else(|| not_found(node))?;
        let local = e["local"].as_u64() == Some(1) || e["local"].as_bool() == Some(true);
        let host = match local {
            true => self.host.as_str(),
            false => e["ip"].as_str().unwrap_or(""),
        };
        if !commander_plugin_abi::url::valid_host(host) || host.starts_with('-') {
            return Err(Error::new(
                abi::IO,
                format!("pve: no usable address for node {node} in /cluster/status"),
            ));
        }
        let s = self.new_ssh(host);
        cache().insert(node.to_owned(), s.clone());
        Ok(s)
    }
}

#[cfg(test)]
thread_local! {
    /// The SSH a `@test` open checks with (tests; else the bookmark host's).
    pub(crate) static TEST_SSH: std::cell::RefCell<Option<Ssh>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn test_ssh() -> Option<Ssh> {
    TEST_SSH.with(|t| t.borrow().clone())
}

#[cfg(not(test))]
fn test_ssh() -> Option<Ssh> {
    None
}

pub struct Pve {
    /// `None` = the `pve://` top (bookmark list).
    pub(crate) conn: Option<Conn>,
    marks: Marks,
}

/// One guest from `/cluster/resources?type=vm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuestInfo {
    pub(crate) vmid: u32,
    pub(crate) node: String,
    pub(crate) kind: Guest,
    pub(crate) name: String,
    pub(crate) status: String,
    pub(crate) template: bool,
    /// The raw `/cluster/resources` entry (for the Properties rows).
    pub(crate) raw: Value,
}

impl GuestInfo {
    /// Folder name: `<vmid>-<name>` (`<vmid>` without a name).
    pub(crate) fn dir(&self) -> String {
        match self.name.is_empty() {
            true => self.vmid.to_string(),
            false => format!("{}-{}", self.vmid, self.name),
        }
    }
}

pub(crate) fn unsupported(msg: impl Into<String>) -> Error {
    Error::new(abi::UNSUPPORTED, msg)
}

/// First entry of `pve://`: Commander opens its add-a-server form for it (the host never lists
/// it; `core::plugin` must use the same name). Every op on it is refused (INVALID).
pub const NEW_CONNECTION: &str = "<New connection>";

/// The [`NEW_CONNECTION`] pseudo dir (or below it) on the bookmark list.
pub(crate) fn is_new_connection(path: &str) -> bool {
    path.split('/').next() == Some(NEW_CONNECTION)
}

/// The error of every op on [`NEW_CONNECTION`].
pub(crate) fn new_connection_error() -> Error {
    Error::new(
        abi::INVALID,
        format!("pve: {NEW_CONNECTION} is not a folder: open it to add a Proxmox server"),
    )
}

/// `items`, all with `icon`.
fn iconed(items: Vec<Item>, icon: u32) -> Listed {
    items.into_iter().map(|i| (i, icon)).collect()
}

/// `items` without an icon hint.
pub(crate) fn plain(items: Vec<Item>) -> Listed {
    iconed(items, 0)
}

/// `<n> bytes`.
fn bytes(n: u64) -> String {
    format!("{n} bytes")
}

/// Properties rows; a row without a value is left out.
#[derive(Default)]
struct Rows(glue::Props);

impl Rows {
    fn add(&mut self, name: &str, v: Option<String>) {
        if let Some(v) = v {
            self.0.push((name.to_owned(), v));
        }
    }
}

pub(crate) fn not_found(path: &str) -> Error {
    Error::new(abi::NOT_FOUND, format!("pve: {path}: not found"))
}

fn file(name: String, size: u64, mtime: Option<i64>) -> Item {
    Item {
        name,
        kind: abi::KIND_FILE,
        size,
        mtime,
        link: false,
        ..Default::default()
    }
}

pub(crate) fn dirs<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<Item> {
    names
        .into_iter()
        .filter(|n| valid_name(n))
        .map(Item::dir)
        .collect()
}

/// A JSON array (anything else = empty).
pub(crate) fn arr(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        _ => Vec::new(),
    }
}

/// A vmid sent as a number or a string.
pub(crate) fn vmid_of(v: &Value) -> Option<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| v.as_str()?.parse().ok())
}

fn is_disk_ctype(c: &str) -> bool {
    matches!(c, "images" | "rootdir")
}

/// A content entry with backup protection on.
fn protected(e: &Value) -> bool {
    e["protected"].as_u64().is_some_and(|p| p != 0) || e["protected"].as_bool() == Some(true)
}

/// Name an overwrite is uploaded under before it replaces the target (keeps the extension
/// Proxmox checks per content type).
fn upload_part_name(name: &str) -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    format!("cmdr-part-{}-{n}-{name}", std::process::id())
}

/// Host cancel flag as a read error (stops a running upload).
struct CancelRead<'a, R> {
    inner: R,
    cancelled: &'a dyn Fn() -> bool,
}

impl<R: Read> Read for CancelRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match (self.cancelled)() {
            true => Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            )),
            false => self.inner.read(buf),
        }
    }
}

/// An open upload.
pub enum Writer {
    /// Spooled to a temp file, sent by `finish` (`POST .../upload`).
    Upload(Box<Upload>),
    Ssh(SshWriter),
    /// Into a guest's file system (+ the bookmark to edit when SSH is refused).
    /// The last field says why the bookmark's SSH password wasn't used.
    Guest(
        Box<dyn commander_plugin_abi::iofs::PluginWrite>,
        crate::ssh::SshCtx,
    ),
}

pub struct Upload {
    fs: Arc<Pve>,
    node: String,
    sid: String,
    ctype: String,
    name: String,
    file: std::fs::File,
    /// Overwrite of an existing file: its storage directory (the upload goes to a temp name,
    /// then `mv -f` over SSH replaces the target).
    replace_in: Option<String>,
    cancel: Cancel,
}

impl Writer {
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Writer::Upload(u) => u
                .file
                .write_all(data)
                .map_err(|e| Error::new(abi::IO, format!("pve: temp file: {e}"))),
            Writer::Ssh(s) => s.write(data),
            Writer::Guest(w, ctx) => w
                .write_all(data)
                .map_err(|e| crate::top::guest_error(e, ctx)),
        }
    }

    pub fn finish(self) -> Result<()> {
        match self {
            Writer::Upload(u) => u.finish(),
            Writer::Ssh(s) => s.finish(),
            Writer::Guest(w, ctx) => w.finish().map_err(|e| crate::top::guest_error(e, &ctx)),
        }
    }
}

impl Upload {
    fn finish(mut self) -> Result<()> {
        let up = match self.replace_in {
            Some(_) => upload_part_name(&self.name),
            None => self.name.clone(),
        };
        let r = self.send(&up);
        // An overwrite keeps the old file until the end; any failure (cancel during the
        // upload or its task included) removes the temp upload (best effort).
        if r.is_err() && self.replace_in.is_some() {
            let part = Vol {
                node: &self.node,
                sid: &self.sid,
                ctype: &self.ctype,
                name: &up,
            };
            if let Ok(e) = self.fs.find_volume(part) {
                let _ = self.fs.delete_volume(part, &e, &|| false);
            }
        }
        r
    }

    /// Upload as `up`, wait for the task; an overwrite then moves it over the target.
    fn send(&mut self, up: &str) -> Result<()> {
        let io = |e: std::io::Error| Error::new(abi::IO, format!("pve: temp file: {e}"));
        let len = self.file.stream_position().map_err(io)?;
        self.file.rewind().map_err(io)?;
        let c = self.fs.conn()?;
        let cancelled = &*self.cancel;
        let body = CancelRead {
            inner: &mut self.file,
            cancelled,
        };
        let task = c
            .api
            .upload(&self.node, &self.sid, &self.ctype, up, body, len)
            .map_err(|e| match cancelled() {
                true => Error::new(abi::CANCELLED, "cancelled"),
                false => e,
            })?;
        c.api.wait(&task, cancelled)?;
        let Some(dir) = &self.replace_in else {
            return Ok(());
        };
        match cancelled() {
            true => Err(Error::new(abi::CANCELLED, "cancelled")),
            false => c.ssh(&self.node)?.mv(dir, up, &self.name, true),
        }
    }
}

impl Pve {
    /// `config` = `pve://<bookmark>` (`pve://` = bookmark list, `pve://@test` = the host's
    /// connection test with the draft bookmark as the secret). A secret after
    /// `archive_url::SECRET_SEP` = the password the user typed after a `NEED_PASSPHRASE`.
    pub fn open(config: &str) -> Result<Self> {
        Self::open_with(config, config::bookmarks, None)
    }

    /// [`Pve::open`] with injected bookmarks and API base URL (tests).
    pub(crate) fn open_with(config: &str, marks: Marks, base: Option<String>) -> Result<Self> {
        let (mount, secret) = archive_url::split_secret(config);
        let name = mount
            .strip_prefix("pve://")
            .ok_or_else(|| Error::new(abi::INVALID, "pve: mount must be pve://..."))?
            .trim_end_matches('/');
        if name.is_empty() {
            return Ok(Self { conn: None, marks });
        }
        let test = name == config::TEST;
        let t = match test {
            true => config::parse_draft(secret.unwrap_or(""))
                .map_err(|m| Error::new(abi::INVALID, m))?,
            false => {
                let mut t = marks()
                    .map_err(|m| Error::new(abi::IO, m))?
                    .remove(name)
                    .ok_or_else(|| {
                        Error::new(
                            abi::NOT_FOUND,
                            format!("pve: no bookmark {name:?} in pve.toml"),
                        )
                    })?;
                if let Some(s) = secret {
                    t.secret = Some(Zeroizing::new(s.to_owned()));
                }
                t
            }
        };
        let api = match base {
            Some(b) => Api::at(&t, b),
            None => Api::new(&t),
        };
        // Log in now: a wrong password fails the mount (and asks), not a listing.
        let api = api.and_then(|a| a.login().map(|()| a)).map_err(|e| {
            match test && e.status == abi::NEED_PASSPHRASE {
                true => Error::new(
                    abi::AUTH,
                    format!(
                        "pve: login failed for {}: check the user and password",
                        t.account()
                    ),
                ),
                false => e,
            }
        })?;
        // Test connection: SSH too, when it is set up (key file or password).
        if test && t.ssh_configured() {
            let ssh = test_ssh().unwrap_or_else(|| {
                Ssh::new(&t.ssh_user, &t.host, t.identity.as_deref(), t.ssh_secret())
            });
            if let Err(why) = ssh.check_login() {
                return Err(Error::new(
                    abi::AUTH,
                    format!("pve: API OK, SSH failed: {why}"),
                ));
            }
        }
        let ssh_pass = t.ssh_secret();
        let ssh_note = ssh_pass.as_ref().and_then(|_| crate::ssh::password_note());
        Ok(Self {
            conn: Some(Conn {
                api: Arc::new(api),
                host: t.host,
                ssh_user: t.ssh_user,
                identity: t.identity,
                ssh_pass,
                ssh_note,
                edit: (!test).then(|| format!("pve://{name}")),
                ssh: Mutex::default(),
                agent_deadline: crate::top::AGENT_DEADLINE,
                bookmark: (!test).then(|| name.to_owned()),
                logins: crate::logins::Logins::default_file(),
                ct_targets: Mutex::default(),
                guests_snap: Mutex::default(),
                ha_snap: Mutex::default(),
            }),
            marks,
        })
    }

    #[cfg(test)]
    pub(crate) fn conn_mut(&mut self) -> Option<&mut Conn> {
        self.conn.as_mut()
    }

    pub(crate) fn conn(&self) -> Result<&Conn> {
        self.conn
            .as_ref()
            .ok_or_else(|| unsupported("pve: not on the bookmark list (open a bookmark first)"))
    }

    fn api(&self) -> Result<&Api> {
        Ok(&self.conn()?.api)
    }

    fn parse<'a>(&self, path: &'a str) -> Result<Loc<'a>> {
        path::parse(path).ok_or_else(|| not_found(path))
    }

    /// Storage content entries of one type (`volid`, `size`, `ctime`, `vmid`).
    fn volumes(&self, node: &str, sid: &str, ctype: &str) -> Result<Vec<Value>> {
        let v = self.api()?.get(&format!(
            "/nodes/{}/storage/{}/content?content={}",
            enc(node),
            enc(sid),
            enc(ctype)
        ))?;
        Ok(arr(v)
            .into_iter()
            .filter(|e| e["volid"].is_string())
            .filter(|e| e["content"].as_str().is_none_or(|c| c == ctype))
            .collect())
    }

    /// The content entry of a file.
    fn find_volume(&self, v: Vol) -> Result<Value> {
        self.volumes(v.node, v.sid, v.ctype)?
            .into_iter()
            .find(|e| path::vol_name(e["volid"].as_str().unwrap_or("")) == v.name)
            .ok_or_else(|| not_found(v.name))
    }

    fn guest_disks(&self, node: &str, g: Guest, vmid: u32) -> Result<Vec<Disk>> {
        let cfg = self
            .api()?
            .get(&format!("/nodes/{}/{}/{vmid}/config", enc(node), g.api()))?;
        let map = cfg.as_object().cloned().unwrap_or_default();
        Ok(path::disks(
            map.iter()
                .filter_map(|(k, v)| Some((k.as_str(), v.as_str()?))),
        ))
    }

    fn find_disk(&self, node: &str, g: Guest, vmid: u32, file: &str) -> Result<Disk> {
        self.guest_disks(node, g, vmid)?
            .into_iter()
            .find(|d| d.file() == file)
            .ok_or_else(|| not_found(file))
    }

    /// Every guest of the cluster (templates included), fresh (also refreshes the snapshot).
    pub(crate) fn guests(&self) -> Result<Vec<GuestInfo>> {
        let all = arr(self.api()?.get("/cluster/resources?type=vm")?);
        let v: Vec<GuestInfo> = all
            .iter()
            .filter_map(|r| {
                let kind = match r["type"].as_str()? {
                    "qemu" => Guest::Qemu,
                    "lxc" => Guest::Lxc,
                    _ => return None,
                };
                Some(GuestInfo {
                    vmid: vmid_of(&r["vmid"])?,
                    node: r["node"].as_str()?.to_owned(),
                    kind,
                    name: r["name"].as_str().unwrap_or("").to_owned(),
                    status: r["status"].as_str().unwrap_or("").to_owned(),
                    template: r["template"].as_u64().is_some_and(|t| t != 0),
                    raw: r.clone(),
                })
            })
            .collect();
        store(&self.conn()?.guests_snap, v.clone());
        Ok(v)
    }

    /// HA sid -> group (`/cluster/ha/resources`; empty if unreadable or groupless, PVE 9 has
    /// rules instead of groups).
    fn ha_groups(&self) -> Result<HashMap<String, String>> {
        cached(&self.conn()?.ha_snap, || {
            Ok(match self.api()?.get("/cluster/ha/resources") {
                Ok(v) => arr(v)
                    .iter()
                    .filter_map(|r| {
                        let g = r["group"].as_str().filter(|g| !g.is_empty())?;
                        Some((r["sid"].as_str()?.to_owned(), g.to_owned()))
                    })
                    .collect(),
                Err(_) => HashMap::new(),
            })
        })
    }

    /// Node and kind of guest `vmid`, anywhere in the cluster (`/cluster/resources`).
    fn guest_of(&self, vmid: u32) -> Result<Option<(String, Guest)>> {
        Ok(self
            .guests()?
            .into_iter()
            .find(|g| g.vmid == vmid)
            .map(|g| (g.node, g.kind)))
    }

    /// The guest whose config holds the volume of content entry `e`: its node, kind, vmid and
    /// disk.
    fn owner(&self, e: &Value) -> Result<Option<(String, Guest, u32, Disk)>> {
        let (Some(vmid), Some(volid)) = (vmid_of(&e["vmid"]), e["volid"].as_str()) else {
            return Ok(None);
        };
        let Some((node, g)) = self.guest_of(vmid)? else {
            return Ok(None);
        };
        let disk = self
            .guest_disks(&node, g, vmid)?
            .into_iter()
            .find(|d| d.volid == volid);
        Ok(disk.map(|d| (node, g, vmid, d)))
    }

    /// The server path of a volume (`/dev/pve/vm-100-disk-0`, `/var/lib/vz/...`).
    fn volume_path(&self, node: &str, volid: &str) -> Result<String> {
        let sid = path::vol_storage(volid)
            .ok_or_else(|| Error::new(abi::INVALID, format!("pve: bad volume id {volid:?}")))?;
        let info = self.api()?.get(&format!(
            "/nodes/{}/storage/{}/content/{}",
            enc(node),
            enc(sid),
            enc(volid)
        ))?;
        let p = info["path"].as_str().unwrap_or("");
        match path::safe_path(p) {
            true => Ok(p.to_owned()),
            false => Err(unsupported(format!(
                "pve: {volid} has no plain server path ({p:?}): raw access needs a dir, NFS, CIFS, LVM or ZFS storage"
            ))),
        }
    }

    /// Directory of `ctype` files on a directory storage.
    fn content_dir(&self, sid: &str, ctype: &str) -> Result<String> {
        let cfg = self.api()?.get(&format!("/storage/{}", enc(sid)))?;
        match (
            cfg["path"].as_str().filter(|p| path::safe_path(p)),
            path::content_dir(ctype),
        ) {
            (Some(p), Some(sub)) => Ok(format!("{}/{sub}", p.trim_end_matches('/'))),
            _ => Err(unsupported(format!(
                "pve: storage {sid} has no directory for {ctype} files"
            ))),
        }
    }

    fn delete_volume(&self, v: Vol, e: &Value, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let volid = e["volid"].as_str().unwrap_or("");
        let api = self.api()?;
        let task = api.delete(&format!(
            "/nodes/{}/storage/{}/content/{}",
            enc(v.node),
            enc(v.sid),
            enc(volid)
        ))?;
        api.wait(&task, cancelled)
    }

    /// Entries of a `_storage` folder (the bookmark list without a connection).
    pub(crate) fn items(&self, dir: &str) -> Result<Listed> {
        if self.conn.is_none() {
            return match dir {
                "" => {
                    let marks = (self.marks)().map_err(|m| Error::new(abi::IO, m))?;
                    let names = marks
                        .keys()
                        .map(String::as_str)
                        .filter(|n| *n != NEW_CONNECTION);
                    Ok(plain(dirs(std::iter::once(NEW_CONNECTION).chain(names))))
                }
                _ => Err(not_found(dir)),
            };
        }
        let api = self.api()?;
        Ok(match self.parse(dir)? {
            Loc::Root => {
                let nodes = arr(api.get("/nodes")?);
                let mut names: Vec<&str> =
                    nodes.iter().filter_map(|n| n["node"].as_str()).collect();
                names.sort_unstable();
                iconed(dirs(names), abi::ICON_SERVER)
            }
            Loc::Node(_) => plain(dirs(path::SECTIONS)),
            Loc::Storages(n) => {
                let st = arr(api.get(&format!("/nodes/{}/storage", enc(n)))?);
                let mut names: Vec<&str> =
                    st.iter().filter_map(|s| s["storage"].as_str()).collect();
                names.sort_unstable();
                iconed(dirs(names), abi::ICON_STORAGE)
            }
            Loc::Storage(n, s) => plain(dirs(self.storage_types(n, s)?)),
            Loc::Content(n, s, c) => {
                let files = self
                    .volumes(n, s, c)?
                    .iter()
                    .map(|e| {
                        let name = path::vol_name(e["volid"].as_str().unwrap_or(""));
                        let mtime = e["ctime"].as_i64().map(|t| t.saturating_mul(1_000_000_000));
                        file(name.to_owned(), e["size"].as_u64().unwrap_or(0), mtime)
                    })
                    .filter(|i| valid_name(&i.name))
                    .collect();
                match is_disk_ctype(c) {
                    true => iconed(files, abi::ICON_DISK),
                    false => plain(files),
                }
            }
            Loc::Guests(n, g) => {
                let mut gs: Vec<(u32, String)> =
                    arr(api.get(&format!("/nodes/{}/{}", enc(n), g.api()))?)
                        .iter()
                        .filter_map(|v| {
                            let id = vmid_of(&v["vmid"])?;
                            Some(match v["name"].as_str() {
                                Some(name) if !name.is_empty() => (id, format!("{id}-{name}")),
                                _ => (id, id.to_string()),
                            })
                        })
                        .collect();
                gs.sort_unstable();
                let icon = match g {
                    Guest::Qemu => abi::ICON_VM,
                    Guest::Lxc => abi::ICON_CONTAINER,
                };
                iconed(dirs(gs.iter().map(|(_, n)| n.as_str())), icon)
            }
            Loc::GuestDir(n, g, vmid) => iconed(
                self.guest_disks(n, g, vmid)?
                    .into_iter()
                    .map(|d| file(d.file(), d.size, None))
                    .collect(),
                abi::ICON_DISK,
            ),
            Loc::Volume(_) | Loc::Disk(..) => return Err(not_found(dir)),
        })
    }

    /// A node's storage entry (`/nodes/{n}/storage`: type, content, total, used, ...).
    fn storage_entry(&self, node: &str, sid: &str) -> Result<Value> {
        arr(self.api()?.get(&format!("/nodes/{}/storage", enc(node)))?)
            .into_iter()
            .find(|x| x["storage"].as_str() == Some(sid))
            .ok_or_else(|| not_found(&format!("{node}/storage/{sid}")))
    }

    /// The content-type folders of a storage.
    fn storage_types(&self, node: &str, sid: &str) -> Result<Vec<&'static str>> {
        let e = self.storage_entry(node, sid)?;
        Ok(path::content_types(e["content"].as_str().unwrap_or("")))
    }

    /// `_storage` folder size from the API listings: a content folder, a whole storage (its
    /// content folders), a guest's disks. Other levels: `None` (the host walks the listings).
    pub(crate) fn storage_dir_size(
        &self,
        p: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Option<Result<(u64, u64)>> {
        let sum = |v: &[Value]| {
            let bytes = v
                .iter()
                .map(|e| e["size"].as_u64().unwrap_or(0))
                .sum::<u64>();
            (v.len() as u64, bytes)
        };
        let loc = match self.parse(p) {
            Ok(l) => l,
            Err(e) => return Some(Err(e)),
        };
        Some(match loc {
            Loc::Content(n, s, c) => self.volumes(n, s, c).map(|v| sum(&v)),
            Loc::Storage(n, s) => (|| {
                let mut total = (0, 0);
                for c in self.storage_types(n, s)? {
                    if cancelled() {
                        return Err(Error::new(abi::CANCELLED, "cancelled"));
                    }
                    let (f, b) = sum(&self.volumes(n, s, c)?);
                    total = (total.0 + f, total.1 + b);
                }
                Ok(total)
            })(),
            Loc::GuestDir(n, g, vmid) => self
                .guest_disks(n, g, vmid)
                .map(|d| (d.len() as u64, d.iter().map(|d| d.size).sum())),
            _ => return None,
        })
    }

    /// `_storage` Properties rows: a file (volume), a guest disk, a storage, a guest folder.
    /// Other levels: `None` (host rows).
    pub(crate) fn storage_properties(&self, p: &str) -> Option<Result<glue::Props>> {
        let loc = match self.parse(p) {
            Ok(l) => l,
            Err(e) => return Some(Err(e)),
        };
        Some(match loc {
            Loc::Volume(v) => (|| {
                let e = self.find_volume(v)?;
                let volid = e["volid"].as_str().unwrap_or("").to_owned();
                let mut rows = Rows::default();
                rows.add("Volume ID", Some(volid.clone()));
                rows.add("Node", Some(v.node.into()));
                rows.add("Storage", Some(v.sid.into()));
                rows.add("Content", Some(v.ctype.into()));
                rows.add("Format", e["format"].as_str().map(Into::into));
                rows.add("Size", e["size"].as_u64().map(bytes));
                rows.add("Created", e["ctime"].as_i64().map(shfs::utc_text));
                rows.add("VMID", vmid_of(&e["vmid"]).map(|v| v.to_string()));
                rows.add("Notes", e["notes"].as_str().map(Into::into));
                rows.add("Protected", protected(&e).then(|| "yes".into()));
                rows.add("Server path", self.volume_path(v.node, &volid).ok());
                Ok(rows.0)
            })(),
            Loc::Disk(n, g, vmid, f) => (|| {
                let d = self.find_disk(n, g, vmid, f)?;
                let mut rows = Rows::default();
                rows.add("Config key", Some(d.key.clone()));
                rows.add("Volume ID", Some(d.volid.clone()));
                rows.add("Guest", Some(format!("{} {vmid}", g.api())));
                rows.add("Node", Some(n.into()));
                rows.add("Format", Some(d.fmt.into()));
                rows.add("Size", (d.size > 0).then(|| bytes(d.size)));
                rows.add("Server path", self.volume_path(n, &d.volid).ok());
                Ok(rows.0)
            })(),
            Loc::Storage(n, s) => (|| {
                let e = self.storage_entry(n, s)?;
                let yes = |k: &str| {
                    Some(
                        match e[k].as_u64().is_some_and(|x| x != 0) || e[k] == true {
                            true => "yes",
                            false => "no",
                        }
                        .into(),
                    )
                };
                let mut rows = Rows::default();
                rows.add("Storage", Some(s.into()));
                rows.add("Node", Some(n.into()));
                rows.add("Type", e["type"].as_str().map(Into::into));
                rows.add("Content", e["content"].as_str().map(Into::into));
                rows.add("Shared", yes("shared"));
                rows.add("Active", yes("active"));
                rows.add("Total", e["total"].as_u64().map(bytes));
                rows.add("Used", e["used"].as_u64().map(bytes));
                rows.add("Available", e["avail"].as_u64().map(bytes));
                Ok(rows.0)
            })(),
            Loc::GuestDir(_, _, vmid) => self.guest_rows(vmid),
            _ => return None,
        })
    }

    /// Properties rows of guest `vmid` (the `/cluster/resources` snapshot; the HA group list
    /// only for an HA-managed guest).
    pub(crate) fn guest_rows(&self, vmid: u32) -> Result<glue::Props> {
        let g = cached(&self.conn()?.guests_snap, || self.guests())?
            .into_iter()
            .find(|g| g.vmid == vmid)
            .ok_or_else(|| not_found(&vmid.to_string()))?;
        let r = &g.raw;
        let mut rows = Rows::default();
        rows.add("Name", Some(g.name.clone()).filter(|n| !n.is_empty()));
        rows.add("VMID", Some(vmid.to_string()));
        rows.add(
            "Type",
            Some(
                match g.kind {
                    Guest::Qemu => "VM (QEMU)",
                    Guest::Lxc => "Container (LXC)",
                }
                .into(),
            ),
        );
        rows.add("Node", Some(g.node.clone()));
        rows.add("Status", Some(g.status.clone()).filter(|s| !s.is_empty()));
        rows.add("Template", g.template.then(|| "yes".into()));
        rows.add("CPUs", r["maxcpu"].as_u64().map(|c| c.to_string()));
        rows.add("Memory", r["maxmem"].as_u64().map(bytes));
        rows.add("Disk", r["maxdisk"].as_u64().map(bytes));
        rows.add(
            "Uptime",
            r["uptime"]
                .as_u64()
                .filter(|u| *u > 0)
                .map(|u| format!("{u} s")),
        );
        rows.add(
            "Tags",
            r["tags"].as_str().filter(|t| !t.is_empty()).map(Into::into),
        );
        let text = |k: &str| r[k].as_str().filter(|t| !t.is_empty()).map(String::from);
        rows.add("Pool", text("pool"));
        if let Some(state) = text("hastate") {
            let sid = match g.kind {
                Guest::Qemu => format!("vm:{vmid}"),
                Guest::Lxc => format!("ct:{vmid}"),
            };
            rows.add("HA group", self.ha_groups()?.remove(&sid));
            rows.add("HA state", Some(state));
        }
        Ok(rows.0)
    }

    pub(crate) fn storage_stat(&self, path: &str) -> Result<Item> {
        if path.is_empty() {
            return Ok(Item::dir(""));
        }
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
        self.items(parent)?
            .into_iter()
            .map(|(i, _)| i)
            .find(|i| i.name == name)
            .ok_or_else(|| not_found(path))
    }

    pub(crate) fn storage_reader(
        &self,
        p: &str,
        offset: u64,
        cancel: Option<Cancel>,
    ) -> Result<Box<dyn Read + Send>> {
        let c = self.conn()?;
        let (node, volid) = match self.parse(p)? {
            Loc::Volume(v) => {
                let e = self.find_volume(v)?;
                (v.node, e["volid"].as_str().unwrap_or("").to_owned())
            }
            Loc::Disk(n, g, vmid, f) => (n, self.find_disk(n, g, vmid, f)?.volid),
            _ => return Err(unsupported(format!("pve: {p} is a folder"))),
        };
        let path = self.volume_path(node, &volid)?;
        c.ssh(node)?
            .reader(&path, offset, &crate::ssh::flag(cancel))
    }

    pub(crate) fn storage_writer(
        self: &Arc<Self>,
        p: &str,
        overwrite: bool,
        cancel: Cancel,
    ) -> Result<Writer> {
        let c = self.conn()?;
        let v = match self.parse(p)? {
            Loc::Volume(v) => v,
            Loc::Disk(..) => {
                return Err(unsupported(
                    "pve: writing VM / container disks is not supported (it would overwrite a live disk)",
                ));
            }
            _ => {
                return Err(unsupported(
                    "pve: files can only be created in a storage folder (<node>/storage/<storage>/<type>/)",
                ));
            }
        };
        let route = path::write_route(v.ctype);
        if route == Route::Unsupported {
            return Err(unsupported(format!(
                "pve: writing {} volumes is not supported (VM / container disks)",
                v.ctype
            )));
        }
        if !path::safe_name(v.name) {
            return Err(Error::new(
                abi::INVALID,
                "pve: file names here may only use A-Z a-z 0-9 . _ + - (Proxmox renames others)",
            ));
        }
        if v.ctype == "backup" && !path::vzdump_name(v.name) {
            return Err(Error::new(
                abi::INVALID,
                "pve: backup files must keep their vzdump name (vzdump-<qemu|lxc>-<vmid>-<YYYY_MM_DD-HH_MM_SS>.<ext>)",
            ));
        }
        let exists = match self.find_volume(v) {
            Ok(e) if protected(&e) => {
                return Err(Error::new(abi::DENIED, format!("pve: {p} is protected")));
            }
            Ok(_) if !overwrite => return Err(Error::new(abi::EXISTS, format!("pve: {p} exists"))),
            Ok(_) => true,
            Err(e) if e.status == abi::NOT_FOUND => false,
            Err(e) => return Err(e),
        };
        Ok(match route {
            Route::Ssh => {
                let dir = self.content_dir(v.sid, v.ctype)?;
                let ssh = c.ssh(v.node)?;
                Writer::Ssh(ssh.writer(&dir, &part_name(v.name), v.name, overwrite)?)
            }
            _ => Writer::Upload(Box::new(Upload {
                fs: Arc::clone(self),
                node: v.node.into(),
                sid: v.sid.into(),
                ctype: v.ctype.into(),
                name: v.name.into(),
                file: tempfile::tempfile()
                    .map_err(|e| Error::new(abi::IO, format!("pve: temp file: {e}")))?,
                replace_in: match exists {
                    true => Some(self.content_dir(v.sid, v.ctype)?),
                    false => None,
                },
                cancel,
            })),
        })
    }

    pub(crate) fn storage_remove_file(&self, p: &str) -> Result<()> {
        self.conn()?;
        let v = match self.parse(p)? {
            Loc::Volume(v) => v,
            Loc::Disk(..) => {
                return Err(unsupported(
                    "pve: VM / container disks can't be deleted here (detach the disk in Proxmox first)",
                ));
            }
            _ => return Err(unsupported("pve: only storage files can be deleted")),
        };
        let e = self.find_volume(v)?;
        // Like the web UI: a disk volume of a guest that exists anywhere in the cluster stays.
        if is_disk_ctype(v.ctype)
            && let Some(vmid) = vmid_of(&e["vmid"])
            && let Some((node, g)) = self.guest_of(vmid)?
        {
            return Err(Error::new(
                abi::DENIED,
                format!(
                    "pve: {p} belongs to {} {vmid} on node {node}: detach or remove it in Proxmox first",
                    g.api()
                ),
            ));
        }
        self.delete_volume(v, &e, &|| false)
    }

    pub(crate) fn storage_rename(
        &self,
        from: &str,
        to: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let c = self.conn()?;
        let b = match self.parse(to)? {
            Loc::Volume(b) => b,
            _ => return Err(rename_unsupported()),
        };
        match self.parse(from)? {
            Loc::Volume(a) if (a.node, a.sid, a.ctype) == (b.node, b.sid, b.ctype) => {
                if path::content_dir(a.ctype).is_none() || a.ctype == "backup" {
                    return Err(rename_unsupported());
                }
                if !path::safe_name(b.name) {
                    return Err(Error::new(
                        abi::INVALID,
                        "pve: file names here may only use A-Z a-z 0-9 . _ + -",
                    ));
                }
                let e = self.find_volume(a)?;
                if protected(&e) {
                    return Err(Error::new(abi::DENIED, format!("pve: {from} is protected")));
                }
                let p = self.volume_path(a.node, e["volid"].as_str().unwrap_or(""))?;
                let (dir, old) = p.rsplit_once('/').ok_or_else(rename_unsupported)?;
                c.ssh(a.node)?.mv(dir, old, b.name, false)
            }
            Loc::Volume(a) if is_disk_ctype(a.ctype) && is_disk_ctype(b.ctype) => {
                let e = self.find_volume(a)?;
                let (node, g, vmid, d) = self.owner(&e)?.ok_or_else(|| {
                    unsupported(format!(
                        "pve: {from} is not attached to a VM or container (Proxmox moves only attached disks)"
                    ))
                })?;
                self.move_disk(&node, g, vmid, &d, b, cancelled)
            }
            Loc::Disk(n, g, vmid, f) if is_disk_ctype(b.ctype) => {
                let d = self.find_disk(n, g, vmid, f)?;
                self.move_disk(n, g, vmid, &d, b, cancelled)
            }
            _ => Err(rename_unsupported()),
        }
    }

    /// Guest disk `d` to storage `to.sid` (`move_disk` / `move_volume`, source deleted).
    fn move_disk(
        &self,
        node: &str,
        g: Guest,
        vmid: u32,
        d: &Disk,
        to: Vol,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        if node != to.node {
            return Err(unsupported(
                "pve: disks move only between storages of the same node",
            ));
        }
        if path::vol_storage(&d.volid) == Some(to.sid) {
            return Err(unsupported(format!(
                "pve: {} is already on storage {}",
                d.key, to.sid
            )));
        }
        let (call, key) = match g {
            Guest::Qemu => ("move_disk", "disk"),
            Guest::Lxc => ("move_volume", "volume"),
        };
        let api = self.api()?;
        let task = api.post(
            &format!("/nodes/{}/{}/{vmid}/{call}", enc(node), g.api()),
            &[(key, &d.key), ("storage", to.sid), ("delete", "1")],
        )?;
        api.wait(&task, cancelled)
    }
}

pub(crate) fn no_folders() -> Error {
    unsupported(
        "pve: folders here are Proxmox objects (nodes, storages, guests): they can't be created or removed",
    )
}

fn rename_unsupported() -> Error {
    unsupported(
        "pve: rename works only inside one storage folder (iso, vztmpl, snippets, import), \
         or moves a VM / container disk to another storage's images folder on the same node",
    )
}

#[cfg(test)]
mod tests;

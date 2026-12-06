//! The `vc://` tree over [`crate::soap`]:
//!
//! ```text
//! vc://                                  <New connection> + the vc.toml bookmarks
//! vc://<bm>/                             datacenters
//! vc://<bm>/<dc>/                        datastores/  vms/
//! vc://<bm>/<dc>/datastores/<ds>/...     datastore files
//! vc://<bm>/<dc>/vms/<vm>/               the VM's files (on its datastores) + guest/
//! vc://<bm>/<dc>/vms/<vm>/guest/...      the guest OS files (VMware Tools; Windows: C/, D/, ...)
//! ```
//!
//! Datastore files: listing = `HostDatastoreBrowser.SearchDatastore_Task`, bytes = the
//! `/folder` HTTP endpoint (ranged GET, PUT), mkdir / delete / move = `FileManager`, except
//! virtual disk descriptors (`x.vmdk`): delete / move = `VirtualDiskManager` (the disk's
//! extents go with it). Guest files: `GuestOperationsManager` (`ListFilesInGuest`,
//! `InitiateFileTransfer{From,To}Guest`, `MakeDirectoryInGuest`, `Delete*InGuest`,
//! `Move*InGuest`) with the bookmark's guest login. Uploads go to a part name first and are
//! moved over the target at the end (an aborted upload leaves nothing at the target).
//!
//! ponytail: not supported (each refused with UNSUPPORTED or skipped):
//! - datacenters inside inventory folders: `dcPath` is the datacenter name (nested ones fail
//!   the `/folder` transfers); VMs and datastores are found anywhere below their datacenter.
//! - two VMs with one name in a datacenter (different folders): the first one is shown.
//! - renaming / creating datacenters, datastores, VMs, folders in `vms/<vm>/` (inventory, not
//!   files); moves between a guest and a datastore or between VMs (the host copies instead).
//! - folder size / properties: the host's own (it walks the listing).
//!
//! ponytail: cost ceilings, fine for labs and mid-size vCenters: `vms/` and a VM folder fetch
//! every VM's layoutEx (fetch `name` alone for `vms/` if thousands of VMs feel slow); a
//! datastore stat lists its parent (a SearchDatastore per stat: O(n²) tasks for a big folder
//! copy; a matchPattern of the name if it shows).
use crate::config::{self, Bookmarks, Target};
use crate::soap::{Client, Mo, Obj, X, el};
use commander_plugin_abi::auth::Expired;
use commander_plugin_abi::glue::{Cancel, Error, Item, Result, part_name, valid_name};
use commander_plugin_abi::{self as abi, archive_url};
use std::collections::HashMap;
use std::io::{Read, Seek, Write};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub type Lister = std::vec::IntoIter<Item>;

type Marks = fn() -> std::result::Result<Bookmarks, String>;

/// How long an inventory answer is reused (a listing of its parent refreshes it).
const INV_TTL: Duration = Duration::from_secs(10);

/// First entry of `vc://`: Commander opens its add-a-server form for it (the host never lists
/// it; `core::plugin` uses the same name). Every op on it is refused (INVALID).
pub const NEW_CONNECTION: &str = "<New connection>";

const DATASTORES: &str = "datastores";
const VMS: &str = "vms";
const GUEST: &str = "guest";

fn new_connection_error() -> Error {
    Error::new(
        abi::INVALID,
        format!("vc: {NEW_CONNECTION} is not a folder: open it to add a vCenter server"),
    )
}

pub(crate) fn not_found(path: &str) -> Error {
    Error::new(abi::NOT_FOUND, format!("vc: {path}: not found"))
}

fn unsupported(msg: &str) -> Error {
    Error::new(abi::UNSUPPORTED, format!("vc: {msg}"))
}

fn never() -> bool {
    false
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

/// Percent-encode everything but RFC 3986 unreserved chars (and `/` when `slash`).
fn pct(s: &str, slash: bool) -> String {
    s.bytes().fold(String::new(), |mut o, b| {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                o.push(b as char)
            }
            b'/' if slash => o.push('/'),
            _ => o.push_str(&format!("%{b:02X}")),
        }
        o
    })
}

/// Last `/` segment and the rest (`""` parent at the top).
fn split_last(p: &str) -> (&str, &str) {
    p.rsplit_once('/').unwrap_or(("", p))
}

/// A virtual disk descriptor (`x.vmdk`, not one of its extents / sidecars)?
fn is_descriptor(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".vmdk") else {
        return false;
    };
    let extent = ["-flat", "-delta", "-sesparse", "-ctk", "-rdm", "-rdmp"]
        .iter()
        .any(|s| stem.ends_with(s));
    // Split sparse extents: `x-s001.vmdk`.
    let split = stem.len() > 5
        && stem.as_bytes()[stem.len() - 5..stem.len() - 3] == *b"-s"
        && stem[stem.len() - 3..].bytes().all(|b| b.is_ascii_digit());
    !extent && !split
}

/// Where a path points (`vc://<bm>/` relative).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Loc<'a> {
    /// The datacenter list.
    Top,
    Dc(&'a str),
    Datastores(&'a str),
    Vms(&'a str),
    /// A datastore path (`rel` "" = its root).
    Ds {
        dc: &'a str,
        ds: &'a str,
        rel: &'a str,
    },
    Vm {
        dc: &'a str,
        vm: &'a str,
    },
    VmFile {
        dc: &'a str,
        vm: &'a str,
        name: &'a str,
    },
    /// A guest path (`rel` "" = the guest root).
    Guest {
        dc: &'a str,
        vm: &'a str,
        rel: &'a str,
    },
}

pub(crate) fn parse(path: &str) -> Option<Loc<'_>> {
    if path.is_empty() {
        return Some(Loc::Top);
    }
    let mut it = path.splitn(4, '/');
    let dc = it.next()?;
    let Some(kind) = it.next() else {
        return Some(Loc::Dc(dc));
    };
    let (name, rest) = (it.next(), it.next());
    Some(match (kind, name, rest) {
        (DATASTORES, None, _) => Loc::Datastores(dc),
        (DATASTORES, Some(ds), rel) => Loc::Ds {
            dc,
            ds,
            rel: rel.unwrap_or(""),
        },
        (VMS, None, _) => Loc::Vms(dc),
        (VMS, Some(vm), None) => Loc::Vm { dc, vm },
        (VMS, Some(vm), Some(r)) => match r.split_once('/') {
            _ if r == GUEST => Loc::Guest { dc, vm, rel: "" },
            Some((GUEST, rel)) => Loc::Guest { dc, vm, rel },
            None => Loc::VmFile { dc, vm, name: r },
            Some(_) => return None,
        },
        _ => return None,
    })
}

/// `[ds] rel` -> (ds, rel).
fn split_ds_path(p: &str) -> Option<(&str, &str)> {
    let (ds, rel) = p.strip_prefix('[')?.split_once(']')?;
    Some((ds, rel.trim_start()))
}

/// One datastore.
#[derive(Debug, Clone)]
pub(crate) struct Ds {
    name: String,
    browser: Mo,
}

/// One VM.
#[derive(Debug, Clone)]
pub(crate) struct Vm {
    name: String,
    mo: Mo,
    /// `([ds] path, size)` of its files (layoutEx).
    files: Vec<(String, u64)>,
    /// `[ds] dir/x.vmx`.
    vmx: String,
    tools: bool,
    windows: bool,
    /// Guest drive roots (`C:\`), Windows only.
    drives: Vec<String>,
}

impl Vm {
    fn of(o: &Obj) -> Option<Vm> {
        let name = o.str("name");
        valid_name(name).then(|| Vm {
            name: name.to_owned(),
            mo: o.mo.clone(),
            files: o
                .get("layoutEx.file")
                .map(|f| {
                    f.kids
                        .iter()
                        .map(|k| (k.str("name").to_owned(), k.str("size").parse().unwrap_or(0)))
                        .collect()
                })
                .unwrap_or_default(),
            vmx: o.str("config.files.vmPathName").to_owned(),
            tools: o.str("guest.toolsRunningStatus") == "guestToolsRunning",
            windows: o.str("guest.guestFamily") == "windowsGuest",
            drives: o
                .get("guest.disk")
                .map(|d| {
                    d.kids
                        .iter()
                        .map(|k| k.str("diskPath").to_owned())
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// Its file named `name` (first by that base name).
    fn file(&self, name: &str) -> Option<&(String, u64)> {
        self.files.iter().find(|(p, _)| {
            p.rsplit('/')
                .next()
                .and_then(|b| split_ds_path(b).map_or(Some(b), |(_, r)| Some(r)))
                == Some(name)
        })
    }

    /// Base names of its files (first of each).
    fn file_items(&self) -> Vec<Item> {
        let mut out: Vec<Item> = Vec::new();
        for (p, size) in &self.files {
            let base = split_ds_path(p).map_or(p.as_str(), |(_, r)| r);
            let base = base.rsplit('/').next().unwrap_or(base);
            if valid_name(base) && !out.iter().any(|i| i.name == base) {
                out.push(file(base.to_owned(), *size, None));
            }
        }
        out
    }
}

/// Datacenters: (name, reference).
type Dcs = Vec<(String, Mo)>;

/// A datacenter's inventory, fetched per kind on first use.
#[derive(Default)]
struct DcInv {
    ds: Option<(Instant, Arc<Vec<Ds>>)>,
    vms: Option<(Instant, Arc<Vec<Vm>>)>,
}

/// One logged-in server.
pub(crate) struct Conn {
    pub(crate) cl: Client,
    guest_user: String,
    guest_pass: Option<Zeroizing<String>>,
    /// `vc://<bookmark>` to edit when the guest login is missing / refused (none for `@test`).
    edit: Option<String>,
    dcs: Mutex<Option<(Instant, Arc<Dcs>)>>,
    inv: Mutex<HashMap<String, DcInv>>,
    guest_files: OnceLock<Mo>,
}

/// A datastore file / folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DsPath {
    dc: String,
    dc_mo: Mo,
    ds: String,
    browser: Mo,
    /// '/'-separated, "" = the datastore root.
    rel: String,
}

impl DsPath {
    /// `[ds] rel`.
    fn name(&self) -> String {
        match self.rel.is_empty() {
            true => format!("[{}]", self.ds),
            false => format!("[{}] {}", self.ds, self.rel),
        }
    }

    fn url(&self, origin: &str) -> String {
        format!(
            "{origin}/folder/{}?dcPath={}&dsName={}",
            pct(&self.rel, true),
            pct(&self.dc, false),
            pct(&self.ds, false)
        )
    }

    fn base(&self) -> &str {
        split_last(&self.rel).1
    }

    fn with_rel(&self, rel: String) -> DsPath {
        DsPath {
            rel,
            ..self.clone()
        }
    }

    fn parent(&self) -> DsPath {
        self.with_rel(split_last(&self.rel).0.to_owned())
    }
}

/// A guest file / folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GuestPath {
    vm: Mo,
    vm_name: String,
    windows: bool,
    /// The OS path ("" = the drive list of a Windows guest).
    os: String,
}

impl GuestPath {
    fn of(vm: &Vm, rel: &str) -> GuestPath {
        let os = match vm.windows {
            false => format!("/{rel}"),
            true if rel.is_empty() => String::new(),
            true => {
                let (drive, rest) = rel.split_once('/').unwrap_or((rel, ""));
                format!("{drive}:\\{}", rest.replace('/', "\\"))
            }
        };
        GuestPath {
            vm: vm.mo.clone(),
            vm_name: vm.name.clone(),
            windows: vm.windows,
            os,
        }
    }

    fn sep(&self) -> char {
        if self.windows { '\\' } else { '/' }
    }

    /// (parent folder, base name); `None` at a root.
    fn split(&self) -> Option<(GuestPath, String)> {
        let t = self.os.trim_end_matches(self.sep());
        let (dir, base) = t.rsplit_once(self.sep())?;
        if base.is_empty() {
            return None;
        }
        let dir = match dir.is_empty() || dir.ends_with(':') {
            true => format!("{dir}{}", self.sep()),
            false => dir.to_owned(),
        };
        Some((
            GuestPath {
                os: dir,
                ..self.clone()
            },
            base.to_owned(),
        ))
    }
}

/// What a path resolves to.
enum At {
    /// An inventory folder (top, datacenter, `datastores`, `vms`, a VM, a Windows drive list).
    Virtual,
    Ds(DsPath),
    Guest(GuestPath),
}

pub struct Vc {
    /// `None` = the `vc://` top (bookmark list).
    pub(crate) conn: Option<Conn>,
    marks: Marks,
}

impl Vc {
    /// `config` = `vc://<bookmark>` (`vc://` = bookmark list, `vc://@test` = the host's
    /// connection test with the draft bookmark as the secret). A secret after
    /// `archive_url::SECRET_SEP` = the password typed after a `NEED_PASSPHRASE`.
    pub fn open(config: &str) -> Result<Self> {
        Self::open_with(config, config::bookmarks, None)
    }

    /// [`Vc::open`] with injected bookmarks and server origin (tests).
    pub(crate) fn open_with(config: &str, marks: Marks, origin: Option<String>) -> Result<Self> {
        let (mount, secret) = archive_url::split_secret(config);
        let name = mount
            .strip_prefix("vc://")
            .ok_or_else(|| Error::new(abi::INVALID, "vc: mount must be vc://..."))?
            .trim_end_matches('/');
        if name.is_empty() {
            return Ok(Self { conn: None, marks });
        }
        let test = name == config::TEST;
        let t: Target = match test {
            true => config::parse_draft(secret.unwrap_or(""))
                .map_err(|m| Error::new(abi::INVALID, m))?,
            false => {
                let mut t = marks()
                    .map_err(|m| Error::new(abi::IO, m))?
                    .remove(name)
                    .ok_or_else(|| {
                        Error::new(
                            abi::NOT_FOUND,
                            format!("vc: no bookmark {name:?} in vc.toml"),
                        )
                    })?;
                if let Some(s) = secret {
                    t.password = Some(Zeroizing::new(s.to_owned()));
                }
                t
            }
        };
        let cl = match origin {
            Some(o) => Client::at(&t, o),
            None => Client::new(&t),
        };
        // Log in now: a wrong password fails the mount (and asks), not a listing.
        let cl = cl.and_then(|c| c.login().map(|()| c)).map_err(|e| {
            match test && e.status == abi::NEED_PASSPHRASE {
                true => Error::new(
                    abi::AUTH,
                    format!(
                        "vc: login failed for {}: check the user and password",
                        t.account()
                    ),
                ),
                false => e,
            }
        })?;
        Ok(Self {
            conn: Some(Conn {
                cl,
                guest_user: t.guest_user,
                guest_pass: t.guest_password,
                edit: (!test).then(|| format!("vc://{name}")),
                dcs: Mutex::default(),
                inv: Mutex::default(),
                guest_files: OnceLock::new(),
            }),
            marks,
        })
    }

    pub(crate) fn conn(&self) -> Result<&Conn> {
        self.conn
            .as_ref()
            .ok_or_else(|| unsupported("not on the bookmark list (open a bookmark first)"))
    }

    // --- inventory -------------------------------------------------------------------------

    fn dcs(&self, fresh: bool) -> Result<Arc<Dcs>> {
        let c = self.conn()?;
        let mut g = c.dcs.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, v)) = g.as_ref()
            && !fresh
            && at.elapsed() < INV_TTL
        {
            return Ok(Arc::clone(v));
        }
        let root = c.cl.sc()?.root.clone();
        let v: Vec<(String, Mo)> =
            c.cl.collect(&root, "Datacenter", &["name"])?
                .into_iter()
                .filter(|o| valid_name(o.str("name")))
                .map(|o| (o.str("name").to_owned(), o.mo))
                .collect();
        let v = Arc::new(v);
        *g = Some((Instant::now(), Arc::clone(&v)));
        Ok(v)
    }

    fn dc_mo(&self, dc: &str) -> Result<Mo> {
        let find = |v: &[(String, Mo)]| v.iter().find(|(n, _)| n == dc).map(|(_, m)| m.clone());
        match find(&self.dcs(false)?) {
            Some(m) => Ok(m),
            None => find(&self.dcs(true)?).ok_or_else(|| not_found(dc)),
        }
    }

    fn datastores(&self, dc: &str, fresh: bool) -> Result<Arc<Vec<Ds>>> {
        let c = self.conn()?;
        if let Some((at, v)) = c
            .inv
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(dc)
            .and_then(|i| i.ds.as_ref())
            && !fresh
            && at.elapsed() < INV_TTL
        {
            return Ok(Arc::clone(v));
        }
        let mo = self.dc_mo(dc)?;
        let v: Vec<Ds> =
            c.cl.collect(&mo, "Datastore", &["name", "browser"])?
                .into_iter()
                .filter(|o| valid_name(o.str("name")))
                .filter_map(|o| {
                    Some(Ds {
                        name: o.str("name").to_owned(),
                        browser: o.get("browser").map(|b| Mo::new(&b.mo_ty, &b.text))?,
                    })
                })
                .collect();
        let v = Arc::new(v);
        let mut g = c.inv.lock().unwrap_or_else(PoisonError::into_inner);
        g.entry(dc.to_owned()).or_default().ds = Some((Instant::now(), Arc::clone(&v)));
        Ok(v)
    }

    fn vms(&self, dc: &str, fresh: bool) -> Result<Arc<Vec<Vm>>> {
        let c = self.conn()?;
        if let Some((at, v)) = c
            .inv
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(dc)
            .and_then(|i| i.vms.as_ref())
            && !fresh
            && at.elapsed() < INV_TTL
        {
            return Ok(Arc::clone(v));
        }
        let mo = self.dc_mo(dc)?;
        let props = [
            "name",
            "layoutEx.file",
            "config.files.vmPathName",
            "guest.toolsRunningStatus",
            "guest.guestFamily",
            "guest.disk",
        ];
        let mut v: Vec<Vm> = Vec::new();
        for vm in
            c.cl.collect(&mo, "VirtualMachine", &props)?
                .iter()
                .filter_map(Vm::of)
        {
            if !v.iter().any(|x| x.name == vm.name) {
                v.push(vm);
            }
        }
        let v = Arc::new(v);
        let mut g = c.inv.lock().unwrap_or_else(PoisonError::into_inner);
        g.entry(dc.to_owned()).or_default().vms = Some((Instant::now(), Arc::clone(&v)));
        Ok(v)
    }

    fn ds_path(&self, dc: &str, ds: &str, rel: &str) -> Result<DsPath> {
        let find = |v: &[Ds]| v.iter().find(|d| d.name == ds).cloned();
        let d = match find(&self.datastores(dc, false)?) {
            Some(d) => d,
            None => find(&self.datastores(dc, true)?).ok_or_else(|| not_found(ds))?,
        };
        Ok(DsPath {
            dc: dc.to_owned(),
            dc_mo: self.dc_mo(dc)?,
            ds: d.name,
            browser: d.browser,
            rel: rel.to_owned(),
        })
    }

    fn vm(&self, dc: &str, vm: &str) -> Result<Vm> {
        let find = |v: &[Vm]| v.iter().find(|x| x.name == vm).cloned();
        match find(&self.vms(dc, false)?) {
            Some(v) => Ok(v),
            None => find(&self.vms(dc, true)?).ok_or_else(|| not_found(vm)),
        }
    }

    /// Resolve `path` (below a bookmark).
    fn at(&self, path: &str) -> Result<At> {
        match parse(path).ok_or_else(|| not_found(path))? {
            Loc::Top => Ok(At::Virtual),
            Loc::Dc(dc) => self.dc_mo(dc).map(|_| At::Virtual),
            Loc::Datastores(dc) | Loc::Vms(dc) => self.dc_mo(dc).map(|_| At::Virtual),
            Loc::Ds { dc, ds, rel } => self.ds_path(dc, ds, rel).map(At::Ds),
            Loc::Vm { dc, vm } => self.vm(dc, vm).map(|_| At::Virtual),
            Loc::VmFile { dc, vm, name } => {
                let v = self.vm(dc, vm)?;
                // A VM file, else a new file next to its .vmx.
                let full = match v.file(name) {
                    Some((p, _)) => p.clone(),
                    None => {
                        let (ds, rel) = split_ds_path(&v.vmx).ok_or_else(|| not_found(path))?;
                        let dir = split_last(rel).0;
                        match dir.is_empty() {
                            true => format!("[{ds}] {name}"),
                            false => format!("[{ds}] {dir}/{name}"),
                        }
                    }
                };
                let (ds, rel) = split_ds_path(&full).ok_or_else(|| not_found(path))?;
                self.ds_path(dc, ds, rel).map(At::Ds)
            }
            Loc::Guest { dc, vm, rel } => {
                let v = self.vm(dc, vm)?;
                if !v.tools {
                    return Err(Error::new(
                        abi::IO,
                        format!("vc: VMware Tools are not running in VM {vm}: no guest files"),
                    ));
                }
                let g = GuestPath::of(&v, rel);
                Ok(match g.os.is_empty() {
                    true => At::Virtual,
                    false => At::Guest(g),
                })
            }
        }
    }

    // --- datastore files -------------------------------------------------------------------

    /// The entries of datastore folder `p`.
    fn browse(&self, p: &DsPath) -> Result<Vec<Item>> {
        let c = self.conn()?;
        let spec = "<searchSpec><details><fileType>true</fileType><fileSize>true</fileSize>\
                    <modification>true</modification><fileOwner>true</fileOwner></details>\
                    <matchPattern>*</matchPattern></searchSpec>";
        let r = c.cl.task(
            "SearchDatastore_Task",
            &format!(
                "{}{}{spec}",
                p.browser.xml("_this"),
                el("datastorePath", &p.name())
            ),
            &never,
        )?;
        Ok(r.all("file")
            .filter(|f| valid_name(f.str("path")))
            .map(|f| {
                let name = f.str("path").to_owned();
                match f.ty == "FolderFileInfo" {
                    true => Item::dir(name),
                    false => file(
                        name,
                        f.str("fileSize").parse().unwrap_or(0),
                        crate::soap::parse_time(f.str("modification")),
                    ),
                }
            })
            .collect())
    }

    fn ds_stat(&self, p: &DsPath) -> Result<Item> {
        if p.rel.is_empty() {
            return Ok(Item::dir(p.ds.clone()));
        }
        self.browse(&p.parent())?
            .into_iter()
            .find(|i| i.name == p.base())
            .ok_or_else(|| not_found(&p.name()))
    }

    fn file_manager_task(
        &self,
        method: &str,
        inner: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        let c = self.conn()?;
        let fm = c.cl.sc()?.files.clone();
        c.cl.task(method, &format!("{}{inner}", fm.xml("_this")), cancelled)
            .map(drop)
    }

    fn disk_task(&self, method: &str, inner: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let c = self.conn()?;
        let vdm = c.cl.sc()?.disks.clone();
        if vdm.val.is_empty() {
            return Err(unsupported("no VirtualDiskManager on this server"));
        }
        c.cl.task(method, &format!("{}{inner}", vdm.xml("_this")), cancelled)
            .map(drop)
    }

    fn ds_delete(&self, p: &DsPath) -> Result<()> {
        let arg = format!("{}{}", el("name", &p.name()), p.dc_mo.xml("datacenter"));
        let plain = || self.file_manager_task("DeleteDatastoreFile_Task", &arg, &never);
        if !is_descriptor(p.base()) {
            return match plain() {
                // An extent its descriptor's delete already took.
                Err(e) if e.status == abi::NOT_FOUND && p.base().ends_with(".vmdk") => Ok(()),
                r => r,
            };
        }
        match self.disk_task("DeleteVirtualDisk_Task", &arg, &never) {
            // A descriptor whose extents are gone (or unreadable): the file alone.
            // Not on a timeout or busy disk: that would orphan the extents.
            Err(e) if matches!(e.status, abi::NOT_FOUND | abi::INVALID | abi::UNSUPPORTED) => {
                plain()
            }
            r => r,
        }
    }

    fn ds_move(
        &self,
        from: &DsPath,
        to: &DsPath,
        force: bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<()> {
        // VirtualDiskManager says `dest*`, FileManager `destination*`.
        let arg = |d: &str| {
            format!(
                "{}{}{}{}<force>{force}</force>",
                el("sourceName", &from.name()),
                from.dc_mo.xml("sourceDatacenter"),
                el(&format!("{d}Name"), &to.name()),
                to.dc_mo.xml(&format!("{d}Datacenter")),
            )
        };
        match is_descriptor(from.base()) {
            true => self.disk_task("MoveVirtualDisk_Task", &arg("dest"), cancelled),
            false => {
                self.file_manager_task("MoveDatastoreFile_Task", &arg("destination"), cancelled)
            }
        }
    }

    // --- guest files -----------------------------------------------------------------------

    /// The `auth` element of a guest call, or the "configure the guest login" refusal.
    fn guest_auth(&self, g: &GuestPath) -> Result<String> {
        let c = self.conn()?;
        match (&c.guest_pass, c.guest_user.is_empty()) {
            (Some(p), false) => Ok(format!(
                "<auth xsi:type=\"NamePasswordAuthentication\"><interactiveSession>false\
                 </interactiveSession>{}{}</auth>",
                el("username", &c.guest_user),
                el("password", p)
            )),
            _ => Err(self.guest_login_error(g, "no guest login in the bookmark")),
        }
    }

    fn guest_login_error(&self, g: &GuestPath, why: &str) -> Error {
        let edit = self.conn.as_ref().and_then(|c| c.edit.clone());
        let x = Expired {
            msg: format!(
                "A guest OS user and password is needed to browse the files of VM {} ({why}).",
                g.vm_name
            ),
            edit,
            ..Expired::default()
        };
        Error::new(abi::AUTH_EXPIRED, x.detail())
    }

    /// A guest file manager call on `g`'s VM; a refused login asks for the bookmark's.
    fn guest_call(&self, g: &GuestPath, method: &str, args: &str) -> Result<X> {
        let c = self.conn()?;
        let fm = match c.guest_files.get() {
            Some(m) => m.clone(),
            None => {
                let gom = c.cl.sc()?.guest_ops.clone();
                if gom.val.is_empty() {
                    return Err(unsupported("no GuestOperationsManager on this server"));
                }
                let m =
                    c.cl.props(&gom, &["fileManager"])?
                        .get("fileManager")
                        .map(|x| Mo::new(&x.mo_ty, &x.text))
                        .ok_or_else(|| unsupported("no guest file manager on this server"))?;
                c.guest_files.get_or_init(|| m).clone()
            }
        };
        let auth = Zeroizing::new(self.guest_auth(g)?);
        let body = Zeroizing::new(format!(
            "{}{}{}{args}",
            fm.xml("_this"),
            g.vm.xml("vm"),
            *auth
        ));
        c.cl.call(method, &body).map_err(|e| match e.status {
            abi::AUTH => self.guest_login_error(g, "the guest login was refused"),
            _ => e,
        })
    }

    fn guest_list(&self, g: &GuestPath) -> Result<Vec<Item>> {
        let mut out = Vec::new();
        let dir = g.os.trim_end_matches(g.sep());
        // `index` counts the server's entries (`.` / `..` included), not ours.
        let mut index = 0;
        loop {
            let r = self.guest_call(
                g,
                "ListFilesInGuest",
                &format!("{}<index>{index}</index>", el("filePath", &g.os)),
            )?;
            let r = r.get("returnval").cloned().unwrap_or_default();
            let got = r.all("files").count();
            index += got;
            for f in r.all("files") {
                // VMware Tools: base names plus `.` / `..`; vcsim: full paths plus the folder.
                let p = f.str("path");
                if p.trim_end_matches(g.sep()) == dir {
                    continue;
                }
                let name = p.rsplit(g.sep()).next().unwrap_or(p);
                if !valid_name(name) {
                    continue;
                }
                let mtime = f
                    .get("attributes")
                    .and_then(|a| crate::soap::parse_time(a.str("modificationTime")));
                out.push(match f.str("type") {
                    "directory" => Item::dir(name),
                    t => Item {
                        link: t == "symlink",
                        ..file(name.to_owned(), f.str("size").parse().unwrap_or(0), mtime)
                    },
                });
            }
            let remaining: u64 = r.str("remaining").parse().unwrap_or(0);
            if remaining == 0 || got == 0 {
                return Ok(out);
            }
        }
    }

    fn guest_stat(&self, g: &GuestPath) -> Result<Item> {
        // ponytail: lists the parent (O(its size)); a ListFilesInGuest of the path itself
        // differs between VMware Tools versions.
        let Some((dir, base)) = g.split() else {
            return Ok(Item::dir(g.os.clone()));
        };
        self.guest_list(&dir)?
            .into_iter()
            .find(|i| i.name == base)
            .ok_or_else(|| not_found(&g.os))
    }

    // --- the glue::Fs operations -----------------------------------------------------------

    pub fn list(self: &Arc<Self>, dir: &str) -> Result<Lister> {
        let Some(_) = &self.conn else {
            if dir.is_empty() {
                let marks = (self.marks)().map_err(|m| Error::new(abi::IO, m))?;
                let mut v = vec![Item::dir(NEW_CONNECTION)];
                v.extend(marks.into_keys().filter(|n| valid_name(n)).map(Item::dir));
                return Ok(v.into_iter());
            }
            return Err(
                match split_last(dir).1 == NEW_CONNECTION || dir.starts_with(NEW_CONNECTION) {
                    true => new_connection_error(),
                    false => unsupported("not on the bookmark list (open a bookmark first)"),
                },
            );
        };
        let v = match parse(dir).ok_or_else(|| not_found(dir))? {
            Loc::Top => self
                .dcs(true)?
                .iter()
                .map(|(n, _)| Item::dir(n.clone()))
                .collect(),
            Loc::Dc(dc) => {
                self.dc_mo(dc)?;
                vec![Item::dir(DATASTORES), Item::dir(VMS)]
            }
            Loc::Datastores(dc) => self
                .datastores(dc, true)?
                .iter()
                .map(|d| Item::dir(d.name.clone()))
                .collect(),
            Loc::Vms(dc) => self
                .vms(dc, true)?
                .iter()
                .map(|v| Item::dir(v.name.clone()))
                .collect(),
            Loc::Vm { dc, vm } => {
                let vms = self.vms(dc, true)?;
                let v = vms
                    .iter()
                    .find(|v| v.name == vm)
                    .ok_or_else(|| not_found(dir))?;
                let mut items = v.file_items();
                if v.tools {
                    items.push(Item::dir(GUEST));
                }
                items
            }
            Loc::Guest { dc, vm, rel: "" } => match self.at(dir)? {
                At::Guest(g) => self.guest_list(&g)?,
                _ => {
                    let v = self.vm(dc, vm)?;
                    let mut d: Vec<Item> = v
                        .drives
                        .iter()
                        .filter_map(|p| p.split(':').next())
                        .filter(|l| valid_name(l))
                        .map(Item::dir)
                        .collect();
                    let mut seen = std::collections::HashSet::new();
                    d.retain(|i| seen.insert(i.name.clone()));
                    if d.is_empty() {
                        d.push(Item::dir("C"));
                    }
                    d
                }
            },
            _ => match self.at(dir)? {
                At::Ds(p) => self.browse(&p)?,
                At::Guest(g) => self.guest_list(&g)?,
                At::Virtual => Vec::new(),
            },
        };
        Ok(v.into_iter())
    }

    pub fn stat(&self, path: &str) -> Result<Item> {
        let name = split_last(path).1;
        let Some(_) = &self.conn else {
            if path.is_empty() {
                return Ok(Item::dir(""));
            }
            if path.starts_with(NEW_CONNECTION) {
                return Err(new_connection_error());
            }
            let marks = (self.marks)().map_err(|m| Error::new(abi::IO, m))?;
            return match marks.contains_key(path) {
                true => Ok(Item::dir(path)),
                false => Err(not_found(path)),
            };
        };
        match parse(path).ok_or_else(|| not_found(path))? {
            Loc::Ds { rel: "", ds, .. } => {
                self.at(path)?;
                return Ok(Item::dir(ds));
            }
            Loc::VmFile { dc, vm, name: n } => {
                // Only the VM's own files (a new name is no file yet).
                if self.vm(dc, vm)?.file(n).is_none() {
                    return Err(not_found(path));
                }
            }
            _ => {}
        }
        match self.at(path)? {
            At::Virtual => Ok(Item::dir(name)),
            At::Ds(p) => self.ds_stat(&p).map(|i| Item {
                name: name.into(),
                ..i
            }),
            At::Guest(g) => self.guest_stat(&g).map(|i| Item {
                name: name.into(),
                ..i
            }),
        }
    }

    pub fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        let c = self.conn()?;
        match self.at(path)? {
            At::Virtual => Err(Error::new(abi::INVALID, format!("vc: {path}: is a folder"))),
            At::Ds(p) => c.cl.get(&p.url(&c.cl.origin), offset),
            At::Guest(g) => {
                let r = self.guest_call(
                    &g,
                    "InitiateFileTransferFromGuest",
                    &el("guestFilePath", &g.os),
                )?;
                let url = r.get("returnval").map_or("", |x| x.str("url"));
                if url.is_empty() {
                    return Err(Error::new(
                        abi::IO,
                        "vc: InitiateFileTransferFromGuest: no URL",
                    ));
                }
                c.cl.get(&c.cl.fix_url(url), offset)
            }
        }
    }

    pub fn writer(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        hint: u64,
        cancel: Cancel,
    ) -> Result<Writer> {
        let at = self.at(path)?;
        let (dir, name) = split_last(path);
        let exists = match self.stat(path) {
            Ok(i) if i.kind == abi::KIND_DIR => {
                return Err(Error::new(abi::EXISTS, format!("vc: {path}: is a folder")));
            }
            Ok(_) => true,
            Err(e) if e.status == abi::NOT_FOUND => false,
            Err(e) => return Err(e),
        };
        if exists && !overwrite {
            return Err(Error::new(abi::EXISTS, format!("vc: {path}: exists")));
        }
        let part = format!("{dir}/{}", part_name(name));
        let part = part.trim_start_matches('/');
        let dest = match (at, self.at(part)?) {
            (At::Ds(t), At::Ds(p)) => Dest::Ds { target: t, part: p },
            (At::Guest(t), At::Guest(p)) => Dest::Guest { target: t, part: p },
            _ => {
                return Err(Error::new(
                    abi::INVALID,
                    format!("vc: {path}: not a file location"),
                ));
            }
        };
        let sink = match hint {
            0 => Sink::Spool(
                tempfile::tempfile()
                    .map_err(|e| Error::new(abi::IO, format!("vc: temp file: {e}")))?,
            ),
            n => self.stream(&dest, n)?,
        };
        Ok(Writer {
            fs: Arc::clone(self),
            dest,
            overwrite,
            sink: Some(sink),
            hint,
            sent: 0,
            cancel,
            done: false,
        })
    }

    /// The upload URL of `dest`'s part for `len` bytes.
    fn upload_url(&self, dest: &Dest, len: u64) -> Result<String> {
        let c = self.conn()?;
        match dest {
            Dest::Ds { part, .. } => Ok(part.url(&c.cl.origin)),
            Dest::Guest { part, .. } => {
                let r = self.guest_call(
                    part,
                    "InitiateFileTransferToGuest",
                    &format!(
                        "{}<fileAttributes xsi:type=\"GuestFileAttributes\"/><fileSize>{len}</fileSize>\
                         <overwrite>true</overwrite>",
                        el("guestFilePath", &part.os)
                    ),
                )?;
                Ok(c.cl.fix_url(r.str("returnval")))
            }
        }
    }

    /// A PUT of `len` bytes running on a thread, fed by [`Writer::write`].
    fn stream(self: &Arc<Self>, dest: &Dest, len: u64) -> Result<Sink> {
        let url = self.upload_url(dest, len)?;
        let (tx, rx) = sync_channel::<Vec<u8>>(4);
        let fs = Arc::clone(self);
        let h = std::thread::spawn(move || {
            let mut body = Pipe {
                rx,
                buf: Vec::new(),
                pos: 0,
            };
            fs.conn()?.cl.put(&url, &mut body, len)
        });
        Ok(Sink::Stream {
            tx: Some(tx),
            h: Some(h),
        })
    }

    pub fn mkdir(&self, path: &str) -> Result<()> {
        let c = self
            .conn()
            .map_err(|_| unsupported("can't make folders on the bookmark list"))?;
        if let Some(Loc::VmFile { .. }) = parse(path) {
            return Err(unsupported(
                "a VM's file list has no folders (use its datastore)",
            ));
        }
        match self.at(path)? {
            At::Ds(p) if !p.rel.is_empty() => {
                let fm = c.cl.sc()?.files.clone();
                c.cl.call(
                    "MakeDirectory",
                    &format!(
                        "{}{}{}<createParentDirectories>false</createParentDirectories>",
                        fm.xml("_this"),
                        el("name", &p.name()),
                        p.dc_mo.xml("datacenter")
                    ),
                )
                .map(drop)
            }
            At::Guest(g) => self
                .guest_call(
                    &g,
                    "MakeDirectoryInGuest",
                    &format!(
                        "{}<createParentDirectories>false</createParentDirectories>",
                        el("directoryPath", &g.os)
                    ),
                )
                .map(drop),
            _ => Err(unsupported(
                "folders here are inventory (datacenters, datastores, VMs)",
            )),
        }
    }

    pub fn remove_file(&self, path: &str) -> Result<()> {
        self.conn()
            .map_err(|_| unsupported("bookmarks are deleted from the connect dialog (Ctrl+F)"))?;
        match self.at(path)? {
            At::Ds(p) if !p.rel.is_empty() => self.ds_delete(&p),
            At::Guest(g) => self
                .guest_call(&g, "DeleteFileInGuest", &el("filePath", &g.os))
                .map(drop),
            _ => Err(unsupported("inventory objects are not deleted here")),
        }
    }

    pub fn remove_dir(&self, path: &str) -> Result<()> {
        self.conn()
            .map_err(|_| unsupported("bookmarks are deleted from the connect dialog (Ctrl+F)"))?;
        if let Some(Loc::VmFile { .. }) = parse(path) {
            return Err(unsupported(
                "a VM's file list has no folders (use its datastore)",
            ));
        }
        match self.at(path)? {
            At::Ds(p) if !p.rel.is_empty() => {
                // DeleteDatastoreFile removes a folder with all it holds: only an empty one.
                if !self.browse(&p)?.is_empty() {
                    return Err(Error::new(
                        abi::NOT_EMPTY,
                        format!("vc: {}: not empty", p.name()),
                    ));
                }
                let arg = format!("{}{}", el("name", &p.name()), p.dc_mo.xml("datacenter"));
                self.file_manager_task("DeleteDatastoreFile_Task", &arg, &never)
            }
            At::Guest(g) => self
                .guest_call(
                    &g,
                    "DeleteDirectoryInGuest",
                    &format!("{}<recursive>false</recursive>", el("directoryPath", &g.os)),
                )
                .map(drop),
            _ => Err(unsupported("inventory objects are not deleted here")),
        }
    }

    pub fn rename(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        self.conn()
            .map_err(|_| unsupported("bookmarks are renamed from the connect dialog (Ctrl+F)"))?;
        let file = |p| match parse(p) {
            Some(Loc::Ds { rel, .. } | Loc::Guest { rel, .. }) => !rel.is_empty(),
            Some(Loc::VmFile { .. }) => true,
            _ => false,
        };
        if !file(from) || !file(to) {
            return Err(unsupported(
                "datacenters, datastores and VMs are not renamed here",
            ));
        }
        match self.stat(to) {
            Ok(_) => return Err(Error::new(abi::EXISTS, format!("vc: {to}: exists"))),
            Err(e) if e.status == abi::NOT_FOUND => {}
            Err(e) => return Err(e),
        }
        match (self.at(from)?, self.at(to)?) {
            (At::Ds(a), At::Ds(b)) if !a.rel.is_empty() && !b.rel.is_empty() => {
                match self.ds_move(&a, &b, false, cancelled) {
                    // An extent its descriptor's move already took along.
                    Err(e)
                        if e.status == abi::NOT_FOUND
                            && !is_descriptor(a.base())
                            && a.base().ends_with(".vmdk")
                            && self.ds_stat(&b).is_ok() =>
                    {
                        Ok(())
                    }
                    r => r,
                }
            }
            (At::Guest(a), At::Guest(b)) if a.vm == b.vm => {
                let dir = self.guest_stat(&a)?.kind == abi::KIND_DIR;
                let (method, args) = match dir {
                    true => (
                        "MoveDirectoryInGuest",
                        format!(
                            "{}{}",
                            el("srcDirectoryPath", &a.os),
                            el("dstDirectoryPath", &b.os)
                        ),
                    ),
                    false => (
                        "MoveFileInGuest",
                        format!(
                            "{}{}<overwrite>false</overwrite>",
                            el("srcFilePath", &a.os),
                            el("dstFilePath", &b.os)
                        ),
                    ),
                };
                self.guest_call(&a, method, &args).map(drop)
            }
            _ => Err(unsupported(
                "moves only within datastores or within one VM's guest files",
            )),
        }
    }
}

/// Where an upload goes: its target and the part name it is written to first.
pub enum Dest {
    Ds { target: DsPath, part: DsPath },
    Guest { target: GuestPath, part: GuestPath },
}

enum Sink {
    /// A PUT of `hint` bytes on a thread, fed through a channel (an empty chunk = end).
    Stream {
        tx: Option<SyncSender<Vec<u8>>>,
        h: Option<JoinHandle<Result<()>>>,
    },
    /// Unknown size: spooled to a temp file, sent by `finish`.
    Spool(std::fs::File),
}

/// The channel side of a streamed PUT body: EOF only after the end marker (an empty chunk);
/// a sender dropped before it (an aborted upload) fails the PUT.
struct Pipe {
    rx: Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for Pipe {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos == self.buf.len() {
            match self.rx.recv() {
                Ok(b) if b.is_empty() => return Ok(0),
                Ok(b) => (self.buf, self.pos) = (b, 0),
                Err(_) => return Err(std::io::Error::other("upload aborted")),
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// An open upload.
pub struct Writer {
    fs: Arc<Vc>,
    dest: Dest,
    /// The commit may replace a file (else the server refuses: EXISTS, no silent clobber).
    overwrite: bool,
    sink: Option<Sink>,
    hint: u64,
    sent: u64,
    cancel: Cancel,
    done: bool,
}

impl Writer {
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        if (self.cancel)() {
            return Err(Error::new(abi::CANCELLED, "cancelled"));
        }
        self.sent += data.len() as u64;
        match self.sink.as_mut() {
            Some(Sink::Spool(f)) => f
                .write_all(data)
                .map_err(|e| Error::new(abi::IO, format!("vc: temp file: {e}"))),
            Some(Sink::Stream { tx, h }) => {
                if self.sent > self.hint {
                    return Err(Error::new(
                        abi::IO,
                        "vc: upload: the file grew while copying",
                    ));
                }
                if data.is_empty() {
                    return Ok(());
                }
                if tx.as_ref().is_some_and(|t| t.send(data.to_vec()).is_ok()) {
                    return Ok(());
                }
                // The PUT ended early: its error.
                tx.take();
                match h.take().map(JoinHandle::join) {
                    Some(Ok(Err(e))) => Err(e),
                    _ => Err(Error::new(abi::IO, "vc: upload: connection closed")),
                }
            }
            None => Err(Error::new(abi::IO, "vc: upload already finished")),
        }
    }

    pub fn finish(mut self) -> Result<()> {
        if (self.cancel)() {
            return Err(Error::new(abi::CANCELLED, "cancelled"));
        }
        let r = self.send().and_then(|()| self.commit());
        self.done = r.is_ok();
        r
    }

    /// Send the bytes to the part name.
    fn send(&mut self) -> Result<()> {
        match self.sink.take() {
            Some(Sink::Spool(mut f)) => {
                let io = |e: std::io::Error| Error::new(abi::IO, format!("vc: temp file: {e}"));
                let len = f.stream_position().map_err(io)?;
                f.rewind().map_err(io)?;
                let url = self.fs.upload_url(&self.dest, len)?;
                let cancel = &*self.cancel;
                let mut body = CancelRead {
                    inner: f,
                    cancelled: cancel,
                };
                self.fs
                    .conn()?
                    .cl
                    .put(&url, &mut body, len)
                    .map_err(|e| match cancel() {
                        true => Error::new(abi::CANCELLED, "cancelled"),
                        false => e,
                    })
            }
            Some(Sink::Stream { tx, h }) => {
                if self.sent != self.hint {
                    return Err(Error::new(
                        abi::IO,
                        "vc: upload: the file shrank while copying",
                    ));
                }
                if let Some(tx) = tx {
                    let _ = tx.send(Vec::new());
                }
                match h.map(JoinHandle::join) {
                    Some(Ok(r)) => r,
                    _ => Err(Error::new(abi::IO, "vc: upload: connection closed")),
                }
            }
            None => Err(Error::new(abi::IO, "vc: upload already finished")),
        }
    }

    /// Move the part over the target.
    fn commit(&self) -> Result<()> {
        match &self.dest {
            // The part name is no `.vmdk`: a plain file move, even for a disk descriptor.
            Dest::Ds { target, part } => self.fs.ds_move(part, target, self.overwrite, &never),
            Dest::Guest { target, part } => self
                .fs
                .guest_call(
                    part,
                    "MoveFileInGuest",
                    &format!(
                        "{}{}<overwrite>{}</overwrite>",
                        el("srcFilePath", &part.os),
                        el("dstFilePath", &target.os),
                        self.overwrite
                    ),
                )
                .map(drop),
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // Abort a running PUT (the pipe fails without the end marker), then drop the part.
        if let Some(Sink::Stream { tx, h }) = self.sink.take() {
            drop(tx);
            if let Some(h) = h {
                let _ = h.join();
            }
        }
        let _ = match &self.dest {
            Dest::Ds { part, .. } => self.fs.ds_delete(part),
            Dest::Guest { part, .. } => self
                .fs
                .guest_call(part, "DeleteFileInGuest", &el("filePath", &part.os))
                .map(drop),
        };
    }
}

/// Host cancel flag as a read error (stops a running upload).
struct CancelRead<'a, R> {
    inner: R,
    cancelled: &'a dyn Fn() -> bool,
}

impl<R: Read> Read for CancelRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match (self.cancelled)() {
            true => Err(std::io::Error::other("cancelled")),
            false => self.inner.read(buf),
        }
    }
}

#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

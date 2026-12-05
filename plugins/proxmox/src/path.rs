//! Inner paths <-> Proxmox objects, and pure helpers on API data (no I/O).
//!
//! ```text
//! <node>/storage/<sid>/<ctype>/<file>     storage content (iso, vztmpl, backup, ...)
//! <node>/qemu/<vmid>-<name>/<key>.<fmt>   VM disk (scsi0.raw, efidisk0.qcow2, ...)
//! <node>/lxc/<vmid>-<name>/<key>.<fmt>    container volume (rootfs.raw, mp0.raw, ...)
//! ```

/// Content types shown as folders of a storage, in this order.
pub const CONTENT: [&str; 7] = [
    "iso", "vztmpl", "backup", "images", "rootdir", "snippets", "import",
];

/// The folders of a node.
pub const SECTIONS: [&str; 3] = ["storage", "qemu", "lxc"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guest {
    Qemu,
    Lxc,
}

impl Guest {
    /// API path segment (`/nodes/{n}/qemu`).
    pub fn api(self) -> &'static str {
        match self {
            Guest::Qemu => "qemu",
            Guest::Lxc => "lxc",
        }
    }
}

/// A parsed inner path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Loc<'a> {
    Root,
    Node(&'a str),
    Storages(&'a str),
    Guests(&'a str, Guest),
    Storage(&'a str, &'a str),
    Content(&'a str, &'a str, &'a str),
    Volume(Vol<'a>),
    GuestDir(&'a str, Guest, u32),
    Disk(&'a str, Guest, u32, &'a str),
}

/// A file in a storage content folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vol<'a> {
    pub node: &'a str,
    pub sid: &'a str,
    pub ctype: &'a str,
    pub name: &'a str,
}

/// `<vmid>-<name>` or `<vmid>` -> vmid.
pub fn guest_vmid(dir: &str) -> Option<u32> {
    let id = dir.split_once('-').map_or(dir, |(id, _)| id);
    id.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| id.parse().ok())
        .flatten()
}

/// `None` = no such place (NOT_FOUND).
pub fn parse(path: &str) -> Option<Loc<'_>> {
    if path.is_empty() {
        return Some(Loc::Root);
    }
    let p: Vec<&str> = path.split('/').collect();
    let guest = |s: &str| match s {
        "qemu" => Some(Guest::Qemu),
        "lxc" => Some(Guest::Lxc),
        _ => None,
    };
    let ctype = |c: &str| CONTENT.contains(&c);
    Some(match p.as_slice() {
        [n] => Loc::Node(n),
        [n, "storage"] => Loc::Storages(n),
        [n, g] => Loc::Guests(n, guest(g)?),
        [n, "storage", s] => Loc::Storage(n, s),
        [n, "storage", s, c] if ctype(c) => Loc::Content(n, s, c),
        [n, "storage", s, c, f] if ctype(c) => Loc::Volume(Vol {
            node: n,
            sid: s,
            ctype: c,
            name: f,
        }),
        [n, g, d] => Loc::GuestDir(n, guest(g)?, guest_vmid(d)?),
        [n, g, d, f] => Loc::Disk(n, guest(g)?, guest_vmid(d)?, f),
        _ => return None,
    })
}

/// `local:iso/a.iso` -> `local`.
pub fn vol_storage(volid: &str) -> Option<&str> {
    volid.split_once(':').map(|(s, _)| s)
}

/// File name of a volume: the last path component of its volname
/// (`local:100/vm-100-disk-0.qcow2` -> `vm-100-disk-0.qcow2`).
pub fn vol_name(volid: &str) -> &str {
    let volname = volid.split_once(':').map_or(volid, |(_, v)| v);
    volname.rsplit('/').next().unwrap_or(volname)
}

/// The storage's `content` field (`iso,vztmpl,images`) as folder names, in [`CONTENT`] order.
pub fn content_types(field: &str) -> Vec<&'static str> {
    CONTENT
        .into_iter()
        .filter(|c| field.split(',').any(|f| f.trim() == *c))
        .collect()
}

/// A guest disk / volume from its config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// Config key (`scsi0`, `rootfs`, `mp1`).
    pub key: String,
    pub volid: String,
    pub fmt: &'static str,
    pub size: u64,
}

impl Disk {
    /// Listed name: `<key>.<fmt>`.
    pub fn file(&self) -> String {
        format!("{}.{}", self.key, self.fmt)
    }
}

/// Config keys that hold a disk / volume.
pub fn is_disk_key(k: &str) -> bool {
    let numbered = ["scsi", "virtio", "sata", "ide", "mp"].iter().any(|p| {
        k.strip_prefix(p)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    });
    numbered || matches!(k, "efidisk0" | "tpmstate0" | "rootfs")
}

/// `32G` / `4M` / `528K` / `1T` / `1024` -> bytes (0 = unknown).
pub fn parse_size(s: &str) -> u64 {
    let (num, shift) = match s.as_bytes().last() {
        Some(b'K') => (&s[..s.len() - 1], 10),
        Some(b'M') => (&s[..s.len() - 1], 20),
        Some(b'G') => (&s[..s.len() - 1], 30),
        Some(b'T') => (&s[..s.len() - 1], 40),
        _ => (s, 0),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1 << shift))
        .unwrap_or(0)
}

/// One config line (`scsi0: local-lvm:vm-100-disk-0,iothread=1,size=32G`) -> a disk; `None` for
/// non-disk keys, CD-ROMs, `none`, passthrough devices and bind mounts (no `storage:` volid).
pub fn disk(key: &str, spec: &str) -> Option<Disk> {
    if !is_disk_key(key) {
        return None;
    }
    let mut parts = spec.split(',');
    let first = parts.next()?;
    let volid = ["volume=", "file="]
        .iter()
        .find_map(|p| first.strip_prefix(p))
        .unwrap_or(first);
    let (mut fmt, mut size) = (None, 0);
    for opt in parts {
        match opt.split_once('=') {
            Some(("media", "cdrom")) => return None,
            Some(("size", v)) => size = parse_size(v),
            Some(("format", v)) => fmt = Some(v),
            _ => {}
        }
    }
    let sid = vol_storage(volid)?;
    if sid.is_empty() || volid.starts_with('/') {
        return None;
    }
    let fmt = match fmt.unwrap_or_else(|| volid.rsplit('.').next().unwrap_or("")) {
        "qcow2" => "qcow2",
        "vmdk" => "vmdk",
        // LVM / ZFS / RBD volumes have no extension: raw.
        _ => "raw",
    };
    Some(Disk {
        key: key.into(),
        volid: volid.into(),
        fmt,
        size,
    })
}

/// Every disk of a guest config, sorted by key.
pub fn disks<'a>(cfg: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<Disk> {
    let mut v: Vec<Disk> = cfg.into_iter().filter_map(|(k, s)| disk(k, s)).collect();
    v.sort_by(|a, b| a.key.cmp(&b.key));
    v
}

/// Subfolder of a directory storage that holds `ctype` files written over SSH; `None` = no
/// plain-file home (images / rootdir are guest disks).
pub fn content_dir(ctype: &str) -> Option<&'static str> {
    Some(match ctype {
        "iso" => "template/iso",
        "vztmpl" => "template/cache",
        "backup" => "dump",
        "snippets" => "snippets",
        "import" => "import",
        _ => return None,
    })
}

/// How a new file of `ctype` reaches the storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// `POST .../upload` (the only content types the API accepts).
    Upload,
    /// `cat` over SSH into the storage directory.
    Ssh,
    Unsupported,
}

pub fn write_route(ctype: &str) -> Route {
    match ctype {
        "iso" | "vztmpl" | "import" => Route::Upload,
        "snippets" | "backup" => Route::Ssh,
        _ => Route::Unsupported,
    }
}

/// A file name we create or rename to: kept as is by Proxmox (it normalizes upload names to
/// `[A-Za-z0-9_.-]`) and safe in a single-quoted remote shell word.
pub fn safe_name(n: &str) -> bool {
    !n.is_empty()
        && n != "."
        && n != ".."
        && !n.starts_with('-')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

/// A backup file name Proxmox recognizes:
/// `vzdump-<qemu|lxc|openvz>-<vmid>-<YYYY_MM_DD-HH_MM_SS>.<ext>` (archive, `.log`, `.notes`).
pub fn vzdump_name(n: &str) -> bool {
    let Some(rest) = ["qemu-", "lxc-", "openvz-"]
        .iter()
        .find_map(|k| n.strip_prefix("vzdump-")?.strip_prefix(k))
    else {
        return false;
    };
    let Some((vmid, rest)) = rest.split_once('-') else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (stamp, ext) = rest.split_at_checked(19).unwrap_or(("", ""));
    let shape = stamp.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 | 13 | 16 => b == b'_',
        10 => b == b'-',
        _ => b.is_ascii_digit(),
    });
    digits(vmid) && stamp.len() == 19 && shape && ext.len() > 1 && ext.starts_with('.')
}

/// An absolute server path (from the API) safe in a single-quoted remote shell word.
pub fn safe_path(p: &str) -> bool {
    p.starts_with('/')
        && p.split('/').all(|s| s != "..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._+-@:~".contains(&b))
}

/// Single-quoted shell word; callers pass only [`safe_name`] / [`safe_path`] text.
pub fn sq(s: &str) -> String {
    debug_assert!(!s.contains('\''));
    format!("'{s}'")
}

/// `UPID:<node>:...` -> node.
pub fn upid_node(upid: &str) -> Option<&str> {
    upid.strip_prefix("UPID:")?.split(':').next()
}

/// RFC 3986 percent-encoding of everything but unreserved chars (path segments, form values).
pub fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vol<'a>(node: &'a str, sid: &'a str, ctype: &'a str, name: &'a str) -> Loc<'a> {
        Loc::Volume(Vol {
            node,
            sid,
            ctype,
            name,
        })
    }

    #[test]
    fn parses_every_level() {
        assert_eq!(parse(""), Some(Loc::Root));
        assert_eq!(parse("pve"), Some(Loc::Node("pve")));
        assert_eq!(parse("pve/storage"), Some(Loc::Storages("pve")));
        assert_eq!(parse("pve/qemu"), Some(Loc::Guests("pve", Guest::Qemu)));
        assert_eq!(parse("pve/lxc"), Some(Loc::Guests("pve", Guest::Lxc)));
        assert_eq!(parse("pve/other"), None);
        assert_eq!(
            parse("pve/storage/local"),
            Some(Loc::Storage("pve", "local"))
        );
        assert_eq!(
            parse("pve/storage/local/iso"),
            Some(Loc::Content("pve", "local", "iso"))
        );
        assert_eq!(parse("pve/storage/local/nope"), None);
        assert_eq!(
            parse("pve/storage/local/iso/a.iso"),
            Some(vol("pve", "local", "iso", "a.iso"))
        );
        assert_eq!(parse("pve/storage/local/bad/a.iso"), None);
        assert_eq!(
            parse("pve/qemu/100-web"),
            Some(Loc::GuestDir("pve", Guest::Qemu, 100))
        );
        assert_eq!(
            parse("pve/lxc/101"),
            Some(Loc::GuestDir("pve", Guest::Lxc, 101))
        );
        assert_eq!(parse("pve/lxc/x-101"), None);
        assert_eq!(parse("pve/nope/101"), None);
        assert_eq!(
            parse("pve/qemu/100-web/scsi0.raw"),
            Some(Loc::Disk("pve", Guest::Qemu, 100, "scsi0.raw"))
        );
        assert_eq!(parse("pve/qemu/web/scsi0.raw"), None);
        assert_eq!(parse("pve/qemu/100/scsi0.raw/x"), None);
        assert_eq!(parse("pve/storage/local/iso/a/b"), None);
        assert_eq!(guest_vmid("100-a-b"), Some(100));
        assert_eq!(guest_vmid("+1"), None);
        assert_eq!(guest_vmid(""), None);
        assert_eq!(guest_vmid("99999999999"), None, "overflow");
        assert_eq!(Guest::Qemu.api(), "qemu");
        assert_eq!(Guest::Lxc.api(), "lxc");
    }

    #[test]
    fn volids() {
        assert_eq!(vol_storage("local:iso/a.iso"), Some("local"));
        assert_eq!(vol_storage("nocolon"), None);
        assert_eq!(vol_name("local:iso/a.iso"), "a.iso");
        assert_eq!(
            vol_name("local:100/vm-100-disk-0.qcow2"),
            "vm-100-disk-0.qcow2"
        );
        assert_eq!(vol_name("local-lvm:vm-100-disk-0"), "vm-100-disk-0");
        assert_eq!(vol_name("plain"), "plain");
        assert_eq!(
            content_types("vztmpl, iso,images,bogus,iso"),
            ["iso", "vztmpl", "images"]
        );
        assert!(content_types("").is_empty());
        assert_eq!(upid_node("UPID:pve1:0001:x:y:"), Some("pve1"));
        assert_eq!(upid_node("nope"), None);
        assert_eq!(enc("local:iso/a b.iso"), "local%3Aiso%2Fa%20b.iso");
        assert_eq!(enc("A-z_0.~"), "A-z_0.~");
    }

    #[test]
    fn disk_specs() {
        let d = disk("scsi0", "local-lvm:vm-100-disk-0,iothread=1,size=32G").unwrap();
        assert_eq!(
            (d.volid.as_str(), d.fmt, d.size, d.file()),
            (
                "local-lvm:vm-100-disk-0",
                "raw",
                32 << 30,
                "scsi0.raw".into()
            )
        );
        let q = disk("virtio1", "local:100/vm-100-disk-1.qcow2,size=4M").unwrap();
        assert_eq!((q.fmt, q.size), ("qcow2", 4 << 20));
        let v = disk("sata0", "file=local:100/d.vmdk,size=1T").unwrap();
        assert_eq!(
            (v.volid.as_str(), v.fmt, v.size),
            ("local:100/d.vmdk", "vmdk", 1 << 40)
        );
        let f = disk("ide0", "local:100/d.img,format=qcow2,size=528K").unwrap();
        assert_eq!((f.fmt, f.size), ("qcow2", 528 << 10));
        let r = disk("rootfs", "volume=local-zfs:subvol-101-disk-0,size=8G").unwrap();
        assert_eq!(r.volid, "local-zfs:subvol-101-disk-0");
        assert!(disk("ide2", "local:iso/x.iso,media=cdrom").is_none());
        assert!(disk("ide2", "none,media=cdrom").is_none());
        assert!(disk("scsi1", "/dev/disk/by-id/ata-X,size=1G").is_none());
        assert!(disk("mp0", "/srv/data,mp=/data").is_none());
        assert!(disk("scsi2", ":nothing").is_none());
        assert!(disk("net0", "virtio=AA:BB,bridge=vmbr0").is_none());
        assert!(disk("efidisk0", "local-lvm:vm-1-disk-1,size=4M").is_some());
        assert!(disk("tpmstate0", "local-lvm:vm-1-disk-2,size=4M").is_some());
        assert!(!is_disk_key("scsi"));
        assert!(!is_disk_key("scsihw"));
        assert!(is_disk_key("mp10"));
        assert!(!is_disk_key("unused0"));
        let all = disks([
            ("scsi1", "local-lvm:b,size=1G"),
            ("name", "web"),
            ("efidisk0", "local-lvm:a,size=1M"),
        ]);
        assert_eq!(
            all.iter().map(|d| d.key.as_str()).collect::<Vec<_>>(),
            ["efidisk0", "scsi1"]
        );
    }

    #[test]
    fn vzdump_names() {
        for ok in [
            "vzdump-qemu-100-2024_01_02-03_04_05.vma.zst",
            "vzdump-lxc-1-2024_01_02-03_04_05.tar.gz",
            "vzdump-openvz-7-2024_01_02-03_04_05.log",
        ] {
            assert!(vzdump_name(ok), "{ok}");
        }
        for bad in [
            "backup.vma",
            "vzdump-kvm-100-2024_01_02-03_04_05.vma",
            "vzdump-qemu-x-2024_01_02-03_04_05.vma",
            "vzdump-qemu-100-2024_01_02-03_04_05",
            "vzdump-qemu-100-2024_01_02-03_04_05.",
            "vzdump-qemu-100-2024-01-02-03_04_05.vma",
            "vzdump-qemu-100",
            "vzdump-qemu-100-short.vma",
        ] {
            assert!(!vzdump_name(bad), "{bad}");
        }
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1024"), 1024);
        assert_eq!(parse_size("2K"), 2048);
        assert_eq!(parse_size("x"), 0);
        assert_eq!(parse_size("1.5G"), 0);
        assert_eq!(parse_size(""), 0);
        assert_eq!(parse_size("99999999999T"), 0, "overflow");
    }

    #[test]
    fn routes_and_names() {
        assert_eq!(write_route("iso"), Route::Upload);
        assert_eq!(write_route("vztmpl"), Route::Upload);
        assert_eq!(write_route("import"), Route::Upload);
        assert_eq!(write_route("snippets"), Route::Ssh);
        assert_eq!(write_route("backup"), Route::Ssh);
        assert_eq!(write_route("images"), Route::Unsupported);
        assert_eq!(content_dir("iso"), Some("template/iso"));
        assert_eq!(content_dir("vztmpl"), Some("template/cache"));
        assert_eq!(content_dir("backup"), Some("dump"));
        assert_eq!(content_dir("snippets"), Some("snippets"));
        assert_eq!(content_dir("import"), Some("import"));
        assert_eq!(content_dir("images"), None);
        for ok in ["a.iso", "x_1-2+3.tar.zst", ".hidden"] {
            assert!(safe_name(ok), "{ok}");
        }
        for bad in ["", ".", "..", "-rf", "a b", "a'b", "a/b", "a$b", "ä"] {
            assert!(!safe_name(bad), "{bad}");
        }
        assert!(safe_path("/dev/pve/vm-100-disk-0"));
        assert!(safe_path("/var/lib/vz/template/iso/a.iso"));
        for bad in ["rel/x", "/a/../b", "/a b", "/a'b", "/a;b", "/a$(x)"] {
            assert!(!safe_path(bad), "{bad}");
        }
        assert_eq!(sq("/a"), "'/a'");
    }
}

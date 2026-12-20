use super::*;

#[test]
fn paths_parse() {
    assert_eq!(parse(""), Some(Loc::Top));
    assert_eq!(parse("DC0"), Some(Loc::Dc("DC0")));
    assert_eq!(parse("DC0/datastores"), Some(Loc::Datastores("DC0")));
    assert_eq!(parse("DC0/vms"), Some(Loc::Vms("DC0")));
    assert_eq!(
        parse("DC0/datastores/ds1"),
        Some(Loc::Ds {
            dc: "DC0",
            ds: "ds1",
            rel: ""
        })
    );
    assert_eq!(
        parse("DC0/datastores/ds1/a/b.vmdk"),
        Some(Loc::Ds {
            dc: "DC0",
            ds: "ds1",
            rel: "a/b.vmdk"
        })
    );
    assert_eq!(
        parse("DC0/vms/web"),
        Some(Loc::Vm {
            dc: "DC0",
            vm: "web"
        })
    );
    assert_eq!(
        parse("DC0/vms/web/web.vmx"),
        Some(Loc::VmFile {
            dc: "DC0",
            vm: "web",
            name: "web.vmx"
        })
    );
    assert_eq!(
        parse("DC0/vms/web/guest"),
        Some(Loc::Guest {
            dc: "DC0",
            vm: "web",
            rel: ""
        })
    );
    assert_eq!(
        parse("DC0/vms/web/guest/etc/hosts"),
        Some(Loc::Guest {
            dc: "DC0",
            vm: "web",
            rel: "etc/hosts"
        })
    );
    assert_eq!(parse("DC0/vms/web/x/y"), None);
    assert_eq!(parse("DC0/other"), None);
}

#[test]
fn descriptors() {
    for d in ["a.vmdk", "web_1.vmdk", "x-s.vmdk", "s001.vmdk"] {
        assert!(is_descriptor(d), "{d}");
    }
    for e in [
        "a-flat.vmdk",
        "a-delta.vmdk",
        "a-000001-sesparse.vmdk",
        "a-ctk.vmdk",
        "a-s001.vmdk",
        "a.vmx",
        "vmdk",
    ] {
        assert!(!is_descriptor(e), "{e}");
    }
}

fn read_all(fs: &Vc, path: &str, offset: u64) -> Vec<u8> {
    let mut v = Vec::new();
    fs.reader(path, offset)
        .unwrap()
        .read_to_end(&mut v)
        .unwrap();
    v
}

fn put(fs: &Arc<Vc>, path: &str, data: &[u8], hint: u64, overwrite: bool) -> Result<()> {
    let mut w = fs.writer(path, overwrite, hint, Box::new(|| false))?;
    for c in data.chunks(7) {
        w.write(c)?;
    }
    w.finish()
}

fn names(fs: &Arc<Vc>, dir: &str) -> Vec<String> {
    fs.list(dir).unwrap().map(|i| i.name).collect()
}

/// Live, against vcsim (`D:\VMs\vcsim\start.ps1`): `COMMANDER_VC_LIVE=<bookmark file>` (its
/// first table: host, port, user, password, insecure, guest_user, guest_password). Datacenter
/// DC0, datastore LocalDS_0, VM DC0_H0_VM1 (its disk is copied), container-backed VM guestvm
/// (guest files). Leaves nothing behind.
#[test]
#[ignore]
fn live_vcsim() {
    let Ok(file) = std::env::var("COMMANDER_VC_LIVE") else {
        return;
    };
    let draft = std::fs::read_to_string(file).unwrap();
    let fs = Arc::new(Vc::open(&format!("vc://@test\n{draft}")).unwrap());
    let dcs = names(&fs, "");
    assert!(dcs.contains(&"DC0".to_owned()), "{dcs:?}");
    assert_eq!(names(&fs, "DC0"), ["datastores", "vms"]);
    assert!(names(&fs, "DC0/datastores").contains(&"LocalDS_0".to_owned()));
    // Datastore files: mkdir, streamed + spooled uploads, ranged reads, overwrite, move, rm.
    let d = format!("DC0/datastores/LocalDS_0/cmdr-live-{}", std::process::id());
    fs.mkdir(&d).unwrap();
    assert_eq!(fs.mkdir(&d).unwrap_err().status, abi::EXISTS);
    assert_eq!(fs.stat(&d).unwrap().kind, abi::KIND_DIR);
    let a = format!("{d}/a b&.txt");
    put(&fs, &a, b"hello datastore", 15, false).unwrap();
    assert_eq!(read_all(&fs, &a, 0), b"hello datastore");
    assert_eq!(read_all(&fs, &a, 6), b"datastore");
    assert_eq!(fs.stat(&a).unwrap().size, 15);
    assert_eq!(
        put(&fs, &a, b"x", 1, false).unwrap_err().status,
        abi::EXISTS
    );
    put(&fs, &a, b"spooled, no size", 0, true).unwrap();
    assert_eq!(read_all(&fs, &a, 0), b"spooled, no size");
    assert_eq!(
        put(&fs, &a, b"too long", 3, true).unwrap_err().status,
        abi::IO
    );
    assert_eq!(
        read_all(&fs, &a, 0),
        b"spooled, no size",
        "a failed upload keeps the file"
    );
    {
        let mut w = fs
            .writer(&format!("{d}/aborted"), false, 10, Box::new(|| false))
            .unwrap();
        w.write(b"half").unwrap();
    }
    let c = format!("{d}/c.txt");
    fs.rename(&a, &c, &|| false).unwrap();
    assert_eq!(names(&fs, &d), ["c.txt"], "no part files left");
    assert_eq!(
        fs.rename(&c, &c, &|| false).unwrap_err().status,
        abi::EXISTS
    );
    assert_eq!(fs.remove_dir(&d).unwrap_err().status, abi::NOT_EMPTY);
    fs.remove_file(&c).unwrap();
    assert_eq!(fs.stat(&c).unwrap_err().status, abi::NOT_FOUND);
    // A VM's files; a copy of its disk moved / deleted with its extent.
    let vm = "DC0/vms/DC0_H0_VM1";
    let files = names(&fs, vm);
    assert!(files.contains(&"DC0_H0_VM1.vmx".to_owned()), "{files:?}");
    for n in ["disk1.vmdk", "disk1-flat.vmdk"] {
        // vcsim writes an empty .vmx and flat extent; the descriptor has text.
        let data = read_all(&fs, &format!("{vm}/{n}"), 0);
        assert!(n.contains("flat") || data.starts_with(b"# Disk"));
        put(&fs, &format!("{d}/{n}"), &data, data.len() as u64, false).unwrap();
    }
    fs.rename(
        &format!("{d}/disk1.vmdk"),
        &format!("{d}/moved.vmdk"),
        &|| false,
    )
    .unwrap();
    let after = names(&fs, &d);
    assert!(
        after.contains(&"moved-flat.vmdk".to_owned())
            && !after.contains(&"disk1-flat.vmdk".to_owned()),
        "{after:?}"
    );
    fs.remove_file(&format!("{d}/moved.vmdk")).unwrap();
    assert_eq!(names(&fs, &d), Vec::<String>::new());
    fs.remove_dir(&d).unwrap();
    assert_eq!(fs.stat(&d).unwrap_err().status, abi::NOT_FOUND);
    // Guest files (container-backed VM).
    let g = "DC0/vms/guestvm/guest";
    assert!(names(&fs, "DC0/vms/guestvm").contains(&"guest".to_owned()));
    assert!(names(&fs, g).contains(&"etc".to_owned()));
    let gd = format!("{g}/tmp/cmdr-live-{}", std::process::id());
    fs.mkdir(&gd).unwrap();
    let gf = format!("{gd}/f.txt");
    put(&fs, &gf, b"hello guest", 11, false).unwrap();
    assert_eq!(read_all(&fs, &gf, 0), b"hello guest");
    assert_eq!(read_all(&fs, &gf, 6), b"guest");
    assert_eq!(fs.stat(&gf).unwrap().size, 11);
    put(&fs, &gf, b"spooled guest", 0, true).unwrap();
    assert_eq!(read_all(&fs, &gf, 0), b"spooled guest");
    let gm = format!("{gd}/moved.txt");
    fs.rename(&gf, &gm, &|| false).unwrap();
    assert_eq!(names(&fs, &gd), ["moved.txt"]);
    assert_ne!(fs.remove_dir(&gd).unwrap_err().status, abi::OK);
    fs.remove_file(&gm).unwrap();
    fs.remove_dir(&gd).unwrap();
    assert_eq!(fs.stat(&gd).unwrap_err().status, abi::NOT_FOUND);
}

// --- against the fake vCenter (fs/fake.rs) ----------------------------------------------------

use super::fake::Fake;
use commander_plugin_abi::auth::{Expired, Passphrase};

fn marks() -> std::result::Result<Bookmarks, String> {
    config::parse_bookmarks(
        "[lab]\nhost = \"h\"\nuser = \"u\"\npassword = \"pw\"\nguest_user = \"root\"\nguest_password = \"gpw\"\n\
         [noguest]\nhost = \"h\"\nuser = \"u\"\npassword = \"pw\"\n\
         [badguest]\nhost = \"h\"\nuser = \"u\"\npassword = \"pw\"\nguest_user = \"root\"\nguest_password = \"no\"\n\
         [nopw]\nhost = \"h\"\nuser = \"u\"\n",
    )
}

fn broken_marks() -> std::result::Result<Bookmarks, String> {
    Err("vc.toml: broken".into())
}

fn open_at(config: &str) -> (Arc<Fake>, Result<Vc>) {
    let (f, url) = Fake::start();
    let fs = Vc::open_with(config, marks, Some(url));
    (f, fs)
}

fn open(name: &str) -> (Arc<Fake>, Arc<Vc>) {
    let (f, fs) = open_at(&format!("vc://{name}"));
    (f, Arc::new(fs.unwrap()))
}

fn status<T>(r: Result<T>) -> abi::Status {
    r.err().map_or(abi::OK, |e| e.status)
}

#[test]
fn bookmark_list_top() {
    let fs = Arc::new(Vc::open_with("vc://", marks, None).unwrap());
    assert_eq!(
        names(&fs, ""),
        [NEW_CONNECTION, "badguest", "lab", "noguest", "nopw"]
    );
    assert_eq!(fs.stat("").unwrap().kind, abi::KIND_DIR);
    assert_eq!(fs.stat("lab").unwrap().kind, abi::KIND_DIR);
    assert_eq!(status(fs.stat("zzz")), abi::NOT_FOUND);
    assert_eq!(status(fs.stat(NEW_CONNECTION)), abi::INVALID);
    assert_eq!(status(fs.list(NEW_CONNECTION)), abi::INVALID);
    assert_eq!(status(fs.list("lab")), abi::UNSUPPORTED);
    assert_eq!(status(fs.mkdir("x")), abi::UNSUPPORTED);
    assert_eq!(status(fs.remove_file("lab")), abi::UNSUPPORTED);
    assert_eq!(status(fs.remove_dir("lab")), abi::UNSUPPORTED);
    assert_eq!(status(fs.rename("lab", "x", &|| false)), abi::UNSUPPORTED);
    assert_eq!(status(fs.reader("lab", 0)), abi::UNSUPPORTED);
    let broken = Arc::new(Vc::open_with("vc://", broken_marks, None).unwrap());
    assert_eq!(status(broken.list("")), abi::IO);
    assert_eq!(status(broken.stat("lab")), abi::IO);
}

#[test]
fn open_logs_in_or_asks() {
    assert_eq!(status(Vc::open_with("x://a", marks, None)), abi::INVALID);
    assert_eq!(status(open_at("vc://missing").1), abi::NOT_FOUND);
    assert_eq!(
        status(Vc::open_with("vc://lab", broken_marks, None)),
        abi::IO
    );
    let e = open_at("vc://nopw").1.err().unwrap();
    assert_eq!(e.status, abi::NEED_PASSPHRASE);
    let p = Passphrase::parse(&e.msg);
    assert!(p.password && !p.wrong && p.key == "u@h", "{p:?}");
    let e = open_at("vc://nopw\nwrong").1.err().unwrap();
    assert!(Passphrase::parse(&e.msg).wrong);
    assert!(open_at("vc://nopw\npw").1.is_ok());
    // Test connection: a refused login is a plain error; a bad draft INVALID.
    let e = open_at("vc://@test\nhost = \"h\"\nuser = \"u\"\npassword = \"no\"\n")
        .1
        .err()
        .unwrap();
    assert_eq!(e.status, abi::AUTH);
    assert!(
        e.msg.contains("check the user and password") && !e.msg.contains("no\""),
        "{}",
        e.msg
    );
    assert_eq!(status(open_at("vc://@test\nhost = 1").1), abi::INVALID);
    let (_, t) = open_at("vc://@test\n[x]\nhost = \"h\"\nuser = \"u\"\npassword = \"pw\"\n");
    assert_eq!(names(&Arc::new(t.unwrap()), ""), ["dc1", "dc2"]);
}

#[test]
fn inventory() {
    let (f, fs) = open("lab");
    assert_eq!(names(&fs, ""), ["dc1", "dc2"], "paged, bad names skipped");
    assert_eq!(names(&fs, "dc1"), ["datastores", "vms"]);
    assert_eq!(names(&fs, "dc1/datastores"), ["ds1"]);
    assert_eq!(names(&fs, "dc2/datastores"), Vec::<String>::new());
    assert_eq!(
        names(&fs, "dc1/vms"),
        ["web", "off", "win"],
        "first of two webs"
    );
    assert_eq!(
        names(&fs, "dc1/vms/web"),
        ["web.vmx", "disk.vmdk", "disk-flat.vmdk", "guest"]
    );
    let flat = fs
        .list("dc1/vms/web")
        .unwrap()
        .find(|i| i.name == "disk-flat.vmdk")
        .unwrap();
    assert_eq!(flat.size, 64);
    assert_eq!(
        names(&fs, "dc1/vms/off"),
        Vec::<String>::new(),
        "no tools: no guest"
    );
    assert_eq!(status(fs.stat("dc1/vms/off/guest")), abi::IO);
    assert_eq!(names(&fs, "dc1/vms/win/guest"), ["C", "D"]);
    assert_eq!(fs.stat("dc1/vms/win/guest").unwrap().kind, abi::KIND_DIR);
    for d in [
        "dc1",
        "dc1/datastores",
        "dc1/vms",
        "dc1/vms/web",
        "dc1/datastores/ds1",
        "dc1/vms/web/guest",
    ] {
        assert_eq!(fs.stat(d).unwrap().kind, abi::KIND_DIR, "{d}");
    }
    assert_eq!(fs.stat("dc1/vms/web/web.vmx").unwrap().size, 21);
    assert_eq!(status(fs.stat("dc1/vms/web/new.txt")), abi::NOT_FOUND);
    assert_eq!(status(fs.stat("dc9")), abi::NOT_FOUND);
    assert_eq!(status(fs.stat("dc1/datastores/nope")), abi::NOT_FOUND);
    assert_eq!(status(fs.stat("dc1/vms/nope")), abi::NOT_FOUND);
    assert_eq!(status(fs.list("dc1/other")), abi::NOT_FOUND);
    assert_eq!(status(fs.list("dc9")), abi::NOT_FOUND);
    // Cached for a while: the stats above made no new listing of datacenters.
    let views = f.calls("CreateContainerView");
    fs.stat("dc1/vms/web").unwrap();
    assert_eq!(f.calls("CreateContainerView"), views);
    // Inventory is not edited here.
    assert_eq!(status(fs.mkdir("dc1/vms/web/sub")), abi::UNSUPPORTED);
    assert_eq!(status(fs.mkdir("dc1/datastores/ds1")), abi::UNSUPPORTED);
    assert_eq!(status(fs.remove_dir("dc1/vms/web")), abi::UNSUPPORTED);
    assert_eq!(status(fs.remove_file("dc1")), abi::UNSUPPORTED);
    assert_eq!(
        status(fs.rename("dc1/vms/web", "dc1/vms/w2", &|| false)),
        abi::UNSUPPORTED
    );
    assert_eq!(status(fs.reader("dc1/vms", 0)), abi::INVALID);
    assert_eq!(
        status(fs.writer("dc1/vms", true, 1, Box::new(|| false))),
        abi::EXISTS
    );
}

#[test]
fn datastore_files() {
    let (f, fs) = open("lab");
    let d = "dc1/datastores/ds1/new dir";
    fs.mkdir(d).unwrap();
    assert_eq!(status(fs.mkdir(d)), abi::EXISTS);
    assert_eq!(
        status(fs.mkdir("dc1/datastores/ds1/no/such")),
        abi::NOT_FOUND
    );
    let a = format!("{d}/a&b.txt");
    put(&fs, &a, b"hello datastore", 15, false).unwrap();
    assert_eq!(read_all(&fs, &a, 0), b"hello datastore");
    assert_eq!(read_all(&fs, &a, 6), b"datastore");
    assert_eq!(read_all(&fs, &a, 99), b"");
    let st = fs.stat(&a).unwrap();
    assert_eq!(
        (st.size, st.kind, st.mtime.is_some()),
        (15, abi::KIND_FILE, true)
    );
    assert_eq!(status(put(&fs, &a, b"x", 1, false)), abi::EXISTS);
    put(&fs, &a, b"spooled", 0, true).unwrap();
    assert_eq!(read_all(&fs, &a, 0), b"spooled");
    assert_eq!(status(put(&fs, &a, b"too long", 3, true)), abi::IO);
    assert_eq!(status(put(&fs, &a, b"short", 30, true)), abi::IO);
    assert_eq!(
        read_all(&fs, &a, 0),
        b"spooled",
        "failed uploads keep the file"
    );
    {
        let mut w = fs
            .writer(&format!("{d}/aborted"), false, 10, Box::new(|| false))
            .unwrap();
        w.write(b"half").unwrap();
    }
    let mut w = fs
        .writer(&format!("{d}/cancelled"), false, 10, Box::new(|| true))
        .unwrap();
    assert_eq!(status(w.write(b"x")), abi::CANCELLED);
    drop(w);
    let w = fs
        .writer(&format!("{d}/cancelled"), false, 0, Box::new(|| true))
        .unwrap();
    assert_eq!(status(w.finish()), abi::CANCELLED);
    assert_eq!(names(&fs, d), ["a&b.txt"], "no part files left");
    let c = format!("{d}/c.txt");
    fs.rename(&a, &c, &|| false).unwrap();
    assert_eq!(status(fs.rename(&c, &c, &|| false)), abi::EXISTS);
    assert_eq!(
        status(fs.rename(&a, &format!("{d}/x"), &|| false)),
        abi::NOT_FOUND
    );
    assert_eq!(
        status(fs.rename(&c, &format!("{d}/x"), &|| true)),
        abi::CANCELLED
    );
    // The fake moved it before the cancel came: back.
    fs.rename(&format!("{d}/x"), &c, &|| false).unwrap();
    assert_eq!(status(fs.remove_dir(d)), abi::NOT_EMPTY);
    fs.remove_file(&c).unwrap();
    assert_eq!(status(fs.remove_file(&c)), abi::NOT_FOUND);
    fs.remove_dir(d).unwrap();
    assert_eq!(status(fs.stat(d)), abi::NOT_FOUND);
    assert_eq!(status(fs.list(d)), abi::NOT_FOUND);
    // A lost session logs in again once.
    let logins = f.calls("Login");
    f.expire.store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(names(&fs, "dc1/datastores/ds1"), ["web"]);
    assert_eq!(f.calls("Login"), logins + 1);
}

#[test]
fn vm_files_and_disks() {
    let (f, fs) = open("lab");
    let vm = "dc1/vms/web";
    assert_eq!(
        read_all(&fs, &format!("{vm}/web.vmx"), 0),
        b"config.version = \"8\"\n"
    );
    // A new file in the VM view lands next to its .vmx.
    put(&fs, &format!("{vm}/notes.txt"), b"n", 1, false).unwrap();
    assert!(f.dir.path().join("ds1/web/notes.txt").is_file());
    // Not in layoutEx (stat can't see it), yet a no-overwrite copy must not replace it.
    let again = put(&fs, &format!("{vm}/notes.txt"), b"m", 1, false);
    assert_eq!(status(again), abi::EXISTS);
    assert_eq!(
        std::fs::read(f.dir.path().join("ds1/web/notes.txt")).unwrap(),
        b"n"
    );
    assert!(!f.dir.path().join("ds1/web").read_dir().unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .contains("cmdr-part")
    }));
    let home = "dc1/datastores/ds1/web";
    // A descriptor moves (and deletes) with its extent; the extent's own op then finds it gone.
    fs.rename(
        &format!("{home}/disk.vmdk"),
        &format!("{home}/moved.vmdk"),
        &|| false,
    )
    .unwrap();
    assert!(f.dir.path().join("ds1/web/moved-flat.vmdk").is_file());
    assert_eq!(f.calls("MoveVirtualDisk_Task"), 1);
    put(&fs, &format!("{home}/x.txt"), b"x", 1, false).unwrap();
    assert_eq!(
        status(fs.rename(
            &format!("{home}/disk-flat.vmdk"),
            &format!("{home}/x.txt"),
            &|| false
        )),
        abi::EXISTS
    );
    fs.remove_file(&format!("{home}/moved.vmdk")).unwrap();
    assert!(!f.dir.path().join("ds1/web/moved-flat.vmdk").exists());
    fs.remove_file(&format!("{home}/moved-flat.vmdk")).unwrap();
    // A descriptor without its extent: the file alone.
    put(&fs, &format!("{home}/lone.vmdk"), b"# Disk", 6, false).unwrap();
    fs.remove_file(&format!("{home}/lone.vmdk")).unwrap();
    assert_eq!(f.calls("DeleteVirtualDisk_Task"), 2);
    assert!(!f.dir.path().join("ds1/web/lone.vmdk").exists());
}

#[test]
fn guest_files() {
    let (f, fs) = open("lab");
    let g = "dc1/vms/web/guest";
    assert_eq!(names(&fs, g), ["etc", "tmp"], "paged past . and ..");
    assert_eq!(fs.stat(&format!("{g}/etc/hosts")).unwrap().size, 20);
    let d = format!("{g}/tmp/d");
    fs.mkdir(&d).unwrap();
    assert_eq!(status(fs.mkdir(&d)), abi::EXISTS);
    let a = format!("{d}/a.txt");
    put(&fs, &a, b"hello guest", 11, false).unwrap();
    assert_eq!(read_all(&fs, &a, 0), b"hello guest");
    assert_eq!(read_all(&fs, &a, 6), b"guest", "no ranges: skipped forward");
    put(&fs, &a, b"spooled", 0, true).unwrap();
    assert_eq!(read_all(&fs, &a, 0), b"spooled");
    assert_eq!(status(fs.reader(&format!("{d}/none"), 0)), abi::NOT_FOUND);
    {
        let mut w = fs
            .writer(&format!("{d}/aborted"), false, 10, Box::new(|| false))
            .unwrap();
        w.write(b"half").unwrap();
    }
    assert_eq!(names(&fs, &d), ["a.txt"], "no part files left");
    let b = format!("{d}/b.txt");
    fs.rename(&a, &b, &|| false).unwrap();
    let d2 = format!("{g}/tmp/d2");
    fs.rename(&d, &d2, &|| false).unwrap();
    assert_eq!(f.calls("MoveDirectoryInGuest"), 1);
    assert_eq!(status(fs.remove_dir(&d2)), abi::NOT_EMPTY);
    fs.remove_file(&format!("{d2}/b.txt")).unwrap();
    fs.remove_dir(&d2).unwrap();
    assert_eq!(status(fs.stat(&d2)), abi::NOT_FOUND);
    // Across a guest and a datastore: the host copies instead.
    put(&fs, &a.replace("/d/", "/"), b"x", 1, false).unwrap();
    assert_eq!(
        status(fs.rename(
            &format!("{g}/tmp/a.txt"),
            "dc1/datastores/ds1/a.txt",
            &|| false
        )),
        abi::UNSUPPORTED
    );
}

#[test]
fn guest_login_missing_or_refused_offers_the_bookmark() {
    for (bm, why) in [("noguest", "no guest login"), ("badguest", "refused")] {
        let (_, fs) = open(bm);
        let e = fs.list("dc1/vms/web/guest").unwrap_err();
        assert_eq!(e.status, abi::AUTH_EXPIRED, "{bm}");
        let x = Expired::parse(&e.msg);
        assert!(
            x.msg.contains("guest OS user and password") && x.msg.contains(why),
            "{x:?}"
        );
        assert_eq!(x.edit.as_deref(), Some(format!("vc://{bm}").as_str()));
        assert!(!e.msg.contains("gpw") && !e.msg.contains("\"no\""));
        // Datastores need no guest login.
        assert_eq!(names(&fs, "dc1/datastores"), ["ds1"]);
    }
    let (_, t) = open_at("vc://@test\nhost = \"h\"\nuser = \"u\"\npassword = \"pw\"\n");
    let e = Arc::new(t.unwrap()).list("dc1/vms/web/guest").unwrap_err();
    assert_eq!(Expired::parse(&e.msg).edit, None, "no bookmark to edit");
}

#[test]
fn guest_paths() {
    let vm = |windows: bool| Vm {
        name: "v".into(),
        mo: Mo::new("VirtualMachine", "vm-1"),
        files: Vec::new(),
        vmx: String::new(),
        tools: true,
        windows,
        drives: Vec::new(),
    };
    let w = GuestPath::of(&vm(true), "C/Users/me");
    assert_eq!(w.os, r"C:\Users\me");
    let (dir, base) = w.split().unwrap();
    assert_eq!((dir.os.as_str(), base.as_str()), (r"C:\Users", "me"));
    let (root, base) = GuestPath::of(&vm(true), "C/x").split().unwrap();
    assert_eq!((root.os.as_str(), base.as_str()), (r"C:\", "x"));
    assert_eq!(GuestPath::of(&vm(true), "D").os, r"D:\");
    assert!(GuestPath::of(&vm(true), "D").split().is_none());
    assert_eq!(GuestPath::of(&vm(true), "").os, "");
    let l = GuestPath::of(&vm(false), "etc/hosts");
    assert_eq!(l.os, "/etc/hosts");
    let (dir, _) = l.split().unwrap();
    assert_eq!(dir.os, "/etc");
    assert_eq!(GuestPath::of(&vm(false), "etc").split().unwrap().0.os, "/");
    assert!(GuestPath::of(&vm(false), "").split().is_none());
    assert_eq!(pct("a b/ü", true), "a%20b/%C3%BC");
    assert_eq!(pct("a/b", false), "a%2Fb");
    assert_eq!(split_ds_path("[ds 1] a/b"), Some(("ds 1", "a/b")));
    assert_eq!(split_ds_path("nope"), None);
}

/// A copy job runs many files at once (plugin.toml `parallel_files`): uploads and downloads of
/// datastore and guest files on one mount, all at the same time.
#[test]
fn parallel_files_on_one_mount() {
    const N: usize = 8;
    let (_f, fs) = open("lab");
    let dirs = ["dc1/datastores/ds1/par", "dc1/vms/web/guest/tmp/par"];
    dirs.iter().for_each(|d| fs.mkdir(d).unwrap());
    let go = std::sync::Barrier::new(2 * N);
    std::thread::scope(|s| {
        for d in dirs {
            for i in 0..N {
                let (fs, go) = (&fs, &go);
                s.spawn(move || {
                    go.wait();
                    let (p, data) = (format!("{d}/f{i}"), format!("file {i} of {d}"));
                    put(fs, &p, data.as_bytes(), data.len() as u64, false).unwrap();
                    assert_eq!(read_all(fs, &p, 0), data.as_bytes());
                });
            }
        }
    });
    for d in dirs {
        assert_eq!(names(&fs, d).len(), N, "{d}");
    }
}

/// A session lost while many files are in flight: the parallel calls that see
/// `NotAuthenticated` log in once between them and all carry on.
#[test]
fn parallel_calls_on_a_lost_session_log_in_once() {
    const N: usize = 16;
    let (f, fs) = open("lab");
    let d = "dc1/datastores/ds1";
    assert_eq!(names(&fs, d), ["web"]);
    let logins = f.calls("Login");
    *f.session.lock().unwrap() = None; // the server dropped the session
    let go = std::sync::Barrier::new(N);
    std::thread::scope(|s| {
        for _ in 0..N {
            let (fs, go) = (&fs, &go);
            s.spawn(move || {
                go.wait();
                fs.stat(&format!("{d}/web/web.vmx")).unwrap();
            });
        }
    });
    assert_eq!(f.calls("Login"), logins + 1);
}

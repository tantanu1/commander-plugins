//! The plugin layer end to end: a fake Proxmox API (`api::mock`) whose storage `local` and
//! `lvm` live in a temp dir, the local `sh` standing in for `ssh` (with a fake `pct`) and for
//! the QEMU guest agent (skipped without `sh` + GNU `dd`).
use super::*;
use crate::api::mock::{Req, serve};
use crate::config::parse_bookmarks;
use commander_plugin_abi::auth::{Expired, Passphrase};
use commander_plugin_abi::glue::Fs;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;

/// What the fake server saw (mutations).
type Log = Arc<Mutex<Vec<String>>>;

/// `sh`-side path: `C:\x` -> `/c/x` (Git Bash), 8.3 short names expanded.
fn sh_path(p: &Path) -> String {
    let p = std::fs::canonicalize(p).unwrap();
    let s = p
        .to_str()
        .unwrap()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/");
    match s.as_bytes() {
        [d, b':', b'/', ..] => format!("/{}{}", (*d as char).to_ascii_lowercase(), &s[2..]),
        _ => s,
    }
}

fn sub(ctype: &str) -> &'static str {
    path::content_dir(ctype).unwrap_or("x")
}

fn ok(data: &str) -> (u16, String) {
    (200, format!("{{\"data\":{data}}}"))
}

fn err(code: u16, msg: &str) -> (u16, String) {
    (code, format!("{{\"data\":null,\"message\":\"{msg}\"}}"))
}

fn pct_decode(s: &str) -> String {
    commander_plugin_abi::url::pct_decode(s).unwrap()
}

/// `name` field / file part of our multipart body.
fn multipart(body: &[u8]) -> (String, String, Vec<u8>) {
    let text = String::from_utf8_lossy(body).into_owned();
    let content = text
        .split("name=\"content\"\r\n\r\n")
        .nth(1)
        .and_then(|r| r.split("\r\n").next())
        .unwrap_or("")
        .to_owned();
    let name = text
        .split("filename=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or("")
        .to_owned();
    let start = text.find("octet-stream\r\n\r\n").unwrap() + "octet-stream\r\n\r\n".len();
    let end = text.rfind("\r\n--").unwrap();
    (content, name, body[start..end].to_vec())
}

/// Agent execs run so far: pid -> (exitcode, stdout, stderr, polled once).
type Execs = Arc<Mutex<HashMap<u64, (i32, String, String, bool)>>>;

/// The guest agent's `exec` of `/bin/sh -c <WRAP> <script> <args>`: the script runs in the
/// local `sh` and its stdout comes back base64 (what WRAP does; WRAP itself is tested in
/// `top`: running it here costs ~5 process spawns per exec, seconds on Windows).
fn agent_exec(body: &str, execs: &Execs) -> (u16, String) {
    static PID: AtomicU64 = AtomicU64::new(1);
    assert!(
        body.len() <= 65536,
        "agent exec body of {} bytes",
        body.len()
    );
    let mut cmd = Vec::new();
    let mut input = String::new();
    for kv in body.split('&') {
        let (k, v) = kv.split_once('=').unwrap();
        match k {
            "command" => cmd.push(pct_decode(v)),
            "input-data" => input = pct_decode(v),
            _ => {}
        }
    }
    let mut child = std::process::Command::new("sh")
        .arg("-c")
        .arg(&cmd[3])
        .arg("sh")
        .args(&cmd[4..])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), input.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let pid = PID.fetch_add(1, Ordering::Relaxed);
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    execs.lock().unwrap().insert(
        pid,
        (
            out.status.code().unwrap_or(-1),
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &out.stdout),
            text(&out.stderr),
            false,
        ),
    );
    ok(&format!("{{\"pid\":{pid}}}"))
}

/// `exec-status`: "running" on the first poll of a pid, then the result.
fn agent_status(query: &str, execs: &Execs) -> (u16, String) {
    let pid: u64 = query.strip_prefix("pid=").unwrap().parse().unwrap();
    if pid == 0 {
        return ok("{\"exited\":0}"); // VM 107: never done
    }
    let mut all = execs.lock().unwrap();
    let e = all.get_mut(&pid).unwrap();
    if !e.3 {
        e.3 = true;
        return ok("{\"exited\":0}");
    }
    let j = |s: &str| serde_json::to_string(s).unwrap();
    ok(&format!(
        "{{\"exited\":1,\"exitcode\":{},\"out-data\":{},\"err-data\":{}}}",
        e.0,
        j(&e.1),
        j(&e.2)
    ))
}

fn fake(root: PathBuf, log: Log) -> String {
    let sh = sh_path(&root);
    let execs = Execs::default();
    serve(Arc::new(move |r: &Req| {
        let (path, query) = r.path.split_once('?').unwrap_or((&r.path, ""));
        let seg: Vec<String> = path.split('/').map(pct_decode).collect();
        let seg: Vec<&str> = seg.iter().map(String::as_str).collect();
        let body = String::from_utf8_lossy(&r.body).into_owned();
        // Ticket R = a user without Sys.Audit on a single-node server.
        let restricted = r.header("cookie") == Some("PVEAuthCookie=R");
        let authed = restricted || r.header("cookie") == Some("PVEAuthCookie=T");
        match (r.method.as_str(), &seg[1..]) {
            ("POST", ["access", "ticket"]) if body.contains("password=restricted") => {
                ok("{\"ticket\":\"R\",\"CSRFPreventionToken\":\"C\"}")
            }
            ("POST", ["access", "ticket"]) => match body.contains("password=pw") {
                true => ok("{\"ticket\":\"T\",\"CSRFPreventionToken\":\"C\"}"),
                false => (401, String::new()),
            },
            _ if !authed => (401, String::new()),
            ("GET", ["cluster", "status"]) if restricted => err(403, "Permission check failed"),
            ("GET", ["nodes"]) if restricted => ok("[{\"node\":\"pve\"}]"),
            ("GET", ["version"]) => ok("{}"),
            ("GET", ["cluster", "status"]) => ok("[{\"type\":\"cluster\",\"name\":\"c\"},\
                 {\"type\":\"node\",\"name\":\"pve\",\"ip\":\"10.0.0.1\",\"local\":1},\
                 {\"type\":\"node\",\"name\":\"b\",\"ip\":\"10.0.0.2\",\"local\":0},\
                 {\"type\":\"node\",\"name\":\"bad\",\"ip\":\"-oProxyCommand=x\"}]"),
            ("GET", ["cluster", "ha", "resources"]) => {
                log.lock().unwrap().push("GET ha".into());
                ok(
                    "[{\"sid\":\"vm:102\",\"group\":\"g1\",\"state\":\"started\"},\
                    {\"sid\":\"ct:201\",\"state\":\"started\"}]",
                )
            }
            ("GET", ["cluster", "resources"]) if query == "type=vm" => {
                log.lock().unwrap().push("GET resources".into());
                ok(
                    "[{\"vmid\":100,\"node\":\"pve\",\"type\":\"qemu\",\"name\":\"web\",\"status\":\"running\"},\
                 {\"vmid\":101,\"node\":\"pve\",\"type\":\"lxc\",\"name\":\"ct\",\"status\":\"running\"},\
                 {\"vmid\":555,\"node\":\"b\",\"type\":\"qemu\",\"name\":\"far\",\"status\":\"running\"},\
                 {\"vmid\":666,\"node\":\"pve\",\"type\":\"lxc\",\"status\":\"stopped\"},\
                 {\"vmid\":999,\"node\":\"pve\",\"type\":\"other\"},\
                 {\"vmid\":201,\"node\":\"pve\",\"type\":\"lxc\",\"name\":\"ct1\",\"status\":\"running\",\
                  \"hastate\":\"started\"},\
                 {\"vmid\":102,\"node\":\"pve\",\"type\":\"qemu\",\"name\":\"vm\",\"status\":\"running\",\
                  \"pool\":\"prod\",\"hastate\":\"started\",\
                  \"cpu\":0.5,\"mem\":100,\"maxmem\":200,\"uptime\":60,\"netin\":1,\"netout\":2},\
                 {\"vmid\":103,\"node\":\"pve\",\"type\":\"qemu\",\"name\":\"off\",\"status\":\"stopped\"},\
                 {\"vmid\":104,\"node\":\"pve\",\"type\":\"qemu\",\"name\":\"noagent\",\"status\":\"running\"},\
                 {\"vmid\":105,\"node\":\"pve\",\"type\":\"qemu\",\"name\":\"win\",\"status\":\"running\"},\
                 {\"vmid\":106,\"node\":\"pve\",\"type\":\"qemu\",\"name\":\"locked\",\"status\":\"running\"},\
                 {\"vmid\":107,\"node\":\"pve\",\"type\":\"qemu\",\"name\":\"hang\",\"status\":\"running\"},\
                 {\"vmid\":9000,\"node\":\"pve\",\"type\":\"qemu\",\"name\":\"tpl\",\"status\":\"stopped\",\"template\":1}]",
                )
            }
            ("GET", ["nodes"]) => ok("[{\"node\":\"pve\"},{\"node\":\"b\"},{\"x\":1}]"),
            ("GET", ["nodes", "pve", "storage"]) => ok(
                "[{\"storage\":\"local\",\"content\":\"iso,vztmpl,backup,snippets,import\",\
                 \"type\":\"dir\",\"total\":1000,\"used\":400,\"avail\":600,\"shared\":0,\"active\":1},\
                 {\"storage\":\"lvm\",\"content\":\"images,rootdir\"},\
                 {\"storage\":\"other\",\"content\":\"images\"},{\"storage\":\"rbd\"}]",
            ),
            ("GET", ["nodes", "pve", "storage", "local", "content"]) => {
                let ctype = query.strip_prefix("content=").unwrap_or("");
                let mut v = Vec::new();
                for e in std::fs::read_dir(root.join("local").join(sub(ctype)))
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    let n = e.file_name().into_string().unwrap();
                    if !n.starts_with('.') && !n.ends_with(".protected") {
                        let size = e.metadata().unwrap().len();
                        // `<name>.protected` next to a file = backup protection on.
                        let prot = e.path().with_file_name(format!("{n}.protected")).exists();
                        v.push(format!(
                            "{{\"volid\":\"local:{ctype}/{n}\",\"content\":\"{ctype}\",\"size\":{size},\"ctime\":1700000000,\"protected\":{}}}",
                            u8::from(prot)
                        ));
                    }
                }
                ok(&format!("[{}]", v.join(",")))
            }
            ("GET", ["nodes", "pve", "storage", "lvm", "content"]) if query == "content=images" => {
                ok(
                    "[{\"volid\":\"lvm:vm-100-disk-0\",\"content\":\"images\",\"size\":11,\"vmid\":100},\
                 {\"volid\":\"lvm:vm-999-disk-0\",\"content\":\"images\",\"size\":1,\"vmid\":\"999\"},\
                 {\"volid\":\"lvm:vm-555-disk-0\",\"content\":\"images\",\"size\":1,\"vmid\":555},\
                 {\"volid\":\"lvm:base-disk\",\"content\":\"images\"},{\"volid\":5},\
                 {\"volid\":\"lvm:vm-101-disk-9\",\"content\":\"rootdir\"}]",
                )
            }
            ("GET", ["nodes", "pve", "storage", "rbd", "content"]) => {
                ok("[{\"volid\":\"rbd:vm-101-disk-0\",\"content\":\"images\",\"vmid\":101}]")
            }
            ("GET", ["nodes", "pve", "storage", _, "content"]) => ok("[]"),
            ("GET", ["nodes", "pve", "storage", sid, "content", volid]) => {
                let (_, volname) = volid.split_once(':').unwrap();
                match *sid {
                    "local" => {
                        let (ct, n) = volname.split_once('/').unwrap();
                        ok(&format!("{{\"path\":\"{sh}/local/{}/{n}\"}}", sub(ct)))
                    }
                    "lvm" => ok(&format!("{{\"path\":\"{sh}/lvm/{volname}\"}}")),
                    _ => ok("{\"path\":\"rbd:pool/vm-101-disk-0\"}"),
                }
            }
            ("GET", ["storage", "local"]) => ok(&format!("{{\"path\":\"{sh}/local\"}}")),
            ("GET", ["storage", _]) => ok("{\"type\":\"lvmthin\"}"),
            ("GET", ["nodes", "pve", "qemu"]) => {
                ok("[{\"vmid\":102},{\"vmid\":100,\"name\":\"web\"},{\"name\":\"novmid\"}]")
            }
            ("GET", ["nodes", "pve", "lxc"]) => ok("[{\"vmid\":\"101\",\"name\":\"ct\"}]"),
            ("GET", ["nodes", "pve", "qemu", "100", "config"]) => {
                ok("{\"name\":\"web\",\"scsi0\":\"lvm:vm-100-disk-0,size=11\",\
                 \"ide2\":\"local:iso/a.iso,media=cdrom\",\"cores\":2}")
            }
            ("GET", ["nodes", "pve", "lxc", "101", "config"]) => {
                ok("{\"rootfs\":\"rbd:vm-101-disk-0,size=8G\",\"mp0\":\"/srv,mp=/srv\"}")
            }
            ("GET", ["nodes", "pve", "lxc", "666", "config"]) => {
                err(403, "Permission check failed")
            }
            ("GET", ["nodes", _, _, _, "config"]) => {
                err(500, "Configuration file 'nodes/pve/x.conf' does not exist")
            }
            ("POST", ["nodes", "pve", "storage", "local", "upload"]) => {
                assert_eq!(r.header("csrfpreventiontoken"), Some("C"));
                let (ctype, name, data) = multipart(&r.body);
                std::fs::write(root.join("local").join(sub(&ctype)).join(&name), data).unwrap();
                log.lock().unwrap().push(format!("upload {ctype} {name}"));
                match name.contains("slow") {
                    true => ok("\"UPID:pve:9:slow:\""),
                    false => ok("\"UPID:pve:1:upload:\""),
                }
            }
            ("GET", ["nodes", "pve", "tasks", "UPID:pve:9:slow:", "status"]) => {
                ok("{\"status\":\"running\"}")
            }
            ("GET", ["nodes", "pve", "tasks", _, "status"]) => {
                ok("{\"status\":\"stopped\",\"exitstatus\":\"OK\"}")
            }
            ("DELETE", ["nodes", "pve", "storage", sid, "content", volid]) => {
                log.lock().unwrap().push(format!("delete {volid}"));
                if *sid == "local" {
                    let (_, volname) = volid.split_once(':').unwrap();
                    let (ct, n) = volname.split_once('/').unwrap();
                    std::fs::remove_file(root.join("local").join(sub(ct)).join(n)).unwrap();
                    return ok("\"UPID:pve:2:del:\"");
                }
                ok("null")
            }
            ("POST", ["nodes", "pve", "qemu", id, "agent", "exec"]) => match *id {
                "104" => err(500, "QEMU guest agent is not running"),
                "105" => err(
                    500,
                    "Agent error: Failed to execute child process /bin/sh (No such file or directory)",
                ),
                "106" => err(403, "Permission check failed (VM.Monitor)"),
                "107" => ok("{\"pid\":0}"),
                _ => agent_exec(&body, &execs),
            },
            ("GET", ["nodes", "pve", "qemu", _, "agent", "exec-status"]) => {
                agent_status(query, &execs)
            }
            ("POST", ["nodes", "pve", g, id, "status", cmd]) => {
                log.lock()
                    .unwrap()
                    .push(format!("{g} {id} status {cmd} {body}"));
                ok("\"UPID:pve:5:power:\"")
            }
            ("GET", ["nodes", "pve", "lxc", "201", "interfaces"]) => {
                ok("[{\"name\":\"lo\",\"inet\":\"127.0.0.1/8\"}]")
            }
            ("POST", ["nodes", "pve", g, id, call]) => {
                log.lock().unwrap().push(format!("{g} {id} {call} {body}"));
                ok("\"UPID:pve:3:move:\"")
            }
            _ => (404, String::new()),
        }
    }))
}

fn marks() -> std::result::Result<Bookmarks, String> {
    parse_bookmarks(
        "[lab]\nhost = \"h\"\npassword = \"pw\"\n[nopw]\nhost = \"h\"\n\
         [ro]\nhost = \"h\"\npassword = \"restricted\"\n",
    )
}

fn broken_marks() -> std::result::Result<Bookmarks, String> {
    Err("pve.toml: broken".into())
}

struct Env {
    fs: Arc<Pve>,
    root: tempfile::TempDir,
    log: Log,
    /// `sh` + GNU dd present: SSH paths are exercised.
    sh: bool,
}

fn env() -> Env {
    let root = tempfile::tempdir().unwrap();
    for d in [
        "template/iso",
        "template/cache",
        "snippets",
        "dump",
        "import",
    ] {
        std::fs::create_dir_all(root.path().join("local").join(d)).unwrap();
    }
    std::fs::create_dir_all(root.path().join("lvm")).unwrap();
    std::fs::write(root.path().join("lvm/vm-100-disk-0"), "disk-bytes!").unwrap();
    std::fs::write(root.path().join("local/template/iso/a.iso"), "ISO").unwrap();
    let log = Log::default();
    let url = fake(root.path().to_owned(), Arc::clone(&log));
    let mut fs = Pve::open_with("pve://lab", marks, Some(url)).unwrap();
    let local = Ssh::local_pct();
    let sh = local
        .run("dd if=/dev/null iflag=skip_bytes skip=0 status=none")
        .is_ok();
    let cache = fs.conn_mut().unwrap().ssh.get_mut().unwrap();
    cache.insert("pve".into(), local);
    Env {
        fs: Arc::new(fs),
        root,
        log,
        sh,
    }
}

fn names(fs: &Arc<Pve>, dir: &str) -> Vec<String> {
    let mut l = Fs::list(fs, dir).unwrap();
    let mut out = Vec::new();
    loop {
        let b = <Pve as Fs>::next_batch(&mut l, 2, &|| false).unwrap();
        if b.is_empty() {
            return out;
        }
        out.extend(b.into_iter().map(|i| i.name));
    }
}

fn read(fs: &Pve, p: &str, off: u64) -> Result<String> {
    let mut s = String::new();
    Fs::reader(fs, p, off)?.read_to_string(&mut s).unwrap();
    Ok(s)
}

fn status<T>(r: Result<T>) -> abi::Status {
    r.err().map_or(abi::OK, |e| e.status)
}

#[test]
fn bookmark_list_and_open_errors() {
    let top = Arc::new(Pve::open_with("pve://", marks, None).unwrap());
    assert_eq!(
        names(&top, ""),
        [NEW_CONNECTION, "lab", "nopw", "ro"],
        "the pseudo dir first"
    );
    // Every op on it is refused (the host opens its form instead of listing it).
    let never = &|| false;
    for p in [NEW_CONNECTION, "<New connection>/x"] {
        let inv = |s: abi::Status| assert_eq!(s, abi::INVALID, "{p}");
        inv(status(Fs::stat(&*top, p)));
        inv(status(Fs::list(&top, p)));
        inv(status(Fs::reader(&*top, p, 0)));
        inv(status(Fs::writer(&top, p, true, 0)));
        inv(status(Fs::mkdir(&*top, p)));
        inv(status(Fs::remove_dir(&*top, p)));
        inv(status(Fs::remove_file(&*top, p)));
        inv(status(Fs::rename(&*top, p, "lab", never)));
        inv(status(size(&top, p).unwrap()));
        inv(status(props(&top, p).unwrap()));
    }
    assert!(Fs::list(&top, "").is_ok());
    // Even with no bookmarks at all.
    let empty = || Ok(Bookmarks::new());
    let none = Arc::new(Pve::open_with("pve://", empty, None).unwrap());
    assert_eq!(names(&none, ""), [NEW_CONNECTION]);
    assert_eq!(Fs::stat(&*top, "").unwrap().kind, abi::KIND_DIR);
    assert_eq!(Fs::stat(&*top, "lab").unwrap().kind, abi::KIND_DIR);
    assert_eq!(status(Fs::list(&top, "lab")), abi::NOT_FOUND);
    assert_eq!(status(Fs::reader(&*top, "lab/x", 0)), abi::UNSUPPORTED);
    assert_eq!(
        status(Fs::writer(&top, "lab/x", false, 0)),
        abi::UNSUPPORTED
    );
    assert_eq!(status(Fs::remove_file(&*top, "lab/x")), abi::UNSUPPORTED);
    assert_eq!(
        status(Fs::rename(&*top, "a", "b", &|| false)),
        abi::UNSUPPORTED
    );
    let broken = Arc::new(Pve::open_with("pve://", broken_marks, None).unwrap());
    assert_eq!(status(Fs::list(&broken, "")), abi::IO);
    assert_eq!(status(<Pve as Fs>::open("http://x")), abi::INVALID);
    assert_eq!(
        status(Pve::open_with("pve://lab", broken_marks, None)),
        abi::IO
    );
    assert_eq!(
        status(Pve::open_with("pve://zz", marks, None)),
        abi::NOT_FOUND
    );

    let e = env();
    let url = |_: ()| Some(fake(e.root.path().to_owned(), Log::default()));
    let x = Pve::open_with("pve://nopw/", marks, url(())).err().unwrap();
    assert_eq!(x.status, abi::NEED_PASSPHRASE);
    assert!(!Passphrase::parse(&x.msg).wrong);
    let x = Pve::open_with("pve://nopw\nwrong", marks, url(()))
        .err()
        .unwrap();
    assert!(x.status == abi::NEED_PASSPHRASE && Passphrase::parse(&x.msg).wrong);
    assert!(Pve::open_with("pve://nopw\npw", marks, url(())).is_ok());
    // Host connection test: the draft bookmark is the secret; a refusal is AUTH, not a prompt.
    let draft = "pve://@test\n[new]\nhost = \"h\"\npassword = \"hunter2\"\n";
    let x = Pve::open_with(draft, marks, url(())).err().unwrap();
    assert_eq!(x.status, abi::AUTH);
    assert!(!x.msg.contains("hunter2"), "{}", x.msg);
    // An SSH check runs only with SSH set up (key file or ssh_password; no password reuse).
    let set_ssh = |s: Option<Ssh>| TEST_SSH.with(|t| *t.borrow_mut() = s);
    set_ssh(Some(Ssh::local()));
    let good = Arc::new(
        Pve::open_with(
            "pve://@test\nhost = \"h\"\npassword = \"pw\"\n",
            marks,
            url(()),
        )
        .unwrap(),
    );
    assert_eq!(names(&good, "_storage"), ["b", "pve"]);
    let refused = Ssh::script(&[
        "sh",
        "-c",
        "echo 'Warning: added' >&2; echo 'root@h: Permission denied (password).' >&2; exit 255",
        "sh",
    ]);
    set_ssh(Some(refused));
    let x = Pve::open_with(
        "pve://@test\nhost = \"h\"\npassword = \"pw\"\nssh_password = \"bad\"\n",
        marks,
        url(()),
    )
    .err()
    .unwrap();
    assert_eq!(x.status, abi::AUTH);
    assert!(
        x.msg == "pve: API OK, SSH failed: root@h: Permission denied (password)."
            && !x.msg.contains("bad"),
        "{}",
        x.msg
    );
    // No SSH set up (token, no key, no ssh_password): the API check alone.
    let token = "pve://@test\nhost = \"h\"\nuser = \"root@pve\"\npassword = \"pw\"\n";
    assert!(Pve::open_with(token, marks, url(())).is_ok());
    set_ssh(None);
    assert_eq!(
        status(Pve::open_with("pve://@test\nnot toml", marks, None)),
        abi::INVALID
    );
    assert_eq!(
        status(Pve::open_with("pve://@test", marks, None)),
        abi::INVALID
    );
}

#[test]
fn browse() {
    let Env {
        fs, root: _root, ..
    } = env();
    assert_eq!(names(&fs, "_storage"), ["b", "pve"]);
    assert_eq!(names(&fs, "_storage/pve"), ["storage", "qemu", "lxc"]);
    assert_eq!(
        names(&fs, "_storage/pve/storage"),
        ["local", "lvm", "other", "rbd"]
    );
    assert_eq!(
        names(&fs, "_storage/pve/storage/local"),
        ["iso", "vztmpl", "backup", "snippets", "import"]
    );
    assert!(names(&fs, "_storage/pve/storage/rbd").is_empty());
    assert_eq!(
        status(Fs::list(&fs, "_storage/pve/storage/nope")),
        abi::NOT_FOUND
    );
    assert_eq!(names(&fs, "_storage/pve/storage/local/iso"), ["a.iso"]);
    assert_eq!(
        names(&fs, "_storage/pve/storage/lvm/images"),
        [
            "vm-100-disk-0",
            "vm-999-disk-0",
            "vm-555-disk-0",
            "base-disk"
        ]
    );
    assert_eq!(names(&fs, "_storage/pve/qemu"), ["100-web", "102"]);
    assert_eq!(names(&fs, "_storage/pve/lxc"), ["101-ct"]);
    assert_eq!(names(&fs, "_storage/pve/qemu/100-web"), ["scsi0.raw"]);
    assert_eq!(names(&fs, "_storage/pve/lxc/101-ct"), ["rootfs.raw"]);
    assert_eq!(
        status(Fs::list(&fs, "_storage/pve/qemu/102")),
        abi::NOT_FOUND
    );
    assert_eq!(
        status(Fs::list(&fs, "_storage/pve/storage/local/iso/a.iso")),
        abi::NOT_FOUND
    );
    assert_eq!(
        status(Fs::list(&fs, "_storage/pve/qemu/100/scsi0.raw")),
        abi::NOT_FOUND
    );
    assert_eq!(
        status(Fs::list(&fs, "_storage/pve/bogus/x/y/z")),
        abi::NOT_FOUND
    );
    let iso = Fs::stat(&*fs, "_storage/pve/storage/local/iso/a.iso").unwrap();
    assert_eq!(
        (iso.kind, iso.size, iso.mtime),
        (abi::KIND_FILE, 3, Some(1_700_000_000_000_000_000))
    );
    let disk = Fs::stat(&*fs, "_storage/pve/lxc/101-ct/rootfs.raw").unwrap();
    assert_eq!((disk.size, disk.mtime), (8 << 30, None));
    assert_eq!(Fs::stat(&*fs, "_storage/pve").unwrap().kind, abi::KIND_DIR);
    assert_eq!(
        status(Fs::stat(&*fs, "_storage/pve/storage/local/iso/zz.iso")),
        abi::NOT_FOUND
    );
    assert_eq!(status(Fs::stat(&*fs, "zz")), abi::NOT_FOUND);
    assert_eq!(status(Fs::mkdir(&*fs, "_storage/pve/x")), abi::UNSUPPORTED);
    assert_eq!(
        status(Fs::remove_dir(&*fs, "_storage/pve")),
        abi::UNSUPPORTED
    );
    assert_eq!(fs.public_url("_storage/pve"), None);
}

#[test]
fn reads() {
    let Env {
        fs,
        sh,
        root: _root,
        ..
    } = env();
    assert_eq!(
        status(Fs::reader(&*fs, "_storage/pve/storage", 0)),
        abi::UNSUPPORTED
    );
    assert_eq!(
        status(Fs::reader(&*fs, "_storage/pve/storage/local/iso/zz", 0)),
        abi::NOT_FOUND
    );
    assert_eq!(
        status(Fs::reader(&*fs, "_storage/pve/qemu/100-web/zz.raw", 0)),
        abi::NOT_FOUND
    );
    // RBD has no server path: no raw access.
    let e = Fs::reader(&*fs, "_storage/pve/lxc/101-ct/rootfs.raw", 0)
        .err()
        .unwrap();
    assert!(
        e.status == abi::UNSUPPORTED && e.msg.contains("no plain server path"),
        "{}",
        e.msg
    );
    if !sh {
        eprintln!("skipped SSH reads: no sh + GNU dd");
        return;
    }
    assert_eq!(
        read(&fs, "_storage/pve/qemu/100-web/scsi0.raw", 5).unwrap(),
        "bytes!"
    );
    assert_eq!(
        read(&fs, "_storage/pve/storage/lvm/images/vm-100-disk-0", 0).unwrap(),
        "disk-bytes!"
    );
    let e = fs
        .reader(
            "_storage/pve/storage/local/iso/a.iso",
            0,
            Some(Box::new(|| true)),
        )
        .err()
        .unwrap();
    assert_eq!(e.status, abi::CANCELLED, "{}", e.msg);
}

#[test]
fn uploads_and_ssh_writes() {
    let Env { fs, root, log, sh } = env();
    let iso = "_storage/pve/storage/local/iso/new.iso";
    let mut w = Fs::writer(&fs, iso, false, 0).unwrap();
    <Pve as Fs>::write(&mut w, b"new ").unwrap();
    <Pve as Fs>::write(&mut w, b"iso").unwrap();
    <Pve as Fs>::finish(w).unwrap();
    let on_disk = root.path().join("local/template/iso/new.iso");
    assert_eq!(std::fs::read(&on_disk).unwrap(), b"new iso");
    assert_eq!(status(Fs::writer(&fs, iso, false, 0)), abi::EXISTS);
    assert_eq!(*log.lock().unwrap(), ["upload iso new.iso"]);
    // A cancelled upload sends nothing.
    let mut w = fs
        .writer(
            "_storage/pve/storage/local/vztmpl/t.tar.zst",
            false,
            Box::new(|| true),
        )
        .unwrap();
    w.write(b"x").unwrap();
    assert_eq!(status(w.finish()), abi::CANCELLED);
    assert!(!root.path().join("local/template/cache/t.tar.zst").exists());
    // Refusals.
    assert_eq!(
        status(Fs::writer(
            &fs,
            "_storage/pve/storage/local/iso/a b.iso",
            false,
            0
        )),
        abi::INVALID
    );
    assert_eq!(
        status(Fs::writer(
            &fs,
            "_storage/pve/storage/lvm/images/x",
            false,
            0
        )),
        abi::UNSUPPORTED
    );
    assert_eq!(
        status(Fs::writer(
            &fs,
            "_storage/pve/qemu/100-web/scsi0.raw",
            true,
            0
        )),
        abi::UNSUPPORTED
    );
    assert_eq!(
        status(Fs::writer(&fs, "_storage/pve/storage/x", false, 0)),
        abi::UNSUPPORTED
    );
    assert_eq!(
        status(Fs::writer(&fs, "zz/a/b/c/d/e", false, 0)),
        abi::NOT_FOUND
    );
    // snippets on a storage without a directory
    assert_eq!(
        status(Fs::writer(
            &fs,
            "_storage/pve/storage/lvm/snippets/a.yaml",
            false,
            0
        )),
        abi::UNSUPPORTED
    );
    // Backups: vzdump names only; a protected one is never replaced.
    let dump = root.path().join("local/dump");
    let bak = "vzdump-qemu-100-2024_01_02-03_04_05.vma.zst";
    std::fs::write(dump.join(bak), "B").unwrap();
    std::fs::write(dump.join(format!("{bak}.protected")), "").unwrap();
    let bak_path = format!("_storage/pve/storage/local/backup/{bak}");
    assert_eq!(status(Fs::writer(&fs, &bak_path, true, 0)), abi::DENIED);
    assert_eq!(status(Fs::writer(&fs, &bak_path, false, 0)), abi::DENIED);
    assert_eq!(
        status(Fs::writer(
            &fs,
            "_storage/pve/storage/local/backup/x.vma",
            false,
            0
        )),
        abi::INVALID
    );
    if !sh {
        eprintln!("skipped SSH writes: no sh + GNU dd");
        return;
    }
    // Overwrite: uploaded under a temp name, then moved over the old file.
    let mut w = Fs::writer(&fs, iso, true, 0).unwrap();
    <Pve as Fs>::write(&mut w, b"v2").unwrap();
    <Pve as Fs>::finish(w).unwrap();
    assert_eq!(std::fs::read(&on_disk).unwrap(), b"v2");
    {
        let l = log.lock().unwrap();
        assert!(
            l.len() == 2 && l[1].starts_with("upload iso cmdr-part-") && l[1].ends_with("-new.iso"),
            "{l:?}"
        );
    }
    // Overwrite cancelled (here once the upload is in): the old file stays, the temp goes.
    let uploaded = Arc::clone(&log);
    let cancel = Box::new(move || uploaded.lock().unwrap().len() > 2);
    let mut w = fs
        .writer("_storage/pve/storage/local/iso/a.iso", true, cancel)
        .unwrap();
    w.write(b"never").unwrap();
    assert_eq!(status(w.finish()), abi::CANCELLED);
    let iso_dir = root.path().join("local/template/iso");
    assert_eq!(std::fs::read(iso_dir.join("a.iso")).unwrap(), b"ISO");
    let left: Vec<_> = std::fs::read_dir(&iso_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("cmdr-part"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    // Overwrite cancelled while Proxmox's task runs: the temp volume goes too.
    std::fs::write(iso_dir.join("slow.iso"), "OLD").unwrap();
    let uploaded = Arc::clone(&log);
    let cancel = Box::new(move || uploaded.lock().unwrap().iter().any(|l| l.contains("slow")));
    let mut w = fs
        .writer("_storage/pve/storage/local/iso/slow.iso", true, cancel)
        .unwrap();
    w.write(b"never").unwrap();
    assert_eq!(status(w.finish()), abi::CANCELLED);
    assert_eq!(std::fs::read(iso_dir.join("slow.iso")).unwrap(), b"OLD");
    let left: Vec<_> = std::fs::read_dir(&iso_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("cmdr-part"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    // Overwrite cancelled before anything is sent: nothing changes.
    let mut w = fs
        .writer(
            "_storage/pve/storage/local/iso/a.iso",
            true,
            Box::new(|| true),
        )
        .unwrap();
    w.write(b"never").unwrap();
    assert_eq!(status(w.finish()), abi::CANCELLED);
    assert_eq!(std::fs::read(iso_dir.join("a.iso")).unwrap(), b"ISO");
    // A new backup over SSH.
    let nb = "_storage/pve/storage/local/backup/vzdump-lxc-101-2024_02_03-04_05_06.tar.zst";
    let mut w = Fs::writer(&fs, nb, false, 0).unwrap();
    <Pve as Fs>::write(&mut w, b"tar").unwrap();
    <Pve as Fs>::finish(w).unwrap();
    assert!(
        dump.join("vzdump-lxc-101-2024_02_03-04_05_06.tar.zst")
            .exists()
    );
    let snip = "_storage/pve/storage/local/snippets/a.yaml";
    let mut w = Fs::writer(&fs, snip, false, 0).unwrap();
    <Pve as Fs>::write(&mut w, b"k: v\n").unwrap();
    <Pve as Fs>::finish(w).unwrap();
    assert_eq!(
        std::fs::read(root.path().join("local/snippets/a.yaml")).unwrap(),
        b"k: v\n"
    );
    assert_eq!(status(Fs::writer(&fs, snip, false, 0)), abi::EXISTS);
    assert_eq!(read(&fs, snip, 3).unwrap(), "v\n");
}

#[test]
fn removes_and_renames() {
    let Env { fs, root, log, sh } = env();
    let never = &|| false;
    // remove
    assert_eq!(
        status(Fs::remove_file(&*fs, "_storage/pve/qemu/100-web/scsi0.raw")),
        abi::UNSUPPORTED
    );
    assert_eq!(
        status(Fs::remove_file(&*fs, "_storage/pve/storage")),
        abi::UNSUPPORTED
    );
    assert_eq!(
        status(Fs::remove_file(&*fs, "_storage/pve/storage/local/iso/zz")),
        abi::NOT_FOUND
    );
    let e = Fs::remove_file(&*fs, "_storage/pve/storage/lvm/images/vm-100-disk-0").unwrap_err();
    assert!(
        e.status == abi::DENIED && e.msg.contains("belongs to qemu 100 on node pve"),
        "{}",
        e.msg
    );
    // A disk of a guest on another node (shared storage) is refused too.
    let e = Fs::remove_file(&*fs, "_storage/pve/storage/lvm/images/vm-555-disk-0").unwrap_err();
    assert!(
        e.status == abi::DENIED && e.msg.contains("qemu 555 on node b"),
        "{}",
        e.msg
    );
    Fs::remove_file(&*fs, "_storage/pve/storage/lvm/images/vm-999-disk-0").unwrap();
    Fs::remove_file(&*fs, "_storage/pve/storage/lvm/images/base-disk").unwrap();
    std::fs::write(root.path().join("local/template/iso/del.iso"), "d").unwrap();
    Fs::remove_file(&*fs, "_storage/pve/storage/local/iso/del.iso").unwrap();
    assert!(!root.path().join("local/template/iso/del.iso").exists());
    // move disks
    Fs::rename(
        &*fs,
        "_storage/pve/storage/lvm/images/vm-100-disk-0",
        "_storage/pve/storage/other/images/x",
        never,
    )
    .unwrap();
    Fs::rename(
        &*fs,
        "_storage/pve/lxc/101-ct/rootfs.raw",
        "_storage/pve/storage/lvm/rootdir/rootfs.raw",
        never,
    )
    .unwrap();
    let moves: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.contains("move"))
        .cloned()
        .collect();
    assert_eq!(
        moves,
        [
            "qemu 100 move_disk disk=scsi0&storage=other&delete=1",
            "lxc 101 move_volume volume=rootfs&storage=lvm&delete=1"
        ]
    );
    let unsup = |from, to| status(Fs::rename(&*fs, from, to, never));
    assert_eq!(
        unsup(
            "_storage/pve/qemu/100-web/scsi0.raw",
            "_storage/pve/storage/lvm/images/a"
        ),
        abi::UNSUPPORTED,
        "same storage"
    );
    assert_eq!(
        unsup(
            "_storage/pve/qemu/100-web/scsi0.raw",
            "_storage/b/storage/other/images/a"
        ),
        abi::UNSUPPORTED,
        "other node"
    );
    assert_eq!(
        unsup(
            "_storage/pve/storage/lvm/images/vm-999-disk-0",
            "_storage/pve/storage/other/images/a"
        ),
        abi::UNSUPPORTED,
        "unattached"
    );
    assert_eq!(
        unsup(
            "_storage/pve/storage/lvm/images/vm-100-disk-0",
            "_storage/pve/storage/lvm/images/b"
        ),
        abi::UNSUPPORTED,
        "same folder disk"
    );
    assert_eq!(
        unsup(
            "_storage/pve/storage/local/iso/a.iso",
            "_storage/pve/storage"
        ),
        abi::UNSUPPORTED
    );
    assert_eq!(
        unsup(
            "_storage/pve/storage/local/iso/a.iso",
            "_storage/pve/storage/local/vztmpl/a.iso"
        ),
        abi::UNSUPPORTED
    );
    assert_eq!(
        unsup(
            "_storage/pve/storage",
            "_storage/pve/storage/local/iso/b.iso"
        ),
        abi::UNSUPPORTED
    );
    assert_eq!(
        unsup(
            "_storage/pve/storage/local/iso/a.iso",
            "_storage/pve/storage/local/iso/a b.iso"
        ),
        abi::INVALID
    );
    assert_eq!(
        unsup(
            "_storage/pve/qemu/100-web/zz.raw",
            "_storage/pve/storage/other/images/a"
        ),
        abi::NOT_FOUND
    );
    // Backups are never renamed (side files); protected files are never moved.
    let bak = "vzdump-qemu-100-2024_01_02-03_04_05.vma.zst";
    std::fs::write(root.path().join("local/dump").join(bak), "B").unwrap();
    assert_eq!(
        unsup(
            "_storage/pve/storage/local/backup/vzdump-qemu-100-2024_01_02-03_04_05.vma.zst",
            "_storage/pve/storage/local/backup/vzdump-qemu-100-2024_01_02-03_04_06.vma.zst"
        ),
        abi::UNSUPPORTED
    );
    let iso_dir = root.path().join("local/template/iso");
    std::fs::write(iso_dir.join("p.iso"), "p").unwrap();
    std::fs::write(iso_dir.join("p.iso.protected"), "").unwrap();
    assert_eq!(
        unsup(
            "_storage/pve/storage/local/iso/p.iso",
            "_storage/pve/storage/local/iso/q.iso"
        ),
        abi::DENIED
    );
    if !sh {
        eprintln!("skipped SSH renames: no sh + GNU dd");
        return;
    }
    Fs::rename(
        &*fs,
        "_storage/pve/storage/local/iso/a.iso",
        "_storage/pve/storage/local/iso/b.iso",
        never,
    )
    .unwrap();
    assert!(root.path().join("local/template/iso/b.iso").exists());
    std::fs::write(root.path().join("local/template/iso/c.iso"), "c").unwrap();
    assert_eq!(
        unsup(
            "_storage/pve/storage/local/iso/c.iso",
            "_storage/pve/storage/local/iso/b.iso"
        ),
        abi::EXISTS
    );
}

#[test]
fn helpers() {
    assert_eq!(vmid_of(&serde_json::json!(5)), Some(5));
    assert_eq!(vmid_of(&serde_json::json!("7")), Some(7));
    assert_eq!(vmid_of(&serde_json::json!(1u64 << 40)), None);
    assert_eq!(vmid_of(&Value::Null), None);
    assert!(arr(serde_json::json!({})).is_empty());
    // owner(): a config the user may not read is an error, not "unattached".
    let Env {
        fs, root: _root, ..
    } = env();
    let e = serde_json::json!({"vmid": 666, "volid": "lvm:x"});
    assert_eq!(status(fs.owner(&e)), abi::DENIED);
    assert_eq!(fs.owner(&serde_json::json!({})).unwrap(), None);
    let e = serde_json::json!({"vmid": 999, "volid": "lvm:x"});
    assert_eq!(fs.owner(&e).unwrap(), None, "type other is no guest");
    assert!(protected(&serde_json::json!({"protected": true})));
    assert!(!protected(&serde_json::json!({"protected": 0})));
    let (a, b) = (upload_part_name("x.iso"), upload_part_name("x.iso"));
    assert!(a != b && a.starts_with("cmdr-part-") && a.ends_with("-x.iso") && path::safe_name(&a));
}

/// Guest folders at the top; inside them the guest's files (CT: `pct exec` over the local-sh
/// ssh, VM: the fake agent running the local `sh`).
#[test]
fn guest_file_systems() {
    let Env { fs, root, sh, .. } = env();
    assert_eq!(
        names(&fs, ""),
        [
            "_storage",
            "100-web",
            "101-ct",
            "102-vm",
            "103-off",
            "104-noagent",
            "105-win",
            "106-locked",
            "107-hang",
            "201-ct1",
            "555-far",
            "666"
        ]
    );
    for d in ["", "_storage", "102-vm", "666"] {
        assert_eq!(Fs::stat(&*fs, d).unwrap().kind, abi::KIND_DIR, "{d}");
    }
    assert_eq!(
        status(Fs::stat(&*fs, "9000-tpl")),
        abi::NOT_FOUND,
        "template"
    );
    assert_eq!(status(Fs::stat(&*fs, "nope")), abi::NOT_FOUND);
    let e = Fs::list(&fs, "103-off").err().unwrap();
    assert!(
        e.status == abi::UNSUPPORTED && e.msg.contains("VM 103 is stopped"),
        "{}",
        e.msg
    );
    assert!(
        Fs::list(&fs, "666")
            .err()
            .unwrap()
            .msg
            .contains("CT 666 is stopped")
    );
    assert_eq!(status(Fs::list(&fs, "9000-tpl/etc")), abi::NOT_FOUND);
    let e = Fs::list(&fs, "104-noagent").err().unwrap();
    assert!(e.msg.contains("install qemu-guest-agent"), "{}", e.msg);
    let e = Fs::list(&fs, "105-win").err().unwrap();
    assert!(
        e.status == abi::UNSUPPORTED && e.msg.contains("Linux guests"),
        "{}",
        e.msg
    );
    assert_eq!(status(Fs::list(&fs, "106-locked")), abi::DENIED);
    // Nothing is written at the top or onto a guest folder itself.
    assert_eq!(
        status(Fs::writer(&fs, "102-vm", false, 0)),
        abi::UNSUPPORTED
    );
    assert_eq!(status(Fs::writer(&fs, "", false, 0)), abi::UNSUPPORTED);
    assert_eq!(status(Fs::reader(&*fs, "102-vm", 0)), abi::UNSUPPORTED);
    assert_eq!(status(Fs::mkdir(&*fs, "102-vm")), abi::UNSUPPORTED);
    assert_eq!(status(Fs::remove_dir(&*fs, "")), abi::UNSUPPORTED);
    assert_eq!(status(Fs::remove_file(&*fs, "102-vm")), abi::UNSUPPORTED);
    let cross = Fs::rename(&*fs, "102-vm/a", "201-ct1/a", &|| false);
    assert_eq!(status(cross), abi::UNSUPPORTED);
    assert_eq!(
        status(Fs::rename(&*fs, "_storage/x", "102-vm/a", &|| false)),
        abi::UNSUPPORTED
    );
    let tools = "base64 </dev/null && mktemp -u >/dev/null && stat -c %s /dev/null >/dev/null";
    if !sh || Ssh::local().run(tools).is_err() {
        eprintln!("skipped guest files: no sh with GNU dd, base64, mktemp, stat -c");
        return;
    }
    let data: Vec<u8> = (0..120_000u32).map(|i| (i % 253) as u8).collect();
    // Both guests at once (each op spawns a few processes: slow on Windows).
    let one = |g: &str| {
        let host_dir = root.path().join(format!("guest-{g}"));
        std::fs::create_dir_all(&host_dir).unwrap();
        // The guest's "/" is this machine's: the temp dir as a guest path.
        let base = format!("{g}/{}", sh_path(&host_dir).trim_start_matches('/'));
        let p = |n: &str| format!("{base}/{n}");
        Fs::mkdir(&*fs, &p("d")).unwrap();
        assert_eq!(status(Fs::mkdir(&*fs, &p("d"))), abi::EXISTS, "{g}");
        let f = p("d/a b");
        let mut w = Fs::writer(&fs, &f, false, 0).unwrap();
        <Pve as Fs>::write(&mut w, &data[..70_000]).unwrap();
        <Pve as Fs>::write(&mut w, &data[70_000..]).unwrap();
        <Pve as Fs>::finish(w).unwrap();
        assert_eq!(std::fs::read(host_dir.join("d/a b")).unwrap(), data, "{g}");
        assert_eq!(status(Fs::writer(&fs, &f, false, 0)), abi::EXISTS, "{g}");
        let mut back = Vec::new();
        Fs::reader(&*fs, &f, 0)
            .unwrap()
            .read_to_end(&mut back)
            .unwrap();
        assert!(back == data, "{g}: read back differs");
        let mut tail = Vec::new();
        Fs::reader(&*fs, &f, 119_990)
            .unwrap()
            .read_to_end(&mut tail)
            .unwrap();
        assert_eq!(tail, data[119_990..], "{g}");
        assert_eq!(Fs::stat(&*fs, &f).unwrap().size, 120_000);
        assert_eq!(names(&fs, &p("d")), ["a b"]);
        // All-'+' base64 (3x when form-encoded): smaller VM chunks, same bytes.
        let plus: Vec<u8> = [0xFB, 0xEF, 0xBE].repeat(8_000);
        let pf = p("d/plus");
        let mut w = Fs::writer(&fs, &pf, false, 0).unwrap();
        <Pve as Fs>::write(&mut w, &plus).unwrap();
        <Pve as Fs>::finish(w).unwrap();
        assert!(
            std::fs::read(host_dir.join("d/plus")).unwrap() == plus,
            "{g}: plus"
        );
        Fs::remove_file(&*fs, &pf).unwrap();
        match fs.reader(&f, 0, Some(Box::new(|| true))) {
            Ok(mut r) => assert!(r.read(&mut [0; 8]).is_err(), "{g}: cancelled"),
            Err(e) => assert_eq!(e.status, abi::CANCELLED, "{g}"),
        }
        assert_eq!(
            status(Fs::reader(&*fs, &p("d/none"), 0)),
            abi::NOT_FOUND,
            "{g}"
        );
        // empty file; overwrite; abandoned writer leaves nothing
        let mut w = Fs::writer(&fs, &p("d/empty"), false, 0).unwrap();
        <Pve as Fs>::finish(w).unwrap();
        assert_eq!(Fs::stat(&*fs, &p("d/empty")).unwrap().size, 0);
        w = Fs::writer(&fs, &p("d/empty"), true, 0).unwrap();
        <Pve as Fs>::write(&mut w, b"now").unwrap();
        <Pve as Fs>::finish(w).unwrap();
        assert_eq!(std::fs::read(host_dir.join("d/empty")).unwrap(), b"now");
        let mut w = Fs::writer(&fs, &p("d/gone"), false, 0).unwrap();
        <Pve as Fs>::write(&mut w, &data).unwrap();
        drop(w);
        let mut left = names(&fs, &p("d"));
        left.sort();
        assert_eq!(left, ["a b", "empty"], "{g}");
        // rename (noclobber), delete
        Fs::rename(&*fs, &f, &p("d/c"), &|| false).unwrap();
        let clash = Fs::rename(&*fs, &p("d/c"), &p("d/empty"), &|| false);
        assert_eq!(status(clash), abi::EXISTS, "{g}");
        assert_eq!(status(Fs::remove_dir(&*fs, &p("d"))), abi::NOT_EMPTY, "{g}");
        assert_eq!(
            status(Fs::remove_file(&*fs, &p("d"))),
            abi::IO,
            "{g}: a folder"
        );
        Fs::remove_file(&*fs, &p("d/c")).unwrap();
        Fs::remove_file(&*fs, &p("d/empty")).unwrap();
        Fs::remove_dir(&*fs, &p("d")).unwrap();
        assert_eq!(status(Fs::stat(&*fs, &p("d"))), abi::NOT_FOUND, "{g}");
    };
    std::thread::scope(|sc| {
        let vm = sc.spawn(|| one("102-vm"));
        one("201-ct1");
        vm.join().unwrap();
    });
}

/// A container write refused mid-way: AUTH_EXPIRED with the bookmark and why its SSH password
/// wasn't used.
#[test]
fn refused_guest_write_keeps_the_note() {
    struct Refused;
    impl std::io::Write for Refused {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                crate::ssh::SshAuth("ssh: u@h: Permission denied (publickey)".into()),
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl commander_plugin_abi::iofs::PluginWrite for Refused {
        fn finish(self: Box<Self>) -> std::io::Result<()> {
            Err(std::io::ErrorKind::NotFound.into())
        }
    }
    let note = "SSH password login needs OpenSSH 8.4+ (found 7.4)";
    let mut w = Writer::Guest(
        Box::new(Refused),
        crate::ssh::SshCtx {
            edit: Some("pve://lab".into()),
            note: Some(note.into()),
            ..Default::default()
        },
    );
    let e = w.write(b"x").unwrap_err();
    assert_eq!(e.status, abi::AUTH_EXPIRED);
    let x = Expired::parse(&e.msg);
    assert_eq!(x.edit.as_deref(), Some("pve://lab"));
    assert!(x.msg.contains(&format!("({note}; ssh: u@h")), "{}", x.msg);
    assert_eq!(w.finish().unwrap_err().status, abi::NOT_FOUND);
}

/// SSH refused (no key / password accepted): container and raw volume ops are AUTH_EXPIRED
/// with the bookmark to edit.
#[test]
fn ssh_refused_is_auth_expired() {
    let Env {
        fs, root: _root, ..
    } = env();
    let mut fs = Arc::into_inner(fs).unwrap();
    let refused = Ssh::script(&[
        "sh",
        "-c",
        "echo 'root@10.0.0.1: Permission denied (publickey).' >&2; exit 255",
        "sh",
    ])
    .with_edit(Some("pve://lab".into()));
    let c = fs.conn_mut().unwrap();
    assert_eq!(c.edit.as_deref(), Some("pve://lab"));
    c.ssh.get_mut().unwrap().insert("pve".into(), refused);
    let fs = Arc::new(fs);
    let check = |e: Error, purpose: &str| {
        assert_eq!(e.status, abi::AUTH_EXPIRED, "{}", e.msg);
        let x = Expired::parse(&e.msg);
        assert_eq!(x.edit.as_deref(), Some("pve://lab"));
        assert!(
            x.msg
                .starts_with("An SSH user and password for the nodes is needed to")
                && x.msg.contains(purpose)
                && x.msg.contains("Permission denied (publickey)"),
            "{}",
            x.msg
        );
    };
    check(
        Fs::list(&fs, "201-ct1/etc").err().unwrap(),
        "browse container files",
    );
    check(
        Fs::writer(&fs, "201-ct1/tmp/x", false, 0).err().unwrap(),
        "browse container files",
    );
    check(
        Fs::reader(&*fs, "_storage/pve/storage/local/iso/a.iso", 0)
            .err()
            .unwrap(),
        "read/write raw volumes",
    );
}

fn size(fs: &Arc<Pve>, p: &str) -> Option<Result<(u64, u64)>> {
    <Pve as Fs>::dir_size(fs, p, &|| false, &|_| {})
}

fn props(fs: &Arc<Pve>, p: &str) -> Option<Result<glue::Props>> {
    <Pve as Fs>::properties(fs, p, &|| false)
}

fn row(rows: &glue::Props, name: &str) -> Option<String> {
    rows.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
}

/// Folder sizes (API listings in `_storage`, `find | stat` in a guest; the top refused) and
/// Properties rows (guest, storage, volume, disk, a file in a guest).
#[test]
fn dir_sizes_and_properties() {
    // A container folder size stops on cancel (the ssh child is killed).
    {
        let Env {
            fs, root: _root, ..
        } = env();
        let mut fs = Arc::into_inner(fs).unwrap();
        let slow = Ssh::script(&["sh", "-c", "sleep 5", "sh"]);
        fs.conn_mut()
            .unwrap()
            .ssh
            .get_mut()
            .unwrap()
            .insert("pve".into(), slow);
        let fs = Arc::new(fs);
        let t = std::time::Instant::now();
        let r = <Pve as Fs>::dir_size(&fs, "201-ct1/tmp", &|| true, &|_| {});
        assert_eq!(status(r.unwrap()), abi::CANCELLED);
        assert!(
            t.elapsed() < std::time::Duration::from_secs(3),
            "{:?}",
            t.elapsed()
        );
    }
    let top = Arc::new(Pve::open_with("pve://", marks, None).unwrap());
    assert_eq!(status(size(&top, "").unwrap()), abi::INVALID);
    assert!(props(&top, "").is_none());
    let Env { fs, root, sh, .. } = env();
    assert_eq!(
        status(size(&fs, "").unwrap()),
        abi::INVALID,
        "never walk every guest"
    );
    assert!(
        size(&fs, "_storage").is_none(),
        "the host walks the API listings"
    );
    assert!(size(&fs, "_storage/pve").is_none());
    assert_eq!(
        size(&fs, "_storage/pve/storage/local/iso")
            .unwrap()
            .unwrap(),
        (1, 3)
    );
    assert_eq!(
        size(&fs, "_storage/pve/storage/local").unwrap().unwrap(),
        (1, 3)
    );
    assert_eq!(
        size(&fs, "_storage/pve/qemu/100-web").unwrap().unwrap(),
        (1, 11)
    );
    assert_eq!(
        status(size(&fs, "_storage/zz/x/y/z/q/r").unwrap()),
        abi::NOT_FOUND
    );
    assert_eq!(
        status(size(&fs, "_storage/pve/storage/nope").unwrap()),
        abi::NOT_FOUND
    );
    assert_eq!(status(size(&fs, "nope").unwrap()), abi::NOT_FOUND);
    assert_eq!(
        status(size(&fs, "103-off").unwrap()),
        abi::UNSUPPORTED,
        "stopped"
    );
    let yes = <Pve as Fs>::dir_size(&fs, "_storage/pve/storage/local", &|| true, &|_| {});
    assert_eq!(status(yes.unwrap()), abi::CANCELLED);

    assert!(props(&fs, "").is_none());
    assert!(props(&fs, "_storage/pve").is_none());
    let st = props(&fs, "_storage/pve/storage/local").unwrap().unwrap();
    assert_eq!(row(&st, "Type").as_deref(), Some("dir"), "{st:?}");
    assert_eq!(row(&st, "Total").as_deref(), Some("1000 bytes"));
    assert_eq!(row(&st, "Shared").as_deref(), Some("no"));
    assert_eq!(row(&st, "Active").as_deref(), Some("yes"));
    let v = props(&fs, "_storage/pve/storage/local/iso/a.iso")
        .unwrap()
        .unwrap();
    assert_eq!(
        row(&v, "Volume ID").as_deref(),
        Some("local:iso/a.iso"),
        "{v:?}"
    );
    assert_eq!(row(&v, "Size").as_deref(), Some("3 bytes"));
    assert_eq!(
        row(&v, "Created").as_deref(),
        Some("2023-11-14 22:13:20 UTC")
    );
    assert!(row(&v, "Server path").is_some_and(|p| p.ends_with("/local/template/iso/a.iso")));
    let lvm = props(&fs, "_storage/pve/storage/lvm/images/vm-100-disk-0")
        .unwrap()
        .unwrap();
    assert_eq!(row(&lvm, "VMID").as_deref(), Some("100"));
    let d = props(&fs, "_storage/pve/qemu/100-web/scsi0.raw")
        .unwrap()
        .unwrap();
    assert_eq!(row(&d, "Config key").as_deref(), Some("scsi0"), "{d:?}");
    assert_eq!(row(&d, "Volume ID").as_deref(), Some("lvm:vm-100-disk-0"));
    assert_eq!(row(&d, "Size").as_deref(), Some("11 bytes"));
    assert_eq!(row(&d, "Guest").as_deref(), Some("qemu 100"));
    let g = props(&fs, "102-vm").unwrap().unwrap();
    assert_eq!(row(&g, "Name").as_deref(), Some("vm"), "{g:?}");
    assert_eq!(row(&g, "Type").as_deref(), Some("VM (QEMU)"));
    assert_eq!(row(&g, "Node").as_deref(), Some("pve"));
    assert_eq!(row(&g, "Status").as_deref(), Some("running"));
    assert_eq!(row(&g, "Pool").as_deref(), Some("prod"));
    assert_eq!(row(&g, "HA group").as_deref(), Some("g1"));
    assert_eq!(row(&g, "HA state").as_deref(), Some("started"));
    let c1 = props(&fs, "201-ct1").unwrap().unwrap();
    assert_eq!(row(&c1, "HA state").as_deref(), Some("started"), "{c1:?}");
    assert_eq!((row(&c1, "Pool"), row(&c1, "HA group")), (None, None));
    let w = props(&fs, "100-web").unwrap().unwrap();
    assert_eq!(
        (row(&w, "Pool"), row(&w, "HA state")),
        (None, None),
        "{w:?}"
    );
    let ct = props(&fs, "_storage/pve/lxc/101-ct").unwrap().unwrap();
    assert_eq!(row(&ct, "Type").as_deref(), Some("Container (LXC)"));
    assert_eq!(status(props(&fs, "777").unwrap()), abi::NOT_FOUND);
    assert_eq!(
        status(props(&fs, "_storage/pve/storage/local/iso/zz").unwrap()),
        abi::NOT_FOUND
    );
    let tools = "base64 </dev/null && mktemp -u >/dev/null && stat -c %s /dev/null >/dev/null";
    if !sh || Ssh::local().run(tools).is_err() {
        eprintln!("skipped guest sizes: no sh with GNU dd, base64, mktemp, stat -c");
        return;
    }
    for g in ["102-vm", "201-ct1"] {
        let host_dir = root.path().join(format!("du-{g}"));
        std::fs::create_dir_all(host_dir.join("sub")).unwrap();
        std::fs::write(host_dir.join("a"), "12345").unwrap();
        std::fs::write(host_dir.join("sub/b"), "123").unwrap();
        let base = format!("{g}/{}", sh_path(&host_dir).trim_start_matches('/'));
        assert_eq!(size(&fs, &base).unwrap().unwrap(), (2, 8), "{g}");
        assert!(
            size(&fs, &format!("{base}/a")).unwrap().is_err(),
            "{g}: a file"
        );
        let f = props(&fs, &format!("{base}/a")).unwrap().unwrap();
        assert_eq!(row(&f, "Guest").as_deref(), Some(g), "{f:?}");
        assert_eq!(row(&f, "Type").as_deref(), Some("regular file"));
        assert_eq!(row(&f, "Size").as_deref(), Some("5 bytes"));
        assert!(props(&fs, &format!("{base}/none")).unwrap().is_err());
    }
}

/// A whole listing with each entry's icon hint (`Fs::icon`, what the glue puts in attrs).
fn listed(fs: &Arc<Pve>, d: &str) -> Vec<(Item, u32)> {
    let mut l = Fs::list(fs, d).unwrap();
    let v = <Pve as Fs>::next_batch(&mut l, 1000, &|| false).unwrap();
    v.into_iter()
        .map(|i| {
            let icon = <Pve as Fs>::icon(&l, &i);
            (i, icon)
        })
        .collect()
}

/// Guest-folder Properties after a listing come from its `/cluster/resources` snapshot: no
/// extra API call per row (the host's property columns ask for every row); HA list once.
#[test]
fn guest_properties_cached() {
    let Env {
        fs,
        root: _root,
        log,
        ..
    } = env();
    let n = |what: &str| log.lock().unwrap().iter().filter(|l| *l == what).count();
    listed(&fs, "");
    assert_eq!(n("GET resources"), 1);
    for g in ["100-web", "102-vm", "201-ct1", "666", "102-vm"] {
        props(&fs, g).unwrap().unwrap();
    }
    assert_eq!((n("GET resources"), n("GET ha")), (1, 1));
}

/// Icons and the guest columns at the top and in `_storage`.
#[test]
fn icons_and_columns() {
    let Env {
        fs, root: _root, ..
    } = env();
    let items = |d: &str| listed(&fs, d);
    let top = items("");
    let get = |v: &[(Item, u32)], n: &str| v.iter().find(|(i, _)| i.name == n).cloned().unwrap();
    assert_eq!(get(&top, "_storage").1, abi::ICON_STORAGE);
    let (vm, vm_icon) = get(&top, "102-vm");
    assert_eq!(
        (vm_icon, vm.cols.as_str()),
        (abi::ICON_VM, "running\t50.00\t100/200\t60\t1\t2")
    );
    let (ct, ct_icon) = get(&top, "201-ct1");
    assert_eq!(
        (ct_icon, ct.cols.as_str()),
        (abi::ICON_CONTAINER, "running\t\t\t\t\t")
    );
    assert_eq!(get(&top, "666").0.cols, "stopped\t\t\t\t\t");
    assert!(get(&items("_storage"), "pve").1 == abi::ICON_SERVER);
    assert!(get(&items("_storage/pve/storage"), "local").1 == abi::ICON_STORAGE);
    assert!(get(&items("_storage/pve/storage/lvm/images"), "vm-100-disk-0").1 == abi::ICON_DISK);
    assert!(get(&items("_storage/pve/storage/local/iso"), "a.iso").1 == 0);
    assert!(get(&items("_storage/pve/qemu"), "100-web").1 == abi::ICON_VM);
    assert!(get(&items("_storage/pve/lxc"), "101-ct").1 == abi::ICON_CONTAINER);
    assert!(get(&items("_storage/pve/qemu/100-web"), "scsi0.raw").1 == abi::ICON_DISK);
    // stat never carries cols.
    assert_eq!(Fs::stat(&*fs, "102-vm").unwrap().kind, abi::KIND_DIR);
}

/// Power actions (by status, task waited for) and the per-container SSH login.
#[test]
fn guest_actions_and_logins() {
    let Env { fs, root, log, .. } = env();
    let mut fs = Arc::into_inner(fs).unwrap();
    let file = root.path().join("cfg").join("pve-logins.toml");
    fs.conn_mut().unwrap().logins = Some(crate::logins::Logins::at(file.clone()));
    let fs = Arc::new(fs);
    let ids = |p: &str| -> Vec<String> {
        Fs::actions(&*fs, p)
            .unwrap()
            .into_iter()
            .map(|a| a.id)
            .collect()
    };
    assert_eq!(ids("102-vm"), ["shutdown", "reboot", "stop", "hibernate"]);
    assert_eq!(ids("103-off"), ["start"]);
    assert_eq!(ids("666"), ["start", "ssh_login"]);
    assert_eq!(ids("201-ct1"), ["shutdown", "reboot", "stop", "ssh_login"]);
    for p in ["", "_storage", "_storage/pve/qemu/100-web", "102-vm/etc"] {
        assert!(ids(p).is_empty(), "{p}");
    }
    assert_eq!(status(Fs::actions(&*fs, "777")), abi::NOT_FOUND);
    let never = &|| false;
    let run = |p: &str, id: &str, args: &[&str]| {
        Fs::run_action(&*fs, p, id, args, never, &commander_plugin_abi::Job::NONE)
    };
    run("102-vm", "hibernate", &[]).unwrap().unwrap();
    run("103-off", "start", &[]).unwrap().unwrap();
    let power: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.contains(" status "))
        .cloned()
        .collect();
    assert_eq!(
        power,
        ["qemu 102 status suspend todisk=1", "qemu 103 status start "]
    );
    let e = run("102-vm", "start", &[]).unwrap().unwrap_err();
    assert!(
        e.status == abi::INVALID && e.msg.contains("VM 102 is running"),
        "{}",
        e.msg
    );
    assert!(run("102-vm", "bogus", &[]).is_none());
    assert!(run("_storage/pve", "stop", &[]).is_none());
    assert!(run("102-vm/etc", "stop", &[]).is_none());
    assert_eq!(status(run("777", "stop", &[]).unwrap()), abi::NOT_FOUND);
    // SSH login: saved per bookmark + vmid, then the CT's own sshd is used (here: no address).
    assert_eq!(
        status(run("102-vm", "ssh_login", &["u", "p"]).unwrap()),
        abi::UNSUPPORTED
    );
    assert_eq!(
        status(run("201-ct1", "ssh_login", &["-x", "p"]).unwrap()),
        abi::INVALID
    );
    assert_eq!(
        status(run("201-ct1", "ssh_login", &["u"]).unwrap()),
        abi::INVALID
    );
    run("201-ct1", "ssh_login", &["cmdr", "s3cret"])
        .unwrap()
        .unwrap();
    let saved = crate::logins::Logins::at(file.clone())
        .get("lab", 201)
        .unwrap()
        .unwrap();
    assert_eq!(
        (saved.user.as_str(), saved.password.as_str()),
        ("cmdr", "s3cret")
    );
    assert_eq!(
        ids("201-ct1"),
        ["shutdown", "reboot", "stop", "ssh_login", "ssh_logout"]
    );
    let e = Fs::list(&fs, "201-ct1/etc").err().unwrap();
    assert!(e.msg.contains("CT 201 has no IPv4 address"), "{}", e.msg);
    run("201-ct1", "ssh_logout", &[]).unwrap().unwrap();
    assert_eq!(
        crate::logins::Logins::at(file).get("lab", 201).unwrap(),
        None
    );
    // A connection test has no bookmark: no logins.
    let e2 = env();
    let url = fake(e2.root.path().to_owned(), Log::default());
    let t = Arc::new(
        Pve::open_with(
            "pve://@test\nhost = \"h\"\npassword = \"pw\"\n",
            marks,
            Some(url),
        )
        .unwrap(),
    );
    let tid: Vec<String> = Fs::actions(&*t, "201-ct1")
        .unwrap()
        .into_iter()
        .map(|a| a.id)
        .collect();
    assert_eq!(tid, ["shutdown", "reboot", "stop"]);
    let e = Fs::run_action(
        &*t,
        "201-ct1",
        "ssh_login",
        &["u", "p"],
        never,
        &commander_plugin_abi::Job::NONE,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(e.status, abi::UNSUPPORTED);
    // The bookmark list: nothing.
    let top = Arc::new(Pve::open_with("pve://", marks, None).unwrap());
    assert!(Fs::actions(&*top, "lab").unwrap().is_empty());
    assert!(
        Fs::run_action(
            &*top,
            "lab",
            "stop",
            &[],
            never,
            &commander_plugin_abi::Job::NONE
        )
        .is_none()
    );
}

/// An agent exec that never ends: the wait gives up at the deadline, or on cancel.
#[test]
fn agent_wait_ends() {
    let Env {
        fs, root: _root, ..
    } = env();
    let mut fs = Arc::into_inner(fs).unwrap();
    fs.conn_mut().unwrap().agent_deadline = std::time::Duration::from_secs(2);
    let fs = Arc::new(fs);
    let t = std::time::Instant::now();
    let e = Fs::list(&fs, "107-hang/etc").err().unwrap();
    assert!(
        e.msg.contains("no answer from the guest agent within"),
        "{}",
        e.msg
    );
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
    let e = fs
        .reader("107-hang/x", 0, Some(Box::new(|| true)))
        .err()
        .unwrap();
    assert_eq!(e.status, abi::CANCELLED, "{}", e.msg);
}

/// SSH goes to the node the path names: the bookmark host for the node it is, else that
/// node's cluster IP (cached).
#[test]
fn ssh_per_node() {
    let Env {
        root: _root, log, ..
    } = env();
    drop(log);
    let e = env();
    let url = fake(e.root.path().to_owned(), Log::default());
    let fs = Pve::open_with("pve://lab", marks, Some(url)).unwrap();
    let c = fs.conn().unwrap();
    assert_eq!(c.ssh("pve").unwrap().who(), "root@h");
    assert_eq!(c.ssh("b").unwrap().who(), "root@10.0.0.2");
    assert_eq!(c.ssh("b").unwrap().who(), "root@10.0.0.2", "cached");
    assert_eq!(c.ssh("bad").err().unwrap().status, abi::IO);
    assert_eq!(c.ssh("zz").err().unwrap().status, abi::NOT_FOUND);
    // Without Sys.Audit (/cluster/status refused) a single-node server is the bookmark host.
    let url = fake(e.root.path().to_owned(), Log::default());
    let ro = Pve::open_with("pve://ro", marks, Some(url)).unwrap();
    let c = ro.conn().unwrap();
    assert_eq!(c.ssh("pve").unwrap().who(), "root@h");
    assert_eq!(c.ssh("b").err().unwrap().status, abi::DENIED);
    // Reads on node b never touch node pve's SSH: b's volume path comes from b's API, which
    // this fake doesn't serve.
    assert_eq!(
        status(Fs::reader(&*e.fs, "_storage/b/storage/local/iso/a.iso", 0)),
        abi::NOT_FOUND
    );
}

/// Live cluster: `COMMANDER_PVE_TEST` = a TOML file with one bookmark table (host, port, user,
/// password, insecure, ssh_user, identity) plus `node` and `iso_storage`. One run covers every
/// vfs op: `_storage` on every node (ISO upload / stat / read / overwrite / rename / delete,
/// snippets where a storage has them, the `COMMANDER-PVE-DEMO` marker at offset 0 of VM 100
/// and VM 110's disks, folder ops refused), then inside CT 201 and VM 102 (the VM half is
/// skipped, with the reason, when its guest agent doesn't answer a ping). SSH runs the same ssh as the
/// app (`ssh_program`: on Windows System32 OpenSSH, which checks the key file's ACL; Git's
/// ssh would not), whatever the PATH.
#[test]
#[ignore]
fn live_cluster() {
    let Some(file) = std::env::var_os("COMMANDER_PVE_TEST") else {
        eprintln!("COMMANDER_PVE_TEST not set");
        return;
    };
    let text = std::fs::read_to_string(file).unwrap();
    let mut t: toml::Table = toml::from_str(&text).unwrap();
    if !t.contains_key("host")
        && t.len() == 1
        && let Some(toml::Value::Table(inner)) = t.values().next().cloned()
    {
        t = inner;
    }
    let take = |t: &mut toml::Table, k: &str| {
        t.remove(k)
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap()
    };
    let node = take(&mut t, "node");
    let sid = take(&mut t, "iso_storage");
    // Container login (sshd in CT 201), optional.
    let ct_user = t
        .remove("ct_user")
        .and_then(|v| v.as_str().map(str::to_owned));
    let ct_password = t
        .remove("ct_password")
        .and_then(|v| v.as_str().map(str::to_owned));
    let fs =
        Arc::new(Pve::open(&format!("pve://@test\n{}", toml::to_string(&t).unwrap())).unwrap());
    let pid = std::process::id();
    let put = |p: &str, d: &[u8], overwrite: bool| {
        let mut w = Fs::writer(&fs, p, overwrite, d.len() as u64)
            .unwrap_or_else(|e| panic!("{p}: {}", e.msg));
        <Pve as Fs>::write(&mut w, d).unwrap_or_else(|e| panic!("{p}: {}", e.msg));
        <Pve as Fs>::finish(w).unwrap_or_else(|e| panic!("{p}: {}", e.msg));
    };
    let get_at = |p: &str, off: u64| {
        let mut back = Vec::new();
        Fs::reader(&*fs, p, off)
            .unwrap_or_else(|e| panic!("{p}: {}", e.msg))
            .read_to_end(&mut back)
            .unwrap();
        back
    };
    let get = |p: &str| get_at(p, 0);
    let ok = |r: Result<()>, what: &str| r.unwrap_or_else(|e| panic!("{what}: {}", e.msg));
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();

    // ---- _storage, every node ----
    let nodes = names(&fs, "_storage");
    assert!(nodes.contains(&node), "{nodes:?}");
    let mut iso_nodes = Vec::new();
    for n in &nodes {
        let st = format!("_storage/{n}/storage");
        let storages = names(&fs, &st);
        eprintln!("{n}: storages {storages:?}");
        for s in &storages {
            let types = names(&fs, &format!("{st}/{s}"));
            for c in &types {
                let files = names(&fs, &format!("{st}/{s}/{c}"));
                eprintln!("  {s}/{c}: {} files", files.len());
            }
        }
        assert_eq!(
            status(Fs::mkdir(&*fs, &format!("{st}/x"))),
            abi::UNSUPPORTED
        );
        assert_eq!(status(Fs::remove_dir(&*fs, &st)), abi::UNSUPPORTED);
        if storages.contains(&sid) {
            let dir = format!("{st}/{sid}/iso");
            let iso = format!("{dir}/cmdr-live-{pid}.iso");
            let moved = format!("{dir}/cmdr-live-{pid}-b.iso");
            put(&iso, &data, false);
            assert_eq!(Fs::stat(&*fs, &iso).unwrap().size, data.len() as u64);
            assert!(get(&iso) == data, "{iso}: read back differs");
            assert_eq!(get_at(&iso, 299_990), data[299_990..], "{iso}: offset");
            assert_eq!(status(Fs::writer(&fs, &iso, false, 0)), abi::EXISTS);
            put(&iso, b"second version", true);
            assert_eq!(get(&iso), b"second version", "{iso}: overwrite");
            ok(Fs::rename(&*fs, &iso, &moved, &|| false), "iso rename");
            assert_eq!(status(Fs::stat(&*fs, &iso)), abi::NOT_FOUND);
            assert_eq!(get(&moved), b"second version", "{moved}");
            ok(Fs::remove_file(&*fs, &moved), "iso delete");
            assert_eq!(status(Fs::stat(&*fs, &moved)), abi::NOT_FOUND);
            eprintln!("{n}: iso upload / stat / read / overwrite / rename / delete ok");
            let (files, bytes) = size(&fs, &dir).unwrap().unwrap();
            let st = props(&fs, &format!("{st}/{sid}")).unwrap().unwrap();
            assert!(row(&st, "Type").is_some(), "{st:?}");
            eprintln!("{n}: {dir} size {files} files / {bytes} bytes; storage {st:?}");
            iso_nodes.push(n.clone());
        }
        let snip = storages.iter().find(|s| {
            names(&fs, &format!("{st}/{s}"))
                .iter()
                .any(|c| c == "snippets")
        });
        match snip {
            Some(s) => {
                let dir = format!("{st}/{s}/snippets");
                let f = format!("{dir}/cmdr-live-{pid}.yaml");
                let g = format!("{dir}/cmdr-live-{pid}-b.yaml");
                put(&f, b"#cloud-config\n", false);
                assert_eq!(get(&f), b"#cloud-config\n");
                ok(Fs::rename(&*fs, &f, &g, &|| false), "snippet rename");
                ok(Fs::remove_file(&*fs, &g), "snippet delete");
                assert_eq!(status(Fs::stat(&*fs, &g)), abi::NOT_FOUND);
                eprintln!("{n}: snippets write / read / rename / delete ok ({s})");
            }
            None => eprintln!("{n}: SKIPPED snippets: no storage with snippets content"),
        }
        // The demo marker at offset 0 of VM 100 / VM 110's first disk.
        for g in names(&fs, &format!("_storage/{n}/qemu")) {
            if !(g == "100" || g.starts_with("100-") || g == "110" || g.starts_with("110-")) {
                continue;
            }
            let dir = format!("_storage/{n}/qemu/{g}");
            let disk = format!("{dir}/{}", names(&fs, &dir)[0]);
            let mut head = vec![0u8; 18];
            Fs::reader(&*fs, &disk, 0)
                .unwrap_or_else(|e| panic!("{disk}: {}", e.msg))
                .read_exact(&mut head)
                .unwrap();
            assert_eq!(head, b"COMMANDER-PVE-DEMO", "{disk}");
            eprintln!("{n}: marker read from {disk}");
        }
    }
    assert!(iso_nodes.len() >= 2, "iso ops ran on {iso_nodes:?} only");

    // ---- inside guests ----
    let guests = fs.guests().unwrap();
    let mut ran = Vec::new();
    for vmid in [201u32, 102] {
        let Some(g) = guests.iter().find(|g| g.vmid == vmid) else {
            eprintln!("SKIPPED guest {vmid}: not in the cluster");
            continue;
        };
        if g.kind == Guest::Qemu {
            let ping = format!("/nodes/{}/qemu/{vmid}/agent/ping", g.node);
            if let Err(e) = fs.conn().unwrap().api.post(&ping, &[]) {
                eprintln!("SKIPPED VM {vmid}: guest agent ping failed: {}", e.msg);
                continue;
            }
        }
        let root = g.dir();
        let etc = names(&fs, &format!("{root}/etc"));
        assert!(etc.iter().any(|n| n == "passwd"), "{root}/etc: {etc:?}");
        let (files, bytes) = size(&fs, &format!("{root}/etc")).unwrap().unwrap();
        assert!(files > 10 && bytes > 0, "{root}/etc: {files} {bytes}");
        let pw = props(&fs, &format!("{root}/etc/passwd")).unwrap().unwrap();
        assert_eq!(row(&pw, "Type").as_deref(), Some("regular file"), "{pw:?}");
        let gr = props(&fs, &root).unwrap().unwrap();
        assert_eq!(row(&gr, "Status").as_deref(), Some("running"), "{gr:?}");
        eprintln!("{root}: /etc size {files} files / {bytes} bytes; passwd {pw:?}");
        let d = format!("{root}/tmp/cmdr-live-{pid}");
        ok(Fs::mkdir(&*fs, &d), "guest mkdir");
        assert_eq!(status(Fs::mkdir(&*fs, &d)), abi::EXISTS);
        let a = format!("{d}/a.bin");
        let body: Vec<u8> = (0..200_000u32).map(|i| (i % 249) as u8).collect();
        put(&a, &body, false);
        assert_eq!(Fs::stat(&*fs, &a).unwrap().size, body.len() as u64);
        assert!(get(&a) == body, "{a}: read back differs");
        assert_eq!(get_at(&a, 150_000), body[150_000..], "{a}: offset read");
        assert_eq!(status(Fs::writer(&fs, &a, false, 0)), abi::EXISTS);
        // edit cycle: read, change, write back with overwrite
        let mut edited = get(&a);
        edited[..6].copy_from_slice(b"EDITED");
        edited.extend_from_slice(b"tail");
        put(&a, &edited, true);
        assert!(get(&a) == edited, "{a}: edit");
        let b = format!("{d}/b.bin");
        let c = format!("{d}/c.bin");
        ok(Fs::rename(&*fs, &a, &b, &|| false), "guest rename");
        put(&c, b"c", false);
        assert_eq!(status(Fs::rename(&*fs, &b, &c, &|| false)), abi::EXISTS);
        let mut listed = names(&fs, &d);
        listed.sort();
        assert_eq!(listed, ["b.bin", "c.bin"], "{d}");
        assert_eq!(status(Fs::remove_dir(&*fs, &d)), abi::NOT_EMPTY);
        ok(Fs::remove_file(&*fs, &b), "guest rm");
        ok(Fs::remove_file(&*fs, &c), "guest rm");
        ok(Fs::remove_dir(&*fs, &d), "guest rmdir");
        assert_eq!(status(Fs::stat(&*fs, &d)), abi::NOT_FOUND);
        eprintln!(
            "{root}: list / mkdir / write / stat / read / offset / overwrite / rename / rm / rmdir ok"
        );
        ran.push(vmid);
    }
    assert!(ran.contains(&201), "the CT half must run");

    // ---- columns, power actions ----
    let top = listed(&fs, "");
    let row = |id: &str| top.iter().find(|(i, _)| i.name.starts_with(id)).cloned();
    let (ct, ct_icon) = row("201-").expect("CT 201");
    assert_eq!(ct_icon, abi::ICON_CONTAINER);
    assert!(
        ct.cols.starts_with("running\t") && ct.cols.split('\t').count() == 6,
        "{:?}",
        ct.cols
    );
    eprintln!("columns {}: {:?}", ct.name, ct.cols);
    let cp = props(&fs, &ct.name).unwrap().unwrap();
    let opt = |k: &str| {
        cp.iter()
            .find(|(n, _)| n == k)
            .map_or_else(|| "-".into(), |(_, v)| v.clone())
    };
    assert_eq!(opt("VMID"), "201", "{cp:?}");
    eprintln!(
        "properties {}: pool {} / HA group {} / HA state {}",
        ct.name,
        opt("Pool"),
        opt("HA group"),
        opt("HA state")
    );
    let never = &|| false;
    let status_of = |vmid: u32| fs.guest(vmid).unwrap().status;
    let wait_status = |vmid: u32, want: &str| {
        for _ in 0..60 {
            if status_of(vmid) == want {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        panic!("{vmid} never became {want}");
    };
    if let Some((vm, vm_icon)) = row("110") {
        assert_eq!(vm_icon, abi::ICON_VM);
        let act = |id: &str| {
            Fs::run_action(
                &*fs,
                &vm.name,
                id,
                &[],
                never,
                &commander_plugin_abi::Job::NONE,
            )
            .unwrap()
            .unwrap_or_else(|e| panic!("{id}: {}", e.msg))
        };
        if status_of(110) == "running" {
            act("stop");
            wait_status(110, "stopped");
        }
        let ids: Vec<String> = Fs::actions(&*fs, &vm.name)
            .unwrap()
            .into_iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(ids, ["start"], "stopped VM");
        act("start");
        wait_status(110, "running");
        act("stop");
        wait_status(110, "stopped");
        eprintln!("VM 110: start / stop ok");
    } else {
        eprintln!("SKIPPED VM 110: not in the cluster");
    }
    Fs::run_action(
        &*fs,
        &ct.name,
        "reboot",
        &[],
        never,
        &commander_plugin_abi::Job::NONE,
    )
    .unwrap()
    .unwrap_or_else(|e| panic!("reboot: {}", e.msg));
    wait_status(201, "running");
    eprintln!("CT 201: reboot ok");

    // ---- per-container SSH login (CT 201's own sshd through the node) ----
    let (Some(user), Some(password)) = (ct_user, ct_password) else {
        eprintln!("SKIPPED CT login: no ct_user / ct_password");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    // The node key from a path with a space (and a %), owner-only (Windows OpenSSH checks the
    // ACL): the ProxyCommand line must quote / escape it.
    let mut bm_table = t.clone();
    if let Some(key) = t.get("identity").and_then(|v| v.as_str()) {
        let kdir = dir.path().join("key dir 100%");
        std::fs::create_dir_all(&kdir).unwrap();
        let copy = kdir.join("id node");
        std::fs::copy(key, &copy).unwrap();
        #[cfg(windows)]
        {
            let user = std::env::var("USERNAME").unwrap();
            let ok = std::process::Command::new("icacls")
                .arg(&copy)
                .args(["/inheritance:r", "/grant:r", &format!("{user}:F")])
                .output()
                .unwrap()
                .status
                .success();
            assert!(ok, "icacls");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        bm_table.insert(
            "identity".into(),
            copy.to_string_lossy().into_owned().into(),
        );
        eprintln!("node key copied to {}", copy.display());
    }
    let mut marks = toml::Table::new();
    marks.insert("live".into(), bm_table.into());
    std::fs::write(
        dir.path().join("pve.toml"),
        toml::to_string(&marks).unwrap(),
    )
    .unwrap();
    // SAFETY: an ignored live test; nothing else in it reads the env concurrently.
    unsafe {
        std::env::set_var("COMMANDER_PVE_CONFIG", dir.path().join("pve.toml"));
        std::env::set_var("COMMANDER_PVE_LOGINS", dir.path().join("pve-logins.toml"));
    }
    let bm = Arc::new(Pve::open("pve://live").unwrap_or_else(|e| panic!("{}", e.msg)));
    // The CT may still be booting after the reboot: its sshd answers a bit later.
    let run = |id: &str, args: &[&str]| {
        Fs::run_action(
            &*bm,
            &ct.name,
            id,
            args,
            never,
            &commander_plugin_abi::Job::NONE,
        )
        .unwrap()
    };
    run("ssh_login", &[&user, &password]).unwrap();
    let mut etc = Vec::new();
    for _ in 0..30 {
        match Fs::list(&bm, &format!("{}/etc", ct.name)) {
            Ok(mut l) => {
                etc = l
                    .next_batch(usize::MAX)
                    .into_iter()
                    .map(|i| i.name)
                    .collect();
                break;
            }
            Err(e) => {
                eprintln!("waiting for the CT's sshd: {}", e.msg);
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
        }
    }
    assert!(etc.iter().any(|n| n == "passwd"), "{etc:?}");
    let f = format!("{}/tmp/cmdr-ctlogin-{pid}.txt", ct.name);
    let mut w = Fs::writer(&bm, &f, false, 0).unwrap();
    <Pve as Fs>::write(&mut w, b"as the container user").unwrap();
    <Pve as Fs>::finish(w).unwrap();
    let rows = <Pve as Fs>::properties(&bm, &f, never).unwrap().unwrap();
    let owner = rows
        .iter()
        .find(|(k, _)| k == "Owner")
        .map(|(_, v)| v.clone())
        .unwrap();
    assert!(owner.starts_with(&format!("{user}:")), "written as {owner}");
    let mut back = String::new();
    Fs::reader(&*bm, &f, 0)
        .unwrap()
        .read_to_string(&mut back)
        .unwrap();
    assert_eq!(back, "as the container user");
    Fs::remove_file(&*bm, &f).unwrap();
    eprintln!("CT login {user}: list / write / read / delete through the node ok");
    run("ssh_login", &[&user, "definitely-wrong"]).unwrap();
    let e = Fs::list(&bm, &format!("{}/etc", ct.name)).err().unwrap();
    assert_eq!(e.status, abi::AUTH_EXPIRED, "{}", e.msg);
    let x = Expired::parse(&e.msg);
    assert!(
        x.msg.starts_with("The container login") && x.edit.is_none(),
        "{}",
        x.msg
    );
    eprintln!("wrong CT password: {}", x.msg);
    run("ssh_logout", &[]).unwrap();
    assert!(
        Fs::list(&bm, &format!("{}/etc", ct.name)).is_ok(),
        "pct exec again"
    );
}

/// Live, SSH by password only: `COMMANDER_PVE_TEST_SSHPW` = a TOML file with one bookmark
/// table with `ssh_password` and no `identity`. Browses CT 201 with password SSH (bookmark
/// mount through a temp `pve.toml`), checks the `@test` SSH check, and that a refused login
/// (an unknown ssh_user) is AUTH_EXPIRED with `edit=pve://<bookmark>`.
#[test]
#[ignore]
fn live_ssh_password() {
    let Some(file) = std::env::var_os("COMMANDER_PVE_TEST_SSHPW") else {
        eprintln!("COMMANDER_PVE_TEST_SSHPW not set");
        return;
    };
    let mut t: toml::Table = toml::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    if !t.contains_key("host")
        && t.len() == 1
        && let Some(toml::Value::Table(inner)) = t.values().next().cloned()
    {
        t = inner;
    }
    assert!(t.contains_key("ssh_password") && !t.contains_key("identity"));
    let mut nokey = t.clone();
    nokey.remove("ssh_password");
    nokey.insert("ssh_user".into(), "cmdr-nobody".into());
    let mut marks = toml::Table::new();
    marks.insert("pw".into(), t.clone().into());
    marks.insert("nokey".into(), nokey.into());
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("pve.toml");
    std::fs::write(&cfg, toml::to_string(&marks).unwrap()).unwrap();
    // SAFETY: an ignored live test; nothing else in it reads the env concurrently.
    unsafe { std::env::set_var("COMMANDER_PVE_CONFIG", &cfg) };
    // No ssh-agent: a key loaded there (and authorized on the node) would log in before the
    // password is ever tried, so the wrong-password and no-credentials checks would pass.
    let no_agent = if cfg!(windows) {
        r"\\.\pipe\commander-no-agent"
    } else {
        "/nonexistent/commander-no-agent"
    };
    // SAFETY: as above.
    unsafe { std::env::set_var("SSH_AUTH_SOCK", no_agent) };

    let fs = Arc::new(Pve::open("pve://pw").unwrap_or_else(|e| panic!("{}", e.msg)));
    let ct = names(&fs, "")
        .into_iter()
        .find(|n| n.starts_with("201"))
        .expect("CT 201");
    let etc = names(&fs, &format!("{ct}/etc"));
    assert!(etc.iter().any(|n| n == "passwd"), "{etc:?}");
    let f = format!("{ct}/tmp/cmdr-pw-{}.txt", std::process::id());
    let mut w = Fs::writer(&fs, &f, false, 0).unwrap();
    <Pve as Fs>::write(&mut w, b"by password").unwrap();
    <Pve as Fs>::finish(w).unwrap();
    let mut back = String::new();
    Fs::reader(&*fs, &f, 0)
        .unwrap()
        .read_to_string(&mut back)
        .unwrap();
    assert_eq!(back, "by password");
    Fs::remove_file(&*fs, &f).unwrap();
    eprintln!("{ct}: list / write / read / delete over password SSH ok");

    let draft = format!("pve://@test\n{}", toml::to_string(&t).unwrap());
    Pve::open(&draft).unwrap_or_else(|e| panic!("@test: {}", e.msg));
    let mut bad = t.clone();
    bad.insert("ssh_password".into(), "definitely-wrong".into());
    let e = Pve::open(&format!("pve://@test\n{}", toml::to_string(&bad).unwrap()))
        .err()
        .unwrap();
    assert!(e.msg.starts_with("pve: API OK, SSH failed:"), "{}", e.msg);
    assert!(!e.msg.contains("definitely-wrong"));
    eprintln!("@test: SSH checked ({})", e.msg);

    let fs = Arc::new(Pve::open("pve://nokey").unwrap());
    let e = Fs::list(&fs, &format!("{ct}/etc")).err().unwrap();
    assert_eq!(e.status, abi::AUTH_EXPIRED, "{}", e.msg);
    let x = Expired::parse(&e.msg);
    assert_eq!(x.edit.as_deref(), Some("pve://nokey"));
    assert!(x.msg.contains("browse container files"), "{}", x.msg);
    eprintln!(
        "no SSH credentials: AUTH_EXPIRED: {} / edit={:?}",
        x.msg, x.edit
    );
}

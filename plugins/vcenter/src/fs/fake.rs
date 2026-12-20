//! A fake vCenter for the tests: plain HTTP on 127.0.0.1, SOAP methods the plugin calls, the
//! `/folder` and `/guestFile` endpoints, backed by a temp dir (`<root>/ds1` = datastore `ds1`
//! of datacenter `dc1`, `<root>/guest` = the Linux guest of VM `web`).
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub struct Fake {
    pub dir: tempfile::TempDir,
    /// task id -> (polled once, final propSets).
    tasks: Mutex<HashMap<String, (bool, String)>>,
    n: AtomicU64,
    /// The next authenticated call fails `NotAuthenticated` (a lost session).
    pub expire: AtomicBool,
    /// The cookie of the live session (`None` = none: every call fails `NotAuthenticated`
    /// until a Login, which starts a new one).
    pub session: Mutex<Option<String>>,
    logins: AtomicU64,
    /// SOAP methods called.
    pub log: Mutex<Vec<String>>,
}

type Reply = (u16, Vec<(String, String)>, Vec<u8>);

fn envelope(inner: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\">\
         <soapenv:Body>{inner}</soapenv:Body></soapenv:Envelope>"
    )
}

fn ok(method: &str, inner: &str) -> Reply {
    let body = envelope(&format!(
        "<{method}Response xmlns=\"urn:vim25\">{inner}</{method}Response>"
    ));
    (200, Vec::new(), body.into_bytes())
}

fn fault(kind: &str, msg: &str) -> Reply {
    let body = envelope(&format!(
        "<soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>{msg}</faultstring>\
         <detail><{kind}Fault xmlns=\"urn:vim25\" xsi:type=\"{kind}\"/></detail></soapenv:Fault>"
    ));
    (500, Vec::new(), body.into_bytes())
}

fn prop(name: &str, val: &str) -> String {
    format!("<propSet><name>{name}</name>{val}</propSet>")
}

fn obj(ty: &str, id: &str, props: &str) -> String {
    format!("<objects><obj type=\"{ty}\">{id}</obj>{props}</objects>")
}

fn s(v: &str) -> String {
    format!("<val xsi:type=\"xsd:string\">{v}</val>")
}

fn task_error(kind: &str, msg: &str) -> String {
    prop("info.state", &s("error"))
        + &prop(
            "info.error",
            &format!(
                "<val xsi:type=\"LocalizedMethodFault\"><fault xsi:type=\"{kind}\"/>\
                 <localizedMessage>{msg}</localizedMessage></val>"
            ),
        )
}

fn task_ok(result: &str) -> String {
    prop("info.state", &s("success")) + result
}

fn mtime(p: &Path) -> String {
    let t = std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    // Good enough for the tests: day 0 + seconds of the day.
    format!("1970-01-01T00:00:{:02}Z", t % 60)
}

impl Fake {
    pub fn start() -> (Arc<Fake>, String) {
        let f = Arc::new(Fake {
            dir: tempfile::tempdir().unwrap(),
            tasks: Mutex::default(),
            n: AtomicU64::new(1),
            expire: AtomicBool::new(false),
            session: Mutex::default(),
            logins: AtomicU64::new(0),
            log: Mutex::default(),
        });
        for d in ["ds1/web", "guest/tmp", "guest/etc"] {
            std::fs::create_dir_all(f.dir.path().join(d)).unwrap();
        }
        std::fs::write(
            f.dir.path().join("ds1/web/web.vmx"),
            "config.version = \"8\"\n",
        )
        .unwrap();
        std::fs::write(
            f.dir.path().join("ds1/web/disk.vmdk"),
            "# Disk DescriptorFile\n",
        )
        .unwrap();
        std::fs::write(f.dir.path().join("ds1/web/disk-flat.vmdk"), vec![7u8; 64]).unwrap();
        std::fs::write(
            f.dir.path().join("guest/etc/hosts"),
            "127.0.0.1 localhost\n",
        )
        .unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let fake = Arc::clone(&f);
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let fake = Arc::clone(&fake);
                std::thread::spawn(move || fake.serve(c));
            }
        });
        (f, url)
    }

    pub fn calls(&self, method: &str) -> usize {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|m| *m == method)
            .count()
    }

    fn serve(&self, s: TcpStream) {
        let mut r = BufReader::new(&s);
        let mut first = String::new();
        let _ = r.read_line(&mut first);
        let mut headers = Vec::new();
        loop {
            let mut h = String::new();
            if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                break;
            }
            if let Some((k, v)) = h.split_once(':') {
                headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
            }
        }
        let header = |k: &str| headers.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let len: usize = header("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0; len];
        if r.read_exact(&mut body).is_err() {
            return; // an aborted upload
        }
        let mut parts = first.split(' ');
        let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (code, extra, out) = match (method, path) {
            ("POST", "/sdk") => self.soap(&String::from_utf8_lossy(&body), header("cookie")),
            (m, p) if p.starts_with("/folder/") => {
                let ds = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("dsName="))
                    .unwrap_or("");
                let rel = commander_plugin_abi::url::pct_decode(&p["/folder/".len()..]).unwrap();
                self.file(
                    m,
                    &self.dir.path().join(ds).join(rel),
                    &body,
                    header("range"),
                )
            }
            (m, p) if p.starts_with("/guestFile/") => {
                let rel = commander_plugin_abi::url::pct_decode(&p["/guestFile/".len()..]).unwrap();
                self.file(m, &self.dir.path().join("guest").join(rel), &body, None)
            }
            _ => (404, Vec::new(), Vec::new()),
        };
        let mut head = format!(
            "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n",
            out.len()
        );
        for (k, v) in extra {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        let mut w = &s;
        let _ = w.write_all(head.as_bytes());
        let _ = w.write_all(b"\r\n");
        let _ = w.write_all(&out);
    }

    fn file(&self, method: &str, p: &Path, body: &[u8], range: Option<String>) -> Reply {
        match method {
            "GET" => match std::fs::read(p) {
                Ok(b) => {
                    let from = range
                        .and_then(|r| r.strip_prefix("bytes=")?.trim_end_matches('-').parse().ok())
                        .unwrap_or(0usize);
                    match from {
                        0 => (200, Vec::new(), b),
                        n if n >= b.len() => (416, Vec::new(), Vec::new()),
                        n => (206, Vec::new(), b[n..].to_vec()),
                    }
                }
                Err(_) => (404, Vec::new(), Vec::new()),
            },
            "PUT" => match std::fs::write(p, body) {
                Ok(()) => (201, Vec::new(), Vec::new()),
                Err(_) => (404, Vec::new(), Vec::new()),
            },
            _ => (405, Vec::new(), Vec::new()),
        }
    }

    /// `[ds1] a/b` -> its file.
    fn ds_file(&self, name: &str) -> PathBuf {
        let (ds, rel) = name.trim_start_matches('[').split_once(']').unwrap();
        self.dir.path().join(ds).join(rel.trim())
    }

    fn guest_file(&self, os: &str) -> PathBuf {
        self.dir
            .path()
            .join("guest")
            .join(os.trim_start_matches('/'))
    }

    fn task(&self, method: &str, done: String) -> Reply {
        let id = format!("task-{}", self.n.fetch_add(1, Ordering::Relaxed));
        self.tasks.lock().unwrap().insert(id.clone(), (false, done));
        ok(
            method,
            &format!("<returnval type=\"Task\">{id}</returnval>"),
        )
    }

    /// A fresh unauthenticated session cookie (real servers set one on calls without a valid
    /// session).
    fn anon(&self) -> (String, String) {
        let k = self.n.fetch_add(1, Ordering::Relaxed);
        (
            "Set-Cookie".to_owned(),
            format!("vmware_soap_session=\"anon{k}\"; Path=/; HttpOnly"),
        )
    }

    fn soap(&self, req: &str, cookie: Option<String>) -> Reply {
        let doc = roxmltree::Document::parse(req).unwrap();
        let call = doc
            .descendants()
            .find(|n| n.tag_name().name() == "Body")
            .and_then(|b| b.children().find(|n| n.is_element()))
            .unwrap();
        let m = call.tag_name().name().to_owned();
        self.log.lock().unwrap().push(m.clone());
        let t = |name: &str| {
            call.descendants()
                .find(|n| n.tag_name().name() == name)
                .and_then(|n| n.text())
                .unwrap_or("")
                .to_owned()
        };
        match m.as_str() {
            "RetrieveServiceContent" => {
                let mo = |k: &str, ty: &str, v: &str| format!("<{k} type=\"{ty}\">{v}</{k}>");
                let live = cookie.is_some() && cookie == *self.session.lock().unwrap();
                let (code, _, body) = ok(
                    &m,
                    &format!(
                        "<returnval>{}{}{}{}{}{}{}</returnval>",
                        mo("rootFolder", "Folder", "group-d1"),
                        mo(
                            "propertyCollector",
                            "PropertyCollector",
                            "propertyCollector"
                        ),
                        mo("viewManager", "ViewManager", "ViewManager"),
                        mo("sessionManager", "SessionManager", "SessionManager"),
                        mo("fileManager", "FileManager", "FileManager"),
                        mo(
                            "virtualDiskManager",
                            "VirtualDiskManager",
                            "virtualDiskManager"
                        ),
                        mo(
                            "guestOperationsManager",
                            "GuestOperationsManager",
                            "guestOperationsManager"
                        ),
                    ),
                );
                return (code, if live { vec![] } else { vec![self.anon()] }, body);
            }
            "Login" => {
                return match t("password").as_str() {
                    "pw" => {
                        let k = self.logins.fetch_add(1, Ordering::Relaxed) + 1;
                        let (code, _, body) =
                            ok(&m, &format!("<returnval><key>s{k}</key></returnval>"));
                        let cookie = format!("vmware_soap_session=\"s{k}\"");
                        *self.session.lock().unwrap() = Some(cookie.clone());
                        let c = (
                            "Set-Cookie".to_owned(),
                            format!("{cookie}; Path=/; HttpOnly"),
                        );
                        (code, vec![c], body)
                    }
                    _ => fault(
                        "InvalidLogin",
                        "Cannot complete login due to an incorrect user name or password.",
                    ),
                };
            }
            _ => {}
        }
        if cookie.is_none()
            || cookie != *self.session.lock().unwrap()
            || self.expire.swap(false, Ordering::Relaxed)
        {
            let (code, _, body) = fault("NotAuthenticated", "The session is not authenticated.");
            return (code, vec![self.anon()], body);
        }
        let guest_ok = t("password") == "gpw";
        if (m.ends_with("InGuest") || m.starts_with("InitiateFileTransfer")) && !guest_ok {
            return fault(
                "InvalidGuestLogin",
                "Failed to authenticate with the guest operating system",
            );
        }
        match m.as_str() {
            "CurrentTime" => ok(&m, "<returnval>2026-12-04T00:00:00Z</returnval>"),
            "CreateContainerView" => ok(
                &m,
                &format!(
                    "<returnval type=\"ContainerView\">view-{}-{}</returnval>",
                    t("type"),
                    t("container")
                ),
            ),
            "DestroyView" | "CancelTask" => ok(&m, ""),
            "ContinueRetrievePropertiesEx" => ok(
                &m,
                &format!(
                    "<returnval>{}</returnval>",
                    obj("Datacenter", "dc-2", &prop("name", &s("dc2")))
                ),
            ),
            "RetrievePropertiesEx" => self.props(&m, &t("obj")),
            "SearchDatastore_Task" => {
                let p = self.ds_file(&t("datastorePath"));
                let Ok(rd) = std::fs::read_dir(&p) else {
                    return self.task(&m, task_error("FileNotFound", "File was not found"));
                };
                let mut files: Vec<_> = rd.flatten().collect();
                files.sort_by_key(|e| e.file_name());
                let files: String = files
                    .iter()
                    .map(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        match e.path().is_dir() {
                            true => format!(
                                "<file xsi:type=\"FolderFileInfo\"><path>{name}</path></file>"
                            ),
                            false => format!(
                                "<file xsi:type=\"FileInfo\"><path>{}</path><fileSize>{}</fileSize>\
                                 <modification>{}</modification></file>",
                                crate::soap::esc(&name),
                                e.metadata().unwrap().len(),
                                mtime(&e.path())
                            ),
                        }
                    })
                    .collect();
                self.task(
                    &m,
                    task_ok(&prop(
                        "info.result",
                        &format!(
                            "<val xsi:type=\"HostDatastoreBrowserSearchResults\">{files}</val>"
                        ),
                    )),
                )
            }
            "MakeDirectory" => {
                let p = self.ds_file(&t("name"));
                match std::fs::create_dir(&p) {
                    Ok(()) => ok(&m, ""),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => fault(
                        "FileAlreadyExists",
                        "Cannot complete the operation because the file or folder already exists",
                    ),
                    Err(_) => fault("FileNotFound", "File was not found"),
                }
            }
            "DeleteDatastoreFile_Task" => {
                let p = self.ds_file(&t("name"));
                let r = match p.is_dir() {
                    true => std::fs::remove_dir_all(&p),
                    false => std::fs::remove_file(&p),
                };
                match r {
                    Ok(()) => self.task(&m, task_ok("")),
                    Err(_) => self.task(&m, task_error("FileNotFound", "File was not found")),
                }
            }
            "DeleteVirtualDisk_Task" => {
                let p = self.ds_file(&t("name"));
                let flat = PathBuf::from(p.to_string_lossy().replace(".vmdk", "-flat.vmdk"));
                if !flat.exists() || !p.exists() {
                    return self.task(&m, task_error("FileNotFound", "File was not found"));
                }
                std::fs::remove_file(&p).unwrap();
                std::fs::remove_file(&flat).unwrap();
                self.task(&m, task_ok(""))
            }
            "MoveDatastoreFile_Task" | "MoveVirtualDisk_Task" => {
                let dest = if m == "MoveVirtualDisk_Task" {
                    "destName"
                } else {
                    "destinationName"
                };
                let (a, b) = (self.ds_file(&t("sourceName")), self.ds_file(&t(dest)));
                if b.exists() && t("force") != "true" {
                    return self.task(&m, task_error("FileAlreadyExists", "exists"));
                }
                if std::fs::rename(&a, &b).is_err() {
                    return self.task(&m, task_error("FileNotFound", "File was not found"));
                }
                if m == "MoveVirtualDisk_Task" {
                    let flat = |p: &Path| {
                        PathBuf::from(p.to_string_lossy().replace(".vmdk", "-flat.vmdk"))
                    };
                    let _ = std::fs::rename(flat(&a), flat(&b));
                }
                self.task(&m, task_ok(""))
            }
            "ListFilesInGuest" => {
                let p = self.guest_file(&t("filePath"));
                let Ok(rd) = std::fs::read_dir(&p) else {
                    return fault("FileNotFound", "File was not found");
                };
                let mut names: Vec<_> = rd
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                names.sort();
                let all: Vec<String> = [".".to_owned(), "..".to_owned()]
                    .into_iter()
                    .chain(names)
                    .collect();
                let index: usize = t("index").parse().unwrap_or(0);
                // Pages of 3: `index` counts every entry, `.` / `..` too.
                let page = &all[index.min(all.len())..(index + 3).min(all.len())];
                let files: String = page
                    .iter()
                    .map(|n| {
                        let f = p.join(n);
                        let ty = if n == "." || n == ".." || f.is_dir() {
                            "directory"
                        } else {
                            "file"
                        };
                        let size = f.metadata().map_or(0, |m| m.len());
                        format!(
                            "<files><path>{n}</path><type>{ty}</type><size>{size}</size>\
                             <attributes xsi:type=\"GuestPosixFileAttributes\"><modificationTime>\
                             1970-01-01T00:00:05Z</modificationTime></attributes></files>"
                        )
                    })
                    .collect();
                let remaining = all.len().saturating_sub(index + page.len());
                ok(
                    &m,
                    &format!("<returnval>{files}<remaining>{remaining}</remaining></returnval>"),
                )
            }
            "InitiateFileTransferFromGuest" => {
                let os = t("guestFilePath");
                match self.guest_file(&os).is_file() {
                    true => ok(
                        &m,
                        &format!(
                            "<returnval><size>0</size><url>http://*:443/guestFile{os}?id=1</url></returnval>"
                        ),
                    ),
                    false => fault("FileNotFound", "File was not found"),
                }
            }
            "InitiateFileTransferToGuest" => ok(
                &m,
                &format!(
                    "<returnval>http://*/guestFile{}?id=1</returnval>",
                    t("guestFilePath")
                ),
            ),
            "MakeDirectoryInGuest" => {
                match std::fs::create_dir(self.guest_file(&t("directoryPath"))) {
                    Ok(()) => ok(&m, ""),
                    Err(_) => fault("FileAlreadyExists", "exists"),
                }
            }
            "DeleteFileInGuest" => match std::fs::remove_file(self.guest_file(&t("filePath"))) {
                Ok(()) => ok(&m, ""),
                Err(_) => fault("FileNotFound", "File was not found"),
            },
            "DeleteDirectoryInGuest" => {
                match std::fs::remove_dir(self.guest_file(&t("directoryPath"))) {
                    Ok(()) => ok(&m, ""),
                    Err(_) => fault("DirectoryNotEmpty", "not empty"),
                }
            }
            "MoveFileInGuest" | "MoveDirectoryInGuest" => {
                let (a, b) = match m.as_str() {
                    "MoveFileInGuest" => (t("srcFilePath"), t("dstFilePath")),
                    _ => (t("srcDirectoryPath"), t("dstDirectoryPath")),
                };
                let (a, b) = (self.guest_file(&a), self.guest_file(&b));
                if b.exists() && t("overwrite") != "true" {
                    return fault("FileAlreadyExists", "exists");
                }
                match std::fs::rename(a, b) {
                    Ok(()) => ok(&m, ""),
                    Err(_) => fault("FileNotFound", "File was not found"),
                }
            }
            _ => fault("NotImplemented", &m),
        }
    }

    fn props(&self, m: &str, obj_id: &str) -> Reply {
        let objects = match obj_id {
            "view-Datacenter-group-d1" => {
                // Paged: dc2 comes from ContinueRetrievePropertiesEx.
                let o = obj("Datacenter", "dc-1", &prop("name", &s("dc1")))
                    + &obj("Datacenter", "dc-x", &prop("name", &s("bad/name")));
                return ok(m, &format!("<returnval><token>more</token>{o}</returnval>"));
            }
            "view-Datastore-dc-1" => {
                obj(
                    "Datastore",
                    "ds-1",
                    &(prop("name", &s("ds1"))
                        + &prop(
                            "browser",
                            "<val type=\"HostDatastoreBrowser\" xsi:type=\"ManagedObjectReference\">browser-1</val>",
                        )),
                ) + &obj("Datastore", "ds-2", &prop("name", &s("nobrowser")))
            }
            "view-VirtualMachine-dc-1" => {
                let vm = |id: &str,
                          name: &str,
                          tools: &str,
                          family: &str,
                          files: &str,
                          disks: &str| {
                    obj(
                        "VirtualMachine",
                        id,
                        &(prop("name", &s(name))
                            + &prop(
                                "layoutEx.file",
                                &format!(
                                    "<val xsi:type=\"ArrayOfVirtualMachineFileLayoutExFileInfo\">{files}</val>"
                                ),
                            )
                            + &prop(
                                "config.files.vmPathName",
                                &s(&format!("[ds1] {name}/{name}.vmx")),
                            )
                            + &prop("guest.toolsRunningStatus", &s(tools))
                            + &prop("guest.guestFamily", &s(family))
                            + &prop(
                                "guest.disk",
                                &format!("<val xsi:type=\"ArrayOfGuestDiskInfo\">{disks}</val>"),
                            )),
                    )
                };
                let f = |name: &str, size: u64| {
                    format!(
                        "<VirtualMachineFileLayoutExFileInfo><name>[ds1] {name}</name><size>{size}</size></VirtualMachineFileLayoutExFileInfo>"
                    )
                };
                let d =
                    |p: &str| format!("<GuestDiskInfo><diskPath>{p}</diskPath></GuestDiskInfo>");
                vm(
                    "vm-1",
                    "web",
                    "guestToolsRunning",
                    "linuxGuest",
                    &(f("web/web.vmx", 20)
                        + &f("web/disk.vmdk", 22)
                        + &f("web/disk-flat.vmdk", 64)
                        + &f("other/web.vmx", 1)),
                    "",
                ) + &vm("vm-2", "off", "guestToolsNotRunning", "linuxGuest", "", "")
                    + &vm(
                        "vm-3",
                        "win",
                        "guestToolsRunning",
                        "windowsGuest",
                        "",
                        &(d("C:\\") + &d("D:\\") + &d("C:\\")),
                    )
                    + &vm("vm-4", "web", "guestToolsNotRunning", "linuxGuest", "", "")
            }
            "guestOperationsManager" => obj(
                "GuestOperationsManager",
                "guestOperationsManager",
                &prop(
                    "fileManager",
                    "<val type=\"GuestFileManager\" xsi:type=\"ManagedObjectReference\">guestOperationsFileManager</val>",
                ),
            ),
            id if id.starts_with("task-") => {
                let mut tasks = self.tasks.lock().unwrap();
                let (polled, done) = tasks.get_mut(id).unwrap();
                let props = match std::mem::replace(polled, true) {
                    false => prop("info.state", &s("running")),
                    true => done.clone(),
                };
                obj("Task", id, &props)
            }
            _ => String::new(),
        };
        ok(m, &format!("<returnval>{objects}</returnval>"))
    }
}

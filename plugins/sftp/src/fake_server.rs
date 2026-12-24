//! The test SFTP server: an in-memory tree (russh-sftp's server side) and a real SSH server on
//! 127.0.0.1 in front of it. No `crate::` paths: the `sftp_fake_server` bin includes this file
//! too (`#[path]`), so the shipped plugin stays a plain cdylib.
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Packet, SftpHandle, SftpString,
    Status, StatusCode, Version,
};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

#[derive(Default)]
pub struct State {
    /// Absolute path -> file bytes (`None` = dir). "/" is implicit.
    pub tree: BTreeMap<String, Option<Vec<u8>>>,
    /// Absolute path -> link target (absolute).
    pub links: BTreeMap<String, String>,
    /// Advertise and serve `posix-rename@openssh.com`.
    pub posix_rename: bool,
    /// Every RENAME fails (permission denied).
    pub rename_fail: bool,
    /// Every request seen (for asserts).
    pub log: Vec<String>,
    /// The next N `*.cmdr-part` names opened already exist: as symlinks to `/victim`
    /// (`squat_link`) or as plain files.
    pub squat: usize,
    pub squat_link: bool,
    /// REALPATH "." answer (`None` = unsupported, like the default handler).
    pub home: Option<String>,
    /// `/` lists nothing (some Windows OpenSSH versions); its children still resolve.
    pub hide_root: bool,
    /// Names per READDIR answer (0 = 2; OpenSSH sends up to 100).
    pub readdir_batch: usize,
    /// READs after the first per handle: (those that came within `quick_gap` of the previous
    /// reply on their handle, all). A pipelining client has the next read queued already; one
    /// read in flight waits a whole round trip. Also written as "<quick> <all>" to
    /// `reads_file` (the bin's tests read it).
    pub reads: (u64, u64),
    pub quick_gap: Duration,
    pub reads_file: Option<PathBuf>,
    /// File handles open at once, written as "<peak> <at_first_close> <before_first_open>" to
    /// `files_file` (the bin's tests read it). Deleting that file starts the counts again at
    /// the next request.
    pub files: Files,
    pub files_file: Option<PathBuf>,
}

/// Counts over the file handles since the last reset ([`State::files`]).
#[derive(Default)]
pub struct Files {
    /// Which reset: a handle from an earlier one is not counted when it closes.
    round: u32,
    /// `log` length at the reset.
    log_start: usize,
    open: usize,
    opened: usize,
    /// Most handles open at the same time.
    peak: usize,
    /// Files opened by the time the first one closed.
    at_first_close: usize,
    /// Logged requests up to and including the first file OPEN.
    before_first_open: usize,
}

pub type Shared = Arc<Mutex<State>>;

fn parent(p: &str) -> &str {
    match p.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((d, _)) => d,
    }
}

impl State {
    fn write_files(&self) {
        if let Some(f) = &self.files_file {
            let c = &self.files;
            let t = format!("{} {} {}", c.peak, c.at_first_close, c.before_first_open);
            std::fs::write(f, t).unwrap();
        }
    }

    /// A file handle opened; returns the round it counts in.
    fn file_opened(&mut self) -> u32 {
        let requests = self.log.len() - self.files.log_start;
        let c = &mut self.files;
        if c.opened == 0 {
            c.before_first_open = requests;
        }
        c.opened += 1;
        c.open += 1;
        c.peak = c.peak.max(c.open);
        let round = c.round;
        self.write_files();
        round
    }

    fn file_closed(&mut self, round: u32) {
        let c = &mut self.files;
        if round != c.round {
            return;
        }
        c.open -= 1;
        if c.at_first_close == 0 {
            c.at_first_close = c.opened;
            self.write_files();
        }
    }

    fn is_dir(&self, p: &str) -> bool {
        p == "/" || matches!(self.tree.get(p), Some(None))
    }

    fn exists(&self, p: &str) -> bool {
        p == "/" || self.tree.contains_key(p) || self.links.contains_key(p)
    }

    fn attrs(&self, p: &str, follow: bool) -> std::result::Result<FileAttributes, StatusCode> {
        let mut a = FileAttributes {
            mtime: Some(1_577_836_800), // 2020-01-01
            ..FileAttributes::default()
        };
        if let Some(t) = self.links.get(p) {
            if !follow {
                a.permissions = Some(0o120777);
                return Ok(a);
            }
            return self.attrs(t, true);
        }
        match (p == "/", self.tree.get(p)) {
            (true, _) | (_, Some(None)) => a.permissions = Some(0o040755),
            (_, Some(Some(d))) => {
                a.permissions = Some(0o100644);
                a.size = Some(d.len() as u64);
            }
            (_, None) => return Err(StatusCode::NoSuchFile),
        }
        Ok(a)
    }

    fn children(&self, d: &str) -> Vec<String> {
        let keys = self.tree.keys().chain(self.links.keys());
        keys.filter(|k| parent(k) == d).cloned().collect()
    }

    fn move_path(&mut self, from: &str, to: &str) {
        let moved: Vec<String> = self
            .tree
            .keys()
            .filter(|k| *k == from || k.starts_with(&format!("{from}/")))
            .cloned()
            .collect();
        for k in moved {
            let v = self.tree.remove(&k).unwrap_or(None);
            self.tree.insert(format!("{to}{}", &k[from.len()..]), v);
        }
        if let Some(t) = self.links.remove(from) {
            self.links.insert(to.into(), t);
        }
    }
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: String::new(),
        language_tag: String::new(),
    }
}

/// Request path; a trailing `/` is dropped (`/C:/` = `/C:`, like Windows OpenSSH).
fn s(p: &SftpString) -> String {
    let p = p.to_string_lossy();
    match p.len() > 1 {
        true => p.trim_end_matches('/').to_owned(),
        false => p.into_owned(),
    }
}

enum Open {
    /// Path, and the [`Files`] round its open was counted in.
    File(String, u32),
    /// Entries still to send: READDIR answers a few at a time (servers may split a listing).
    Dir(Vec<File>),
}

/// One client's SFTP server.
pub struct Srv {
    st: Shared,
    open: HashMap<Vec<u8>, Open>,
    next: u32,
    /// Handle -> when its last READ was answered.
    replied: HashMap<Vec<u8>, Instant>,
}

impl Srv {
    pub fn new(st: Shared) -> Self {
        Self {
            st,
            open: HashMap::new(),
            next: 0,
            replied: HashMap::new(),
        }
    }

    fn lock(&self, req: String) -> std::sync::MutexGuard<'_, State> {
        let mut g = self.st.lock().unwrap();
        if g.files_file.as_ref().is_some_and(|f| !f.exists()) {
            g.files = Files {
                round: g.files.round + 1,
                log_start: g.log.len(),
                ..Files::default()
            };
            g.write_files();
        }
        g.log.push(req);
        g
    }

    fn handle(&mut self, id: u32, o: Open) -> Handle {
        self.next += 1;
        let h = format!("h{}", self.next);
        self.open.insert(h.clone().into_bytes(), o);
        Handle {
            id,
            handle: SftpHandle::from(h),
        }
    }
}

/// SSH wire string at `b[*i..]`.
fn wire_str(b: &[u8], i: &mut usize) -> Option<String> {
    let n = u32::from_be_bytes(b.get(*i..*i + 4)?.try_into().ok()?) as usize;
    let v = b.get(*i + 4..*i + 4 + n)?;
    *i += 4 + n;
    String::from_utf8(v.to_vec()).ok()
}

impl russh_sftp::server::Handler for Srv {
    type Error = StatusCode;

    fn unimplemented(&self) -> StatusCode {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _ext: HashMap<String, String>,
    ) -> std::result::Result<Version, StatusCode> {
        let mut v = Version::new();
        if self.st.lock().unwrap().posix_rename {
            v.extensions
                .insert("posix-rename@openssh.com".into(), "1".into());
        }
        Ok(v)
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> std::result::Result<Handle, StatusCode> {
        let mut p = s(&filename);
        {
            let mut st = self.lock(format!("OPEN {p}"));
            if p.ends_with(".cmdr-part") && st.squat > 0 {
                st.squat -= 1;
                match st.squat_link {
                    true => st.links.insert(p.clone(), "/victim".into()).is_none(),
                    false => st.tree.insert(p.clone(), Some(b"squat".to_vec())).is_none(),
                };
            }
            if pflags.contains(OpenFlags::CREATE | OpenFlags::EXCLUDE) && st.exists(&p) {
                return Err(StatusCode::Failure);
            }
            // Like a real server: opening a symlink writes through to its target.
            p = st.links.get(&p).cloned().unwrap_or(p);
            if pflags.contains(OpenFlags::CREATE) {
                if !st.is_dir(parent(&p)) {
                    return Err(StatusCode::NoSuchFile);
                }
                if st.is_dir(&p) {
                    return Err(StatusCode::Failure);
                }
                if pflags.contains(OpenFlags::TRUNCATE) || !st.tree.contains_key(&p) {
                    st.tree.insert(p.clone(), Some(Vec::new()));
                }
            } else if !matches!(st.tree.get(&p), Some(Some(_))) {
                return Err(StatusCode::NoSuchFile);
            }
        }
        let round = self.st.lock().unwrap().file_opened();
        Ok(self.handle(id, Open::File(p, round)))
    }

    async fn close(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> std::result::Result<Status, StatusCode> {
        if let Some(Open::File(_, round)) = self.open.remove(handle.as_bytes()) {
            self.st.lock().unwrap().file_closed(round);
        }
        self.replied.remove(handle.as_bytes());
        Ok(ok(id))
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> std::result::Result<Data, StatusCode> {
        let Some(Open::File(p, _)) = self.open.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        let mut st = self.st.lock().unwrap();
        if let Some(t) = self.replied.get(handle.as_bytes()) {
            st.reads.0 += u64::from(t.elapsed() < st.quick_gap);
            st.reads.1 += 1;
            if let Some(f) = &st.reads_file {
                std::fs::write(f, format!("{} {}", st.reads.0, st.reads.1)).unwrap();
            }
        }
        let r = match st.tree.get(p) {
            Some(Some(d)) => {
                let off = usize::try_from(offset).unwrap_or(usize::MAX);
                let end = d.len().min(off.saturating_add(len as usize));
                match off < d.len() {
                    true => Ok(Data {
                        id,
                        data: d[off..end].to_vec(),
                    }),
                    false => Err(StatusCode::Eof),
                }
            }
            _ => Err(StatusCode::NoSuchFile),
        };
        self.replied
            .insert(handle.as_bytes().to_vec(), Instant::now());
        r
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> std::result::Result<Status, StatusCode> {
        let Some(Open::File(p, _)) = self.open.get(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        let mut st = self.st.lock().unwrap();
        let Some(Some(d)) = st.tree.get_mut(p) else {
            return Err(StatusCode::NoSuchFile);
        };
        let off = offset as usize;
        if d.len() < off + data.len() {
            d.resize(off + data.len(), 0);
        }
        d[off..off + data.len()].copy_from_slice(&data);
        Ok(ok(id))
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> std::result::Result<Attrs, StatusCode> {
        let p = s(&path);
        let attrs = self.lock(format!("STAT {p}")).attrs(&p, true)?;
        Ok(Attrs { id, attrs })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> std::result::Result<Attrs, StatusCode> {
        let p = s(&path);
        let attrs = self.lock(format!("LSTAT {p}")).attrs(&p, false)?;
        Ok(Attrs { id, attrs })
    }

    async fn realpath(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> std::result::Result<Name, StatusCode> {
        let p = s(&path);
        let st = self.lock(format!("REALPATH {p}"));
        // With a home: also absolute existing paths (OpenSSH's sftp asks before `get -r`).
        let real = match (p.as_str(), &st.home) {
            (".", h) => h.clone(),
            (p, Some(_)) if p.starts_with('/') && st.exists(p) => Some(p.to_owned()),
            _ => None,
        };
        drop(st);
        match real {
            Some(h) => Ok(Name {
                id,
                files: vec![File {
                    filename: h.into(),
                    longname: String::new(),
                    attrs: FileAttributes::default(),
                }],
            }),
            _ => Err(StatusCode::OpUnsupported),
        }
    }

    async fn opendir(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> std::result::Result<Handle, StatusCode> {
        let p = s(&path);
        let files = {
            if p == "/die" {
                // Ends the server task (lock not held): the pipe closes.
                panic!("fake: connection dies");
            }
            let st = self.lock(format!("OPENDIR {p}"));
            if !st.is_dir(&p) {
                return Err(StatusCode::NoSuchFile);
            }
            let mut files: Vec<File> = [".", ".."]
                .map(|n| File {
                    filename: n.into(),
                    longname: String::new(),
                    attrs: st.attrs("/", false).unwrap_or_default(),
                })
                .into();
            let hidden = p == "/" && st.hide_root;
            for c in st.children(&p).into_iter().filter(|_| !hidden) {
                files.push(File {
                    filename: c.rsplit('/').next().unwrap_or(&c).into(),
                    longname: String::new(),
                    attrs: st.attrs(&c, false)?,
                });
            }
            if files.len() > 2 {
                files.push(File {
                    filename: SftpString::from(vec![b'b', 0xff]),
                    longname: String::new(),
                    attrs: FileAttributes::default(),
                }); // non-UTF-8: skipped by the client
            }
            files
        };
        Ok(self.handle(id, Open::Dir(files)))
    }

    async fn readdir(
        &mut self,
        id: u32,
        handle: SftpHandle,
    ) -> std::result::Result<Name, StatusCode> {
        let batch = self.st.lock().unwrap().readdir_batch.max(2);
        match self.open.get_mut(handle.as_bytes()) {
            Some(Open::Dir(files)) if files.is_empty() => Err(StatusCode::Eof),
            Some(Open::Dir(files)) => {
                let rest = files.split_off(files.len().min(batch));
                let files = std::mem::replace(files, rest);
                Ok(Name { id, files })
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn remove(
        &mut self,
        id: u32,
        filename: SftpString,
    ) -> std::result::Result<Status, StatusCode> {
        let p = s(&filename);
        let mut st = self.lock(format!("REMOVE {p}"));
        if st.links.remove(&p).is_some() {
            return Ok(ok(id));
        }
        match st.tree.get(&p) {
            Some(Some(_)) => {
                st.tree.remove(&p);
                Ok(ok(id))
            }
            Some(None) => Err(StatusCode::Failure),
            None => Err(StatusCode::NoSuchFile),
        }
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> std::result::Result<Status, StatusCode> {
        let p = s(&path);
        let mut st = self.lock(format!("MKDIR {p}"));
        if st.exists(&p) {
            return Err(StatusCode::Failure);
        }
        if !st.is_dir(parent(&p)) {
            return Err(StatusCode::NoSuchFile);
        }
        st.tree.insert(p, None);
        Ok(ok(id))
    }

    async fn rmdir(
        &mut self,
        id: u32,
        path: SftpString,
    ) -> std::result::Result<Status, StatusCode> {
        let p = s(&path);
        let mut st = self.lock(format!("RMDIR {p}"));
        if !st.is_dir(&p) {
            return Err(StatusCode::NoSuchFile);
        }
        if !st.children(&p).is_empty() {
            return Err(StatusCode::Failure);
        }
        st.tree.remove(&p);
        Ok(ok(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> std::result::Result<Status, StatusCode> {
        let (from, to) = (s(&oldpath), s(&newpath));
        let mut st = self.lock(format!("RENAME {from} {to}"));
        if st.rename_fail {
            return Err(StatusCode::PermissionDenied);
        }
        if !st.exists(&from) {
            return Err(StatusCode::NoSuchFile);
        }
        if st.exists(&to) {
            return Err(StatusCode::Failure);
        }
        st.move_path(&from, &to);
        Ok(ok(id))
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        data: Vec<u8>,
    ) -> std::result::Result<Packet, StatusCode> {
        if request != "posix-rename@openssh.com" {
            return Err(StatusCode::OpUnsupported);
        }
        let mut i = 0;
        let (Some(from), Some(to)) = (wire_str(&data, &mut i), wire_str(&data, &mut i)) else {
            return Err(StatusCode::BadMessage);
        };
        let mut st = self.lock(format!("POSIX-RENAME {from} {to}"));
        if !st.exists(&from) {
            return Err(StatusCode::NoSuchFile);
        }
        st.tree.remove(&to);
        st.move_path(&from, &to);
        Ok(Packet::Status(ok(id)))
    }
}

/// Test keys (ed25519, made with ssh-keygen for these tests only).
pub const HOST_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACAdq0iNvgJjRvuGWfgKaPs/Aqxc4BAU+HKLFm4maw0e7AAAAIhS8RCJUvEQ
iQAAAAtzc2gtZWQyNTUxOQAAACAdq0iNvgJjRvuGWfgKaPs/Aqxc4BAU+HKLFm4maw0e7A
AAAEDhezRLDZCnabirgvkYF/UEuWO4Wz7UtGfKg88M42hMgB2rSI2+AmNG+4ZZ+Apo+z8C
rFzgEBT4cosWbiZrDR7sAAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
";
pub const HOST_PUB: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB2rSI2+AmNG+4ZZ+Apo+z8CrFzgEBT4cosWbiZrDR7s";
pub const USER_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACBKzVvphGKXUlTXY7rgTmX1YzkowVT3N6QH5qoPVLoCbAAAAIgwLi1QMC4t
UAAAAAtzc2gtZWQyNTUxOQAAACBKzVvphGKXUlTXY7rgTmX1YzkowVT3N6QH5qoPVLoCbA
AAAEBNoThRJnAgRuhG+nUg4mRHjJrw5f9iclGGcCkhvE+gDkrNW+mEYpdSVNdjuuBOZfVj
OSjBVPc3pAfmqg9UugJsAAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
";
pub const USER_PUB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIErNW+mEYpdSVNdjuuBOZfVjOSjBVPc3pAfmqg9UugJs";
/// Passphrase "secret". bcrypt KDF at 1 round (`ssh-keygen -a 1`): the default 16-24 rounds
/// take ~2 s per decrypt in a debug build, past the 30 s connect deadline under load (B80).
pub const ENCRYPTED_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABD1n90Bzv
6dHXSo04RyjMXmAAAAAQAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIMrJz8w9B4Nw9CeC
VVuhlwkDhGnfga3RTW9J7LTe51v8AAAAkO3zwdva5hwJ7RJ8R5VhIPrDWzMMCTcYX7cQP1
EjLsnc+tEp7hoQiW+6CMUGJOfdc7H6ujaGWBy0V9OoIksZ0gAormB9pDCBJu7CzMRsSL1j
GfR+4ODy6w5Om4BMOT4PP8fHxpSZGgc4hXsZzDj+Y2ktekwWX+yRj2thwJ8YlxJn3h68I0
p3h/9v8zgVhDd7mg==
-----END OPENSSH PRIVATE KEY-----
";

/// Passphrase "other" (1 KDF round); the test server does not accept this key.
pub const OTHER_ENCRYPTED_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABBzKDqDRb
eggOXhK5y9eo/mAAAAAQAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAILkrMouAk4CkaHnK
q0aN0ldYnc/2zSb/dicajT/2wlgjAAAAkEsOkiU0tdgGwcnulgJWRm2XUPAKMXR7kd7uDb
RykGJKdVB3SnKYjcQBaJ/aVVaIKSJkwa4SDBEogp8M5BTFMokX6e4jNR+Bu55VURBffnFq
YhPbottNY8goLQ+kF4q5HbiDX9hTXmPBSyKxWewnmP+6aR7AkYU1USyk3eJRWjKCPyPssE
9pb+/9kpDjzEVPgA==
-----END OPENSSH PRIVATE KEY-----
";

/// SSH side of the test server: one password, one client key, an `sftp` subsystem.
struct SshSrv {
    st: Shared,
    pass: &'static str,
    /// Accepted client keys ([`USER_KEY`], [`ENCRYPTED_KEY`]).
    keys: Vec<PublicKey>,
    chans: HashMap<ChannelId, Channel<Msg>>,
    /// Keyboard-interactive asks a hidden "Verification code:" after the right password (and
    /// refuses every code); `true` once the password was right.
    otp: Option<bool>,
}

impl russh::server::Handler for SshSrv {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _user: &str,
        pw: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(match pw == self.pass {
            true => Auth::Accept,
            false => Auth::reject(),
        })
    }

    /// One hidden question, "Password: " (PAM style); the answer must be the password.
    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<russh::server::Response<'a>>,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(match response {
            None => Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Password: ".into(), false)].into(),
            },
            Some(mut r) => {
                let right = r.next().is_some_and(|a| a.as_ref() == self.pass.as_bytes());
                match (self.otp, right) {
                    (Some(false), true) => {
                        self.otp = Some(true);
                        Auth::Partial {
                            name: "".into(),
                            instructions: "".into(),
                            prompts: vec![("Verification code: ".into(), false)].into(),
                        }
                    }
                    (None, true) => Auth::Accept,
                    _ => Auth::reject(),
                }
            }
        })
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        let k = key.public_key.key_data();
        Ok(match self.keys.iter().any(|a| a.key_data() == k) {
            true => Auth::Accept,
            false => Auth::reject(),
        })
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.chans.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        match (name, self.chans.remove(&id)) {
            ("sftp", Some(ch)) => {
                session.channel_success(id)?;
                russh_sftp::server::run(ch.into_stream(), Srv::new(Arc::clone(&self.st))).await;
            }
            _ => session.channel_failure(id)?,
        }
        Ok(())
    }
}

/// SSH server on 127.0.0.1 serving `st` (on `rt`) (host key [`HOST_KEY`], password `pass`, client key
/// [`USER_KEY`]); `pass` empty = keys only (no password method offered); `kbd:<pass>` = the
/// password only by keyboard-interactive (PAM style); `otp:<pass>` = that, then a hidden
/// verification code nobody knows. Returns the port.
pub fn ssh_server(rt: &Runtime, st: Shared, pass: &'static str) -> u16 {
    let (kbd, otp, pass) = match (pass.strip_prefix("kbd:"), pass.strip_prefix("otp:")) {
        (Some(p), _) => (true, false, p),
        (_, Some(p)) => (true, true, p),
        _ => (false, false, pass),
    };
    let l = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let port = l.local_addr().unwrap().port();
    let cfg = Arc::new(russh::server::Config {
        keys: vec![PrivateKey::from_openssh(HOST_KEY).unwrap()],
        auth_rejection_time: std::time::Duration::ZERO,
        auth_rejection_time_initial: Some(std::time::Duration::ZERO),
        // The SFTP handler answers one request at a time; while it waits for window to send a
        // big READ reply, requests queue in its channel. A full queue (default 100) would block
        // russh's session loop, so the client's WINDOW_ADJUST is never read: deadlock (a russh
        // server limit, not OpenSSH's). Room for every request a parallel copy has in flight.
        channel_buffer_size: 1 << 14,
        methods: {
            use russh::MethodKind::{KeyboardInteractive, PublicKey};
            match (pass.is_empty(), kbd) {
                (true, _) => (&[PublicKey][..]).into(),
                (false, true) => (&[PublicKey, KeyboardInteractive][..]).into(),
                (false, false) => russh::server::Config::default().methods,
            }
        },
        ..Default::default()
    });
    // An encrypted key's public half is readable without the passphrase.
    let keys: Vec<PublicKey> = [USER_KEY, ENCRYPTED_KEY]
        .map(|k| PrivateKey::from_openssh(k).unwrap().public_key().clone())
        .into();
    rt.spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            let h = SshSrv {
                st: Arc::clone(&st),
                pass,
                keys: keys.clone(),
                chans: HashMap::new(),
                otp: otp.then_some(false),
            };
            let cfg = Arc::clone(&cfg);
            tokio::spawn(async move {
                if let Ok(s) = russh::server::run_stream(cfg, sock, h).await {
                    let _ = s.await;
                }
            });
        }
    });
    port
}

//! "system" vfs plugin (TC's process / service / uninstaller panels; id `system`, scheme
//! `sys`, manifest `remove_is_action`). `sys://` lists `processes` (all OSes), `services` and
//! `programs` (Windows; macOS: launchd jobs and app bundles). Files are text reports; F8 on a
//! process terminates it, on a program runs its uninstaller (macOS: moves the app to the Trash),
//! on a service stops it (Running) or starts it (Stopped). Everything else is `Unsupported`.
use commander_plugin_abi::glue::valid_name;
use commander_plugin_abi::iofs::{Entry, Flag, Mount, PluginFs, PluginWrite, SharedFlag};
use std::fmt::Write as _;
use std::io;

mod mac;

pub const ID: &str = "system";
pub const SCHEME: &str = "sys";

// F8 kills / uninstalls: hosts that ignore `remove_is_action` (<= 0.0.36) would use it for F6.
commander_plugin_abi::export_iofs!(
    SystemPlugin,
    commander_plugin_abi::iofs::Caps {
        write: false,
        mkdir: false,
        remove_file: true,
        remove_dir: false,
        rename: false,
    },
    requires = commander_plugin_abi::HOST_REMOVE_IS_ACTION
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Folder {
    Processes,
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    Services,
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    Programs,
}

#[cfg(any(windows, target_os = "macos"))]
const FOLDERS: &[Folder] = &[Folder::Processes, Folder::Services, Folder::Programs];
#[cfg(not(any(windows, target_os = "macos")))]
const FOLDERS: &[Folder] = &[Folder::Processes];

impl Folder {
    fn name(self) -> &'static str {
        match self {
            Folder::Processes => "processes",
            Folder::Services => "services",
            Folder::Programs => "programs",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        FOLDERS.iter().copied().find(|f| f.name() == s)
    }
}

pub struct SystemPlugin;

impl Mount for SystemPlugin {
    const NAME: &'static str = "sys";
    fn open(config: &str) -> io::Result<Box<dyn PluginFs>> {
        match config.strip_prefix("sys://") {
            Some("") => Ok(Box::new(SysFs(None))),
            // The host mounts per first segment: `sys://processes` is its own mount.
            Some(f) => Folder::parse(f)
                .map(|f| Box::new(SysFs(Some(f))) as Box<dyn PluginFs>)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such sys:// folder")),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a sys:// url",
            )),
        }
    }
}

/// Deterministic panel-safe name: path separators, ':', NUL and control chars -> '_'.
fn clean(s: &str) -> String {
    let c: String = s
        .trim()
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '\0' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    if c.is_empty() { "_".into() } else { c }
}

fn unsupported(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("sys://: {what}"))
}

#[derive(Debug, Default, Clone, PartialEq)]
struct Proc {
    pid: u32,
    ppid: u32,
    name: String,
    exe: Option<String>,
    cmdline: Option<String>,
    /// Working set (resident) bytes.
    mem: u64,
    threads: Option<u32>,
}

impl Proc {
    fn file_name(&self) -> String {
        // `adb (3612).exe`: the pid sits before the extension, so the Ext column and icon
        // still say `exe`.
        let n = clean(&self.name);
        match n
            .rsplit_once('.')
            .filter(|(stem, e)| !stem.is_empty() && !e.contains(' '))
        {
            Some((stem, ext)) => format!("{stem} ({}).{ext}", self.pid),
            None => format!("{n} ({})", self.pid),
        }
    }
    fn report(&self) -> String {
        let mut s = String::new();
        let na = |o: &Option<String>| o.clone().unwrap_or_else(|| "(unavailable)".into());
        let _ = writeln!(s, "Process:  {}", self.name);
        let _ = writeln!(s, "PID:      {}", self.pid);
        let _ = writeln!(s, "Parent:   {}", self.ppid);
        let _ = writeln!(s, "Exe:      {}", na(&self.exe));
        let _ = writeln!(s, "Command:  {}", na(&self.cmdline));
        let _ = writeln!(s, "Memory:   {} bytes (working set)", self.mem);
        if let Some(t) = self.threads {
            let _ = writeln!(s, "Threads:  {t}");
        }
        s
    }
}

/// `<stem> (<pid>).<ext>` or `<name> (<pid>)` -> pid.
fn parse_pid(file: &str) -> Option<u32> {
    let head = match file.rsplit_once(").") {
        Some((h, ext)) if !ext.contains([' ', ')']) => h,
        _ => file.strip_suffix(')')?,
    };
    head.rsplit_once(" (")?.1.parse().ok()
}

#[derive(Debug, Default, Clone, PartialEq)]
struct Service {
    name: String,
    display: String,
    status: String,
    /// Raw dwCurrentState (1 stopped, 4 running, ...); 0 = unknown.
    state: u32,
    start_type: String,
    /// Windows: image path; macOS: launchd `program`.
    binary: String,
    description: String,
    /// macOS launchd domain (`gui/501`, `system`); empty on Windows (`name` is then the
    /// service name, on macOS the full target `<domain>/<label>`).
    domain: String,
    plist: String,
    last_exit: String,
}

impl Service {
    fn file_name(&self) -> String {
        let tag = match self.domain.split('/').next() {
            Some(d) if !d.is_empty() => d,
            _ => &self.name,
        };
        format!("{} [{}]", clean(&self.display), clean(tag))
    }
    fn report(&self) -> String {
        if !self.domain.is_empty() {
            return format!(
                "Service:      {}\nDomain:       {}\nStatus:       {}\nLast exit:    {}\nPlist:        {}\nProgram:      {}\n",
                self.display, self.domain, self.status, self.last_exit, self.plist, self.binary
            );
        }
        format!(
            "Service:      {}\nName:         {}\nStatus:       {}\nStart type:   {}\nBinary:       {}\nDescription:  {}\n",
            self.display, self.name, self.status, self.start_type, self.binary, self.description
        )
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
struct Program {
    /// Registry subkey name (disambiguates equal name + version).
    key: String,
    display: String,
    version: String,
    publisher: String,
    location: String,
    uninstall: String,
    size_kb: u32,
    /// macOS CFBundleIdentifier.
    bundle_id: String,
}

impl Program {
    fn file_name(&self) -> String {
        match self.version.trim() {
            "" => clean(&self.display),
            v => format!("{} {}", clean(&self.display), clean(v)),
        }
    }
    fn report(&self) -> String {
        let mut s = format!(
            "Program:      {}\nVersion:      {}\nPublisher:    {}\n",
            self.display, self.version, self.publisher
        );
        if !self.bundle_id.is_empty() {
            let _ = writeln!(s, "Bundle ID:    {}", self.bundle_id);
        }
        let _ = write!(
            s,
            "Location:     {}\nUninstall:    {}\n",
            self.location, self.uninstall
        );
        if self.size_kb > 0 {
            let _ = writeln!(s, "Size:         {} KB", self.size_kb);
        }
        s
    }
}

/// One listed file: (name, size).
fn items(f: Folder) -> io::Result<Vec<(String, u64)>> {
    Ok(match f {
        Folder::Processes => os::processes()?
            .iter()
            .map(|p| (p.file_name(), p.mem))
            .collect(),
        Folder::Services => os::services()?.iter().map(|s| (s.file_name(), 0)).collect(),
        Folder::Programs => {
            let v = os::programs()?;
            program_names(&v)
                .into_iter()
                .zip(&v)
                .map(|(n, p)| (n, u64::from(p.size_kb) * 1024))
                .collect()
        }
    })
}

fn find_proc(file: &str) -> io::Result<Proc> {
    let pid = parse_pid(file).ok_or(io::ErrorKind::NotFound)?;
    os::processes()?
        .into_iter()
        .find(|p| p.pid == pid && p.file_name() == file)
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// File names for `v`: `<name> <version>`, plus ` [<key>]` where that collides; the same
/// key seen in two registry views gets ` #<n>`.
fn program_names(v: &[Program]) -> Vec<String> {
    let base: Vec<String> = v.iter().map(Program::file_name).collect();
    let mut names: Vec<String> = v
        .iter()
        .zip(&base)
        .map(|(p, b)| match base.iter().filter(|x| *x == b).count() {
            1 => b.clone(),
            _ => format!("{b} [{}]", clean(&p.key)),
        })
        .collect();
    for i in 1..names.len() {
        let dups = names[..i].iter().filter(|n| **n == names[i]).count();
        if dups > 0 {
            names[i] = format!("{} #{}", names[i], dups + 1);
        }
    }
    names
}

fn find_program(file: &str) -> io::Result<Program> {
    let v = os::programs()?;
    let i = program_names(&v)
        .iter()
        .position(|n| n == file)
        .ok_or(io::ErrorKind::NotFound)?;
    v.into_iter()
        .nth(i)
        .ok_or_else(|| io::ErrorKind::NotFound.into())
}

fn report(f: Folder, file: &str) -> io::Result<String> {
    match f {
        Folder::Processes => Ok(os::proc_detail(find_proc(file)?).report()),
        Folder::Services => {
            let s = os::services()?
                .into_iter()
                .find(|s| s.file_name() == file)
                .ok_or(io::ErrorKind::NotFound)?;
            Ok(os::service_detail(s).report())
        }
        Folder::Programs => Ok(find_program(file)?.report()),
    }
}

/// Never terminated by name (belt and braces next to `os::is_critical`).
const CRITICAL: &[&str] = &[
    "csrss.exe",
    "wininit.exe",
    "smss.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
];

/// Refuses critical processes (OS flag, well-known names, pid 1 / init on unix).
fn check_critical(p: &Proc) -> io::Result<()> {
    let named = cfg!(windows) && CRITICAL.iter().any(|c| p.name.eq_ignore_ascii_case(c));
    match named || (cfg!(unix) && p.pid == 1) || os::is_critical(p.pid) {
        true => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to terminate critical process {} ({})",
                p.name, p.pid
            ),
        )),
        false => Ok(()),
    }
}

/// Refuses the idle/system pseudo-processes and ourselves.
fn check_killable(pid: u32) -> io::Result<()> {
    match pid {
        0 | 4 => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to terminate system process {pid}"),
        )),
        p if p == std::process::id() => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to terminate Commander itself",
        )),
        _ => Ok(()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SvcAction {
    Start,
    Stop,
}

/// F8 on a service: Running stops it, Stopped starts it; anything else is mid-transition.
fn plan_service(state: u32) -> io::Result<SvcAction> {
    const STOPPED: u32 = 1;
    const RUNNING: u32 = 4;
    match state {
        RUNNING => Ok(SvcAction::Stop),
        STOPPED => Ok(SvcAction::Start),
        _ => Err(unsupported(
            "service is not Running or Stopped (pending / paused / unknown), try again shortly",
        )),
    }
}

/// Words and byte length of a u64-backed buffer holding at least `cap` bytes.
#[cfg_attr(not(windows), allow(dead_code))]
fn buffer_len(cap: usize) -> (usize, usize) {
    let words = cap.div_ceil(8);
    (words, words * 8)
}

/// UTF-16LE text at `buf[start..start + len]` (len in bytes); None if out of range.
#[cfg_attr(not(windows), allow(dead_code))]
fn utf16_at(buf: &[u8], start: usize, len: usize) -> Option<String> {
    let b = buf.get(start..start.checked_add(len)?)?;
    let w: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    Some(String::from_utf16_lossy(&w))
}

fn split(path: &str) -> io::Result<(Folder, Option<&str>)> {
    let (dir, file) = match path.split_once('/') {
        Some((d, f)) => (d, Some(f)),
        None => (path, None),
    };
    let f = Folder::parse(dir).ok_or(io::ErrorKind::NotFound)?;
    match file {
        Some(n) if !valid_name(n) => Err(io::ErrorKind::NotFound.into()),
        _ => Ok((f, file)),
    }
}

fn entry(name: String, is_dir: bool, size: u64) -> Entry {
    Entry {
        name: name.into(),
        is_dir,
        size,
        modified: None,
        exec: false,
        hidden: false,
    }
}

/// `sys://` (None) or a folder mount `sys://<folder>`; paths are relative to it.
struct SysFs(Option<Folder>);

impl SysFs {
    /// Mount-relative path -> path from `sys://`.
    fn full(&self, p: &str) -> String {
        match (self.0, p) {
            (None, p) => p.to_owned(),
            (Some(f), "") => f.name().to_owned(),
            (Some(f), p) => format!("{}/{p}", f.name()),
        }
    }
}

impl PluginFs for SysFs {
    fn list_links(
        &self,
        dir: &str,
        _cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()> {
        let dir = &self.full(dir);
        if dir.is_empty() {
            FOLDERS
                .iter()
                .for_each(|f| sink(entry(f.name().into(), true, 0), false));
            return Ok(());
        }
        match split(dir)? {
            (f, None) => items(f)?
                .into_iter()
                .filter(|(n, _)| valid_name(n))
                .for_each(|(n, s)| sink(entry(n, false, s), false)),
            _ => return Err(io::ErrorKind::NotADirectory.into()),
        }
        Ok(())
    }
    fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
        let path = &self.full(path);
        if path.is_empty() {
            return Ok((entry(String::new(), true, 0), false));
        }
        match split(path)? {
            (_, None) => Ok((entry(String::new(), true, 0), false)),
            (f, Some(n)) => items(f)?
                .into_iter()
                .find(|(i, _)| i == n)
                .map(|(_, s)| (entry(String::new(), false, s), false))
                .ok_or_else(|| io::ErrorKind::NotFound.into()),
        }
    }
    fn reader(
        &self,
        path: &str,
        offset: u64,
        _cancel: &SharedFlag,
    ) -> io::Result<Box<dyn io::Read + Send>> {
        let path = &self.full(path);
        let (f, Some(n)) = split(path)? else {
            return Err(io::ErrorKind::IsADirectory.into());
        };
        let mut c = io::Cursor::new(report(f, n)?.into_bytes());
        c.set_position(offset);
        Ok(Box::new(c))
    }
    fn writer(
        &self,
        _: &str,
        _: bool,
        _: Option<u64>,
        _: &SharedFlag,
    ) -> io::Result<Box<dyn PluginWrite>> {
        Err(unsupported("read-only"))
    }
    fn mkdir(&self, _: &str) -> io::Result<()> {
        Err(unsupported("read-only"))
    }
    fn remove_file(&self, path: &str) -> io::Result<()> {
        let path = &self.full(path);
        match split(path)? {
            (Folder::Processes, Some(n)) => {
                let pid = parse_pid(n).ok_or(io::ErrorKind::NotFound)?;
                check_killable(pid)?;
                let p = find_proc(n)?;
                check_critical(&p)?;
                os::kill(p.pid)
            }
            (Folder::Programs, Some(n)) => os::uninstall(&find_program(n)?),
            (Folder::Services, Some(n)) => {
                let s = os::services()?
                    .into_iter()
                    .find(|s| s.file_name() == n)
                    .ok_or(io::ErrorKind::NotFound)?;
                os::service_control(&s.name, plan_service(s.state)?)
            }
            (_, None) => Err(unsupported("read-only")),
        }
    }
    fn remove_dir(&self, _: &str) -> io::Result<()> {
        Err(unsupported("read-only"))
    }
    fn rename(&self, _: &str, _: &str) -> io::Result<()> {
        Err(unsupported("read-only"))
    }
}

#[cfg(windows)]
mod os {
    use super::{Proc, Program, Service, SvcAction};
    use std::io;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_DEPENDENT_SERVICES_RUNNING,
        ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE,
        UNICODE_STRING,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
        RegGetValueW, RegOpenKeyExW,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW,
        OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W,
        QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
        SC_MANAGER_ENUMERATE_SERVICE, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONTROL_STOP,
        SERVICE_DESCRIPTIONW, SERVICE_QUERY_CONFIG, SERVICE_START, SERVICE_STATE_ALL,
        SERVICE_STATUS, SERVICE_STOP, SERVICE_WIN32, StartServiceW,
    };
    use windows_sys::Win32::System::Threading::{
        IsProcessCritical, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    };

    /// Owned kernel handle, closed on drop.
    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: self.0 is a valid handle we own; closed exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }
    /// Owned service-manager / service handle.
    struct Sc(SC_HANDLE);
    impl Drop for Sc {
        fn drop(&mut self) {
            // SAFETY: self.0 is a valid SC handle we own; closed exactly once.
            unsafe { CloseServiceHandle(self.0) };
        }
    }
    /// Owned registry key.
    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: self.0 is an open key we own; closed exactly once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }
    fn from_wide(buf: &[u16]) -> String {
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..n])
    }
    /// SAFETY (caller): `p` is null or a NUL-terminated UTF-16 string.
    unsafe fn pwstr(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        // SAFETY: caller guarantees NUL termination; we stop at the first NUL.
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        // SAFETY: the `n` u16s before the NUL are readable (just scanned).
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    }

    fn open_proc(pid: u32, access: u32) -> Option<Handle> {
        // SAFETY: plain FFI call; a null return means failure.
        let h = unsafe { OpenProcess(access, 0, pid) };
        (!h.is_null()).then_some(Handle(h))
    }

    pub fn processes() -> io::Result<Vec<Proc>> {
        // SAFETY: plain FFI call; result checked against INVALID_HANDLE_VALUE.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let snap = Handle(snap);
        // SAFETY: PROCESSENTRY32W is plain data; all-zero is valid.
        let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut out = Vec::new();
        // SAFETY: snap is a valid snapshot, pe is sized via dwSize.
        let mut ok = unsafe { Process32FirstW(snap.0, &mut pe) };
        while ok != 0 {
            let mut p = Proc {
                pid: pe.th32ProcessID,
                ppid: pe.th32ParentProcessID,
                name: from_wide(&pe.szExeFile),
                threads: Some(pe.cntThreads),
                ..Proc::default()
            };
            if let Some(h) = open_proc(p.pid, PROCESS_QUERY_LIMITED_INFORMATION) {
                // SAFETY: zeroed POD out-struct, cb is its size.
                let mut mc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
                let cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
                // SAFETY: h is a live process handle; mc is writable for cb bytes.
                if unsafe { K32GetProcessMemoryInfo(h.0, &mut mc, cb) } != 0 {
                    p.mem = mc.WorkingSetSize as u64;
                }
            }
            out.push(p);
            // SAFETY: as for Process32FirstW.
            ok = unsafe { Process32NextW(snap.0, &mut pe) };
        }
        Ok(out)
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            h: HANDLE,
            class: u32,
            info: *mut u8,
            len: u32,
            ret: *mut u32,
        ) -> i32;
    }

    /// ProcessCommandLineInformation (Windows 8.1+, needs only query-limited access).
    /// Any failure (protected / other-session / older Windows) = None.
    fn command_line(h: &Handle) -> Option<String> {
        const CLASS: u32 = 60;
        let mut cap = 1024usize;
        while cap <= 128 * 1024 {
            // u64 storage: the result starts with an 8-aligned UNICODE_STRING.
            let (words, len) = super::buffer_len(cap);
            let mut buf = vec![0u64; words];
            let mut ret = 0u32;
            // SAFETY: buf is writable for `len` bytes; ret is a valid out-param.
            let st = unsafe {
                NtQueryInformationProcess(h.0, CLASS, buf.as_mut_ptr().cast(), len as u32, &mut ret)
            };
            // STATUS_INFO_LENGTH_MISMATCH / BUFFER_OVERFLOW / BUFFER_TOO_SMALL: grow.
            if matches!(st as u32, 0xC000_0004 | 0x8000_0005 | 0xC000_0023) {
                cap = (ret as usize).max(cap * 2);
                continue;
            }
            if st < 0 {
                return None;
            }
            let base = buf.as_ptr() as usize;
            // SAFETY: success: the buffer starts with an initialised UNICODE_STRING.
            let us = unsafe { &*buf.as_ptr().cast::<UNICODE_STRING>() };
            // SAFETY: reading the buffer we own as bytes.
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) };
            // The string lives inside our buffer; its pointer is absolute.
            let start = (us.Buffer as usize).checked_sub(base)?;
            let s = super::utf16_at(bytes, start, us.Length as usize)?;
            return Some(s).filter(|s| !s.is_empty());
        }
        None
    }

    /// Fills the exe path and the command line (None when it cannot be read).
    pub fn proc_detail(mut p: Proc) -> Proc {
        let Some(h) = open_proc(p.pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
            return p;
        };
        p.cmdline = command_line(&h);
        // Grows past MAX_PATH for long paths; 32K u16 is the NT limit.
        let mut cap = 512usize;
        while cap <= 32 * 1024 {
            let mut buf = vec![0u16; cap];
            let mut len = cap as u32;
            // SAFETY: buf is writable for `len` u16s; len is updated to the written count.
            let ok = unsafe {
                QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
            };
            if ok != 0 {
                p.exe = Some(String::from_utf16_lossy(&buf[..len as usize]));
                break;
            }
            if io::Error::last_os_error().raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
                break;
            }
            cap *= 2;
        }
        p
    }

    /// IsProcessCritical; a process we cannot open counts as not critical (kill fails then).
    pub fn is_critical(pid: u32) -> bool {
        let Some(h) = open_proc(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
            return false;
        };
        let mut c = 0;
        // SAFETY: h is a live handle with query rights; c is a valid out-param.
        unsafe { IsProcessCritical(h.0, &mut c) != 0 && c != 0 }
    }

    pub fn kill(pid: u32) -> io::Result<()> {
        let h = open_proc(pid, PROCESS_TERMINATE).ok_or_else(io::Error::last_os_error)?;
        // SAFETY: h is a live handle opened with PROCESS_TERMINATE.
        match unsafe { TerminateProcess(h.0, 1) } {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    }

    fn scm() -> io::Result<Sc> {
        // SAFETY: null machine/database = local active database.
        let h = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
        match h.is_null() {
            true => Err(io::Error::last_os_error()),
            false => Ok(Sc(h)),
        }
    }

    fn state(s: u32) -> &'static str {
        match s {
            1 => "Stopped",
            2 => "Start pending",
            3 => "Stop pending",
            4 => "Running",
            5 => "Continue pending",
            6 => "Pause pending",
            7 => "Paused",
            _ => "Unknown",
        }
    }

    fn start_type(s: u32) -> &'static str {
        match s {
            0 => "Boot",
            1 => "System",
            2 => "Automatic",
            3 => "Manual",
            4 => "Disabled",
            _ => "Unknown",
        }
    }

    pub fn services() -> io::Result<Vec<Service>> {
        let scm = scm()?;
        let mut out = Vec::new();
        let mut resume = 0u32;
        // u64 storage: the API writes pointer-aligned structs.
        let mut buf = vec![0u64; 32 * 1024];
        loop {
            let (mut needed, mut count) = (0u32, 0u32);
            // SAFETY: buf is writable for the byte size passed; out-params are valid.
            let ok = unsafe {
                EnumServicesStatusExW(
                    scm.0,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                    &mut needed,
                    &mut count,
                    &mut resume,
                    null(),
                )
            };
            let err = io::Error::last_os_error();
            let more = ok == 0 && err.raw_os_error() == Some(ERROR_MORE_DATA as i32);
            if ok == 0 && !more {
                return Err(err);
            }
            let rows = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
            for i in 0..count as usize {
                // SAFETY: the API wrote `count` structs at the buffer start; their strings
                // point into the same buffer, still alive.
                let r = unsafe { &*rows.add(i) };
                out.push(Service {
                    // SAFETY: NUL-terminated strings written by the API.
                    name: unsafe { pwstr(r.lpServiceName) },
                    // SAFETY: as above.
                    display: unsafe { pwstr(r.lpDisplayName) },
                    status: state(r.ServiceStatusProcess.dwCurrentState).into(),
                    state: r.ServiceStatusProcess.dwCurrentState,
                    ..Service::default()
                });
            }
            if !more {
                return Ok(out);
            }
            if count == 0 {
                buf.resize((needed as usize).div_ceil(8) + 1, 0);
            }
        }
    }

    /// Starts / stops a service. Access denied (not elevated) = a clear error, no self-elevation.
    pub fn service_control(name: &str, a: SvcAction) -> io::Result<()> {
        // SAFETY: null machine/database = local active database.
        let m = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if m.is_null() {
            return Err(denied(io::Error::last_os_error(), name));
        }
        let m = Sc(m);
        let n = wide(name);
        let access = match a {
            SvcAction::Start => SERVICE_START,
            SvcAction::Stop => SERVICE_STOP,
        };
        // SAFETY: m is live, n NUL-terminated.
        let h = unsafe { OpenServiceW(m.0, n.as_ptr(), access) };
        if h.is_null() {
            return Err(denied(io::Error::last_os_error(), name));
        }
        let h = Sc(h);
        let ok = match a {
            // SAFETY: h is live with SERVICE_START; no arguments.
            SvcAction::Start => unsafe { StartServiceW(h.0, 0, null()) },
            SvcAction::Stop => {
                // SAFETY: SERVICE_STATUS is plain data; all-zero is valid.
                let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
                // SAFETY: h is live with SERVICE_STOP; st is a valid out-param.
                unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut st) }
            }
        };
        match ok {
            0 => Err(denied(io::Error::last_os_error(), name)),
            _ => Ok(()),
        }
    }

    fn denied(e: io::Error, name: &str) -> io::Error {
        match e.raw_os_error().map(|c| c as u32) {
            Some(ERROR_ACCESS_DENIED) => io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("access denied for service {name}: run Commander as administrator"),
            ),
            Some(ERROR_DEPENDENT_SERVICES_RUNNING) => io::Error::other(format!(
                "cannot stop {name}: stop the dependent services first"
            )),
            _ => e,
        }
    }

    /// Size probe + fill for the QueryServiceConfig* pattern.
    fn query(f: impl Fn(*mut u8, u32, &mut u32) -> i32) -> Option<Vec<u64>> {
        let mut needed = 0u32;
        f(null_mut(), 0, &mut needed);
        let mut buf = vec![0u64; (needed as usize).div_ceil(8) + 1];
        (f(buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut needed) != 0).then_some(buf)
    }

    pub fn service_detail(mut s: Service) -> Service {
        let Ok(scm) = scm() else { return s };
        let name = wide(&s.name);
        // SAFETY: scm is live, name NUL-terminated.
        let h = unsafe { OpenServiceW(scm.0, name.as_ptr(), SERVICE_QUERY_CONFIG) };
        if h.is_null() {
            return s;
        }
        let h = Sc(h);
        // SAFETY: h is live; buffer pointer/size come from `query`.
        if let Some(b) = query(|p, n, need| unsafe { QueryServiceConfigW(h.0, p.cast(), n, need) })
        {
            // SAFETY: the call succeeded: the buffer starts with a QUERY_SERVICE_CONFIGW.
            let c = unsafe { &*b.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
            s.start_type = start_type(c.dwStartType).into();
            // SAFETY: NUL-terminated string inside `b`.
            s.binary = unsafe { pwstr(c.lpBinaryPathName) };
        }
        // SAFETY: as above.
        if let Some(b) = query(|p, n, need| unsafe {
            QueryServiceConfig2W(h.0, SERVICE_CONFIG_DESCRIPTION, p, n, need)
        }) {
            // SAFETY: success: the buffer starts with a SERVICE_DESCRIPTIONW.
            let d = unsafe { &*b.as_ptr().cast::<SERVICE_DESCRIPTIONW>() };
            // SAFETY: null or NUL-terminated string inside `b`.
            s.description = unsafe { pwstr(d.lpDescription) };
        }
        s
    }

    const UNINSTALL: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";

    fn reg_str(k: &Key, sub: &[u16], value: &str) -> String {
        let v = wide(value);
        let mut buf = vec![0u16; 512];
        // Too small: retried with the returned size (a few times, the value may grow).
        for _ in 0..4 {
            let mut cb = (buf.len() * 2) as u32;
            // SAFETY: k is open, strings NUL-terminated, buf writable for cb bytes.
            let r = unsafe {
                RegGetValueW(
                    k.0,
                    sub.as_ptr(),
                    v.as_ptr(),
                    RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                    null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut cb,
                )
            };
            match r {
                ERROR_SUCCESS => return from_wide(&buf[..(cb as usize / 2).min(buf.len())]),
                ERROR_MORE_DATA => buf.resize((cb as usize).div_ceil(2) + 1, 0),
                _ => break,
            }
        }
        String::new()
    }

    fn reg_dword(k: &Key, sub: &[u16], value: &str) -> u32 {
        let v = wide(value);
        let mut d = 0u32;
        let mut cb = 4u32;
        // SAFETY: k is open, strings NUL-terminated, d writable for 4 bytes.
        let r = unsafe {
            RegGetValueW(
                k.0,
                sub.as_ptr(),
                v.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&raw mut d).cast(),
                &mut cb,
            )
        };
        if r == ERROR_SUCCESS { d } else { 0 }
    }

    pub fn programs() -> io::Result<Vec<Program>> {
        let path = wide(UNINSTALL);
        let mut out = Vec::new();
        for (root, view) in [
            (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
            (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
            (HKEY_CURRENT_USER, KEY_WOW64_64KEY),
            (HKEY_CURRENT_USER, KEY_WOW64_32KEY),
        ] {
            let mut h: HKEY = null_mut();
            // SAFETY: predefined root key, NUL-terminated path, h is an out-param.
            if unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, KEY_READ | view, &mut h) }
                != ERROR_SUCCESS
            {
                continue;
            }
            let k = Key(h);
            for i in 0.. {
                let mut name = [0u16; 256];
                let mut len = name.len() as u32;
                // SAFETY: k is open; name writable for len u16s.
                let r = unsafe {
                    RegEnumKeyExW(
                        k.0,
                        i,
                        name.as_mut_ptr(),
                        &mut len,
                        null(),
                        null_mut(),
                        null_mut(),
                        null_mut(),
                    )
                };
                if r != ERROR_SUCCESS {
                    break;
                }
                let sub = &name[..=len as usize]; // incl. NUL
                let display = reg_str(&k, sub, "DisplayName");
                let uninstall = reg_str(&k, sub, "UninstallString");
                if display.trim().is_empty()
                    || uninstall.is_empty()
                    || reg_dword(&k, sub, "SystemComponent") == 1
                {
                    continue;
                }
                let p = Program {
                    key: from_wide(sub),
                    display,
                    version: reg_str(&k, sub, "DisplayVersion"),
                    publisher: reg_str(&k, sub, "Publisher"),
                    location: reg_str(&k, sub, "InstallLocation"),
                    uninstall,
                    size_kb: reg_dword(&k, sub, "EstimatedSize"),
                    bundle_id: String::new(),
                };
                // HKCU is not redirected: both views return the same keys.
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        Ok(out)
    }

    /// Runs the UninstallString detached (`cmd /s /c "<cmd>"`, our side has no console).
    pub fn uninstall(p: &Program) -> io::Result<()> {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("cmd.exe")
            .raw_arg(format!("/s /c \"{}\"", p.uninstall))
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(drop)
    }
}

#[cfg(unix)]
mod os {
    use super::Proc;
    #[cfg(target_os = "macos")]
    pub use super::mac::os::{programs, service_control, service_detail, services, uninstall};
    #[cfg(not(target_os = "macos"))]
    use super::{Program, Service};
    use std::io;
    use std::process::{Command, Stdio};

    fn ps(args: &[&str]) -> io::Result<String> {
        let out = Command::new("ps")
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// One `ps -o pid=,ppid=,rss=,comm=` line.
    pub(super) fn parse_ps_line(l: &str) -> Option<Proc> {
        let mut it = l.split_whitespace();
        let pid = it.next()?.parse().ok()?;
        let ppid = it.next()?.parse().ok()?;
        let rss: u64 = it.next()?.parse().ok()?;
        let comm = it.collect::<Vec<_>>().join(" ");
        let name = comm.rsplit('/').next().unwrap_or(&comm).to_owned();
        Some(Proc {
            pid,
            ppid,
            name,
            mem: rss * 1024,
            ..Proc::default()
        })
    }

    pub fn processes() -> io::Result<Vec<Proc>> {
        Ok(ps(&["-A", "-o", "pid=,ppid=,rss=,comm="])?
            .lines()
            .filter_map(parse_ps_line)
            .collect())
    }

    pub fn proc_detail(mut p: Proc) -> Proc {
        let pid = p.pid.to_string();
        p.cmdline = ps(&["-p", &pid, "-o", "args="])
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        p.exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|e| e.to_string_lossy().into_owned());
        // No /proc on macOS: its `comm` is the full executable path.
        #[cfg(target_os = "macos")]
        {
            p.exe = ps(&["-p", &pid, "-o", "comm="])
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| s.starts_with('/'));
        }
        p
    }

    pub fn is_critical(pid: u32) -> bool {
        pid == 1
    }

    pub fn kill(pid: u32) -> io::Result<()> {
        let pid = i32::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: plain syscall wrapper; pid > 0 (0/own pid refused by the caller).
        match unsafe { libc::kill(pid, libc::SIGTERM) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn services() -> io::Result<Vec<Service>> {
        Err(super::unsupported("no services folder on this OS"))
    }
    #[cfg(not(target_os = "macos"))]
    pub fn service_detail(s: Service) -> Service {
        s
    }
    #[cfg(not(target_os = "macos"))]
    pub fn service_control(_: &str, _: super::SvcAction) -> io::Result<()> {
        Err(super::unsupported("no services folder on this OS"))
    }
    #[cfg(not(target_os = "macos"))]
    pub fn programs() -> io::Result<Vec<Program>> {
        Err(super::unsupported("no programs folder on this OS"))
    }
    #[cfg(not(target_os = "macos"))]
    pub fn uninstall(_: &Program) -> io::Result<()> {
        Err(super::unsupported("no programs folder on this OS"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn names_are_clean_and_parse_back() {
        assert_eq!(clean(" a/b\\c:d\0e\tf "), "a_b_c_d_e_f");
        assert_eq!(clean(""), "_");
        let p = Proc {
            pid: 42,
            name: "my (odd) app.exe".into(),
            ..Proc::default()
        };
        assert_eq!(p.file_name(), "my (odd) app (42).exe");
        assert_eq!(parse_pid(&p.file_name()), Some(42));
        assert_eq!(parse_pid("nopid"), None);
        assert_eq!(parse_pid("kthreadd (2)"), Some(2));
        assert_eq!(parse_pid("a.b (7).exe"), Some(7));
        let s = Service {
            name: "svc".into(),
            display: "A/B".into(),
            ..Service::default()
        };
        assert_eq!(s.file_name(), "A_B [svc]");
        let mut g = Program {
            display: "Tool".into(),
            version: "1.2".into(),
            ..Program::default()
        };
        assert_eq!(g.file_name(), "Tool 1.2");
        g.version.clear();
        assert_eq!(g.file_name(), "Tool");
        for n in [p.file_name(), s.file_name(), g.file_name()] {
            assert!(valid_name(&n));
        }
    }

    #[test]
    fn service_plan_and_utf16() {
        assert_eq!(plan_service(4).unwrap(), SvcAction::Stop);
        assert_eq!(plan_service(1).unwrap(), SvcAction::Start);
        for st in [0, 2, 3, 7] {
            assert_eq!(
                plan_service(st).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
        }
        assert_eq!(buffer_len(1024), (128, 1024));
        assert_eq!(buffer_len(1025), (129, 1032));
        assert_eq!(buffer_len(0), (0, 0));
        let b: Vec<u8> = "ab c".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert_eq!(utf16_at(&b, 2, 4).as_deref(), Some("b "));
        assert_eq!(utf16_at(&b, 0, 99), None);
        assert_eq!(utf16_at(&b, usize::MAX, 2), None);
    }

    #[test]
    fn reports_render() {
        let p = Proc {
            pid: 7,
            ppid: 1,
            name: "x".into(),
            mem: 4096,
            threads: Some(3),
            ..Proc::default()
        };
        let r = p.report();
        assert!(r.contains("PID:      7") && r.contains("Parent:   1"));
        assert!(r.contains("4096 bytes") && r.contains("Threads:  3"));
        assert!(r.contains("(unavailable)"));
        let s = Service {
            status: "Running".into(),
            ..Service::default()
        }
        .report();
        assert!(s.contains("Status:       Running"));
        let g = Program {
            size_kb: 10,
            uninstall: "u.exe".into(),
            ..Program::default()
        }
        .report();
        assert!(g.contains("10 KB") && g.contains("u.exe") && !g.contains("Bundle ID"));
    }

    #[test]
    fn refuses_bad_urls_and_pids() {
        assert!(SystemPlugin::open("wsl://").is_err());
        assert!(SystemPlugin::open("sys://x").is_err());
        assert_eq!(
            SysFs(Some(Folder::Processes)).full("a (1)"),
            "processes/a (1)"
        );
        assert!(SystemPlugin::open("sys://processes").is_ok());
        for pid in [0, 4, std::process::id()] {
            assert_eq!(
                check_killable(pid).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        let fs = SysFs(None);
        assert!(fs.stat("nope").is_err());
        assert_eq!(
            fs.mkdir("processes/x").unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
        let me = format!("x ({})", std::process::id());
        assert!(fs.remove_file(&format!("processes/{me}")).is_err());
    }

    #[test]
    fn critical_processes_refused() {
        let p = |pid, name: &str| Proc {
            pid,
            name: name.into(),
            ..Proc::default()
        };
        if cfg!(windows) {
            assert!(check_critical(&p(999_999, "LSASS.EXE")).is_err());
            assert!(check_critical(&p(999_999, "notepad.exe")).is_ok());
        } else {
            assert!(check_critical(&p(1, "init")).is_err());
        }
    }

    #[test]
    fn program_names_disambiguate() {
        let g = |key: &str, d: &str| Program {
            key: key.into(),
            display: d.into(),
            version: "1".into(),
            ..Program::default()
        };
        let v = [
            g("A", "Tool"),
            g("B", "Tool"),
            g("C", "Other"),
            g("A", "Tool"),
        ];
        assert_eq!(
            program_names(&v),
            ["Tool 1 [A]", "Tool 1 [B]", "Other 1", "Tool 1 [A] #2"]
        );
    }

    /// Hosts that ignore `remove_is_action` (v0.0.36: host struct ends before `flags`, or the
    /// bit unset) get NULL: this plugin never loads there.
    #[test]
    fn entry_refuses_hosts_without_remove_is_action() {
        use commander_plugin_abi as abi;
        let host = |size: usize, flags| abi::Host {
            size: size as u32,
            abi: abi::CMDR_ABI,
            ctx: std::ptr::null_mut(),
            log: None,
            flags,
            ..Default::default()
        };
        let full = size_of::<abi::Host>();
        let old = std::mem::offset_of!(abi::Host, flags);
        // SAFETY: a live host struct (its size says how much is readable) or NULL.
        let entry = |h: &abi::Host| unsafe { cmdr_plugin_entry(abi::CMDR_ABI, h) }.is_null();
        assert!(
            entry(&host(old, abi::HOST_REMOVE_IS_ACTION)),
            "v0.0.36 host"
        );
        assert!(entry(&host(full, 0)), "bit unset");
        // SAFETY: NULL host is allowed.
        assert!(unsafe { cmdr_plugin_entry(abi::CMDR_ABI, std::ptr::null()) }.is_null());
        assert!(
            !entry(&host(full, abi::HOST_REMOVE_IS_ACTION)),
            "v0.0.37 host"
        );
    }

    #[test]
    fn manifest_matches_ids() {
        let has = |l: String| {
            include_str!("../plugin.toml")
                .lines()
                .any(|x| x.trim_end() == l)
        };
        assert!(has(format!("id = \"{ID}\"")));
        assert!(has(format!("scheme = \"{SCHEME}\"")));
        assert!(has(format!("root = \"{SCHEME}://\"")));
    }

    #[cfg(unix)]
    #[test]
    fn parses_ps() {
        let p = os::parse_ps_line("  12   1  2048 /usr/bin/my prog").unwrap();
        assert_eq!((p.pid, p.ppid, p.mem), (12, 1, 2048 * 1024));
        assert_eq!(p.name, "my prog");
        assert!(os::parse_ps_line("garbage").is_none());
    }

    fn list(dir: &str) -> Vec<Entry> {
        let mut v = Vec::new();
        SysFs(None)
            .list(dir, &AtomicBool::new(false), &mut |e| v.push(e))
            .unwrap();
        v
    }

    #[test]
    fn live_processes_contain_self() {
        let root: Vec<_> = list("").iter().map(|e| e.name_str().into_owned()).collect();
        assert!(root.contains(&"processes".to_owned()));
        let procs = list("processes");
        let mine = procs
            .iter()
            .find(|e| parse_pid(&e.name_str()) == Some(std::process::id()))
            .expect("own pid listed");
        let path = format!("processes/{}", mine.name_str());
        let mut s = String::new();
        SysFs(None)
            .reader(&path, 0, &(Arc::new(AtomicBool::new(false)) as SharedFlag))
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert!(s.contains(&format!("PID:      {}", std::process::id())));
        #[cfg(windows)]
        assert!(!s.contains("Command:  (unavailable)"), "{s}");
        assert_eq!(
            SysFs(None).remove_file(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[cfg(windows)]
    #[test]
    fn live_services_and_programs() {
        let svcs = list("services");
        assert!(!svcs.is_empty());
        let first = format!("services/{}", svcs[0].name_str());
        let mut s = String::new();
        SysFs(None)
            .reader(&first, 0, &(Arc::new(AtomicBool::new(false)) as SharedFlag))
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert!(s.contains("Start type:"));
        // F8 on a service really stops / starts it: never exercised live.
        assert!(!list("programs").is_empty());
    }

    /// The system domain is readable without root; /System/Applications always has apps.
    #[cfg(target_os = "macos")]
    #[test]
    fn live_launchd_and_apps() {
        assert!(!list("services").is_empty());
        let report = |name: &str| {
            let mut s = String::new();
            SysFs(None)
                .reader(
                    &format!("programs/{name}"),
                    0,
                    &(Arc::new(AtomicBool::new(false)) as SharedFlag),
                )
                .unwrap()
                .read_to_string(&mut s)
                .unwrap();
            s
        };
        // Only the system Mail.app (never a user app like Mailspring): F8 must be refused there.
        let (mail, s) = list("programs")
            .into_iter()
            .map(|e| e.name_str().into_owned())
            // Cheap prefilter (each report relists every app); the Location check decides.
            .filter(|n| n.starts_with("Mail"))
            .map(|n| {
                let r = report(&n);
                (n, r)
            })
            .find(|(_, r)| r.contains("Location:     /System/Applications/Mail.app\n"))
            .expect("/System/Applications/Mail.app listed");
        assert!(s.contains("Bundle ID:    com.apple.mail"), "{s}");
        assert_eq!(
            SysFs(None)
                .remove_file(&format!("programs/{mail}"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn live_terminate_child() {
        let mut cmd = if cfg!(windows) {
            let mut c = std::process::Command::new("cmd");
            c.args(["/c", "ping", "-n", "30", "127.0.0.1"]);
            c
        } else {
            let mut c = std::process::Command::new("sleep");
            c.arg("30");
            c
        };
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let e = list("processes")
            .into_iter()
            .find(|e| parse_pid(&e.name_str()) == Some(child.id()))
            .expect("child listed");
        SysFs(None)
            .remove_file(&format!("processes/{}", e.name_str()))
            .unwrap();
        let st = child.wait().unwrap();
        assert!(!st.success());
    }
}

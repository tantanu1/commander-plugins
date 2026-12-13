//! Windows Registry vfs plugin (id `registry`, scheme `reg`; Windows only; manifest
//! `remove_is_action`). `reg://` lists the hives,
//! `reg://HKEY_CURRENT_USER/Software/X` is key `HKCU\Software\X`. Keys are dirs, values are
//! files whose content is the value as text ([`render`] / [`parse`]).
//!
//! Names: the default value is `(Default)`. A listed name percent-encodes `%`, the chars a
//! file name can't hold (`/ \ : * ? " < > |`, controls) and a literal `(Default)` / `.` / `..`
//! ([`encode_name`]); [`decode_name`] maps it back (a stray `%` stays literal).
#[cfg_attr(not(windows), allow(unused_imports))]
use commander_plugin_abi::iofs::{
    Entry, Flag, Mount, PluginFs, PluginWrite, SharedFlag, cancelled,
};
use std::io;

pub const ID: &str = "registry";
pub const SCHEME: &str = "reg";

// remove_file can delete a key tree on hosts that ignore `remove_is_action` (<= 0.0.36): refuse them.
commander_plugin_abi::export_iofs!(
    RegistryPlugin,
    commander_plugin_abi::iofs::Caps::ALL,
    requires = commander_plugin_abi::HOST_REMOVE_IS_ACTION
);

/// Value types (winnt.h), here so the text format builds and tests on every OS.
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;
const REG_QWORD: u32 = 11;

const DEFAULT: &str = "(Default)";

/// First line of every value file: `#reg:<type>`, so reg -> reg copies and restores keep the type.
const HEADER: &str = "#reg:";

const TYPE_NAMES: [&str; 12] = [
    "REG_NONE",
    "REG_SZ",
    "REG_EXPAND_SZ",
    "REG_BINARY",
    "REG_DWORD",
    "REG_DWORD_BIG_ENDIAN",
    "REG_LINK",
    "REG_MULTI_SZ",
    "REG_RESOURCE_LIST",
    "REG_FULL_RESOURCE_DESCRIPTOR",
    "REG_RESOURCE_REQUIREMENTS_LIST",
    "REG_QWORD",
];

fn type_name(ty: u32) -> String {
    TYPE_NAMES
        .get(ty as usize)
        .map_or_else(|| format!("0x{ty:x}"), |n| (*n).to_owned())
}

fn type_of(name: &str) -> Option<u32> {
    match name.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => TYPE_NAMES.iter().position(|n| *n == name).map(|i| i as u32),
    }
}

/// A value file: `#reg:<type>` line + [`render`] of the data.
pub fn render_file(ty: u32, data: &[u8]) -> String {
    format!("{HEADER}{}\n{}", type_name(ty), render(ty, data))
}

/// A value file back to (type, data): a `#reg:<type>` first line sets the type (stripped),
/// else `fallback` (the existing value's type; REG_SZ for a new one).
pub fn parse_file(fallback: u32, text: &[u8]) -> io::Result<(u32, Vec<u8>)> {
    let Some(rest) = text.strip_prefix(HEADER.as_bytes()) else {
        return Ok((fallback, parse(fallback, text)?));
    };
    let (line, body) = match rest.iter().position(|&b| b == b'\n') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (rest, &[][..]),
    };
    let line = std::str::from_utf8(line)
        .unwrap_or("")
        .trim_end_matches('\r');
    let ty = type_of(line).ok_or_else(|| invalid_data(format!("unknown type {line:?}")))?;
    Ok((ty, parse(ty, body)?))
}

pub struct RegistryPlugin;

impl Mount for RegistryPlugin {
    const NAME: &'static str = "reg";
    fn open(config: &str) -> io::Result<Box<dyn PluginFs>> {
        let hive = config
            .strip_prefix("reg://")
            .ok_or_else(|| invalid_input("not a reg:// url"))?;
        #[cfg(windows)]
        return win::open(hive);
        #[cfg(not(windows))]
        {
            let _ = hive;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the registry is Windows only",
            ))
        }
    }
}

fn invalid_input(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_owned())
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn needs_escape(c: char) -> bool {
    c == '%' || c.is_control() || "/\\:*?\"<>|".contains(c)
}

/// Registry name -> listed file name (see module doc). Always a valid name (`glue::valid_name`).
pub fn encode_name(name: &str) -> String {
    match name {
        "" => return DEFAULT.into(),
        DEFAULT => return "%28Default)".into(),
        "." => return "%2E".into(),
        ".." => return "%2E%2E".into(),
        _ => {}
    }
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match needs_escape(c) {
            // Escaped chars are all ASCII (controls above U+007F are not escaped: allowed).
            true if c.is_ascii() => out += &format!("%{:02X}", c as u32),
            _ => out.push(c),
        }
    }
    out
}

/// Listed file name -> registry name; inverse of [`encode_name`].
pub fn decode_name(name: &str) -> String {
    if name == DEFAULT {
        return String::new();
    }
    let b = name.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok());
        match (b[i], hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(v)) if v.is_ascii() => {
                out.push(v);
                i += 3;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    // Only ASCII bytes replaced ASCII escapes: still valid UTF-8.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn utf16(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect()
}

fn to_utf16_bytes(s: &str) -> impl Iterator<Item = u8> + '_ {
    s.encode_utf16().flat_map(u16::to_le_bytes)
}

fn hex_dump(data: &[u8]) -> String {
    data.chunks(16)
        .map(|l| {
            l.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Value data of type `ty` as text: strings as is, MULTI_SZ one per line, DWORD/QWORD as
/// `42 (0x2a)`, anything else (or a malformed number) as hex dump lines.
pub fn render(ty: u32, data: &[u8]) -> String {
    match ty {
        REG_SZ | REG_EXPAND_SZ => {
            let w = utf16(data);
            let end = w.iter().position(|&c| c == 0).unwrap_or(w.len());
            String::from_utf16_lossy(&w[..end])
        }
        REG_MULTI_SZ => utf16(data)
            .split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect::<Vec<_>>()
            .join("\n"),
        REG_DWORD if data.len() == 4 => {
            let v = u32::from_le_bytes(data.try_into().unwrap_or_default());
            format!("{v} (0x{v:x})")
        }
        REG_QWORD if data.len() == 8 => {
            let v = u64::from_le_bytes(data.try_into().unwrap_or_default());
            format!("{v} (0x{v:x})")
        }
        _ => hex_dump(data),
    }
}

/// `42`, `0x2a` or the rendered `42 (0x2a)` (both halves must agree).
fn parse_num(text: &str) -> Option<u64> {
    let one = |t: &str| match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => t.parse().ok(),
    };
    let mut toks = text.split_whitespace();
    let v = one(toks.next()?)?;
    match (toks.next(), toks.next()) {
        (None, _) => Some(v),
        (Some(p), None) => (one(p.strip_prefix('(')?.strip_suffix(')')?)? == v).then_some(v),
        _ => None,
    }
}

/// Text (as [`render`] writes it) -> value data of type `ty`. One trailing newline is
/// ignored (editors add one). Bad text: `InvalidData`.
pub fn parse(ty: u32, text: &[u8]) -> io::Result<Vec<u8>> {
    let text = std::str::from_utf8(text).map_err(|_| invalid_data("value text is not UTF-8"))?;
    let text = text
        .strip_suffix('\n')
        .map(|t| t.strip_suffix('\r').unwrap_or(t))
        .unwrap_or(text);
    let num = || parse_num(text).ok_or_else(|| invalid_data(format!("not a number: {text:?}")));
    Ok(match ty {
        REG_SZ | REG_EXPAND_SZ => {
            if text.contains('\0') {
                return Err(invalid_data("a string value can't hold NUL"));
            }
            to_utf16_bytes(text).chain([0, 0]).collect()
        }
        REG_MULTI_SZ => {
            let lines: Vec<&str> = match text {
                "" => Vec::new(),
                t => t.lines().collect(),
            };
            if lines.iter().any(|l| l.is_empty() || l.contains('\0')) {
                return Err(invalid_data("a multi-string can't hold empty lines or NUL"));
            }
            let mut out: Vec<u8> = lines
                .iter()
                .flat_map(|l| to_utf16_bytes(l).chain([0, 0]))
                .collect();
            out.extend([0, 0]);
            out
        }
        REG_DWORD => u32::try_from(num()?)
            .map_err(|_| invalid_data("DWORD out of range"))?
            .to_le_bytes()
            .to_vec(),
        REG_QWORD => num()?.to_le_bytes().to_vec(),
        _ => text
            .split_whitespace()
            .map(|t| match t.len() {
                2 => u8::from_str_radix(t, 16).ok(),
                _ => None,
            })
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| invalid_data("binary values are hex bytes like `0a ff`"))?,
    })
}

/// Mount-relative path -> decoded registry names (a key name can't hold `\`).
#[cfg_attr(not(windows), allow(dead_code))]
fn segments(path: &str) -> io::Result<Vec<String>> {
    let segs: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(decode_name)
        .collect();
    match segs.split_last() {
        Some((_, keys)) if keys.iter().any(|k| k.is_empty() || k.contains('\\')) => {
            Err(invalid_input("bad key name"))
        }
        _ => Ok(segs),
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use windows_sys::Win32::Foundation::{
        ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME, WIN32_ERROR,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        HKEY_USERS, KEY_CREATE_SUB_KEY, KEY_READ, KEY_SET_VALUE, KEY_WRITE,
        REG_OPENED_EXISTING_KEY, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, RegCloseKey,
        RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW,
        RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW, RegRenameKey, RegSetValueExW,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Hive {
        CurrentUser,
        LocalMachine,
        ClassesRoot,
        Users,
        CurrentConfig,
    }

    const HIVES: [(&str, Hive); 5] = [
        ("HKEY_CURRENT_USER", Hive::CurrentUser),
        ("HKEY_LOCAL_MACHINE", Hive::LocalMachine),
        ("HKEY_CLASSES_ROOT", Hive::ClassesRoot),
        ("HKEY_USERS", Hive::Users),
        ("HKEY_CURRENT_CONFIG", Hive::CurrentConfig),
    ];

    impl Hive {
        /// Predefined handle: never closed (kept as an enum so the mount is Send + Sync).
        fn hkey(self) -> HKEY {
            match self {
                Hive::CurrentUser => HKEY_CURRENT_USER,
                Hive::LocalMachine => HKEY_LOCAL_MACHINE,
                Hive::ClassesRoot => HKEY_CLASSES_ROOT,
                Hive::Users => HKEY_USERS,
                Hive::CurrentConfig => HKEY_CURRENT_CONFIG,
            }
        }
    }

    pub(super) fn open(hive: &str) -> io::Result<Box<dyn PluginFs>> {
        if hive.is_empty() {
            return Ok(Box::new(Hives));
        }
        HIVES
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(hive))
            .map(|&(_, h)| Box::new(HiveFs(h)) as Box<dyn PluginFs>)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no hive {hive:?}")))
    }

    /// Win32 status -> io::Error (ERROR_ACCESS_DENIED = PermissionDenied, ERROR_FILE_NOT_FOUND
    /// = NotFound via std's mapping).
    fn check(st: WIN32_ERROR) -> io::Result<()> {
        match st {
            ERROR_SUCCESS => Ok(()),
            e => Err(io::Error::from_raw_os_error(e as i32)),
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn time(ft: FILETIME) -> Option<SystemTime> {
        let t = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
        // 100 ns ticks since 1601-01-01.
        let unix = t.checked_sub(116_444_736_000_000_000)?;
        Some(UNIX_EPOCH + Duration::from_nanos(unix.checked_mul(100)?))
    }

    /// An open key, closed on drop.
    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: self.0 came from a successful RegOpenKeyExW/RegCreateKeyExW, is owned by
            // this guard and closed exactly once here.
            unsafe { RegCloseKey(self.0) };
        }
    }

    struct Info {
        subkeys: u32,
        values: u32,
        max_name: u32,
        max_data: u32,
        modified: Option<SystemTime>,
    }

    impl Key {
        fn open(hive: Hive, path: &[String], sam: REG_SAM_FLAGS) -> io::Result<Self> {
            let p = wide(&path.join("\\"));
            let mut h: HKEY = std::ptr::null_mut();
            // SAFETY: p is NUL-terminated and outlives the call; h is a valid out pointer.
            check(unsafe { RegOpenKeyExW(hive.hkey(), p.as_ptr(), 0, sam, &mut h) })?;
            Ok(Key(h))
        }

        fn info(&self) -> io::Result<Info> {
            let (mut subkeys, mut values, mut max_name, mut max_data) = (0, 0, 0, 0);
            let mut ft = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let null = std::ptr::null_mut();
            // SAFETY: self.0 is an open key; every out pointer is valid or NULL (allowed).
            check(unsafe {
                RegQueryInfoKeyW(
                    self.0,
                    null,
                    null.cast(),
                    std::ptr::null(),
                    &mut subkeys,
                    null.cast(),
                    null.cast(),
                    &mut values,
                    &mut max_name,
                    &mut max_data,
                    null.cast(),
                    &mut ft,
                )
            })?;
            Ok(Info {
                subkeys,
                values,
                max_name,
                max_data,
                modified: time(ft),
            })
        }

        /// (type, data) of value `name`; grows the buffer while the value grows.
        fn value(&self, name: &str) -> io::Result<(u32, Vec<u8>)> {
            let n = wide(name);
            let mut buf = Vec::new();
            loop {
                let mut ty = 0;
                let mut len = buf.len() as u32;
                let data = match buf.is_empty() {
                    true => std::ptr::null_mut(),
                    false => buf.as_mut_ptr(),
                };
                // SAFETY: n is NUL-terminated; data is NULL (size query) or buf with len bytes.
                let st = unsafe {
                    RegQueryValueExW(
                        self.0,
                        n.as_ptr(),
                        std::ptr::null(),
                        &mut ty,
                        data,
                        &mut len,
                    )
                };
                match st {
                    ERROR_SUCCESS if !buf.is_empty() || len == 0 => {
                        buf.truncate(len as usize);
                        return Ok((ty, buf));
                    }
                    ERROR_SUCCESS | ERROR_MORE_DATA => buf.resize(len.max(1) as usize, 0),
                    e => return Err(io::Error::from_raw_os_error(e as i32)),
                }
            }
        }

        fn set(&self, name: &str, ty: u32, data: &[u8]) -> io::Result<()> {
            let n = wide(name);
            let len = u32::try_from(data.len()).map_err(|_| invalid_data("value too large"))?;
            // SAFETY: n is NUL-terminated; data points to len readable bytes.
            check(unsafe { RegSetValueExW(self.0, n.as_ptr(), 0, ty, data.as_ptr(), len) })
        }

        fn delete_value(&self, name: &str) -> io::Result<()> {
            let n = wide(name);
            // SAFETY: n is NUL-terminated.
            check(unsafe { RegDeleteValueW(self.0, n.as_ptr()) })
        }
    }

    fn dir_entry(name: String, modified: Option<SystemTime>) -> Entry {
        Entry {
            name: name.into(),
            is_dir: true,
            size: 0,
            modified,
            exec: false,
            hidden: false,
        }
    }

    fn file_entry(name: String, ty: u32, data: &[u8], modified: Option<SystemTime>) -> Entry {
        Entry {
            name: name.into(),
            is_dir: false,
            size: render_file(ty, data).len() as u64,
            modified,
            exec: false,
            hidden: false,
        }
    }

    fn ro() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "the hive list is read-only")
    }

    /// `reg://`: one dir per hive.
    struct Hives;

    impl PluginFs for Hives {
        fn list_links(
            &self,
            dir: &str,
            _: &dyn Flag,
            sink: &mut dyn FnMut(Entry, bool),
        ) -> io::Result<()> {
            if !dir.is_empty() {
                return Err(io::ErrorKind::NotFound.into());
            }
            HIVES
                .iter()
                .for_each(|(n, _)| sink(dir_entry((*n).into(), None), false));
            Ok(())
        }
        fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
            match path.is_empty() || HIVES.iter().any(|(n, _)| n.eq_ignore_ascii_case(path)) {
                true => Ok((dir_entry(String::new(), None), false)),
                false => Err(io::ErrorKind::NotFound.into()),
            }
        }
        fn reader(&self, _: &str, _: u64, _: &SharedFlag) -> io::Result<Box<dyn io::Read + Send>> {
            Err(io::ErrorKind::IsADirectory.into())
        }
        fn writer(
            &self,
            _: &str,
            _: bool,
            _: Option<u64>,
            _: &SharedFlag,
        ) -> io::Result<Box<dyn PluginWrite>> {
            Err(ro())
        }
        fn mkdir(&self, _: &str) -> io::Result<()> {
            Err(ro())
        }
        fn remove_file(&self, _: &str) -> io::Result<()> {
            Err(ro())
        }
        fn remove_dir(&self, _: &str) -> io::Result<()> {
            Err(ro())
        }
        fn rename(&self, _: &str, _: &str) -> io::Result<()> {
            Err(ro())
        }
    }

    /// `reg://<hive>`.
    struct HiveFs(Hive);

    /// (parent key, last name) of a non-root path.
    fn split_last(path: &str) -> io::Result<(Vec<String>, String)> {
        let mut segs = segments(path)?;
        let last = segs.pop().ok_or_else(|| invalid_input("the hive root"))?;
        Ok((segs, last))
    }

    impl HiveFs {
        fn key(&self, path: &[String], sam: REG_SAM_FLAGS) -> io::Result<Key> {
            Key::open(self.0, path, sam)
        }

        /// Value at `path` ((parent key, name) or NotFound).
        fn value(&self, path: &str) -> io::Result<(u32, Vec<u8>, Key)> {
            let (parent, name) = split_last(path)?;
            let k = self.key(&parent, KEY_READ)?;
            let (ty, data) = k.value(&name)?;
            Ok((ty, data, k))
        }

        fn is_key(&self, segs: &[String]) -> bool {
            !segs.last().is_some_and(String::is_empty) && self.key(segs, KEY_READ).is_ok()
        }
    }

    /// Buffers the text; `finish` parses it by the value's type and sets it at once.
    struct ValueWriter {
        buf: Vec<u8>,
        hive: Hive,
        parent: Vec<String>,
        name: String,
        overwrite: bool,
        cancel: SharedFlag,
    }

    impl io::Write for ValueWriter {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            self.buf.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl PluginWrite for ValueWriter {
        fn finish(self: Box<Self>) -> io::Result<()> {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            let k = Key::open(self.hive, &self.parent, KEY_READ | KEY_SET_VALUE)?;
            let fallback = match k.value(&self.name) {
                Ok(_) if !self.overwrite => return Err(io::ErrorKind::AlreadyExists.into()),
                Ok((ty, _)) => ty,
                Err(e) if e.kind() == io::ErrorKind::NotFound => REG_SZ,
                Err(e) => return Err(e),
            };
            let (ty, data) = parse_file(fallback, &self.buf)?;
            k.set(&self.name, ty, &data)
        }
    }

    impl PluginFs for HiveFs {
        fn list_links(
            &self,
            dir: &str,
            cancel: &dyn Flag,
            sink: &mut dyn FnMut(Entry, bool),
        ) -> io::Result<()> {
            let k = self.key(&segments(dir)?, KEY_READ)?;
            let info = k.info()?;
            // Subkeys: names up to 255 chars.
            let mut name = vec![0u16; 256];
            for i in 0.. {
                if cancel.load(Ordering::Relaxed) {
                    return Err(cancelled());
                }
                let mut len = name.len() as u32;
                let mut ft = FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                };
                let null = std::ptr::null_mut();
                // SAFETY: k is open; name has len u16s; class pointers NULL (allowed).
                let st = unsafe {
                    RegEnumKeyExW(
                        k.0,
                        i,
                        name.as_mut_ptr(),
                        &mut len,
                        std::ptr::null(),
                        null,
                        null.cast(),
                        &mut ft,
                    )
                };
                match st {
                    ERROR_NO_MORE_ITEMS => break,
                    // Longer than a key name may be: skip it, list the rest.
                    ERROR_MORE_DATA => continue,
                    st => check(st)?,
                }
                let n = String::from_utf16_lossy(&name[..len as usize]);
                sink(dir_entry(encode_name(&n), time(ft)), false);
            }
            // Values: buffers from the key's max sizes, grown if a value grew meanwhile.
            let mut name = vec![0u16; info.max_name as usize + 1];
            let mut data = vec![0u8; info.max_data as usize];
            let mut i = 0;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Err(cancelled());
                }
                let (mut nlen, mut dlen, mut ty) = (name.len() as u32, data.len() as u32, 0);
                // SAFETY: k is open; name has nlen u16s, data has dlen bytes.
                let st = unsafe {
                    RegEnumValueW(
                        k.0,
                        i,
                        name.as_mut_ptr(),
                        &mut nlen,
                        std::ptr::null(),
                        &mut ty,
                        data.as_mut_ptr(),
                        &mut dlen,
                    )
                };
                match st {
                    ERROR_NO_MORE_ITEMS => break,
                    ERROR_MORE_DATA => {
                        name.resize(name.len().max(16_384), 0);
                        data.resize((dlen as usize).max(data.len() * 2 + 1), 0);
                        continue;
                    }
                    st => check(st)?,
                }
                let n = String::from_utf16_lossy(&name[..nlen as usize]);
                let d = &data[..dlen as usize];
                sink(file_entry(encode_name(&n), ty, d, info.modified), false);
                i += 1;
            }
            Ok(())
        }
        fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
            let segs = segments(path)?;
            if self.is_key(&segs) {
                let info = self.key(&segs, KEY_READ)?.info()?;
                return Ok((dir_entry(String::new(), info.modified), false));
            }
            let (ty, data, k) = self.value(path)?;
            let modified = k.info().ok().and_then(|i| i.modified);
            Ok((file_entry(String::new(), ty, &data, modified), false))
        }
        fn reader(
            &self,
            path: &str,
            offset: u64,
            _: &SharedFlag,
        ) -> io::Result<Box<dyn io::Read + Send>> {
            if self.is_key(&segments(path)?) {
                return Err(io::ErrorKind::IsADirectory.into());
            }
            let (ty, data, _) = self.value(path)?;
            let mut c = io::Cursor::new(render_file(ty, &data).into_bytes());
            c.set_position(offset);
            Ok(Box::new(c))
        }
        fn writer(
            &self,
            path: &str,
            overwrite: bool,
            _: Option<u64>,
            cancel: &SharedFlag,
        ) -> io::Result<Box<dyn PluginWrite>> {
            let (parent, name) = split_last(path)?;
            if !overwrite && self.value(path).is_ok() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            // Fail early (missing key, no write access), not after the whole copy.
            self.key(&parent, KEY_SET_VALUE)?;
            Ok(Box::new(ValueWriter {
                buf: Vec::new(),
                hive: self.0,
                parent,
                name,
                overwrite,
                cancel: Arc::clone(cancel),
            }))
        }
        fn mkdir(&self, path: &str) -> io::Result<()> {
            let (parent, name) = split_last(path)?;
            if name.is_empty() || name.contains('\\') {
                return Err(invalid_input("bad key name"));
            }
            let p = self.key(&parent, KEY_CREATE_SUB_KEY)?;
            let n = wide(&name);
            let mut h: HKEY = std::ptr::null_mut();
            let mut disp = 0;
            // SAFETY: p is open; n is NUL-terminated; h and disp are valid out pointers.
            check(unsafe {
                RegCreateKeyExW(
                    p.0,
                    n.as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_READ,
                    std::ptr::null(),
                    &mut h,
                    &mut disp,
                )
            })?;
            drop(Key(h));
            match disp {
                REG_OPENED_EXISTING_KEY => Err(io::ErrorKind::AlreadyExists.into()),
                _ => Ok(()),
            }
        }
        fn remove_file(&self, path: &str) -> io::Result<()> {
            let (parent, name) = split_last(path)?;
            self.key(&parent, KEY_SET_VALUE)?.delete_value(&name)
        }
        fn remove_dir(&self, path: &str) -> io::Result<()> {
            let (parent, name) = split_last(path)?;
            if parent.is_empty() {
                // HKLM\SOFTWARE, HKCU\Software...: never, even when empty.
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to delete a top-level registry key",
                ));
            }
            let mut segs = parent.clone();
            segs.push(name.clone());
            let info = self.key(&segs, KEY_READ)?.info()?;
            if info.subkeys > 0 || info.values > 0 {
                return Err(io::ErrorKind::DirectoryNotEmpty.into());
            }
            let p = self.key(&parent, KEY_READ)?;
            let n = wide(&name);
            // SAFETY: p is open; n is NUL-terminated.
            check(unsafe { RegDeleteKeyW(p.0, n.as_ptr()) })
        }
        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            let (fp, fname) = split_last(from)?;
            let (tp, tname) = split_last(to)?;
            if fp != tp {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "registry rename stays in the same key",
                ));
            }
            if self.stat(to).is_ok() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            let mut fsegs = fp.clone();
            fsegs.push(fname.clone());
            if self.is_key(&fsegs) {
                if tname.is_empty() || tname.contains('\\') {
                    return Err(invalid_input("bad key name"));
                }
                let p = self.key(&fp, KEY_WRITE)?;
                let (o, n) = (wide(&fname), wide(&tname));
                // SAFETY: p is open; o and n are NUL-terminated.
                return check(unsafe { RegRenameKey(p.0, o.as_ptr(), n.as_ptr()) });
            }
            // Not atomic: a crash between set and delete leaves both names (never neither).
            let k = self.key(&fp, KEY_READ | KEY_SET_VALUE)?;
            let (ty, data) = k.value(&fname)?;
            k.set(&tname, ty, &data)?;
            k.delete_value(&fname)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{Read, Write};
        use std::sync::atomic::AtomicBool;
        use windows_sys::Win32::System::Registry::{REG_BINARY, RegDeleteTreeW};

        /// `HKCU\Software\CommanderTest-<pid>`, deleted (whole tree) on drop.
        struct Sandbox(String);

        impl Drop for Sandbox {
            fn drop(&mut self) {
                let p = wide(&format!("Software\\{}", self.0));
                // SAFETY: p is NUL-terminated; HKCU is a predefined handle.
                unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, p.as_ptr()) };
                let p = wide(&format!("Software\\{}", self.0));
                // SAFETY: as above.
                unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, p.as_ptr()) };
            }
        }

        fn write(fs: &dyn PluginFs, path: &str, text: &str, overwrite: bool) -> io::Result<()> {
            let c: SharedFlag = Arc::new(AtomicBool::new(false));
            let mut w = fs.writer(path, overwrite, None, &c)?;
            w.write_all(text.as_bytes())?;
            w.finish()
        }

        fn read_file(fs: &dyn PluginFs, path: &str) -> String {
            let c: SharedFlag = Arc::new(AtomicBool::new(false));
            let mut s = String::new();
            fs.reader(path, 0, &c)
                .unwrap()
                .read_to_string(&mut s)
                .unwrap();
            s
        }

        /// [`read_file`] without its `#reg:` line.
        fn read(fs: &dyn PluginFs, path: &str) -> String {
            let s = read_file(fs, path);
            s.split_once('\n')
                .map_or(String::new(), |(_, b)| b.to_owned())
        }

        #[test]
        fn round_trip_under_hkcu() {
            let sb = Sandbox(format!("CommanderTest-{}", std::process::id()));
            let fs = RegistryPlugin::open("reg://HKEY_CURRENT_USER").unwrap();
            let fs = fs.as_ref();
            let d = format!("Software/{}", sb.0);
            fs.mkdir(&d).unwrap();
            assert_eq!(
                fs.mkdir(&d).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            // New value = REG_SZ.
            write(fs, &format!("{d}/s"), "héllo", false).unwrap();
            assert_eq!(read(fs, &format!("{d}/s")), "héllo");
            assert_eq!(
                write(fs, &format!("{d}/s"), "x", false).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            // Typed values: written raw, rewritten through the text format.
            let k = Key::open(
                Hive::CurrentUser,
                &segments(&d).unwrap(),
                KEY_SET_VALUE | KEY_READ,
            )
            .unwrap();
            k.set("dw", REG_DWORD, &1u32.to_le_bytes()).unwrap();
            k.set("qw", REG_QWORD, &1u64.to_le_bytes()).unwrap();
            k.set("ms", REG_MULTI_SZ, &parse(REG_MULTI_SZ, b"a").unwrap())
                .unwrap();
            k.set("bin", REG_BINARY, &[1]).unwrap();
            k.set("ex", REG_EXPAND_SZ, &parse(REG_EXPAND_SZ, b"%X%").unwrap())
                .unwrap();
            for (n, text, back) in [
                ("dw", "42", "42 (0x2a)"),
                ("qw", "0x100000000", "4294967296 (0x100000000)"),
                ("ms", "one\ntwo\n", "one\ntwo"),
                ("bin", "de ad be ef", "de ad be ef"),
                ("ex", "%PATH%;x", "%PATH%;x"),
            ] {
                write(fs, &format!("{d}/{n}"), text, true).unwrap();
                assert_eq!(read(fs, &format!("{d}/{n}")), back, "{n}");
                assert_eq!(
                    fs.stat(&format!("{d}/{n}")).unwrap().size,
                    read_file(fs, &format!("{d}/{n}")).len() as u64
                );
                // Lossless: the whole file into a new value keeps type and data.
                let file = read_file(fs, &format!("{d}/{n}"));
                write(fs, &format!("{d}/{n}-copy"), &file, false).unwrap();
                assert_eq!(
                    k.value(&format!("{n}-copy")).unwrap(),
                    k.value(n).unwrap(),
                    "{n}"
                );
            }
            assert!(read_file(fs, &format!("{d}/dw")).starts_with("#reg:REG_DWORD\n"));
            assert_eq!(k.value("dw").unwrap().0, REG_DWORD, "type kept");
            // Bad text: InvalidData, value unchanged.
            let e = write(fs, &format!("{d}/dw"), "nope", true).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
            assert_eq!(read(fs, &format!("{d}/dw")), "42 (0x2a)");
            // Default value and an encoded name.
            write(fs, &format!("{d}/(Default)"), "def", true).unwrap();
            assert_eq!(k.value("").unwrap().1, parse(REG_SZ, b"def").unwrap());
            write(fs, &format!("{d}/{}", encode_name("a/b:c")), "z", false).unwrap();
            assert!(k.value("a/b:c").is_ok());
            // Subkey + listing.
            fs.mkdir(&format!("{d}/sub")).unwrap();
            let c = AtomicBool::new(false);
            let mut names = Vec::new();
            fs.list(&d, &c, &mut |e| {
                names.push((e.name_str().into_owned(), e.is_dir))
            })
            .unwrap();
            assert!(names.contains(&("sub".into(), true)));
            assert!(names.contains(&("(Default)".into(), false)));
            assert!(names.contains(&("a%2Fb%3Ac".into(), false)));
            assert!(fs.stat(&format!("{d}/sub")).unwrap().is_dir);
            // Renames.
            fs.rename(&format!("{d}/sub"), &format!("{d}/sub2"))
                .unwrap();
            fs.rename(&format!("{d}/s"), &format!("{d}/s2")).unwrap();
            assert_eq!(read(fs, &format!("{d}/s2")), "héllo");
            assert_eq!(
                fs.rename(&format!("{d}/s2"), &format!("{d}/dw"))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::AlreadyExists
            );
            // Deletes: non-empty key refused.
            write(fs, &format!("{d}/sub2/v"), "1", false).unwrap();
            assert_eq!(
                fs.remove_dir(&format!("{d}/sub2")).unwrap_err().kind(),
                io::ErrorKind::DirectoryNotEmpty
            );
            fs.remove_file(&format!("{d}/sub2/v")).unwrap();
            fs.remove_dir(&format!("{d}/sub2")).unwrap();
            fs.remove_file(&format!("{d}/s2")).unwrap();
            assert!(fs.stat(&format!("{d}/s2")).is_err());
            // Top-level keys and hive roots are never deleted.
            assert_eq!(
                fs.remove_dir("Software").unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(fs.remove_dir("").is_err());
            drop(k);
        }

        #[test]
        fn hives_and_access_denied() {
            let top = RegistryPlugin::open("reg://").unwrap();
            let c = AtomicBool::new(false);
            let mut n = 0;
            top.list("", &c, &mut |_| n += 1).unwrap();
            assert_eq!(n, 5);
            assert!(RegistryPlugin::open("reg://HKEY_NOPE").is_err());
            // HKLM\SOFTWARE is not writable without admin (skip if elevated).
            let lm = RegistryPlugin::open("reg://HKEY_LOCAL_MACHINE").unwrap();
            if let Err(e) = lm.mkdir("SOFTWARE/CommanderTestDenied") {
                assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            } else {
                lm.remove_dir("SOFTWARE/CommanderTestDenied").unwrap();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commander_plugin_abi::glue::valid_name;

    #[test]
    fn names_round_trip() {
        for n in [
            "",
            "(Default)",
            ".",
            "..",
            "a/b\\c:d",
            "100%",
            "x*?\"<>|",
            "tab\there",
            "ünï",
        ] {
            let e = encode_name(n);
            assert!(valid_name(&e), "{e:?}");
            assert_eq!(decode_name(&e), n, "{e:?}");
        }
        assert_eq!(encode_name("a/b"), "a%2Fb");
        assert_eq!(encode_name(""), "(Default)");
        assert_eq!(decode_name("50%off"), "50%off", "stray % stays");
        assert_eq!(decode_name("%zz%2"), "%zz%2");
    }

    #[test]
    fn text_format() {
        let r = |ty, d: &[u8]| render(ty, d);
        assert_eq!(r(REG_DWORD, &42u32.to_le_bytes()), "42 (0x2a)");
        assert_eq!(r(REG_QWORD, &42u64.to_le_bytes()), "42 (0x2a)");
        assert_eq!(r(REG_DWORD, &[1, 2]), "01 02", "malformed number = hex");
        assert_eq!(r(3, &(0u8..17).collect::<Vec<_>>()).lines().count(), 2);
        for (ty, text) in [
            (REG_SZ, "héllo wörld"),
            (REG_EXPAND_SZ, "%PATH%"),
            (REG_MULTI_SZ, "a\nb c"),
            (REG_MULTI_SZ, ""),
            (REG_DWORD, "4294967295 (0xffffffff)"),
            (REG_QWORD, "18446744073709551615 (0xffffffffffffffff)"),
            (3, "00 ff 10"),
            (0, ""),
        ] {
            assert_eq!(
                render(ty, &parse(ty, text.as_bytes()).unwrap()),
                text,
                "{ty}"
            );
        }
        assert_eq!(parse(REG_DWORD, b"0x2A\r\n").unwrap(), 42u32.to_le_bytes());
        assert_eq!(parse(REG_SZ, b"x\n").unwrap(), [b'x', 0, 0, 0]);
        for (ty, bad) in [
            (REG_DWORD, &b"4294967296"[..]),
            (REG_DWORD, b"1 (0x2)"),
            (REG_DWORD, b"x"),
            (REG_QWORD, b""),
            (3, b"abc"),
            (REG_MULTI_SZ, b"a\n\nb"),
            (REG_SZ, b"\xff"),
        ] {
            assert_eq!(
                parse(ty, bad).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(segments("a/b").is_ok() && segments("(Default)/x").is_err());
        assert!(segments("a%5Cb/x").is_err(), "key name with \\");
    }

    #[test]
    fn typed_files_round_trip() {
        for (ty, data) in [
            (REG_DWORD, 42u32.to_le_bytes().to_vec()),
            (3, vec![0, 1, 0xff]),
            (REG_MULTI_SZ, parse(REG_MULTI_SZ, b"a\nb").unwrap()),
            (REG_EXPAND_SZ, parse(REG_EXPAND_SZ, b"%X%").unwrap()),
            (REG_QWORD, 7u64.to_le_bytes().to_vec()),
            (0x1234, vec![9]),
        ] {
            let f = render_file(ty, &data);
            assert_eq!(parse_file(REG_SZ, f.as_bytes()).unwrap(), (ty, data), "{f}");
        }
        assert_eq!(
            render_file(REG_DWORD, &1u32.to_le_bytes()),
            "#reg:REG_DWORD\n1 (0x1)"
        );
        // No header: the fallback type; a bad header: InvalidData.
        assert_eq!(parse_file(REG_DWORD, b"5").unwrap().0, REG_DWORD);
        assert_eq!(
            parse_file(REG_SZ, b"#reg:REG_DWORD").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(parse_file(REG_SZ, b"#reg:NOPE\nx").is_err());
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
}

//! io-style plugin fs (feature `iofs`): one object-safe [`PluginFs`] per mount (a plugin may
//! hand out a different type for its top level and for a mount), `io::Result` errors and a
//! polled cancel [`Flag`], adapted to [`crate::glue::Fs`]. `export_iofs!(MyMount, caps)`
//! exports it with only the ops `caps` allows (the host derives its caps from non-NULL fns).
//! Used by the wsl / docker / sys / reg / adb plugins (compiled into Commander until v0.0.36).
use crate::glue::{self, Item};
use crate::{self as abi, Status};
use std::ffi::OsString;
use std::io;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// One listing / stat entry (`name` empty for stat).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: OsString,
    pub is_dir: bool,
    /// Bytes (0 for dirs).
    pub size: u64,
    pub modified: Option<SystemTime>,
    /// Not carried by the ABI (kept so the plugin code reads like the host's).
    pub exec: bool,
    /// Not carried by the ABI.
    pub hidden: bool,
}

impl Entry {
    pub fn name_str(&self) -> std::borrow::Cow<'_, str> {
        self.name.to_string_lossy()
    }
}

/// A cancel flag the plugin polls: an `AtomicBool`, or the host job's flag.
pub trait Flag {
    fn load(&self, order: Ordering) -> bool;
}

impl Flag for AtomicBool {
    fn load(&self, order: Ordering) -> bool {
        AtomicBool::load(self, order)
    }
}

impl<F: Flag + ?Sized> Flag for Arc<F> {
    fn load(&self, order: Ordering) -> bool {
        (**self).load(order)
    }
}

/// A [`Flag`] a stream keeps (reader, writer).
pub type SharedFlag = Arc<dyn Flag + Send + Sync>;

/// The job flag of a read (glue `reader_job`).
struct JobFlag(Mutex<glue::Cancel>);

impl Flag for JobFlag {
    fn load(&self, _: Ordering) -> bool {
        (self.0.lock().unwrap_or_else(PoisonError::into_inner))()
    }
}

/// The job flag of one `list_next` call.
struct FnFlag<'a>(&'a dyn Fn() -> bool);

impl Flag for FnFlag<'_> {
    fn load(&self, _: Ordering) -> bool {
        (self.0)()
    }
}

/// Payload of [`cancelled`] (kind `Other`, never `Interrupted`: std loops retry that, B61).
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cancelled")
    }
}

impl std::error::Error for Cancelled {}

/// The error a plugin returns when it saw the cancel flag (reported as CANCELLED).
pub fn cancelled() -> io::Error {
    io::Error::other(Cancelled)
}

/// Mount-relative '/' path -> local path under `root`, for std::fs. Refuses names that would leave
/// `root`, and on Windows those it takes for another item (`x.` = `x`, `D.\f` = `D\f`, `nul`):
/// they are normal on a Linux share.
// ponytail: refused, not addressed; `\\?\` paths would allow them.
pub fn local_path(root: &Path, path: &str) -> io::Result<PathBuf> {
    let mut p = root.to_path_buf();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        let bad = |why| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        if !glue::valid_name(seg) {
            return bad(format!("bad name {seg:?}"));
        }
        p.push(seg);
        if cfg!(windows) && seg.ends_with(['.', ' ']) {
            return bad(format!(
                "'{seg}' ends with a dot or space, which Windows can't address safely; rename it \
                 on the system it came from"
            ));
        }
        if cfg!(windows) && is_device(seg, &p) {
            return bad(format!(
                "'{seg}' is the name of a device on Windows, not of a file"
            ));
        }
    }
    Ok(p)
}

/// Which device names still are one differs by Windows version and path (`aux.c` on a share is a
/// file): ask Windows. No disk access.
fn is_device(name: &str, at: &Path) -> bool {
    crate::names::is_device_name(name)
        && std::path::absolute(at)
            .is_ok_and(|a| a.as_os_str().as_encoded_bytes().starts_with(br"\\.\"))
}

/// Write stream: dropping it without `finish` aborts (nothing appears at the target).
pub trait PluginWrite: io::Write + Send {
    fn finish(self: Box<Self>) -> io::Result<()>;
}

/// One open mount. Paths are '/'-separated, relative to the mount, "" = root (already checked
/// by the glue: no empty / `.` / `..` segment).
pub trait PluginFs: Send + Sync {
    fn list(&self, dir: &str, cancel: &dyn Flag, sink: &mut dyn FnMut(Entry)) -> io::Result<()> {
        self.list_links(dir, cancel, &mut |e, _| sink(e))
    }
    /// Entries of `dir` + whether each is a link (its `is_dir` is the target's).
    fn list_links(
        &self,
        dir: &str,
        cancel: &dyn Flag,
        sink: &mut dyn FnMut(Entry, bool),
    ) -> io::Result<()>;
    fn stat(&self, path: &str) -> io::Result<Entry> {
        self.stat_link(path).map(|(e, _)| e)
    }
    fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)>;
    fn reader(
        &self,
        path: &str,
        offset: u64,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn io::Read + Send>>;
    fn writer(
        &self,
        path: &str,
        overwrite: bool,
        size_hint: Option<u64>,
        cancel: &SharedFlag,
    ) -> io::Result<Box<dyn PluginWrite>>;
    fn mkdir(&self, path: &str) -> io::Result<()>;
    fn remove_file(&self, path: &str) -> io::Result<()>;
    /// Empty dirs only.
    fn remove_dir(&self, path: &str) -> io::Result<()>;
    /// Never replaces an existing `to` (`AlreadyExists`).
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;
    /// Public text form of `path` (pure). `None` = the host's path.
    fn public_url(&self, _path: &str) -> Option<String> {
        None
    }
}

/// The plugin: opens a mount for `scheme://authority`.
pub trait Mount: 'static {
    /// For the panic message.
    const NAME: &'static str;
    fn open(config: &str) -> io::Result<Box<dyn PluginFs>>;
}

/// Which optional ops the plugin exports (read, list, stat are always there).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub write: bool,
    pub mkdir: bool,
    pub remove_file: bool,
    pub remove_dir: bool,
    pub rename: bool,
}

impl Caps {
    pub const ALL: Self = Self {
        write: true,
        mkdir: true,
        remove_file: true,
        remove_dir: true,
        rename: true,
    };
}

/// io error -> ABI status + `last_error` text.
pub fn status(e: &io::Error) -> Status {
    use io::ErrorKind as K;
    if e.get_ref().is_some_and(|x| x.is::<Cancelled>()) {
        return abi::CANCELLED;
    }
    match e.kind() {
        K::Interrupted => abi::CANCELLED,
        K::NotFound => abi::NOT_FOUND,
        K::PermissionDenied => abi::DENIED,
        K::AlreadyExists => abi::EXISTS,
        K::Unsupported => abi::UNSUPPORTED,
        K::InvalidInput | K::InvalidData => abi::INVALID,
        K::DirectoryNotEmpty => abi::NOT_EMPTY,
        _ => abi::IO,
    }
}

fn err(e: io::Error) -> glue::Error {
    glue::Error::new(status(&e), e.to_string())
}

/// Entry -> glue item; `None` for a name the ABI can't carry (not UTF-8).
pub fn item(e: Entry, link: bool) -> Option<Item> {
    let name = e.name.into_string().ok()?;
    let mtime = e
        .modified
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok());
    Some(Item {
        name,
        kind: if e.is_dir {
            abi::KIND_DIR
        } else {
            abi::KIND_FILE
        },
        size: e.size,
        mtime,
        link,
        ..Default::default()
    })
}

/// A [`Mount`]'s open mount as a [`glue::Fs`].
pub struct Mounted<M>(Box<dyn PluginFs>, PhantomData<fn() -> M>);

/// Listing of a [`Mounted`] fs: collected on the first batch (under that call's cancel).
pub struct Lister<M> {
    fs: Arc<Mounted<M>>,
    dir: String,
    items: Option<std::vec::IntoIter<Item>>,
}

impl<M: Mount> glue::Fs for Mounted<M> {
    type Error = glue::Error;
    type Lister = Lister<M>;
    type Writer = Box<dyn PluginWrite>;
    const NAME: &'static str = M::NAME;

    fn open(config: &str) -> glue::Result<Self> {
        M::open(config).map(|fs| Self(fs, PhantomData)).map_err(err)
    }

    fn list(self: &Arc<Self>, dir: &str) -> glue::Result<Lister<M>> {
        Ok(Lister {
            fs: Arc::clone(self),
            dir: dir.to_owned(),
            items: None,
        })
    }

    fn next_batch(
        l: &mut Lister<M>,
        cap: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> glue::Result<Vec<Item>> {
        if l.items.is_none() {
            let mut all = Vec::new();
            l.fs.0
                .list_links(&l.dir, &FnFlag(cancelled), &mut |e, link| {
                    all.extend(item(e, link));
                })
                .map_err(err)?;
            l.items = Some(all.into_iter());
        }
        Ok(l.items
            .as_mut()
            .map_or_else(Vec::new, |i| i.take(cap).collect()))
    }

    fn stat(&self, path: &str) -> glue::Result<Item> {
        let (e, link) = self.0.stat_link(path).map_err(err)?;
        let e = Entry {
            name: OsString::new(),
            ..e
        };
        Ok(item(e, link).unwrap_or_else(|| Item::dir("")))
    }

    fn reader(&self, path: &str, offset: u64) -> glue::Result<Box<dyn io::Read + Send>> {
        let never: SharedFlag = Arc::new(AtomicBool::new(false));
        self.0.reader(path, offset, &never).map_err(err)
    }

    fn reader_job(
        &self,
        path: &str,
        offset: u64,
        cancelled: glue::Cancel,
    ) -> glue::Result<Box<dyn io::Read + Send>> {
        let flag: SharedFlag = Arc::new(JobFlag(Mutex::new(cancelled)));
        self.0.reader(path, offset, &flag).map_err(err)
    }

    fn writer_job(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        size_hint: u64,
        cancelled: glue::Cancel,
    ) -> glue::Result<Box<dyn PluginWrite>> {
        let flag: SharedFlag = Arc::new(JobFlag(Mutex::new(cancelled)));
        let hint = (size_hint != u64::MAX).then_some(size_hint);
        self.0.writer(path, overwrite, hint, &flag).map_err(err)
    }

    /// Without a job (direct use): the flag the plugin sees is never set.
    fn writer(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        size_hint: u64,
    ) -> glue::Result<Box<dyn PluginWrite>> {
        let never: SharedFlag = Arc::new(AtomicBool::new(false));
        let hint = (size_hint != u64::MAX).then_some(size_hint);
        self.0.writer(path, overwrite, hint, &never).map_err(err)
    }

    fn write(w: &mut Box<dyn PluginWrite>, data: &[u8]) -> glue::Result<()> {
        w.write_all(data).map_err(err)
    }

    fn finish(w: Box<dyn PluginWrite>) -> glue::Result<()> {
        w.finish().map_err(err)
    }

    fn mkdir(&self, path: &str) -> glue::Result<()> {
        self.0.mkdir(path).map_err(err)
    }

    fn remove_file(&self, path: &str) -> glue::Result<()> {
        self.0.remove_file(path).map_err(err)
    }

    fn remove_dir(&self, path: &str) -> glue::Result<()> {
        self.0.remove_dir(path).map_err(err)
    }

    fn rename(&self, from: &str, to: &str, _: &dyn Fn() -> bool) -> glue::Result<()> {
        self.0.rename(from, to).map_err(err)
    }

    fn public_url(&self, path: &str) -> Option<String> {
        self.0.public_url(path)
    }
}

/// The vtable of [`Mount`] `M` with only the ops `caps` allows.
pub const fn vtable<M: Mount>(caps: Caps) -> abi::Vfs {
    let mut v = glue::vtable::<Mounted<M>>();
    if !caps.write {
        v.write_open = None;
        v.write = None;
        v.write_finish = None;
        v.write_abort = None;
    }
    if !caps.mkdir {
        v.mkdir = None;
    }
    if !caps.remove_file {
        v.remove_file = None;
    }
    if !caps.remove_dir {
        v.remove_dir = None;
    }
    if !caps.rename {
        v.rename = None;
    }
    v
}

/// Exports `cmdr_plugin_entry` for the [`Mount`] type `$m` with [`Caps`] `$caps`;
/// `requires = <abi::HOST_* bits>`: NULL (not loaded) on a host without them.
#[macro_export]
macro_rules! export_iofs {
    ($m:ty, $caps:expr) => {
        $crate::export_iofs!($m, $caps, requires = 0);
    };
    ($m:ty, $caps:expr, requires = $need:expr) => {
        static CMDR_VFS: $crate::Vfs = $crate::iofs::vtable::<$m>($caps);
        static CMDR_PLUGIN: $crate::glue::PluginRef = $crate::glue::PluginRef::new(&CMDR_VFS);

        /// # Safety
        /// Called by the host per the C ABI.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn cmdr_plugin_entry(
            host_abi: u32,
            host: *const $crate::Host,
        ) -> *const $crate::Plugin {
            let name = <$m as $crate::iofs::Mount>::NAME;
            let need: u64 = $need;
            // SAFETY: host contract (NULL or the live host struct, valid until unload); also
            // stores it for the host services (`crate::host`).
            match unsafe { $crate::host::init(host, need, name) } {
                true => CMDR_PLUGIN.entry(host_abi),
                false => core::ptr::null(),
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::glue::Fs as _;
    use std::io::Read;

    #[test]
    fn local_path_refuses_names_windows_misreads() {
        let root = std::env::temp_dir();
        let at = |p| local_path(&root, p);
        assert_eq!(
            at("a/.b/c d").unwrap(),
            root.join("a").join(".b").join("c d")
        );
        assert_eq!(at("").unwrap(), root);
        for bad in ["a/../b", "a\\b", "C:"] {
            assert!(at(bad).is_err(), "{bad}");
        }
        for odd in ["x.", "x ", "D./f", "D /f", "D../f", "nul", "nul/f"] {
            let name = odd.split('/').next().unwrap();
            match at(odd) {
                Err(e) if cfg!(windows) => {
                    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
                    assert!(e.to_string().starts_with(&format!("'{name}' ")), "{e}");
                }
                r => assert!(r.is_ok() && !cfg!(windows), "{odd}: {r:?}"),
            }
        }
        // A share has no devices: C sources named `aux.c` stay usable.
        #[cfg(windows)]
        assert!(local_path(Path::new(r"\\srv\share"), "d/aux.c").is_ok());
    }

    /// `a` (file "hi"), `d/` (dir), `x` link to `a`; "fail" errors; "stop" cancels.
    struct T;

    struct Root;

    fn file(name: &str) -> Entry {
        Entry {
            name: name.into(),
            is_dir: false,
            size: 2,
            modified: Some(UNIX_EPOCH + std::time::Duration::from_secs(1)),
            exec: false,
            hidden: false,
        }
    }

    impl PluginFs for Root {
        fn list_links(
            &self,
            dir: &str,
            cancel: &dyn Flag,
            sink: &mut dyn FnMut(Entry, bool),
        ) -> io::Result<()> {
            if cancel.load(Ordering::Relaxed) {
                return Err(cancelled());
            }
            match dir {
                "" => {
                    sink(file("a"), false);
                    sink(
                        Entry {
                            is_dir: true,
                            size: 0,
                            modified: None,
                            ..file("d")
                        },
                        false,
                    );
                    sink(file("x"), true);
                    Ok(())
                }
                _ => Err(io::ErrorKind::NotFound.into()),
            }
        }
        fn stat_link(&self, path: &str) -> io::Result<(Entry, bool)> {
            match path {
                "a" => Ok((file("a"), false)),
                _ => Err(io::Error::new(io::ErrorKind::NotFound, "no such thing")),
            }
        }
        fn reader(
            &self,
            _: &str,
            offset: u64,
            cancel: &SharedFlag,
        ) -> io::Result<Box<dyn io::Read + Send>> {
            match cancel.load(Ordering::Relaxed) {
                true => Err(cancelled()),
                false => Ok(Box::new(io::Cursor::new(&b"hi"[offset as usize..]))),
            }
        }
        fn writer(
            &self,
            _: &str,
            _: bool,
            _: Option<u64>,
            cancel: &SharedFlag,
        ) -> io::Result<Box<dyn PluginWrite>> {
            match cancel.load(Ordering::Relaxed) {
                true => Err(cancelled()),
                false => Err(io::ErrorKind::Unsupported.into()),
            }
        }
        fn mkdir(&self, _: &str) -> io::Result<()> {
            Err(io::ErrorKind::AlreadyExists.into())
        }
        fn remove_file(&self, _: &str) -> io::Result<()> {
            Err(cancelled())
        }
        fn remove_dir(&self, _: &str) -> io::Result<()> {
            Err(io::ErrorKind::DirectoryNotEmpty.into())
        }
        fn rename(&self, _: &str, _: &str) -> io::Result<()> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    impl Mount for T {
        const NAME: &'static str = "t";
        fn open(config: &str) -> io::Result<Box<dyn PluginFs>> {
            match config {
                "t://" => Ok(Box::new(Root)),
                _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "not t://")),
            }
        }
    }

    #[test]
    fn adapter_maps_items_errors_and_cancel() {
        assert_eq!(
            Mounted::<T>::open("x://").err().map(|e| e.status),
            Some(abi::INVALID)
        );
        let fs = Arc::new(Mounted::<T>::open("t://").ok().unwrap());
        let mut l = fs.list("").ok().unwrap();
        let first = Mounted::<T>::next_batch(&mut l, 2, &|| false).ok().unwrap();
        assert_eq!(first[0].mtime, Some(1_000_000_000));
        assert_eq!(first[1], Item::dir("d"));
        let rest = Mounted::<T>::next_batch(&mut l, 2, &|| true).ok().unwrap();
        assert!(rest[0].link && rest[0].name == "x");
        assert!(
            Mounted::<T>::next_batch(&mut l, 2, &|| false)
                .ok()
                .unwrap()
                .is_empty()
        );
        let mut stopped = fs.list("").ok().unwrap();
        let e = Mounted::<T>::next_batch(&mut stopped, 9, &|| true)
            .err()
            .unwrap();
        assert_eq!(e.status, abi::CANCELLED);
        let e = Mounted::<T>::next_batch(&mut fs.list("z").ok().unwrap(), 9, &|| false);
        assert_eq!(e.err().unwrap().status, abi::NOT_FOUND);

        assert_eq!(fs.stat("a").ok().unwrap().name, "");
        let e = fs.stat("b").err().unwrap();
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::NOT_FOUND, "no such thing")
        );
        let mut s = String::new();
        fs.reader("a", 1)
            .ok()
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "i");
        let job = fs.reader_job("a", 0, Box::new(|| true));
        assert_eq!(job.err().unwrap().status, abi::CANCELLED);
        assert!(fs.reader_job("a", 0, Box::new(|| false)).is_ok());

        let st = |r: glue::Result<()>| r.err().unwrap().status;
        assert_eq!(
            fs.writer("a", false, u64::MAX).err().unwrap().status,
            abi::UNSUPPORTED
        );
        // The job flag reaches the plugin's writer (it polls it, e.g. in a long finish).
        let w = fs.writer_job("a", false, 3, Box::new(|| true));
        assert_eq!(w.err().unwrap().status, abi::CANCELLED);
        let w = fs.writer_job("a", false, 3, Box::new(|| false));
        assert_eq!(w.err().unwrap().status, abi::UNSUPPORTED);
        assert_eq!(st(fs.mkdir("a")), abi::EXISTS);
        assert_eq!(st(fs.remove_file("a")), abi::CANCELLED);
        assert_eq!(st(fs.remove_dir("a")), abi::NOT_EMPTY);
        assert_eq!(st(fs.rename("a", "b", &|| false)), abi::DENIED);
        assert_eq!(fs.public_url("a"), None);
        assert_eq!(status(&io::ErrorKind::Interrupted.into()), abi::CANCELLED);
        assert_eq!(status(&io::Error::other("x")), abi::IO);
    }

    #[test]
    fn vtable_drops_what_caps_exclude() {
        let all = vtable::<T>(Caps::ALL);
        assert!(all.write_open.is_some() && all.rename.is_some());
        let v = vtable::<T>(Caps {
            write: false,
            mkdir: false,
            remove_file: true,
            remove_dir: false,
            rename: false,
        });
        assert!(v.write_open.is_none() && v.write.is_none() && v.write_finish.is_none());
        assert!(v.write_abort.is_none() && v.mkdir.is_none() && v.remove_dir.is_none());
        assert!(v.rename.is_none() && v.remove_file.is_some() && v.read_open.is_some());
    }

    #[test]
    fn non_utf8_names_are_skipped() {
        let mut e = file("a");
        assert!(item(e.clone(), false).is_some());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            e.name = OsString::from_vec(vec![0xff]);
            assert!(item(e, false).is_none());
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            e.name = OsString::from_wide(&[0xd800]);
            assert!(item(e, false).is_none());
        }
    }
}

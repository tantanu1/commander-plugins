//! `#[repr(C)]` mirror of `sdk/include/commander_plugin.h` (ABI v1). Shared by the host
//! (commander_core) and Rust plugins, so the types exist once. Rules live in the header.
#![cfg_attr(not(any(feature = "stage", feature = "secmem")), no_std)]

extern crate alloc;

pub mod archive_url;
pub mod auth;
pub mod ftp_mode;
#[cfg(feature = "glue")]
pub mod glue;
#[cfg(feature = "glue")]
pub mod host;
#[cfg(feature = "iofs")]
pub mod iofs;
pub mod names;
#[cfg(feature = "secmem")]
pub mod secmem;
#[cfg(feature = "shfs")]
pub mod shfs;
#[cfg(feature = "stage")]
pub mod stage;
pub mod time;
#[cfg(feature = "glue")]
pub mod url;
#[cfg(all(windows, feature = "stage"))]
pub mod wide;

/// The lock, even if a thread panicked holding it (its data is still the last value written).
#[cfg(feature = "stage")]
pub fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

use core::ffi::c_void;
use core::mem::{offset_of, size_of};

pub const CMDR_ABI: u32 = 1;

/// Status code. Never a Rust enum on the wire (an out-of-range enum is UB).
pub type Status = i32;
pub const OK: Status = 0;
pub const NOT_FOUND: Status = 1;
pub const DENIED: Status = 2;
pub const EXISTS: Status = 3;
pub const IO: Status = 4;
pub const CANCELLED: Status = 5;
pub const UNSUPPORTED: Status = 6;
pub const INVALID: Status = 7;
pub const INTERNAL: Status = 8;
pub const AUTH: Status = 9;
pub const NOT_EMPTY: Status = 10;
/// Credentials expired / need a login; detail = [`auth::Expired::detail`]. Older hosts see
/// an unknown status (= INTERNAL error), so it is backward compatible.
pub const AUTH_EXPIRED: Status = 11;
/// A key file needs its passphrase; detail = [`auth::Passphrase::detail`]. The host asks the user
/// and reopens with the passphrase as the `open` secret (`archive_url::SECRET_SEP`). Older
/// hosts see an unknown status (= INTERNAL error with the message), so it is backward compatible.
pub const NEED_PASSPHRASE: Status = 12;
/// The server host key is not trusted yet (first connect); detail = [`auth::HostKey::detail`].
/// The host asks the user and, on yes, reopens with [`auth::HostKey::trust_secret`] as the
/// `open` secret; the plugin then records the key. A CHANGED key is never this (it is `AUTH`).
/// Older hosts see an unknown status (= INTERNAL error with the message): backward compatible.
pub const UNKNOWN_HOST_KEY: Status = 13;

pub const KIND_FILE: u32 = 0;
pub const KIND_DIR: u32 = 1;
pub const KIND_SYMLINK: u32 = 2;

/// `Entry::attrs` bit: a link (`kind` = its target's). The host never recurses through it.
pub const ATTR_LINK: u32 = 1;
/// `Entry::attrs` bit (secure UI hosts, [`HOST_SECURE_UI`]): a pseudo row, sorted first (after
/// `..`); Enter runs its first listed action instead of browsing; never copied, renamed or
/// deleted.
pub const ATTR_PINNED: u32 = 2;
/// `Entry::attrs` bits 8..16: an icon hint (`ICON_*`) for a dir. 0 or a value the host
/// doesn't know = a plain folder, so older hosts and plugins are unaffected.
pub const ATTR_ICON_SHIFT: u32 = 8;
pub const ATTR_ICON_MASK: u32 = 0xff << ATTR_ICON_SHIFT;
/// A login / profile / connection (s3 profiles).
pub const ICON_ACCOUNT: u32 = 1;
/// A bucket / container (s3 buckets).
pub const ICON_BUCKET: u32 = 2;
/// A virtual machine (0.0.55+; dirs and files alike from here on).
pub const ICON_VM: u32 = 3;
/// A container (LXC, docker, ...).
pub const ICON_CONTAINER: u32 = 4;
/// A node / host.
pub const ICON_SERVER: u32 = 5;
/// A storage / datastore.
pub const ICON_STORAGE: u32 = 6;
/// A disk image / volume.
pub const ICON_DISK: u32 = 7;
/// A closed padlock (secure UI hosts).
pub const ICON_LOCKED: u32 = 8;
/// An open padlock (secure UI hosts).
pub const ICON_UNLOCKED: u32 = 9;

pub const WRITE_OVERWRITE: u32 = 1;

pub const LOG_ERROR: i32 = 0;
pub const LOG_WARN: i32 = 1;
pub const LOG_INFO: i32 = 2;
pub const LOG_DEBUG: i32 = 3;

/// `cmdr_entry.mtime_ns` when unknown.
pub const MTIME_UNKNOWN: i64 = i64::MIN;

/// Name of the one exported entry symbol.
pub const ENTRY_SYMBOL: &[u8] = b"cmdr_plugin_entry";

/// Opaque handle (fs, iterator, reader, writer).
pub type Handle = *mut c_void;

/// UTF-8 `{ptr,len}`, not NUL-terminated.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Str {
    pub ptr: *const u8,
    pub len: usize,
}

impl Str {
    pub const EMPTY: Str = Str {
        ptr: core::ptr::null(),
        len: 0,
    };

    /// Borrows `s`; valid while `s` is.
    pub const fn new(s: &str) -> Self {
        Self {
            ptr: s.as_ptr(),
            len: s.len(),
        }
    }

    /// Raw bytes (empty for a NULL ptr).
    ///
    /// # Safety
    /// `ptr` must be NULL or point at `len` readable bytes that outlive `'a`.
    pub unsafe fn bytes<'a>(self) -> &'a [u8] {
        match self.ptr.is_null() || self.len == 0 {
            true => &[],
            // SAFETY: caller guarantees ptr/len describe live memory.
            false => unsafe { core::slice::from_raw_parts(self.ptr, self.len) },
        }
    }

    /// `None` if not UTF-8.
    ///
    /// # Safety
    /// Same as [`Str::bytes`].
    pub unsafe fn as_str<'a>(self) -> Option<&'a str> {
        // SAFETY: forwarded caller contract.
        core::str::from_utf8(unsafe { self.bytes() }).ok()
    }
}

/// Extensible: the caller passes its `entry_size` (array stride); the plugin writes
/// `min(size_of::<Entry>(), entry_size)` bytes per entry and sets `size` to that.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Entry {
    /// Bytes of this entry the plugin filled.
    pub size: u32,
    pub kind: u32,
    pub name: Str,
    pub file_size: u64,
    pub mtime_ns: i64,
    pub attrs: u32,
    pub reserved: u32,
    /// Appended (0.0.55+): plugin column raw values, TAB-separated in manifest order.
    pub cols: Str,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            size: size_of::<Entry>() as u32,
            kind: KIND_FILE,
            name: Str::EMPTY,
            file_size: 0,
            mtime_ns: MTIME_UNKNOWN,
            attrs: 0,
            reserved: 0,
            cols: Str::EMPTY,
        }
    }
}

/// Entry size of plugins built before `cols` (they fill up to `reserved`).
pub const ENTRY_V0: usize = offset_of!(Entry, cols);

/// Smallest entry a v1 host accepts (every field before `attrs`).
pub const ENTRY_MIN: usize = offset_of!(Entry, attrs);

impl Entry {
    /// Plugin side: store `e` as element `i` of the caller's array with stride `entry_size`,
    /// writing only what both sides know and recording that in `size`.
    ///
    /// # Safety
    /// `buf` has room for `i + 1` elements of `entry_size` bytes.
    pub unsafe fn write_to(mut self, buf: *mut Entry, entry_size: usize, i: usize) {
        let n = entry_size.min(size_of::<Entry>());
        self.size = n as u32;
        // SAFETY: caller guarantees the room; byte copy has no alignment needs.
        unsafe {
            let dst = buf.cast::<u8>().add(i * entry_size);
            core::ptr::copy_nonoverlapping((&raw const self).cast::<u8>(), dst, n);
        }
    }
}

pub type ProgressFn = unsafe extern "C" fn(ctx: *mut c_void, done: u64, total: u64);

#[repr(C)]
#[derive(Debug)]
pub struct Job {
    pub size: u32,
    /// NULL or a byte the host sets nonzero on cancel (an `AtomicBool` on the host side).
    pub cancel: *const u8,
    pub ctx: *mut c_void,
    pub progress: Option<ProgressFn>,
}

impl Job {
    /// A job without cancel flag or progress (e.g. for `host::form` outside a host call).
    pub const NONE: Job = Job {
        size: size_of::<Job>() as u32,
        cancel: core::ptr::null(),
        ctx: core::ptr::null_mut(),
        progress: None,
    };

    /// Cancel flag set? Safe for a NULL `cancel`.
    ///
    /// # Safety
    /// `self.cancel` must be NULL or point at a live byte.
    pub unsafe fn cancelled(&self) -> bool {
        // SAFETY: the host's flag is an AtomicBool (same layout as u8); caller keeps it alive.
        !self.cancel.is_null()
            && unsafe { &*(self.cancel as *const core::sync::atomic::AtomicBool) }
                .load(core::sync::atomic::Ordering::Relaxed)
    }
}

pub type LogFn = unsafe extern "C" fn(ctx: *mut c_void, level: i32, msg: Str);
/// `cmdr_form_cb`: form result (button id, TAB-separated values in locked memory, *err).
pub type FormCb =
    unsafe extern "C" fn(cb_ctx: *mut c_void, button: Str, values: Str, err: *mut Str) -> Status;
/// `cmdr_host.form`: modal form (spec grammar in the header).
pub type FormFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    spec: Str,
    secrets: Str,
    job: *const Job,
    cb: Option<FormCb>,
    cb_ctx: *mut c_void,
) -> Status;
/// `cmdr_host.clip_secret`.
pub type ClipSecretFn = unsafe extern "C" fn(ctx: *mut c_void, text: Str) -> Status;
/// `cmdr_host.revoke`.
pub type RevokeFn = unsafe extern "C" fn(ctx: *mut c_void, prefix: Str);
/// `cmdr_host.navigate` (`flags` 1 = the other panel).
pub type NavigateFn = unsafe extern "C" fn(ctx: *mut c_void, path: Str, flags: u32);
/// `cmdr_host.secure_session` (`on` 1 = +1, 0 = -1).
pub type SecureSessionFn = unsafe extern "C" fn(ctx: *mut c_void, on: i32);

/// Host services, one per loaded plugin (`ctx` = which plugin). Append-only.
#[repr(C)]
#[derive(Debug)]
pub struct Host {
    pub size: u32,
    pub abi: u32,
    pub ctx: *mut c_void,
    pub log: Option<LogFn>,
    /// v0.0.37+ (`HOST_*` bits). Hosts before it end at `log`: read it with [`Host::flags`].
    pub flags: u64,
    // Appended: secure UI services (rules in the header; real only with HOST_SECURE_UI).
    pub form: Option<FormFn>,
    /// Status line message; same signature as `log`.
    pub notify: Option<LogFn>,
    pub clip_secret: Option<ClipSecretFn>,
    pub revoke: Option<RevokeFn>,
    pub navigate: Option<NavigateFn>,
    pub secure_session: Option<SecureSessionFn>,
}

impl Default for Host {
    /// Full size, this ABI, NULL ctx, no fns, no flags.
    fn default() -> Self {
        Self {
            size: size_of::<Host>() as u32,
            abi: CMDR_ABI,
            ctx: core::ptr::null_mut(),
            log: None,
            flags: 0,
            form: None,
            notify: None,
            clip_secret: None,
            revoke: None,
            navigate: None,
            secure_session: None,
        }
    }
}

/// Host honours manifest `[vfs] remove_is_action` (Commander 0.0.37+). A plugin whose
/// `remove_file` is an action must refuse to load without it (an older host would use it to
/// finish a move / delete a tree).
pub const HOST_REMOVE_IS_ACTION: u64 = 1;
/// Host provides the secure UI services (`Host::form` .. `secure_session`) and honours manifest
/// `[vfs] sensitive`. A sensitive plugin must refuse to load without it
/// (`export_vfs!(.., requires = HOST_SECURE_UI)`).
pub const HOST_SECURE_UI: u64 = 2;

impl Host {
    /// `flags` of `host`, 0 for NULL or a host struct that ends before it (older hosts).
    ///
    /// # Safety
    /// `host` is NULL or the live host struct with `size` readable bytes.
    pub unsafe fn flags(host: *const Host) -> u64 {
        if host.is_null() {
            return 0;
        }
        // SAFETY: non-NULL host struct; `size` is its first field.
        let size = unsafe { (*host).size } as usize;
        match size >= offset_of!(Host, flags) + size_of::<u64>() {
            // SAFETY: the host says the struct is that long.
            true => unsafe { (*host).flags },
            false => 0,
        }
    }
}

pub type OpenFn = unsafe extern "C" fn(config: Str, fs_out: *mut Handle) -> Status;
pub type CloseFn = unsafe extern "C" fn(fs: Handle);
pub type LastErrorFn = unsafe extern "C" fn() -> Str;
pub type ListBeginFn =
    unsafe extern "C" fn(fs: Handle, dir: Str, job: *const Job, it_out: *mut Handle) -> Status;
pub type ListNextFn = unsafe extern "C" fn(
    it: Handle,
    buf: *mut Entry,
    entry_size: usize,
    cap: usize,
    n: *mut usize,
) -> Status;
pub type EndFn = unsafe extern "C" fn(h: Handle);
pub type StatFn = unsafe extern "C" fn(
    fs: Handle,
    path: Str,
    job: *const Job,
    out: *mut Entry,
    entry_size: usize,
) -> Status;
pub type ReadOpenFn = unsafe extern "C" fn(
    fs: Handle,
    path: Str,
    offset: u64,
    job: *const Job,
    rd_out: *mut Handle,
) -> Status;
pub type ReadFn =
    unsafe extern "C" fn(rd: Handle, buf: *mut u8, cap: usize, n: *mut usize) -> Status;
pub type WriteOpenFn = unsafe extern "C" fn(
    fs: Handle,
    path: Str,
    flags: u32,
    size_hint: u64,
    job: *const Job,
    wr_out: *mut Handle,
) -> Status;
pub type WriteFn = unsafe extern "C" fn(wr: Handle, buf: *const u8, len: usize) -> Status;
pub type FinishFn = unsafe extern "C" fn(wr: Handle) -> Status;
pub type PathFn = unsafe extern "C" fn(fs: Handle, path: Str, job: *const Job) -> Status;
pub type RenameFn = unsafe extern "C" fn(fs: Handle, from: Str, to: Str, job: *const Job) -> Status;
/// Optional, appended: see `public_url` in the header (pure, any thread, no serial lock).
pub type PublicUrlFn = unsafe extern "C" fn(fs: Handle, path: Str, out: *mut Str) -> Status;
/// Optional, appended: see `dir_size` in the header (files + bytes under a dir, one call).
pub type DirSizeFn = unsafe extern "C" fn(
    fs: Handle,
    path: Str,
    job: *const Job,
    files: *mut u64,
    bytes: *mut u64,
) -> Status;
/// Optional, appended: see `properties` in the header (`name<TAB>value` lines).
pub type PropertiesFn =
    unsafe extern "C" fn(fs: Handle, path: Str, job: *const Job, out: *mut Str) -> Status;
/// Optional, appended (secure UI hosts): same-mount file copy, never replaces (`EXISTS`).
pub type CopyFn = RenameFn;
/// Optional, appended (Commander >= 0.0.73): F8 on a dir in one call (see the header).
pub type RemoveTreeFn = PathFn;

/// VFS vtable. `None` = unsupported. Append-only.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Vfs {
    pub size: u32,
    pub open: Option<OpenFn>,
    pub close: Option<CloseFn>,
    pub last_error: Option<LastErrorFn>,
    pub list_begin: Option<ListBeginFn>,
    pub list_next: Option<ListNextFn>,
    pub list_end: Option<EndFn>,
    pub stat: Option<StatFn>,
    pub read_open: Option<ReadOpenFn>,
    pub read: Option<ReadFn>,
    pub read_close: Option<EndFn>,
    pub write_open: Option<WriteOpenFn>,
    pub write: Option<WriteFn>,
    pub write_finish: Option<FinishFn>,
    pub write_abort: Option<EndFn>,
    pub mkdir: Option<PathFn>,
    pub remove_file: Option<PathFn>,
    pub remove_dir: Option<PathFn>,
    pub rename: Option<RenameFn>,
    pub public_url: Option<PublicUrlFn>,
    pub dir_size: Option<DirSizeFn>,
    pub properties: Option<PropertiesFn>,
    pub copy: Option<CopyFn>,
    pub remove_tree: Option<RemoveTreeFn>,
}

/// `cmdr_commands.list`: action lines for `path` (see the header).
pub type CmdListFn = unsafe extern "C" fn(fs: Handle, path: Str, out: *mut Str) -> Status;
/// `cmdr_commands.run`: run action `id` on `path` with TAB-separated `args`.
pub type CmdRunFn =
    unsafe extern "C" fn(fs: Handle, path: Str, id: Str, args: Str, job: *const Job) -> Status;

/// Plugin actions vtable (0.0.55+). Append-only.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Commands {
    pub size: u32,
    pub list: Option<CmdListFn>,
    pub run: Option<CmdRunFn>,
}

/// `cmdr_events.on_event`: quick, never blocks, any thread (rules in the header).
pub type OnEventFn = unsafe extern "C" fn(ev: i32, path: Str);

pub const EV_LOCK: i32 = 1;
pub const EV_SLEEP: i32 = 2;
pub const EV_SCREEN_LOCK: i32 = 3;
pub const EV_EXIT: i32 = 4;
pub const EV_UNLOAD: i32 = 5;
pub const EV_ACTIVITY: i32 = 6;

/// Host events vtable (secure UI hosts). Append-only.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Events {
    pub size: u32,
    pub on_event: Option<OnEventFn>,
}

pub type ViewOpenFn =
    unsafe extern "C" fn(path: Str, doc_out: *mut Handle, pages: *mut u32) -> Status;
pub type PageSizeFn =
    unsafe extern "C" fn(doc: Handle, page: u32, w: *mut f32, h: *mut f32) -> Status;
pub type RenderFn = unsafe extern "C" fn(
    doc: Handle,
    page: u32,
    w: u32,
    h: u32,
    buf: *mut u8,
    cap: usize,
    job: *const Job,
) -> Status;

/// Document viewer vtable (0.0.56+; rules in the header). Append-only.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Viewer {
    pub size: u32,
    pub open: Option<ViewOpenFn>,
    pub close: Option<CloseFn>,
    pub last_error: Option<LastErrorFn>,
    pub page_size: Option<PageSizeFn>,
    pub render: Option<RenderFn>,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Plugin {
    pub size: u32,
    pub abi: u32,
    pub vfs: *const Vfs,
    /// NULL = no viewer kind.
    pub viewer: *const Viewer,
    pub columns: *const c_void,
    /// NULL = no actions.
    pub commands: *const Commands,
    /// Appended (secure UI hosts): NULL = no events.
    pub events: *const Events,
}

impl Default for Plugin {
    fn default() -> Self {
        Self {
            size: 0,
            abi: 0,
            vfs: core::ptr::null(),
            viewer: core::ptr::null(),
            columns: core::ptr::null(),
            commands: core::ptr::null(),
            events: core::ptr::null(),
        }
    }
}

/// Copy a size-prefixed ABI struct the other side declared: bytes past its `size` stay
/// `T::default()` (NULL fns), so a shorter (older) struct reads as "absent" and a longer
/// (newer) one is cut. Only whole pointer-sized words are copied: a fn pointer is never
/// half-copied.
///
/// # Safety
/// `p` is non-NULL and points at a struct whose first field is `u32 size`, with `size`
/// readable bytes; `T` is one of this crate's `#[repr(C)]` ABI structs (valid for any bit
/// pattern of whole fields: u32/u64s, raw pointers, `Option<fn>`).
pub unsafe fn copy_prefix<T: Default>(p: *const T) -> T {
    let mut out = T::default();
    // SAFETY: caller guarantees the leading u32.
    let size = unsafe { core::ptr::read_unaligned(p.cast::<u32>()) } as usize;
    let word = size_of::<usize>();
    let n = size.min(size_of::<T>()) / word * word;
    // SAFETY: `n` <= both sizes; whole words never split a field (see above).
    unsafe { core::ptr::copy_nonoverlapping(p.cast::<u8>(), (&raw mut out).cast::<u8>(), n) };
    out
}

pub type EntryFn = unsafe extern "C" fn(host_abi: u32, host: *const Host) -> *const Plugin;

// Layout = the C header (64-bit targets; 32-bit follows the same C rules).
const P: usize = size_of::<usize>();
const _: () = {
    assert!(size_of::<Str>() == 2 * P);
    assert!(offset_of!(Entry, kind) == 4);
    assert!(offset_of!(Entry, name) == 8);
    assert!(offset_of!(Entry, file_size) == 8 + 2 * P);
    assert!(offset_of!(Entry, attrs) == 24 + 2 * P);
    assert!(offset_of!(Entry, reserved) == 28 + 2 * P);
    assert!(offset_of!(Entry, cols) == 32 + 2 * P);
    assert!(size_of::<Entry>() == 32 + 4 * P);
    assert!(offset_of!(Commands, list) == P);
    assert!(size_of::<Commands>() == 3 * P);
    assert!(offset_of!(Job, cancel) == P);
    assert!(size_of::<Job>() == 4 * P);
    assert!(offset_of!(Host, ctx) == 8);
    assert!(offset_of!(Host, flags) == 8 + 2 * P);
    assert!(offset_of!(Host, form) == 16 + 2 * P);
    assert!(offset_of!(Host, notify) == 16 + 3 * P);
    assert!(offset_of!(Host, clip_secret) == 16 + 4 * P);
    assert!(offset_of!(Host, revoke) == 16 + 5 * P);
    assert!(offset_of!(Host, navigate) == 16 + 6 * P);
    assert!(offset_of!(Host, secure_session) == 16 + 7 * P);
    assert!(size_of::<Host>() == 16 + 8 * P);
    assert!(offset_of!(Vfs, open) == P);
    assert!(offset_of!(Vfs, rename) == 18 * P);
    assert!(offset_of!(Vfs, public_url) == 19 * P);
    assert!(offset_of!(Vfs, dir_size) == 20 * P);
    assert!(offset_of!(Vfs, properties) == 21 * P);
    assert!(offset_of!(Vfs, copy) == 22 * P);
    assert!(offset_of!(Vfs, remove_tree) == 23 * P);
    assert!(size_of::<Vfs>() == 24 * P);
    assert!(offset_of!(Events, on_event) == P);
    assert!(size_of::<Events>() == 2 * P);
    assert!(offset_of!(Viewer, render) == 5 * P);
    assert!(size_of::<Viewer>() == 6 * P);
    assert!(offset_of!(Plugin, vfs) == 8);
    assert!(offset_of!(Plugin, commands) == 8 + 3 * P);
    assert!(offset_of!(Plugin, events) == 8 + 4 * P);
    assert!(size_of::<Plugin>() == 8 + 5 * P);
    assert!(size_of::<Option<OpenFn>>() == P);
};

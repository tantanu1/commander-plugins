//! Host services for Rust plugins (feature `glue`): `cmdr_host` as stored by `export_vfs!`,
//! the secure UI calls ([`form`], [`notify`], [`clip_secret`], [`revoke`], [`navigate`],
//! [`secure_session`]) and the [`Events`] hook. Rules (threads, memory): the C header.
//!
//! Every call is a no-op / `Err(UNSUPPORTED)` before `cmdr_plugin_entry` ran or on a host
//! without the fn. Real services need [`abi::HOST_SECURE_UI`]: check [`has`] (or refuse to
//! load with `export_vfs!(.., requires = HOST_SECURE_UI)`).
use crate::{self as abi, Job, Status, Str};
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

/// The host struct, copied size-safely (fns an older host lacks are `None`).
struct Stored(abi::Host);

// SAFETY: read-only after init; the host promises its fns + `ctx` work from any worker thread.
unsafe impl Sync for Stored {}
// SAFETY: as above.
unsafe impl Send for Stored {}

static HOST: OnceLock<Stored> = OnceLock::new();

/// The host of this plugin, stored by `cmdr_plugin_entry` (the first one if the host loads
/// the library more than once). `None` before that.
pub fn host() -> Option<&'static abi::Host> {
    HOST.get().map(|s| &s.0)
}

/// Does the host set every bit of `need` (`abi::HOST_*`)?
pub fn has(need: u64) -> bool {
    host().is_some_and(|h| h.flags & need == need)
}

/// Entry-time: store `host` and check that it sets every bit of `need`. If not, says so
/// through the host log (`name` = the plugin) and returns false (the entry then returns NULL).
///
/// # Safety
/// `host` is NULL or the live host struct with `size` readable bytes, valid until unload.
pub unsafe fn init(host: *const abi::Host, need: u64, name: &str) -> bool {
    // SAFETY: forwarded caller contract.
    let Some((h, ok)) = (unsafe { check(host, need, name) }) else {
        return need == 0;
    };
    let _ = HOST.set(Stored(h));
    ok
}

/// [`init`] without storing: the size-safe copy of `host` (None for NULL) and whether it sets
/// every bit of `need` (if not, logged through the host).
///
/// # Safety
/// As [`init`].
unsafe fn check(host: *const abi::Host, need: u64, name: &str) -> Option<(abi::Host, bool)> {
    if host.is_null() {
        return None;
    }
    // SAFETY: caller contract; fields past the host's `size` read as None / 0.
    let mut h: abi::Host = unsafe { abi::copy_prefix(host) };
    // SAFETY: as above (`flags` is read only if `size` covers it).
    h.flags = unsafe { abi::Host::flags(host) };
    let ok = h.flags & need == need;
    if !ok && let Some(log) = h.log {
        let msg = format!("plugin {name}: needs a newer Commander (host lacks {need:#x})");
        // SAFETY: host log fn; `msg` lives for the call.
        unsafe { log(h.ctx, abi::LOG_ERROR, Str::new(&msg)) };
    }
    Some((h, ok))
}

/// Field values of a submitted form: borrowed host-LOCKED memory, valid for the callback
/// only. One value per field line in spec order. Never copy a secret into a `String`.
#[derive(Clone, Copy)]
pub struct Values<'a>(pub &'a [u8]);

impl<'a> Values<'a> {
    /// Value of field `i` (spec order), empty if absent.
    pub fn get(&self, i: usize) -> &'a [u8] {
        self.0.split(|&b| b == b'\t').nth(i).unwrap_or_default()
    }

    /// A `check` field: value "1".
    pub fn checked(&self, i: usize) -> bool {
        self.get(i) == b"1"
    }
}

impl core::fmt::Debug for Values<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Values(..)") // may hold secrets
    }
}

/// Form spec builder (grammar: `cmdr_host.form` in the header). Field modifiers
/// ([`Form::default_value`], [`Form::required`], [`Form::hint`]) apply to the last field. TABs
/// and control characters in any text become spaces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Form(String);

impl Form {
    pub fn new() -> Self {
        Self(String::new())
    }

    /// The spec text sent to the host.
    pub fn spec(&self) -> &str {
        &self.0
    }

    fn push_clean(&mut self, text: &str) {
        self.0
            .extend(text.chars().map(|c| if c.is_control() { ' ' } else { c }));
    }

    fn line(mut self, parts: &[&str]) -> Self {
        if !self.0.is_empty() {
            self.0.push('\n');
        }
        for (i, p) in parts.iter().enumerate() {
            if i > 0 {
                self.0.push('\t');
            }
            self.push_clean(p);
        }
        self
    }

    /// Appends `<flag><value>` as a TAB field to the last line (none yet: ignored).
    fn flag(mut self, flag: &str, value: &str) -> Self {
        if self.0.is_empty() {
            return self;
        }
        self.0.push('\t');
        self.push_clean(flag);
        self.push_clean(value);
        self
    }

    pub fn title(self, text: &str) -> Self {
        self.line(&["title", text])
    }
    pub fn note(self, text: &str) -> Self {
        self.line(&["note", text])
    }
    pub fn text(self, key: &str, label: &str) -> Self {
        self.line(&["text", key, label])
    }
    pub fn path(self, key: &str, label: &str) -> Self {
        self.line(&["path", key, label])
    }
    /// Masked, typed into locked memory.
    pub fn secret(self, key: &str, label: &str) -> Self {
        self.line(&["secret", key, label])
    }
    /// Value "1" / "0" ([`Values::checked`]).
    pub fn check(self, key: &str, label: &str) -> Self {
        self.line(&["check", key, label])
    }
    /// Read-only `secrets[n]` with a Copy button (one-time secret display).
    pub fn show(self, key: &str, label: &str, n: usize) -> Self {
        self.line(&["show", key, label])
            .flag("secret=", &n.to_string())
    }
    /// OK only while the typed text equals `secrets[n]`.
    pub fn matches(self, key: &str, label: &str, n: usize) -> Self {
        self.line(&["match", key, label])
            .flag("secret=", &n.to_string())
    }
    /// OK only while the typed text equals `text` (type-the-name confirm).
    pub fn matches_text(self, key: &str, label: &str, text: &str) -> Self {
        self.line(&["match", key, label]).flag("=", text)
    }
    /// An extra button; its `id` reaches the callback.
    pub fn button(self, id: &str, label: &str) -> Self {
        self.line(&["button", id, label])
    }
    /// Initial value of the last field (`%CURSOR%`, `%THIS_DIR%`, `%OTHER_DIR%` expand).
    pub fn default_value(self, value: &str) -> Self {
        self.flag("default=", value)
    }
    /// The last field needs a value.
    pub fn required(self) -> Self {
        self.flag("required", "")
    }
    /// Placeholder text of the last field.
    pub fn hint(self, text: &str) -> Self {
        self.flag("hint=", text)
    }
}

/// Callback state: the closure + the last error text (lives until the next callback).
struct Cb<'f> {
    f: &'f mut dyn FnMut(&str, &Values) -> Result<(), String>,
    err: String,
}

unsafe extern "C" fn form_cb(ctx: *mut c_void, button: Str, values: Str, err: *mut Str) -> Status {
    // SAFETY: `ctx` is the `Cb` that `form` passed; the host calls back on form's thread
    // while form is blocked, so this is the only access.
    let cb = unsafe { &mut *ctx.cast::<Cb>() };
    // SAFETY: host strings, borrowed for the call.
    let (button, values) = unsafe { (button.as_str().unwrap_or(""), values.bytes()) };
    let res = catch_unwind(AssertUnwindSafe(|| (cb.f)(button, &Values(values))));
    match res {
        Ok(Ok(())) => abi::OK,
        Ok(Err(msg)) => {
            cb.err = msg;
            if !err.is_null() {
                // SAFETY: host out pointer; the text lives in `cb` until the next callback.
                unsafe { *err = Str::new(&cb.err) };
            }
            abi::INVALID
        }
        Err(_) => abi::INTERNAL,
    }
}

/// Show modal form `f` and block until it closes. `secrets` = the TAB-joined values the
/// `show` / `matches` fields refer to by index, passed to the host as is (borrowed, never
/// copied): build it in your own locked memory ([`join_secrets`] with feature `secmem`); no
/// TAB / control chars inside a value (the host refuses them: INVALID). `cb(button, values)`
/// runs on this thread for "ok" and extra buttons: `Ok` closes the form, `Err(msg)` keeps it
/// open showing `msg`. `Err(status)`: CANCELLED (Esc / `job` cancel), UNSUPPORTED (no host
/// service), INVALID (bad spec / secrets, serial plugin), INTERNAL (`cb` panicked).
/// Worker threads only; needs `threading = "concurrent"`.
pub fn form(
    f: &Form,
    secrets: &[u8],
    job: &Job,
    cb: impl FnMut(&str, &Values) -> Result<(), String>,
) -> Result<(), Status> {
    let h = host().ok_or(abi::UNSUPPORTED)?;
    form_with(h, f, secrets, job, cb)
}

/// [`form`] on host `h`.
fn form_with(
    h: &abi::Host,
    f: &Form,
    secrets: &[u8],
    job: &Job,
    mut cb: impl FnMut(&str, &Values) -> Result<(), String>,
) -> Result<(), Status> {
    let call = h.form.ok_or(abi::UNSUPPORTED)?;
    let mut state = Cb {
        f: &mut cb,
        err: String::new(),
    };
    let sec = Str {
        ptr: secrets.as_ptr(),
        len: secrets.len(),
    };
    let ctx = (&raw mut state).cast::<c_void>();
    // SAFETY: host fn; every pointer lives across the (blocking) call.
    let st = unsafe { call(h.ctx, Str::new(f.spec()), sec, job, Some(form_cb), ctx) };
    match st {
        abi::OK => Ok(()),
        st => Err(st),
    }
}

/// `secrets` TAB-joined into locked memory, for [`form`]. Values must not hold TAB / control
/// chars (the host refuses them).
#[cfg(feature = "secmem")]
pub fn join_secrets(secrets: &[&[u8]]) -> crate::secmem::SecretBytes {
    let len = secrets.iter().map(|s| s.len()).sum::<usize>() + secrets.len().saturating_sub(1);
    let mut out = crate::secmem::SecretBytes::new(len);
    let mut at = 0;
    for (i, s) in secrets.iter().enumerate() {
        let buf = out.as_mut_slice();
        if i > 0 {
            buf[at] = b'\t';
            at += 1;
        }
        buf[at..at + s.len()].copy_from_slice(s);
        at += s.len();
    }
    out
}

/// Status line message (`abi::LOG_*` level). Any thread (also inside `on_event`), non-blocking.
pub fn notify(level: i32, msg: &str) {
    if let Some(h) = host()
        && let Some(f) = h.notify
    {
        // SAFETY: host fn; `msg` lives for the call.
        unsafe { f(h.ctx, level, Str::new(msg)) };
    }
}

/// Clipboard copy cleared after 30 s, kept out of clipboard history.
pub fn clip_secret(s: &[u8]) -> Result<(), Status> {
    let h = host().ok_or(abi::UNSUPPORTED)?;
    let f = h.clip_secret.ok_or(abi::UNSUPPORTED)?;
    let text = Str {
        ptr: s.as_ptr(),
        len: s.len(),
    };
    // SAFETY: host fn; `s` lives for the call.
    match unsafe { f(h.ctx, text) } {
        abi::OK => Ok(()),
        st => Err(st),
    }
}

/// Content under `prefix` (own scheme) is unreadable now: the host closes what shows it. Any
/// thread (also inside `on_event`), non-blocking.
pub fn revoke(prefix: &str) {
    if let Some(h) = host()
        && let Some(f) = h.revoke
    {
        // SAFETY: host fn; `prefix` lives for the call.
        unsafe { f(h.ctx, Str::new(prefix)) };
    }
}

/// Show `path` (own scheme or local) in a panel (`other` = the other panel).
pub fn navigate(path: &str, other: bool) {
    if let Some(h) = host()
        && let Some(f) = h.navigate
    {
        // SAFETY: host fn; `path` lives for the call.
        unsafe { f(h.ctx, Str::new(path), u32::from(other)) };
    }
}

/// Refcounted process hardening: pair every `true` with a `false`.
pub fn secure_session(on: bool) {
    if let Some(h) = host()
        && let Some(f) = h.secure_session
    {
        // SAFETY: host fn.
        unsafe { f(h.ctx, i32::from(on)) };
    }
}

/// A host event (`abi::EV_*`).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Panic key: lock everything now.
    Lock,
    /// The system sleeps when `on_event` returns: wipe first.
    Sleep,
    ScreenLock,
    Exit,
    /// Unload / disable / uninstall: lock, wipe, stop timers.
    Unload,
    /// The user works on mount `path` (secure editor typing), at most once per 30 s.
    Activity,
}

impl Event {
    /// `None` for an unknown (newer) event: ignore it.
    pub fn from_raw(ev: i32) -> Option<Self> {
        Some(match ev {
            abi::EV_LOCK => Self::Lock,
            abi::EV_SLEEP => Self::Sleep,
            abi::EV_SCREEN_LOCK => Self::ScreenLock,
            abi::EV_EXIT => Self::Exit,
            abi::EV_UNLOAD => Self::Unload,
            abi::EV_ACTIVITY => Self::Activity,
            _ => return None,
        })
    }
}

/// Host events (`cmdr_plugin.events`, exported by `glue::events::<E>()` + `export_vfs!`).
/// `on_event` must be quick, never block on the user, never call [`form`] ([`notify`] and
/// [`revoke`] are fine); it runs on ANY thread (UI, OS callbacks), also concurrently with vfs
/// calls.
pub trait Events {
    fn on_event(ev: Event, path: &str);
}

unsafe extern "C" fn on_event<E: Events>(ev: i32, path: Str) {
    let Some(ev) = Event::from_raw(ev) else {
        return;
    };
    // SAFETY: host string, borrowed for the call.
    let path = unsafe { path.as_str() }.unwrap_or("");
    // Never unwind into the host (an OS callback thread).
    let _ = catch_unwind(|| E::on_event(ev, path));
}

/// The events vtable for `E` (`export_vfs!(T, vtable, commands, glue::events::<E>())`).
pub const fn events<E: Events>() -> abi::Events {
    abi::Events {
        size: size_of::<abi::Events>() as u32,
        on_event: Some(on_event::<E>),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_spec_renders_lines_and_flags() {
        let f = Form::new()
            .title("Unlock\tvault")
            .note("Type the passphrase.")
            .secret("pass", "Passphrase")
            .required()
            .hint("at least 12 chars")
            .text("name", "Name")
            .default_value("%CURSOR%")
            .check("tpm", "Use TPM")
            .show("rk", "Recovery key", 0)
            .matches("rk2", "Type it again", 0)
            .matches_text("confirm", "Type the name", "my\nvault")
            .path("dir", "Folder")
            .button("forgot", "Forgot passphrase?");
        let want = [
            "title\tUnlock vault",
            "note\tType the passphrase.",
            "secret\tpass\tPassphrase\trequired\thint=at least 12 chars",
            "text\tname\tName\tdefault=%CURSOR%",
            "check\ttpm\tUse TPM",
            "show\trk\tRecovery key\tsecret=0",
            "match\trk2\tType it again\tsecret=0",
            "match\tconfirm\tType the name\t=my vault",
            "path\tdir\tFolder",
            "button\tforgot\tForgot passphrase?",
        ];
        assert_eq!(f.spec(), want.join("\n"));
        assert_eq!(Form::new().spec(), "");
    }

    #[test]
    fn values_split_by_field() {
        let v = Values(b"secret pass\t\t1\tx");
        assert_eq!(v.get(0), b"secret pass");
        assert_eq!(v.get(1), b"");
        assert!(v.checked(2) && !v.checked(3) && !v.checked(1));
        assert_eq!(v.get(4), b"", "past the end");
        assert_eq!(Values(b"").get(0), b"");
        assert_eq!(format!("{v:?}"), "Values(..)", "never prints secrets");
    }

    #[test]
    fn events_map_known_and_ignore_unknown() {
        assert_eq!(Event::from_raw(abi::EV_LOCK), Some(Event::Lock));
        assert_eq!(Event::from_raw(abi::EV_SLEEP), Some(Event::Sleep));
        assert_eq!(
            Event::from_raw(abi::EV_SCREEN_LOCK),
            Some(Event::ScreenLock)
        );
        assert_eq!(Event::from_raw(abi::EV_EXIT), Some(Event::Exit));
        assert_eq!(Event::from_raw(abi::EV_UNLOAD), Some(Event::Unload));
        assert_eq!(Event::from_raw(abi::EV_ACTIVITY), Some(Event::Activity));
        assert_eq!(Event::from_raw(0), None);
        assert_eq!(Event::from_raw(99), None);
    }

    #[test]
    fn on_event_trampoline_never_unwinds() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SEEN: AtomicUsize = AtomicUsize::new(0);
        struct E;
        impl Events for E {
            fn on_event(ev: Event, path: &str) {
                assert_eq!(path, "vault://a");
                match ev {
                    Event::Exit => panic!("boom"),
                    _ => SEEN.fetch_add(1, Ordering::Relaxed),
                };
            }
        }
        let vt = events::<E>();
        let f = vt.on_event.unwrap();
        // SAFETY: our own trampoline; the path lives for the call.
        unsafe {
            f(abi::EV_LOCK, Str::new("vault://a"));
            f(abi::EV_EXIT, Str::new("vault://a")); // panics inside: caught
            f(77, Str::new("vault://a")); // unknown: ignored
        }
        assert_eq!(SEEN.load(Ordering::Relaxed), 1);
    }

    /// `form_cb` maps the closure result to the ABI: OK, INVALID + *err, INTERNAL on panic.
    #[test]
    fn form_callback_statuses() {
        let mut seen = Vec::new();
        let mut f = |b: &str, v: &Values| {
            seen.push((b.to_owned(), v.get(1).to_vec()));
            match b {
                "ok" => Ok(()),
                "boom" => panic!("x"),
                _ => Err("wrong passphrase".to_owned()),
            }
        };
        let mut state = Cb {
            f: &mut f,
            err: String::new(),
        };
        let ctx = (&raw mut state).cast::<c_void>();
        let mut err = Str::EMPTY;
        // SAFETY: `state` outlives the calls; strings are live literals.
        unsafe {
            assert_eq!(
                form_cb(ctx, Str::new("ok"), Str::new("a\tb"), &mut err),
                abi::OK
            );
            let st = form_cb(ctx, Str::new("retry"), Str::new("a\tc"), &mut err);
            assert_eq!(st, abi::INVALID);
            assert_eq!(err.as_str(), Some("wrong passphrase"));
            let st = form_cb(ctx, Str::new("boom"), Str::EMPTY, core::ptr::null_mut());
            assert_eq!(st, abi::INTERNAL);
        }
        drop(state);
        assert_eq!(seen[0], ("ok".to_owned(), b"b".to_vec()));
        assert_eq!(seen[1].1, b"c");
    }

    /// `requires = HOST_SECURE_UI`: refused (and logged) by a host without the flag, also by
    /// an older host whose struct ends before `flags` or before the secure fns; the copy never
    /// reads past the host's `size`. Uses `check`, not `init`: no global HOST is touched, so
    /// this test is independent of the one entry test that stores a host (glue::tests).
    #[test]
    fn check_requires_flags_and_copies_size_safely() {
        use std::sync::Mutex;
        static LOGGED: Mutex<Vec<String>> = Mutex::new(Vec::new());
        unsafe extern "C" fn log(_: *mut c_void, _: i32, m: Str) {
            // SAFETY: live for the call.
            let m = String::from_utf8_lossy(unsafe { m.bytes() }).into_owned();
            LOGGED.lock().unwrap().push(m);
        }
        unsafe extern "C" fn clip(_: *mut c_void, _: Str) -> Status {
            abi::OK
        }
        let mk = |size: usize, flags| abi::Host {
            size: size as u32,
            log: Some(log),
            flags,
            clip_secret: Some(clip),
            ..Default::default()
        };
        let need = abi::HOST_SECURE_UI;
        let full = size_of::<abi::Host>();
        let pre_flags = std::mem::offset_of!(abi::Host, flags);
        let pre_secure = std::mem::offset_of!(abi::Host, form);
        // SAFETY: live host structs (their size says how much is readable) or NULL.
        let ok = |h: *const abi::Host, need, name| unsafe { check(h, need, name) }.map(|r| r.1);
        assert_eq!(
            ok(&mk(full, abi::HOST_REMOVE_IS_ACTION), need, "vault"),
            Some(false)
        );
        assert_eq!(
            ok(&mk(pre_flags, need), need, "vault"),
            Some(false),
            "flags not read"
        );
        assert_eq!(ok(&mk(full, need | 1), need, "vault"), Some(true));
        assert_eq!(ok(core::ptr::null(), need, "vault"), None);
        // SAFETY: as above.
        let (old, ok_old) = unsafe { check(&mk(pre_secure, 1), 0, "memfs") }.unwrap();
        assert!(ok_old && old.log.is_some() && old.flags == 1);
        assert!(old.clip_secret.is_none(), "past the old host's size");
        let logged = LOGGED.lock().unwrap();
        assert_eq!(logged.len(), 2, "{logged:?}");
        assert!(logged[0].contains("plugin vault: needs a newer Commander"));
    }

    /// `form` end to end against a fake host `form` fn: ctx, job and the secrets buffer reach
    /// the host unchanged (the very caller buffer: no copy), the callback runs, and statuses map.
    #[test]
    fn form_round_trip_with_fake_host() {
        use std::sync::Mutex;
        /// (ctx, job, secrets ptr, secrets len, spec) seen by the fake host.
        type Seen = (usize, usize, usize, usize, String);
        static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
        unsafe extern "C" fn fake(
            ctx: *mut c_void,
            spec: Str,
            secrets: Str,
            job: *const Job,
            cb: Option<abi::FormCb>,
            cb_ctx: *mut c_void,
        ) -> Status {
            // SAFETY: live for the call.
            let spec_s = unsafe { spec.as_str() }.unwrap().to_owned();
            SEEN.lock().unwrap().push((
                ctx as usize,
                job as usize,
                secrets.ptr as usize,
                secrets.len,
                spec_s.clone(),
            ));
            if spec_s.contains("cancel") {
                return abi::CANCELLED;
            }
            let cb = cb.unwrap();
            let mut err = Str::EMPTY;
            // SAFETY: the SDK's callback with its own ctx; live strings.
            unsafe {
                let st = cb(cb_ctx, Str::new("ok"), Str::new("bad"), &mut err);
                assert_eq!((st, err.as_str()), (abi::INVALID, Some("wrong")));
                cb(cb_ctx, Str::new("ok"), Str::new("good"), &mut err)
            }
        }
        let h = abi::Host {
            ctx: 0x5a as *mut c_void,
            form: Some(fake),
            ..Default::default()
        };
        let secrets = b"rk1\trk2".to_vec();
        let job = Job::NONE;
        let f = Form::new().title("t").secret("p", "Passphrase");
        let mut tries = 0;
        let res = form_with(&h, &f, &secrets, &job, |b, v| {
            tries += 1;
            assert_eq!(b, "ok");
            match v.get(0) {
                b"good" => Ok(()),
                _ => Err("wrong".into()),
            }
        });
        assert_eq!((res, tries), (Ok(()), 2));
        let cancelled = form_with(&h, &Form::new().title("cancel"), b"", &job, |_, _| Ok(()));
        assert_eq!(cancelled, Err(abi::CANCELLED));
        let no_fn = abi::Host::default();
        assert_eq!(
            form_with(&no_fn, &f, b"", &job, |_, _| Ok(())),
            Err(abi::UNSUPPORTED)
        );
        let seen = SEEN.lock().unwrap();
        let (ctx, jobp, sp, sl, spec) = &seen[0];
        assert_eq!((*ctx, *jobp), (0x5a, &raw const job as usize));
        assert_eq!(
            (*sp, *sl),
            (secrets.as_ptr() as usize, secrets.len()),
            "no copy"
        );
        assert_eq!(spec, f.spec());
        assert_eq!(seen.len(), 2);
    }

    #[cfg(feature = "secmem")]
    #[test]
    fn join_secrets_into_locked_memory() {
        let j = join_secrets(&[b"a1", b"", b"c33"]);
        assert_eq!(j.as_slice(), b"a1\t\tc33");
        assert_eq!(join_secrets(&[]).as_slice(), b"");
        assert_eq!(join_secrets(&[b"x"]).as_slice(), b"x");
    }

    #[test]
    fn flag_without_a_field_is_ignored() {
        assert_eq!(Form::new().required().hint("h").spec(), "");
    }
}

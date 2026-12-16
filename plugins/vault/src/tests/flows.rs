//! The plugin against a fake host (secure UI): the flow map's forms, revoke / notify /
//! navigate / secure_session calls, every event, the idle lock, and the C ABI vtable end to
//! end (the plugin_conformance pattern; the real host can't load it until it sets
//! HOST_SECURE_UI). Process-global state (registry, fake host): under `TEST_LOCK`.
use super::{PASS, TEST_LOCK, ls};
use crate::fs::{NEW_VAULT, VaultFs};
use crate::{actions, life, registry};
use commander_plugin_abi::host::{Event, Events};
use commander_plugin_abi::{self as abi, Entry, Handle, Job, Status, Str};
use std::collections::VecDeque;
use std::ffi::c_void;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

/// What the fake host saw.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Call {
    /// A form shown: its spec and the `secrets` it got.
    Form(String, String),
    /// The callback refused the values (the form stays open showing this).
    Refused(String),
    Revoke(String),
    Notify(String),
    Navigate(String, bool),
    Session(bool),
    Clip(String),
}

/// The user's answer to the form shown next: Esc, or a button with TAB-joined values.
enum Reply {
    /// Esc pressed at once (no user would be that fast: the form "closed by itself").
    Esc,
    /// Esc after the user looked at the form a while.
    SlowEsc,
    /// Something happens elsewhere (another window) while the form is open, then Esc.
    DoThenEsc(Box<dyn FnOnce() + Send>),
    Press(&'static str, String),
    /// Press, and whatever the callback says the form then fails with this status (the
    /// host closed it: exit, a crash of the dialog...).
    PressThenFail(&'static str, String, Status),
}

static CALLS: Mutex<Vec<Call>> = Mutex::new(Vec::new());
static SCRIPT: Mutex<VecDeque<Reply>> = Mutex::new(VecDeque::new());

fn rec(c: Call) {
    CALLS.lock().unwrap().push(c);
}

/// SAFETY of every fake: the plugin passes live `Str`s for the call.
fn s(x: Str) -> String {
    // SAFETY: see above.
    String::from_utf8_lossy(unsafe { x.bytes() }).into_owned()
}

unsafe extern "C" fn form(
    _: *mut c_void,
    spec: Str,
    secrets: Str,
    _: *const Job,
    cb: Option<abi::FormCb>,
    cb_ctx: *mut c_void,
) -> Status {
    rec(Call::Form(s(spec), s(secrets)));
    loop {
        let Some(reply) = SCRIPT.lock().unwrap().pop_front() else {
            return abi::CANCELLED; // nothing scripted: closed at once
        };
        let (button, values, then) = match reply {
            Reply::Esc => return abi::CANCELLED,
            Reply::DoThenEsc(f) => {
                f();
                return abi::CANCELLED;
            }
            Reply::SlowEsc => {
                std::thread::sleep(std::time::Duration::from_millis(300));
                return abi::CANCELLED;
            }
            Reply::Press(b, v) => (b, v, None),
            Reply::PressThenFail(b, v, st) => (b, v, Some(st)),
        };
        let Some(cb) = cb else { return abi::OK };
        let mut err = Str::EMPTY;
        // SAFETY: the plugin's callback with its ctx; live strings.
        let st = unsafe { cb(cb_ctx, Str::new(button), Str::new(&values), &mut err) };
        if let Some(fail) = then {
            return fail;
        }
        if st != abi::INVALID {
            return st;
        }
        rec(Call::Refused(s(err)));
    }
}

unsafe extern "C" fn notify(_: *mut c_void, _: i32, msg: Str) {
    rec(Call::Notify(s(msg)));
}
unsafe extern "C" fn log(_: *mut c_void, _: i32, _: Str) {}
unsafe extern "C" fn revoke(_: *mut c_void, prefix: Str) {
    rec(Call::Revoke(s(prefix)));
}
unsafe extern "C" fn navigate(_: *mut c_void, path: Str, flags: u32) {
    rec(Call::Navigate(s(path), flags == 1));
}
unsafe extern "C" fn session(_: *mut c_void, on: i32) {
    rec(Call::Session(on == 1));
}
unsafe extern "C" fn clip(_: *mut c_void, t: Str) -> Status {
    rec(Call::Clip(s(t)));
    abi::OK
}

/// The plugin as the host sees it (entry called once with the fake host).
fn plugin() -> &'static abi::Plugin {
    struct P(*const abi::Plugin);
    // SAFETY: points at the plugin's immutable static.
    unsafe impl Send for P {}
    // SAFETY: as above.
    unsafe impl Sync for P {}
    static ENTRY: OnceLock<P> = OnceLock::new();
    let p = ENTRY.get_or_init(|| {
        let h = abi::Host {
            log: Some(log),
            flags: abi::HOST_SECURE_UI,
            form: Some(form),
            notify: Some(notify),
            clip_secret: Some(clip),
            revoke: Some(revoke),
            navigate: Some(navigate),
            secure_session: Some(session),
            ..Default::default()
        };
        // SAFETY: a live host struct; the entry copies what it keeps.
        P(unsafe { crate::cmdr_plugin_entry(abi::CMDR_ABI, &h) })
    });
    assert!(!p.0.is_null(), "a secure UI host is accepted");
    // SAFETY: the plugin's static.
    unsafe { &*p.0 }
}

/// Test setup: the fake host installed, its records cleared, `TEST_LOCK` held.
fn setup() -> MutexGuard<'static, ()> {
    let g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    plugin();
    life::sync_session(); // fresh: earlier tests may have locked without a worker sync
    CALLS.lock().unwrap().clear();
    SCRIPT.lock().unwrap().clear();
    life::reset_exiting();
    g
}

/// How many forms whose spec contains `part` were shown.
fn forms_with(part: &str) -> usize {
    calls()
        .iter()
        .filter(|c| matches!(c, Call::Form(s, _) if s.contains(part)))
        .count()
}

fn script(replies: impl IntoIterator<Item = Reply>) {
    SCRIPT.lock().unwrap().extend(replies);
}

fn ok(values: &str) -> Reply {
    Reply::Press("ok", values.to_owned())
}

fn calls() -> Vec<Call> {
    CALLS.lock().unwrap().clone()
}

fn run(fs: &VaultFs, path: &str, id: &str) -> Result<(), (Status, String)> {
    actions::run(fs, path, id, &Job::NONE)
        .expect("known action")
        .map_err(|e| (e.status, e.msg))
}

fn root() -> VaultFs {
    VaultFs::mount("")
}

/// Do we hold a `secure_session` reference (after a sync on this thread)?
fn hardened() -> bool {
    life::sync_session();
    life::session_held()
}

#[test]
fn entry_refuses_a_host_without_secure_ui() {
    let _g = setup();
    let old = abi::Host {
        flags: abi::HOST_REMOVE_IS_ACTION,
        ..Default::default()
    };
    // SAFETY: a live host struct for the call.
    let p = unsafe { crate::cmdr_plugin_entry(abi::CMDR_ABI, &old) };
    assert!(p.is_null(), "an older host is refused");
    let p = plugin();
    assert!(!p.events.is_null() && !p.commands.is_null());
    // SAFETY: the plugin's static vtable.
    let v = unsafe { &*p.vfs };
    assert!(v.copy.is_some() && v.properties.is_some() && v.dir_size.is_some());
}

/// New -> recovery key -> lock -> passwd while locked -> recover -> export (locked) ->
/// import -> forget -> add -> delete, as the flow map says.
#[test]
fn every_flow_through_forms() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("vaults");
    let par = parent.display().to_string();
    let name = "FlowVault";

    // New: a short passphrase is refused in place, then created; recovery key shown once.
    script([
        ok(&format!("{par}\t{name}\tshort\tshort\t0")),
        ok(&format!("{par}\t{name}\t{PASS}\t{PASS}x\t0")),
        ok(&format!("{par}\t{name}\t{PASS}\t{PASS}\t0")),
        ok(""),
    ]);
    run(&root(), NEW_VAULT, "new").unwrap();
    let c = calls();
    let Call::Form(spec, secrets) = &c[0] else {
        panic!("{c:?}")
    };
    assert!(
        spec.starts_with("title\tNew vault\npath\tfolder\t"),
        "{spec}"
    );
    assert_eq!(secrets, "");
    assert!(matches!(&c[1], Call::Refused(m) if m.contains("12 characters")));
    assert!(matches!(&c[2], Call::Refused(m) if m.contains("differ")));
    let mut rk_form = c.iter().filter_map(|c| match c {
        Call::Form(spec, sec) if spec.contains("\nshow\tkey\t") => Some(sec.clone()),
        _ => None,
    });
    let rk_secrets = rk_form.next_back().expect("recovery key form");
    let (rk, last) = rk_secrets.split_once('\t').unwrap();
    assert_eq!(rk.split('-').count(), 13);
    assert_eq!(rk.rsplit('-').next(), Some(last));
    assert!(c.contains(&Call::Navigate(format!("vault://{name}"), false)));
    assert!(registry::is_unlocked(name));
    assert!(registry::refresh().iter().any(|k| k.name == name));
    assert!(hardened(), "hardened while unlocked");
    assert!(calls().contains(&Call::Session(true)));
    // No passphrase ever reaches the host outside the form values.
    assert!(!c.iter().any(|c| format!("{c:?}").contains(PASS)));

    // Actions per row state.
    let ids = |fs: &VaultFs, p: &str| -> Vec<String> {
        actions::list(fs, p).into_iter().map(|a| a.id).collect()
    };
    assert_eq!(ids(&root(), NEW_VAULT), ["new"]);
    assert_eq!(ids(&root(), ""), ["new", "add", "import"]);
    assert_eq!(ids(&root(), name)[0], "lock");
    assert!(ids(&root(), name).contains(&"delete".to_owned()));
    assert!(!ids(&VaultFs::mount(name), "a/b").contains(&"delete".to_owned()));

    // Lock: wiped, revoked, hardening dropped.
    CALLS.lock().unwrap().clear();
    run(&VaultFs::mount(name), "some/file", "lock").unwrap();
    assert!(!registry::is_unlocked(name));
    let c = calls();
    assert!(c.contains(&Call::Revoke(format!("vault://{name}"))));
    assert!(c.contains(&Call::Session(false)));
    assert_eq!(ids(&root(), name)[0], "recover");

    // Passwd while locked: a wrong current one is refused in place; stays locked.
    let new_pass = "a brand new passphrase";
    script([
        ok(&format!("wrong passphrase!\t{new_pass}\t{new_pass}")),
        ok(&format!("{PASS}\t{new_pass}\t{new_pass}")),
    ]);
    run(&root(), name, "passwd").unwrap();
    assert!(
        calls()
            .iter()
            .any(|c| matches!(c, Call::Refused(m) if m.contains("wrong")))
    );
    assert!(!registry::is_unlocked(name), "locked again after");
    assert!(matches!(
        registry::unlock(name, PASS),
        Err(crate::Error::WrongKey)
    ));

    // Recover with the key shown at creation; sets another passphrase.
    let third = "the third passphrase";
    script([
        ok(&format!("NOT-A-KEY\t{third}\t{third}\t0")),
        ok(&format!("{}\t{third}\t{third}\t0", rk.to_lowercase())),
    ]);
    run(&root(), name, "recover").unwrap();
    assert!(
        calls()
            .iter()
            .any(|c| matches!(c, Call::Refused(m) if m.contains("recovery key")))
    );
    assert!(registry::is_unlocked(name));
    registry::with(name, |v| v.write("doc.txt", b"plain words")).unwrap();
    life::lock_one(name);

    // Export while locked: the passphrase is asked in the same form; locked again after.
    let bak = tmp.path().join("out").join("b");
    std::fs::create_dir_all(bak.parent().unwrap()).unwrap();
    let bpass = "backup password 1";
    script([ok(&format!("{third}\t{}\t{bpass}\t{bpass}", bak.display()))]);
    run(&root(), name, "export").unwrap();
    let c = calls();
    let export_spec = c.iter().rev().find_map(|c| match c {
        Call::Form(s, _) => Some(s.clone()),
        _ => None,
    });
    assert!(
        export_spec
            .unwrap()
            .contains("default=%OTHER_DIR%/FlowVault.cvbak")
    );
    assert!(bak.with_extension("cvbak").is_file());
    assert!(!registry::is_unlocked(name));

    // Import the backup as a new vault, then its own recovery key.
    let imported = "FlowImported";
    script([
        ok(&format!(
            "{}\twrong backup pw\t{imported}\t{par}\t{PASS}\t{PASS}\t0",
            bak.with_extension("cvbak").display()
        )),
        ok(&format!(
            "{}\t{bpass}\t{imported}\t{par}\t{PASS}\t{PASS}\t0",
            bak.with_extension("cvbak").display()
        )),
        ok(""),
    ]);
    run(&root(), "", "import").unwrap();
    assert!(
        calls()
            .iter()
            .any(|c| matches!(c, Call::Refused(m) if m.contains("backup password")))
    );
    assert_eq!(
        &*registry::with(imported, |v| v.read("doc.txt", 100)).unwrap(),
        b"plain words"
    );
    assert!(calls().contains(&Call::Navigate(format!("vault://{imported}"), false)));

    // Forget (files stay), then Add it back (name from the folder).
    let folder = registry::folder_of(imported).unwrap();
    script([ok("")]);
    run(&root(), imported, "forget").unwrap();
    assert!(!registry::is_unlocked(imported));
    assert!(!registry::refresh().iter().any(|k| k.name == imported));
    assert!(folder.join("vault.hdr").is_file(), "files stay");
    script([ok(&format!("{}\t", folder.display()))]);
    run(&root(), "", "add").unwrap();
    assert!(registry::refresh().iter().any(|k| k.name == imported));

    // Show folder / properties / open.
    CALLS.lock().unwrap().clear();
    run(&root(), imported, "show_folder").unwrap();
    assert!(calls().contains(&Call::Navigate(folder.display().to_string(), true)));
    script([ok("")]);
    run(&root(), imported, "properties").unwrap();
    assert!(matches!(&calls()[1], Call::Form(s, _) if s.contains("note\tState: locked")));
    run(&root(), "", "open").unwrap();
    assert!(calls().contains(&Call::Navigate("vault://".into(), false)));
    assert_eq!(
        run(&root(), "", "lock").unwrap_err().0,
        abi::INVALID,
        "no vault selected"
    );

    // Delete: the type-the-name form; "Only remove from list" forgets instead.
    script([Reply::Press("forget", String::new())]);
    run(&root(), imported, "delete").unwrap();
    assert!(!registry::refresh().iter().any(|k| k.name == imported));
    assert!(folder.join("vault.hdr").is_file());
    registry::add_known(imported, &folder).unwrap();
    // A vault open elsewhere is refused in place (InUse); Esc then.
    let other = crate::UnlockedVault::unlock(&folder, PASS).unwrap();
    script([ok(imported), Reply::Esc]);
    let e = run(&root(), imported, "delete").unwrap_err();
    assert_eq!(e.0, abi::CANCELLED);
    assert!(
        calls()
            .iter()
            .any(|c| matches!(c, Call::Refused(m) if m.contains("another Commander")))
    );
    drop(other);
    let c0 = calls().len();
    script([ok(imported)]);
    run(&root(), imported, "delete").unwrap();
    let c = &calls()[c0..];
    let Call::Form(spec, _) = &c[0] else {
        panic!("{c:?}")
    };
    assert!(spec.contains(&format!(
        "match\tconfirm\tType the vault name to confirm\t={imported}"
    )));
    assert!(spec.contains("button\texport\t") && spec.contains("button\tforget\t"));
    assert!(!folder.exists(), "deleted for good");
    assert!(c.contains(&Call::Revoke(format!("vault://{imported}"))));
    assert!(!registry::refresh().iter().any(|k| k.name == imported));

    registry::forget(name).unwrap();
    assert!(!hardened(), "released once all are locked");
}

/// Every locking event wipes all vaults synchronously and revokes them; ACTIVITY counts as
/// use; the idle check locks when due. Also through the exported C trampoline.
#[test]
fn events_lock_and_wipe_and_idle_locks() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = ("EvVaultA", "EvVaultB");
    registry::create(tmp.path(), a, PASS, false).unwrap();
    registry::create(tmp.path(), b, PASS, false).unwrap();
    for ev in [
        Event::Lock,
        Event::Sleep,
        Event::ScreenLock,
        Event::Exit,
        Event::Unload,
    ] {
        registry::unlock(a, PASS).unwrap();
        registry::unlock(b, PASS).unwrap();
        let held = registry::slot(a).unwrap();
        CALLS.lock().unwrap().clear();
        <life::Ev as Events>::on_event(ev, "");
        assert!(
            held.vault.lock().unwrap().is_none(),
            "{ev:?}: keys wiped on return"
        );
        assert!(!registry::any_unlocked(), "{ev:?}");
        let c = calls();
        for n in [a, b] {
            assert!(c.contains(&Call::Revoke(format!("vault://{n}"))), "{ev:?}");
        }
        assert!(
            !c.iter().any(|c| matches!(c, Call::Form(..))),
            "never a form"
        );
    }
    // Through the C ABI hook (what the host calls), UNLOAD.
    registry::unlock(a, PASS).unwrap();
    let held = registry::slot(a).unwrap();
    // SAFETY: the plugin's events vtable; a live path string.
    unsafe {
        let ev = &*plugin().events;
        ev.on_event.unwrap()(abi::EV_UNLOAD, Str::new(""));
        ev.on_event.unwrap()(99, Str::new("")); // unknown: ignored
    }
    assert!(held.vault.lock().unwrap().is_none() && !registry::is_unlocked(a));
    drop(held);

    // ACTIVITY on a vault counts as use (the idle clock restarts).
    registry::unlock(a, PASS).unwrap();
    let before = registry::last_activity().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    <life::Ev as Events>::on_event(Event::Activity, &format!("vault://{a}/notes.txt"));
    assert!(registry::last_activity().unwrap() > before);

    // Idle: not due now; due an hour later -> all locked and revoked.
    let now = std::time::Instant::now();
    assert!(life::expire_if_idle(now, 60).is_empty());
    assert!(registry::is_unlocked(a));
    CALLS.lock().unwrap().clear();
    let later = now + std::time::Duration::from_secs(61 * 60);
    assert_eq!(life::expire_if_idle(later, 60), [a]);
    assert!(!registry::is_unlocked(a));
    assert!(calls().contains(&Call::Revoke(format!("vault://{a}"))));
    assert!(!hardened());
    registry::forget(a).unwrap();
    registry::forget(b).unwrap();
}

/// A vault whose recovery key was not confirmed is gone everywhere: no folder, not listed,
/// not unlocked, not hardened, never navigated to.
fn assert_discarded(name: &str, folder: &Path) {
    assert!(!folder.exists(), "{name}: folder removed");
    assert!(
        !registry::refresh().iter().any(|k| k.name == name),
        "{name}: listed"
    );
    assert!(!registry::is_unlocked(name), "{name}: unlocked");
    assert!(!hardened(), "{name}: hardened");
    let nav = Call::Navigate(format!("vault://{name}"), false);
    assert!(!calls().contains(&nav), "{name}: navigated");
}

/// Script `first` (the new / import form's press, the form then failing) and `then` (the
/// recovery form), run `id`: (its result, how many recovery forms were shown).
fn run_made(
    id: &str,
    first: String,
    then: Vec<Reply>,
    job: &Job,
) -> (commander_plugin_abi::glue::Result<()>, usize) {
    let key_forms = || forms_with("\nshow\tkey\t");
    let mut r = vec![Reply::PressThenFail("ok", first, abi::IO)];
    r.extend(then);
    script(r);
    let before = key_forms();
    let res = actions::run(&root(), if id == "new" { NEW_VAULT } else { "" }, id, job).unwrap();
    SCRIPT.lock().unwrap().clear(); // replies the plugin did not ask for
    (res, key_forms() - before)
}

fn slow(n: usize) -> Vec<Reply> {
    (0..n).map(|_| Reply::SlowEsc).collect()
}

/// The recovery key form is shown again after Esc (shown only once), at most 3 times, never
/// when it closed at once (no user: exit, NULL job), when the job is cancelled or after
/// EXIT / UNLOAD. Only a confirmed key keeps the vault (also when the form failed after the
/// press); every other end rolls it back.
#[test]
fn recovery_key_form_reshows_on_esc_and_unconfirmed_vaults_are_rolled_back() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let par = tmp.path().display().to_string();
    let new_values = |name: &str| format!("{par}\t{name}\t{PASS}\t{PASS}\t0");
    let folder = |name: &str| tmp.path().join(format!("{name}.cvault"));
    // Esc twice (a user), then confirmed: kept, navigated.
    let mut then = slow(2);
    then.push(ok(""));
    let (r, shows) = run_made("new", new_values("EscA"), then, &Job::NONE);
    assert!(r.is_ok() && shows == 3, "{r:?} {shows}");
    assert!(registry::is_unlocked("EscA") && folder("EscA").join("vault.hdr").is_file());
    assert!(calls().contains(&Call::Navigate("vault://EscA".into(), false)));
    life::lock_one("EscA");
    registry::forget("EscA").unwrap();
    life::sync_session();
    // Every stop reason: not confirmed -> rolled back.
    let cancelled_flag = std::sync::atomic::AtomicBool::new(true);
    let cancelled_job = Job {
        cancel: (&raw const cancelled_flag).cast(),
        ..Job::NONE
    };
    for (name, then, job, exiting, want_shows) in [
        ("EscCap", slow(5), &Job::NONE, false, 4),
        ("EscFast", Vec::new(), &Job::NONE, false, 1),
        ("EscJob", slow(3), &cancelled_job, false, 1),
        ("EscExit", slow(3), &Job::NONE, true, 1),
    ] {
        if exiting {
            <life::Ev as Events>::on_event(Event::Exit, "");
        }
        let (r, shows) = run_made("new", new_values(name), then, job);
        life::reset_exiting();
        let e = r.unwrap_err();
        assert_eq!(e.status, abi::CANCELLED, "{name}");
        assert_eq!(shows, want_shows, "{name}");
        assert_discarded(name, &folder(name));
        assert!(calls().iter().any(
            |c| matches!(c, Call::Notify(m) if m == &format!("Vault {name} not created: recovery key not confirmed"))
        ));
    }
}

/// The rollback deletes only the folder this run made, and only while the name still points
/// at it: another window forgetting it and adding another vault under the same name while
/// the recovery form is open leaves that other vault alone.
#[test]
fn rollback_spares_a_name_pointed_elsewhere_meanwhile() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let other = tmp.path().join("other");
    std::fs::create_dir(&other).unwrap();
    registry::create(&other, "Elsewhere", PASS, false).unwrap();
    let other_folder = registry::folder_of("Elsewhere").unwrap();
    life::lock_one("Elsewhere");
    registry::forget("Elsewhere").unwrap();
    let repoint = Box::new(move || {
        registry::forget("Repoint").unwrap();
        registry::add_known("Repoint", &other_folder).unwrap();
    });
    let par = tmp.path().display().to_string();
    let (r, _) = run_made(
        "new",
        format!("{par}\tRepoint\t{PASS}\t{PASS}\t0"),
        vec![Reply::DoThenEsc(repoint)],
        &Job::NONE,
    );
    assert_eq!(r.unwrap_err().status, abi::CANCELLED);
    let ours = tmp.path().join("Repoint.cvault");
    assert!(ours.is_dir(), "not provably ours any more: left on disk");
    let want = format!(
        "Vault Repoint not created; leftover folder {} can be deleted",
        ours.display()
    );
    assert!(calls().contains(&Call::Notify(want)), "{:?}", calls());
    let other_folder = registry::folder_of("Repoint").unwrap();
    assert!(other_folder.ends_with("Elsewhere.cvault"), "still listed");
    assert!(
        other_folder.join("vault.hdr").is_file(),
        "the other vault is untouched"
    );
    registry::unlock("Repoint", PASS).unwrap();
    life::lock_one("Repoint");
    registry::forget("Repoint").unwrap();
    assert!(!hardened());
}

/// A listed vault folder that is a link / junction is never deleted by a rollback.
#[test]
fn rollback_refuses_a_linked_folder() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    registry::create(tmp.path(), "LinkTarget", PASS, false).unwrap();
    let target = registry::folder_of("LinkTarget").unwrap();
    life::lock_one("LinkTarget");
    registry::forget("LinkTarget").unwrap();
    life::sync_session();
    let link = tmp.path().join("link.cvault");
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&target, &link).is_ok();
    #[cfg(windows)]
    let made = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .output()
        .is_ok_and(|o| o.status.success());
    #[cfg(not(any(unix, windows)))]
    let made = false;
    if !made {
        return; // no links here: nothing to prove
    }
    registry::add_known("Linked", &link).unwrap();
    let e = registry::discard_new("Linked", &link, true).unwrap_err();
    assert!(e.to_string().contains("link"), "{e}");
    assert!(
        target.join("vault.hdr").is_file(),
        "the target is untouched"
    );
    assert!(!registry::refresh().iter().any(|k| k.name == "Linked"));
}

/// A backup of a small vault (its own folder, forgotten after): the `.cvbak` path.
fn backup_file(dir: &Path) -> std::path::PathBuf {
    registry::create(dir, "BakSrc", PASS, false).unwrap();
    registry::with("BakSrc", |v| v.write("doc.txt", b"from the backup")).unwrap();
    let bak = dir.join("src.cvbak");
    registry::export_backup("BakSrc", &bak, "backup password 1", &|| false).unwrap();
    life::lock_one("BakSrc");
    registry::forget("BakSrc").unwrap();
    life::sync_session();
    bak
}

/// Import into a parent that holds other files: confirmed = created next to them; not
/// confirmed = only the vault's own new folder goes (the parent, its files and a parent
/// the import made stay). Add of an existing vault folder shows no key, is never rolled
/// back, and forget leaves the disk alone. An existing `<name>.cvault` target is refused for
/// new and import, untouched and not remembered.
#[test]
fn import_add_and_the_existing_folder_guard() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let bak = backup_file(tmp.path());
    let parent = tmp.path().join("parent");
    std::fs::create_dir(&parent).unwrap();
    std::fs::write(parent.join("keep.txt"), b"mine").unwrap();
    let import_values = |name: &str, par: &Path| {
        format!(
            "{}\tbackup password 1\t{name}\t{}\t{PASS}\t{PASS}\t0",
            bak.display(),
            par.display()
        )
    };
    let kept = |p: &Path| std::fs::read(p.join("keep.txt")).unwrap() == b"mine";

    // (a) Import into the parent with files, key confirmed.
    let (r, _) = run_made(
        "import",
        import_values("ImpOk", &parent),
        vec![ok("")],
        &Job::NONE,
    );
    r.unwrap();
    let ok_folder = parent.join("ImpOk.cvault");
    assert_eq!(
        &*registry::with("ImpOk", |v| v.read("doc.txt", 100)).unwrap(),
        b"from the backup"
    );
    assert!(kept(&parent));
    life::lock_one("ImpOk");
    life::sync_session();

    // Cancelled import into the same parent: its folder goes, the rest stays.
    let (r, _) = run_made(
        "import",
        import_values("ImpNo", &parent),
        Vec::new(),
        &Job::NONE,
    );
    assert_eq!(r.unwrap_err().status, abi::CANCELLED);
    assert_discarded("ImpNo", &parent.join("ImpNo.cvault"));
    assert!(kept(&parent) && ok_folder.join("vault.hdr").is_file());
    // ...into a parent the import itself made: the parent stays.
    let made_parent = tmp.path().join("new").join("sub");
    let (r, _) = run_made(
        "import",
        import_values("ImpNo2", &made_parent),
        Vec::new(),
        &Job::NONE,
    );
    assert!(r.is_err());
    assert_discarded("ImpNo2", &made_parent.join("ImpNo2.cvault"));
    assert!(made_parent.is_dir(), "the parent is never removed");

    // (b) Add of an existing vault folder: no key form, never rolled back; forget keeps disk.
    registry::forget("ImpOk").unwrap();
    let keys = forms_with("\nshow\tkey\t");
    script([ok(&format!("{}\t", ok_folder.display()))]);
    run(&root(), "", "add").unwrap();
    assert_eq!(
        forms_with("\nshow\tkey\t"),
        keys,
        "add shows no recovery key"
    );
    assert!(registry::refresh().iter().any(|k| k.name == "ImpOk"));
    script([ok("")]);
    run(&root(), "ImpOk", "forget").unwrap();
    assert!(
        ok_folder.join("vault.hdr").is_file(),
        "forget leaves the disk alone"
    );
    assert!(kept(&parent));

    // (c) An existing <name>.cvault target: refused in place, untouched, not remembered.
    let taken = parent.join("Taken.cvault");
    std::fs::create_dir(&taken).unwrap();
    std::fs::write(taken.join("keep.txt"), b"mine").unwrap();
    let par = parent.display().to_string();
    for (id, values) in [
        ("new", format!("{par}\tTaken\t{PASS}\t{PASS}\t0")),
        ("import", import_values("Taken", &parent)),
    ] {
        script([ok(&values), Reply::Esc]);
        let before = calls().len();
        let at = if id == "new" { NEW_VAULT } else { "" };
        let e = actions::run(&root(), at, id, &Job::NONE)
            .unwrap()
            .unwrap_err();
        assert_eq!(e.status, abi::CANCELLED, "{id}");
        assert!(
            calls()[before..]
                .iter()
                .any(|c| matches!(c, Call::Refused(m) if m.contains("already used"))),
            "{id}"
        );
        assert!(kept(&taken), "{id}: untouched");
        assert_eq!(std::fs::read_dir(&taken).unwrap().count(), 1, "{id}");
        assert!(
            !registry::refresh().iter().any(|k| k.name == "Taken"),
            "{id}"
        );
    }
    assert!(kept(&parent));
    assert!(!hardened());
}

/// Export of a locked vault: locked (and revoked) again however the form ends, also on Esc
/// after a failed attempt left it unlocked; one the user unlocked meanwhile stays unlocked.
#[test]
fn export_relocks_what_it_unlocked() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let name = "ExportVault";
    registry::create(tmp.path(), name, PASS, false).unwrap();
    life::lock_one(name);
    let bp = "backup password 1";
    let nowhere = tmp.path().join("no").join("such").join("dir").join("b");
    script([
        ok(&format!("{PASS}\t{}\t{bp}\t{bp}", nowhere.display())),
        Reply::Esc,
    ]);
    CALLS.lock().unwrap().clear();
    let e = run(&root(), name, "export").unwrap_err();
    assert_eq!(e.0, abi::CANCELLED);
    assert!(calls().iter().any(|c| matches!(c, Call::Refused(_))));
    assert!(!registry::is_unlocked(name), "locked again after Esc");
    assert!(calls().contains(&Call::Revoke(format!("vault://{name}"))));
    assert!(!hardened());
    // Already unlocked by the user: stays so.
    registry::unlock(name, PASS).unwrap();
    let dest = tmp.path().join("b.cvbak");
    script([ok(&format!("{}\t{bp}\t{bp}", dest.display()))]);
    run(&root(), name, "export").unwrap();
    assert!(dest.is_file() && registry::is_unlocked(name));
    life::lock_one(name);
    registry::forget(name).unwrap();
    life::sync_session();
}

/// Delete checks the typed name itself and only on the OK button.
#[test]
fn delete_checks_the_name_and_the_button() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let name = "DelVault";
    registry::create(tmp.path(), name, PASS, false).unwrap();
    let folder = registry::folder_of(name).unwrap();
    script([
        ok("delvault"),
        Reply::Press("mystery", name.to_owned()),
        Reply::Esc,
    ]);
    assert_eq!(run(&root(), name, "delete").unwrap_err().0, abi::CANCELLED);
    let refused: Vec<String> = calls()
        .into_iter()
        .filter_map(|c| match c {
            Call::Refused(m) => Some(m),
            _ => None,
        })
        .collect();
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(refused[0].contains("type the vault name"));
    assert!(folder.join("vault.hdr").is_file(), "nothing deleted");
    life::lock_one(name);
    registry::forget(name).unwrap();
    life::sync_session();
}

/// `on_event` while another thread holds the vault mutex for an op: it returns once that
/// short op ends, with the keys wiped; it never waits on a host call or the user.
#[test]
fn on_event_while_an_op_holds_the_vault() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let name = "BusyVault";
    registry::create(tmp.path(), name, PASS, false).unwrap();
    let held = registry::slot(name).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let op = std::thread::spawn(move || {
        registry::with(name, |_| {
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
            Ok(())
        })
    });
    rx.recv().unwrap(); // the op holds the vault mutex now
    let t = std::time::Instant::now();
    <life::Ev as Events>::on_event(Event::ScreenLock, "");
    assert!(t.elapsed() < std::time::Duration::from_secs(5));
    op.join().unwrap().unwrap();
    assert!(held.vault.lock().unwrap().is_none(), "wiped on return");
    assert!(!registry::is_unlocked(name));
    drop(held);
    registry::forget(name).unwrap();
    life::sync_session();
}

/// An unlock whose Argon2 ran across a lock-all is dropped, not registered.
#[test]
fn an_unlock_racing_lock_all_is_dropped() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let name = "RaceVault";
    registry::create(tmp.path(), name, PASS, false).unwrap();
    let folder = registry::folder_of(name).unwrap();
    life::lock_one(name);
    let since = registry::epoch();
    let v = crate::UnlockedVault::unlock(&folder, PASS).unwrap(); // "Argon2 running"
    life::lock_all(); // sleep / screen lock meanwhile
    assert!(matches!(
        registry::put(name, v, since),
        Err(crate::Error::Locked(_))
    ));
    assert!(!registry::is_unlocked(name));
    registry::unlock(name, PASS).unwrap(); // the instance lock was released (dropped)
    life::lock_one(name);
    registry::forget(name).unwrap();
    life::sync_session();
}

// ---- The C ABI end to end (plugin_conformance pattern) ----

fn st(x: &str) -> Str {
    Str::new(x)
}

/// The plugin's `last_error` text.
fn last(v: &abi::Vfs) -> String {
    // SAFETY: the plugin's fn; the text lives until the next failing call on this thread.
    s(unsafe { v.last_error.unwrap()() })
}

/// All entries of `dir`: (name, kind, attrs).
unsafe fn list(v: &abi::Vfs, fs: Handle, dir: &str) -> Vec<(String, u32, u32)> {
    let mut it: Handle = core::ptr::null_mut();
    // SAFETY: caller passes a live fs handle.
    unsafe {
        assert_eq!(
            v.list_begin.unwrap()(fs, st(dir), core::ptr::null(), &mut it),
            abi::OK,
            "{}",
            last(v)
        );
        let mut out = Vec::new();
        loop {
            let mut buf = [Entry::default(), Entry::default()];
            let mut n = 0;
            let es = size_of::<Entry>();
            assert_eq!(
                v.list_next.unwrap()(it, buf.as_mut_ptr(), es, 2, &mut n),
                abi::OK
            );
            if n == 0 {
                break;
            }
            out.extend(buf[..n].iter().map(|e| (s(e.name), e.kind, e.attrs)));
        }
        v.list_end.unwrap()(it);
        out
    }
}

unsafe fn put(v: &abi::Vfs, fs: Handle, p: &str, body: &[u8], flags: u32) -> Status {
    let mut wr: Handle = core::ptr::null_mut();
    // SAFETY: caller passes a live fs handle.
    unsafe {
        let r = v.write_open.unwrap()(fs, st(p), flags, 0, core::ptr::null(), &mut wr);
        if r != abi::OK {
            return r;
        }
        for c in body.chunks(10_000) {
            assert_eq!(v.write.unwrap()(wr, c.as_ptr(), c.len()), abi::OK);
        }
        v.write_finish.unwrap()(wr)
    }
}

unsafe fn get(v: &abi::Vfs, fs: Handle, p: &str) -> Vec<u8> {
    let mut rd: Handle = core::ptr::null_mut();
    // SAFETY: caller passes a live fs handle.
    unsafe {
        assert_eq!(
            v.read_open.unwrap()(fs, st(p), 0, core::ptr::null(), &mut rd),
            abi::OK,
            "{}",
            last(v)
        );
        let mut out = Vec::new();
        let mut buf = vec![0u8; 3000];
        loop {
            let mut n = 0;
            assert_eq!(
                v.read.unwrap()(rd, buf.as_mut_ptr(), buf.len(), &mut n),
                abi::OK
            );
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        v.read_close.unwrap()(rd);
        out
    }
}

#[test]
fn c_abi_vtable_end_to_end() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let name = "AbiVault";
    registry::create(tmp.path(), name, PASS, false).unwrap();
    life::lock_one(name);
    let p = plugin();
    // SAFETY: the test drives the vtables exactly like the host.
    unsafe {
        let v = &*p.vfs;
        let none = core::ptr::null();
        // The vault list: <New vault> pinned first, padlock icons.
        let mut rootfs: Handle = core::ptr::null_mut();
        assert_eq!(v.open.unwrap()(st("vault://"), &mut rootfs), abi::OK);
        let rows = list(v, rootfs, "");
        assert_eq!(
            rows[0],
            (NEW_VAULT.to_owned(), abi::KIND_DIR, abi::ATTR_PINNED)
        );
        let locked = abi::ICON_LOCKED << abi::ATTR_ICON_SHIFT;
        assert!(rows.contains(&(name.to_owned(), abi::KIND_DIR, locked)));
        assert_eq!(v.remove_dir.unwrap()(rootfs, st(name), none), abi::INVALID);
        assert!(last(v).contains("Delete vault"));
        // A locked vault opens (lazy) and lists NEED_PASSPHRASE; the wrong secret says
        // wrong=1, the right one unlocks.
        let mut fs: Handle = core::ptr::null_mut();
        let mount = format!("vault://{name}");
        assert_eq!(v.open.unwrap()(st(&mount), &mut fs), abi::OK);
        assert_eq!(
            v.list_begin.unwrap()(fs, st(""), none, &mut core::ptr::null_mut()),
            abi::NEED_PASSPHRASE
        );
        assert!(last(v).contains(&format!("key={name}")) && !last(v).contains("wrong=1"));
        v.close.unwrap()(fs);
        let bad = format!("{mount}\nnope nope nope");
        assert_eq!(v.open.unwrap()(st(&bad), &mut fs), abi::NEED_PASSPHRASE);
        assert!(last(v).contains("wrong=1") && !last(v).contains("nope"));
        let good = format!("{mount}\n{PASS}");
        assert_eq!(v.open.unwrap()(st(&good), &mut fs), abi::OK);
        let unlocked = abi::ICON_UNLOCKED << abi::ATTR_ICON_SHIFT;
        assert!(list(v, rootfs, "").contains(&(name.to_owned(), abi::KIND_DIR, unlocked)));
        assert!(calls().contains(&Call::Session(true)));

        // Write (multi-chunk, empty), no overwrite without the flag, read back.
        let big: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        assert_eq!(v.mkdir.unwrap()(fs, st("d"), none), abi::OK);
        assert_eq!(put(v, fs, "d/big.bin", &big, 0), abi::OK);
        assert_eq!(put(v, fs, "empty", b"", 0), abi::OK);
        assert_eq!(put(v, fs, "d/big.bin", b"x", 0), abi::EXISTS);
        assert_eq!(put(v, fs, "d", b"x", abi::WRITE_OVERWRITE), abi::INVALID);
        assert_eq!(put(v, fs, "nodir/x", b"x", 0), abi::NOT_FOUND);
        assert!(get(v, fs, "d/big.bin") == big);
        assert!(get(v, fs, "empty").is_empty());
        assert_eq!(
            put(v, fs, "empty", b"now full", abi::WRITE_OVERWRITE),
            abi::OK
        );
        assert_eq!(get(v, fs, "empty"), b"now full");
        // An aborted write leaves nothing.
        let mut wr: Handle = core::ptr::null_mut();
        assert_eq!(
            v.write_open.unwrap()(fs, st("gone"), 0, 0, none, &mut wr),
            abi::OK
        );
        assert_eq!(v.write.unwrap()(wr, b"abc".as_ptr(), 3), abi::OK);
        v.write_abort.unwrap()(wr);
        let mut e = Entry::default();
        let es = size_of::<Entry>();
        assert_eq!(
            v.stat.unwrap()(fs, st("gone"), none, &mut e, es),
            abi::NOT_FOUND
        );
        assert_eq!(
            v.stat.unwrap()(fs, st("d/big.bin"), none, &mut e, es),
            abi::OK
        );
        assert_eq!((e.kind, e.file_size), (abi::KIND_FILE, big.len() as u64));
        assert_ne!(e.mtime_ns, abi::MTIME_UNKNOWN);

        // Same-mount copy (never replaces), rename, delete rules.
        assert_eq!(
            v.copy.unwrap()(fs, st("d/big.bin"), st("c.bin"), none),
            abi::OK
        );
        assert_eq!(
            v.copy.unwrap()(fs, st("empty"), st("c.bin"), none),
            abi::EXISTS
        );
        assert!(get(v, fs, "c.bin") == big);
        assert_eq!(
            v.rename.unwrap()(fs, st("c.bin"), st("d/r.bin"), none),
            abi::OK
        );
        assert_eq!(
            v.rename.unwrap()(fs, st("empty"), st("d/r.bin"), none),
            abi::EXISTS
        );
        assert_eq!(v.remove_dir.unwrap()(fs, st("d"), none), abi::NOT_EMPTY);
        assert_eq!(v.remove_file.unwrap()(fs, st("d"), none), abi::INVALID);
        assert_eq!(v.remove_file.unwrap()(fs, st("d/r.bin"), none), abi::OK);
        assert_eq!(v.remove_file.unwrap()(fs, st("d/big.bin"), none), abi::OK);
        assert_eq!(v.remove_dir.unwrap()(fs, st("d"), none), abi::OK);
        let names: Vec<String> = list(v, fs, "").into_iter().map(|e| e.0).collect();
        assert_eq!(names, ["empty"]);

        // Properties of the vault (mount root) and of a list row; dir size.
        let mut out = Str::EMPTY;
        assert_eq!(v.properties.unwrap()(fs, st(""), none, &mut out), abi::OK);
        assert!(s(out).contains("State\tunlocked\n") && s(out).contains("Files\t1\n"));
        assert_eq!(
            v.properties.unwrap()(rootfs, st(name), none, &mut out),
            abi::OK
        );
        assert!(s(out).contains(&format!("Name\t{name}\n")));
        let (mut files, mut bytes) = (0, 0);
        assert_eq!(
            v.dir_size.unwrap()(fs, st(""), none, &mut files, &mut bytes),
            abi::OK
        );
        assert_eq!((files, bytes), (1, 8));

        // Actions through the commands vtable.
        let cmds = &*p.commands;
        assert_eq!(cmds.list.unwrap()(rootfs, st(NEW_VAULT), &mut out), abi::OK);
        assert_eq!(s(out), "new\tNew vault...\n");
        let st_run = cmds.run.unwrap()(fs, st(""), st("lock"), st(""), none);
        assert_eq!(st_run, abi::OK);
        assert!(calls().contains(&Call::Revoke(mount.clone())));
        assert_eq!(
            cmds.run.unwrap()(fs, st(""), st("nope"), st(""), none),
            abi::UNSUPPORTED
        );

        // Locked under an open mount and a running read: both stop.
        assert_eq!(
            v.list_begin.unwrap()(fs, st(""), none, &mut core::ptr::null_mut()),
            abi::NEED_PASSPHRASE
        );
        v.close.unwrap()(fs);
        v.close.unwrap()(rootfs);
    }
    registry::forget(name).unwrap();
    assert!(!hardened());
}

/// The commands vtable's `list` text: the action ids.
unsafe fn action_ids(c: &abi::Commands, fs: Handle, path: &str) -> Vec<String> {
    let mut out = Str::EMPTY;
    // SAFETY: caller passes a live fs handle.
    assert_eq!(unsafe { c.list.unwrap()(fs, st(path), &mut out) }, abi::OK);
    let text = s(out);
    text.lines()
        .filter_map(|l| l.split('\t').next())
        .map(Into::into)
        .collect()
}

/// The host sends Enter / right-click on a list row to the row's OWN mount (`vault://<name>`,
/// path ""; core `actions::open`): `<New vault>` and a locked vault open there and get their
/// row menu, and a vault deletes itself from its own (cached, unlocked) mount.
#[test]
fn row_actions_on_the_rows_own_mount() {
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let name = "OwnMountVault";
    registry::create(tmp.path(), name, PASS, false).unwrap();
    life::lock_one(name);
    let folder = registry::folder_of(name).unwrap();
    let p = plugin();
    // SAFETY: the test drives the vtables exactly like the host.
    unsafe {
        let (v, cmds) = (&*p.vfs, &*p.commands);
        let none = core::ptr::null();

        // <New vault>: opens with no I/O, lists nothing, offers `new`, and `new` runs.
        let mut newfs: Handle = core::ptr::null_mut();
        let new_mount = format!("vault://{NEW_VAULT}");
        assert_eq!(
            v.open.unwrap()(st(&new_mount), &mut newfs),
            abi::OK,
            "{}",
            last(v)
        );
        assert_eq!(
            v.list_begin.unwrap()(newfs, st(""), none, &mut core::ptr::null_mut()),
            abi::INVALID
        );
        assert!(last(v).contains("creates a new vault"));
        assert_eq!(action_ids(cmds, newfs, ""), ["new"]);
        CALLS.lock().unwrap().clear();
        // Nothing scripted: the form closes at once (cancelled), but it was shown.
        let r = cmds.run.unwrap()(newfs, st(""), st("new"), st(""), none);
        assert_eq!(r, abi::CANCELLED);
        assert_eq!(forms_with("title\tNew vault\n"), 1, "{:?}", calls());
        v.close.unwrap()(newfs);

        // A locked vault: opens lazily, the data asks for the passphrase, the full row menu.
        let mount = format!("vault://{name}");
        let mut fs: Handle = core::ptr::null_mut();
        assert_eq!(v.open.unwrap()(st(&mount), &mut fs), abi::OK, "{}", last(v));
        assert!(!registry::is_unlocked(name), "no unlock without a secret");
        assert_eq!(
            v.list_begin.unwrap()(fs, st(""), none, &mut core::ptr::null_mut()),
            abi::NEED_PASSPHRASE
        );
        assert!(last(v).contains(&format!("key={name}")) && !last(v).contains("wrong=1"));
        let ids = action_ids(cmds, fs, "");
        for id in [
            "recover",
            "passwd",
            "export",
            "properties",
            "forget",
            "delete",
        ] {
            assert!(ids.iter().any(|i| i == id), "{id} in {ids:?}");
        }
        // Inside the vault: no forget / delete.
        let inside = action_ids(cmds, fs, "a/b");
        assert!(!inside.iter().any(|i| i == "forget" || i == "delete"));
        // The root mount keeps its forms: empty space, a row by name.
        let mut rootfs: Handle = core::ptr::null_mut();
        assert_eq!(v.open.unwrap()(st("vault://"), &mut rootfs), abi::OK);
        assert_eq!(action_ids(cmds, rootfs, ""), ["new", "add", "import"]);
        assert_eq!(action_ids(cmds, rootfs, name), ids);
        v.close.unwrap()(rootfs);

        // Unlock through the host's one-time open; the cached mount now lists and offers
        // Lock first, and still Remove / Delete.
        let mut once: Handle = core::ptr::null_mut();
        let good = format!("{mount}\n{PASS}");
        assert_eq!(v.open.unwrap()(st(&good), &mut once), abi::OK);
        v.close.unwrap()(once);
        assert!(list(v, fs, "").is_empty());
        let ids = action_ids(cmds, fs, "");
        assert_eq!(ids[0], "lock");
        assert!(ids.iter().any(|i| i == "delete") && ids.iter().any(|i| i == "forget"));

        // Delete from its own mount while unlocked and cached: locked, then deleted.
        script([ok(name)]);
        let r = cmds.run.unwrap()(fs, st(""), st("delete"), st(""), none);
        assert_eq!(r, abi::OK, "{} {:?}", last(v), calls());
        assert!(!folder.exists(), "deleted for good");
        assert!(!registry::is_unlocked(name));
        assert!(!registry::refresh().iter().any(|k| k.name == name));
        assert!(calls().contains(&Call::Revoke(mount.clone())));
        v.close.unwrap()(fs);
    }
    assert!(!hardened());
}

/// A locked vault mid-stream: the read fails, the write's finish leaves nothing behind.
#[test]
fn lock_mid_stream_stops_reads_and_writes() {
    use commander_plugin_abi::glue::Fs;
    use std::io::Read;
    let _g = setup();
    let tmp = tempfile::tempdir().unwrap();
    let name = "MidStreamVault";
    registry::create(tmp.path(), name, PASS, false).unwrap();
    let fs = Arc::new(VaultFs::open(&format!("vault://{name}")).unwrap());
    let mut w = fs.writer("a", false, 0).unwrap();
    VaultFs::write(&mut w, &[1; 100_000]).unwrap();
    let mut w2 = fs.writer("b", false, 0).unwrap();
    VaultFs::write(&mut w2, &[2; 10]).unwrap();
    VaultFs::finish(w2).unwrap();
    let mut r = fs.reader("b", 0).unwrap();
    life::lock_one(name);
    assert!(r.read(&mut [0; 4]).is_err());
    assert!(VaultFs::write(&mut w, &[1; 10]).is_err());
    assert_eq!(VaultFs::finish(w).unwrap_err().status, abi::CANCELLED);
    let blobs = registry::folder_of(name).unwrap().join("blobs");
    assert_eq!(
        std::fs::read_dir(blobs).unwrap().count(),
        1,
        "only b's blob"
    );
    assert_eq!(ls(&fs, "").unwrap_err().status, abi::NEED_PASSPHRASE);
    registry::forget(name).unwrap();
}

/// Design Risks 3, a CANARY only (a text scan, not a proof): the usual ways a passphrase,
/// recovery key or key would be copied into a `String` / plain `Vec` do not appear for the
/// secret variable names of the secret paths.
#[test]
fn secrets_are_never_copied_into_strings_canary() {
    let src = [
        ("actions.rs", include_str!("../actions.rs")),
        ("fs.rs", include_str!("../fs.rs")),
        ("life.rs", include_str!("../life.rs")),
        ("registry.rs", include_str!("../registry.rs")),
        ("store.rs", include_str!("../store.rs")),
        ("backup.rs", include_str!("../backup.rs")),
        ("crypto.rs", include_str!("../crypto.rs")),
    ];
    let vars = [
        "pass",
        "new_pass",
        "backup_pass",
        "bpass",
        "old",
        "new",
        "secret",
        "mk",
        "ikm",
        "rk",
        "all",
        "last",
    ];
    for v in vars {
        let bad = [
            format!("{v}.to_string()"),
            format!("{v}.to_owned()"),
            format!("{v}.to_vec()"),
            format!("{v}.into_owned()"),
            format!("{v}.into()"),
            format!("String::from({v})"),
            format!("{{{v}}}"),
            format!("{{{v}:?}}"),
            format!("\", {v})"),
        ];
        for (file, text) in src {
            if (file, v) == ("crypto.rs", "last") {
                continue; // the STREAM last-chunk flag (a bool), not the recovery key's group
            }
            for b in &bad {
                assert!(!text.contains(b.as_str()), "{file}: {b}");
            }
        }
    }
}

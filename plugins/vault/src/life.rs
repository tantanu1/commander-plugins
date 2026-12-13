//! Lifecycle (docs/VAULT-PLUGIN-DESIGN.md 2): the idle auto-lock timer, the host events and
//! the process hardening refcount.
//!
//! - **Events** ([`Ev`]): LOCK, SLEEP, SCREEN_LOCK, EXIT and UNLOAD lock and wipe every vault
//!   synchronously (SLEEP: the OS sleeps when `on_event` returns), then `revoke` each. Never
//!   a form, never waits on the user. ACTIVITY counts as use.
//! - **Hardening**: `secure_session(1)` while any vault is unlocked, `(0)` when the last one
//!   locks. `secure_session` is for worker / plugin threads only (never `on_event`), so it is
//!   synced by the caller of an unlock (a worker), by actions, and by the timer thread, which
//!   events wake.
//! - **Timer**: a plugin-owned thread, running while some vault is unlocked. It locks all after
//!   `lock_minutes` (settings) without a vault operation, then `revoke` + `notify`.
use crate::{list, registry};
use commander_plugin_abi::host::{self, Event, Events};
use commander_plugin_abi::{self as abi, glue};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Longest timer sleep: a settings change or a missed wake applies within this.
const TICK: Duration = Duration::from_secs(30);

/// We hold one `secure_session` reference. Held across the host call: worker / plugin
/// threads only, never `on_event` (which touches only [`POKE`]).
static SESSION: Mutex<bool> = Mutex::new(false);
/// The timer thread runs.
static TIMER: AtomicBool = AtomicBool::new(false);
/// EXIT or UNLOAD seen: the app / plugin is going away (forms shown again stop).
static EXITING: AtomicBool = AtomicBool::new(false);

/// The host sent EXIT or UNLOAD.
pub(crate) fn exiting() -> bool {
    EXITING.load(Ordering::Acquire)
}

/// Tests: a fresh process state after an EXIT / UNLOAD test.
#[cfg(test)]
pub(crate) fn reset_exiting() {
    EXITING.store(false, Ordering::Release);
}

/// Wake the timer now (an event locked vaults: sync the session). Never held across a call.
static POKE: Mutex<bool> = Mutex::new(false);
static WAKE: Condvar = Condvar::new();

fn lock<T>(m: &'static Mutex<T>) -> MutexGuard<'static, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `secure_session` matches "some vault is unlocked". Worker / plugin threads only.
pub fn sync_session() {
    let mut held = lock(&SESSION);
    let want = registry::any_unlocked();
    if want != *held {
        host::secure_session(want);
        *held = want;
    }
}

/// Is our `secure_session` reference held?
#[cfg(test)]
pub(crate) fn session_held() -> bool {
    *lock(&SESSION)
}

/// A vault was unlocked (worker thread): harden, and make sure the timer runs.
pub(crate) fn on_unlocked() {
    sync_session();
    if !TIMER.swap(true, Ordering::AcqRel) {
        // The thread may outlive an unload: keep our code mapped (the host never frees it
        // either, but a pinned module is the glue's rule for plugin threads).
        glue::pin_module();
        let spawned = std::thread::Builder::new()
            .name("vault-autolock".into())
            .spawn(timer_loop);
        if let Err(e) = spawned {
            TIMER.store(false, Ordering::Release);
            crate::log(abi::LOG_ERROR, &format!("vault: no auto-lock timer: {e}"));
        }
    }
}

/// Lock `name` (wipe its keys), tell the host its content is gone. False: was not unlocked.
/// Any thread. Callers on a worker also [`sync_session`].
pub fn lock_one(name: &str) -> bool {
    let locked = registry::lock(name);
    if locked {
        host::revoke(&format!("vault://{name}"));
    }
    locked
}

/// Lock every vault and revoke each; returns the names. Any thread (also `on_event`).
pub fn lock_all() -> Vec<String> {
    let names = registry::lock_all();
    for n in &names {
        host::revoke(&format!("vault://{n}"));
    }
    names
}

/// The idle check at `now` with limit `minutes`: locks all when due (returns the names).
pub(crate) fn expire_if_idle(now: Instant, minutes: u32) -> Vec<String> {
    let limit = Duration::from_secs(u64::from(minutes) * 60);
    match registry::any_unlocked() && crate::idle_expired(registry::last_activity(), now, limit) {
        true => lock_all(),
        false => Vec::new(),
    }
}

fn timer_loop() {
    loop {
        let minutes = list::lock_minutes(list::paths());
        let locked = expire_if_idle(Instant::now(), minutes);
        if !locked.is_empty() {
            host::notify(
                abi::LOG_INFO,
                &format!("Vaults locked after {minutes} minutes without use"),
            );
        }
        let limit = Duration::from_secs(u64::from(minutes) * 60);
        let left = crate::idle_left(registry::last_activity(), Instant::now(), limit);
        let wait = left.unwrap_or(TICK).clamp(Duration::from_millis(200), TICK);
        sync_session();
        if !registry::any_unlocked() {
            // Nothing to watch: the next unlock starts a new timer. Re-check after clearing
            // the flag (an unlock in between saw it set and spawned nothing).
            TIMER.store(false, Ordering::Release);
            if registry::any_unlocked() && !TIMER.swap(true, Ordering::AcqRel) {
                continue;
            }
            return;
        }
        let mut p = lock(&POKE);
        if !*p {
            p = WAKE
                .wait_timeout(p, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        *p = false;
    }
}

/// Wake the timer (any thread, never blocks long: only the short [`POKE`] mutex).
fn poke() {
    *lock(&POKE) = true;
    WAKE.notify_all();
}

/// The vault name of a `vault://<name>[/...]` path.
fn vault_of(path: &str) -> Option<&str> {
    let rest = path
        .get(..6)
        .filter(|h| h.eq_ignore_ascii_case("vault:"))
        .and(path.get(6..))?;
    let rest = rest.trim_start_matches(['/', '\\']);
    rest.split(['/', '\\']).next().filter(|n| !n.is_empty())
}

/// The `cmdr_events` hook.
pub struct Ev;

impl Events for Ev {
    fn on_event(ev: Event, path: &str) {
        match ev {
            Event::Activity => {
                if let Some(name) = vault_of(path) {
                    registry::touch(name);
                }
            }
            Event::Lock | Event::Sleep | Event::ScreenLock | Event::Exit | Event::Unload => {
                if matches!(ev, Event::Exit | Event::Unload) {
                    EXITING.store(true, Ordering::Release);
                }
                lock_all(); // wiped before we return
                poke(); // the timer drops the hardening reference, then ends
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_of_paths() {
        assert_eq!(vault_of("vault://Bank/a/b.txt"), Some("Bank"));
        assert_eq!(vault_of("vault://Bank"), Some("Bank"));
        assert_eq!(vault_of("VAULT:\\\\My Bank\\x"), Some("My Bank"));
        assert_eq!(vault_of("vault://"), None);
        assert_eq!(vault_of("s3://Bank"), None);
        assert_eq!(vault_of(""), None);
    }
}

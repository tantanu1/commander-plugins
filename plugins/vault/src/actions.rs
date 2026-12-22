//! Right-click actions and `[[commands]]` (docs/VAULT-PLUGIN-DESIGN.md 5 flow map), each one
//! `host::form` (secure UI). Passphrases and recovery keys are read from the form's
//! host-locked values as borrowed `&str` and go straight to Argon2 / the parser; the recovery
//! key shown once goes back to the host from locked memory (`join_secrets`).
//!
//! Errors inside a form callback keep the form open with the message; the callback never
//! holds a vault lock while the user types (forms run before / after vault calls).
use crate::fs::{NEW_VAULT, ROOT, VaultFs};
use crate::registry::{self, valid_name};
use crate::{Error, PassProblem, RecoveryKey, life, new_pass_problem, platform};
use commander_plugin_abi::glue::{self, Action};
use commander_plugin_abi::host::{self, Form, Values};
use commander_plugin_abi::{self as abi, Job};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn act(id: &str, label: &str) -> Action {
    Action::new(id, label)
}

fn sep(mut a: Action) -> Action {
    a.sep = true;
    a
}

/// The actions for `path` on mount `fs` (`cmdr_commands.list`). A list row comes either on
/// the root mount (path = its name) or, as the host sends Enter / right-click, on its own
/// mount (`vault://<name>`, path ""): both get the row's menu.
pub(crate) fn list(fs: &VaultFs, path: &str) -> Vec<Action> {
    let new = || act("new", "New vault...");
    if fs.name() == NEW_VAULT || (fs.name().is_empty() && path == NEW_VAULT) {
        return vec![new()];
    }
    let Some(name) = fs.target(path) else {
        // Empty space of the vault list.
        return vec![
            new(),
            act("add", "Add existing vault..."),
            act("import", "Import backup..."),
        ];
    };
    let mut out = match registry::is_unlocked(&name) {
        true => vec![act("lock", "Lock")],
        false => vec![act("recover", "Unlock with recovery key...")],
    };
    out.extend([
        act("passwd", "Change passphrase..."),
        act("export", "Export backup..."),
        act("properties", "Properties"),
        act("show_folder", "Show vault folder"),
    ]);
    // The row itself, not something inside the vault.
    if fs.name().is_empty() || path.is_empty() {
        out.extend([
            sep(act("forget", "Remove from list...")),
            act("delete", "Delete vault..."),
        ]);
    }
    out
}

/// Run action `id` on `path` (`cmdr_commands.run`; `[[commands]]` too). `None` = unknown id.
pub(crate) fn run(fs: &VaultFs, path: &str, id: &str, job: &Job) -> Option<glue::Result<()>> {
    let target = || {
        fs.target(path)
            .ok_or_else(|| glue::Error::new(abi::INVALID, "select a vault first"))
    };
    let r = match id {
        "open" => {
            host::navigate(ROOT, false);
            Ok(())
        }
        "new" => new(job),
        "add" => add(job),
        "import" => import(job),
        "recover" => target().and_then(|n| recover(&n, job)),
        "passwd" => target().and_then(|n| passwd(&n, job)),
        "export" => target().and_then(|n| export(&n, job)),
        "lock" => target().map(|n| lock(&n)),
        "properties" => target().and_then(|n| properties(&n, job)),
        "show_folder" => target().and_then(|n| show_folder(&n)),
        "forget" => target().and_then(|n| forget(&n, job)),
        "delete" => target().and_then(|n| delete(&n, job)),
        _ => return None,
    };
    Some(r)
}

/// A form's outcome as a status: Esc / cancel = CANCELLED (the host shows nothing).
fn shown(r: Result<(), abi::Status>) -> glue::Result<()> {
    r.map_err(|st| match st {
        abi::CANCELLED => glue::Error::new(st, "cancelled"),
        abi::UNSUPPORTED => glue::Error::new(st, "vault: this Commander has no secure forms"),
        st => glue::Error::new(st, "vault: the form failed"),
    })
}

/// A typed value as text (borrowed: never copied).
fn text(v: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(v).map_err(|_| "not valid text".to_owned())
}

fn need_path(v: &[u8]) -> Result<&Path, String> {
    match text(v)?.trim() {
        "" => Err("a path is needed".into()),
        p => Ok(Path::new(p)),
    }
}

fn check_name(name: &str) -> Result<(), String> {
    match valid_name(name) {
        true => Ok(()),
        false => Err("name: 1-64 characters, no / \\ : * ? \" < > | or control characters".into()),
    }
}

/// A new passphrase typed twice.
fn check_pass<'a>(pass: &'a [u8], again: &[u8]) -> Result<&'a str, String> {
    let (p, a) = (text(pass)?, text(again)?);
    match new_pass_problem(p, a) {
        Some(PassProblem::TooShort) => Err("passphrase: at least 12 characters".into()),
        Some(PassProblem::Mismatch) => Err("the two passphrases differ".into()),
        None => Ok(p),
    }
}

/// A vault error for the user (in a form): never an oracle between passphrase and PC.
fn say(e: Error) -> String {
    match e {
        Error::WrongKey => format!("wrong passphrase (or not {})", platform::DEVICE),
        Error::InUse => "the vault is open in another Commander window".into(),
        Error::LegacyConfig(_) => {
            "config.toml has an error: your vaults from it will be imported once it is fixed".into()
        }
        Error::Exists => "that name or folder is already used".into(),
        Error::NotAVault => "no vault in that folder".into(),
        e => e.to_string(),
    }
}

/// The host job's cancel (exit / unload / the user's Cancel), polled.
fn cancelled(job: &Job) -> impl Fn() -> bool + '_ {
    // SAFETY: the host keeps the job and its cancel flag alive for this call (we never
    // keep the closure past it).
    move || unsafe { job.cancelled() }
}

fn tpm_field(f: Form) -> Form {
    if !platform::tpm_available() {
        return f;
    }
    let f = f
        .check(
            "tpm",
            &format!("Also bind to {}: it opens only here", platform::DEVICE),
        )
        .default_value("1");
    match cfg!(target_os = "macos") {
        true => f.note("A Keychain reset or a new Mac will need the recovery key."),
        false => f,
    }
}

fn default_parent() -> String {
    crate::default_parent().map_or_else(String::new, |p| p.display().to_string())
}

/// `<p>` with the `.cvbak` extension when it has none.
fn with_ext(p: &Path) -> PathBuf {
    match p.extension() {
        Some(_) => p.to_path_buf(),
        None => p.with_extension("cvbak"),
    }
}

/// The recovery key form is shown again at most this often after Esc.
const RESHOW_MAX: u32 = 3;
/// A form that returns CANCELLED faster than this closed without a user (exit, no window).
const RESHOW_MIN_SHOWN: Duration = Duration::from_millis(250);

/// Show `rk` once: a read-only copyable field, then the last group typed again. True once
/// the user confirmed it.
fn show_recovery(name: &str, rk: &RecoveryKey, job: &Job) -> bool {
    let (all, last) = (rk.display(), rk.last_group());
    let secrets = host::join_secrets(&[all.as_bytes(), last.as_bytes()]);
    let f = Form::new()
        .title(&format!("Recovery key of vault {name}"))
        .note(&format!("Write it down and keep it apart from this computer. It opens the vault if the passphrase (or {}) is lost.", platform::DEVICE))
        .note("It is shown only now.")
        .show("key", "Recovery key", 0)
        .matches("confirm", "Type its last group to confirm", 1);
    let stop = cancelled(job);
    let mut again = 0;
    loop {
        let shown_at = Instant::now();
        match host::form(&f, secrets.as_slice(), job, |_, _| Ok(())) {
            Ok(()) => return true,
            // Esc: shown again, it is the only time (the old built-in form ignored Esc too).
            // Not when the job is cancelled or the app exits / unloads us, not when the form
            // closed at once (no user behind it: no NULL-job busy loop), at most 3 times.
            Err(abi::CANCELLED)
                if !stop()
                    && !life::exiting()
                    && again < RESHOW_MAX
                    && shown_at.elapsed() >= RESHOW_MIN_SHOWN =>
            {
                again += 1;
            }
            Err(_) => return false,
        }
    }
}

/// After a form that may have made vault `made` (new / import): its recovery key is shown
/// whatever the form returned (the vault exists either way). Confirmed: the panel goes there.
/// Not confirmed: a vault never exists without a confirmed recovery key, so it is locked,
/// forgotten and its files (only those, in the folder this run made) deleted.
fn made_vault(
    r: Result<(), abi::Status>,
    made: Option<(String, PathBuf, RecoveryKey)>,
    job: &Job,
) -> glue::Result<()> {
    let Some((name, folder, rk)) = made else {
        shown(r)?;
        return Err(glue::Error::new(abi::CANCELLED, "cancelled"));
    };
    if show_recovery(&name, &rk, job) {
        life::sync_session();
        host::navigate(&format!("{ROOT}{name}"), false);
        return Ok(());
    }
    // `create` / `import_backup` made `folder` themselves (`create_dir`, refused when it
    // existed): fresh. Only that folder, and only while the name still points at it.
    let gone = registry::discard_new(&name, &folder, true);
    life::sync_session();
    match gone {
        Ok(registry::Discarded::Deleted) => {}
        Ok(registry::Discarded::LeftOver) => host::notify(
            abi::LOG_WARN,
            &format!(
                "Vault {name} not created; leftover folder {} can be deleted",
                folder.display()
            ),
        ),
        Err(e) => host::notify(
            abi::LOG_ERROR,
            &format!(
                "Vault {name} could not be removed: {}: {e}",
                folder.display()
            ),
        ),
    }
    let msg = format!("Vault {name} not created: recovery key not confirmed");
    host::notify(abi::LOG_WARN, &msg);
    Err(glue::Error::new(abi::CANCELLED, msg))
}

/// `new`: folder, name, passphrase twice, TPM; then the recovery key.
fn new(job: &Job) -> glue::Result<()> {
    let f = Form::new()
        .title("New vault")
        .path("folder", "Create in folder")
        .default_value(&default_parent())
        .required()
        .text("name", "Vault name")
        .required()
        .secret("pass", "Passphrase")
        .required()
        .hint("at least 12 characters")
        .secret("again", "Passphrase again")
        .required();
    let f = tpm_field(f);
    let mut made: Option<(String, PathBuf, RecoveryKey)> = None;
    let r = host::form(&f, b"", job, |_, v: &Values| {
        let parent = need_path(v.get(0))?;
        let name = text(v.get(1))?.trim();
        check_name(name)?;
        let pass = check_pass(v.get(2), v.get(3))?;
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        let rk = registry::create(parent, name, pass, v.checked(4)).map_err(say)?;
        made = Some((name.to_owned(), registry::folder_for(parent, name), rk));
        Ok(())
    });
    made_vault(r, made, job)
}

/// `recover`: recovery key, a new passphrase twice, TPM.
fn recover(name: &str, job: &Job) -> glue::Result<()> {
    let f = Form::new()
        .title(&format!("Unlock vault {name} with its recovery key"))
        .note("Then a new passphrase is set; the recovery key stays the same.")
        .text("key", "Recovery key")
        .required()
        .hint("ABCD-EFGH-...")
        .secret("pass", "New passphrase")
        .required()
        .hint("at least 12 characters")
        .secret("again", "New passphrase again")
        .required();
    let f = tpm_field(f);
    let mut relocked = false;
    let r = host::form(&f, b"", job, |_, v: &Values| {
        let pass = check_pass(v.get(1), v.get(2))?;
        let rk = RecoveryKey::parse(text(v.get(0))?).map_err(|_| "not a recovery key")?;
        match registry::unlock_with_recovery(name, &rk, pass, v.checked(3)) {
            // The header is written; a lock-all (sleep, screen lock) crossed the unlock.
            Err(Error::Locked(_)) => {
                relocked = true;
                Ok(())
            }
            r => r.map_err(|e| match e {
                Error::WrongKey => "wrong recovery key".into(),
                e => say(e),
            }),
        }
    });
    life::sync_session(); // it locked the vault first, whatever came after
    shown(r)?;
    let msg = match relocked {
        true => format!(
            "Vault {name}: new passphrase set; the vault was locked by sleep or screen lock, unlock it with the new passphrase"
        ),
        false => format!("Vault {name} unlocked; new passphrase set"),
    };
    host::notify(abi::LOG_INFO, &msg);
    Ok(())
}

/// `passwd`: current passphrase, the new one twice. A locked vault is unlocked for it and
/// locked again.
fn passwd(name: &str, job: &Job) -> glue::Result<()> {
    let f = Form::new()
        .title(&format!("Change the passphrase of vault {name}"))
        .secret("old", "Current passphrase")
        .required()
        .secret("pass", "New passphrase")
        .required()
        .hint("at least 12 characters")
        .secret("again", "New passphrase again")
        .required();
    let r = host::form(&f, b"", job, |_, v: &Values| {
        let new = check_pass(v.get(1), v.get(2))?;
        let old = text(v.get(0))?;
        let was_locked = !registry::is_unlocked(name);
        if was_locked {
            registry::unlock(name, old).map_err(say)?;
        }
        let r = registry::change_passphrase(name, old, new);
        if was_locked {
            life::lock_one(name);
        }
        r.map_err(say)
    });
    life::sync_session();
    shown(r)?;
    host::notify(abi::LOG_INFO, &format!("Vault {name}: passphrase changed"));
    Ok(())
}

/// `export`: an encrypted backup file. A locked vault asks for its passphrase in the same
/// form (and is locked again after).
fn export(name: &str, job: &Job) -> glue::Result<()> {
    let locked = !registry::is_unlocked(name);
    let mut f = Form::new().title(&format!("Export a backup of vault {name}"));
    if locked {
        f = f.secret("vault", "Vault passphrase").required();
    }
    let f = f
        .path("file", "Backup file (.cvbak)")
        .default_value(&format!("%OTHER_DIR%/{name}.cvbak"))
        .required()
        .secret("pass", "Backup password")
        .required()
        .hint("at least 12 characters")
        .secret("again", "Backup password again")
        .required()
        .note("The backup is encrypted with its own password and opens on any PC.");
    let at = usize::from(locked);
    let stop = cancelled(job);
    let mut dest = PathBuf::new();
    let mut we_unlocked = false;
    let r = host::form(&f, b"", job, |_, v: &Values| {
        dest = with_ext(need_path(v.get(at))?);
        let bpass = check_pass(v.get(at + 1), v.get(at + 2))?;
        if locked && !registry::is_unlocked(name) {
            registry::unlock(name, text(v.get(0))?).map_err(say)?;
            we_unlocked = true;
        }
        // An error returns to the form (still unlocked): a retry works.
        registry::export_backup(name, &dest, bpass, &stop).map_err(say)
    });
    // Locked again however the form ended (done, Esc, exit); one the user unlocked
    // meanwhile stays as it is.
    if we_unlocked {
        life::lock_one(name);
    }
    life::sync_session();
    shown(r)?;
    host::notify(
        abi::LOG_INFO,
        &format!("Vault backup written (encrypted): {}", dest.display()),
    );
    Ok(())
}

/// `import`: a backup file as a new vault (name, folder, passphrase, TPM), then its new
/// recovery key.
fn import(job: &Job) -> glue::Result<()> {
    let f = Form::new()
        .title("Import a vault backup")
        .path("file", "Backup file (.cvbak)")
        .default_value("%CURSOR%")
        .required()
        .secret("bpass", "Backup password")
        .required()
        .text("name", "New vault name")
        .required()
        .path("folder", "Create in folder")
        .default_value(&default_parent())
        .required()
        .secret("pass", "Passphrase of the new vault")
        .required()
        .hint("at least 12 characters")
        .secret("again", "Passphrase again")
        .required();
    let f = tpm_field(f);
    let stop = cancelled(job);
    let mut made: Option<(String, PathBuf, RecoveryKey)> = None;
    let r = host::form(&f, b"", job, |_, v: &Values| {
        let src = need_path(v.get(0))?;
        let bpass = text(v.get(1))?;
        let name = text(v.get(2))?.trim();
        check_name(name)?;
        let parent = need_path(v.get(3))?;
        let pass = check_pass(v.get(4), v.get(5))?;
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        let rk = registry::import_backup(src, bpass, parent, name, pass, v.checked(6), &stop)
            .map_err(|e| match e {
                Error::WrongKey | Error::Corrupt => {
                    "wrong backup password, or the file is damaged".into()
                }
                e => say(e),
            })?;
        made = Some((name.to_owned(), registry::folder_for(parent, name), rk));
        Ok(())
    });
    made_vault(r, made, job)
}

/// `add`: an existing vault folder under a name (default: the folder name without `.cvault`).
fn add(job: &Job) -> glue::Result<()> {
    let f = Form::new()
        .title("Add an existing vault")
        .path("folder", "Vault folder")
        .default_value("%CURSOR%")
        .required()
        .text("name", "Name in the list")
        .hint("default: the folder name");
    let mut added = String::new();
    shown(host::form(&f, b"", job, |_, v: &Values| {
        let folder = need_path(v.get(0))?;
        let typed = text(v.get(1))?.trim();
        let name = match typed {
            "" => folder
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.strip_suffix(".cvault").unwrap_or(n))
                .unwrap_or_default(),
            n => n,
        };
        check_name(name)?;
        registry::add_known(name, folder).map_err(say)?;
        added = name.to_owned();
        Ok(())
    }))?;
    host::navigate(&format!("{ROOT}{added}"), false);
    Ok(())
}

/// `lock`: wipe the keys, close what shows the vault.
fn lock(name: &str) {
    if life::lock_one(name) {
        host::notify(abi::LOG_INFO, &format!("Vault {name} locked"));
    }
    life::sync_session();
}

/// `properties` as a command: the rows in a form (the Properties dialog is the host's).
fn properties(name: &str, job: &Job) -> glue::Result<()> {
    let rows = VaultFs::vault_props(name)?;
    let f = rows
        .iter()
        .fold(Form::new().title(&format!("Vault {name}")), |f, (k, v)| {
            f.note(&format!("{k}: {v}"))
        });
    shown(host::form(&f, b"", job, |_, _| Ok(())))
}

/// `show_folder`: the vault's folder in the other panel.
fn show_folder(name: &str) -> glue::Result<()> {
    let folder = registry::folder_of(name)?;
    host::navigate(&folder.display().to_string(), true);
    Ok(())
}

/// `forget`: remove from the list; the files stay.
fn forget(name: &str, job: &Job) -> glue::Result<()> {
    let folder = registry::folder_of(name)?;
    let f = Form::new()
        .title(&format!("Remove vault {name} from the list"))
        .note(&format!(
            "Its files stay at {}. Add existing vault brings it back.",
            folder.display()
        ));
    shown(host::form(&f, b"", job, |_, _| Ok(())))?;
    forget_now(name)
}

fn forget_now(name: &str) -> glue::Result<()> {
    life::lock_one(name);
    registry::forget(name)?;
    life::sync_session();
    host::revoke(&format!("{ROOT}{name}"));
    host::notify(
        abi::LOG_INFO,
        &format!("Vault {name} removed from the list"),
    );
    Ok(())
}

/// What the Delete form decided.
enum Then {
    Deleted(crate::Deleted),
    Export,
    Forget,
}

/// `delete`: type the name to confirm; or Export backup first / Only remove from list.
/// Refuses a folder without a vault and a vault open elsewhere; never a recursive delete.
fn delete(name: &str, job: &Job) -> glue::Result<()> {
    let folder = registry::folder_of(name)?;
    let f = Form::new()
        .title(&format!("Delete vault {name}"))
        .note(&format!(
            "Deletes the vault's files in {} for good. Other files there stay.",
            folder.display()
        ))
        .note("This cannot be undone: an exported backup (.cvbak) is the only way back.")
        .matches_text("confirm", "Type the vault name to confirm", name)
        .button("export", "Export backup first...")
        .button("forget", "Only remove from list");
    let mut then = None;
    let r = host::form(&f, b"", job, |button, v: &Values| {
        then = Some(match button {
            "export" => Then::Export,
            "forget" => Then::Forget,
            "ok" => {
                // The host checks the match too; never delete on its word alone.
                if text(v.get(0))? != name {
                    return Err("type the vault name to confirm".into());
                }
                Then::Deleted(registry::delete_vault(name).map_err(|e| match e {
                    Error::NotAVault => format!(
                        "{} holds no vault: use Only remove from list",
                        folder.display()
                    ),
                    e => say(e),
                })?)
            }
            b => return Err(format!("unknown button {b}")),
        });
        Ok(())
    });
    life::sync_session(); // a failed delete may have locked it already
    shown(r)?;
    match then {
        Some(Then::Export) => export(name, job),
        Some(Then::Forget) => forget_now(name),
        Some(Then::Deleted(d)) => {
            host::revoke(&format!("{ROOT}{name}")); // gone: also a locked vault's panels
            let msg = match d.kept.len() {
                0 => format!("Vault {name} deleted"),
                n => format!(
                    "Vault {name} deleted; {n} other item(s) kept in {}",
                    folder.display()
                ),
            };
            host::notify(abi::LOG_INFO, &msg);
            Ok(())
        }
        None => Err(glue::Error::new(abi::CANCELLED, "cancelled")),
    }
}

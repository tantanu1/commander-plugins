//! SSH transport: one shared tokio runtime (host threads `block_on` it), connect + host-key
//! check against `known_hosts` + auth (agent, key files, bookmark or prompted password), then
//! the `sftp` subsystem. Secrets never reach error text.
use crate::config::{self, Target};
use crate::known_hosts;
use commander_plugin_abi as abi;
use commander_plugin_abi::auth::{HostKey, Passphrase};
use commander_plugin_abi::glue::{Error, Result};
use commander_plugin_abi::url;
use data_encoding::BASE64;
use russh::client::{self, AuthResult, Handle};
use russh::keys::{
    self, Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
};
use russh::{MethodKind, MethodSet};
use russh_sftp::client::SftpSession;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tokio::runtime::Runtime;
use zeroize::Zeroizing;

pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Per SFTP request. A parallel copy queues up to `parallel_files` x [`READS`] reads; each waits
/// for the ones before it, so on a slow link 30 s is too short. A dead connection is found by
/// the keepalives ([`TIMEOUT`] apart, 3 missed) and TCP, not by this.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// READs in flight per downloaded file, 255 KiB each (4 MiB; russh-sftp's default). 8 measured
/// the same on the bench; with `parallel_files` 16, at most 64 MiB is requested at once.
const READS: usize = 16;

/// The receive window: 16 MiB on the wire before the server waits for us (russh: 2 MiB, which
/// capped downloads at 37 MiB/s at 20 ms RTT; 16 MiB: 68, with 4 threads 128; OpenSSH ~60).
const WINDOW: u32 = 16 << 20;

/// The plugin's runtime (callers drive their own futures with `block_on`). Several IO threads:
/// the SSH session (crypto), the SFTP reply reader and the host's parallel copies' tasks run
/// side by side (bench, 4 x 100 MiB at 20 ms RTT: 128 MiB/s with 4 threads, 97 with 1).
pub fn rt() -> Result<&'static Runtime> {
    static RT: OnceLock<std::result::Result<Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        // The IO thread runs this library's code: never let an unload unmap it.
        commander_plugin_abi::glue::pin_module();
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("sftp-io")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
    })
    .as_ref()
    .map_err(|m| Error::new(abi::INTERNAL, format!("sftp: runtime: {m}")))
}

/// An open SFTP session; `ssh` keeps its connection alive (`None` in tests: in-memory pipe).
pub struct Conn {
    pub sftp: SftpSession,
    pub ssh: Option<Handle<Client>>,
}

impl Conn {
    pub fn closed(&self) -> bool {
        self.ssh.as_ref().is_some_and(Handle::is_closed)
    }
}

/// Where keys and trust come from (the user's `~/.ssh`; tests use their own).
pub struct Env {
    pub known_hosts: Option<PathBuf>,
    /// Tried when the bookmark names no `identity`.
    pub default_keys: Vec<PathBuf>,
    pub agent: bool,
    /// For the whole dial (TCP, handshake, auth incl. agent signing, subsystem, SFTP init).
    pub timeout: Duration,
}

impl Env {
    pub fn user() -> Self {
        let ssh = config::home().map(|h| h.join(".ssh"));
        Self {
            known_hosts: ssh.as_ref().map(|d| d.join("known_hosts")),
            default_keys: ssh
                .map(|d| {
                    ["id_ed25519", "id_ecdsa", "id_rsa"]
                        .map(|k| d.join(k))
                        .into_iter()
                        .filter(|p| p.is_file())
                        .collect()
                })
                .unwrap_or_default(),
            agent: true,
            timeout: TIMEOUT,
        }
    }
}

/// Host-key gate. The refusal is kept for the error (russh only says "unknown key").
pub struct Client {
    name: String,
    /// known_hosts text (read once per dial) and its path.
    known: String,
    file: PathBuf,
    /// Fingerprint the user trusted (`Target::trust`).
    trust: Option<String>,
    refused: Arc<Mutex<Option<Error>>>,
}

impl Client {
    fn verify(&self, key: &PublicKey) -> Result<()> {
        let blob = key
            .to_bytes()
            .map_err(|e| Error::new(abi::IO, format!("sftp: host key: {e}")))?;
        let ty = recorded_as(&key.algorithm()).to_owned();
        let v = known_hosts::check(&self.known, &self.name, &ty, &blob);
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        let entry = format!("{ty} {}", BASE64.encode(&blob));
        let file = self.file.display().to_string();
        let unknown = v == known_hosts::Verdict::Unknown;
        let Some(m) = known_hosts::refusal(v, &self.name, &fp, &entry, &file) else {
            return Ok(());
        };
        // Only a key nothing is recorded for may be trusted; a changed / revoked / other-type
        // key stays refused whatever the user said.
        if !unknown {
            return Err(Error::new(abi::AUTH, m));
        }
        if self.trust.as_deref() == Some(fp.as_str()) {
            return self.remember(&entry);
        }
        let x = HostKey {
            msg: m,
            host: self.name.clone(),
            key_type: ty,
            fingerprint: fp,
        };
        Err(Error::new(abi::UNKNOWN_HOST_KEY, x.detail()))
    }

    /// Append `<name> <entry>` to known_hosts (made if missing), like ssh after "yes". Blocking
    /// file IO on the runtime thread: once per trusted key, small. Two first dials at once may
    /// both append the line (harmless duplicate).
    fn remember(&self, entry: &str) -> Result<()> {
        use std::io::Write;
        let gap = match self.known.is_empty() || self.known.ends_with('\n') {
            true => "",
            false => "\n",
        };
        let line = format!("{gap}{} {entry}\n", self.name);
        let save = || -> std::io::Result<()> {
            if let Some(d) = self.file.parent() {
                let mut b = std::fs::DirBuilder::new();
                b.recursive(true);
                // Like OpenSSH: a new ~/.ssh is private.
                #[cfg(unix)]
                std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
                b.create(d)?;
            }
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.file)?
                .write_all(line.as_bytes())
        };
        save().map_err(|e| {
            let f = self.file.display();
            Error::new(
                abi::IO,
                format!("sftp: could not save the host key to {f}: {e}"),
            )
        })
    }
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let key = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            // A certificate's own key must be in known_hosts (no @cert-authority support).
            PublicKeyOrCertificate::Certificate(c) => PublicKey::new(c.public_key().clone(), ""),
        };
        let r = self.verify(&key);
        let ok = r.is_ok();
        *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = r.err();
        Ok(ok)
    }
}

/// One auth attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    Agent,
    Key(PathBuf),
    Password,
}

/// Order like OpenSSH: the named key files first (bookmark `identity`, `~/.ssh/config`
/// `IdentityFile`s), then the agent (not with `IdentitiesOnly`); no named key = the agent then
/// the default key files; the bookmark password last.
pub fn plan(t: &Target, env: &Env) -> Vec<Auth> {
    let mut v: Vec<Auth> = t.identities.iter().cloned().map(Auth::Key).collect();
    if env.agent && !t.identities_only {
        v.push(Auth::Agent);
    }
    if t.identities.is_empty() {
        v.extend(env.default_keys.iter().cloned().map(Auth::Key));
    }
    if t.pass.is_some() {
        v.push(Auth::Password);
    }
    v
}

type Agent = keys::agent::client::AgentClient<
    Box<dyn keys::agent::client::AgentStream + Send + Unpin + 'static>,
>;

/// The running ssh agent: OpenSSH's (named pipe on Windows, `SSH_AUTH_SOCK` elsewhere), else
/// Pageant (Windows).
async fn agent() -> Option<Agent> {
    use keys::agent::client::AgentClient;
    #[cfg(windows)]
    {
        if let Ok(a) = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
            return Some(a.dynamic());
        }
        AgentClient::connect_pageant()
            .await
            .ok()
            .map(|a| a.dynamic())
    }
    #[cfg(not(windows))]
    {
        AgentClient::connect_env().await.ok().map(|a| a.dynamic())
    }
}

/// Key passphrases that worked, per key file, until the plugin is unloaded (memory only; wiped
/// on drop).
static PASSPHRASES: Mutex<BTreeMap<PathBuf, Zeroizing<String>>> = Mutex::new(BTreeMap::new());

fn passphrases() -> std::sync::MutexGuard<'static, BTreeMap<PathBuf, Zeroizing<String>>> {
    PASSPHRASES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a key file can't be used.
#[derive(Debug)]
enum KeyErr {
    /// Encrypted, and no passphrase or a refused one (`wrong`).
    Locked {
        wrong: bool,
    },
    Bad(keys::Error),
}

/// Key files a `NEED_PASSPHRASE` asked the user about (no working passphrase yet): only these
/// get the passphrase the host sends back, so it is never tried on another key.
static ASKED: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

fn asked() -> std::sync::MutexGuard<'static, BTreeSet<PathBuf>> {
    ASKED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One of the key files [`plan`] tries for `t` (its identities, else the user's default
/// `~/.ssh/id_*`) still waits for the passphrase a `NEED_PASSPHRASE` asked for.
pub fn awaits_passphrase(t: &Target) -> bool {
    let defaults;
    let keys = match t.identities.is_empty() {
        true => {
            defaults = Env::user().default_keys;
            &defaults
        }
        false => &t.identities,
    };
    let a = asked();
    keys.iter().any(|k| a.contains(k))
}

/// Load key file `p`; an encrypted one with its cached passphrase, else, if the user was asked
/// about `p`, with `fresh` (the one just typed: taken, so it is tried on one key only); cached
/// when it works.
fn load_key(
    p: &Path,
    fresh: &mut Option<Zeroizing<String>>,
) -> std::result::Result<PrivateKey, KeyErr> {
    match keys::load_secret_key(p, None) {
        Err(keys::Error::KeyIsEncrypted) => {}
        r => return r.map_err(KeyErr::Bad),
    }
    let cached = passphrases().get(p).cloned();
    let (pw, is_cached) = match cached {
        Some(c) => (c, true),
        None => match fresh.take_if(|_| asked().contains(p)) {
            Some(f) => (f, false),
            None => return Err(KeyErr::Locked { wrong: false }),
        },
    };
    match keys::load_secret_key(p, Some(pw.as_str())) {
        Ok(k) => {
            asked().remove(p);
            passphrases().insert(p.to_owned(), pw);
            Ok(k)
        }
        Err(_) => {
            passphrases().remove(p);
            Err(KeyErr::Locked { wrong: !is_cached })
        }
    }
}

/// `r` let us in; a refusal records what the server still takes.
fn passed(r: AuthResult, methods: &mut Option<MethodSet>) -> bool {
    match r {
        AuthResult::Success => true,
        AuthResult::Failure {
            remaining_methods, ..
        } => {
            *methods = Some(remaining_methods);
            false
        }
    }
}

/// How the server takes a password: `password`, else `keyboard-interactive` (PAM servers with
/// `PasswordAuthentication no`), else not at all (`None`).
fn password_method(m: &MethodSet) -> Option<MethodKind> {
    [MethodKind::Password, MethodKind::KeyboardInteractive]
        .into_iter()
        .find(|k| m.contains(k))
}

/// [`password_method`] from the server's last refusal (`methods`), else by asking it (`auth
/// none`). Outer `None` = that let us in. Asked before the password is sent, as a refused
/// password may drop the method from the list (russh servers do).
async fn takes_password(
    s: &mut Handle<Client>,
    user: &str,
    methods: &Option<MethodSet>,
) -> std::result::Result<Option<Option<MethodKind>>, russh::Error> {
    Ok(match methods {
        Some(m) => Some(password_method(m)),
        None => match s.authenticate_none(user).await? {
            AuthResult::Success => None,
            AuthResult::Failure {
                remaining_methods, ..
            } => Some(password_method(&remaining_methods)),
        },
    })
}

/// Keyboard-interactive with `pass`: answers the first hidden question (rounds without a
/// question: no answer), at most [`KBD_ROUNDS`] rounds. `None` = it asked something else (a
/// second hidden question such as an OTP, a visible one, several at once): we give up, never
/// sending the password twice.
async fn kbd_password(
    s: &mut Handle<Client>,
    user: &str,
    pass: &str,
    methods: &mut Option<MethodSet>,
) -> std::result::Result<Option<bool>, russh::Error> {
    use client::KeyboardInteractiveAuthResponse as R;
    let mut r = s
        .authenticate_keyboard_interactive_start(user, None)
        .await?;
    let mut answered = false;
    for _ in 0..KBD_ROUNDS {
        let answers = match r {
            R::Success => return Ok(Some(true)),
            R::Failure {
                remaining_methods, ..
            } => {
                *methods = Some(remaining_methods);
                return Ok(Some(false));
            }
            R::InfoRequest { prompts, .. } => match prompts.as_slice() {
                [] => Vec::new(),
                [p] if !p.echo && !answered => {
                    answered = true;
                    vec![pass.to_owned()]
                }
                _ => return Ok(None),
            },
        };
        r = s.authenticate_keyboard_interactive_respond(answers).await?;
    }
    Ok(matches!(r, R::Success).then_some(true))
}

/// Keyboard-interactive rounds answered before giving up.
const KBD_ROUNDS: usize = 3;

/// Runs [`plan`]; `Err` lists what was tried (never a secret). All failed and a key file needs
/// a passphrase: `NEED_PASSPHRASE` for the first such key (the host asks and reopens). Else, no
/// password (or a refused one) and the server takes passwords: `NEED_PASSPHRASE` +
/// `password=1` for `user@host` (the host asks; the answer is used for this mount only).
async fn authenticate(s: &mut Handle<Client>, t: &Target, env: &Env) -> Result<()> {
    let name = format!("{}@{}", t.user, known_hosts::lookup_name(&t.host, t.port));
    let io = |e: russh::Error| Error::new(abi::IO, format!("sftp: {name}: {e}"));
    let rsa = s.best_supported_rsa_hash().await.map_err(io)?.flatten();
    let mut tried = Vec::new();
    let mut fresh = t.passphrase.clone();
    let mut methods = None;
    let mut offered = None;
    let mut ask: Option<(PathBuf, Passphrase)> = None;
    for a in plan(t, env) {
        let ok = match &a {
            Auth::Agent => {
                let Some(mut ag) = agent().await else {
                    continue;
                };
                let ids = ag.request_identities().await.unwrap_or_default();
                tried.push(format!("agent ({} keys)", ids.len()));
                let mut ok = false;
                for id in ids {
                    let key = id.public_key().into_owned();
                    let r = s.authenticate_publickey_with(&t.user, key, rsa, &mut ag);
                    if let Ok(r) = r.await
                        && passed(r, &mut methods)
                    {
                        ok = true;
                        break;
                    }
                }
                ok
            }
            Auth::Key(p) => {
                let shown = p.display();
                match load_key(p, &mut fresh) {
                    Ok(k) => {
                        tried.push(shown.to_string());
                        let k = PrivateKeyWithHashAlg::new(Arc::new(k), rsa);
                        let r = s.authenticate_publickey(&t.user, k).await.map_err(io)?;
                        passed(r, &mut methods)
                    }
                    Err(KeyErr::Locked { wrong }) => {
                        let (why, msg) = match wrong {
                            true => ("wrong passphrase", "wrong passphrase for key"),
                            false => ("passphrase needed", "passphrase needed for key"),
                        };
                        tried.push(format!("{shown} ({why})"));
                        ask.get_or_insert_with(|| {
                            let x = Passphrase {
                                msg: format!("sftp: {name}: {msg} {shown}"),
                                key: shown.to_string(),
                                wrong,
                                password: false,
                            };
                            (p.clone(), x)
                        });
                        false
                    }
                    Err(KeyErr::Bad(e)) => {
                        tried.push(format!("{shown} ({e})"));
                        false
                    }
                }
            }
            Auth::Password => {
                let Some(how) = takes_password(s, &t.user, &methods).await.map_err(io)? else {
                    return Ok(());
                };
                offered = Some(how);
                let pass = t.pass.as_deref().map_or("", String::as_str);
                match how {
                    None => {
                        tried.push("password (the server takes none)".into());
                        false
                    }
                    Some(MethodKind::Password) => {
                        tried.push("password".into());
                        let r = s.authenticate_password(&t.user, pass).await.map_err(io)?;
                        passed(r, &mut methods)
                    }
                    Some(_) => {
                        let r = kbd_password(s, &t.user, pass, &mut methods).await;
                        match r.map_err(io)? {
                            Some(ok) => {
                                tried.push("password (keyboard-interactive)".into());
                                ok
                            }
                            None => {
                                tried.push(
                                    "keyboard-interactive (asks more than a password)".into(),
                                );
                                offered = Some(None);
                                false
                            }
                        }
                    }
                }
            }
        };
        if ok {
            return Ok(());
        }
    }
    if let Some((key, p)) = ask {
        asked().insert(key);
        return Err(Error::new(abi::NEED_PASSPHRASE, p.detail()));
    }
    let offered = match offered {
        Some(how) => how,
        None => match takes_password(s, &t.user, &methods).await.map_err(io)? {
            Some(how) => how,
            None => return Ok(()),
        },
    };
    // No password or a refused one, and the server takes passwords: the host asks the user.
    if offered.is_some() {
        let why = match t.pass.is_some() {
            true => "wrong password",
            false => "password needed",
        };
        let x = Passphrase {
            msg: format!("sftp: {why} for {name}"),
            key: name,
            wrong: t.pass.is_some(),
            password: true,
        };
        return Err(Error::new(abi::NEED_PASSPHRASE, x.detail()));
    }
    let tried = match tried.is_empty() {
        true => "nothing: no agent, key file or bookmark password".to_owned(),
        false => tried.join(", "),
    };
    Err(Error::new(
        abi::AUTH,
        format!("sftp: {name}: authentication failed (tried {tried})"),
    ))
}

/// The type a known_hosts line records for a host-key algorithm (RSA signs with
/// `rsa-sha2-*` but is recorded as `ssh-rsa`).
fn recorded_as(a: &Algorithm) -> &str {
    match a {
        Algorithm::Rsa { .. } => "ssh-rsa",
        a => a.as_str(),
    }
}

/// Host-key algorithms to ask for: only the recorded types (like OpenSSH), in russh's order.
/// `None` = nothing recorded (or none supported): russh's defaults.
fn host_key_algos(recorded: &[String]) -> Option<Vec<Algorithm>> {
    let all = russh::Preferred::default().key;
    let v: Vec<Algorithm> = all
        .iter()
        .filter(|a| recorded.iter().any(|r| r == recorded_as(a)))
        .cloned()
        .collect();
    (!v.is_empty()).then_some(v)
}

/// Connect, verify the host key, log in and start the `sftp` subsystem, all within
/// [`TIMEOUT`] (a stuck agent signature or server can't hang a worker).
pub fn connect(t: &Target, env: &Env) -> Result<Conn> {
    let name = known_hosts::lookup_name(&t.host, t.port);
    let io = |e: &dyn std::fmt::Display| Error::new(abi::IO, format!("sftp: {name}: {e}"));
    let file = env.known_hosts.as_ref().ok_or_else(|| {
        Error::new(
            abi::AUTH,
            "sftp: no home directory (needed for ~/.ssh/known_hosts)",
        )
    })?;
    let known = url::read_optional(file)
        .map_err(|m| Error::new(abi::IO, m))?
        .unwrap_or_default();
    let recorded = known_hosts::recorded_types(&known, &name);
    let mut cfg = client::Config {
        keepalive_interval: Some(TIMEOUT),
        nodelay: true,
        window_size: WINDOW,
        ..client::Config::default()
    };
    if let Some(algos) = host_key_algos(&recorded) {
        cfg.preferred.key = algos.into();
    }
    let refused = Arc::default();
    let h = Client {
        name: name.clone(),
        known,
        file: file.clone(),
        trust: t.trust.clone(),
        refused: Arc::clone(&refused),
    };
    let dial = async {
        let addr = (t.host.as_str(), t.port);
        let mut s = match client::connect(Arc::new(cfg), addr, h).await {
            Ok(s) => s,
            Err(e) => {
                let why = refused
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                let no_host_key = matches!(
                    e,
                    russh::Error::NoCommonAlgo {
                        kind: russh::AlgorithmKind::Key,
                        ..
                    }
                );
                return Err(match why {
                    Some(e) => e,
                    // The server lacks every recorded key type: never fall back to another.
                    None if no_host_key && !recorded.is_empty() => Error::new(
                        abi::AUTH,
                        format!(
                            "sftp: {name}: {e} (the host has a {} key recorded; refused)",
                            recorded.join(" / ")
                        ),
                    ),
                    None => io(&e),
                });
            }
        };
        authenticate(&mut s, t, env).await?;
        let ch = s.channel_open_session().await.map_err(|e| io(&e))?;
        ch.request_subsystem(true, "sftp")
            .await
            .map_err(|e| io(&e))?;
        let scfg = russh_sftp::client::Config {
            max_concurrent_reads: READS,
            ..Default::default()
        };
        let sftp = SftpSession::new_with_config(ch.into_stream(), scfg)
            .await
            .map_err(|e| io(&e))?;
        sftp.set_timeout(REQUEST_TIMEOUT.as_secs());
        Ok(Conn { sftp, ssh: Some(s) })
    };
    let rt = rt()?;
    // The timer is made inside the runtime (an async block is lazy).
    rt.block_on(async { tokio::time::timeout(env.timeout, dial).await })
        .unwrap_or_else(|e| Err(io(&e)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(identity: Option<&str>, pass: bool) -> Target {
        Target {
            host: "h".into(),
            port: 22,
            user: "u".into(),
            pass: pass.then(|| Zeroizing::new("pw".into())),
            identities: identity.into_iter().map(Into::into).collect(),
            identities_only: false,
            passphrase: None,
            trust: None,
        }
    }

    #[test]
    fn auth_plan() {
        let env = Env {
            known_hosts: None,
            default_keys: vec!["d1".into(), "d2".into()],
            agent: true,
            timeout: TIMEOUT,
        };
        let k = |p: &str| Auth::Key(p.into());
        assert_eq!(
            plan(&target(None, true), &env),
            [Auth::Agent, k("d1"), k("d2"), Auth::Password]
        );
        assert_eq!(
            plan(&target(Some("mine"), false), &env),
            [k("mine"), Auth::Agent],
            "an explicit identity replaces the defaults"
        );
        let none = Env {
            agent: false,
            timeout: TIMEOUT,
            default_keys: Vec::new(),
            ..env
        };
        assert_eq!(plan(&target(None, false), &none), []);
        let only = Target {
            identities_only: true,
            ..target(Some("mine"), false)
        };
        assert_eq!(
            plan(
                &only,
                &Env {
                    agent: true,
                    ..none
                }
            ),
            [k("mine")],
            "IdentitiesOnly: no agent"
        );
        assert!(Env::user().agent);
    }

    use crate::fake;
    use std::path::Path;

    /// Own scratch dir per test (tests run in parallel).
    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cmdr-sftp-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn local(port: u16, pass: Option<&str>, identity: Option<&Path>) -> Target {
        Target {
            host: "127.0.0.1".into(),
            port,
            user: "me".into(),
            pass: pass.map(|p| Zeroizing::new(p.into())),
            identities: identity.into_iter().map(Into::into).collect(),
            identities_only: false,
            passphrase: None,
            trust: None,
        }
    }

    /// `known_hosts` with `line` (`{name}` = the server's lookup name).
    fn env(dir: &Path, port: u16, line: &str) -> Env {
        let kh = dir.join("known_hosts");
        let name = known_hosts::lookup_name("127.0.0.1", port);
        std::fs::write(&kh, line.replace("{name}", &name)).unwrap();
        Env {
            known_hosts: Some(kh),
            default_keys: Vec::new(),
            agent: false, // never the developer's real agent
            timeout: TIMEOUT,
        }
    }

    fn list(c: &Conn) -> Vec<String> {
        let rd = rt().unwrap().block_on(c.sftp.read_dir("/")).unwrap();
        rd.map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    }

    fn served() -> fake::Shared {
        let st = fake::Shared::default();
        st.lock().unwrap().tree.insert("/hello".into(), None);
        st
    }

    #[test]
    fn password_login_over_ssh() {
        let port = fake::ssh_server(served(), "pw");
        let d = scratch("pw");
        let e = env(&d, port, &format!("# x\n{{name}} {}\n", fake::HOST_PUB));
        let c = connect(&local(port, Some("pw"), None), &e).unwrap();
        assert!(list(&c).contains(&"hello".to_string()));
        assert!(!c.closed());
        // No password, or a refused one: the host is asked for it (account named, no secret).
        let ask = |pass| {
            let err = connect(&local(port, pass, None), &e).err().unwrap();
            assert_eq!(err.status, abi::NEED_PASSPHRASE, "{}", err.msg);
            assert!(!err.msg.contains("wrong-pw"), "{}", err.msg);
            Passphrase::parse(&err.msg)
        };
        let who = format!("me@[127.0.0.1]:{port}");
        let p = ask(None);
        assert!(p.password && !p.wrong && p.key == who, "{p:?}");
        assert!(p.msg.contains("password needed"), "{}", p.msg);
        let p = ask(Some("wrong-pw"));
        assert!(p.password && p.wrong && p.key == who, "{p:?}");
        assert!(p.msg.contains("wrong password"), "{}", p.msg);
        // A server that takes no passwords: never asks, says what was tried.
        let keys_only = fake::ssh_server(served(), "");
        let e = env(&d, keys_only, &format!("{{name}} {}\n", fake::HOST_PUB));
        let err = connect(&local(keys_only, Some("wrong-pw"), None), &e)
            .err()
            .unwrap();
        assert_eq!(err.status, abi::AUTH);
        assert!(
            err.msg.contains("tried password") && !err.msg.contains("wrong-pw"),
            "{}",
            err.msg
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// PAM style (`PasswordAuthentication no`): the password goes by keyboard-interactive,
    /// and is asked for like a plain one.
    #[test]
    fn keyboard_interactive_password() {
        let port = fake::ssh_server(served(), "kbd:hunter2-pw");
        let d = scratch("kbd");
        let e = env(&d, port, &format!("{{name}} {}\n", fake::HOST_PUB));
        let c = connect(&local(port, Some("hunter2-pw"), None), &e).unwrap();
        assert!(list(&c).contains(&"hello".to_string()));
        for (pass, wrong) in [(None, false), (Some("hunter2"), true)] {
            let err = connect(&local(port, pass, None), &e).err().unwrap();
            assert_eq!(err.status, abi::NEED_PASSPHRASE, "{}", err.msg);
            assert!(!err.msg.contains("hunter2"), "{}", err.msg);
            let p = Passphrase::parse(&err.msg);
            assert!(p.password && p.wrong == wrong, "{p:?}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Password, then a hidden OTP ("Verification code:"): the password is never sent as the
    /// code; it gives up with AUTH instead of asking for the password again and again.
    #[test]
    fn keyboard_interactive_otp_gives_up() {
        let port = fake::ssh_server(served(), "otp:hunter2-pw");
        let d = scratch("otp");
        let e = env(&d, port, &format!("{{name}} {}\n", fake::HOST_PUB));
        let err = connect(&local(port, Some("hunter2-pw"), None), &e)
            .err()
            .unwrap();
        assert_eq!(err.status, abi::AUTH, "{}", err.msg);
        assert!(err.msg.contains("asks more than a password"), "{}", err.msg);
        assert!(!err.msg.contains("hunter2"), "{}", err.msg);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn password_method_prefers_password() {
        use MethodKind::{KeyboardInteractive, Password, PublicKey};
        let m = |k: &[MethodKind]| password_method(&k.into());
        assert_eq!(
            m(&[PublicKey, KeyboardInteractive, Password]),
            Some(Password)
        );
        assert_eq!(m(&[KeyboardInteractive]), Some(KeyboardInteractive));
        assert_eq!(m(&[PublicKey]), None);
    }

    #[test]
    fn key_file_login_and_encrypted_key() {
        let port = fake::ssh_server(served(), ""); // keys only: a failure is AUTH, not a prompt
        let d = scratch("key");
        let e = env(&d, port, &format!("{{name}} {}\n", fake::HOST_PUB));
        let key = d.join("id");
        std::fs::write(&key, fake::USER_KEY).unwrap();
        let c = connect(&local(port, None, Some(&key)), &e).unwrap();
        assert!(list(&c).contains(&"hello".to_string()));
        let err = connect(&local(port, None, Some(&d.join("missing"))), &e)
            .err()
            .unwrap();
        assert_eq!(err.status, abi::AUTH, "{}", err.msg);
        // Default keys are used when the bookmark names none.
        let e = Env {
            default_keys: vec![key],
            ..e
        };
        assert!(connect(&local(port, None, None), &e).is_ok());
        let none = Env {
            default_keys: Vec::new(),
            ..e
        };
        let err = connect(&local(port, None, None), &none).err().unwrap();
        assert!(err.msg.contains("tried nothing"), "{}", err.msg);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn encrypted_key_asks_for_its_passphrase() {
        let port = fake::ssh_server(served(), "pw");
        let d = scratch("enc");
        let e = env(&d, port, &format!("{{name}} {}\n", fake::HOST_PUB));
        let enc = d.join("enc");
        std::fs::write(&enc, fake::ENCRYPTED_KEY).unwrap();
        let with = |pw: Option<&str>| Target {
            passphrase: pw.map(|p| Zeroizing::new(p.into())),
            ..local(port, None, Some(&enc))
        };
        let asked = |pw: Option<&str>| {
            let err = connect(&with(pw), &e).err().unwrap();
            assert_eq!(err.status, abi::NEED_PASSPHRASE, "{}", err.msg);
            assert!(!err.msg.contains("hunter2"), "{}", err.msg);
            Passphrase::parse(&err.msg)
        };
        let p = asked(None);
        assert_eq!((p.key, p.wrong), (enc.display().to_string(), false));
        assert!(p.msg.contains("passphrase needed"), "{}", p.msg);
        let p = asked(Some("hunter2"));
        assert!(p.wrong && p.msg.contains("wrong passphrase"), "{}", p.msg);
        let c = connect(&with(Some("secret")), &e).unwrap();
        assert!(list(&c).contains(&"hello".to_string()));
        // Cached for the session: no second prompt, a stale typed one is not even tried.
        assert!(connect(&with(None), &e).is_ok());
        assert!(connect(&with(Some("hunter2")), &e).is_ok());
        // A password that works wins over asking.
        passphrases().remove(&enc);
        let t = Target {
            pass: Some(Zeroizing::new("pw".into())),
            ..with(None)
        };
        assert!(connect(&t, &e).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn typed_passphrase_goes_only_to_the_key_asked_about() {
        let port = fake::ssh_server(served(), "pw");
        let d = scratch("enc2");
        let e = env(&d, port, &format!("{{name}} {}\n", fake::HOST_PUB));
        let (a, b) = (d.join("a"), d.join("b"));
        std::fs::write(&a, fake::OTHER_ENCRYPTED_KEY).unwrap(); // the server rejects it
        std::fs::write(&b, fake::ENCRYPTED_KEY).unwrap();
        let with = |pw: Option<&str>| Target {
            passphrase: pw.map(|p| Zeroizing::new(p.into())),
            identities: vec![a.clone(), b.clone()],
            ..local(port, None, None)
        };
        let ask = |pw: Option<&str>| Passphrase::parse(&connect(&with(pw), &e).err().unwrap().msg);
        assert_eq!(ask(None).key, a.display().to_string());
        // A's passphrase: A decrypts (cached) but is refused; now B is asked about.
        let p = ask(Some("other"));
        assert_eq!((p.key, p.wrong), (b.display().to_string(), false));
        // B's passphrase reaches B (not swallowed by cached A) and connects.
        assert!(connect(&with(Some("secret")), &e).is_ok());
        assert!(!asked().contains(&a) && !asked().contains(&b));
        // A stale secret is never tried on a key nobody asked about.
        passphrases().remove(&b);
        let p = ask(Some("other"));
        assert_eq!((p.key, p.wrong), (b.display().to_string(), false));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn host_key_must_be_known() {
        let port = fake::ssh_server(served(), "pw");
        let d = scratch("hk");
        let t = local(port, Some("pw"), None);
        // Unknown: UNKNOWN_HOST_KEY with what the host shows in its "trust it?" prompt.
        let err = connect(&t, &env(&d, port, "")).err().unwrap();
        assert_eq!(err.status, abi::UNKNOWN_HOST_KEY, "{}", err.msg);
        let x = HostKey::parse(&err.msg);
        assert!(x.msg.contains("unknown host key SHA256:"), "{}", x.msg);
        let want = format!("[127.0.0.1]:{port} {}", fake::HOST_PUB);
        assert!(x.msg.contains(&want), "suggests the line to add: {}", x.msg);
        assert_eq!(x.host, format!("[127.0.0.1]:{port}"));
        assert_eq!(x.key_type, "ssh-ed25519");
        assert!(x.fingerprint.starts_with("SHA256:"), "{}", x.fingerprint);
        // Another fingerprint trusted: still asks; nothing written.
        let kh = d.join("known_hosts");
        let wrong = Target {
            trust: Some("SHA256:nope".into()),
            ..local(port, Some("pw"), None)
        };
        let err = connect(&wrong, &env(&d, port, "# mine")).err().unwrap();
        assert_eq!(err.status, abi::UNKNOWN_HOST_KEY);
        assert_eq!(std::fs::read_to_string(&kh).unwrap(), "# mine");
        // That fingerprint trusted: connects and records the key (after the last line).
        let yes = Target {
            trust: Some(x.fingerprint.clone()),
            ..local(port, Some("pw"), None)
        };
        let e = env(&d, port, "# mine");
        let c = connect(&yes, &e).unwrap();
        assert!(list(&c).contains(&"hello".to_string()));
        let saved = std::fs::read_to_string(&kh).unwrap();
        assert_eq!(saved, format!("# mine\n{want}\n"));
        // Remembered: no trust needed any more (a fresh known_hosts read).
        assert!(connect(&t, &e).is_ok());
        // A CHANGED key is refused loudly, even with its fingerprint "trusted"; nothing written.
        let other = format!("{{name}} ssh-ed25519 {}\n", fake::USER_PUB);
        let err = connect(&yes, &env(&d, port, &other)).err().unwrap();
        assert_eq!(err.status, abi::AUTH);
        assert!(err.msg.contains("HOST KEY CHANGED"), "{}", err.msg);
        let kept = std::fs::read_to_string(&kh).unwrap();
        assert_eq!(kept, other.replace("{name}", &x.host));
        // Revoked / another key type recorded (refused at algorithm choice): refused too, trust
        // or not; nothing written.
        let revoked = format!("@revoked {{name}} {}\n", fake::HOST_PUB);
        let rsa = "{name} ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\n";
        for text in [revoked.as_str(), rsa] {
            let err = connect(&yes, &env(&d, port, text)).err().unwrap();
            assert_eq!(err.status, abi::AUTH, "{text}: {}", err.msg);
            let kept = std::fs::read_to_string(&kh).unwrap();
            assert_eq!(kept, text.replace("{name}", &x.host));
        }
        // known_hosts can't be written (its dir is a file): a clear error, no connection.
        let blocker = d.join("blocker");
        std::fs::write(&blocker, "").unwrap();
        let dir = Env {
            known_hosts: Some(blocker.join("known_hosts")),
            ..env(&d, port, "")
        };
        let err = connect(&yes, &dir).err().unwrap();
        // Unix fails already reading it (ENOTDIR); Windows reads "not found", then can't save.
        assert!(err.msg.contains("blocker"), "{}", err.msg);
        assert!(
            !cfg!(windows) || err.msg.contains("could not save the host key"),
            "{}",
            err.msg
        );
        let no_home = Env {
            known_hosts: None,
            default_keys: Vec::new(),
            agent: false,
            timeout: TIMEOUT,
        };
        let err = connect(&t, &no_home).err().unwrap();
        assert!(err.msg.contains("no home directory"), "{}", err.msg);
        // Only an RSA key recorded: ask for RSA only, never accept the server's ed25519.
        let rsa = "{name} ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\n";
        let err = connect(&t, &env(&d, port, rsa)).err().unwrap();
        assert_eq!(err.status, abi::AUTH);
        assert!(
            err.msg.contains("has a ssh-rsa key recorded"),
            "{}",
            err.msg
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn recorded_types_pick_host_key_algorithms() {
        assert_eq!(host_key_algos(&[]), None);
        assert_eq!(host_key_algos(&["ssh-dss-unknown".into()]), None);
        let ed = host_key_algos(&["ssh-ed25519".into()]).unwrap();
        assert_eq!(ed, [Algorithm::Ed25519]);
        let rsa = host_key_algos(&["ssh-rsa".into()]).unwrap();
        assert!(!rsa.is_empty() && rsa.iter().all(|a| recorded_as(a) == "ssh-rsa"));
    }

    #[test]
    fn unreachable_server_is_io() {
        // Keep the port bound (a freed port can be reused by a parallel test's fake server):
        // accept and drop at once, so the SSH handshake fails with a plain IO error.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                drop(s);
            }
        });
        let d = scratch("unreach");
        // A recorded key must not turn a refused connection into a host-key refusal.
        let kh = format!("{{name}} {}\n", fake::HOST_PUB);
        let err = connect(&local(port, None, None), &env(&d, port, &kh))
            .err()
            .unwrap();
        assert_eq!(err.status, abi::IO, "{}", err.msg);
        assert!(!err.msg.contains("recorded"), "{}", err.msg);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_silent_server_times_out() {
        // Accepts TCP (backlog) but never speaks SSH.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let d = scratch("silent");
        let e = Env {
            timeout: Duration::from_millis(300),
            ..env(&d, port, "")
        };
        let err = connect(&local(port, None, None), &e).err().unwrap();
        assert_eq!(err.status, abi::IO);
        assert!(err.msg.contains("deadline"), "{}", err.msg);
        drop(l);
        std::fs::remove_dir_all(&d).unwrap();
    }
}

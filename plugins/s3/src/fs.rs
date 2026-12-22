//! Filesystem semantics over S3: dirs = `/`-delimited prefixes (+ optional `dir/` markers).
//! `gs://` (Google Cloud Storage, [`Flavor::Gcs`]) works the same over its S3-compatible API.
//! Paths after `s3://`: `` = AWS profiles, `<profile>` = its buckets, `<profile>/<bucket>/key`;
//! `<bucket>/key` (first segment not a profile) = the first profile that can list the bucket.
//! The profile list starts with [`NEW_CONNECTION`]: Commander opens a form for it (a new
//! profile in the AWS files, core/src/plugin/s3.rs); here every op on it is refused.
#[cfg(test)]
mod bench;
mod mv;
pub mod resume;
mod rm;

use crate::client::{Client, Error, Req, Result};
use crate::config::{Aws, Flavor};
use crate::settings::{self, MIB, Tuning};
use crate::xml::{self, Obj, Page};
use crate::{download, verify};
use commander_plugin_abi::{self as abi, glue::Cancel};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

/// Listing / stat item. `name` empty for stat.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub name: String,
    pub dir: bool,
    pub size: u64,
    /// unix ns.
    pub mtime: Option<i64>,
}

impl Item {
    fn dir(name: impl Into<String>, mtime: Option<i64>) -> Self {
        Self {
            name: name.into(),
            dir: true,
            size: 0,
            mtime,
        }
    }
}

const MAX_PARTS: usize = 10_000;

/// Multipart part size for a total of `hint` bytes (`u64::MAX` = unknown): >= `min`
/// (`upload_part_mib`), whole MiB, and big enough that the object fits in 10,000 parts.
pub fn part_size(hint: u64, min: u64) -> u64 {
    let need = match hint {
        u64::MAX => 16 * MIB,
        h => h.div_ceil(MAX_PARTS as u64).next_multiple_of(MIB),
    };
    need.max(min)
}

/// Host-safe plain name (the host rejects `/`, `\`, `:`, NUL, `.`, `..`): others are skipped.
pub(crate) fn valid_name(n: &str) -> bool {
    !n.is_empty() && n != "." && n != ".." && !n.contains(['/', '\\', ':', '\0'])
}

/// Page -> items relative to `prefix` (marker `prefix` itself and unsafe names dropped).
pub fn items_of(prefix: &str, page: Page) -> Vec<Item> {
    let dirs = page.dirs.into_iter().filter_map(|d| {
        let n = d.strip_prefix(prefix)?.strip_suffix('/')?;
        valid_name(n).then(|| Item::dir(n, None))
    });
    let files = page.files.into_iter().filter_map(|o| {
        let n = o.key.strip_prefix(prefix)?;
        valid_name(n).then(|| Item {
            name: n.to_owned(),
            dir: false,
            size: o.size,
            mtime: o.mtime,
        })
    });
    dirs.chain(files).collect()
}

/// Parent prefix of `key` (`a/b/c` -> `a/b`), `None` at the bucket root.
fn parent(key: &str) -> Option<&str> {
    key.rsplit_once('/').map(|(p, _)| p)
}

/// Pseudo dir at `s3://` (never a profile name: `config::usable_name`). Commander's
/// `plugin::s3::NEW_CONNECTION` must match.
pub const NEW_CONNECTION: &str = "<New connection>";

/// What a path after `s3://` addresses. A profile name wins over a bucket name.
#[derive(Debug, PartialEq, Eq)]
pub enum Target<'a> {
    Profiles,
    /// [`NEW_CONNECTION`] (or below it).
    New,
    /// Buckets of a profile.
    Buckets(&'a str),
    /// `profile` None: the first profile that can list `bucket`. `key` "" = the bucket itself.
    Obj {
        profile: Option<&'a str>,
        bucket: &'a str,
        key: &'a str,
    },
}

/// Parse `full` (segments after `s3://`) against the known `profiles`.
pub fn target<'a>(full: &'a str, profiles: &[String]) -> Target<'a> {
    let full = full.trim_matches('/');
    if full.is_empty() {
        return Target::Profiles;
    }
    let (first, rest) = full.split_once('/').unwrap_or((full, ""));
    if first == NEW_CONNECTION {
        return Target::New;
    }
    if !profiles.iter().any(|p| p == first) {
        return Target::Obj {
            profile: None,
            bucket: first,
            key: rest,
        };
    }
    match rest.split_once('/') {
        _ if rest.is_empty() => Target::Buckets(first),
        Some((bucket, key)) => Target::Obj {
            profile: Some(first),
            bucket,
            key,
        },
        None => Target::Obj {
            profile: Some(first),
            bucket: rest,
            key: "",
        },
    }
}

/// Try profiles in `order` until `probe` succeeds. NOT_FOUND stops at once (bucket names are
/// global: no other profile will find it). All fail: the first AUTH_EXPIRED error (a login
/// may fix it), else the first error.
pub fn first_ok<T>(
    order: &[String],
    none: &str,
    mut probe: impl FnMut(&str) -> Result<T>,
) -> Result<(String, T)> {
    let mut errs = Vec::new();
    for p in order {
        match probe(p) {
            Ok(t) => return Ok((p.clone(), t)),
            Err(e) if e.status == abi::NOT_FOUND => return Err(e),
            Err(e) => errs.push(e),
        }
    }
    let i = errs
        .iter()
        .position(|e| e.status == abi::AUTH_EXPIRED)
        .unwrap_or(0);
    Err(errs
        .into_iter()
        .nth(i)
        .unwrap_or_else(|| Error::new(abi::AUTH, none)))
}

/// (service, bucket) -> profile found by the fallback, for this process.
type Picks = HashMap<(Flavor, String), String>;
static BUCKETS: LazyLock<Mutex<Picks>> = LazyLock::new(Mutex::default);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn invalid(msg: String) -> Error {
    Error::new(abi::INVALID, msg)
}

fn unsupported(path: &str) -> Error {
    Error::new(
        abi::UNSUPPORTED,
        format!("s3: {path:?}: not supported on a bucket / the bucket or profile list"),
    )
}

/// Folder size asked on a profile or the profile list (a whole account of buckets).
pub const WHOLE_ACCOUNT: &str = "s3: size a bucket or folder, not a whole account";

/// One mount: `s3://` or `s3://<profile or bucket>`.
pub struct S3 {
    /// The mount's first segment ("" for `s3://`).
    authority: String,
    aws: Aws,
    profiles: Vec<String>,
    /// profile -> its client or why it has none (credentials read once per mount; the host
    /// drops the mount on an auth error, so a login resets this).
    stores: Mutex<HashMap<String, Result<Arc<Store>>>>,
    cli: Cli,
    /// Can this store list the bucket (fallback)? ListObjectsV2 max-keys 1; a fake in tests.
    probe: fn(&Store, &str) -> Result<()>,
    /// [`Client::tuning`].
    tuning: Option<Tuning>,
    /// Remembered multipart uploads ([`resume`]; `None`: none, as in tests).
    uploads: Option<PathBuf>,
}

/// Runs the AWS CLI credential export ([`crate::config::aws_cli`]; a fake in tests).
type Cli = fn(&str) -> std::result::Result<String, String>;

/// Where a path resolved to.
enum At {
    Profiles,
    /// A profile's bucket list: (profile, its client).
    Buckets(String, Arc<Store>),
    Obj(Arc<Store>, String, String),
}

impl S3 {
    /// `config` = `s3://` or `s3://<profile or bucket>` (or `gs://...`).
    pub fn open(config: &str) -> Result<Self> {
        let (flavor, rest) = Flavor::split(config)
            .ok_or_else(|| invalid(format!("{config}: not an s3:// or gs:// mount")))?;
        if rest.contains('/') {
            return Err(invalid(format!("{config}: bad bucket")));
        }
        Ok(Self {
            tuning: None,
            uploads: resume::file(),
            ..Self::with(rest, Aws::load(flavor), crate::config::aws_cli)
        })
    }

    fn with(authority: &str, aws: Aws, cli: Cli) -> Self {
        Self {
            authority: authority.to_owned(),
            profiles: aws.profiles(),
            aws,
            stores: Mutex::default(),
            cli,
            probe: |st, b| st.page(b, "", false, None, Some(1)).map(drop),
            tuning: Some(Tuning::default()),
            uploads: None,
        }
    }

    /// After an op on `bucket`: a rejection (AUTH / DENIED) forgets its cached profile, so the
    /// next try runs the fallback again.
    fn checked<T>(&self, bucket: &str, r: Result<T>) -> Result<T> {
        if let Err(e) = &r
            && matches!(e.status, abi::AUTH | abi::DENIED)
        {
            lock(&BUCKETS).remove(&self.pick(bucket));
        }
        r
    }

    fn pick(&self, bucket: &str) -> (Flavor, String) {
        (self.aws.flavor, bucket.to_owned())
    }

    fn scheme(&self) -> &'static str {
        self.aws.flavor.scheme()
    }

    /// Client of profile `p` (made on first use: may run the AWS CLI).
    fn store(&self, p: &str) -> Result<Arc<Store>> {
        if let Some(s) = lock(&self.stores).get(p) {
            return s.clone();
        }
        let st = self.aws.config(p, &self.cli).map(|cfg| {
            let st = Store::new(Client::new(cfg, self.tuning));
            if let Some(u) = &self.uploads {
                let _ = st.uploads.set(u.clone());
            }
            Arc::new(st)
        });
        lock(&self.stores).entry(p.to_owned()).or_insert(st).clone()
    }

    /// Store of the first profile that can list `bucket` (remembered per process).
    fn store_for_bucket(&self, bucket: &str) -> Result<Arc<Store>> {
        let known = lock(&BUCKETS).get(&self.pick(bucket)).cloned();
        if let Some(p) = known {
            return self.store(&p); // its error (e.g. expired) is the one to show
        }
        let none = self.aws.flavor.no_profiles();
        let (p, st) = first_ok(&self.profiles, none, |p| {
            let st = self.store(p)?;
            (self.probe)(&st, bucket)?;
            Ok(st)
        })?;
        lock(&BUCKETS).insert(self.pick(bucket), p);
        Ok(st)
    }

    /// Segments after `s3://` of mount-relative `path`.
    fn full(&self, path: &str) -> String {
        match (self.authority.as_str(), path) {
            (a, "") => a.to_owned(),
            ("", p) => p.to_owned(),
            (a, p) => format!("{a}/{p}"),
        }
    }

    /// Real S3 URL of a path under a profile (`<profile>/<bucket>/key` -> `s3://bucket/key`):
    /// the profile is a Commander level, not part of S3. No I/O. None: not under a profile
    /// (the profile / bucket lists, or an old-style `s3://bucket/...` path, already public).
    pub fn public_url(&self, path: &str) -> Option<String> {
        match target(&self.full(path), &self.profiles) {
            Target::Obj {
                profile: Some(_),
                bucket,
                key,
            } => Some(match key {
                "" => format!("{}://{bucket}", self.scheme()),
                k => format!("{}://{bucket}/{k}", self.scheme()),
            }),
            _ => None,
        }
    }

    fn at(&self, path: &str) -> Result<At> {
        let full = self.full(path);
        Ok(match target(&full, &self.profiles) {
            Target::Profiles => At::Profiles,
            Target::New => {
                let what = match self.aws.flavor {
                    Flavor::S3 => "an S3",
                    Flavor::Gcs => "a Google Cloud Storage",
                };
                return Err(invalid(format!(
                    "{}: {NEW_CONNECTION} is not a folder: open it to add {what} connection",
                    self.scheme()
                )));
            }
            Target::Buckets(p) => At::Buckets(p.to_owned(), self.store(p)?),
            Target::Obj {
                profile,
                bucket,
                key,
            } => {
                let st = match profile {
                    Some(p) => self.store(p)?,
                    None => self.store_for_bucket(bucket)?,
                };
                At::Obj(st, bucket.to_owned(), key.to_owned())
            }
        })
    }

    /// (store, bucket, key) of an object path; the lists / a bucket itself are not one.
    fn key(&self, path: &str) -> Result<(Arc<Store>, String, String)> {
        match self.at(path)? {
            At::Obj(st, b, k) if !k.is_empty() => Ok((st, b, k)),
            _ => Err(unsupported(path)),
        }
    }

    pub fn stat(&self, path: &str) -> Result<Item> {
        match self.at(path)? {
            At::Profiles | At::Buckets(..) => Ok(Item::dir("", None)),
            At::Obj(st, b, k) => self.checked(&b, st.stat(&b, &k)),
        }
    }

    pub fn list(self: &Arc<Self>, path: &str) -> Result<Lister> {
        match self.at(path)? {
            At::Profiles => Ok(Lister::items(
                std::iter::once(NEW_CONNECTION)
                    .chain(self.profiles.iter().map(String::as_str))
                    .map(|p| Item::dir(p, None))
                    .collect(),
                abi::ICON_ACCOUNT,
            )),
            At::Buckets(p, st) => self.buckets(&p, &st),
            At::Obj(st, b, k) => self.checked(&b, st.list(&b, &k)),
        }
    }

    /// Profile `p`'s root: ListBuckets + the profile's own `bucket = ...` ones. An account
    /// that may not list the buckets (403, or no project for a Google account) gets just its
    /// own; without any, the error says how to reach a bucket.
    fn buckets(&self, p: &str, st: &Store) -> Result<Lister> {
        let mine = self.aws.buckets(p);
        let mut items = match st.buckets() {
            Ok(v) => v,
            Err(e) if !mine.is_empty() && matches!(e.status, abi::DENIED | abi::INVALID) => {
                Vec::new()
            }
            Err(e) if e.status == abi::DENIED => {
                let of =
                    st.c.project()
                        .map_or(String::new(), |x| format!(" of project {x}"));
                let what = match self.aws.flavor {
                    Flavor::S3 => "add `bucket = <name>` to the profile",
                    Flavor::Gcs => "set Bucket in the connection",
                };
                let msg = format!(
                    "{} - this account cannot list the buckets{of}: open {}://{p}/<bucket>, or \
                     {what}.",
                    e.msg,
                    self.scheme()
                );
                return Err(Error { msg, ..e });
            }
            Err(e) => return Err(e),
        };
        for b in mine {
            if !items.iter().any(|i| i.name == b) {
                items.push(Item::dir(b, None));
            }
        }
        Ok(Lister::items(items, abi::ICON_BUCKET))
    }

    /// `c` = the host's cancel flag (enables parallel chunks), None = one plain GET.
    pub fn reader(
        &self,
        path: &str,
        offset: u64,
        c: Option<Cancel>,
    ) -> Result<Box<dyn Read + Send>> {
        let (st, b, k) = self.key(path)?;
        self.checked(&b, st.reader(&b, &k, offset, c))
    }

    pub fn writer(&self, path: &str, overwrite: bool, hint: u64) -> Result<Writer> {
        let (st, b, k) = self.key(path)?;
        self.checked(&b, st.writer(&b, &k, overwrite, hint))
    }

    pub fn mkdir(&self, path: &str) -> Result<()> {
        let (st, b, k) = self.key(path)?;
        self.checked(&b, st.mkdir(&b, &k))
    }

    pub fn remove_file(&self, path: &str) -> Result<()> {
        let (st, b, k) = self.key(path)?;
        self.checked(&b, st.remove_file(&b, &k))
    }

    pub fn remove_dir(&self, path: &str) -> Result<()> {
        let (st, b, k) = self.key(path)?;
        self.checked(&b, st.remove_dir(&b, &k))
    }

    /// (objects, bytes) under a folder: one ListObjectsV2 without a delimiter (paginated)
    /// per bucket; a bucket = all of it, a profile = all its buckets. `dir/` markers not counted.
    /// `progress(bytes so far)` after each page. The profile / bucket lists are refused with
    /// INVALID (never UNSUPPORTED: the host would walk the whole account instead).
    pub fn dir_size(
        &self,
        path: &str,
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64),
    ) -> Result<(u64, u64)> {
        match self.at(path)? {
            At::Profiles | At::Buckets(..) => Err(invalid(WHOLE_ACCOUNT.into())),
            At::Obj(st, b, k) => {
                let prefix = match k.is_empty() {
                    true => String::new(),
                    false => format!("{k}/"),
                };
                self.checked(&b, st.sum(&b, &prefix, cancelled, progress))
            }
        }
    }

    /// Properties rows: an object = its HEAD (one request); a bucket / prefix = its URL (no
    /// request for a bucket; a prefix is what a HEAD finds no object for).
    pub fn properties(
        &self,
        path: &str,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<(String, String)>> {
        let (st, b, k) = match self.at(path)? {
            At::Obj(st, b, k) => (st, b, k),
            _ => return Err(unsupported(path)),
        };
        let row = |n: &str, v: String| (n.to_owned(), v);
        let s = self.scheme();
        if k.is_empty() {
            return Ok(vec![row("URL", format!("{s}://{b}")), row("Bucket", b)]);
        }
        if cancelled() {
            return Err(Error::new(abi::CANCELLED, "cancelled"));
        }
        match self.checked(&b, st.head_props(&b, &k))? {
            Some(mut rows) => {
                rows.insert(0, row("URL", format!("{s}://{b}/{k}")));
                Ok(rows)
            }
            None => Ok(vec![
                row("URL", format!("{s}://{b}/{k}/")),
                row("Bucket", b),
                row("Prefix", format!("{k}/")),
            ]),
        }
    }

    /// Same-mount F5: a server-side copy within one profile. Across profiles: UNSUPPORTED
    /// (the host streams it instead).
    pub fn copy(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let (fs, fb, fk) = self.key(from)?;
        let (ts, tb, tk) = self.key(to)?;
        if !Arc::ptr_eq(&fs, &ts) {
            return Err(Error::new(abi::UNSUPPORTED, "s3: copy between connections"));
        }
        self.checked(&fb, fs.copy_file((&fb, &fk), (&tb, &tk), cancelled))
    }

    /// Within one profile only. `progress(bytes moved, bytes listed so far)`.
    pub fn rename(
        &self,
        from: &str,
        to: &str,
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64, u64),
    ) -> Result<()> {
        let (fs, fb, fk) = self.key(from)?;
        let (ts, tb, tk) = self.key(to)?;
        if !Arc::ptr_eq(&fs, &ts) {
            return Err(Error::new(
                abi::UNSUPPORTED,
                match self.aws.flavor {
                    Flavor::S3 => "s3: moving between AWS profiles is not supported (copy instead)",
                    Flavor::Gcs => "gs: moving between connections is not supported (copy instead)",
                },
            ));
        }
        self.checked(&fb, fs.rename(&fb, &fk, &tb, &tk, (cancelled, progress)))
    }

    /// F8 on a folder (B89): every key under `<key>/` ([`Store::remove_tree`]). A bucket and
    /// the lists: UNSUPPORTED (the host walks it, as before).
    pub fn remove_tree(
        &self,
        path: &str,
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64, u64),
    ) -> Result<()> {
        match self.at(path)? {
            At::Obj(st, b, k) if !k.is_empty() => {
                let r = st.remove_tree(&b, &format!("{k}/"), cancelled, progress);
                self.checked(&b, r)
            }
            _ => Err(unsupported(path)),
        }
    }
}

/// One profile's client: bucket/key operations.
pub struct Store {
    pub(crate) c: Client,
    /// (bucket, dir key) seen to exist: a copy into a folder checks it once, not per file.
    /// Stale only after a delete elsewhere, and then a write just recreates the prefix.
    dirs: Mutex<HashSet<(String, String)>>,
    /// The [`resume`] state file (unset: big uploads are not remembered).
    pub(crate) uploads: OnceLock<PathBuf>,
}

impl Store {
    pub(crate) fn new(c: Client) -> Self {
        Self {
            c,
            dirs: Mutex::default(),
            uploads: OnceLock::new(),
        }
    }

    /// AbortMultipartUpload `id` of `b/k` (best effort: its parts may already be gone).
    fn abort(&self, b: &str, k: &str, id: &str) {
        let _ = self
            .c
            .send(&Req::new("DELETE", Some(b), k).q("uploadId", id));
    }

    /// The tuning for a transfer starting now (Options > Plugins edits apply to the next one).
    fn tuning(&self) -> Tuning {
        self.c.tuning()
    }

    fn page(
        &self,
        b: &str,
        prefix: &str,
        delim: bool,
        token: Option<&str>,
        max: Option<u32>,
    ) -> Result<Page> {
        let mut r = Req::new("GET", Some(b), "")
            .q("list-type", "2")
            .q("prefix", prefix);
        if delim {
            r = r.q("delimiter", "/");
        }
        if let Some(t) = token {
            r = r.q("continuation-token", t);
        }
        let max = max.unwrap_or_else(|| self.tuning().page);
        r = r.q("max-keys", max.to_string());
        xml::list_objects(&self.c.send_text(&r)?).map_err(|m| Error::new(abi::IO, m))
    }

    /// A no-delimiter page whose request (and its retries) gives up once `stop` is set.
    fn page_until(
        &self,
        b: &str,
        prefix: &str,
        token: Option<&str>,
        stop: &AtomicBool,
    ) -> Result<Page> {
        let mut r = Req::new("GET", Some(b), "")
            .q("list-type", "2")
            .q("prefix", prefix)
            .q("max-keys", self.tuning().page.to_string())
            .stop(stop);
        if let Some(t) = token {
            r = r.q("continuation-token", t);
        }
        xml::list_objects(&self.c.send_text(&r)?).map_err(|m| Error::new(abi::IO, m))
    }

    /// Any key under `prefix` (which ends in `/`)?
    fn has_prefix(&self, b: &str, prefix: &str) -> Result<bool> {
        let p = self.page(b, prefix, false, None, Some(1))?;
        Ok(!p.files.is_empty() || !p.dirs.is_empty())
    }

    fn head(&self, b: &str, k: &str) -> Result<Option<Item>> {
        let resp = match self.c.send(&Req::new("HEAD", Some(b), k)) {
            Err(e) if e.status == abi::NOT_FOUND => return Ok(None),
            r => r?,
        };
        let hdr = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok());
        Ok(Some(Item {
            name: String::new(),
            dir: false,
            size: hdr("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            mtime: hdr("last-modified").and_then(crate::sign::parse_http_date),
        }))
    }

    /// HEAD: (size, ETag) of `b/k`, `None` = no such object.
    /// A Complete that answered NoSuchUpload (`lost`): `Ok` only if the object there has
    /// `size` bytes and the multipart ETag of exactly `parts`, else `lost` saying why.
    fn proven(
        &self,
        (b, k): (&str, &str),
        size: u64,
        parts: &[xml::Part],
        lost: &Error,
    ) -> Result<()> {
        let want = multipart_etag(parts);
        let got = self.head_etag(b, k)?;
        match (&want, &got) {
            (Some(w), Some((n, g))) if *n == size && g.trim_matches('"') == w => Ok(()),
            _ => {
                let msg = format!(
                    "{}; the object there (ETag {got:?}) is not proven to be this upload \
                     ({want:?}): the source is kept",
                    lost.msg
                );
                Err(Error {
                    msg,
                    ..lost.clone()
                })
            }
        }
    }

    fn head_etag(&self, b: &str, k: &str) -> Result<Option<(u64, String)>> {
        let resp = match self.c.send(&Req::new("HEAD", Some(b), k)) {
            Err(e) if e.status == abi::NOT_FOUND => return Ok(None),
            r => r?,
        };
        let hdr = |n: &str| resp.headers().get(n).and_then(|v| v.to_str().ok());
        let size = hdr("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        Ok(Some((size, hdr("etag").unwrap_or_default().to_owned())))
    }

    /// HEAD Object as properties rows (`None` = no such object). User metadata last.
    fn head_props(&self, b: &str, k: &str) -> Result<Option<Vec<(String, String)>>> {
        let resp = match self.c.send(&Req::new("HEAD", Some(b), k)) {
            Err(e) if e.status == abi::NOT_FOUND => return Ok(None),
            r => r?,
        };
        Ok(Some(object_props(b, k, resp.headers())))
    }

    /// File (HEAD), else dir (prefix has keys), else absent.
    fn kind(&self, b: &str, k: &str) -> Result<Option<Item>> {
        if let Some(f) = self.head(b, k)? {
            return Ok(Some(f));
        }
        Ok(self
            .has_prefix(b, &format!("{k}/"))?
            .then(|| Item::dir("", None)))
    }

    fn parent_exists(&self, b: &str, k: &str) -> Result<bool> {
        let Some(p) = parent(k) else { return Ok(true) };
        let dir = (b.to_owned(), p.to_owned());
        if lock(&self.dirs).contains(&dir) {
            return Ok(true);
        }
        let yes = self.has_prefix(b, &format!("{p}/"))?;
        if yes {
            let mut dirs = lock(&self.dirs);
            if dirs.len() >= 10_000 {
                dirs.clear(); // ponytail: bounded by dropping all; LRU if it ever matters
            }
            dirs.insert(dir);
        }
        Ok(yes)
    }

    /// (`k` is an object, `k/` has keys). One LIST of the names starting with `k` answers both
    /// (a request per uploaded file, not two): `k` sorts first, so it is on the first page;
    /// `k/` may follow later pages of `k*` names, then one more LIST asks for it alone.
    fn file_or_dir(&self, b: &str, k: &str) -> Result<(bool, bool)> {
        let p = self.page(b, k, true, None, Some(1000))?;
        let dir = format!("{k}/");
        let file = p.files.iter().any(|o| o.key == k);
        let has_dir = p.dirs.contains(&dir);
        if file || has_dir || p.next.is_none() {
            return Ok((file, has_dir));
        }
        Ok((false, self.has_prefix(b, &dir)?))
    }

    /// NOT_FOUND, or INVALID when `k` is the other kind (`dir` = what was expected).
    fn missing(&self, b: &str, k: &str, dir: bool) -> Error {
        let other = match dir {
            true => self.head(b, k).map(|h| h.is_some()),
            false => self.has_prefix(b, &format!("{k}/")),
        };
        match other {
            Ok(true) if dir => invalid(format!("s3: {b}/{k}: not a directory")),
            Ok(true) => invalid(format!("s3: {b}/{k}: is a directory")),
            Ok(false) => Error::new(abi::NOT_FOUND, format!("s3: {b}/{k}: not found")),
            Err(e) => e,
        }
    }

    /// PutObject with `Content-MD5` / CRC32 (the server refuses a body that arrived changed).
    fn put(&self, b: &str, k: &str, body: &[u8]) -> Result<()> {
        let r = Req::new("PUT", Some(b), k).checked_body(body);
        self.c.send(&r).map(drop)
    }

    fn delete(&self, b: &str, k: &str) -> Result<()> {
        self.c.send(&Req::new("DELETE", Some(b), k)).map(drop)
    }

    /// After removing `k`, keep its parent dir visible with a marker (S3 drops empty prefixes).
    fn keep_parent(&self, b: &str, k: &str) {
        if let Some(p) = parent(k) {
            let pre = format!("{p}/");
            if let Ok(false) = self.has_prefix(b, &pre) {
                let _ = self.put(b, &pre, &[]);
            }
        }
    }

    fn stat(&self, b: &str, k: &str) -> Result<Item> {
        if k.is_empty() {
            // A one-key list, not HEAD bucket: an account allowed to list a bucket's objects
            // may still lack its metadata (GCS storage.buckets.get, roles/storage.objectViewer).
            return self
                .page(b, "", false, None, Some(1))
                .map(|_| Item::dir("", None));
        }
        self.kind(b, k)?
            .ok_or_else(|| Error::new(abi::NOT_FOUND, format!("s3: {b}/{k}: not found")))
    }

    /// ListBuckets.
    fn buckets(&self) -> Result<Vec<Item>> {
        let text = self.c.send_text(&Req::new("GET", None, ""))?;
        Ok(xml::buckets(&text)
            .map_err(|m| Error::new(abi::IO, m))?
            .into_iter()
            .filter(|o| valid_name(&o.key))
            .map(|o| Item::dir(o.key, o.mtime))
            .collect())
    }

    /// First page fetched now (so a missing dir fails here), the rest lazily.
    fn list(self: &Arc<Self>, b: &str, k: &str) -> Result<Lister> {
        let prefix = match k.is_empty() {
            true => String::new(),
            false => format!("{k}/"),
        };
        let page = self.page(b, &prefix, true, None, None)?;
        if !k.is_empty() && page.dirs.is_empty() && page.files.is_empty() {
            return Err(self.missing(b, k, true));
        }
        let token = page.next.clone();
        Ok(Lister {
            s3: Some(Arc::clone(self)),
            icon: 0,
            bucket: b.to_owned(),
            queue: items_of(&prefix, page).into(),
            prefix,
            token,
        })
    }

    /// GetObject from `offset`. With `c` and `download_parallel` > 1 the first request asks
    /// for one chunk (learning the size + ETag) and the other chunks follow in parallel
    /// (`download`); else (or when the server gives no size / ETag) one plain GET. From
    /// offset 0 the stream is checked against the stored hash at its end ([`verify`]).
    pub(crate) fn reader(
        self: &Arc<Self>,
        b: &str,
        k: &str,
        offset: u64,
        c: Option<Cancel>,
    ) -> Result<Box<dyn Read + Send>> {
        let tune = self.tuning();
        let c = c.filter(|_| tune.parallel > 1);
        let mut r = Req::new("GET", Some(b), k);
        if c.is_some() {
            let end = offset.saturating_add(tune.chunk - 1);
            r = r.h("range", format!("bytes={offset}-{end}"));
        } else if offset > 0 {
            r = r.h("range", format!("bytes={offset}-"));
        }
        // S3 Express directory buckets (`--x-s3`) have no MD5 ETags
        let md5_etags = self.c.md5_etags && !b.ends_with("--x-s3");
        let check = |resp: &crate::client::Resp| match offset {
            0 => verify::expected(resp.headers(), self.c.flavor(), md5_etags),
            _ => None, // a resumed read has only the tail: nothing to check it against
        };
        let what = || format!("{}: {b}/{k}", self.c.flavor().scheme());
        match (self.c.send(&r), c) {
            (Ok(resp), Some(c)) => {
                let want = check(&resp);
                match download::stream(self, (b, k), (offset, tune), resp, c)? {
                    Some(s) => Ok(verify::wrap(s, want, what())),
                    None => self.reader(b, k, offset, None),
                }
            }
            (Ok(resp), None) if offset > 0 && resp.status().as_u16() != 206 => Err(Error::new(
                abi::IO,
                format!(
                    "s3: {b}/{k}: server ignored the Range request (HTTP {})",
                    resp.status()
                ),
            )),
            (Ok(resp), None) => {
                let want = check(&resp);
                let body = Box::new(resp.into_body().into_reader());
                Ok(verify::wrap(body, want, what()))
            }
            (Err(e), _) if e.http == 416 => Ok(Box::new(std::io::empty())),
            (Err(e), _) if e.status == abi::NOT_FOUND => Err(self.missing(b, k, false)),
            (Err(e), _) => Err(e),
        }
    }

    fn writer(self: &Arc<Self>, b: &str, k: &str, overwrite: bool, hint: u64) -> Result<Writer> {
        if !self.parent_exists(b, k)? {
            return Err(Error::new(
                abi::NOT_FOUND,
                format!("s3: {b}/{k}: parent dir missing"),
            ));
        }
        let (file, dir) = self.file_or_dir(b, k)?;
        let exists = if file { !overwrite } else { dir };
        if exists {
            return Err(Error::new(
                abi::EXISTS,
                format!("s3: {b}/{k}: already exists"),
            ));
        }
        let tune = self.tuning();
        let part = part_size(hint, tune.up_part);
        let parallel = tune.upload_parallel(part);
        Ok(Writer::new(
            Arc::clone(self),
            (b, k),
            (hint, part),
            parallel,
        ))
    }

    fn mkdir(&self, b: &str, k: &str) -> Result<()> {
        if self.kind(b, k)?.is_some() {
            return Err(Error::new(
                abi::EXISTS,
                format!("s3: {b}/{k}: already exists"),
            ));
        }
        if !self.parent_exists(b, k)? {
            return Err(Error::new(
                abi::NOT_FOUND,
                format!("s3: {b}/{k}: parent dir missing"),
            ));
        }
        self.put(b, &format!("{k}/"), &[])
    }

    fn remove_file(&self, b: &str, k: &str) -> Result<()> {
        if self.head(b, k)?.is_none() {
            return Err(self.missing(b, k, false));
        }
        self.delete(b, k)?;
        self.keep_parent(b, k);
        Ok(())
    }

    /// Empty dirs only: deletes the `dir/` marker.
    fn remove_dir(&self, b: &str, k: &str) -> Result<()> {
        let marker = format!("{k}/");
        let p = self.page(b, &marker, false, None, Some(2))?;
        if p.files.is_empty() {
            return Err(self.missing(b, k, true));
        }
        if p.files.iter().any(|o| o.key != marker) {
            return Err(Error::new(
                abi::NOT_EMPTY,
                format!("s3: {b}/{k}: not empty"),
            ));
        }
        self.delete(b, &marker)?;
        lock(&self.dirs).clear(); // it and anything cached below it are gone
        self.keep_parent(b, k);
        Ok(())
    }

    /// (objects, bytes) under `prefix` ("" = the bucket): ListObjectsV2 pages without a
    /// delimiter, `list_page_size` keys each; cancel checked between pages.
    fn sum(
        &self,
        b: &str,
        prefix: &str,
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64),
    ) -> Result<(u64, u64)> {
        let (mut n, mut bytes) = (0u64, 0u64);
        let mut token = None;
        loop {
            if cancelled() {
                return Err(Error::new(abi::CANCELLED, "cancelled"));
            }
            let p = self.page(b, prefix, false, token.as_deref(), None)?;
            for o in p.files.iter().filter(|o| !o.key.ends_with('/')) {
                n += 1;
                bytes += o.size;
            }
            progress(bytes);
            token = p.next;
            if token.is_none() {
                return Ok((n, bytes));
            }
        }
    }

    /// Never replaces. Files: copy + delete. Dirs: [`Self::move_dir`] (parallel copies, batched
    /// deletes; a source leaves only after its copy landed).
    fn rename(
        &self,
        fb: &str,
        fk: &str,
        tb: &str,
        tk: &str,
        (cancelled, progress): (&dyn Fn() -> bool, &dyn Fn(u64, u64)),
    ) -> Result<()> {
        lock(&self.dirs).clear(); // a moved dir is gone from its old path
        if self.kind(tb, tk)?.is_some() {
            return Err(Error::new(
                abi::EXISTS,
                format!("s3: {tb}/{tk}: already exists"),
            ));
        }
        if !self.parent_exists(tb, tk)? {
            return Err(Error::new(
                abi::NOT_FOUND,
                format!("s3: {tb}/{tk}: parent dir missing"),
            ));
        }
        let Some(src) = self.kind(fb, fk)? else {
            return Err(Error::new(
                abi::NOT_FOUND,
                format!("s3: {fb}/{fk}: not found"),
            ));
        };
        if !src.dir {
            self.move_obj((fb, fk, src.size), (tb, tk), cancelled)?;
            progress(src.size, src.size);
            return Ok(());
        }
        let pre = format!("{fk}/");
        if fb == tb && tk.starts_with(&pre) {
            return Err(invalid("s3: cannot move a folder into itself".into()));
        }
        self.move_dir((fb, &pre), (tb, tk), (cancelled, progress))
    }
}

/// Properties rows of a HEAD Object answer: key, size, date, ETag (multipart `-N` noted),
/// content headers, storage class, encryption, version, restore/archive state, then every
/// `x-amz-meta-*` as `Metadata: <name>`. Absent headers give no row (storage: STANDARD).
fn object_props(b: &str, k: &str, h: &ureq::http::HeaderMap) -> Vec<(String, String)> {
    let get = |n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let mut rows = vec![
        ("Bucket".to_owned(), b.to_owned()),
        ("Key".into(), k.into()),
    ];
    let mut add = |label: &str, v: Option<String>| {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            rows.push((label.to_owned(), v));
        }
    };
    add("Size", get("content-length").map(|n| format!("{n} bytes")));
    add("Last-Modified", get("last-modified"));
    add(
        "ETag",
        get("etag").map(|e| match e.trim_matches('"').rsplit_once('-') {
            Some((_, n)) if n.parse::<u32>().is_ok() => {
                format!("{e} (multipart upload, {n} parts)")
            }
            _ => e,
        }),
    );
    for (label, n) in [
        ("Content-Type", "content-type"),
        ("Content-Encoding", "content-encoding"),
        ("Content-Disposition", "content-disposition"),
        ("Content-Language", "content-language"),
        ("Cache-Control", "cache-control"),
        ("Expires", "expires"),
    ] {
        add(label, get(n));
    }
    add(
        "Storage class",
        Some(
            get("x-amz-storage-class")
                .or_else(|| get("x-goog-storage-class"))
                .unwrap_or_else(|| "STANDARD".into()),
        ),
    );
    for (label, n) in [
        ("Server-side encryption", "x-amz-server-side-encryption"),
        ("KMS key id", "x-amz-server-side-encryption-aws-kms-key-id"),
        ("Version id", "x-amz-version-id"),
        ("Restore", "x-amz-restore"),
        ("Archive status", "x-amz-archive-status"),
        ("Website redirect", "x-amz-website-redirect-location"),
    ] {
        add(label, get(n));
    }
    let mut meta: Vec<_> = (h.iter())
        .filter_map(|(n, v)| {
            let n = n.as_str();
            let n = n
                .strip_prefix("x-amz-meta-")
                .or(n.strip_prefix("x-goog-meta-"))?;
            Some((n, v.as_bytes()))
        })
        .map(|(n, v)| {
            (
                format!("Metadata: {n}"),
                String::from_utf8_lossy(v).into_owned(),
            )
        })
        .collect();
    meta.sort();
    rows.extend(meta);
    rows
}

/// Streaming listing: one S3 page (<= 1000 keys) buffered at a time.
pub struct Lister {
    /// None: a fixed list (profiles, buckets).
    s3: Option<Arc<Store>>,
    /// `abi::ICON_*` of the listed dirs (profiles, buckets), 0 inside a bucket.
    pub icon: u32,
    bucket: String,
    prefix: String,
    token: Option<String>,
    queue: VecDeque<Item>,
}

impl Lister {
    fn items(items: Vec<Item>, icon: u32) -> Self {
        Self {
            s3: None,
            icon,
            bucket: String::new(),
            prefix: String::new(),
            token: None,
            queue: items.into(),
        }
    }

    /// Up to `cap` items; empty = done. Fetches the next page when the buffer runs dry.
    pub fn next_batch(&mut self, cap: usize, cancelled: &dyn Fn() -> bool) -> Result<Vec<Item>> {
        while self.queue.is_empty() {
            if cancelled() {
                return Err(Error::new(abi::CANCELLED, "cancelled"));
            }
            let (Some(t), Some(s3)) = (self.token.take(), &self.s3) else {
                break;
            };
            let page = s3.page(&self.bucket, &self.prefix, true, Some(&t), None)?;
            self.token = page.next.clone();
            self.queue.extend(items_of(&self.prefix, page));
        }
        let n = cap.min(self.queue.len());
        Ok(self.queue.drain(..n).collect())
    }
}

/// UploadPart `n` of upload `id` (with Content-MD5, or CRC32 on directory buckets). `stop`
/// (writer dropped / failed) = CANCELLED before the first attempt and between retries.
fn upload_part(
    st: &Store,
    (b, k): (&str, &str),
    id: &str,
    (n, body): (usize, &[u8]),
    stop: &AtomicBool,
) -> Result<xml::Part> {
    let resp = st.c.send(
        &Req::new("PUT", Some(b), k)
            .q("partNumber", n.to_string())
            .q("uploadId", id)
            .checked_body(body)
            .stop(stop),
    )?;
    let etag = (resp.headers().get("etag"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .ok_or_else(|| Error::new(abi::IO, "s3: UploadPart without ETag"))?;
    let crc32 = crate::sign::express(b).then(|| crate::sign::crc32_b64(body));
    Ok(xml::Part { etag, crc32 })
}

/// S3's ETag of a multipart object made of `parts`: MD5 of their binary MD5s + `-N`. `None`
/// when a part's ETag is not a plain MD5 (then it cannot be checked).
fn multipart_etag(parts: &[xml::Part]) -> Option<String> {
    use md5::Digest;
    let mut all = Vec::with_capacity(16 * parts.len());
    for p in parts {
        let hex = p.etag.trim_matches('"');
        if hex.len() != 32 {
            return None;
        }
        for i in (0..32).step_by(2) {
            all.push(u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()?);
        }
    }
    let h: String = (md5::Md5::digest(&all).iter())
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(format!("{h}-{}", parts.len()))
}

type PartJob = std::thread::JoinHandle<Result<xml::Part>>;

fn join(h: PartJob) -> Result<xml::Part> {
    h.join()
        .unwrap_or_else(|_| Err(Error::new(abi::INTERNAL, "s3: upload thread panicked")))
}

/// Upload stream: buffers one part; small objects = one PUT, large = multipart with up to
/// `parallel` parts in flight (1 = sent inline, one after the other). The first error sticks:
/// later `write` / `finish` calls return it (part numbers are never reused). Dropping an
/// unfinished writer stops the parts' retries, waits for the requests on the wire, then aborts
/// the upload.
pub struct Writer {
    s3: Arc<Store>,
    bucket: String,
    key: String,
    part: usize,
    /// [`Tuning::upload_parallel`]; cut to `1 + lease.n` when the multipart upload starts.
    parallel: usize,
    /// The extra parts' share of the shared buffer budget ([`settings::lease`]).
    lease: Option<settings::Lease>,
    buf: Vec<u8>,
    /// Bytes accepted so far.
    total: u64,
    /// (upload id, the parts done, in order).
    upload: Option<(String, Vec<xml::Part>)>,
    /// Parts being sent, oldest first (they follow the ETags in `upload`).
    inflight: VecDeque<PartJob>,
    /// Set on failure / drop: parts in flight give up instead of retrying.
    stop: Arc<AtomicBool>,
    failed: Option<Error>,
    /// The host's size hint (`u64::MAX` = unknown: never resumed).
    size: u64,
    /// A resumed upload's parts on the server: number -> (size, ETag); each is used at most
    /// once, and only for the same bytes ([`Self::have`]).
    listed: HashMap<usize, (u64, String)>,
    /// The state file remembering this upload + this writer's lock on its id (any process):
    /// unfinished, it is kept for a resume.
    remembered: Option<(PathBuf, resume::Held)>,
    /// Parts the server already had (not sent again).
    pub(crate) skipped: usize,
}

impl Writer {
    fn new(
        s3: Arc<Store>,
        (b, k): (&str, &str),
        (size, part): (u64, u64),
        parallel: usize,
    ) -> Self {
        Self {
            s3,
            bucket: b.to_owned(),
            key: k.to_owned(),
            part: part as usize,
            parallel,
            lease: None,
            buf: Vec::new(),
            total: 0,
            upload: None,
            inflight: VecDeque::new(),
            stop: Arc::default(),
            failed: None,
            size,
            listed: HashMap::new(),
            remembered: None,
            skipped: 0,
        }
    }

    /// The state file, when this upload may be remembered: a known size over one part, not
    /// a directory bucket (its parts carry CRC32s, not MD5 ETags).
    fn resumable(&self) -> Option<PathBuf> {
        let p = self.s3.uploads.get()?;
        let big = self.size != u64::MAX && self.size > self.part as u64;
        (big && !crate::sign::express(&self.bucket)).then(|| p.clone())
    }

    /// A remembered upload of this object, size and part size whose parts the server lists
    /// (else it is aborted and forgotten); stale records of this connection are aborted.
    fn resume(&mut self) -> Option<String> {
        let p = self.resumable()?;
        let who = self.s3.c.identity();
        let (mine, stale) = resume::take(&p, &who, &self.bucket, &self.key, resume::now());
        for (r, held) in stale {
            self.s3.abort(&r.bucket, &r.key, &r.id);
            resume::forget(&p, &r.id, held);
        }
        let (r, held) = mine?;
        if (r.size, r.part) == (self.size, self.part as u64) {
            match self.list_parts(&r.id) {
                Ok(parts) => {
                    self.listed = parts;
                    self.remembered = Some((p, held));
                    return Some(r.id);
                }
                // a passing failure: keep the record for a later try, upload anew now
                Err(e) if e.status != abi::NOT_FOUND => return None,
                Err(_) => {} // NoSuchUpload: gone (expired / a lifecycle rule)
            }
        }
        self.s3.abort(&r.bucket, &r.key, &r.id); // given up: other bytes, or gone
        resume::forget(&p, &r.id, held);
        None
    }

    /// ListParts of upload `id` (paginated): number -> (size, ETag).
    fn list_parts(&self, id: &str) -> Result<HashMap<usize, (u64, String)>> {
        let mut out = HashMap::new();
        let mut marker: Option<String> = None;
        loop {
            let mut r = Req::new("GET", Some(&self.bucket), &self.key).q("uploadId", id);
            if let Some(m) = &marker {
                r = r.q("part-number-marker", m.as_str());
            }
            let text = self.s3.c.send_text(&r)?;
            let (parts, next) = xml::list_parts(&text).map_err(|m| Error::new(abi::IO, m))?;
            out.extend(parts.into_iter().map(|(n, etag, size)| (n, (size, etag))));
            match next {
                Some(m) if marker.as_ref() != Some(&m) && out.len() < MAX_PARTS => marker = Some(m),
                _ => return Ok(out),
            }
        }
    }

    /// CreateMultipartUpload; remembered when [`Self::resumable`].
    fn start(&mut self) -> Result<String> {
        let (b, k) = (Some(self.bucket.as_str()), self.key.as_str());
        let mut start = Req::new("POST", b, k).q("uploads", "").no_retry();
        if crate::sign::express(&self.bucket) {
            // the parts carry CRC32s (no Content-MD5 on directory buckets)
            start = start.h("x-amz-checksum-algorithm", "CRC32");
        }
        let text = self.s3.c.send_text(&start)?;
        let id = xml::upload_id(&text).map_err(|m| Error::new(abi::IO, m))?;
        if let Some(p) = self.resumable() {
            let r = resume::Record {
                who: self.s3.c.identity(),
                bucket: self.bucket.clone(),
                key: self.key.clone(),
                size: self.size,
                part: self.part as u64,
                id: id.clone(),
                at: resume::now(),
            };
            self.remembered = resume::remember(&p, &r).map(|held| (p, held));
        }
        Ok(id)
    }

    /// The server's ETag of part `n` when it holds exactly the bytes buffered now (size, and
    /// ETag = their MD5: the part went up with Content-MD5, so the server checked them).
    fn have(&mut self, n: usize) -> Option<String> {
        use md5::Digest;
        let (size, etag) = self.listed.remove(&n)?;
        if size != self.buf.len() as u64 {
            return None;
        }
        let md5: String = (md5::Md5::digest(&self.buf).iter())
            .map(|b| format!("{b:02x}"))
            .collect();
        etag.trim_matches('"')
            .eq_ignore_ascii_case(&md5)
            .then_some(etag)
    }

    /// The sticky error, if any.
    fn check(&self) -> Result<()> {
        self.failed.clone().map_or(Ok(()), Err)
    }

    /// Remembers `r`'s error (and stops the other parts).
    fn sticky<T>(&mut self, r: Result<T>) -> Result<T> {
        if let Err(e) = &r {
            self.stop.store(true, Relaxed);
            self.failed = Some(e.clone());
        }
        r
    }

    pub fn write(&mut self, mut data: &[u8]) -> Result<()> {
        self.check()?;
        self.total += data.len() as u64;
        while !data.is_empty() {
            let take = (self.part - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == self.part {
                let r = self.flush_part();
                self.sticky(r)?;
            }
        }
        Ok(())
    }

    /// Waits for the oldest part in flight and records its ETag.
    fn join_oldest(&mut self) -> Result<()> {
        let Some(h) = self.inflight.pop_front() else {
            return Ok(());
        };
        let etag = join(h)?;
        match self.upload.as_mut() {
            Some((_, etags)) => etags.push(etag),
            None => return Err(Error::new(abi::INTERNAL, "no upload")),
        }
        Ok(())
    }

    fn flush_part(&mut self) -> Result<()> {
        if self.upload.is_none() {
            let id = match self.resume() {
                Some(id) => id,
                None => self.start()?,
            };
            self.upload = Some((id, Vec::new()));
            // One part in flight always; more while the shared budget lasts (the part being
            // filled is outside it: `parallel_files` x part at most).
            let lease = settings::lease(self.part as u64, self.parallel.saturating_sub(1));
            self.parallel = 1 + lease.n;
            self.lease = Some(lease);
        }
        let done = self.upload.as_ref().map_or(0, |(_, etags)| etags.len());
        let n = done + self.inflight.len() + 1;
        if let Some(etag) = self.have(n) {
            // in order: the parts in flight before it first
            while !self.inflight.is_empty() {
                self.join_oldest()?;
            }
            if let Some((_, etags)) = self.upload.as_mut() {
                etags.push(xml::Part { etag, crc32: None });
            }
            self.buf.clear();
            self.skipped += 1;
            return Ok(());
        }
        let Some((id, etags)) = self.upload.as_mut() else {
            return Err(Error::new(abi::INTERNAL, "no upload"));
        };
        if n > MAX_PARTS {
            return Err(Error::new(
                abi::IO,
                "s3: object needs more than 10000 parts",
            ));
        }
        let at = (self.bucket.as_str(), self.key.as_str());
        if self.parallel <= 1 {
            let etag = upload_part(&self.s3, at, id, (n, &self.buf), &self.stop)?;
            etags.push(etag);
            self.buf.clear();
            return Ok(());
        }
        let id = id.clone();
        while self.inflight.len() >= self.parallel {
            self.join_oldest()?;
        }
        // the thread owns its part; a fresh buffer takes the next one
        let body = std::mem::replace(&mut self.buf, Vec::with_capacity(self.part));
        let (st, stop) = (Arc::clone(&self.s3), Arc::clone(&self.stop));
        let (b, k) = (self.bucket.clone(), self.key.clone());
        let h = std::thread::Builder::new()
            .name("s3-upload-part".into())
            .spawn(move || upload_part(&st, (&b, &k), &id, (n, &body), &stop))
            .map_err(|e| Error::new(abi::IO, format!("s3: upload thread: {e}")))?;
        self.inflight.push_back(h);
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        self.check()?;
        if self.upload.is_none() {
            return self.s3.put(&self.bucket, &self.key, &self.buf);
        }
        let r = self.complete();
        self.sticky(r)
    }

    /// Last part, the parts in flight, CompleteMultipartUpload.
    fn complete(&mut self) -> Result<()> {
        if !self.buf.is_empty() {
            self.flush_part()?;
        }
        while !self.inflight.is_empty() {
            self.join_oldest()?;
        }
        if let Some((id, etags)) = &self.upload {
            let body = xml::complete_body(etags);
            let r = self.s3.c.send_text(
                &Req::new("POST", Some(&self.bucket), &self.key)
                    .q("uploadId", id.as_str())
                    .body(body.as_bytes()),
            );
            // A retried Complete whose first response was lost: the upload is already gone
            // (NoSuchUpload). Ours only if the object's ETag is the multipart ETag of exactly
            // our parts (another writer may have completed this id): never from the size alone.
            // IO, not NOT_FOUND: if it cannot be proven it is a failed upload, not a missing file.
            let lost = match r {
                Err(e) if e.status == abi::NOT_FOUND => Some(Error {
                    status: abi::IO,
                    ..e
                }),
                r => r.map(|_| None)?,
            };
            if let Some(e) = &lost {
                let at = (self.bucket.as_str(), self.key.as_str());
                self.s3.proven(at, self.total, etags, e)?;
            }
            // Confirmed only when the object is there with every byte written: a host move
            // deletes its source after this.
            let size = self.s3.head(&self.bucket, &self.key)?.map(|o| o.size);
            if size != Some(self.total) {
                let scheme = self.s3.c.flavor().scheme();
                let (b, k, n) = (&self.bucket, &self.key, self.total);
                return Err(lost.unwrap_or_else(|| {
                    let msg =
                        format!("{scheme}: {b}/{k}: uploaded {n} bytes, the object has {size:?}");
                    Error::new(abi::IO, msg)
                }));
            }
        }
        // completed: nothing to abort or resume
        if let (Some((id, _)), Some((p, held))) = (self.upload.take(), self.remembered.take()) {
            resume::forget(&p, &id, held);
        }
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // no more retries; parts still on the wire could land after the abort and keep the
        // upload alive, so wait for them (at most one attempt each)
        self.stop.store(true, Relaxed);
        for h in self.inflight.drain(..) {
            let _ = h.join();
        }
        // remembered: its parts stay for the next upload of these bytes ([`resume`]); the
        // lock on its id goes with `remembered`
        if let (Some((id, _)), None) = (self.upload.take(), &self.remembered) {
            self.s3.abort(&self.bucket, &self.key, &id);
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::xml::Obj;

    #[test]
    fn part_sizing() {
        let d = 8 * MIB;
        assert_eq!(part_size(0, d), 8 << 20);
        assert_eq!(part_size(100 << 20, d), 8 << 20);
        assert_eq!(part_size(u64::MAX, d), 16 << 20);
        // 1 TiB / 10000 = 104.9 MiB -> 105 MiB.
        let p = part_size(1 << 40, d);
        assert_eq!(p, 105 << 20);
        assert!(p * 10_000 >= 1 << 40);
        // 5 TiB max object still fits.
        assert!(part_size(5 << 40, d) * 10_000 >= 5 << 40);
        // upload_part_mib raises the floor, never below what 10,000 parts need
        assert_eq!(part_size(100 << 20, 64 * MIB), 64 << 20);
        assert_eq!(part_size(u64::MAX, 64 * MIB), 64 << 20);
        assert_eq!(part_size(1 << 40, 5 * MIB), 105 << 20);
    }

    /// Fake multipart server: (parts in flight, most at once), the parts, the Complete body,
    /// the request lines.
    #[derive(Default)]
    struct Up {
        active: Mutex<(usize, usize)>,
        joined: std::sync::Condvar,
        /// Part PUTs are held until this many have been in flight at once (or a timeout).
        together: usize,
        /// Part PUTs answered.
        answered: std::sync::atomic::AtomicUsize,
        parts: Mutex<HashMap<usize, Vec<u8>>>,
        complete: Mutex<String>,
        lines: Mutex<Vec<String>>,
        /// Part number answered 500 (always).
        fail: usize,
        /// Every part answered 500 with `Retry-After: 60`.
        fail_all: bool,
    }

    impl Up {
        /// One request: (status, extra header lines, body).
        fn answer(&self, m: &str, p: &str, body: Vec<u8>) -> (u16, String, String) {
            lock(&self.lines).push(format!("{m} {p}"));
            let num = p
                .split_once("partNumber=")
                .and_then(|(_, n)| n.split('&').next()?.parse::<usize>().ok());
            match (m, num) {
                ("PUT", Some(n)) => {
                    {
                        let mut a = lock(&self.active);
                        a.0 += 1;
                        a.1 = a.1.max(a.0);
                        self.joined.notify_all();
                        // not timing: on a loaded box a body alone can take seconds to arrive
                        let wait = std::time::Duration::from_secs(10);
                        drop(
                            self.joined
                                .wait_timeout_while(a, wait, |a| a.1 < self.together),
                        );
                    }
                    // time for one PUT too many to show up in the peak
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    lock(&self.active).0 -= 1;
                    self.answered.fetch_add(1, Relaxed);
                    if self.fail_all {
                        return (500, "Retry-After: 60\r\n".into(), String::new());
                    }
                    if n == self.fail {
                        return (500, String::new(), String::new());
                    }
                    lock(&self.parts).insert(n, body);
                    (200, format!("ETag: \"p{n}\"\r\n"), String::new())
                }
                ("POST", _) if p.contains("uploads") => {
                    (200, String::new(), "<R><UploadId>u1</UploadId></R>".into())
                }
                ("POST", _) => {
                    *lock(&self.complete) = String::from_utf8_lossy(&body).into_owned();
                    (
                        200,
                        String::new(),
                        "<CompleteMultipartUploadResult/>".into(),
                    )
                }
                ("GET", _) => (200, String::new(), "<ListBucketResult/>".into()),
                ("HEAD", _) if !lock(&self.complete).is_empty() => {
                    let n: usize = lock(&self.parts).values().map(Vec::len).sum();
                    (200, format!("Content-Length: {n}\r\n"), String::new())
                }
                ("HEAD", _) => (404, String::new(), String::new()),
                _ => (200, String::new(), String::new()),
            }
        }
    }

    /// Starts `up` (one thread per connection); a store for it with tuning `t`.
    fn up_server(up: &Arc<Up>, t: Tuning) -> Arc<Store> {
        let up = Arc::clone(up);
        serve(move |m, p, body| up.answer(m, p, body), t)
    }

    /// Starts a fake server answering (status, extra header lines, body) per request (one
    /// thread per connection); a store for it with tuning `t`.
    fn serve(
        answer: impl Fn(&str, &str, Vec<u8>) -> (u16, String, String) + Send + Sync + 'static,
        t: Tuning,
    ) -> Arc<Store> {
        serve_as(Flavor::S3, move |m, p, _, body| answer(m, p, body), t)
    }

    /// [`serve`] for `flavor`; `answer` also gets the request's header lines (lowercase).
    pub(super) fn serve_as(
        flavor: Flavor,
        answer: impl Fn(&str, &str, &str, Vec<u8>) -> (u16, String, String) + Send + Sync + 'static,
        t: Tuning,
    ) -> Arc<Store> {
        serve_with(flavor, answer, t, false)
    }

    /// [`serve_as`]; `md5_etags`: the server's plain ETags are MD5s (as on AWS).
    pub(super) fn serve_with(
        flavor: Flavor,
        answer: impl Fn(&str, &str, &str, Vec<u8>) -> (u16, String, String) + Send + Sync + 'static,
        t: Tuning,
        md5_etags: bool,
    ) -> Arc<Store> {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let up2 = Arc::new(answer);
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let up = Arc::clone(&up2);
                std::thread::spawn(move || {
                    let mut r = BufReader::new(&c);
                    let mut first = String::new();
                    let _ = r.read_line(&mut first);
                    let (mut len, mut heads) = (0, String::new());
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        let h = h.to_ascii_lowercase();
                        if let Some(v) = h.strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                        heads += &h;
                    }
                    let mut body = vec![0; len];
                    let _ = r.read_exact(&mut body);
                    let mut it = first.split(' ');
                    let (m, p) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
                    let (code, extra, text) = up(m, p, &heads, body);
                    // HEAD: the object's length comes in `extra` (or is the text's), no body
                    let len = match extra.to_ascii_lowercase().contains("content-length:") {
                        true => String::new(),
                        false => format!("Content-Length: {}\r\n", text.len()),
                    };
                    let text = if m == "HEAD" { String::new() } else { text };
                    let _ = write!(
                        &c,
                        "HTTP/1.1 {code} X\r\n{extra}{len}Connection: close\r\n\r\n{text}"
                    );
                });
            }
        });
        let cfg = crate::config::Config {
            flavor,
            auth: crate::config::Auth::Keys(crate::sign::Creds {
                access_key: "a".into(),
                secret_key: "s".into(),
                token: None,
            }),
            region: "us-east-1".into(),
            endpoint: Some(url),
            path_style: true,
            profile: "p".into(),
            login: Vec::new(),
        };
        let mut c = Client::new(cfg, Some(t));
        c.md5_etags = md5_etags;
        Arc::new(Store::new(c))
    }

    fn up_data(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + i / 997) as u8).collect()
    }

    /// Writes `data` in 64 KiB pieces with `hint` = its size.
    fn upload(st: &Arc<Store>, data: &[u8]) -> Result<()> {
        let mut w = st.writer("b", "k", true, data.len() as u64)?;
        for piece in data.chunks(64 << 10) {
            w.write(piece)?;
        }
        w.finish()
    }

    /// A Complete answered 200 + `<Error>` after keep-alive whitespace fails the upload (the
    /// host would delete a moved local source), and so does an unreadable 200 body.
    #[test]
    fn complete_errors_after_whitespace_fail_the_upload() {
        let ws = "  \n<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                  <Error><Code>InternalError</Code><Message>x</Message></Error>";
        for body in [ws, "  <CompleteMultipartUploadResult"] {
            let st = serve(
                move |m, p, _| match m {
                    "POST" if p.contains("uploads") => {
                        (200, String::new(), "<R><UploadId>u1</UploadId></R>".into())
                    }
                    "PUT" if p.contains("partNumber") => {
                        (200, "ETag: \"p\"\r\n".into(), String::new())
                    }
                    "POST" => (200, String::new(), body.into()),
                    "GET" => (200, String::new(), "<ListBucketResult/>".into()),
                    "HEAD" => (404, String::new(), String::new()),
                    _ => (200, String::new(), String::new()),
                },
                Tuning {
                    up_part: MIB,
                    retries: 0,
                    ..Tuning::default()
                },
            );
            let e = upload(&st, &up_data(3 * MIB as usize)).unwrap_err();
            assert_eq!(e.status, abi::IO, "{}", e.msg);
        }
    }

    /// Every PUT / UploadPart carries the Content-MD5 of its body (the fake checks it like S3).
    /// A Complete that answers 200 but leaves fewer bytes than written fails the upload.
    #[test]
    fn uploads_send_content_md5_and_confirm_the_size() {
        for short in [false, true] {
            let parts = Arc::new(Mutex::new(0u64));
            let seen = Arc::clone(&parts);
            let st = serve_as(
                Flavor::S3,
                move |m, p, heads, body| {
                    let md5 = heads.lines().find_map(|l| l.strip_prefix("content-md5: "));
                    match m {
                        "PUT" => {
                            // the fake lowercases headers: compare lowercased
                            let want = crate::sign::content_md5(&body).to_ascii_lowercase();
                            if md5 != Some(want.as_str()) {
                                let x = "<Error><Code>BadDigest</Code><Message>m</Message></Error>";
                                return (400, String::new(), x.into());
                            }
                            *lock(&seen) += body.len() as u64;
                            (200, "ETag: \"p\"\r\n".into(), String::new())
                        }
                        "POST" if p.contains("uploads") => {
                            (200, String::new(), "<R><UploadId>u1</UploadId></R>".into())
                        }
                        "POST" => (
                            200,
                            String::new(),
                            "<CompleteMultipartUploadResult/>".into(),
                        ),
                        "GET" => (200, String::new(), "<ListBucketResult/>".into()),
                        "HEAD" => {
                            let n = *lock(&seen) - u64::from(short);
                            (200, format!("Content-Length: {n}\r\n"), String::new())
                        }
                        _ => (200, String::new(), String::new()),
                    }
                },
                Tuning {
                    up_part: MIB,
                    retries: 0,
                    ..Tuning::default()
                },
            );
            upload(&st, b"small").unwrap(); // one PUT
            *lock(&parts) = 0;
            let r = upload(&st, &up_data(3 * MIB as usize + 7));
            match short {
                false => r.unwrap(),
                true => {
                    let e = r.unwrap_err();
                    assert!(e.msg.contains("the object has Some("), "{}", e.msg);
                }
            }
        }
    }

    /// S3 Express directory buckets take no Content-MD5: PUTs and parts carry a CRC32 (the
    /// upload declares it, Complete lists each part's).
    #[test]
    fn directory_buckets_get_crc32_instead_of_content_md5() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let st = serve_as(
            Flavor::S3,
            move |m, p, heads, body| {
                let h = |n: &str| heads.lines().any(|l| l.starts_with(n));
                lock(&log).push((m.to_owned(), p.to_owned(), heads.to_owned()));
                match m {
                    "PUT" => {
                        let want = crate::sign::crc32_b64(&body).to_ascii_lowercase();
                        let ok = !h("content-md5:")
                            && heads.contains(&format!("x-amz-checksum-crc32: {want}"))
                            && h("x-amz-sdk-checksum-algorithm: crc32");
                        let code = if ok { 200 } else { 400 };
                        (code, "ETag: \"p\"\r\n".into(), String::new())
                    }
                    "POST" if p.contains("uploads") => {
                        assert!(h("x-amz-checksum-algorithm: crc32"), "{heads}");
                        (200, String::new(), "<R><UploadId>u1</UploadId></R>".into())
                    }
                    "POST" => {
                        let b = String::from_utf8_lossy(&body).into_owned();
                        assert_eq!(b.matches("<ChecksumCRC32>").count(), 3, "{b}");
                        (
                            200,
                            String::new(),
                            "<CompleteMultipartUploadResult/>".into(),
                        )
                    }
                    "GET" => (200, String::new(), "<ListBucketResult/>".into()),
                    "HEAD" => (
                        200,
                        format!("Content-Length: {}\r\n", 3 * MIB),
                        String::new(),
                    ),
                    _ => (200, String::new(), String::new()),
                }
            },
            Tuning {
                up_part: MIB,
                retries: 0,
                ..Tuning::default()
            },
        );
        let bucket = "d--use1-az4--x-s3";
        let put = |data: &[u8]| {
            let mut w = st.writer(bucket, "k", true, data.len() as u64)?;
            w.write(data)?;
            w.finish()
        };
        put(b"small").unwrap();
        put(&up_data(3 * MIB as usize)).unwrap();
        assert!(lock(&seen).iter().filter(|r| r.0 == "PUT").count() == 4);
    }

    /// Downloads check the stored hash at the end (parallel ranges and one plain GET): a
    /// mismatch fails the stream (the host drops the partial file, a move keeps its source).
    #[test]
    fn downloads_check_the_stored_hash() {
        use md5::Digest;
        let data: String = (0..3 * MIB as usize + 5)
            .map(|i| char::from(b'a' + (i % 26) as u8))
            .collect();
        let md5 = crate::sign::base64(&md5::Md5::digest(data.as_bytes()));
        let hex: String = (md5::Md5::digest(data.as_bytes()).iter())
            .map(|b| format!("{b:02x}"))
            .collect();
        let bad = "AAAAAAAAAAAAAAAAAAAAAA==";
        // composite objects carry only crc32c: checked across the parallel ranges in order
        let crc = crate::verify::crc32c(0, data.as_bytes()).to_be_bytes();
        let crc = crate::sign::base64(&crc);
        let etag = |e: &str| format!("ETag: \"{e}\"\r\n");
        let cases = [
            (
                Flavor::Gcs,
                format!("{}x-goog-hash: crc32c={crc}\r\n", etag("v")),
                true,
            ),
            (
                Flavor::Gcs,
                format!("{}x-goog-hash: md5={md5}\r\n", etag("v")),
                true,
            ),
            (
                Flavor::Gcs,
                format!("{}x-goog-hash: md5={bad}\r\n", etag("v")),
                false,
            ),
            (
                Flavor::Gcs,
                format!("{}x-goog-hash: crc32c=AAAAAA==\r\n", etag("v")),
                false,
            ),
            (Flavor::S3, etag(&hex), true),
            (Flavor::S3, etag("0123456789abcdef0123456789abcdef"), false),
        ];
        for (flavor, extra, good) in cases {
            for parallel in [4, 1] {
                let (data, hdrs) = (data.clone(), extra.clone());
                let st = serve_with(
                    flavor,
                    move |_, _, heads, _| {
                        let n = data.len();
                        let (a, z) = heads
                            .lines()
                            .find_map(|l| l.strip_prefix("range: bytes="))
                            .and_then(|r| r.split_once('-'))
                            .map_or((0, n), |(a, z)| {
                                (
                                    a.parse().unwrap(),
                                    z.parse().map_or(n, |z: usize| (z + 1).min(n)),
                                )
                            });
                        let cr = format!("Content-Range: bytes {a}-{}/{n}\r\n", z - 1);
                        (206, hdrs.clone() + &cr, data[a..z].to_owned())
                    },
                    Tuning {
                        parallel,
                        chunk: MIB,
                        retries: 0,
                        ..Tuning::default()
                    },
                    true,
                );
                let mut r = st.reader("b", "k", 0, Some(Box::new(|| false))).unwrap();
                let mut got = Vec::new();
                let res = r.read_to_end(&mut got);
                assert_eq!(res.is_ok(), good, "{flavor:?} {parallel} {extra}: {res:?}");
                if !good {
                    let e = res.unwrap_err();
                    assert!(e.to_string().contains("checksum mismatch"), "{e}");
                }
                // a resumed read (offset > 0) has nothing to check its tail against
                let mut r = st.reader("b", "k", 5, Some(Box::new(|| false))).unwrap();
                assert!(r.read_to_end(&mut Vec::new()).is_ok());
            }
        }
    }

    #[test]
    fn upload_parts_run_in_parallel_and_complete_in_order() {
        // 1 MiB parts (tests only: the setting starts at 5): 5.5 MiB = 6 parts
        let data = up_data(11 * (MIB as usize) / 2);
        for (parallel, most) in [(1, 1), (3, 3)] {
            let up = Arc::new(Up {
                together: most,
                ..Up::default()
            });
            let t = Tuning {
                up_part: MIB,
                up_parallel: parallel,
                ..Tuning::default()
            };
            upload(&up_server(&up, t), &data).unwrap();
            assert_eq!(lock(&up.active).1, most, "upload_parallel = {parallel}");
            let parts = lock(&up.parts);
            assert_eq!(parts.len(), 6);
            let joined: Vec<u8> = (1..=6).flat_map(|n| parts[&n].clone()).collect();
            assert!(joined == data, "parts hold the file in order");
            let want: String = (1..=6)
                .map(|n| format!("<Part><PartNumber>{n}</PartNumber><ETag>\"p{n}\"</ETag></Part>"))
                .collect();
            let complete = lock(&up.complete);
            assert!(complete.contains(&want), "{complete}");
        }
        // upload_part_mib: a file of up to one part is one PUT
        let up = Arc::new(Up::default());
        let t = Tuning {
            up_part: 8 * MIB,
            up_parallel: 4,
            ..Tuning::default()
        };
        upload(&up_server(&up, t), &data).unwrap();
        assert!(lock(&up.lines).iter().any(|l| l == "PUT /b/k"));
        assert!(lock(&up.parts).is_empty());
    }

    #[test]
    fn a_failed_parallel_part_fails_the_upload_and_aborts_after_the_rest() {
        let data = up_data(6 * MIB as usize);
        let up = Arc::new(Up {
            fail: 2,
            ..Up::default()
        });
        let t = Tuning {
            up_part: MIB,
            up_parallel: 4,
            retries: 0,
            ..Tuning::default()
        };
        let e = upload(&up_server(&up, t), &data).unwrap_err();
        assert_eq!(e.http, 500);
        let lines = lock(&up.lines);
        let abort = lines
            .iter()
            .position(|l| l.starts_with("DELETE /b/k?uploadId=u1"));
        let last_put = lines.iter().rposition(|l| l.starts_with("PUT "));
        assert!(
            abort > last_put,
            "abort after the parts in flight: {lines:?}"
        );
        assert!(lock(&up.complete).is_empty());
    }

    /// Fake multipart server for upload resume: uploads by id, part ETags = MD5, ListParts
    /// two parts a page, Complete assembles the listed parts, Abort drops the upload.
    #[derive(Default)]
    struct Mp {
        /// Upload ids start with it (unique per test: the in-use set is per process).
        tag: &'static str,
        made: std::sync::atomic::AtomicUsize,
        uploads: Mutex<HashMap<String, std::collections::BTreeMap<usize, Vec<u8>>>>,
        obj: Mutex<Option<Vec<u8>>>,
        /// Part numbers PUT (answered or not), in order.
        puts: Mutex<Vec<usize>>,
        aborted: Mutex<Vec<String>>,
        /// This part number answers 500.
        fail: Mutex<Option<usize>>,
        /// Time a part PUT takes (bench).
        delay: std::time::Duration,
        /// Complete completes, then answers NoSuchUpload (its first response lost).
        lose_complete: bool,
        /// The object's ETag on HEAD (set by Complete; a test may replace it).
        etag: Mutex<String>,
    }

    fn md5_hex(b: &[u8]) -> String {
        use md5::Digest;
        md5::Md5::digest(b)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    impl Mp {
        fn answer(&self, m: &str, p: &str, body: Vec<u8>) -> (u16, String, String) {
            let q = |k: &str| {
                p.split(['?', '&'])
                    .find_map(|kv| kv.strip_prefix(k)?.strip_prefix('='))
                    .map(str::to_owned)
            };
            let gone = || {
                let x = "<Error><Code>NoSuchUpload</Code><Message>m</Message></Error>";
                (404, String::new(), x.to_owned())
            };
            let ok = |x: String| (200, String::new(), x);
            let mut ups = lock(&self.uploads);
            match (m, q("uploadId"), q("partNumber")) {
                ("POST", None, _) => {
                    let n = self.made.fetch_add(1, Relaxed);
                    let id = format!("{}{n}", self.tag);
                    ups.insert(id.clone(), Default::default());
                    ok(format!("<R><UploadId>{id}</UploadId></R>"))
                }
                ("PUT", Some(id), Some(n)) => {
                    let n: usize = n.parse().unwrap();
                    lock(&self.puts).push(n);
                    drop(ups);
                    std::thread::sleep(self.delay);
                    let mut ups = lock(&self.uploads);
                    if *lock(&self.fail) == Some(n) {
                        return (500, String::new(), String::new());
                    }
                    let Some(u) = ups.get_mut(&id) else {
                        return gone();
                    };
                    let etag = md5_hex(&body);
                    u.insert(n, body);
                    (200, format!("ETag: \"{etag}\"\r\n"), String::new())
                }
                ("GET", Some(id), _) => {
                    let Some(u) = ups.get(&id) else {
                        return gone();
                    };
                    let after: usize = q("part-number-marker").map_or(0, |m| m.parse().unwrap());
                    let page: Vec<_> = u.range(after + 1..).take(2).collect();
                    let mut x = String::from("<ListPartsResult>");
                    for (n, b) in &page {
                        let (e, len) = (md5_hex(b), b.len());
                        x += &format!(
                            "<Part><PartNumber>{n}</PartNumber><ETag>&quot;{e}&quot;</ETag>\
                             <Size>{len}</Size></Part>"
                        );
                    }
                    if let Some((last, _)) =
                        page.last().filter(|_| u.range(after + 1..).count() > 2)
                    {
                        x += &format!(
                            "<IsTruncated>true</IsTruncated><NextPartNumberMarker>{last}</NextPartNumberMarker>"
                        );
                    }
                    ok(x + "</ListPartsResult>")
                }
                ("POST", Some(id), _) => {
                    let Some(u) = ups.remove(&id) else {
                        return gone();
                    };
                    let text = String::from_utf8(body).unwrap();
                    let doc = roxmltree::Document::parse(&text).unwrap();
                    let mut obj = Vec::new();
                    for part in doc.descendants().filter(|n| n.has_tag_name("Part")) {
                        let num = |t: &str| {
                            let c = part.children().find(|c| c.has_tag_name(t)).unwrap();
                            c.text().unwrap().to_owned()
                        };
                        let n: usize = num("PartNumber").parse().unwrap();
                        let b = &u[&n];
                        assert_eq!(num("ETag").trim_matches('"'), md5_hex(b), "part {n}");
                        obj.extend_from_slice(b);
                    }
                    *lock(&self.obj) = Some(obj);
                    let md5s: Vec<_> = u.values().map(|b| md5_hex(b)).collect();
                    let parts: Vec<_> = (md5s.iter())
                        .map(|e| xml::Part {
                            etag: format!("\"{e}\""),
                            crc32: None,
                        })
                        .collect();
                    let mut etag = lock(&self.etag);
                    if !etag.ends_with("-other") {
                        *etag = super::multipart_etag(&parts).unwrap();
                    }
                    if self.lose_complete {
                        return gone();
                    }
                    ok("<CompleteMultipartUploadResult/>".into())
                }
                ("DELETE", Some(id), _) => {
                    ups.remove(&id);
                    lock(&self.aborted).push(id);
                    (204, String::new(), String::new())
                }
                ("HEAD", ..) => match &*lock(&self.obj) {
                    Some(o) => (
                        200,
                        format!(
                            "Content-Length: {}\r\nETag: \"{}\"\r\n",
                            o.len(),
                            lock(&self.etag).trim_end_matches("-other")
                        ),
                        String::new(),
                    ),
                    None => (404, String::new(), String::new()),
                },
                ("GET", ..) => ok("<ListBucketResult/>".into()),
                _ => (400, String::new(), String::new()),
            }
        }

        fn puts(&self) -> Vec<usize> {
            std::mem::take(&mut *lock(&self.puts))
        }
    }

    /// A store on `mp` remembering uploads in `<temp>/<name>.tsv` (removed first); 1 MiB
    /// parts, `parallel` at once.
    fn mp_store(mp: &Arc<Mp>, name: &str, parallel: usize) -> (Arc<Store>, PathBuf) {
        let file = std::env::temp_dir().join(format!("cmdr-s3-{name}-{}.tsv", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let mp = Arc::clone(mp);
        let t = Tuning {
            up_part: MIB,
            up_parallel: parallel,
            retries: 0,
            ..Tuning::default()
        };
        let st = serve(move |m, p, body| mp.answer(m, p, body), t);
        st.uploads.set(file.clone()).unwrap();
        (st, file)
    }

    fn records(file: &std::path::Path) -> usize {
        std::fs::read_to_string(file).map_or(0, |t| t.lines().count())
    }

    /// Task: a failed (or cancelled) multipart upload resumes - the parts the server has with
    /// the same bytes are not sent again; the object is byte-identical.
    #[test]
    fn a_failed_upload_resumes_from_the_parts_on_the_server() {
        let data = up_data(5 * MIB as usize + 123); // 6 parts
        for parallel in [1, 3] {
            let mp = Arc::new(Mp {
                tag: if parallel == 1 { "ra" } else { "rb" },
                ..Mp::default()
            });
            let (st, file) = mp_store(&mp, &format!("resume{parallel}"), parallel);
            *lock(&mp.fail) = Some(4);
            assert!(upload(&st, &data).is_err());
            assert!(lock(&mp.aborted).is_empty(), "kept for a resume");
            assert_eq!(records(&file), 1);
            let sent = mp.puts();
            *lock(&mp.fail) = None;
            upload(&st, &data).unwrap();
            assert_eq!(lock(&mp.obj).as_deref(), Some(&data[..]));
            let again = mp.puts();
            assert!(
                again.contains(&4) && !again.contains(&1),
                "{sent:?} then {again:?}"
            );
            assert_eq!(
                again.len() + sent.iter().filter(|&&n| n != 4).count(),
                6,
                "{again:?}"
            );
            assert_eq!(records(&file), 0, "completed: forgotten");
            assert!(lock(&mp.aborted).is_empty());
            let _ = std::fs::remove_file(&file);
        }
    }

    /// Another writer (any process) holds a remembered upload: it is never shared or aborted;
    /// this upload starts its own.
    #[test]
    fn a_held_upload_id_is_never_shared() {
        let data = up_data(2 * MIB as usize + 5);
        let mp = Arc::new(Mp {
            tag: "rh",
            ..Mp::default()
        });
        let (st, file) = mp_store(&mp, "resume-held", 1);
        *lock(&mp.fail) = Some(2);
        assert!(upload(&st, &data).is_err());
        *lock(&mp.fail) = None;
        mp.puts();
        // the lock of another process (another handle: the OS does not tell them apart)
        let other = resume::hold(&file, "rh0").unwrap();
        upload(&st, &data).unwrap();
        assert_eq!(mp.puts(), [1, 2, 3], "all sent, under a new id");
        assert!(lock(&mp.uploads).contains_key("rh0"), "not completed by us");
        assert!(lock(&mp.aborted).is_empty(), "not aborted under its writer");
        assert_eq!(records(&file), 1, "its record stays");
        drop(other);
        let _ = std::fs::remove_file(&file);
    }

    /// Complete answered NoSuchUpload (its first response lost, or another writer completed
    /// the id): success only if the object's ETag is exactly our parts' multipart ETag.
    #[test]
    fn a_lost_complete_is_checked_by_the_multipart_etag() {
        let data = up_data(2 * MIB as usize + 5);
        let mp = Arc::new(Mp {
            tag: "rl",
            lose_complete: true,
            ..Mp::default()
        });
        let (st, file) = mp_store(&mp, "resume-lost", 1);
        upload(&st, &data).unwrap();
        assert_eq!(lock(&mp.obj).as_deref(), Some(&data[..]));
        assert_eq!(records(&file), 0);
        // same size, another writer's parts there: an error, the source is kept
        *lock(&mp.etag) = "0123456789abcdef0123456789abcdef-3-other".into();
        let e = upload(&st, &data).unwrap_err();
        assert!(e.msg.contains("not proven"), "{}", e.msg);
        assert_eq!(e.status, abi::IO, "a failure, not a missing file");
        let _ = std::fs::remove_file(&file);
    }

    /// Changed bytes are sent again; another size gives the old upload up (aborted); an upload
    /// the server forgot starts over; a cancel (drop) keeps it.
    #[test]
    fn resume_sends_changed_parts_and_gives_up_on_other_bytes() {
        let mp = Arc::new(Mp {
            tag: "rc",
            ..Mp::default()
        });
        let (st, file) = mp_store(&mp, "resume-changed", 1);
        let a = up_data(5 * MIB as usize + 7);
        *lock(&mp.fail) = Some(3);
        assert!(upload(&st, &a).is_err());
        *lock(&mp.fail) = None;
        let mut b = a.clone();
        b[MIB as usize + 5] ^= 0xff; // part 2
        mp.puts();
        upload(&st, &b).unwrap();
        assert_eq!(mp.puts(), [2, 3, 4, 5, 6], "part 1 kept, part 2 changed");
        assert_eq!(lock(&mp.obj).as_deref(), Some(&b[..]));

        // another size: the remembered upload is aborted, a new one sends every part
        *lock(&mp.obj) = None;
        *lock(&mp.fail) = Some(3);
        assert!(upload(&st, &a).is_err());
        let old = format!("rc{}", mp.made.load(Relaxed) - 1);
        *lock(&mp.fail) = None;
        mp.puts();
        let c = up_data(4 * MIB as usize + 1);
        upload(&st, &c).unwrap();
        assert_eq!(*lock(&mp.aborted), [old]);
        assert_eq!(mp.puts(), [1, 2, 3, 4, 5]);
        assert_eq!(lock(&mp.obj).as_deref(), Some(&c[..]));

        // cancelled (dropped unfinished): kept; the server lost it meanwhile: starts over
        *lock(&mp.obj) = None;
        let mut w = st.writer("b", "k", true, a.len() as u64).unwrap();
        w.write(&a[..3 * MIB as usize]).unwrap();
        drop(w);
        assert_eq!(records(&file), 1);
        lock(&mp.uploads).clear(); // e.g. a lifecycle rule aborted it
        mp.puts();
        upload(&st, &a).unwrap();
        assert_eq!(mp.puts(), [1, 2, 3, 4, 5, 6]);
        assert_eq!(lock(&mp.obj).as_deref(), Some(&a[..]));
        assert_eq!(records(&file), 0);
        let _ = std::fs::remove_file(&file);
    }

    /// Remembered uploads older than a week are aborted at the next upload on the connection;
    /// small or unknown-size uploads are never remembered.
    #[test]
    fn stale_uploads_are_aborted_and_small_ones_never_remembered() {
        let mp = Arc::new(Mp {
            tag: "rd",
            ..Mp::default()
        });
        let (st, file) = mp_store(&mp, "resume-stale", 1);
        let old = resume::Record {
            who: st.c.identity(),
            bucket: "b".into(),
            key: "old".into(),
            size: 9,
            part: MIB,
            id: "rd-old".into(),
            at: resume::now() - resume::TTL - 60,
        };
        drop(resume::remember(&file, &old).unwrap()); // its writer is gone
        upload(&st, &up_data(2 * MIB as usize + 1)).unwrap();
        assert_eq!(*lock(&mp.aborted), ["rd-old"]);
        assert_eq!(records(&file), 0);
        // unknown size / one part: never remembered (a failure aborts, as before)
        let w = |hint| st.writer("b", "k", true, hint).unwrap().resumable();
        assert_eq!(w(u64::MAX), None);
        assert_eq!(w(MIB), None);
        assert_eq!(w(MIB + 1), Some(file.clone()));
        let _ = std::fs::remove_file(&file);
    }

    /// Bench (not a gate): a 64-part upload that failed at part 60, resumed, 20 ms a part.
    /// `cargo test -p commander_s3 --release bench_resume -- --ignored --nocapture`
    #[test]
    #[ignore = "timing"]
    fn bench_resume() {
        let mp = Arc::new(Mp {
            tag: "bench",
            delay: std::time::Duration::from_millis(20),
            ..Mp::default()
        });
        let (st, file) = mp_store(&mp, "resume-bench", 1);
        let data = up_data(64 * MIB as usize);
        *lock(&mp.fail) = Some(60);
        let t = std::time::Instant::now();
        assert!(upload(&st, &data).is_err());
        let failed = t.elapsed();
        mp.puts();
        *lock(&mp.fail) = None;
        let t = std::time::Instant::now();
        upload(&st, &data).unwrap();
        let resumed = t.elapsed();
        assert_eq!(lock(&mp.obj).as_deref(), Some(&data[..]));
        println!(
            "64 MiB in 1 MiB parts, 20 ms a part: failed at part 60 after {failed:?}; resumed in \
             {resumed:?} ({} parts sent, 59 kept after an MD5 check)",
            mp.puts().len()
        );
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn a_failed_upload_stays_failed_and_never_reuses_part_numbers() {
        for parallel in [1, 4] {
            let up = Arc::new(Up {
                fail: 2,
                ..Up::default()
            });
            let t = Tuning {
                up_part: MIB,
                up_parallel: parallel,
                retries: 0,
                ..Tuning::default()
            };
            let st = up_server(&up, t);
            let mut w = st.writer("b", "k", true, 8 * MIB).unwrap();
            let piece = up_data(MIB as usize);
            let e = (0..8)
                .find_map(|_| w.write(&piece).err())
                .expect("part 2 fails");
            assert_eq!(e.http, 500);
            let puts = || {
                lock(&up.lines)
                    .iter()
                    .filter(|l| l.starts_with("PUT "))
                    .count()
            };
            let sent = puts();
            assert_eq!(w.write(&piece).unwrap_err().msg, e.msg, "sticky");
            assert_eq!(puts(), sent, "no part after the failure");
            assert_eq!(w.finish().unwrap_err().msg, e.msg);
            let lines = lock(&up.lines);
            let mut nums: Vec<&str> = lines
                .iter()
                .filter_map(|l| l.split_once("partNumber=")?.1.split('&').next())
                .collect();
            let all = nums.len();
            nums.sort_unstable();
            nums.dedup();
            assert_eq!(nums.len(), all, "parallel {parallel}: {lines:?}");
            assert!(lock(&up.complete).is_empty());
            assert!(
                lines
                    .iter()
                    .any(|l| l.starts_with("DELETE /b/k?uploadId=u1"))
            );
        }
    }

    #[test]
    fn cancel_stops_part_retries_and_aborts() {
        let up = Arc::new(Up {
            fail_all: true,
            together: 4,
            ..Up::default()
        });
        let t = Tuning {
            up_part: MIB,
            up_parallel: 4,
            retries: 10,
            ..Tuning::default()
        };
        let st = up_server(&up, t);
        let mut w = st.writer("b", "k", true, 8 * MIB).unwrap();
        w.write(&up_data(4 * MIB as usize)).unwrap(); // 4 parts in flight
        let start = std::time::Instant::now();
        while up.answered.load(Relaxed) < 4 {
            assert!(start.elapsed().as_secs() < 60, "4 parts never answered");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(300)); // all in their backoff
        let at = std::time::Instant::now();
        drop(w); // = the host cancelling the copy
        let took = at.elapsed();
        // well under the 60 s the server asked each part to wait
        assert!(took < std::time::Duration::from_secs(30), "{took:?}");
        let lines = lock(&up.lines);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("DELETE /b/k?uploadId=u1"))
        );
        let puts = lines.iter().filter(|l| l.starts_with("PUT ")).count();
        assert_eq!(puts, 4, "no retry after the cancel: {lines:?}");
    }

    #[test]
    fn list_page_size_is_max_keys() {
        let up = Arc::new(Up::default());
        let t = Tuning {
            page: 7,
            ..Tuning::default()
        };
        let st = up_server(&up, t);
        st.page("b", "", true, None, None).unwrap();
        st.page("b", "", false, None, Some(1)).unwrap();
        let lines = lock(&up.lines);
        assert!(lines[0].contains("max-keys=7"), "{lines:?}");
        assert!(lines[1].contains("max-keys=1&"), "probes keep 1: {lines:?}");
    }

    #[test]
    fn prefix_items() {
        let o = |k: &str, size| Obj {
            key: k.into(),
            size,
            mtime: None,
        };
        let page = Page {
            dirs: vec!["d/sub/".into(), "d/a:b/".into(), "d//".into()],
            files: vec![o("d/", 0), o("d/f.txt", 5), o("d/c:x", 1), o("d/..", 1)],
            next: None,
        };
        let items = items_of("d/", page);
        assert_eq!(
            items,
            [
                Item::dir("sub", None),
                Item {
                    name: "f.txt".into(),
                    dir: false,
                    size: 5,
                    mtime: None
                }
            ]
        );
        let root = Page {
            dirs: vec!["top/".into()],
            files: vec![o("x", 1)],
            next: None,
        };
        assert_eq!(items_of("", root).len(), 2);
        assert_eq!(parent("a/b/c"), Some("a/b"));
        assert_eq!(parent("a"), None);
    }

    const CREDS: &str = "[default]\naws_access_key_id = A\naws_secret_access_key = S\n\
                         [dev]\naws_access_key_id = B\naws_secret_access_key = T\n";
    const CONF: &str = "[profile bare]\nregion = eu-west-1\n[profile none]\nregion = x\n";

    fn no_cli(_: &str) -> std::result::Result<String, String> {
        Err("no cli in tests".into())
    }

    fn s3(authority: &str, creds: &str, conf: &str) -> S3 {
        S3::with(authority, Aws::fixture(creds, conf), no_cli)
    }

    /// Live round trip against an S3-compatible server (MinIO etc.). Needs
    /// COMMANDER_S3_TEST_BUCKET (existing; found via the profile fallback), credentials (env
    /// keys or a profile) and for MinIO etc. AWS_ENDPOINT_URL + COMMANDER_S3_PATH_STYLE=1.
    /// `cargo test -p commander_s3 -- --ignored`
    #[test]
    #[ignore = "needs a live S3-compatible endpoint"]
    fn live_round_trip() {
        let Ok(bucket) = std::env::var("COMMANDER_S3_TEST_BUCKET") else {
            eprintln!("COMMANDER_S3_TEST_BUCKET unset: skipped");
            return;
        };
        let fs = Arc::new(S3::open(&format!("s3://{bucket}")).unwrap());
        let root = format!("cmdr-test-{}", std::process::id());
        let p = |s: &str| format!("{root}/{s}");
        let never = || false;
        fs.mkdir(&root).unwrap();
        assert_eq!(fs.mkdir(&root).unwrap_err().status, abi::EXISTS);
        assert_eq!(fs.mkdir(&p("x/y")).unwrap_err().status, abi::NOT_FOUND);
        fs.mkdir(&p("d")).unwrap();
        // Small (single PUT) and multipart (> 8 MiB part) uploads.
        let small = b"hello world".to_vec();
        let big: Vec<u8> = (0..11 << 20).map(|i: u32| (i % 251) as u8).collect();
        fs.mkdir(&p("d/sub")).unwrap();
        for (name, data) in [
            ("d/żółw 🐢.txt", &small),
            ("d/big.bin", &big),
            ("d/sub/a+b c.txt", &small),
        ] {
            let mut w = fs.writer(&p(name), false, data.len() as u64).unwrap();
            for chunk in data.chunks(1 << 20) {
                w.write(chunk).unwrap();
            }
            w.finish().unwrap();
        }
        assert_eq!(
            fs.writer(&p("d/big.bin"), false, 1).err().unwrap().status,
            abi::EXISTS
        );
        let mut l = fs.list(&p("d")).unwrap();
        let mut names: Vec<_> = l.next_batch(100, &never).unwrap();
        names.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(names.len(), 3);
        assert_eq!(
            (names[0].name.as_str(), names[0].size),
            ("big.bin", 11 << 20)
        );
        assert!(names[1].dir && names[1].name == "sub");
        assert!(fs.stat(&p("d")).unwrap().dir);
        assert_eq!(fs.stat(&p("d/big.bin")).unwrap().size, 11 << 20);
        // Whole > 10 MiB body streams (no ureq body cap).
        let mut all = Vec::new();
        fs.reader(&p("d/big.bin"), 0, Some(Box::new(|| false)))
            .unwrap()
            .read_to_end(&mut all)
            .unwrap();
        assert!(all == big, "full read differs");
        let mut tail = Vec::new();
        fs.reader(&p("d/big.bin"), (11 << 20) - 5, None)
            .unwrap()
            .read_to_end(&mut tail)
            .unwrap();
        assert_eq!(tail, big[big.len() - 5..]);
        let mut s = String::new();
        fs.reader(&p("d/żółw 🐢.txt"), 6, None)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "world");
        // Aborted multipart leaves nothing.
        let mut w = fs.writer(&p("d/aborted"), false, u64::MAX).unwrap();
        w.write(&big).unwrap();
        drop(w);
        assert_eq!(fs.stat(&p("d/aborted")).unwrap_err().status, abi::NOT_FOUND);
        // Rename dir, non-empty refusal, deletes.
        fs.rename(&p("d"), &p("e"), &never, &|_, _| {}).unwrap();
        assert_eq!(fs.stat(&p("d")).unwrap_err().status, abi::NOT_FOUND);
        let mut s = String::new();
        fs.reader(&p("e/sub/a+b c.txt"), 0, None)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "hello world", "nested subdir + '+' key moved");
        fs.remove_file(&p("e/sub/a+b c.txt")).unwrap();
        fs.remove_dir(&p("e/sub")).unwrap();
        assert_eq!(fs.remove_dir(&p("e")).unwrap_err().status, abi::NOT_EMPTY);
        fs.remove_file(&p("e/big.bin")).unwrap();
        fs.remove_file(&p("e/żółw 🐢.txt")).unwrap();
        fs.remove_dir(&p("e")).unwrap();
        assert!(fs.stat(&root).unwrap().dir, "parent kept by marker");
        fs.remove_dir(&root).unwrap();
        assert_eq!(fs.stat(&root).unwrap_err().status, abi::NOT_FOUND);
    }

    #[test]
    fn url_targets_profile_wins() {
        let profiles = ["default".to_owned(), "dev".to_owned()];
        let t = |s| target(s, &profiles);
        assert_eq!(t(""), Target::Profiles);
        assert_eq!(t("/"), Target::Profiles);
        assert_eq!(t("dev"), Target::Buckets("dev"));
        assert_eq!(t("dev/"), Target::Buckets("dev"));
        let obj = |profile, bucket, key| Target::Obj {
            profile,
            bucket,
            key,
        };
        assert_eq!(t("dev/b"), obj(Some("dev"), "b", ""));
        assert_eq!(t("dev/b/x/y"), obj(Some("dev"), "b", "x/y"));
        assert_eq!(t("bkt"), obj(None, "bkt", ""), "not a profile: a bucket");
        assert_eq!(t("bkt/x/y"), obj(None, "bkt", "x/y"));
        assert_eq!(t("devx/k"), obj(None, "devx", "k"), "whole-segment match");
    }

    #[test]
    fn fallback_order_and_error_choice() {
        let order: Vec<String> = ["default", "a", "b"].map(String::from).into();
        let mut tried = Vec::new();
        let r = first_ok(&order, "", |p| {
            tried.push(p.to_owned());
            match p {
                "a" => Ok(7),
                _ => Err(Error::new(abi::DENIED, "no")),
            }
        });
        assert_eq!(r.unwrap(), ("a".to_owned(), 7));
        assert_eq!(tried, ["default", "a"], "stops at the first success");
        let all = |st: &dyn Fn(&str) -> i32| {
            first_ok::<()>(&order, "", |p| Err(Error::new(st(p), p.to_owned()))).unwrap_err()
        };
        let e = all(&|_| abi::DENIED);
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::DENIED, "default"),
            "first error"
        );
        let e = all(&|p| match p {
            "b" => abi::AUTH_EXPIRED,
            _ => abi::DENIED,
        });
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::AUTH_EXPIRED, "b"),
            "a login may fix it"
        );
        let e = first_ok::<()>(&[], Flavor::S3.no_profiles(), |_| Ok(())).unwrap_err();
        assert!(
            e.status == abi::AUTH && e.msg.contains("no AWS profiles"),
            "{}",
            e.msg
        );
    }

    #[test]
    fn public_url_drops_the_profile_level() {
        let top = s3("", CREDS, CONF);
        let dev = s3("dev", CREDS, CONF);
        let old = s3("bkt", CREDS, CONF);
        let cases = [
            (&top, "dev/b/k/x.txt", Some("s3://b/k/x.txt")),
            (&top, "dev/b", Some("s3://b")),
            (&dev, "b/dir", Some("s3://b/dir")),
            (&dev, "b", Some("s3://b")),
            (&top, "", None),      // the profile list
            (&top, "dev", None),   // a profile's bucket list
            (&dev, "", None),      // same, as the mount root
            (&old, "k", None),     // old-style s3://bucket/key: already public
            (&top, "bkt/k", None), // first segment not a profile: a bucket
        ];
        for (fs, path, want) in cases {
            assert_eq!(
                fs.public_url(path).as_deref(),
                want,
                "{}/{path}",
                fs.authority
            );
        }
        let g = <S3 as abi::glue::Fs>::public_url(&dev, "b/k");
        assert_eq!(g.as_deref(), Some("s3://b/k"), "glue impl forwards");
    }

    #[test]
    fn profile_and_bucket_lists_without_network() {
        let fs = Arc::new(s3("", CREDS, CONF));
        assert_eq!(fs.profiles, ["default", "bare", "dev", "none"]);
        let mut l = fs.list("").unwrap();
        let names: Vec<_> = l.next_batch(10, &|| false).unwrap();
        assert!(names.iter().all(|i| i.dir));
        assert_eq!(
            names.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(),
            [NEW_CONNECTION, "default", "bare", "dev", "none"]
        );
        assert!(l.next_batch(10, &|| false).unwrap().is_empty());
        // Profiles get the account icon; `<New connection>` stays a plain folder.
        let icon = |n: &str| <S3 as abi::glue::Fs>::icon(&l, &abi::glue::Item::dir(n));
        assert_eq!((icon("dev"), icon(NEW_CONNECTION)), (abi::ICON_ACCOUNT, 0));
        assert!(fs.stat("").unwrap().dir && fs.stat("dev").unwrap().dir);
        // A profile / bucket is not an object.
        for p in ["", "dev", "dev/b"] {
            assert_eq!(fs.mkdir(p).unwrap_err().status, abi::UNSUPPORTED, "{p:?}");
        }
        assert_eq!(
            fs.reader("dev", 0, None).err().unwrap().status,
            abi::UNSUPPORTED
        );
        assert_eq!(
            fs.writer("dev", false, 0).err().unwrap().status,
            abi::UNSUPPORTED
        );
        assert_eq!(fs.remove_file("").unwrap_err().status, abi::UNSUPPORTED);
        assert_eq!(fs.remove_dir("dev").unwrap_err().status, abi::UNSUPPORTED);
        // One client per profile; a profile without credentials is an AUTH error.
        assert!(Arc::ptr_eq(
            &fs.store("dev").unwrap(),
            &fs.store("dev").unwrap()
        ));
        assert_eq!(fs.stat("none").unwrap_err().status, abi::AUTH);
        let never = || false;
        let e = fs
            .rename("default/b/x", "dev/b/y", &never, &|_, _| {})
            .unwrap_err();
        assert!(
            e.status == abi::UNSUPPORTED && e.msg.contains("profiles"),
            "{}",
            e.msg
        );
        // The pseudo dir: every op refused (INVALID: the host never walks it), no request.
        let new = |e: Error| e.status == abi::INVALID && e.msg.contains("add an S3 connection");
        for p in [NEW_CONNECTION, "<New connection>/x"] {
            assert!(new(fs.stat(p).unwrap_err()), "{p}");
            assert!(new(fs.list(p).err().unwrap()), "{p}");
            assert!(new(fs.mkdir(p).unwrap_err()), "{p}");
            assert!(new(fs.remove_dir(p).unwrap_err()), "{p}");
            assert!(new(fs.remove_file(p).unwrap_err()), "{p}");
            assert!(new(fs.writer(p, true, 0).err().unwrap()), "{p}");
            assert!(new(fs.dir_size(p, &never, &|_| ()).unwrap_err()), "{p}");
            assert!(new(fs.properties(p, &never).unwrap_err()), "{p}");
            assert!(
                new(fs.rename(p, "dev/b/k", &never, &|_, _| {}).unwrap_err()),
                "{p}"
            );
            assert_eq!(fs.public_url(p), None);
        }
        assert!(new(s3(NEW_CONNECTION, CREDS, CONF).at("").err().unwrap()));
        // A profile mount: its root is the bucket list.
        let dev = s3("dev", CREDS, CONF);
        assert!(dev.stat("").unwrap().dir);
        assert!(matches!(dev.at("b/k").unwrap(), At::Obj(_, b, k) if b == "b" && k == "k"));
        assert_eq!(S3::open("http://x").err().unwrap().status, abi::INVALID);
        assert_eq!(S3::open("s3://a/b").err().unwrap().status, abi::INVALID);
    }

    #[test]
    fn bucket_fallback_uses_the_cache_and_reports_failures() {
        let fs = s3("", CREDS, CONF);
        lock(&BUCKETS).insert((Flavor::S3, "cached-bkt".into()), "dev".into());
        let (st, b, k) = fs.key("cached-bkt/a/b").unwrap();
        assert!(Arc::ptr_eq(&st, &fs.store("dev").unwrap()));
        assert_eq!((b.as_str(), k.as_str()), ("cached-bkt", "a/b"));
        // Bucket mount (`s3://cached-bkt`): same resolution.
        let mount = s3("cached-bkt", CREDS, CONF);
        assert!(
            matches!(mount.at("x").unwrap(), At::Obj(_, b, k) if b == "cached-bkt" && k == "x")
        );
        // Every profile fails before any request (no credentials): the first error.
        let none = s3("", "", CONF);
        let e = none.stat("some-bkt/k").unwrap_err();
        assert!(
            e.status == abi::AUTH && e.msg.contains("profile bare"),
            "{}",
            e.msg
        );
        // Store errors are cached per mount (no second CLI run / config read).
        assert!(none.store("bare").is_err());
        assert!(matches!(lock(&none.stores).get("bare"), Some(Err(_))));
    }

    #[test]
    fn bucket_fallback_finds_caches_and_forgets() {
        let mut fs = s3("", CREDS, CONF);
        fs.probe = |st, _| match st.c.profile() {
            "dev" => Ok(()),
            _ => Err(Error::new(abi::DENIED, "no")),
        };
        let (st, b, _) = fs.key("fb-new/k").unwrap();
        assert!(Arc::ptr_eq(&st, &fs.store("dev").unwrap()) && b == "fb-new");
        assert_eq!(
            lock(&BUCKETS).get(&fs.pick("fb-new")).map(String::as_str),
            Some("dev")
        );
        // A rejection forgets the pick; other errors keep it.
        let pick = fs.pick("fb-new");
        assert!(
            fs.checked("fb-new", Err::<(), _>(Error::new(abi::IO, "x")))
                .is_err()
        );
        assert!(lock(&BUCKETS).contains_key(&pick));
        assert!(
            fs.checked("fb-new", Err::<(), _>(Error::new(abi::DENIED, "x")))
                .is_err()
        );
        assert!(!lock(&BUCKETS).contains_key(&pick));
        // NoSuchBucket from the first profile: that answer, nothing cached.
        fs.probe = |_, _| Err(Error::new(abi::NOT_FOUND, "NoSuchBucket"));
        assert_eq!(fs.stat("fb-gone/k").unwrap_err().status, abi::NOT_FOUND);
        assert!(!lock(&BUCKETS).contains_key(&fs.pick("fb-gone")));
    }

    #[test]
    fn not_found_stops_the_fallback() {
        let order: Vec<String> = ["a", "b"].map(String::from).into();
        let mut tried = 0;
        let e = first_ok::<()>(&order, "", |_| {
            tried += 1;
            Err(Error::new(abi::NOT_FOUND, "NoSuchBucket"))
        })
        .unwrap_err();
        assert_eq!((e.status, tried), (abi::NOT_FOUND, 1));
    }

    #[test]
    fn same_profile_rename_reaches_the_bucket() {
        let url = crate::client::mock(|m, _| match m {
            "HEAD" => (404, String::new()),
            _ => (200, "<ListBucketResult></ListBucketResult>".into()),
        });
        let conf = format!("[profile dev]\nendpoint_url = {url}\n");
        let fs = s3("", CREDS, &conf);
        let e = fs
            .rename("dev/b/x", "dev/b/y", &|| false, &|_, _| {})
            .unwrap_err();
        assert_eq!(e.status, abi::NOT_FOUND, "{}", e.msg);
        assert!(e.msg.contains("b/x: not found"), "{}", e.msg);
        let fs = Arc::new(fs);
        let mut l = fs.list("dev/b").unwrap();
        assert!(l.next_batch(10, &|| false).unwrap().is_empty());
        assert!(
            fs.stat("dev/b").unwrap().dir,
            "a bucket is stat'ed by a list, not HEAD"
        );
        assert!(fs.list("dev").is_ok(), "ListBuckets (no <Buckets>: empty)");
        // F8 on a folder reaches the bucket (empty listing: gone already); a bucket and the
        // lists stay the host's walk
        let never = || false;
        let e = fs.remove_tree("dev/b/x", &never, &|_, _| {}).unwrap_err();
        assert_eq!(e.status, abi::NOT_FOUND, "{}", e.msg);
        for p in ["dev/b", "dev", ""] {
            let e = fs.remove_tree(p, &never, &|_, _| {}).unwrap_err();
            assert_eq!(e.status, abi::UNSUPPORTED, "{p}");
        }
        let e =
            <S3 as commander_plugin_abi::glue::Fs>::remove_tree(&fs, "dev/b", &never, &|_, _| {});
        assert_eq!(e.map(|r| r.unwrap_err().status), Some(abi::UNSUPPORTED));
    }

    /// The owner's Mac: a Google account, `gcloud config get-value project` = "(unset)". No
    /// bucket list is ever asked (it would need a project): the root lists the connection's
    /// Bucket, or says to fill it in.
    #[test]
    fn google_account_without_a_project() {
        use crate::config::{Auth, Config};
        let url = crate::client::mock(|m, p| match (m, p) {
            ("GET", "/") => (500, "ListBuckets must not be sent".into()),
            _ => (200, "<ListBucketResult></ListBucketResult>".into()),
        });
        let conf = "[profile w]\nauth = gcloud\nbucket = mine\n[profile bare]\nauth = gcloud\n";
        let fs = Arc::new(S3::with("", Aws::fixture_gcs("", conf), no_cli));
        for p in ["w", "bare"] {
            let g = crate::google::Google::fake(
                |a: &[&str]| match a[0] {
                    "auth" => Ok("ya29.t\n".into()),
                    _ => Ok("(unset)\n".into()),
                },
                None,
                "http://unused",
            )
            .named(p);
            let cfg = Config {
                flavor: Flavor::Gcs,
                auth: Auth::Google(g),
                region: "auto".into(),
                endpoint: Some(url.clone()),
                path_style: true,
                profile: p.into(),
                login: Vec::new(),
            };
            let st = Arc::new(Store::new(Client::new(cfg, None)));
            lock(&fs.stores).insert(p.into(), Ok(st));
        }
        assert_eq!(names(&fs, "w").unwrap(), ["mine"]);
        assert!(names(&fs, "w/mine").unwrap().is_empty());
        let e = names(&fs, "bare").unwrap_err();
        assert_eq!(e.status, abi::INVALID);
        assert!(
            e.msg
                .contains("set Bucket (or Project ID) in the connection")
                && e.msg.contains("open gs://bare/<bucket>"),
            "{}",
            e.msg
        );
    }

    fn names(fs: &Arc<S3>, path: &str) -> Result<Vec<String>> {
        let mut l = fs.list(path)?;
        Ok(l.next_batch(10, &|| false)?
            .into_iter()
            .map(|i| i.name)
            .collect())
    }

    /// An account with access to some buckets only: ListBuckets 403 -> the profile's own
    /// `bucket = ...`; without them the error says how to get in. Bucket stat = a list (an
    /// objectViewer may not HEAD the bucket).
    #[test]
    fn bucket_level_access() {
        let url = crate::client::mock(|m, p| match (m, p) {
            ("GET", "/") => (
                403,
                "<Error><Code>AccessDenied</Code><Message>u@example.com does not have \
                 storage.buckets.list access</Message></Error>"
                    .into(),
            ),
            ("HEAD", _) => (403, String::new()),
            _ => (200, "<ListBucketResult></ListBucketResult>".into()),
        });
        let conf = format!(
            "[profile dev]\nendpoint_url = {url}\nbucket = mine, my.data_1 Bad/x\n\
             [profile bare]\nendpoint_url = {url}\n"
        );
        let creds = "[dev]\naws_access_key_id = A\naws_secret_access_key = S\n\
                     [bare]\naws_access_key_id = A\naws_secret_access_key = S\n";
        let fs = Arc::new(s3("", creds, &conf));
        assert_eq!(names(&fs, "dev").unwrap(), ["mine", "my.data_1"]);
        let e = names(&fs, "bare").unwrap_err();
        assert_eq!(e.status, abi::DENIED);
        for part in [
            "AccessDenied: u@example.com does not have storage.buckets.list access (HTTP 403)",
            "open s3://bare/<bucket>, or add `bucket = <name>` to the profile",
        ] {
            assert!(e.msg.contains(part), "{}", e.msg);
        }
        assert!(fs.stat("bare/my.data_1").unwrap().dir);
        assert!(names(&fs, "bare/my.data_1").unwrap().is_empty());

        // A listable account: its own buckets are added to the list (another project's).
        let url = crate::client::mock(|_, _| {
            let b = "<ListAllMyBucketsResult><Buckets><Bucket><Name>a</Name></Bucket>\
                     <Bucket><Name>mine</Name></Bucket></Buckets></ListAllMyBucketsResult>";
            (200, b.into())
        });
        let conf = format!("[profile dev]\nendpoint_url = {url}\nbucket = mine,z\n");
        let fs = Arc::new(s3("", creds, &conf));
        assert_eq!(names(&fs, "dev").unwrap(), ["a", "mine", "z"]);
    }

    /// An upload refuses a folder's name: seen in its one LIST, or past a cut-short page.
    #[test]
    fn upload_onto_a_folder_name_is_refused() {
        fn list(x: &str) -> (u16, String) {
            (200, format!("<ListBucketResult>{x}</ListBucketResult>"))
        }
        let url = crate::client::mock(|m, p| match (m, p) {
            ("GET", p) if p.ends_with("prefix=a") => {
                list("<CommonPrefixes><Prefix>a/</Prefix></CommonPrefixes>")
            }
            ("GET", p) if p.ends_with("prefix=k") => list(
                "<IsTruncated>true</IsTruncated><NextContinuationToken>t</NextContinuationToken>\
                 <Contents><Key>k-1</Key><Size>1</Size></Contents>",
            ),
            ("GET", p) if p.ends_with("prefix=k%2F") => {
                list("<Contents><Key>k/x</Key><Size>1</Size></Contents>")
            }
            ("GET", _) => list(""),
            _ => (404, String::new()),
        });
        let fs = s3("", CREDS, &format!("[profile dev]\nendpoint_url = {url}\n"));
        for k in ["a", "k"] {
            let e = fs.writer(&format!("dev/b/{k}"), true, 1).err().unwrap();
            assert_eq!(e.status, abi::EXISTS, "{k}");
        }
        assert!(fs.writer("dev/b/z", false, 1).is_ok());
    }

    /// Object ops end to end against a canned server: `f` exists ("hello"), nothing else.
    #[test]
    fn object_ops_against_a_server() {
        let url = crate::client::mock(|m, p| match (m, p) {
            ("HEAD", "/b/f" | "/b/") => (200, String::new()),
            ("GET", "/b/f") => (200, "hello".into()),
            ("GET", p)
                if p.starts_with("/b/?") && (p.ends_with("prefix=") || p.contains("prefix=&")) =>
            {
                (
                    200,
                    "<ListBucketResult><Contents><Key>f</Key><Size>5</Size></Contents>\
                 <CommonPrefixes><Prefix>d/</Prefix></CommonPrefixes></ListBucketResult>"
                        .into(),
                )
            }
            // names starting with `f` (an upload's exists check)
            ("GET", p)
                if p.starts_with("/b/?")
                    && (p.ends_with("prefix=f") || p.contains("prefix=f&")) =>
            {
                let x = "<ListBucketResult><Contents><Key>f</Key><Size>5</Size></Contents>";
                (200, format!("{x}</ListBucketResult>"))
            }
            ("GET", p) if p.starts_with("/b/?") => (200, "<ListBucketResult/>".into()),
            ("GET", "/") => (
                200,
                "<ListAllMyBucketsResult><Buckets><Bucket><Name>b</Name></Bucket>\
                 </Buckets></ListAllMyBucketsResult>"
                    .into(),
            ),
            // the rename's CopyObject (an empty 200 would need a HEAD of the copy)
            ("PUT", "/b/g") => (
                200,
                "<CopyObjectResult><ETag>\"e\"</ETag></CopyObjectResult>".into(),
            ),
            ("PUT" | "DELETE", _) => (200, String::new()),
            _ => (404, String::new()),
        });
        let conf = format!("[profile dev]\nendpoint_url = {url}\n");
        let fs = Arc::new(s3("", CREDS, &conf));
        let never = || false;
        let names = |mut l: Lister| {
            let v = l.next_batch(10, &never).unwrap();
            v.into_iter().map(|i| i.name).collect::<Vec<_>>()
        };
        assert_eq!(names(fs.list("dev").unwrap()), ["b"]);
        assert_eq!(names(fs.list("dev/b").unwrap()), ["d", "f"]);
        // Buckets get the bucket icon, folders inside a bucket none.
        let icon =
            |p: &str| <S3 as abi::glue::Fs>::icon(&fs.list(p).unwrap(), &abi::glue::Item::dir("x"));
        assert_eq!((icon("dev"), icon("dev/b")), (abi::ICON_BUCKET, 0));
        assert!(!fs.stat("dev/b/f").unwrap().dir);
        assert!(fs.stat("dev/b").unwrap().dir);
        let mut s = String::new();
        fs.reader("dev/b/f", 0, None)
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "hello");
        assert_eq!(
            fs.reader("dev/b/gone", 0, None).err().unwrap().status,
            abi::NOT_FOUND
        );
        assert_eq!(fs.mkdir("dev/b/f").unwrap_err().status, abi::EXISTS);
        assert_eq!(
            fs.writer("dev/b/f", false, 5).err().unwrap().status,
            abi::EXISTS
        );
        let mut w = fs.writer("dev/b/f", true, 5).unwrap();
        w.write(b"world").unwrap();
        w.finish().unwrap();
        fs.remove_file("dev/b/f").unwrap();
        assert_eq!(
            fs.remove_file("dev/b/gone").unwrap_err().status,
            abi::NOT_FOUND
        );
        assert_eq!(
            fs.rename("dev/b/f", "dev/b/f", &never, &|_, _| {})
                .unwrap_err()
                .status,
            abi::EXISTS
        );
        fs.rename("dev/b/f", "dev/b/g", &never, &|_, _| {}).unwrap();
    }

    /// Bucket `b` of a fake ListObjectsV2 (no delimiter support needed: sizing never sends
    /// one): keys under `prefix`, `max-keys` per page, token = start index.
    fn fake_list(p: &str) -> String {
        const KEYS: [(&str, u64); 5] = [
            ("d/", 0),
            ("d/a", 3),
            ("d/x/b", 5),
            ("d/x/y/c", 7),
            ("e", 100),
        ];
        let q = |k: &str| {
            let (_, query) = p.split_once('?')?;
            let v = query
                .split('&')
                .find_map(|kv| kv.strip_prefix(k)?.strip_prefix('='))?;
            Some(v.replace("%2F", "/"))
        };
        let prefix = q("prefix").unwrap_or_default();
        let start: usize = q("continuation-token").map_or(0, |t| t.parse().unwrap());
        let max: usize = q("max-keys").map_or(1000, |m| m.parse().unwrap());
        let keys: Vec<_> = KEYS
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .collect();
        let end = keys.len().min(start + max);
        let mut x = String::from("<ListBucketResult>");
        for (k, n) in &keys[start..end] {
            x += &format!("<Contents><Key>{k}</Key><Size>{n}</Size></Contents>");
        }
        if end < keys.len() {
            x += &format!(
                "<IsTruncated>true</IsTruncated><NextContinuationToken>{end}</NextContinuationToken>"
            );
        }
        x + "</ListBucketResult>"
    }

    /// Store on a fake bucket, `page` keys per listing; the request lines it saw.
    fn list_server(page: u32) -> (Arc<Store>, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&lines);
        let t = Tuning {
            page,
            ..Tuning::default()
        };
        let st = serve(
            move |m, p, _| {
                lock(&seen).push(format!("{m} {p}"));
                (200, String::new(), fake_list(p))
            },
            t,
        );
        (st, lines)
    }

    #[test]
    fn dir_size_is_one_paginated_listing_without_delimiter() {
        let never = || false;
        let (st, lines) = list_server(2);
        // d/: marker (not counted) + 3 objects in nested prefixes, 4 keys = 2 pages.
        assert_eq!(st.sum("b", "d/", &never, &|_| ()).unwrap(), (3, 15));
        {
            let l = lock(&lines);
            assert_eq!(l.len(), 2, "{l:?}");
            assert!(
                l.iter()
                    .all(|r| r.contains("prefix=d%2F") && r.contains("max-keys=2"))
            );
            assert!(!l.iter().any(|r| r.contains("delimiter")), "{l:?}");
            assert!(l[1].contains("continuation-token=2"), "{l:?}");
        }
        lock(&lines).clear();
        assert_eq!(st.sum("b", "d/x/", &never, &|_| ()).unwrap(), (2, 12)); // nested: its own listing
        assert_eq!(lock(&lines).len(), 1);
        assert_eq!(st.sum("b", "", &never, &|_| ()).unwrap(), (4, 115)); // bucket root = all of it
        assert_eq!(st.sum("b", "z/", &never, &|_| ()).unwrap(), (0, 0)); // empty prefix
    }

    #[test]
    fn dir_size_cancel_stops_between_pages() {
        let (st, lines) = list_server(1);
        let calls = std::cell::Cell::new(0);
        let cancel_after_first = || {
            calls.set(calls.get() + 1);
            calls.get() > 1
        };
        let e = st.sum("b", "d/", &cancel_after_first, &|_| ()).unwrap_err();
        assert_eq!(e.status, abi::CANCELLED);
        assert_eq!(lock(&lines).len(), 1, "no page after the cancel");
    }

    #[test]
    fn dir_size_and_properties_by_path() {
        let url = crate::client::mock(|m, p| match m {
            "GET" if p == "/" => (
                200,
                "<ListAllMyBucketsResult><Buckets><Bucket><Name>b</Name></Bucket>\
                 </Buckets></ListAllMyBucketsResult>"
                    .into(),
            ),
            "GET" => (200, fake_list(p)),
            _ => (404, String::new()), // HEAD: no object = a prefix
        });
        let conf = format!("[profile dev]\nendpoint_url = {url}\n");
        let fs = s3("", CREDS, &conf);
        let never = || false;
        let seen = std::cell::RefCell::new(Vec::new());
        let size = |p| fs.dir_size(p, &never, &|b| seen.borrow_mut().push(b));
        assert_eq!(size("dev/b/d").unwrap(), (3, 15));
        assert_eq!(*seen.borrow(), [15], "bytes so far after each page");
        assert_eq!(size("dev/b").unwrap(), (4, 115)); // bucket root
        // A profile / the profile list: a clear refusal, never UNSUPPORTED (= host walk).
        for p in ["dev", ""] {
            let e = size(p).unwrap_err();
            assert_eq!((e.status, e.msg.as_str()), (abi::INVALID, WHOLE_ACCOUNT));
        }
        let rows = |p| fs.properties(p, &never).unwrap();
        assert_eq!(
            rows("dev/b/d"),
            [
                ("URL".to_owned(), "s3://b/d/".to_owned()),
                ("Bucket".into(), "b".into()),
                ("Prefix".into(), "d/".into()),
            ]
        );
        assert_eq!(rows("dev/b")[0], ("URL".into(), "s3://b".into()));
        assert_eq!(
            fs.properties("dev", &never).unwrap_err().status,
            abi::UNSUPPORTED
        );
    }

    #[test]
    fn properties_from_head_object() {
        let st = serve(
            |m, p, _| match (m, p) {
                ("HEAD", "/b/k") => (
                    200,
                    "ETag: \"9b2cf535f27731c974343645a3985328-3\"\r\n\
                     Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n\
                     Content-Type: text/plain\r\n\
                     Cache-Control: no-cache\r\n\
                     x-amz-storage-class: GLACIER\r\n\
                     x-amz-restore: ongoing-request=\"true\"\r\n\
                     x-amz-server-side-encryption: aws:kms\r\n\
                     x-amz-server-side-encryption-aws-kms-key-id: arn:kms:1\r\n\
                     x-amz-version-id: v7\r\n\
                     x-amz-meta-owner: me\r\n\
                     x-amz-meta-app: cmdr\r\n"
                        .into(),
                    String::new(),
                ),
                _ => (404, String::new(), String::new()),
            },
            Tuning::default(),
        );
        let rows = st.head_props("b", "k").unwrap().unwrap();
        let get = |n: &str| rows.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
        assert_eq!(get("Key"), Some("k"));
        assert_eq!(get("Size"), Some("0 bytes"));
        assert_eq!(
            get("ETag"),
            Some("\"9b2cf535f27731c974343645a3985328-3\" (multipart upload, 3 parts)")
        );
        assert_eq!(get("Last-Modified"), Some("Wed, 21 Oct 2015 07:28:00 GMT"));
        assert_eq!(get("Content-Type"), Some("text/plain"));
        assert_eq!(get("Cache-Control"), Some("no-cache"));
        assert_eq!(get("Content-Encoding"), None);
        assert_eq!(get("Storage class"), Some("GLACIER"));
        assert_eq!(get("Restore"), Some("ongoing-request=\"true\""));
        assert_eq!(get("Server-side encryption"), Some("aws:kms"));
        assert_eq!(get("KMS key id"), Some("arn:kms:1"));
        assert_eq!(get("Version id"), Some("v7"));
        let n = rows.len();
        assert_eq!(rows[n - 2], ("Metadata: app".into(), "cmdr".into()));
        assert_eq!(rows[n - 1], ("Metadata: owner".into(), "me".into()));
        assert_eq!(st.head_props("b", "gone").unwrap(), None);
    }
    /// `gs://` = the same code over GCS connections: their own files, gs:// URLs and texts,
    /// x-goog headers, bucket picks apart from s3's.
    #[test]
    fn gcs_mounts() {
        let url = crate::client::mock(|m, p| match (m, p) {
            ("GET", "/") => (
                200,
                "<ListAllMyBucketsResult xmlns=\"http://doc.s3.amazonaws.com/2006-03-01\">\
                 <Buckets><Bucket><Name>gb</Name></Bucket></Buckets></ListAllMyBucketsResult>"
                    .into(),
            ),
            ("GET", p) => (200, fake_list(p)),
            _ => (404, String::new()),
        });
        let creds = "[g]\naws_access_key_id = GOOG1\naws_secret_access_key = S\n";
        let conf = format!("[profile g]\nendpoint_url = {url}\n");
        let fs = Arc::new(S3::with("", Aws::fixture_gcs(creds, &conf), no_cli));
        let never = || false;
        let names = |mut l: Lister| {
            let v = l.next_batch(10, &never).unwrap();
            v.into_iter().map(|i| i.name).collect::<Vec<_>>()
        };
        assert_eq!(names(fs.list("").unwrap()), [NEW_CONNECTION, "g"]);
        assert_eq!(names(fs.list("g").unwrap()), ["gb"]);
        assert_eq!(fs.dir_size("g/gb/d", &never, &|_| ()).unwrap(), (3, 15));
        assert_eq!(fs.public_url("g/gb/k").as_deref(), Some("gs://gb/k"));
        assert_eq!(fs.public_url("g/gb").as_deref(), Some("gs://gb"));
        let rows = fs.properties("g/gb/d", &never).unwrap();
        assert_eq!(rows[0], ("URL".into(), "gs://gb/d/".into()));
        let e = fs.at(NEW_CONNECTION).err().unwrap();
        assert!(e.msg.starts_with("gs: ") && e.msg.contains("Google Cloud Storage"));
        assert_eq!(fs.pick("gb"), (Flavor::Gcs, "gb".to_owned()));
        // No connection yet: say how to add one (not the AWS CLI).
        let none = S3::with("", Aws::fixture_gcs("", ""), no_cli);
        let e = none.stat("bkt/k").unwrap_err();
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::AUTH, Flavor::Gcs.no_profiles())
        );
        // The mount URL picks the service.
        assert_eq!(S3::open("gs://a/b").err().unwrap().status, abi::INVALID);
        assert_eq!(S3::open("gcs://").err().unwrap().status, abi::INVALID);
    }

    #[test]
    fn gcs_head_headers_as_properties() {
        let st = serve(
            |_, _, _| {
                let h = "x-goog-storage-class: NEARLINE\r\nx-goog-meta-owner: me\r\n";
                (200, h.into(), String::new())
            },
            Tuning::default(),
        );
        let rows = st.head_props("b", "k").unwrap().unwrap();
        let get = |n: &str| rows.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
        assert_eq!(get("Storage class"), Some("NEARLINE"));
        assert_eq!(get("Metadata: owner"), Some("me"));
    }
}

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
mod write;

pub use write::Writer;
use write::multipart_etag;

use crate::client::{Client, Error, Req, Result};
use crate::config::{Aws, Flavor};
use crate::settings::{self, MIB, Tuning};
use crate::xml::{self, Obj, Page};
use crate::{download, lock, verify};
use commander_plugin_abi::{self as abi, glue::Cancel};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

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
        self.page_or_stop(b, prefix, delim, token, max, &|| false)
    }

    /// [`Self::page`] whose retries give up once `stop` says so.
    fn page_or_stop(
        &self,
        b: &str,
        prefix: &str,
        delim: bool,
        token: Option<&str>,
        max: Option<u32>,
        stop: &dyn Fn() -> bool,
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
        r = r.q("max-keys", max.to_string()).stop(&stop);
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
        let c = c.map(|c| Arc::new(Mutex::new(c)));
        let tune = self.tuning(); // once: it stats the settings file
        let parallel = c.is_some() && tune.parallel > 1;
        self.read_from((b, k), (offset, tune), c, parallel)
    }

    fn read_from(
        self: &Arc<Self>,
        (b, k): (&str, &str),
        (offset, tune): (u64, Tuning),
        c: Option<download::Flag>,
        parallel: bool,
    ) -> Result<Box<dyn Read + Send>> {
        let mut r = Req::new("GET", Some(b), k);
        if parallel {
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
        let stop = || download::stopped(c.as_ref());
        match (self.c.send(&r.stop(&stop)), parallel) {
            (Ok(resp), true) => {
                let want = check(&resp);
                match download::stream(self, (b, k), (offset, tune), resp, c.clone())? {
                    Some(s) => Ok(verify::wrap(s, want, what())),
                    None => self.read_from((b, k), (offset, tune), c, false),
                }
            }
            (Ok(resp), false) if offset > 0 && resp.status().as_u16() != 206 => Err(Error::new(
                abi::IO,
                format!(
                    "s3: {b}/{k}: server ignored the Range request (HTTP {})",
                    resp.status()
                ),
            )),
            (Ok(resp), false) => {
                let want = check(&resp);
                let body = download::single(self, (b, k), (offset, tune), resp, c.clone());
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
/// GCS hashes, content headers, storage class, encryption, version, restore/archive state, then
/// every `x-amz-meta-*` as `Metadata: <name>`. Absent headers give no row (storage: STANDARD).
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
    // GCS sends one header per hash. A multipart (composite) object has only crc32c.
    let hashes: Vec<_> = (h.get_all("x-goog-hash").iter())
        .filter_map(|v| v.to_str().ok())
        .collect();
    add("x-goog-hash", Some(hashes.join(", ")));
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
            let page =
                s3.page_or_stop(&self.bucket, &self.prefix, true, Some(&t), None, cancelled)?;
            self.token = page.next.clone();
            self.queue.extend(items_of(&self.prefix, page));
        }
        let n = cap.min(self.queue.len());
        Ok(self.queue.drain(..n).collect())
    }
}

#[cfg(test)]
pub(super) mod tests;

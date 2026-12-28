//! Signed S3 HTTP requests (ureq, blocking): URL style, region redirects, retries, error mapping.
//! GCS with a Google account: Bearer tokens instead of SigV4 ([`crate::google`]).
use crate::config::{Auth, Config, Flavor};
use crate::settings::{self, Tuning};
use crate::sign::{self, Canonical};
use commander_plugin_abi::url::pct_encode;
use commander_plugin_abi::{self as abi, Status};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{RecvTimeoutError, sync_channel};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use ureq::http::Request;

pub type Resp = ureq::http::Response<ureq::Body>;

/// Plugin error: ABI status + detail text (never contains secrets).
#[derive(Debug, Clone)]
pub struct Error {
    pub status: Status,
    pub msg: String,
    /// HTTP status when it came from S3, else 0.
    pub http: u16,
}

impl Error {
    pub fn new(status: Status, msg: impl Into<String>) -> Self {
        Self {
            status,
            msg: msg.into(),
            http: 0,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// The credentials were refused or have expired.
pub(crate) fn is_auth(status: Status) -> bool {
    matches!(status, abi::AUTH | abi::AUTH_EXPIRED)
}

/// Says "give up": a flag, or the host's cancel callback.
pub trait Stop {
    fn stopped(&self) -> bool;
}

impl Stop for AtomicBool {
    fn stopped(&self) -> bool {
        self.load(Relaxed)
    }
}

impl<F: Fn() -> bool> Stop for F {
    fn stopped(&self) -> bool {
        self()
    }
}

/// One request. Headers: lowercase; `x-amz-*` are signed, the rest (range) sent as is.
pub struct Req<'a> {
    pub method: &'static str,
    pub bucket: Option<&'a str>,
    pub key: &'a str,
    pub query: Vec<(&'static str, String)>,
    pub headers: Vec<(Cow<'static, str>, String)>,
    pub body: &'a [u8],
    /// Retry 5xx / network errors (off for non-idempotent CreateMultipartUpload).
    pub retry: bool,
    /// Set = give up (CANCELLED) before the next attempt and during the backoff.
    pub stop: Option<&'a dyn Stop>,
}

impl<'a> Req<'a> {
    pub fn new(method: &'static str, bucket: Option<&'a str>, key: &'a str) -> Self {
        Self {
            method,
            bucket,
            key,
            query: Vec::new(),
            headers: Vec::new(),
            body: &[],
            retry: true,
            stop: None,
        }
    }

    pub fn stop(mut self, flag: &'a dyn Stop) -> Self {
        self.stop = Some(flag);
        self
    }

    fn stopped(&self) -> bool {
        self.stop.is_some_and(Stop::stopped)
    }

    pub fn no_retry(mut self) -> Self {
        self.retry = false;
        self
    }

    pub fn q(mut self, k: &'static str, v: impl Into<String>) -> Self {
        self.query.push((k, v.into()));
        self
    }

    /// `k` lowercase (a copied object's `x-amz-meta-*` names are not static).
    pub fn h(mut self, k: impl Into<Cow<'static, str>>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }

    pub fn body(mut self, b: &'a [u8]) -> Self {
        self.body = b;
        self
    }

    /// `body` + its integrity header(s) ([`crate::sign::body_check`]).
    pub fn checked_body(mut self, b: &'a [u8]) -> Self {
        for (k, v) in crate::sign::body_check(self.bucket, b) {
            self = self.h(k, v);
        }
        self.body(b)
    }

    /// `scheme`: the mount's (`s3` / `gs`), the error text's prefix.
    fn what(&self, scheme: &str) -> String {
        match self.bucket {
            Some(b) => format!("{scheme}: {} {b}/{}", self.method, self.key),
            None => format!("{scheme}: {} (bucket list)", self.method),
        }
    }
}

/// S3 error code + HTTP status -> ABI status. `temp`: the request used temporary credentials
/// (a session token), so a rejected token means they expired.
fn status_of(http: u16, code: &str, temp: bool) -> Status {
    match (http, code) {
        (_, "ExpiredToken" | "ExpiredTokenException" | "TokenRefreshRequired") => abi::AUTH_EXPIRED,
        (_, "InvalidClientTokenId" | "InvalidToken" | "InvalidAccessKeyId") if temp => {
            abi::AUTH_EXPIRED
        }
        (_, "NoSuchKey" | "NoSuchBucket" | "NoSuchUpload") | (404, _) => abi::NOT_FOUND,
        (
            _,
            "InvalidAccessKeyId"
            | "SignatureDoesNotMatch"
            | "InvalidToken"
            | "InvalidClientTokenId"
            | "AuthorizationHeaderMalformed"
            | "RequestTimeTooSkewed",
        ) => abi::AUTH,
        (403, _) => abi::DENIED,
        (412, _) => abi::EXISTS,
        (_, "BucketNotEmpty") => abi::NOT_EMPTY,
        (400, _) => abi::INVALID,
        _ => abi::IO,
    }
}

/// DNS-safe bucket => virtual-hosted style is possible (dots break TLS wildcard certs).
fn dns_bucket(b: &str) -> bool {
    b.bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Worth another attempt: server errors, 429, and S3's throttle / timeout codes (a 400
/// `RequestTimeout` = the upload body was too slow; sending it again is safe).
fn retryable(http: u16, code: &str) -> bool {
    http >= 500 || throttled(http, code) || retryable_code(code)
}

/// An S3 error code worth another attempt whatever the HTTP status (S3 sends some inside a 200
/// to CopyObject / UploadPartCopy / CompleteMultipartUpload).
fn retryable_code(code: &str) -> bool {
    matches!(
        code,
        "InternalError" | "ServiceUnavailable" | "RequestTimeout"
    ) || throttled(0, code)
}

/// The server asks for fewer requests (503 SlowDown, 429, throttling codes).
fn throttled(http: u16, code: &str) -> bool {
    matches!(http, 503 | 429)
        || matches!(
            code,
            "SlowDown"
                | "Throttling"
                | "ThrottlingException"
                | "RequestLimitExceeded"
                | "TooManyRequests"
                | "rateLimitExceeded"
        )
}

/// `Retry-After: <seconds>` (capped at a minute); zero without one.
fn retry_after(resp: &Resp) -> Duration {
    let secs = (resp.headers().get("retry-after"))
        .and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok())
        .unwrap_or(0);
    Duration::from_secs(secs.min(60))
}

/// Wait before retry `n` (1-based): 300 ms x 4^n (n capped at 3: 1.2 s, 4.8 s, 19.2 s), the
/// upper half random ("equal jitter") so parallel requests that failed together spread out.
fn backoff(n: u32) -> Duration {
    use std::hash::BuildHasher;
    let base = 300u64 << (2 * n.min(3));
    let rand = std::collections::hash_map::RandomState::new().hash_one(Instant::now());
    Duration::from_millis(base / 2 + rand % (base / 2 + 1))
}

/// Sleeps `d` in 50 ms naps; `false` when `r` was stopped meanwhile.
fn pause(r: &Req, d: Duration) -> bool {
    let wake = Instant::now() + d;
    while let Some(left) = wake.checked_duration_since(Instant::now()) {
        if r.stopped() {
            return false;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
    true
}

/// The body of an error answer, "" when it does not arrive within `limit` (the status alone
/// counts then); `None` once `r` was stopped. Read on a thread of its own, because nothing else
/// limits the body of a PUT, POST or DELETE ([`Client::run`]): the caller and its request slot
/// go on, the thread stays until the server ends the connection.
fn error_text(r: &Req, mut resp: Resp, limit: Duration) -> Option<String> {
    if r.method == "HEAD" {
        return Some(String::new());
    }
    let (tx, rx) = sync_channel(1);
    // No thread: `tx` is gone, which counts as no body.
    let _ = std::thread::Builder::new()
        .name("s3-error".into())
        .spawn(move || tx.send(resp.body_mut().read_to_string().unwrap_or_default()));
    let end = Instant::now() + limit;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(text) => return Some(text),
            Err(RecvTimeoutError::Timeout) if r.stopped() => return None,
            Err(RecvTimeoutError::Timeout) if !left.is_zero() => {}
            Err(_) => return Some(String::new()),
        }
    }
}

/// Above this the [`Gate`] is open again (no limit).
const OPEN: f64 = 256.0;

/// Requests in flight on one connection (profile), AIMD like the AWS SDKs' adaptive mode: a
/// throttle answer cuts the limit to half of what is in flight (at most once a second); every
/// success adds `1 / limit` (about +1 per limit's worth of requests) until it opens again.
#[derive(Default)]
pub(crate) struct Gate {
    st: Mutex<GateState>,
    cv: Condvar,
    /// How often a waiter looks at its stop flag (`None`: 50 ms).
    poll: Option<Duration>,
}

#[derive(Default)]
struct GateState {
    active: usize,
    /// `None` = no limit.
    limit: Option<f64>,
    cut: Option<Instant>,
}

/// One request in flight; leaves the gate on drop.
pub(crate) struct Permit<'a>(&'a Gate);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.state().active -= 1;
        self.0.cv.notify_one();
    }
}

impl Gate {
    /// `n` (at least 1) at once; the limit stays (no [`Gate::slow_down`] / [`Gate::ok`]).
    pub(crate) fn fixed(n: usize, poll: Duration) -> Self {
        let st = GateState {
            limit: Some(n.max(1) as f64),
            ..GateState::default()
        };
        Self {
            st: Mutex::new(st),
            poll: Some(poll),
            ..Self::default()
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, GateState> {
        crate::lock(&self.st)
    }

    /// Waits for room; `None` once `stop` is set.
    pub(crate) fn enter(&self, stop: Option<&dyn Stop>) -> Option<Permit<'_>> {
        let poll = self.poll.unwrap_or(Duration::from_millis(50));
        let mut s = self.state();
        while s
            .limit
            .is_some_and(|l| s.active as f64 >= l.floor().max(1.0))
        {
            if stop.is_some_and(Stop::stopped) {
                return None;
            }
            s = crate::wait_timeout(&self.cv, s, poll);
        }
        s.active += 1;
        Some(Permit(self))
    }

    /// Throttled: half of what is in flight now (the caller's request included).
    pub(crate) fn slow_down(&self) {
        let mut s = self.state();
        if s.cut.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return;
        }
        let half = (s.active.max(1) as f64 / 2.0).max(1.0);
        s.limit = Some(s.limit.map_or(half, |l| l.min(half)));
        s.cut = Some(Instant::now());
    }

    /// A success: the limit grows back.
    pub(crate) fn ok(&self) {
        let mut s = self.state();
        if let Some(l) = s.limit {
            s.limit = Some(l + 1.0 / l).filter(|&l| l < OPEN);
            self.cv.notify_one();
        }
    }

    /// The limit now (`None` = open).
    #[cfg(test)]
    pub(crate) fn limit(&self) -> Option<f64> {
        self.state().limit
    }
}

pub struct Client {
    agent: ureq::Agent,
    cfg: Config,
    /// Bucket -> region learnt from `x-amz-bucket-region`.
    regions: Mutex<HashMap<String, String>>,
    /// Fixed tuning (tests); `None` = `s3.toml` via `cache`.
    tuning: Option<Tuning>,
    cache: settings::Cache,
    /// Requests in flight, lowered on throttling.
    gate: Gate,
    /// A plain single-part ETag is the object's MD5 here (AWS itself: documented; other
    /// S3-compatible servers differ, e.g. with their own encryption): downloads check it.
    pub(crate) md5_etags: bool,
}

impl Client {
    /// Which server and account this is (no secrets): `scheme profile endpoint`, the owner
    /// of a remembered upload ([`crate::fs`] resume).
    pub fn identity(&self) -> String {
        let at = self.cfg.endpoint.as_deref().unwrap_or("aws");
        format!("{} {} {at}", self.cfg.flavor.scheme(), self.cfg.profile)
    }

    pub fn new(cfg: Config, tuning: Option<Tuning>) -> Self {
        // timeouts: per request (`run`), from the settings of that moment
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            // parallel files x parallel ranges / parts: keep their connections (default 3)
            .max_idle_connections(512)
            .max_idle_connections_per_host(256)
            .build()
            .new_agent();
        let md5_etags = cfg.flavor == Flavor::S3
            && cfg.endpoint.as_deref().is_none_or(|e| {
                let host = e.split_once("://").map_or(e, |(_, h)| h);
                let host = host.split(['/', ':']).next().unwrap_or(host);
                host.ends_with(".amazonaws.com")
            });
        Self {
            md5_etags,
            agent,
            cfg,
            regions: Mutex::default(),
            tuning,
            cache: settings::Cache::default(),
            gate: Gate::default(),
        }
    }

    /// The settings for a request / transfer starting now (Options > Plugins edits apply to
    /// the next one; `s3.toml` is re-parsed only when its mtime / size changed).
    pub fn tuning(&self) -> Tuning {
        self.tuning
            .unwrap_or_else(|| self.cache.get(self.cfg.flavor))
    }

    fn regions(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        crate::lock(&self.regions)
    }

    fn region(&self, bucket: Option<&str>) -> String {
        bucket
            .and_then(|b| self.regions().get(b).cloned())
            .unwrap_or_else(|| self.cfg.region.clone())
    }

    /// A Google account's project (error text); `None` otherwise or when it has none.
    pub fn project(&self) -> Option<String> {
        match &self.cfg.auth {
            Auth::Google(g) => g.project().ok(),
            Auth::Keys(_) => None,
        }
    }

    pub fn flavor(&self) -> Flavor {
        self.cfg.flavor
    }

    /// (scheme, host, encoded path).
    #[cfg(test)]
    pub fn profile(&self) -> &str {
        &self.cfg.profile
    }

    fn target(&self, region: &str, bucket: Option<&str>, key: &str) -> (String, String, String) {
        let (scheme, base) = match &self.cfg.endpoint {
            Some(e) => {
                let (s, rest) = e.split_once("://").unwrap_or(("https", e));
                (
                    s.to_owned(),
                    rest.split('/').next().unwrap_or(rest).to_owned(),
                )
            }
            None => ("https".to_owned(), format!("s3.{region}.amazonaws.com")),
        };
        let key = pct_encode(key, true);
        match bucket {
            None => (scheme, base, "/".to_owned()),
            Some(b) if !self.cfg.path_style && dns_bucket(b) => {
                (scheme, format!("{b}.{base}"), format!("/{key}"))
            }
            Some(b) => (scheme, base, format!("/{b}/{key}")),
        }
    }

    /// One attempt. `bearer`: (access token, project id for a bucket list) of a Google
    /// account; else SigV4 with the keys.
    fn send_once(
        &self,
        r: &Req,
        region: &str,
        t: &Tuning,
        bearer: Option<(&str, Option<&str>)>,
    ) -> std::result::Result<Resp, ureq::Error> {
        let (scheme, host, path) = self.target(region, r.bucket, r.key);
        let query = sign::canonical_query(&r.query);
        let url = match query.is_empty() {
            true => format!("{scheme}://{host}{path}"),
            false => format!("{scheme}://{host}{path}?{query}"),
        };
        let keys = match (self.cfg.keys(), bearer) {
            (Some(k), _) => k,
            (None, Some(b)) => return self.send_bearer(r, url, t, b),
            (None, None) => return Err(ureq::Error::BadUri("no credentials".into())),
        };
        let payload_sha = sign::sha256_hex(r.body);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let amz_date = sign::amz_date(now);
        let mut signed: Vec<(String, String)> = vec![
            ("host".into(), host.clone()),
            ("x-amz-content-sha256".into(), payload_sha.clone()),
            ("x-amz-date".into(), amz_date.clone()),
        ];
        if let Some(t) = &keys.token {
            signed.push(("x-amz-security-token".into(), t.clone()));
        }
        let (amz, plain): (Vec<_>, Vec<_>) =
            r.headers.iter().partition(|(k, _)| k.starts_with("x-amz-"));
        signed.extend(amz.iter().map(|(k, v)| (k.to_string(), v.clone())));
        signed.sort();
        let auth = sign::authorization(
            keys,
            &Canonical {
                method: r.method,
                path: &path,
                query: &query,
                headers: &signed,
                payload_sha: &payload_sha,
                amz_date: &amz_date,
                region,
            },
        );
        let mut b = Request::builder().method(r.method).uri(url);
        let all = signed.iter().map(|(k, v)| (k.as_str(), v));
        for (k, v) in all.chain(plain.iter().map(|(k, v)| (k.as_ref(), v))) {
            b = b.header(k, v.as_str());
        }
        b = b.header("authorization", auth);
        self.send_built(r, b, t)
    }

    /// GCS with a Google account: `Authorization: Bearer`, no SigV4; `x-amz-*` request headers
    /// as their `x-goog-*` twins (the XML API's own names); a bucket list names the project.
    fn send_bearer(
        &self,
        r: &Req,
        url: String,
        t: &Tuning,
        (token, project): (&str, Option<&str>),
    ) -> std::result::Result<Resp, ureq::Error> {
        let mut b = Request::builder().method(r.method).uri(url);
        for (k, v) in &r.headers {
            b = match k.strip_prefix("x-amz-") {
                Some(rest) => b.header(format!("x-goog-{rest}"), v.as_str()),
                None => b.header(k.as_ref(), v.as_str()),
            };
        }
        if let Some(p) = project {
            b = b.header("x-goog-project-id", p);
        }
        let auth = zeroize::Zeroizing::new(format!("Bearer {token}"));
        let mut v = ureq::http::HeaderValue::from_str(&auth).map_err(ureq::http::Error::from)?;
        v.set_sensitive(true); // never in a Debug print
        b = b.header("authorization", v);
        self.send_built(r, b, t)
    }

    fn send_built(
        &self,
        r: &Req,
        b: ureq::http::request::Builder,
        t: &Tuning,
    ) -> std::result::Result<Resp, ureq::Error> {
        match (r.method, r.body.is_empty()) {
            ("GET" | "HEAD" | "DELETE", true) => self.run(b.body(())?, t),
            _ => self.run(b.body(r.body)?, t),
        }
    }

    fn run(
        &self,
        req: Request<impl ureq::AsSendBody>,
        t: &Tuning,
    ) -> std::result::Result<Resp, ureq::Error> {
        // Bodies too, but only a GET's: a copy or a Complete may work in silence after its 200.
        // An error's body has its limit in `error_text`.
        let stall = (req.method() == "GET").then(|| t.silence());
        let req = self
            .agent
            .configure_request(req)
            .timeout_per_read(stall)
            .timeout_connect(Some(t.connect))
            .timeout_recv_response(Some(t.response))
            .build();
        self.agent.run(req)
    }

    /// 2xx response or a mapped error. Retries 5xx / 429 / throttle and timeout codes /
    /// transport errors `request_retries` times (backoff about 1.2 s, 4.8 s, then 19.2 s each,
    /// half of it random, at least the server's `Retry-After`); follows one wrong-region answer
    /// (`x-amz-bucket-region`). A throttle answer also lowers the requests in flight ([`Gate`]).
    /// `Req::stop` cuts the waits short (CANCELLED), also the one for an error's body.
    pub fn send(&self, r: &Req) -> Result<Resp> {
        let t = self.tuning();
        let max = if r.retry { t.retries } else { 0 };
        let mut retries = 0u32;
        let mut redirected = false;
        let google = match &self.cfg.auth {
            Auth::Google(g) => Some(g),
            Auth::Keys(_) => None,
        };
        // ListBuckets with OAuth names the project (`x-goog-project-id`).
        let project = match (google, r.bucket) {
            (Some(g), None) => Some(g.project()?),
            _ => None,
        };
        // A refused token is renewed once per request.
        let mut renewed = false;
        let cancelled = || {
            Error::new(
                abi::CANCELLED,
                format!("{}: cancelled", r.what(self.cfg.flavor.scheme())),
            )
        };
        loop {
            if r.stopped() {
                return Err(cancelled());
            }
            // Before the gate: a gcloud run never holds a request slot.
            let token = google.map(|g| g.token()).transpose()?;
            let Some(permit) = self.gate.enter(r.stop) else {
                return Err(cancelled());
            };
            let bearer = token.as_ref().map(|tk| (tk.as_str(), project.as_deref()));
            let region = self.region(r.bucket);
            let mut wait = Duration::ZERO;
            match self.send_once(r, &region, &t, bearer) {
                Ok(resp) if resp.status().is_success() => {
                    self.gate.ok();
                    return Ok(resp);
                }
                Ok(resp) => {
                    let st = resp.status().as_u16();
                    if let (401, Some(g), Some(tk), false) = (st, google, &token, renewed) {
                        g.invalidate(tk);
                        renewed = true;
                        continue;
                    }
                    let other = resp
                        .headers()
                        .get("x-amz-bucket-region")
                        .and_then(|v| v.to_str().ok())
                        .filter(|reg| *reg != region);
                    if let (Some(b), Some(reg), false, 301 | 307 | 400) =
                        (r.bucket, other, redirected, st)
                    {
                        self.regions().insert(b.to_owned(), reg.to_owned());
                        redirected = true;
                        continue;
                    }
                    wait = retry_after(&resp);
                    let Some(text) = error_text(r, resp, t.silence()) else {
                        return Err(cancelled());
                    };
                    let (e, code) = self.http_error(r, st, &text);
                    if throttled(st, &code) {
                        self.gate.slow_down();
                    }
                    if !retryable(st, &code) || retries == max {
                        return Err(e);
                    }
                }
                Err(e)
                    if retries == max
                        || matches!(
                            e,
                            ureq::Error::BadUri(_)
                                | ureq::Error::Http(_)
                                | ureq::Error::HostNotFound
                        ) =>
                {
                    return Err(Error::new(
                        abi::IO,
                        format!("{}: {e}", r.what(self.cfg.flavor.scheme())),
                    ));
                }
                Err(_) => {}
            }
            drop(permit);
            retries += 1;
            if !pause(r, backoff(retries).max(wait)) {
                return Err(cancelled());
            }
        }
    }

    /// `send` + the body as text; a 200 carrying `<Error>` (CopyObject, UploadPartCopy,
    /// Complete) is an error, retried like an HTTP one when its code is (InternalError,
    /// SlowDown...): `request_retries` times, with the backoff, the gate and `Req::stop`.
    /// So is a GET whose answer broke off or stalled.
    pub fn send_text(&self, r: &Req) -> Result<String> {
        let max = if r.retry { self.tuning().retries } else { 0 };
        let mut retries = 0;
        loop {
            match self.send_text_once(r) {
                Err((_, code)) if retries < max && retryable_code(&code) => {
                    if throttled(0, &code) {
                        self.gate.slow_down();
                    }
                    retries += 1;
                    if !pause(r, backoff(retries)) {
                        let what = r.what(self.cfg.flavor.scheme());
                        return Err(Error::new(abi::CANCELLED, format!("{what}: cancelled")));
                    }
                }
                r => return r.map_err(|(e, _)| e),
            }
        }
    }

    /// One `send` + its text; a 200 `<Error>` gives its code too ("" for other errors).
    fn send_text_once(&self, r: &Req) -> std::result::Result<String, (Error, String)> {
        let mut resp = self.send(r).map_err(|e| (e, String::new()))?;
        let text = resp.body_mut().read_to_string().map_err(|e| {
            let msg = format!("{}: {e}", r.what(self.cfg.flavor.scheme()));
            let code = match r.method {
                "GET" => "RequestTimeout", // asked again; anything else may have been done
                _ => "",
            };
            (Error::new(abi::IO, msg), code.to_owned())
        })?;
        match crate::xml::error(&text) {
            Some((code, msg)) => {
                let what = r.what(self.cfg.flavor.scheme());
                let e = self.error(200, &code, format!("{what}: {code}: {msg}"));
                Err((e, code))
            }
            // Fail closed: a 200 whose body is not XML may be a CopyObject / Complete error
            // we could not read; never take it for success (the source would be deleted).
            None if !crate::xml::well_formed(&text) => {
                let what = r.what(self.cfg.flavor.scheme());
                let e = Error::new(abi::IO, format!("{what}: unreadable answer (HTTP 200)"));
                Err((e, String::new()))
            }
            None => Ok(text),
        }
    }

    /// Mapped S3 error; expired credentials get the profile's login hint.
    fn error(&self, http: u16, code: &str, msg: String) -> Error {
        let temp = self.cfg.keys().is_some_and(|k| k.token.is_some());
        let status = status_of(http, code, temp);
        let msg = match (status, &self.cfg.auth) {
            // A Google account the server refuses (401, after one renewal): sign in again.
            (_, Auth::Google(g)) if http == 401 || is_auth(status) => {
                let e = g.expired(&msg);
                return Error { http, ..e };
            }
            (abi::AUTH_EXPIRED, _) => {
                crate::config::expired_error(&self.cfg.profile, self.cfg.login.clone(), &msg).msg
            }
            _ => msg,
        };
        Error { status, msg, http }
    }

    /// The mapped error of an answer (status, body) + S3's error code ("" without one).
    fn http_error(&self, r: &Req, http: u16, body: &str) -> (Error, String) {
        let (code, msg) = crate::xml::error(body).unwrap_or_default();
        let mut detail = match code.is_empty() {
            true => format!("HTTP {http}"),
            false => format!("{code}: {msg} (HTTP {http})"),
        };
        if code == "RequestTimeTooSkewed" {
            detail.push_str(" - check the system clock");
        }
        let e = self.error(
            http,
            &code,
            format!("{}: {detail}", r.what(self.cfg.flavor.scheme())),
        );
        (e, code)
    }
}

/// Test HTTP server on 127.0.0.1: every request gets `reply(method, path)` (then the
/// connection closes). Returns `http://127.0.0.1:<port>`.
#[cfg(test)]
pub(crate) fn mock(reply: fn(&str, &str) -> (u16, String)) -> String {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut r = BufReader::new(&s);
            let mut first = String::new();
            let _ = r.read_line(&mut first);
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let _ = std::io::Read::read_exact(&mut r, &mut vec![0; len]);
            let mut parts = first.split(' ');
            let (m, p) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let (code, body) = reply(m, p);
            let body = if m == "HEAD" { String::new() } else { body };
            let _ = write!(
                &s,
                "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    url
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::Creds;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    #[test]
    fn http_errors_from_a_server() {
        let url = mock(|m, p| match (m, p) {
            ("GET", "/b/skew") => (
                403,
                "<Error><Code>RequestTimeTooSkewed</Code><Message>late</Message></Error>".into(),
            ),
            ("GET", "/b/ok") => (200, "<Ok>hi</Ok>".into()),
            ("GET", "/b/garbled") => (200, "hi".into()),
            _ => (404, String::new()),
        });
        let c = client(Some(&url), true);
        let e = c.send(&Req::new("GET", Some("b"), "skew")).unwrap_err();
        assert_eq!((e.status, e.http), (abi::AUTH, 403));
        assert!(e.msg.contains("RequestTimeTooSkewed: late") && e.msg.ends_with("system clock"));
        let e = c.send(&Req::new("HEAD", Some("b"), "gone")).unwrap_err();
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::NOT_FOUND, "s3: HEAD b/gone: HTTP 404")
        );
        assert_eq!(
            c.send_text(&Req::new("GET", Some("b"), "ok")).unwrap(),
            "<Ok>hi</Ok>"
        );
        // Fail closed: a 200 that is not XML is never taken for success.
        let e = c.send_text(&Req::new("GET", Some("b"), "garbled"));
        assert_eq!(e.unwrap_err().status, abi::IO);
    }

    fn client(endpoint: Option<&str>, path_style: bool) -> Client {
        client_with(endpoint, path_style, Tuning::default())
    }

    fn client_with(endpoint: Option<&str>, path_style: bool, t: Tuning) -> Client {
        let cfg = Config {
            flavor: crate::config::Flavor::S3,
            auth: Auth::Keys(Creds {
                access_key: "a".into(),
                secret_key: "s".into(),
                token: None,
            }),
            region: "eu-west-1".into(),
            endpoint: endpoint.map(str::to_owned),
            path_style,
            profile: "p".into(),
            login: Vec::new(),
        };
        Client::new(cfg, Some(t))
    }

    /// Server that counts requests and answers each with `code` (`None` = never answers).
    fn counting(code: Option<u16>) -> (String, Arc<AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let n = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&n);
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let seen = Arc::clone(&seen);
                std::thread::spawn(move || {
                    let mut r = BufReader::new(&s);
                    let mut line = String::new();
                    while r.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                        line.clear();
                    }
                    seen.fetch_add(1, SeqCst);
                    match code {
                        Some(c) => {
                            let _ = write!(&s, "HTTP/1.1 {c} X\r\nContent-Length: 0\r\n\r\n");
                        }
                        None => std::thread::sleep(Duration::from_secs(10)),
                    }
                });
            }
        });
        (url, n)
    }

    #[test]
    fn request_retries_setting() {
        for (retries, sent) in [(0, 1), (1, 2)] {
            let (url, n) = counting(Some(503));
            let t = Tuning {
                retries,
                ..Tuning::default()
            };
            let e = client_with(Some(&url), true, t)
                .send(&Req::new("GET", Some("b"), "k"))
                .unwrap_err();
            assert_eq!(e.http, 503, "{}", e.msg);
            assert_eq!(n.load(SeqCst), sent, "retries = {retries}");
        }
        // CreateMultipartUpload is never retried
        let (url, n) = counting(Some(503));
        let c = client_with(Some(&url), true, Tuning::default());
        c.send(&Req::new("POST", Some("b"), "k").no_retry())
            .unwrap_err();
        assert_eq!(n.load(SeqCst), 1);
    }

    /// 503 SlowDown + `Retry-After: 2`, then 200: the retry waits for the server's time (not the
    /// ~1 s backoff) and the gate now limits the requests in flight.
    #[test]
    fn slow_down_backs_off_and_lowers_the_limit() {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let n = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&n);
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(&s);
                let mut line = String::new();
                while r.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                    line.clear();
                }
                let _ = match seen.fetch_add(1, SeqCst) {
                    0 => {
                        let b = "<Error><Code>SlowDown</Code><Message>m</Message></Error>";
                        write!(
                            &s,
                            "HTTP/1.1 503 X\r\nRetry-After: 2\r\nContent-Length: {}\r\n\
                             Connection: close\r\n\r\n{b}",
                            b.len()
                        )
                    }
                    _ => write!(
                        &s,
                        "HTTP/1.1 200 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                };
            }
        });
        let c = client(Some(&url), true);
        let at = Instant::now();
        c.send(&Req::new("GET", Some("b"), "k")).unwrap();
        assert!(at.elapsed() >= Duration::from_secs(2), "{:?}", at.elapsed());
        assert_eq!(n.load(SeqCst), 2);
        assert_eq!(c.gate.limit(), Some(2.0), "cut to 1, +1 after the success");
    }

    #[test]
    fn gate_halves_on_throttle_and_grows_back() {
        let g = Gate::default();
        let held: Vec<_> = (0..8).map(|_| g.enter(None).unwrap()).collect();
        g.slow_down();
        assert_eq!(g.limit(), Some(4.0));
        g.slow_down();
        assert_eq!(g.limit(), Some(4.0), "one cut a second");
        let stop = AtomicBool::new(true);
        assert!(g.enter(Some(&stop)).is_none(), "8 in flight, limit 4");
        drop(held);
        let _one = g.enter(Some(&stop)).unwrap();
        for _ in 0..40_000 {
            g.ok();
        }
        assert_eq!(g.limit(), None, "open again");
    }

    #[test]
    fn retry_rules() {
        assert!(retryable(500, "") && retryable(503, "SlowDown") && retryable(429, ""));
        assert!(retryable(400, "RequestTimeout") && !retryable(400, "InvalidArgument"));
        assert!(!retryable(403, "AccessDenied") && !retryable(404, ""));
        assert!(throttled(503, "") && throttled(400, "SlowDown") && !throttled(500, ""));
        assert!(retryable_code("InternalError") && retryable_code("SlowDown"));
        assert!(!retryable_code("AccessDenied") && !retryable_code(""));
        for n in 1..6 {
            let base = 300u64 << (2 * n.min(3));
            let d = backoff(n).as_millis() as u64;
            assert!((base / 2..=base).contains(&d), "{n}: {d}");
        }
    }

    #[test]
    fn response_timeout_setting() {
        let (url, _) = counting(None);
        let t = Tuning {
            response: Duration::from_millis(300),
            retries: 0,
            ..Tuning::default()
        };
        let at = std::time::Instant::now();
        let e = client_with(Some(&url), true, t)
            .send(&Req::new("GET", Some("b"), "k"))
            .unwrap_err();
        assert!(at.elapsed() < Duration::from_secs(5), "{:?}", at.elapsed());
        assert!(e.msg.to_ascii_lowercase().contains("timeout"), "{}", e.msg);
    }

    /// Server that answers 200 and `<Ok/>`, pausing `pauses[n]` ms inside answer `n`'s body
    /// (none once they are used up). Its URL, the requests so far.
    fn pausing(pauses: &'static [u64]) -> (String, Arc<AtomicUsize>) {
        halves(200, pauses, b"/>")
    }

    /// [`pausing`] with status `code` and `rest` after the pause (shorter = the body breaks off
    /// there).
    fn halves(
        code: u16,
        pauses: &'static [u64],
        rest: &'static [u8],
    ) -> (String, Arc<AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let n = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&n);
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let n = seen.fetch_add(1, SeqCst);
                std::thread::spawn(move || {
                    let head = BufReader::new(&s).lines().map_while(std::io::Result::ok);
                    head.take_while(|l| !l.is_empty()).for_each(drop);
                    let _ = write!(
                        s,
                        "HTTP/1.1 {code} X\r\nContent-Length: 5\r\nConnection: close\r\n\r\n<Ok"
                    );
                    std::thread::sleep(Duration::from_millis(*pauses.get(n).unwrap_or(&0)));
                    let _ = s.write_all(rest);
                });
            }
        });
        (url, n)
    }

    #[test]
    fn a_change_is_sent_once_when_its_answer_breaks_off() {
        for method in ["POST", "PUT"] {
            let (url, n) = halves(200, &[], b"");
            let e = client(Some(&url), true).send_text(&Req::new(method, Some("b"), "k"));
            assert_eq!(e.unwrap_err().status, abi::IO);
            assert_eq!(n.load(SeqCst), 1, "{method}");
        }
    }

    #[test]
    fn a_stalled_answer_is_asked_again_only_for_a_get() {
        let limits = |stall, response| Tuning {
            stall: Duration::from_secs(stall),
            response: Duration::from_secs(response),
            ..Tuning::default()
        };
        // a listing: asked again
        let (url, n) = pausing(&[30_000]);
        let c = client_with(Some(&url), true, limits(4, 4));
        assert_eq!(
            c.send_text(&Req::new("GET", Some("b"), "k")).unwrap(),
            "<Ok/>"
        );
        assert_eq!(n.load(SeqCst), 2);
        // a Complete / a copy works in silence for longer than that: waited for, sent once
        for method in ["POST", "PUT"] {
            let (url, n) = pausing(&[6000]);
            let c = client_with(Some(&url), true, limits(4, 4));
            assert_eq!(
                c.send_text(&Req::new(method, Some("b"), "k")).unwrap(),
                "<Ok/>"
            );
            assert_eq!(n.load(SeqCst), 1, "{method}");
        }
        // a longer response_timeout_s holds for the body too
        let (url, n) = pausing(&[3000]);
        let c = client_with(Some(&url), true, limits(1, 60));
        c.send_text(&Req::new("GET", Some("b"), "k")).unwrap();
        assert_eq!(n.load(SeqCst), 1);
    }

    /// The server holds the body back for a minute; both tests need seconds.
    #[test]
    fn an_error_answer_silent_in_its_body_counts_by_its_status() {
        let t = Tuning {
            stall: Duration::from_secs(1),
            response: Duration::from_secs(5),
            retries: 1,
            ..Tuning::default()
        };
        std::thread::scope(|s| {
            for (method, code, sent) in [("PUT", 403, 1), ("POST", 404, 1), ("DELETE", 503, 2)] {
                s.spawn(move || {
                    let (url, n) = halves(code, &[60_000; 2], b"/>");
                    let at = Instant::now();
                    let e = client_with(Some(&url), true, t)
                        .send(&Req::new(method, Some("b"), "k"))
                        .unwrap_err();
                    assert!(at.elapsed() < Duration::from_secs(50), "{method}");
                    assert_eq!(e.msg, format!("s3: {method} b/k: HTTP {code}"));
                    assert_eq!((e.http, n.load(SeqCst)), (code, sent), "{method}");
                });
            }
        });
    }

    #[test]
    fn a_cancel_ends_the_wait_for_an_error_body() {
        for method in ["PUT", "GET"] {
            let (url, n) = halves(403, &[60_000], b"/>");
            let asked = || n.load(SeqCst) > 0; // the limit is at its 120 s
            let r = Req::new(method, Some("b"), "k").stop(&asked);
            let e = client(Some(&url), true).send(&r).unwrap_err();
            assert_eq!(e.status, abi::CANCELLED, "{method}: {}", e.msg);
        }
    }

    #[test]
    fn url_styles() {
        let t = |c: &Client, b, k| c.target("eu-west-1", b, k);
        let aws = client(None, false);
        assert_eq!(
            t(&aws, Some("bkt"), "a b/c"),
            (
                "https".into(),
                "bkt.s3.eu-west-1.amazonaws.com".into(),
                "/a%20b/c".into()
            )
        );
        assert_eq!(
            t(&aws, Some("my.bkt"), "k"),
            (
                "https".into(),
                "s3.eu-west-1.amazonaws.com".into(),
                "/my.bkt/k".into()
            )
        );
        assert_eq!(t(&aws, None, "").2, "/");
        let minio = client(Some("http://localhost:9000"), true);
        assert_eq!(
            t(&minio, Some("bkt"), ""),
            ("http".into(), "localhost:9000".into(), "/bkt/".into())
        );
    }

    #[test]
    fn error_status_mapping() {
        let st = |h, c| status_of(h, c, false);
        assert_eq!(st(404, ""), abi::NOT_FOUND);
        assert_eq!(st(200, "NoSuchKey"), abi::NOT_FOUND);
        assert_eq!(st(403, "SignatureDoesNotMatch"), abi::AUTH);
        assert_eq!(st(403, "AccessDenied"), abi::DENIED);
        assert_eq!(st(403, "RequestTimeTooSkewed"), abi::AUTH);
        assert_eq!(st(409, "BucketNotEmpty"), abi::NOT_EMPTY);
        assert_eq!(st(503, "SlowDown"), abi::IO);
    }

    #[test]
    fn expired_token_classification() {
        for code in [
            "ExpiredToken",
            "ExpiredTokenException",
            "TokenRefreshRequired",
        ] {
            assert_eq!(status_of(400, code, false), abi::AUTH_EXPIRED, "{code}");
        }
        for code in ["InvalidClientTokenId", "InvalidToken", "InvalidAccessKeyId"] {
            assert_eq!(status_of(403, code, true), abi::AUTH_EXPIRED, "temp {code}");
            assert_eq!(status_of(403, code, false), abi::AUTH, "long-term {code}");
        }
        // The error text carries the profile and its login argv.
        let mut c = client(None, false);
        let Auth::Keys(k) = &mut c.cfg.auth else {
            unreachable!()
        };
        k.token = Some("t".into());
        c.cfg.login = vec!["aws".into(), "login".into()];
        let e = c.error(403, "InvalidToken", "s3: GET b/k: InvalidToken: x".into());
        assert_eq!(e.status, abi::AUTH_EXPIRED);
        let x = abi::auth::Expired::parse(&e.msg);
        assert!(
            x.msg.contains("profile p") && x.msg.contains("InvalidToken"),
            "{}",
            x.msg
        );
        assert_eq!(x.login, ["aws", "login"]);
        let e = c.error(403, "AccessDenied", "denied".into());
        assert_eq!(
            (e.status, e.msg.as_str(), e.http),
            (abi::DENIED, "denied", 403)
        );
    }
    /// Server recording each request's first line + lowercase header lines; the n-th request
    /// (0-based) gets status `codes(n)` and an empty `<Ok/>` body.
    fn recording(codes: fn(usize) -> u16) -> (String, Arc<Mutex<Vec<String>>>) {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(&s);
                let (mut all, mut line) = (String::new(), String::new());
                while r.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                    all += &line.to_ascii_lowercase();
                    line.clear();
                }
                let n = {
                    let mut v = log.lock().unwrap();
                    v.push(all);
                    v.len() - 1
                };
                let body = "<Ok/>";
                let _ = write!(
                    &s,
                    "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    codes(n),
                    body.len()
                );
            }
        });
        (url, seen)
    }

    /// A Google-account (`auth = gcloud`) client of `url`; gcloud calls counted.
    fn google_client(url: &str) -> (Client, Arc<AtomicUsize>) {
        let n = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&n);
        let gcloud = move |a: &[&str]| match a {
            ["auth", "print-access-token"] => Ok(format!("ya29.T{}\n", calls.fetch_add(1, SeqCst))),
            _ => Ok("proj-1\n".into()),
        };
        let g = crate::google::Google::fake(gcloud, None, "http://unused");
        let cfg = Config {
            flavor: Flavor::Gcs,
            auth: Auth::Google(g),
            region: "auto".into(),
            endpoint: Some(url.to_owned()),
            path_style: true,
            profile: "g".into(),
            login: Vec::new(),
        };
        let t = Tuning {
            retries: 0,
            ..Tuning::default()
        };
        (Client::new(cfg, Some(t)), n)
    }

    #[test]
    fn google_account_sends_bearer_not_sigv4() {
        let (url, seen) = recording(|_| 200);
        let (c, n) = google_client(&url);
        c.send(&Req::new("GET", None, "")).unwrap();
        let copy = Req::new("PUT", Some("b"), "k").h("x-amz-copy-source", "/b/src");
        c.send(&copy).unwrap();
        let v = seen.lock().unwrap();
        assert!(v[0].starts_with("get / http/1.1"), "{}", v[0]);
        assert!(v[0].contains("x-goog-project-id: proj-1\r\n"), "{}", v[0]);
        for h in &*v {
            assert!(h.contains("authorization: bearer ya29.t0\r\n"), "{h}");
            assert!(!h.contains("x-amz-") && !h.contains("aws4-hmac"), "{h}");
        }
        assert!(v[1].contains("x-goog-copy-source: /b/src\r\n"), "{}", v[1]);
        assert!(
            !v[1].contains("x-goog-project-id"),
            "only on the bucket list"
        );
        assert_eq!(n.load(SeqCst), 1, "the token is cached across requests");
    }

    #[test]
    fn google_401_renews_the_token_once() {
        // First answer 401, then 200: one renewal, one retry.
        let (url, seen) = recording(|n| if n == 0 { 401 } else { 200 });
        let (c, n) = google_client(&url);
        c.send(&Req::new("GET", Some("b"), "k")).unwrap();
        let v = seen.lock().unwrap().clone();
        assert_eq!(v.len(), 2);
        assert!(v[0].contains("bearer ya29.t0") && v[1].contains("bearer ya29.t1"));
        assert_eq!(n.load(SeqCst), 2);
        // Always 401: renewed once, then a sign-in error without the token.
        let (url, seen) = recording(|_| 401);
        let (c, n) = google_client(&url);
        let e = c.send(&Req::new("GET", Some("b"), "k")).unwrap_err();
        assert_eq!((e.status, e.http), (abi::AUTH_EXPIRED, 401));
        assert_eq!((seen.lock().unwrap().len(), n.load(SeqCst)), (2, 2));
        assert!(e.msg.contains("gcloud auth login"), "{}", e.msg);
        assert!(!e.msg.to_ascii_lowercase().contains("ya29"), "{}", e.msg);
        // 403 stays "access denied".
        let (url, _) = recording(|_| 403);
        let e = google_client(&url).0.send(&Req::new("GET", Some("b"), "k"));
        assert_eq!(e.unwrap_err().status, abi::DENIED);
    }

    #[test]
    fn error_text_names_the_mount_scheme() {
        let r = Req::new("GET", Some("b"), "k");
        assert_eq!(
            (r.what("gs"), r.what("s3")),
            ("gs: GET b/k".into(), "s3: GET b/k".into())
        );
        assert_eq!(
            Req::new("GET", None, "").what("gs"),
            "gs: GET (bucket list)"
        );
    }
}

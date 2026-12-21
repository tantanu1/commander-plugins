//! Signed S3 HTTP requests (ureq, blocking): URL style, region redirects, retries, error mapping.
use crate::config::{Config, Flavor};
use crate::settings::{self, Tuning};
use crate::sign::{self, Canonical};
use commander_plugin_abi::{self as abi, Status};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};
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
    pub stop: Option<&'a AtomicBool>,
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

    pub fn stop(mut self, flag: &'a AtomicBool) -> Self {
        self.stop = Some(flag);
        self
    }

    fn stopped(&self) -> bool {
        self.stop.is_some_and(|f| f.load(Relaxed))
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

pub struct Client {
    agent: ureq::Agent,
    cfg: Config,
    /// Bucket -> region learnt from `x-amz-bucket-region`.
    regions: Mutex<HashMap<String, String>>,
    /// Fixed tuning (tests); `None` = `s3.toml` via `cache`.
    tuning: Option<Tuning>,
    cache: settings::Cache,
}

impl Client {
    pub fn new(cfg: Config, tuning: Option<Tuning>) -> Self {
        // timeouts: per request (`run`), from the settings of that moment
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            // parallel files x parallel ranges / parts: keep their connections (default 3)
            .max_idle_connections(256)
            .max_idle_connections_per_host(128)
            .build()
            .new_agent();
        Self {
            agent,
            cfg,
            regions: Mutex::default(),
            tuning,
            cache: settings::Cache::default(),
        }
    }

    /// The settings for a request / transfer starting now (Options > Plugins edits apply to
    /// the next one; `s3.toml` is re-parsed only when its mtime / size changed).
    pub fn tuning(&self) -> Tuning {
        self.tuning
            .unwrap_or_else(|| self.cache.get(self.cfg.flavor))
    }

    fn regions(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.regions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn region(&self, bucket: Option<&str>) -> String {
        bucket
            .and_then(|b| self.regions().get(b).cloned())
            .unwrap_or_else(|| self.cfg.region.clone())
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
        let key = sign::uri_encode(key, false);
        match bucket {
            None => (scheme, base, "/".to_owned()),
            Some(b) if !self.cfg.path_style && dns_bucket(b) => {
                (scheme, format!("{b}.{base}"), format!("/{key}"))
            }
            Some(b) => (scheme, base, format!("/{b}/{key}")),
        }
    }

    fn send_once(
        &self,
        r: &Req,
        region: &str,
        t: &Tuning,
    ) -> std::result::Result<Resp, ureq::Error> {
        let (scheme, host, path) = self.target(region, r.bucket, r.key);
        let query = sign::canonical_query(&r.query);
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
        if let Some(t) = &self.cfg.creds.token {
            signed.push(("x-amz-security-token".into(), t.clone()));
        }
        let (amz, plain): (Vec<_>, Vec<_>) =
            r.headers.iter().partition(|(k, _)| k.starts_with("x-amz-"));
        signed.extend(amz.iter().map(|(k, v)| (k.to_string(), v.clone())));
        signed.sort();
        let auth = sign::authorization(
            &self.cfg.creds,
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
        let url = match query.is_empty() {
            true => format!("{scheme}://{host}{path}"),
            false => format!("{scheme}://{host}{path}?{query}"),
        };
        let mut b = Request::builder().method(r.method).uri(url);
        let all = signed.iter().map(|(k, v)| (k.as_str(), v));
        for (k, v) in all.chain(plain.iter().map(|(k, v)| (k.as_ref(), v))) {
            b = b.header(k, v.as_str());
        }
        b = b.header("authorization", auth);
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
        let req = self
            .agent
            .configure_request(req)
            .timeout_connect(Some(t.connect))
            .timeout_recv_response(Some(t.response))
            .build();
        self.agent.run(req)
    }

    /// 2xx response or a mapped error. Retries 5xx / transport errors `request_retries`
    /// times (backoff 1.2 s, 4.8 s, then 19.2 s each); follows one wrong-region answer
    /// (`x-amz-bucket-region`). `Req::stop` cuts the retries short (CANCELLED).
    pub fn send(&self, r: &Req) -> Result<Resp> {
        let t = self.tuning();
        let max = if r.retry { t.retries } else { 0 };
        let mut retries = 0u32;
        let mut redirected = false;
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
            let region = self.region(r.bucket);
            match self.send_once(r, &region, &t) {
                Ok(resp) if resp.status().is_success() => return Ok(resp),
                Ok(resp) => {
                    let st = resp.status().as_u16();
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
                    if st < 500 || retries == max {
                        return Err(self.http_error(r, resp));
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
            retries += 1;
            let wake = Instant::now() + Duration::from_millis(300 << (2 * retries.min(3)));
            while let Some(left) = wake.checked_duration_since(Instant::now()) {
                if r.stopped() {
                    return Err(cancelled());
                }
                std::thread::sleep(left.min(Duration::from_millis(50)));
            }
        }
    }

    /// `send` + the body as text; a 200 carrying `<Error>` (CopyObject/Complete) is an error.
    pub fn send_text(&self, r: &Req) -> Result<String> {
        let mut resp = self.send(r)?;
        let text = resp.body_mut().read_to_string().map_err(|e| {
            Error::new(
                abi::IO,
                format!("{}: {e}", r.what(self.cfg.flavor.scheme())),
            )
        })?;
        match crate::xml::error(&text) {
            Some((code, msg)) => Err(self.error(
                200,
                &code,
                format!("{}: {code}: {msg}", r.what(self.cfg.flavor.scheme())),
            )),
            // Fail closed: a 200 whose body is not XML may be a CopyObject / Complete error
            // we could not read; never take it for success (the source would be deleted).
            None if !crate::xml::well_formed(&text) => Err(Error::new(
                abi::IO,
                format!(
                    "{}: unreadable answer (HTTP 200)",
                    r.what(self.cfg.flavor.scheme())
                ),
            )),
            None => Ok(text),
        }
    }

    /// Mapped S3 error; expired credentials get the profile's login hint.
    fn error(&self, http: u16, code: &str, msg: String) -> Error {
        let status = status_of(http, code, self.cfg.creds.token.is_some());
        let msg = match status {
            abi::AUTH_EXPIRED => {
                crate::config::expired_error(&self.cfg.profile, self.cfg.login.clone(), &msg).msg
            }
            _ => msg,
        };
        Error { status, msg, http }
    }

    fn http_error(&self, r: &Req, mut resp: Resp) -> Error {
        let http = resp.status().as_u16();
        let body = match r.method {
            "HEAD" => String::new(),
            _ => resp.body_mut().read_to_string().unwrap_or_default(),
        };
        let (code, msg) = crate::xml::error(&body).unwrap_or_default();
        let mut detail = match code.is_empty() {
            true => format!("HTTP {http}"),
            false => format!("{code}: {msg} (HTTP {http})"),
        };
        if code == "RequestTimeTooSkewed" {
            detail.push_str(" - check the system clock");
        }
        self.error(
            http,
            &code,
            format!("{}: {detail}", r.what(self.cfg.flavor.scheme())),
        )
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
            creds: Creds {
                access_key: "a".into(),
                secret_key: "s".into(),
                token: None,
            },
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
        c.cfg.creds.token = Some("t".into());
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

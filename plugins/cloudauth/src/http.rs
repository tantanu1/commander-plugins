//! The HTTP layer behind a trait, so API / sign-in logic runs against a fake in tests.
pub use commander_plugin_abi::url::{form, pct_encode as enc};
use std::io::{self, Read};
use std::time::Duration;

pub struct Req<'a> {
    pub method: &'static str,
    pub url: &'a str,
    pub headers: Vec<(&'static str, String)>,
    pub body: &'a [u8],
}

pub struct Resp {
    pub status: u16,
    /// `Retry-After` seconds (429 / 503).
    pub retry_after: Option<u64>,
    /// `Location` (a resumable upload's session URL; the 302 of a `/content` download).
    pub location: Option<String>,
    /// Last byte of `Range: bytes=0-<n>` (a resumable upload's 308: what Drive has; Graph never
    /// sends it).
    pub range_end: Option<u64>,
    pub body: Box<dyn Read + Send>,
}

impl Resp {
    pub fn text(self) -> String {
        let mut s = String::new();
        // ponytail: an error / JSON body is small; capped so a wrong body can't eat memory
        let _ = self.body.take(16 << 20).read_to_string(&mut s);
        s
    }
}

pub trait Transport: Send + Sync {
    /// Any HTTP status is `Ok`; `Err` = network / TLS / timeout.
    fn send(&self, r: &Req) -> io::Result<Resp>;
}

/// A closure is a transport (the plugins' tests; not `cfg(test)`: they are other crates).
impl<F: Fn(&Req) -> io::Result<Resp> + Send + Sync> Transport for F {
    fn send(&self, r: &Req) -> io::Result<Resp> {
        self(r)
    }
}

/// The real one: ureq, rustls, no redirects followed (a 308 is an upload answer, not a redirect;
/// a download's 302 must drop the token).
pub struct Ureq(pub ureq::Agent);

/// Idle connections kept (ureq's default: 3 per host): a copy job runs up to 64 files at once
/// (plugin.toml `parallel_files`); with fewer kept, each later file would pay a new TLS handshake.
pub const IDLE: usize = 64;

impl Default for Ureq {
    fn default() -> Self {
        Self(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .max_idle_connections(IDLE)
                .max_idle_connections_per_host(IDLE)
                .timeout_connect(Some(Duration::from_secs(15)))
                .timeout_recv_response(Some(Duration::from_secs(120)))
                .build()
                .new_agent(),
        )
    }
}

impl Transport for Ureq {
    fn send(&self, r: &Req) -> io::Result<Resp> {
        let mut b = ureq::http::Request::builder().method(r.method).uri(r.url);
        for (k, v) in &r.headers {
            b = b.header(*k, v);
        }
        let res = match (r.method, r.body.is_empty()) {
            ("GET" | "DELETE", true) => self.0.run(b.body(()).map_err(io::Error::other)?),
            _ => self.0.run(b.body(r.body).map_err(io::Error::other)?),
        };
        let resp = res.map_err(|e| match e {
            ureq::Error::Io(e) => e,
            e => io::Error::other(e),
        })?;
        let header = |k: &str| {
            resp.headers()
                .get(k)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        Ok(Resp {
            status: resp.status().as_u16(),
            retry_after: header("retry-after").and_then(|v| v.trim().parse().ok()),
            location: header("location"),
            range_end: header("range").and_then(|v| range_end(&v)),
            body: Box::new(resp.into_body().into_reader()),
        })
    }
}

/// `bytes=0-<n>` -> n.
fn range_end(v: &str) -> Option<u64> {
    v.trim()
        .strip_prefix("bytes=")?
        .split_once('-')?
        .1
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_ends() {
        assert_eq!(range_end("bytes=0-1023"), Some(1023));
        assert_eq!(range_end("0-1"), None);
    }
}

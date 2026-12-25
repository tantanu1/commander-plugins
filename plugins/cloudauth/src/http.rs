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
    /// `Content-Range` (a 206: which bytes these are; a 416: the size).
    pub content_range: Option<String>,
    pub body: Box<dyn Read + Send>,
}

impl Resp {
    /// The JSON body; one that breaks off is an error.
    pub fn json(self) -> io::Result<serde_json::Value> {
        let mut b = Vec::new();
        self.body.take(16 << 20).read_to_end(&mut b)?;
        Ok(serde_json::from_slice(&b)?)
    }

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

/// A server that sends nothing for this long is gone. Restarts with every read, so slow but
/// moving bodies go on; it also covers the wait for an answer: not shorter, the last chunk of
/// a big upload takes a while to be answered.
const STALL: Duration = Duration::from_secs(120);

impl Default for Ureq {
    fn default() -> Self {
        Self::new(STALL)
    }
}

impl Ureq {
    fn new(stall: Duration) -> Self {
        Self(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .max_idle_connections(IDLE)
                .max_idle_connections_per_host(IDLE)
                .timeout_connect(Some(Duration::from_secs(15)))
                .timeout_recv_response(Some(STALL))
                .timeout_per_read(Some(stall))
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
            // its text is the whole URL, which may be a secret
            ureq::Error::BadUri(_) => io::Error::other("bad URL"),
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
            content_range: header("content-range"),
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
    use crate::TEST;
    use crate::download::{Download, Opened, Source};
    use crate::request::Sender;
    use commander_plugin_abi::{self as abi, glue::Result};
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    /// Requests a [`serve`] got: request line, `range` header.
    type Seen = Arc<Mutex<Vec<(String, String)>>>;

    /// A local server; `answer` writes the answer to request number `n` with that `range`.
    /// Returning `true` stalls: the connection stays open and silent until the client leaves.
    /// A client still there after 30 s has no limit: noted as one more request, so that the
    /// test fails (and doesn't hang).
    fn serve(answer: fn(usize, &str, &mut TcpStream) -> bool) -> (String, Seen) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/f", l.local_addr().unwrap());
        let seen = Seen::default();
        let log = seen.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let (mut s, log) = (s.unwrap(), log.clone());
                std::thread::spawn(move || {
                    let mut r = BufReader::new(s.try_clone().unwrap());
                    let mut lines = r.by_ref().lines().map_while(io::Result::ok);
                    let Some(first) = lines.next() else { return };
                    let head: Vec<String> = lines.take_while(|l| !l.is_empty()).collect();
                    let get = |k: &str| {
                        let v = head.iter().find_map(|h| h.strip_prefix(k));
                        v.unwrap_or_default().trim().to_owned()
                    };
                    let len = get("content-length:").parse().unwrap_or(0);
                    r.read_exact(&mut vec![0; len]).unwrap();
                    let range = get("range:");
                    let n = {
                        let mut log = log.lock().unwrap();
                        log.push((first, range.clone()));
                        log.len() - 1
                    };
                    if answer(n, &range, &mut s) {
                        // on the handle that reads: Windows keeps the timeout per handle
                        let limit = Some(Duration::from_secs(30));
                        r.get_ref().set_read_timeout(limit).unwrap();
                        let left = r.read(&mut [0]);
                        let waits = [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut];
                        if left.is_err_and(|e| waits.contains(&e.kind())) {
                            log.lock().unwrap().push(("no limit".into(), String::new()));
                        }
                    }
                });
            }
        });
        (url, seen)
    }

    fn sender<'a>(http: &'a Ureq, resend: bool) -> Sender<'a> {
        Sender {
            provider: &TEST,
            http,
            sleep: |_| {},
            token: None,
            resend,
            cancelled: &|| false,
        }
    }

    /// Long enough for a busy machine to get its threads scheduled in time.
    const LIMIT: Duration = Duration::from_secs(4);

    #[test]
    fn a_stalled_download_goes_on_where_it_stopped() {
        struct Web(Ureq, String);
        impl Source for Web {
            fn open(&mut self, pos: u64, _: &dyn Fn() -> bool) -> Result<Opened> {
                let range = (pos > 0).then(|| ("range", format!("bytes={pos}-")));
                let resp = sender(&self.0, true).send(&Req {
                    method: "GET",
                    url: &self.1,
                    headers: range.into_iter().collect(),
                    body: &[],
                })?;
                Ok(Opened {
                    resp,
                    size: None,
                    version: Some("1".into()),
                })
            }
            fn version(&mut self, _: &dyn Fn() -> bool) -> Result<Option<String>> {
                Ok(Some("1".into()))
            }
        }
        let (url, seen) = serve(|_, range, s| {
            let answer = match range {
                "" => "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nab",
                _ => {
                    "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes 2-3/4\r\n\
                     content-length: 2\r\nconnection: close\r\n\r\ncd"
                }
            };
            s.write_all(answer.as_bytes()).unwrap();
            range.is_empty()
        });
        let web = Box::new(Web(Ureq::new(LIMIT), url));
        let mut got = String::new();
        let mut d = Download::new(&TEST, |_| {}, None, 0, web).unwrap();
        d.read_to_string(&mut got).unwrap();
        assert_eq!(got, "abcd");
        let ranges: Vec<_> = seen.lock().unwrap().iter().map(|r| r.1.clone()).collect();
        assert_eq!(ranges, ["", "bytes=2-"]);
    }

    #[test]
    fn a_slow_answer_to_an_upload_is_waited_for() {
        let (url, seen) = serve(|_, _, s| {
            // slower than one read may take in all (4.8 s), never silent for that long (0.6 s)
            for part in b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n".chunks(6) {
                std::thread::sleep(LIMIT * 3 / 20);
                s.write_all(part).unwrap();
            }
            true
        });
        let http = Ureq::new(LIMIT);
        let r = sender(&http, false).send(&Req {
            method: "PUT",
            url: &url,
            headers: Vec::new(),
            body: &[7; 100_000],
        });
        assert_eq!(r.unwrap().status, 201);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_stall_sends_nothing_twice_that_must_not_be() {
        let req = |method, url| Req {
            method,
            url,
            headers: Vec::new(),
            body: b"x",
        };
        let http = Ureq::new(LIMIT);
        // no answer to a request its caller won't have resent (an upload chunk)
        let (url, seen) = serve(|_, _, _| true);
        let e = sender(&http, false).send(&req("PUT", &url)).err().unwrap();
        assert_eq!(e.status, abi::IO);
        assert_eq!(seen.lock().unwrap().len(), 1);
        // the answer to a change stalls after its status: the change is made
        let (url, seen) = serve(|_, _, s| {
            let half = "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n{";
            s.write_all(half.as_bytes()).unwrap();
            true
        });
        let v = sender(&http, true).json(&req("POST", &url)).unwrap();
        assert!(v.is_null());
        assert_eq!(seen.lock().unwrap().len(), 1);
        // the same answer to a question: asked again
        let (url, seen) = serve(|n, _, s| {
            let answer = ["{", "{\"a\": 12}"][n.min(1)];
            let head = "HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\n";
            s.write_all(format!("{head}{answer}").as_bytes()).unwrap();
            true
        });
        let v = sender(&http, true).json(&Req {
            body: &[],
            ..req("GET", &url)
        });
        assert_eq!(v.unwrap()["a"], 12);
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn range_ends() {
        assert_eq!(range_end("bytes=0-1023"), Some(1023));
        assert_eq!(range_end("0-1"), None);
    }

    #[test]
    fn a_bad_url_stays_out_of_the_error() {
        let url = "/x?tempauth=SECRET";
        let req = Req {
            method: "GET",
            url,
            headers: Vec::new(),
            body: &[],
        };
        let e = Ureq::default().send(&req).err().unwrap().to_string();
        assert!(!e.contains("SECRET"), "{e}");
    }
}

//! One API request with retries, and the token refresh after a 401.
use crate::Provider;
use crate::cache::wait;
use crate::http::{Req, Resp, Transport};
use commander_plugin_abi::{self as abi, glue::Result};
use serde_json::Value;
use std::io;
use std::time::Duration;

/// Attempts per request on 429 / rate limits / 5xx / network errors.
pub const TRIES: u32 = 5;

/// Access token source; its argument = the token a 401 just refused.
pub type Token<'a> = &'a dyn Fn(Option<&str>) -> Result<String>;

/// How a request is sent.
pub struct Sender<'a> {
    pub provider: &'static Provider,
    pub http: &'a dyn Transport,
    pub sleep: fn(Duration),
    /// `None`: no token, the URL is pre-authorized. It is a secret then: never in error text.
    pub token: Option<Token<'a>>,
    /// `false`: a 5xx / network error is returned at once (IO), for a caller that must ask the
    /// server what arrived before sending again.
    pub resend: bool,
    pub cancelled: &'a dyn Fn() -> bool,
}

impl Sender<'_> {
    /// 429 / [`Provider::limited`] / 5xx / network errors wait `Retry-After` (else 1, 2, 4,
    /// 8 s) and go again; a 401 refreshes the token once. 2xx / 3xx, and the 416 of a ranged
    /// request = `Ok`, anything else a mapped error (URL query strings never in it).
    pub fn send(&self, req: &Req) -> Result<Resp> {
        self.run(req, Ok)
    }

    /// [`Self::send`] for a JSON answer. A GET's that breaks off or is no JSON is asked again
    /// like a network error. Anything else has done its work by then and must not go twice: its
    /// answer is Null (a DELETE's is empty anyway).
    pub fn json(&self, req: &Req) -> Result<Value> {
        self.run(req, |r| match r.json() {
            Err(_) if req.method != "GET" => Ok(Value::Null),
            v => v,
        })
    }

    /// Sends until `read` takes an answer.
    fn run<T>(&self, req: &Req, read: impl Fn(Resp) -> io::Result<T>) -> Result<T> {
        let p = self.provider;
        let what = match self.token {
            Some(_) => req.url.split('?').next().unwrap_or(req.url),
            None if req.method == "GET" => "download",
            None => "upload session",
        };
        let what = format!("{} {what}", req.method);
        let ranged = req.headers.iter().any(|(k, _)| *k == "range");
        let mut stale = false;
        // The token a 401 refused (refreshed on the next try unless another request did).
        let mut refused: Option<String> = None;
        for n in 0..TRIES {
            if (self.cancelled)() {
                return Err(p.err(abi::CANCELLED, "cancelled"));
            }
            let used = self
                .token
                .map(|t| t(refused.take().as_deref()))
                .transpose()?;
            let mut headers = req.headers.clone();
            headers.extend(
                used.iter()
                    .map(|t| ("authorization", format!("Bearer {t}"))),
            );
            let last = n + 1 == TRIES;
            let after = match self.http.send(&Req { headers, ..*req }) {
                Ok(r) if r.status < 400 || (r.status == 416 && ranged) => match read(r) {
                    Ok(t) => return Ok(t),
                    Err(_) if !last => None, // only a GET gets here (see `json`)
                    Err(e) => {
                        return Err(p.err(abi::IO, format_args!("{what}: bad answer: {e}")));
                    }
                },
                Ok(r) if r.status == 401 && used.is_some() && !stale && !last => {
                    stale = true;
                    refused = used;
                    continue;
                }
                Ok(r) if (r.status == 429 || (self.resend && r.status >= 500)) && !last => {
                    r.retry_after
                }
                Ok(r) => {
                    let (status, after) = (r.status, r.retry_after);
                    let text = r.text();
                    if last || !(p.limited)(status, &text) {
                        return Err((p.http_err)(&what, status, &text));
                    }
                    after
                }
                Err(_) if self.resend && !last => None,
                Err(e) => return Err(p.err(abi::IO, format_args!("{what}: {e}"))),
            };
            let pause = Duration::from_secs(after.unwrap_or(1 << n).min(120));
            if !wait(self.sleep, pause, self.cancelled) {
                return Err(p.err(abi::CANCELLED, "cancelled"));
            }
        }
        unreachable!("the last try returns")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TEST;
    use std::io::Read;
    use std::sync::Mutex;

    struct Reset;
    impl Read for Reset {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }

    /// `method` answered by `bodies` in turn (the last one stays; ending in `!` = the
    /// connection breaks there): the JSON, how many requests it took.
    fn ask(method: &'static str, bodies: &[&'static str]) -> (Result<Value>, usize) {
        let sent = Mutex::new(0);
        let http = |_: &Req| {
            let mut n = sent.lock().unwrap();
            let text = bodies[(*n).min(bodies.len() - 1)];
            *n += 1;
            Ok(Resp {
                status: 200,
                retry_after: None,
                location: None,
                range_end: None,
                content_range: None,
                body: match text.strip_suffix('!') {
                    Some(t) => Box::new(t.as_bytes().chain(Reset)),
                    None => Box::new(text.as_bytes()),
                },
            })
        };
        let sender = Sender {
            provider: &TEST,
            http: &(Box::new(http) as Box<dyn Fn(&Req) -> io::Result<Resp> + Send + Sync>),
            sleep: |_| {},
            token: None,
            resend: true,
            cancelled: &|| false,
        };
        let r = sender.json(&Req {
            method,
            url: "https://x.test/SECRET",
            headers: Vec::new(),
            body: &[],
        });
        let n = *sent.lock().unwrap();
        (r, n)
    }

    #[test]
    fn a_broken_json_answer_is_asked_again() {
        for broken in ["", r#"{"a":"#, "{}!", r#"{"a":1}!"#, "<html>"] {
            let (v, sent) = ask("GET", &[broken, r#"{"a":1}"#]);
            assert_eq!((v.unwrap()["a"].as_u64(), sent), (Some(1), 2), "{broken}");
        }
        let (v, sent) = ask("GET", &["{!"]);
        let e = v.unwrap_err();
        assert_eq!((e.status, sent), (abi::IO, TRIES as usize));
        assert!(!e.msg.contains("SECRET"), "{}", e.msg);
    }

    #[test]
    fn what_changes_something_is_not_sent_twice_for_its_answer() {
        for method in ["POST", "PATCH", "DELETE"] {
            let (v, sent) = ask(method, &["{!"]);
            assert_eq!((v.unwrap(), sent), (Value::Null, 1), "{method}");
        }
        assert!(ask("DELETE", &[""]).0.is_ok(), "a 204");
    }
}

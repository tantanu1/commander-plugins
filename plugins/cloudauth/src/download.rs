//! A download that carries on after its connection broke.
use crate::Provider;
use crate::cache::wait;
use crate::http::Resp;
use crate::request::TRIES;
use commander_plugin_abi::{self as abi, glue::Cancel, glue::Result};
use std::io::{self, Read};
use std::time::Duration;

/// The answer to a GET from the asked offset on.
pub struct Opened {
    pub resp: Resp,
    /// The file's size as listed, for a 416 that doesn't tell it.
    pub size: Option<u64>,
    /// [`Source::version`] as known before the bytes were opened.
    pub version: Option<String>,
}

/// The file behind a [`Download`].
pub trait Source: Send {
    fn open(&mut self, pos: u64, cancelled: &dyn Fn() -> bool) -> Result<Opened>;
    /// Asks the service which content the file has now (checksum, content tag); `None` = it
    /// does not say.
    fn version(&mut self, cancelled: &dyn Fn() -> bool) -> Result<Option<String>>;
}

/// (first and last byte, size) of `bytes 2-3/4`, `bytes */4`, `bytes 2-3/*`.
fn content_range(v: &str) -> (Option<(u64, u64)>, Option<u64>) {
    let v = v.trim().strip_prefix("bytes ").unwrap_or("");
    let (range, size) = v.split_once('/').unwrap_or_default();
    let range = range
        .split_once('-')
        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
    (range, size.parse().ok())
}

impl Opened {
    /// (body, how many of its bytes come before `pos`).
    fn body_at(self, p: &Provider, pos: u64) -> Result<(Box<dyn Read + Send>, u64)> {
        let r = self.resp;
        let (range, size) = content_range(r.content_range.as_deref().unwrap_or(""));
        let why = match r.status {
            // the range ignored: the whole file
            200 => return Ok((r.body, pos)),
            206 => match range {
                Some((a, b)) if a == pos && size.is_none_or(|n| b + 1 == n) => {
                    return Ok((r.body, 0));
                }
                Some((a, b)) => format!("asked for the bytes from {pos} on, got {a}-{b}"),
                // RFC 9110 requires the header: without it nobody knows which bytes these are
                None => "a part without its Content-Range".into(),
            },
            416 => match size.or(self.size) {
                Some(n) if pos >= n => return Ok((Box::new(io::empty()), 0)),
                _ => format!("HTTP 416 at byte {pos}, not the known end"),
            },
            s => format!("HTTP {s}"),
        };
        Err(p.err(abi::IO, format_args!("download: {why}")))
    }
}

/// A file read from `pos`; a broken stream re-opens at the byte it stopped, up to [`TRIES`]
/// times in a row without progress, and only on the version the bytes so far came from.
pub struct Download {
    provider: &'static Provider,
    sleep: fn(Duration),
    cancel: Option<Cancel>,
    source: Box<dyn Source>,
    start: u64,
    pos: u64,
    body: Option<Box<dyn Read + Send>>,
    /// Bytes of `body` still before `pos` (the server ignored the range).
    skip: u64,
    version: Option<String>,
}

impl Download {
    /// Opens the file at `start`.
    pub fn new(
        provider: &'static Provider,
        sleep: fn(Duration),
        cancel: Option<Cancel>,
        start: u64,
        source: Box<dyn Source>,
    ) -> Result<Self> {
        let mut d = Self {
            provider,
            sleep,
            cancel,
            source,
            start,
            pos: start,
            body: None,
            skip: 0,
            version: None,
        };
        d.open()?;
        Ok(d)
    }

    fn cancelled(&self) -> bool {
        self.cancel.as_ref().is_some_and(|c| c())
    }

    fn open(&mut self) -> Result<()> {
        let cancel = &self.cancel;
        let cancelled = || cancel.as_ref().is_some_and(|c| c());
        let o = self.source.open(self.pos, &cancelled)?;
        let version = o.version.clone();
        let (body, skip) = o.body_at(self.provider, self.pos)?;
        if self.pos == self.start {
            self.version = version;
        } else {
            // asked after the bytes were opened: a change before that shows
            let why = match (&self.version, self.source.version(&cancelled)?) {
                (Some(a), Some(b)) if *a == b => None,
                (Some(_), Some(_)) => Some("the file changed meanwhile"),
                _ => Some("the service doesn't tell whether the file changed meanwhile"),
            };
            if let Some(why) = why {
                let msg = format_args!("download broke off and can't go on: {why}");
                return Err(self.provider.err(abi::IO, msg));
            }
        }
        (self.body, self.skip) = (Some(body), skip);
        Ok(())
    }
}

impl Read for Download {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut fails = 0;
        loop {
            if self.cancelled() {
                return Err(io::Error::other("cancelled"));
            }
            let Some(body) = &mut self.body else {
                self.open().map_err(|e| io::Error::other(e.msg))?;
                continue;
            };
            let part = match usize::try_from(self.skip) {
                Ok(0) => &mut *buf,
                skip => {
                    let n = skip.unwrap_or(usize::MAX).min(buf.len());
                    &mut buf[..n]
                }
            };
            match body.read(part) {
                Ok(n) if self.skip > 0 && n > 0 => self.skip -= n as u64,
                Ok(_) if self.skip > 0 && self.pos > self.start => {
                    let e = format!("download: ended before byte {}", self.pos);
                    return Err(io::Error::other(e));
                }
                Ok(n) => {
                    self.pos += n as u64;
                    return Ok(n);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if fails + 1 >= TRIES => return Err(e),
                Err(_) => {
                    fails += 1;
                    self.body = None;
                    let pause = Duration::from_secs(1 << fails);
                    if !wait(self.sleep, pause, &|| self.cancelled()) {
                        return Err(io::Error::other("cancelled"));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TEST;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct Reset;
    impl Read for Reset {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }

    /// One answer; "" = none.
    #[derive(Clone, Copy)]
    struct Part {
        status: u16,
        range: &'static str,
        bytes: &'static str,
        version: &'static str,
    }

    /// A 206 of a file of 20 bytes.
    fn part(range: &'static str, bytes: &'static str, version: &'static str) -> Part {
        Part {
            status: 206,
            range,
            bytes,
            version,
        }
    }

    fn some(s: &str) -> Option<String> {
        Some(s.to_owned()).filter(|s| !s.is_empty())
    }

    /// Opens answer `parts` in turn, each breaking after its bytes; the last one ends.
    struct Parts {
        left: VecDeque<Part>,
        size: Option<u64>,
        now: &'static str,
        /// Offsets opened, `None` = asked for the version.
        asked: Arc<Mutex<Vec<Option<u64>>>>,
    }

    impl Source for Parts {
        fn open(&mut self, pos: u64, _: &dyn Fn() -> bool) -> Result<Opened> {
            self.asked.lock().unwrap().push(Some(pos));
            let p = self.left.pop_front().unwrap();
            self.now = p.version;
            Ok(Opened {
                resp: Resp {
                    status: p.status,
                    retry_after: None,
                    location: None,
                    range_end: None,
                    content_range: some(p.range),
                    body: match self.left.is_empty() {
                        true => Box::new(p.bytes.as_bytes()),
                        false => Box::new(p.bytes.as_bytes().chain(Reset)),
                    },
                },
                size: self.size,
                version: some(p.version),
            })
        }

        fn version(&mut self, _: &dyn Fn() -> bool) -> Result<Option<String>> {
            self.asked.lock().unwrap().push(None);
            Ok(some(self.now))
        }
    }

    /// Reads all of a download at offset 10 of a file listed with `size`: (bytes, error, what
    /// was asked).
    fn run_sized(size: Option<u64>, parts: &[Part]) -> (String, Option<String>, Vec<Option<u64>>) {
        let asked = Arc::default();
        let source = Parts {
            left: parts.iter().copied().collect(),
            size,
            now: "",
            asked: Arc::clone(&asked),
        };
        let mut got = String::new();
        let e = match Download::new(&TEST, |_| {}, None, 10, Box::new(source)) {
            Ok(mut d) => d.read_to_string(&mut got).err().map(|e| e.to_string()),
            Err(e) => Some(e.msg),
        };
        let asked = asked.lock().unwrap().clone();
        (got, e, asked)
    }

    fn run(parts: &[Part]) -> (String, Option<String>, Vec<Option<u64>>) {
        run_sized(None, parts)
    }

    const AT_10: &str = "bytes 10-19/20";
    const AT_12: &str = "bytes 12-19/20";

    #[test]
    fn goes_on_only_with_the_same_version() {
        for (a, b, want) in [
            ("1", "1", ""),
            ("1", "2", "the file changed"),
            ("", "1", "doesn't tell"),
            ("1", "", "doesn't tell"),
        ] {
            let (got, e, asked) = run(&[part(AT_10, "ab", a), part(AT_12, "c", b)]);
            let e = e.unwrap_or_default();
            assert_eq!(e.is_empty(), want.is_empty(), "{a:?} {b:?}: {e}");
            assert!(e.contains(want), "{a:?} {b:?}: {e}");
            assert_eq!(got, if want.is_empty() { "abc" } else { "ab" });
            assert_eq!(asked, [Some(10), Some(12), None], "{a:?} {b:?}");
        }
    }

    #[test]
    fn nothing_read_yet_takes_any_version() {
        let (got, e, asked) = run(&[
            part(AT_10, "", "1"),
            part(AT_10, "ab", "2"),
            part(AT_12, "c", "2"),
        ]);
        assert_eq!((got.as_str(), e), ("abc", None));
        assert_eq!(asked, [Some(10), Some(10), Some(12), None]);
    }

    #[test]
    fn gives_up_without_progress() {
        let (_, e, asked) = run(&[part(AT_10, "", "1"); 9]);
        assert!(e.is_some());
        assert_eq!(asked.len(), TRIES as usize);
    }

    #[test]
    fn a_part_must_be_the_asked_one() {
        for (range, good) in [
            (AT_12, true),
            ("bytes 12-19/*", true),
            ("bytes 0-1/20", false),
            ("bytes 13-19/20", false),
            // its end would pass for the end of the file
            ("bytes 12-15/20", false),
            ("", false),
            ("bytes */20", false),
            ("lines 12-19/20", false),
        ] {
            let (got, e, _) = run(&[part(AT_10, "ab", "1"), part(range, "cd", "1")]);
            assert_eq!(e.is_none(), good, "{range}: {e:?}");
            assert_eq!(got, if good { "abcd" } else { "ab" }, "{range}");
        }
    }

    #[test]
    fn a_416_is_the_end_only_at_the_end() {
        for (range, size, end) in [
            ("bytes */12", None, true),
            ("bytes */20", None, false),
            ("", Some(12), true),
            ("", Some(20), false),
            ("", None, false),
            // the answer knows better than the listing
            ("bytes */12", Some(20), true),
            ("bytes */20", Some(12), false),
        ] {
            let refused = Part {
                status: 416,
                ..part(range, "", "1")
            };
            let (got, e, _) = run_sized(size, &[part(AT_10, "ab", "1"), refused]);
            assert_eq!(got, "ab");
            assert_eq!(e.is_none(), end, "{range:?} {size:?}: {e:?}");
        }
    }

    /// Answers with the whole file, whatever the range.
    fn whole(bytes: &'static str) -> Part {
        Part {
            status: 200,
            ..part("", bytes, "1")
        }
    }

    #[test]
    fn an_ignored_range_is_skipped() {
        let (got, e, _) = run(&[whole("0123456789ab")]);
        assert_eq!((got.as_str(), e), ("ab", None));
        // breaks before and after the offset: again
        let (got, e, asked) = run(&[whole("0123"), whole("0123456789a"), whole("0123456789abc")]);
        assert_eq!((got.as_str(), e), ("abc", None));
        assert_eq!(asked, [Some(10), Some(10), Some(11), None]);
        let (_, e, asked) = run(&[whole("0123"); 9]);
        assert!(e.is_some());
        assert_eq!(asked.len(), TRIES as usize);
        // an offset past the end is the end, a file that lost its bytes is not
        assert_eq!(run(&[whole("0123")]).1, None);
        let (got, e, _) = run(&[whole("0123456789ab"), whole("0123")]);
        assert_eq!(got, "ab");
        assert!(e.unwrap().contains("ended before byte 12"));
    }

    #[test]
    fn a_cancel_stops_the_skipping() {
        struct Endless;
        impl Source for Endless {
            fn open(&mut self, _: u64, _: &dyn Fn() -> bool) -> Result<Opened> {
                let mut left = 100;
                let body = std::iter::from_fn(move || {
                    left -= 1;
                    assert!(left > 0, "read on after the cancel");
                    Some(())
                });
                struct Zeros<I>(I);
                impl<I: Iterator<Item = ()>> Read for Zeros<I> {
                    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                        self.0.next();
                        Ok(buf.len())
                    }
                }
                Ok(Opened {
                    resp: Resp {
                        status: 200,
                        retry_after: None,
                        location: None,
                        range_end: None,
                        content_range: None,
                        body: Box::new(Zeros(body)),
                    },
                    size: None,
                    version: None,
                })
            }
            fn version(&mut self, _: &dyn Fn() -> bool) -> Result<Option<String>> {
                unreachable!()
            }
        }
        let polls = std::sync::atomic::AtomicU32::new(0);
        let cancel = move || polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 5;
        let mut d = Download::new(
            &TEST,
            |_| {},
            Some(Box::new(cancel)),
            1 << 40,
            Box::new(Endless),
        )
        .unwrap();
        let e = d.read(&mut [0; 8]).unwrap_err();
        assert_eq!(e.to_string(), "cancelled");
    }
}

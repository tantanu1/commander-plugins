//! Proxmox VE REST API (ureq, blocking): auth (ticket or API token), error mapping, uploads,
//! task waits. Everything that talks HTTP lives here.
use crate::config::Target;
use crate::path::{enc, upid_node};
use commander_plugin_abi::auth::Passphrase;
use commander_plugin_abi::glue::{Error, Result};
use commander_plugin_abi::{self as abi, Status};
use serde_json::Value;
use std::io::Read;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use zeroize::Zeroizing;

/// A login ticket (valid 2 h; a 401 logs in again).
struct Ticket {
    cookie: Zeroizing<String>,
    csrf: Zeroizing<String>,
}

enum Auth {
    /// Full `Authorization` header value (`PVEAPIToken=user@realm!tok=secret`).
    Token(Zeroizing<String>),
    Password {
        pass: Zeroizing<String>,
        cur: Mutex<Option<Ticket>>,
    },
}

pub struct Api {
    agent: ureq::Agent,
    /// `https://host:port/api2/json`.
    base: String,
    user: String,
    /// `user@host` for prompts and errors.
    account: String,
    auth: Auth,
}

/// Ask the host for the password / token secret of `account` (`wrong` = last one refused).
pub fn need_password(account: &str, wrong: bool) -> Error {
    let why = match wrong {
        true => "login failed (wrong password?)",
        false => "password needed",
    };
    let x = Passphrase {
        msg: format!("pve: {why} for {account}"),
        key: account.into(),
        wrong,
        password: true,
    };
    Error::new(abi::NEED_PASSPHRASE, x.detail())
}

/// HTTP status + Proxmox message -> ABI status.
fn status_of(http: u16, msg: &str) -> Status {
    let low = msg.to_ascii_lowercase();
    match http {
        401 => abi::AUTH,
        403 => abi::DENIED,
        404 => abi::NOT_FOUND,
        400 => abi::INVALID,
        501 => abi::UNSUPPORTED,
        _ if low.contains("does not exist")
            || low.contains("not found")
            || low.contains("no such") =>
        {
            abi::NOT_FOUND
        }
        _ if low.contains("already exists") => abi::EXISTS,
        _ if low.contains("permission") => abi::DENIED,
        _ => abi::IO,
    }
}

/// The error text of a Proxmox reply body (`message`, else the parameter `errors`).
fn message(body: &str) -> String {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return String::new();
    };
    if let Some(m) = v["message"].as_str() {
        return m.trim().to_owned();
    }
    v["errors"]
        .as_object()
        .map(|e| {
            e.iter()
                .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or("").trim()))
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default()
}

/// A failed reply as a plugin error about `what`.
fn api_error(http: u16, body: &str, what: &str) -> Error {
    let msg = message(body);
    let text = match msg.is_empty() {
        true => format!("pve: {what}: HTTP {http}"),
        false => format!("pve: {what}: {msg} (HTTP {http})"),
    };
    Error::new(status_of(http, &msg), text)
}

/// `application/x-www-form-urlencoded`.
fn form(pairs: &[(&str, &str)]) -> String {
    let p: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect();
    p.join("&")
}

/// `data` of a reply body.
fn data(body: &str, what: &str) -> Result<Value> {
    serde_json::from_str::<Value>(body)
        .map(|mut v| v["data"].take())
        .map_err(|e| Error::new(abi::IO, format!("pve: {what}: bad reply: {e}")))
}

const MULTIPART_BOUNDARY: &str = "----cmdr-pve-7d1f3a9c5e2b";

/// Multipart head (the `content` field + the file part header) and tail around the file bytes.
fn multipart(content: &str, filename: &str) -> (String, String) {
    let b = MULTIPART_BOUNDARY;
    let head = format!(
        "--{b}\r\nContent-Disposition: form-data; name=\"content\"\r\n\r\n{content}\r\n\
         --{b}\r\nContent-Disposition: form-data; name=\"filename\"; filename=\"{filename}\"\r\n\
         Content-Type: application/octet-stream\r\n\r\n"
    );
    (head, format!("\r\n--{b}--\r\n"))
}

type Resp = ureq::http::Response<ureq::Body>;

impl Api {
    /// Client for `t`; a password user is logged in by [`Api::login`] (or the first call).
    pub fn new(t: &Target) -> Result<Self> {
        Self::at(t, t.base())
    }

    /// [`Api::new`] against another base URL (tests: a local plain-HTTP server).
    pub fn at(t: &Target, base: String) -> Result<Self> {
        let account = t.account();
        let secret = t
            .secret
            .clone()
            .ok_or_else(|| need_password(&account, false))?;
        let tls = ureq::tls::TlsConfig::builder()
            .disable_verification(t.insecure)
            .build();
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_recv_response(Some(Duration::from_secs(120)))
            .tls_config(tls)
            .build()
            .new_agent();
        let auth = match t.is_token() {
            true => Auth::Token(Zeroizing::new(format!(
                "PVEAPIToken={}={}",
                t.user, *secret
            ))),
            false => Auth::Password {
                pass: secret,
                cur: Mutex::new(None),
            },
        };
        Ok(Self {
            agent,
            base,
            user: t.user.clone(),
            account,
            auth,
        })
    }

    /// Password user: get a fresh ticket (a refused password asks again). Token: no-op.
    pub fn login(&self) -> Result<()> {
        let Auth::Password { pass, cur } = &self.auth else {
            return Ok(());
        };
        let body = Zeroizing::new(form(&[("username", &self.user), ("password", pass)]));
        let what = "login";
        let resp = self
            .agent
            .post(format!("{}/access/ticket", self.base))
            .header("content-type", "application/x-www-form-urlencoded")
            .send(body.as_str())
            .map_err(|e| self.transport(what, e))?;
        let (code, text) = self.text(resp, what)?;
        match code {
            401 => return Err(need_password(&self.account, true)),
            200 => {}
            _ => return Err(api_error(code, &text, what)),
        }
        let d = data(&text, what)?;
        if d["NeedTFA"].as_u64().unwrap_or(0) != 0 {
            return Err(Error::new(
                abi::UNSUPPORTED,
                format!(
                    "pve: {} has two-factor login: use an API token (user@realm!token) instead",
                    self.account
                ),
            ));
        }
        let field = |k: &str| d[k].as_str().map(|s| Zeroizing::new(s.to_owned()));
        let (Some(cookie), Some(csrf)) = (field("ticket"), field("CSRFPreventionToken")) else {
            return Err(Error::new(abi::IO, "pve: login: no ticket in the reply"));
        };
        *cur.lock().unwrap_or_else(PoisonError::into_inner) = Some(Ticket { cookie, csrf });
        Ok(())
    }

    fn transport(&self, what: &str, e: ureq::Error) -> Error {
        Error::new(abi::IO, format!("pve: {what}: {} ({e})", self.account))
    }

    fn text(&self, mut resp: Resp, what: &str) -> Result<(u16, String)> {
        let code = resp.status().as_u16();
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| self.transport(what, e))?;
        Ok((code, text))
    }

    /// Auth headers for one request (`write` = needs the CSRF token with a ticket).
    fn auth_headers(&self, write: bool) -> Result<Vec<(&'static str, Zeroizing<String>)>> {
        let cur = match &self.auth {
            Auth::Token(h) => return Ok(vec![("authorization", h.clone())]),
            Auth::Password { cur, .. } => cur,
        };
        if cur.lock().unwrap_or_else(PoisonError::into_inner).is_none() {
            self.login()?;
        }
        let g = cur.lock().unwrap_or_else(PoisonError::into_inner);
        let t = g
            .as_ref()
            .ok_or_else(|| Error::new(abi::AUTH, "pve: not logged in"))?;
        let mut h = vec![(
            "cookie",
            Zeroizing::new(format!("PVEAuthCookie={}", *t.cookie)),
        )];
        if write {
            h.push(("csrfpreventiontoken", t.csrf.clone()));
        }
        Ok(h)
    }

    /// One request; a 401 with a ticket logs in again once. Returns `data`.
    fn call(&self, method: &'static str, path: &str, body: Option<&str>) -> Result<Value> {
        let what = format!("{method} {path}");
        let url = format!("{}{path}", self.base);
        for retry in [true, false] {
            let mut b = ureq::http::Request::builder().method(method).uri(&url);
            for (k, v) in self.auth_headers(method != "GET")? {
                b = b.header(k, v.as_str());
            }
            let req = match body {
                Some(f) => b
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(f.to_owned()),
                None => b.body(String::new()),
            }
            .map_err(|e| Error::new(abi::INVALID, format!("pve: {what}: {e}")))?;
            let resp = self.agent.run(req).map_err(|e| self.transport(&what, e))?;
            let (code, text) = self.text(resp, &what)?;
            match code {
                200..=299 => return data(&text, &what),
                401 if retry && matches!(self.auth, Auth::Password { .. }) => self.login()?,
                401 if self.is_token() => {
                    return Err(Error::new(
                        abi::AUTH,
                        format!("pve: API token {} refused (HTTP 401)", self.user),
                    ));
                }
                _ => return Err(api_error(code, &text, &what)),
            }
        }
        Err(Error::new(abi::AUTH, format!("pve: {what}: login refused")))
    }

    fn is_token(&self) -> bool {
        matches!(self.auth, Auth::Token(_))
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        self.call("GET", path, None)
    }

    pub fn post(&self, path: &str, params: &[(&str, &str)]) -> Result<Value> {
        self.call("POST", path, Some(&form(params)))
    }

    pub fn delete(&self, path: &str) -> Result<Value> {
        self.call("DELETE", path, None)
    }

    /// `POST /nodes/{node}/storage/{sid}/upload` (multipart `content` + the file as `filename`),
    /// streaming `len` bytes from `file`. Returns `data` (the task's UPID).
    pub fn upload(
        &self,
        node: &str,
        sid: &str,
        content: &str,
        filename: &str,
        file: impl Read,
        len: u64,
    ) -> Result<Value> {
        // A cheap call first: an expired ticket is renewed before the body (not replayable).
        self.get("/version")?;
        let path = format!("/nodes/{}/storage/{}/upload", enc(node), enc(sid));
        let what = format!("upload {filename}");
        let (head, tail) = multipart(content, filename);
        let total = head.len() as u64 + len + tail.len() as u64;
        let mut body = head.as_bytes().chain(file.take(len)).chain(tail.as_bytes());
        let mut b = self
            .agent
            .post(format!("{}{path}", self.base))
            .header(
                "content-type",
                format!("multipart/form-data; boundary={MULTIPART_BOUNDARY}"),
            )
            .header("content-length", total.to_string());
        for (k, v) in self.auth_headers(true)? {
            b = b.header(k, v.as_str());
        }
        let resp = b
            .send(ureq::SendBody::from_reader(&mut body))
            .map_err(|e| self.transport(&what, e))?;
        match self.text(resp, &what)? {
            (200..=299, text) => data(&text, &what),
            (code, text) => Err(api_error(code, &text, &what)),
        }
    }

    /// Wait for a task (`data` of a call that started one; anything but a UPID = done).
    /// `cancelled` stops the wait (the task itself keeps running on the server).
    pub fn wait(&self, task: &Value, cancelled: &dyn Fn() -> bool) -> Result<()> {
        let Some(upid) = task.as_str().filter(|u| u.starts_with("UPID:")) else {
            return Ok(());
        };
        let node = upid_node(upid).unwrap_or_default();
        let path = format!("/nodes/{}/tasks/{}/status", enc(node), enc(upid));
        let mut pause = Duration::from_millis(100);
        loop {
            let st = self.get(&path)?;
            if st["status"].as_str() == Some("stopped") {
                return match st["exitstatus"].as_str().unwrap_or("") {
                    // `WARNINGS: N`: done, with warnings in the task log (still a success).
                    e if e == "OK" || e.starts_with("WARNINGS") => Ok(()),
                    e => Err(Error::new(
                        status_of(500, e),
                        format!("pve: task failed: {e}"),
                    )),
                };
            }
            if cancelled() {
                return Err(Error::new(
                    abi::CANCELLED,
                    "cancelled (the Proxmox task keeps running on the server)",
                ));
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_secs(2));
        }
    }
}

/// Test HTTP server on 127.0.0.1: each request goes to `reply` (method, path+query, headers
/// lowercased, body); the connection closes after one answer. Returns `http://127.0.0.1:<port>`.
#[cfg(test)]
pub(crate) mod mock {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::Arc;

    pub struct Req {
        pub method: String,
        pub path: String,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
    }

    impl Req {
        pub fn header(&self, k: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
        }
    }

    pub type Reply = Arc<dyn Fn(&Req) -> (u16, String) + Send + Sync>;

    pub fn serve(reply: Reply) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let reply = Arc::clone(&reply);
                std::thread::spawn(move || {
                    let mut r = BufReader::new(&s);
                    let mut first = String::new();
                    let _ = r.read_line(&mut first);
                    let mut headers = Vec::new();
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" {
                            break;
                        }
                        if let Some((k, v)) = h.split_once(':') {
                            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                        }
                    }
                    let len = headers
                        .iter()
                        .find(|(k, _)| k == "content-length")
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0usize);
                    let mut body = vec![0; len];
                    let _ = r.read_exact(&mut body);
                    let mut parts = first.split(' ');
                    let req = Req {
                        method: parts.next().unwrap_or("").into(),
                        path: parts.next().unwrap_or("").into(),
                        headers,
                        body,
                    };
                    let (code, body) = reply(&req);
                    let _ = write!(
                        &s,
                        "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        url
    }
}

#[cfg(test)]
mod tests {
    use super::mock::{Req, serve};
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) fn target(user: &str, secret: Option<&str>) -> Target {
        Target {
            host: "h".into(),
            port: 8006,
            user: user.into(),
            secret: secret.map(|s| Zeroizing::new(s.into())),
            insecure: true,
            ssh_user: "root".into(),
            ssh_password: None,
            identity: None,
        }
    }

    #[test]
    fn status_and_messages() {
        assert_eq!(status_of(401, ""), abi::AUTH);
        assert_eq!(status_of(403, ""), abi::DENIED);
        assert_eq!(status_of(404, ""), abi::NOT_FOUND);
        assert_eq!(status_of(400, ""), abi::INVALID);
        assert_eq!(status_of(501, ""), abi::UNSUPPORTED);
        assert_eq!(status_of(500, "volume 'x' does not exist"), abi::NOT_FOUND);
        assert_eq!(status_of(500, "storage 'x' not found"), abi::NOT_FOUND);
        assert_eq!(status_of(500, "no such VM"), abi::NOT_FOUND);
        assert_eq!(status_of(500, "file already exists"), abi::EXISTS);
        assert_eq!(status_of(500, "Permission check failed"), abi::DENIED);
        assert_eq!(status_of(595, "no route"), abi::IO);
        assert_eq!(message("{\"message\":\" boom \\n\"}"), "boom");
        assert_eq!(
            message("{\"errors\":{\"vmid\":\"bad\",\"x\":\"y\"}}"),
            "vmid: bad; x: y"
        );
        assert_eq!(message("{\"data\":null}"), "");
        assert_eq!(message("<html>"), "");
        let e = api_error(500, "{\"message\":\"volume does not exist\"}", "GET /x");
        assert_eq!(
            (e.status, e.msg.as_str()),
            (
                abi::NOT_FOUND,
                "pve: GET /x: volume does not exist (HTTP 500)"
            )
        );
        assert_eq!(api_error(502, "", "GET /x").msg, "pve: GET /x: HTTP 502");
        assert_eq!(form(&[("a b", "c&d"), ("e", "")]), "a%20b=c%26d&e=");
        assert!(data("nope", "w").is_err());
        let (h, t) = multipart("iso", "a.iso");
        assert!(h.contains("name=\"content\"\r\n\r\niso\r\n"));
        assert!(h.contains("name=\"filename\"; filename=\"a.iso\""));
        assert!(t.ends_with("--\r\n"));
        let x = Passphrase::parse(&need_password("root@pam@h", true).msg);
        assert!(x.password && x.wrong && x.key == "root@pam@h", "{x:?}");
    }

    #[test]
    fn no_secret_asks() {
        let e = Api::new(&target("root@pam", None)).err().unwrap();
        assert_eq!(e.status, abi::NEED_PASSPHRASE);
        let x = Passphrase::parse(&e.msg);
        assert!(!x.wrong && x.key == "root@pam@h");
    }

    #[test]
    fn ticket_login_relogin_and_csrf() {
        let logins = Arc::new(AtomicUsize::new(0));
        let l2 = Arc::clone(&logins);
        let url = serve(Arc::new(move |r: &Req| {
            let cookie = r.header("cookie").unwrap_or("");
            match (r.method.as_str(), r.path.as_str()) {
                ("POST", "/access/ticket") => {
                    let body = String::from_utf8_lossy(&r.body).into_owned();
                    if body.contains("password=wrong") {
                        return (401, "{\"data\":null}".into());
                    }
                    if body.contains("password=tfa") {
                        return (200, "{\"data\":{\"NeedTFA\":1}}".into());
                    }
                    if body.contains("password=noticket") {
                        return (200, "{\"data\":{}}".into());
                    }
                    if body.contains("password=boom") {
                        return (500, "{\"message\":\"down\"}".into());
                    }
                    let n = l2.fetch_add(1, Ordering::SeqCst);
                    (
                        200,
                        format!(
                            "{{\"data\":{{\"ticket\":\"T{n}\",\"CSRFPreventionToken\":\"C{n}\"}}}}"
                        ),
                    )
                }
                // The first ticket "expires": 401 once.
                (_, _) if cookie == "PVEAuthCookie=T0" => (401, String::new()),
                ("GET", "/nodes") => (200, "{\"data\":[{\"node\":\"pve\"}]}".into()),
                ("POST", "/w") => match r.header("csrfpreventiontoken") {
                    Some("C1") => (200, "{\"data\":\"ok\"}".into()),
                    _ => (401, String::new()),
                },
                ("DELETE", "/gone") => (500, "{\"message\":\"volume does not exist\"}".into()),
                ("GET", "/always401") => (401, String::new()),
                _ => (404, String::new()),
            }
        }));
        let api = Api::at(&target("root@pam", Some("pw")), url.clone()).unwrap();
        api.login().unwrap();
        assert_eq!(api.get("/nodes").unwrap()[0]["node"], "pve", "re-login");
        assert_eq!(logins.load(Ordering::SeqCst), 2);
        assert_eq!(api.post("/w", &[("a", "b")]).unwrap(), "ok");
        assert_eq!(api.delete("/gone").unwrap_err().status, abi::NOT_FOUND);
        assert_eq!(api.get("/nope").unwrap_err().status, abi::NOT_FOUND);
        let e = api.get("/always401").unwrap_err();
        assert_eq!(e.status, abi::AUTH, "{}", e.msg);
        let wrong = Api::at(&target("root@pam", Some("wrong")), url.clone()).unwrap();
        let e = wrong.get("/nodes").unwrap_err();
        assert_eq!(e.status, abi::NEED_PASSPHRASE);
        assert!(Passphrase::parse(&e.msg).wrong);
        let tfa = Api::at(&target("root@pam", Some("tfa")), url.clone()).unwrap();
        assert_eq!(tfa.login().unwrap_err().status, abi::UNSUPPORTED);
        let nt = Api::at(&target("root@pam", Some("noticket")), url.clone()).unwrap();
        assert_eq!(nt.login().unwrap_err().status, abi::IO);
        let boom = Api::at(&target("root@pam", Some("boom")), url).unwrap();
        let e = boom.login().unwrap_err();
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::IO, "pve: login: down (HTTP 500)")
        );
        assert!(!e.msg.contains("boom"));
    }

    #[test]
    fn token_upload_and_tasks() {
        let polls = Arc::new(AtomicUsize::new(0));
        let p2 = Arc::clone(&polls);
        let url = serve(Arc::new(move |r: &Req| {
            if r.header("authorization") != Some("PVEAPIToken=api@pve!t=sec") {
                return (401, String::new());
            }
            match (r.method.as_str(), r.path.as_str()) {
                ("GET", "/version") => (200, "{\"data\":{}}".into()),
                ("POST", "/nodes/pve/storage/local/upload") => {
                    let body = String::from_utf8_lossy(&r.body).into_owned();
                    let ok = body.contains("filename=\"a.iso\"")
                        && body.contains("\r\n\r\nHELLO\r\n--")
                        && r.header("content-type")
                            .is_some_and(|c| c.contains("boundary="));
                    match ok {
                        true => (200, "{\"data\":\"UPID:pve:1:up:\"}".into()),
                        false => (400, "{\"errors\":{\"filename\":\"bad\"}}".into()),
                    }
                }
                ("GET", "/nodes/pve/tasks/UPID%3Apve%3A1%3Aup%3A/status") => {
                    match p2.fetch_add(1, Ordering::SeqCst) {
                        0 => (200, "{\"data\":{\"status\":\"running\"}}".into()),
                        _ => (
                            200,
                            "{\"data\":{\"status\":\"stopped\",\"exitstatus\":\"OK\"}}".into(),
                        ),
                    }
                }
                ("GET", "/nodes/pve/tasks/UPID%3Apve%3A2%3Ax%3A/status") => (
                    200,
                    "{\"data\":{\"status\":\"stopped\",\"exitstatus\":\"file already exists\"}}"
                        .into(),
                ),
                ("GET", "/nodes/pve/tasks/UPID%3Apve%3A4%3Ax%3A/status") => (
                    200,
                    "{\"data\":{\"status\":\"stopped\",\"exitstatus\":\"WARNINGS: 2\"}}".into(),
                ),
                ("GET", "/nodes/pve/tasks/UPID%3Apve%3A3%3Ax%3A/status") => {
                    (200, "{\"data\":{\"status\":\"running\"}}".into())
                }
                _ => (404, String::new()),
            }
        }));
        let api = Api::at(&target("api@pve!t", Some("sec")), url.clone()).unwrap();
        api.login().unwrap();
        let upid = api
            .upload("pve", "local", "iso", "a.iso", &b"HELLO!!"[..], 5)
            .unwrap();
        api.wait(&upid, &|| false).unwrap();
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        let e = api
            .upload("pve", "local", "iso", "b.iso", &b"HELLO"[..], 5)
            .unwrap_err();
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::INVALID, "pve: upload b.iso: filename: bad (HTTP 400)")
        );
        let e = api.wait(&"UPID:pve:2:x:".into(), &|| false).unwrap_err();
        assert_eq!(e.status, abi::EXISTS);
        api.wait(&"UPID:pve:4:x:".into(), &|| false).unwrap();
        let e = api.wait(&"UPID:pve:3:x:".into(), &|| true).unwrap_err();
        assert_eq!(e.status, abi::CANCELLED);
        api.wait(&Value::Null, &|| false).unwrap();
        let bad = Api::at(&target("api@pve!t", Some("nope")), url).unwrap();
        let e = bad.get("/version").unwrap_err();
        assert_eq!(
            (e.status, e.msg.as_str()),
            (abi::AUTH, "pve: API token api@pve!t refused (HTTP 401)")
        );
        // Nothing listens: a transport error names the account, never the secret.
        let dead = Api::at(
            &target("api@pve!t", Some("sec")),
            "http://127.0.0.1:1".into(),
        )
        .unwrap();
        let e = dead.get("/version").unwrap_err();
        assert!(e.status == abi::IO && e.msg.contains("api@pve!t@h") && !e.msg.contains("sec"));
    }
}

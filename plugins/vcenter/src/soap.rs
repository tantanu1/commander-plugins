//! vSphere Web Services over HTTPS (ureq, blocking, hand-written SOAP; no SDK): the session
//! cookie, fault mapping, property collection through container views, task waits, and the
//! plain HTTP file endpoints (`/folder`, guest transfer URLs). Everything that talks HTTP lives
//! here.
use crate::config::Target;
use commander_plugin_abi::auth::Passphrase;
use commander_plugin_abi::glue::{Error, Result};
use commander_plugin_abi::{self as abi, Status};
use std::io::Read;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;
use zeroize::Zeroizing;

const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
/// Oldest API every supported vCenter / ESXi (6.5 .. 8.x) speaks; all we call exists there.
const SOAP_ACTION: &str = "urn:vim25/6.5";

/// An owned XML element (local name, `xsi:type`, text, children).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct X {
    pub name: String,
    /// `xsi:type` without its prefix ("" = none).
    pub ty: String,
    /// Plain `type` attribute (a managed object reference's type).
    pub mo_ty: String,
    pub text: String,
    pub kids: Vec<X>,
}

impl X {
    fn of(n: roxmltree::Node) -> X {
        let ty = n.attribute((XSI, "type")).unwrap_or("");
        X {
            name: n.tag_name().name().to_owned(),
            ty: ty.rsplit(':').next().unwrap_or("").to_owned(),
            mo_ty: n.attribute("type").unwrap_or("").to_owned(),
            text: n
                .children()
                .filter(|c| c.is_text())
                .filter_map(|c| c.text())
                .collect::<String>()
                .trim()
                .to_owned(),
            kids: n.children().filter(|c| c.is_element()).map(X::of).collect(),
        }
    }

    pub fn get(&self, name: &str) -> Option<&X> {
        self.kids.iter().find(|k| k.name == name)
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a X> + 'a {
        self.kids.iter().filter(move |k| k.name == name)
    }

    /// Text of child `name` ("" = none).
    pub fn str(&self, name: &str) -> &str {
        self.get(name).map_or("", |x| x.text.as_str())
    }

    /// Child `name` as a managed object reference.
    pub fn mo(&self, name: &str) -> Option<Mo> {
        self.get(name).map(Mo::of)
    }
}

/// A managed object reference (`type` + value).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mo {
    pub ty: String,
    pub val: String,
}

impl Mo {
    pub fn new(ty: &str, val: &str) -> Self {
        Mo {
            ty: ty.into(),
            val: val.into(),
        }
    }

    fn of(x: &X) -> Mo {
        Mo {
            ty: x.mo_ty.clone(),
            val: x.text.clone(),
        }
    }

    /// `<tag type="T">v</tag>`.
    pub fn xml(&self, tag: &str) -> String {
        format!(
            "<{tag} type=\"{}\">{}</{tag}>",
            esc(&self.ty),
            esc(&self.val)
        )
    }
}

/// XML text / attribute escape.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c => o.push(c),
        }
    }
    o
}

/// `<tag>text</tag>` (escaped).
pub fn el(tag: &str, text: &str) -> String {
    format!("<{tag}>{}</{tag}>", esc(text))
}

/// One object of a property collection: its reference and the properties asked for.
#[derive(Debug, Clone, Default)]
pub struct Obj {
    pub mo: Mo,
    pub props: Vec<(String, X)>,
}

impl Obj {
    pub fn get(&self, prop: &str) -> Option<&X> {
        self.props.iter().find(|(n, _)| n == prop).map(|(_, v)| v)
    }

    /// Text of a scalar property ("" = unset).
    pub fn str(&self, prop: &str) -> &str {
        self.get(prop).map_or("", |x| x.text.as_str())
    }
}

/// A SOAP fault: its vim type (`FileNotFound`, ...) and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub kind: String,
    pub msg: String,
}

/// Vim fault type -> ABI status.
pub fn status_of(kind: &str) -> Status {
    match kind {
        "FileNotFound" | "ManagedObjectNotFound" | "NotFound" => abi::NOT_FOUND,
        "FileAlreadyExists" | "AlreadyExists" | "DuplicateName" => abi::EXISTS,
        "NoPermission" | "GuestPermissionDenied" | "CannotAccessFile" | "FileLocked" => abi::DENIED,
        "InvalidLogin"
        | "NotAuthenticated"
        | "InvalidGuestLogin"
        | "GuestAuthenticationChallenge" => abi::AUTH,
        "DirectoryNotEmpty" => abi::NOT_EMPTY,
        "InvalidArgument" | "InvalidDatastorePath" | "InvalidDatastore" | "InvalidRequest" => {
            abi::INVALID
        }
        "NotSupported" | "NotImplemented" | "OperationNotSupportedByGuest" => abi::UNSUPPORTED,
        "RequestCanceled" => abi::CANCELLED,
        _ => abi::IO,
    }
}

impl Fault {
    pub fn error(&self, what: &str) -> Error {
        let msg = match self.msg.is_empty() {
            true => format!("vc: {what}: {}", self.kind),
            false => format!("vc: {what}: {} ({})", self.msg, self.kind),
        };
        Error::new(status_of(&self.kind), msg)
    }

    /// `detail` / `fault` element -> the fault (type from `xsi:type`, else the element name).
    fn of(msg: &str, f: Option<&X>) -> Fault {
        let kind = f.map_or("", |f| match f.ty.is_empty() {
            true => f.name.trim_end_matches("Fault"),
            false => f.ty.as_str(),
        });
        Fault {
            kind: kind.into(),
            msg: msg.trim().into(),
        }
    }
}

/// The `Body` child of a SOAP reply, or its fault.
pub fn parse_reply(text: &str) -> std::result::Result<X, std::result::Result<Fault, String>> {
    let doc = roxmltree::Document::parse(text).map_err(|e| Err(e.to_string()))?;
    let body = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Body")
        .ok_or_else(|| Err("no SOAP Body".to_owned()))?;
    let first = body
        .children()
        .find(|n| n.is_element())
        .map(X::of)
        .ok_or_else(|| Err("empty SOAP Body".to_owned()))?;
    if first.name != "Fault" {
        return Ok(first);
    }
    let detail = first.get("detail").and_then(|d| d.kids.first());
    Err(Ok(Fault::of(first.str("faultstring"), detail)))
}

/// `2026-12-04T14:18:32.123Z` / `...+02:00` -> unix ns.
pub fn parse_time(s: &str) -> Option<i64> {
    let (date, time) = s.trim().split_once('T')?;
    let mut d = date.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    let (y, mo, da) = (d.next()??, d.next()??, d.next()??);
    let (clock, off) = match time.find(['Z', '+', '-']) {
        Some(i) => time.split_at(i),
        None => (time, ""),
    };
    let off_s = match off.as_bytes().first() {
        Some(b'+' | b'-') => {
            let (h, m) = off[1..].split_once(':').unwrap_or((&off[1..], "0"));
            let s = h.parse::<i64>().ok()? * 3600 + m.parse::<i64>().ok()? * 60;
            if off.starts_with('-') { -s } else { s }
        }
        _ => 0,
    };
    let (hms, frac) = clock.split_once('.').unwrap_or((clock, ""));
    let mut t = hms.splitn(3, ':').map(|x| x.parse::<i64>().ok());
    let (h, mi, sec) = (t.next()??, t.next()??, t.next()??);
    let ns: i64 = format!("{:0<9}", &frac[..frac.len().min(9)]).parse().ok()?;
    let days = commander_plugin_abi::glue::days_from_civil(y, mo, da);
    Some((days * 86_400 + h * 3600 + mi * 60 + sec - off_s) * 1_000_000_000 + ns)
}

/// The service's well-known managers (from `RetrieveServiceContent`).
#[derive(Debug, Clone, Default)]
pub struct Sc {
    pub root: Mo,
    pub pc: Mo,
    pub views: Mo,
    pub session: Mo,
    pub files: Mo,
    pub disks: Mo,
    pub guest_ops: Mo,
}

/// Ask the host for the password of `account` (`wrong` = last one refused).
pub fn need_password(account: &str, wrong: bool) -> Error {
    let why = match wrong {
        true => "login failed (wrong password?)",
        false => "password needed",
    };
    let x = Passphrase {
        msg: format!("vc: {why} for {account}"),
        key: account.into(),
        wrong,
        password: true,
    };
    Error::new(abi::NEED_PASSPHRASE, x.detail())
}

type Resp = ureq::http::Response<ureq::Body>;

/// A SOAP reply and the session cookie it set, if any.
type Posted = (Option<Zeroizing<String>>, std::result::Result<X, Fault>);

/// Idle connections kept (ureq's default: 3 per host): a copy job runs up to 64 files at once
/// (plugin.toml `parallel_files`); with fewer kept, each later file would pay a new TLS handshake.
pub const IDLE: usize = 64;

pub struct Client {
    agent: ureq::Agent,
    /// `https://host:port`.
    pub origin: String,
    /// `host:port` (guest transfer URLs may name the host `*`).
    authority: String,
    user: String,
    pass: Zeroizing<String>,
    account: String,
    /// ponytail: sessions are never logged out (they idle out server-side); a Drop calling
    /// SessionManager.Logout if ESXi's session cap bites.
    cookie: Mutex<Option<Zeroizing<String>>>,
    /// Held while logging in: parallel calls that lost the session log in once.
    relogin: Mutex<()>,
    sc: OnceLock<Sc>,
}

impl Client {
    pub fn new(t: &Target) -> Result<Self> {
        Self::at(t, t.origin())
    }

    /// [`Client::new`] against another origin (tests: a local plain-HTTP server).
    pub fn at(t: &Target, origin: String) -> Result<Self> {
        let account = t.account();
        let pass = t
            .password
            .clone()
            .ok_or_else(|| need_password(&account, false))?;
        let tls = ureq::tls::TlsConfig::builder()
            .disable_verification(t.insecure)
            .build();
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_idle_connections(IDLE)
            .max_idle_connections_per_host(IDLE)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_recv_response(Some(Duration::from_secs(300)))
            .tls_config(tls)
            .build()
            .new_agent();
        let authority = origin
            .split_once("://")
            .map_or(origin.as_str(), |(_, a)| a)
            .to_owned();
        Ok(Self {
            agent,
            origin,
            authority,
            user: t.user.clone(),
            pass,
            account,
            cookie: Mutex::default(),
            relogin: Mutex::default(),
            sc: OnceLock::new(),
        })
    }

    fn transport(&self, what: &str, e: ureq::Error) -> Error {
        Error::new(abi::IO, format!("vc: {what}: {} ({e})", self.account))
    }

    fn cookie(&self) -> Option<Zeroizing<String>> {
        self.cookie
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// One SOAP POST with the current session cookie; `Ok(Err(fault))` = a SOAP fault.
    fn post(&self, method: &str, inner: &str) -> Result<std::result::Result<X, Fault>> {
        let (_, r) = self.post_as(method, inner, self.cookie().as_deref().map(String::as_str))?;
        Ok(r)
    }

    /// One SOAP POST sending `cookie`; also returns a session cookie the server set. Only a
    /// successful Login's cookie becomes ours: servers hand out fresh unauthenticated session
    /// cookies on other calls (before the login, with a `NotAuthenticated` fault).
    fn post_as(&self, method: &str, inner: &str, cookie: Option<&str>) -> Result<Posted> {
        let env = Zeroizing::new(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><soapenv:Envelope \
             xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\" xmlns:xsi=\"{XSI}\">\
             <soapenv:Body><{method} xmlns=\"urn:vim25\">{inner}</{method}></soapenv:Body>\
             </soapenv:Envelope>"
        ));
        let mut req = self
            .agent
            .post(format!("{}/sdk", self.origin))
            .header("content-type", "text/xml; charset=utf-8")
            .header("soapaction", SOAP_ACTION);
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        let mut resp = req
            .send(env.as_bytes())
            .map_err(|e| self.transport(method, e))?;
        let set = resp
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("vmware_soap_session="))
            .map(|c| Zeroizing::new(c.split(';').next().unwrap_or("").to_owned()));
        let code = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(256 << 20)
            .read_to_string()
            .map_err(|e| self.transport(method, e))?;
        match parse_reply(&text) {
            Ok(x) => Ok((set, Ok(x))),
            Err(Ok(f)) => Ok((set, Err(f))),
            Err(Err(why)) => Err(Error::new(
                if code == 401 { abi::AUTH } else { abi::IO },
                format!("vc: {method}: HTTP {code}: bad reply ({why})"),
            )),
        }
    }

    /// The service content (fetched once, before the login).
    pub fn sc(&self) -> Result<&Sc> {
        if let Some(sc) = self.sc.get() {
            return Ok(sc);
        }
        let x = self
            .post(
                "RetrieveServiceContent",
                &Mo::new("ServiceInstance", "ServiceInstance").xml("_this"),
            )?
            .map_err(|f| f.error("RetrieveServiceContent"))?;
        let r = x.get("returnval").cloned().unwrap_or_default();
        let need = |k: &str| {
            r.mo(k).ok_or_else(|| {
                Error::new(
                    abi::IO,
                    format!("vc: {}: not a vSphere API ({k})", self.origin),
                )
            })
        };
        let sc = Sc {
            root: need("rootFolder")?,
            pc: need("propertyCollector")?,
            views: need("viewManager")?,
            session: need("sessionManager")?,
            files: need("fileManager")?,
            // ESXi and vCenter both have them; a missing one fails only its operations.
            disks: r.mo("virtualDiskManager").unwrap_or_default(),
            guest_ops: r.mo("guestOperationsManager").unwrap_or_default(),
        };
        Ok(self.sc.get_or_init(|| sc))
    }

    fn set_cookie(&self, c: Zeroizing<String>) {
        *self.cookie.lock().unwrap_or_else(PoisonError::into_inner) = Some(c);
    }

    /// Log in (a fresh session cookie); a refused password asks again.
    pub fn login(&self) -> Result<()> {
        let _one = self.relogin.lock().unwrap_or_else(PoisonError::into_inner);
        self.login_locked()
    }

    /// Log in again after a request sent with `failed` lost its session, unless another
    /// thread already did meanwhile (the cookie changed): one Login for parallel calls.
    fn renew(&self, failed: Option<&Zeroizing<String>>) -> Result<()> {
        let _one = self.relogin.lock().unwrap_or_else(PoisonError::into_inner);
        match self.cookie() {
            Some(now) if Some(&now) != failed => Ok(()),
            _ => self.login_locked(),
        }
    }

    /// The Login call (with `relogin` held). The old cookie stays until the new one is
    /// there: parallel calls never go out without one.
    fn login_locked(&self) -> Result<()> {
        let sm = self.sc()?.session.clone();
        let body = Zeroizing::new(format!(
            "{}{}{}",
            sm.xml("_this"),
            el("userName", &self.user),
            el("password", &self.pass)
        ));
        match self.post_as("Login", &body, None)? {
            (Some(c), Ok(_)) => {
                self.set_cookie(c);
                Ok(())
            }
            (None, Ok(_)) => Ok(()), // no new cookie: the server kept the one we have
            (_, Err(f)) if f.kind == "InvalidLogin" => Err(need_password(&self.account, true)),
            (_, Err(f)) => Err(f.error("login")),
        }
    }

    /// One call; a lost session (`NotAuthenticated`) logs in again once. Returns the
    /// `<method>Response` element.
    pub fn call(&self, method: &str, inner: &str) -> Result<X> {
        let mut used = self.cookie();
        if used.is_none() {
            self.renew(None)?;
            used = self.cookie();
        }
        match self
            .post_as(method, inner, used.as_deref().map(String::as_str))?
            .1
        {
            Ok(x) => Ok(x),
            Err(f) if f.kind == "NotAuthenticated" => {
                self.renew(used.as_ref())?;
                self.post(method, inner)?.map_err(|f| f.error(method))
            }
            Err(f) => Err(f.error(method)),
        }
    }

    /// `returnval` of a call (`None` = none).
    pub fn ret(&self, method: &str, inner: &str) -> Result<Option<X>> {
        Ok(self.call(method, inner)?.get("returnval").cloned())
    }

    /// Properties `props` of `obj`.
    pub fn props(&self, obj: &Mo, props: &[&str]) -> Result<Obj> {
        let spec = format!(
            "<specSet><propSet>{}{}</propSet><objectSet>{}<skip>false</skip></objectSet></specSet>",
            el("type", &obj.ty),
            props.iter().map(|p| el("pathSet", p)).collect::<String>(),
            obj.xml("obj"),
        );
        Ok(self.retrieve(&spec)?.into_iter().next().unwrap_or(Obj {
            mo: obj.clone(),
            props: Vec::new(),
        }))
    }

    /// Every `ty` object under `container` (recursive) with properties `props`.
    pub fn collect(&self, container: &Mo, ty: &str, props: &[&str]) -> Result<Vec<Obj>> {
        let sc = self.sc()?;
        let view = self
            .ret(
                "CreateContainerView",
                &format!(
                    "{}{}{}<recursive>true</recursive>",
                    sc.views.xml("_this"),
                    container.xml("container"),
                    el("type", ty)
                ),
            )?
            .map(|x| Mo::of(&x))
            .ok_or_else(|| Error::new(abi::IO, "vc: CreateContainerView: no view"))?;
        let spec = format!(
            "<specSet><propSet>{}{}</propSet><objectSet>{}<skip>true</skip>\
             <selectSet xsi:type=\"TraversalSpec\"><name>view</name><type>ContainerView</type>\
             <path>view</path><skip>false</skip></selectSet></objectSet></specSet>",
            el("type", ty),
            props.iter().map(|p| el("pathSet", p)).collect::<String>(),
            view.xml("obj"),
        );
        let r = self.retrieve(&spec);
        let _ = self.call("DestroyView", &view.xml("_this"));
        r
    }

    /// `RetrievePropertiesEx` + its continuations.
    fn retrieve(&self, spec: &str) -> Result<Vec<Obj>> {
        let pc = self.sc()?.pc.clone();
        let mut out = Vec::new();
        let mut page = self.ret(
            "RetrievePropertiesEx",
            &format!("{}{spec}<options/>", pc.xml("_this")),
        )?;
        while let Some(r) = page {
            out.extend(r.all("objects").map(|o| {
                Obj {
                    mo: o.mo("obj").unwrap_or_default(),
                    props: o
                        .all("propSet")
                        .filter_map(|p| Some((p.str("name").to_owned(), p.get("val")?.clone())))
                        .collect(),
                }
            }));
            page = match r.str("token") {
                "" => None,
                t => self.ret(
                    "ContinueRetrievePropertiesEx",
                    &format!("{}{}", pc.xml("_this"), el("token", t)),
                )?,
            };
        }
        Ok(out)
    }

    /// Start a `*_Task` method and wait for it (`cancelled` cancels the task); its result.
    pub fn task(&self, method: &str, inner: &str, cancelled: &dyn Fn() -> bool) -> Result<X> {
        let task = self
            .ret(method, inner)?
            .map(|x| Mo::of(&x))
            .ok_or_else(|| Error::new(abi::IO, format!("vc: {method}: no task")))?;
        let mut delay = Duration::from_millis(50);
        loop {
            let o = self.props(&task, &["info.state", "info.error", "info.result"])?;
            match o.str("info.state") {
                "success" => return Ok(o.get("info.result").cloned().unwrap_or_default()),
                "error" => {
                    let e = o.get("info.error");
                    let msg = e.map_or("", |e| e.str("localizedMessage"));
                    return Err(Fault::of(msg, e.and_then(|e| e.get("fault"))).error(method));
                }
                _ if cancelled() => {
                    let _ = self.call("CancelTask", &task.xml("_this"));
                    return Err(Error::new(abi::CANCELLED, "cancelled"));
                }
                _ => {}
            }
            std::thread::sleep(delay);
            delay = (delay * 2).min(Duration::from_secs(1));
        }
    }

    /// `url` with a guest transfer's `*` host replaced by ours.
    pub fn fix_url(&self, url: &str) -> String {
        match url.split_once("://*") {
            Some((scheme, rest)) => {
                let rest = rest.trim_start_matches(|c: char| c == ':' || c.is_ascii_digit());
                format!("{scheme}://{}{rest}", self.authority)
            }
            None => url.to_owned(),
        }
    }

    /// The session cookie, for this server's own URLs only (guest transfer URLs on an ESXi
    /// host are ticketed: the vCenter session must not leak there).
    fn cookie_for(&self, url: &str) -> Option<Zeroizing<String>> {
        url.strip_prefix(&self.origin)
            .is_some_and(|r| r.starts_with('/'))
            .then(|| self.cookie())
            .flatten()
    }

    fn http_error(&self, what: &str, code: u16) -> Error {
        let status = match code {
            401 => abi::AUTH,
            403 => abi::DENIED,
            404 => abi::NOT_FOUND,
            _ => abi::IO,
        };
        Error::new(status, format!("vc: {what}: HTTP {code}"))
    }

    /// GET `url` from byte `offset` (a range; a server ignoring it is skipped forward).
    pub fn get(&self, url: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        for retry in [true, false] {
            let mut req = self.agent.get(url);
            let used = self.cookie_for(url);
            if let Some(c) = &used {
                req = req.header("cookie", c.as_str());
            }
            if offset > 0 {
                req = req.header("range", format!("bytes={offset}-"));
            }
            let resp: Resp = req.call().map_err(|e| self.transport("download", e))?;
            let code = resp.status().as_u16();
            match code {
                200 | 206 => {
                    let mut r = resp.into_body().into_reader();
                    if code == 200 && offset > 0 {
                        std::io::copy(&mut (&mut r).take(offset), &mut std::io::sink())
                            .map_err(|e| Error::new(abi::IO, format!("vc: download: {e}")))?;
                    }
                    return Ok(Box::new(r));
                }
                // A range at / past the end.
                416 => return Ok(Box::new(std::io::empty())),
                401 if retry => self.renew(used.as_ref())?,
                _ => return Err(self.http_error("download", code)),
            }
        }
        Err(Error::new(abi::AUTH, "vc: download: login refused"))
    }

    /// PUT `len` bytes of `body` to `url`. The session is checked first (a body can't be
    /// replayed after a 401).
    pub fn put(&self, url: &str, body: &mut dyn Read, len: u64) -> Result<()> {
        self.call(
            "CurrentTime",
            &Mo::new("ServiceInstance", "ServiceInstance").xml("_this"),
        )?;
        let mut req = self
            .agent
            .put(url)
            .header("content-type", "application/octet-stream")
            .header("content-length", len.to_string());
        if let Some(c) = self.cookie_for(url) {
            req = req.header("cookie", c.as_str());
        }
        let resp = req
            .send(ureq::SendBody::from_reader(body))
            .map_err(|e| self.transport("upload", e))?;
        match resp.status().as_u16() {
            200..=299 => Ok(()),
            code => Err(self.http_error("upload", code)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_and_faults() {
        let ok = "<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" \
                  xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><soapenv:Body>\
                  <LoginResponse xmlns=\"urn:vim25\"><returnval><key>k</key>\
                  <obj type=\"Folder\">group-d1</obj></returnval></LoginResponse>\
                  </soapenv:Body></soapenv:Envelope>";
        let x = parse_reply(ok).unwrap();
        assert_eq!(x.name, "LoginResponse");
        let r = x.get("returnval").unwrap();
        assert_eq!(r.str("key"), "k");
        assert_eq!(r.mo("obj"), Some(Mo::new("Folder", "group-d1")));
        let fault = "<soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" \
                  xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"><soapenv:Body>\
                  <soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>File [ds] x was \
                  not found</faultstring><detail><FileNotFoundFault xmlns=\"urn:vim25\" \
                  xsi:type=\"FileNotFound\"><file>x</file></FileNotFoundFault></detail>\
                  </soapenv:Fault></soapenv:Body></soapenv:Envelope>";
        let f = parse_reply(fault).unwrap_err().unwrap();
        assert_eq!(f.kind, "FileNotFound");
        let e = f.error("delete");
        assert_eq!(e.status, abi::NOT_FOUND);
        assert!(
            e.msg.contains("File [ds] x was not found (FileNotFound)"),
            "{}",
            e.msg
        );
        // No xsi:type: the element name.
        let f = Fault::of(
            "",
            Some(&X {
                name: "InvalidLoginFault".into(),
                ..X::default()
            }),
        );
        assert_eq!(
            (f.kind.as_str(), f.error("x").status),
            ("InvalidLogin", abi::AUTH)
        );
        assert!(parse_reply("<a>").unwrap_err().is_err());
        assert!(parse_reply("<a/>").unwrap_err().is_err());
    }

    #[test]
    fn statuses() {
        for (k, s) in [
            ("FileAlreadyExists", abi::EXISTS),
            ("NoPermission", abi::DENIED),
            ("InvalidGuestLogin", abi::AUTH),
            ("DirectoryNotEmpty", abi::NOT_EMPTY),
            ("InvalidDatastorePath", abi::INVALID),
            ("NotSupported", abi::UNSUPPORTED),
            ("RequestCanceled", abi::CANCELLED),
            ("GuestOperationsUnavailable", abi::IO),
        ] {
            assert_eq!(status_of(k), s, "{k}");
        }
    }

    #[test]
    fn times_and_escapes() {
        assert_eq!(parse_time("1970-01-01T00:00:01Z"), Some(1_000_000_000));
        assert_eq!(parse_time("1970-01-01T00:00:01.5Z"), Some(1_500_000_000));
        assert_eq!(parse_time("1970-01-01T02:00:00+02:00"), Some(0));
        assert_eq!(
            parse_time("1970-01-01T00:00:00-01:30"),
            Some(5400 * 1_000_000_000)
        );
        assert_eq!(
            parse_time("2026-12-04T14:18:32"),
            Some(1_796_393_912 * 1_000_000_000)
        );
        assert_eq!(parse_time("nope"), None);
        assert_eq!(esc("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&apos;");
        assert_eq!(Mo::new("T", "v&").xml("o"), "<o type=\"T\">v&amp;</o>");
    }

    #[test]
    fn session_cookie_stays_on_its_server() {
        let t =
            crate::config::parse_draft("host = \"vc\"\nuser = \"u\"\npassword = \"p\"\n").unwrap();
        let cl = Client::new(&t).unwrap();
        *cl.cookie.lock().unwrap() = Some(Zeroizing::new("vmware_soap_session=x".into()));
        assert!(cl.cookie_for("https://vc:443/folder/a?dsName=d").is_some());
        for other in [
            "https://esx1:443/guestFile?id=1",
            "https://vc:4430/x",
            "https://vc:443",
        ] {
            assert!(cl.cookie_for(other).is_none(), "{other}");
        }
    }
}

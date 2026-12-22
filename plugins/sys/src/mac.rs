//! macOS: launchd jobs as `services`, app bundles as `programs`. Parsers are pure and tested on
//! every OS (fixtures captured from macOS); only `os` touches the system.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use super::{Program, Service};

/// Windows SERVICE_RUNNING / SERVICE_STOPPED, what `plan_service` toggles on.
const RUNNING: u32 = 4;
const STOPPED: u32 = 1;

/// The `services = { <pid> <last exit> <label> }` block of `launchctl print <domain>`
/// (pid 0 or `-` = not running; last exit `-` = never exited).
pub(crate) fn parse_services(out: &str, domain: &str) -> Vec<Service> {
    out.lines()
        .skip_while(|l| l.trim() != "services = {")
        .skip(1)
        .take_while(|l| l.trim() != "}")
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let pid = it.next()?.parse::<u32>().ok().filter(|&p| p > 0);
            let exit = it.next()?;
            let label = it.collect::<Vec<_>>().join(" ");
            if label.is_empty() {
                return None;
            }
            Some(Service {
                name: format!("{domain}/{label}"),
                status: match (pid, exit) {
                    (Some(p), _) => format!("Running (pid {p})"),
                    (None, "-") => "Stopped".into(),
                    (None, e) => format!("Stopped (last exit {e})"),
                },
                state: if pid.is_some() { RUNNING } else { STOPPED },
                display: label,
                domain: domain.into(),
                ..Service::default()
            })
        })
        .collect()
}

/// `<key> = <value>` at the top level of `launchctl print <service>` (one tab deep; nested
/// blocks such as `inherited environment` are skipped).
pub(crate) fn print_value<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines()
        .filter_map(|l| l.strip_prefix('\t'))
        .filter(|l| !l.starts_with(['\t', ' ']))
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(" = "))
        .map(str::trim)
}

/// Fills plist path, program and last exit from `launchctl print <service>`.
pub(crate) fn apply_detail(mut s: Service, out: &str) -> Service {
    let get = |k| print_value(out, k).unwrap_or_default().to_owned();
    s.plist = get("path");
    s.binary = get("program");
    s.last_exit = get("last exit code");
    s
}

/// `<string>` value of `<key>k</key>` in an XML plist (first match; XML entities decoded).
pub(crate) fn plist_string(xml: &str, key: &str) -> Option<String> {
    let rest = &xml[xml.find(&format!("<key>{key}</key>"))? + key.len() + 11..];
    let v = rest.trim_start().strip_prefix("<string>")?;
    Some(unescape(&v[..v.find("</string>")?]))
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';') else { break };
        let ent = &rest[1..end];
        let c = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .map(|h| u32::from_str_radix(h, 16))
                .or_else(|| ent.strip_prefix('#').map(str::parse))
                .and_then(Result::ok)
                .and_then(char::from_u32),
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// An app bundle at `path` (`/Applications/X.app`) with its Info.plist as XML ("" if unreadable).
pub(crate) fn app_program(path: &str, xml: &str) -> Program {
    let get = |k| plist_string(xml, k).unwrap_or_default();
    let stem = path.rsplit('/').next().unwrap_or(path);
    Program {
        key: path.into(),
        // The bundle's file name is what Finder shows (CFBundleName is often shorter).
        display: stem.strip_suffix(".app").unwrap_or(stem).into(),
        version: plist_string(xml, "CFBundleShortVersionString")
            .unwrap_or_else(|| get("CFBundleVersion")),
        publisher: get("NSHumanReadableCopyright"),
        bundle_id: get("CFBundleIdentifier"),
        location: path.into(),
        uninstall: "F8 moves the app to the Trash".into(),
        size_kb: 0,
    }
}

/// Only app bundles outside the sealed system volume can be trashed.
pub(crate) fn check_trashable(path: &str) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    if path.starts_with("/System/") {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "part of macOS: apps in /System/Applications cannot be removed",
        ));
    }
    match path.ends_with(".app") && path.starts_with('/') {
        true => Ok(()),
        false => Err(Error::new(ErrorKind::InvalidInput, "not an app bundle")),
    }
}

/// launchctl's error text -> io::Error (not permitted = needs administrator).
pub(crate) fn launchctl_error(target: &str, msg: &str) -> std::io::Error {
    let msg = msg.trim();
    match msg.contains("Operation not permitted") || msg.contains("Not privileged") {
        true => std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{target}: needs administrator ({msg})"),
        ),
        false => std::io::Error::other(format!("launchctl {target}: {msg}")),
    }
}

#[cfg(target_os = "macos")]
pub mod os {
    use super::super::{Program, Service, SvcAction};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    fn launchctl(args: &[&str]) -> io::Result<String> {
        let o = Command::new("/bin/launchctl")
            .args(args)
            .stdin(Stdio::null())
            .output()?;
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        match o.status.success() {
            true => Ok(text),
            false => {
                let err = String::from_utf8_lossy(&o.stderr);
                let msg = if err.trim().is_empty() { &text } else { &*err };
                Err(super::launchctl_error(
                    args.last().copied().unwrap_or(""),
                    msg,
                ))
            }
        }
    }

    /// Jobs of the user's GUI domain, then the system domain (readable without root).
    pub fn services() -> io::Result<Vec<Service>> {
        // SAFETY: getuid cannot fail and has no preconditions.
        let gui = format!("gui/{}", unsafe { libc::getuid() });
        let mut out = Vec::new();
        let mut err = None;
        for d in [gui.as_str(), "system"] {
            match launchctl(&["print", d]) {
                Ok(t) => out.extend(super::parse_services(&t, d)),
                Err(e) => err = Some(e),
            }
        }
        match (out.is_empty(), err) {
            (true, Some(e)) => Err(e),
            _ => Ok(out),
        }
    }

    pub fn service_detail(s: Service) -> Service {
        match launchctl(&["print", &s.name]) {
            Ok(t) => super::apply_detail(s, &t),
            Err(_) => s,
        }
    }

    /// Start = `kickstart`, stop = `kill SIGTERM` (a KeepAlive job is restarted by launchd).
    /// System daemons need root: refused up front, never prompts.
    pub fn service_control(target: &str, a: SvcAction) -> io::Result<()> {
        // SAFETY: geteuid cannot fail and has no preconditions.
        if target.starts_with("system/") && unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{target}: system daemons need administrator; run `sudo launchctl {}` in a terminal",
                    match a {
                        SvcAction::Start => format!("kickstart {target}"),
                        SvcAction::Stop => format!("kill SIGTERM {target}"),
                    }
                ),
            ));
        }
        match a {
            SvcAction::Start => launchctl(&["kickstart", target]),
            SvcAction::Stop => launchctl(&["kill", "SIGTERM", target]),
        }
        .map(drop)
    }

    /// Info.plist as XML: text plists as is, binary ones through `plutil`.
    fn info_xml(app: &Path) -> String {
        let p = app.join("Contents/Info.plist");
        let Ok(b) = std::fs::read(&p) else {
            return String::new();
        };
        if !b.starts_with(b"bplist") {
            return String::from_utf8_lossy(&b).into_owned();
        }
        Command::new("/usr/bin/plutil")
            .args(["-convert", "xml1", "-o", "-"])
            .arg(&p)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    }

    fn is_app(p: &Path) -> bool {
        p.extension().is_some_and(|e| e == "app") && p.is_dir()
    }

    /// `*.app` in /Applications, ~/Applications, /System/Applications and their plain
    /// subfolders (Utilities).
    pub fn programs() -> io::Result<Vec<Program>> {
        let mut roots = vec![PathBuf::from("/Applications")];
        roots.extend(std::env::var_os("HOME").map(|h| Path::new(&h).join("Applications")));
        roots.push(PathBuf::from("/System/Applications"));
        let read = |d: &Path| -> Vec<PathBuf> {
            let mut v: Vec<PathBuf> = std::fs::read_dir(d)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .collect();
            v.sort();
            v
        };
        let mut apps = Vec::new();
        for r in &roots {
            for p in read(r) {
                if is_app(&p) {
                    apps.push(p);
                } else if p.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                    apps.extend(read(&p).into_iter().filter(|q| is_app(q)));
                }
            }
        }
        Ok(apps
            .iter()
            .map(|p| super::app_program(&p.to_string_lossy(), &info_xml(p)))
            .collect())
    }

    /// Moves the bundle to the Trash (NSFileManager, like Finder; never deletes).
    pub fn uninstall(p: &Program) -> io::Result<()> {
        use objc2_foundation::{NSCocoaErrorDomain, NSFileManager, NSURL};
        super::check_trashable(&p.location)?;
        objc2::rc::autoreleasepool(|_| {
            let url = NSURL::from_file_path(&p.location)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            NSFileManager::defaultManager()
                .trashItemAtURL_resultingItemURL_error(&url, None)
                .map_err(|e| {
                    // SAFETY: Foundation's constant error domain, valid for the process lifetime.
                    let cocoa = unsafe { NSCocoaErrorDomain };
                    let msg = e.localizedDescription().to_string();
                    // NSFileWriteNoPermissionError: owned by root / another user.
                    match *e.domain() == *cocoa && e.code() == 513 {
                        true => io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("needs administrator: {msg} Drag it to the Trash in Finder."),
                        ),
                        false => io::Error::other(msg),
                    }
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUI: &str = include_str!("fixtures/launchctl_print_gui.txt");
    const SVC: &str = include_str!("fixtures/launchctl_print_service.txt");
    const PLIST: &str = include_str!("fixtures/info_plist.xml");

    #[test]
    fn parses_launchctl_domain() {
        let v = parse_services(GUI, "gui/501");
        let names: Vec<_> = v.iter().map(Service::file_name).collect();
        assert_eq!(
            names,
            [
                "com.apple.SafariHistoryServiceAgent [gui]",
                "com.apple.Finder [gui]",
                "com.apple.mdworker.shared.0B000000-0000-0000-0000-000000000000 [gui]",
                "com.example.odd [gui]",
            ]
        );
        assert_eq!(v[1].name, "gui/501/com.apple.Finder");
        assert_eq!((v[1].state, v[1].status.as_str()), (4, "Running (pid 611)"));
        assert_eq!((v[0].state, v[0].status.as_str()), (1, "Stopped"));
        assert_eq!(v[2].status, "Stopped (last exit 78)");
        assert_eq!(v[3].status, "Stopped (last exit -9)");
        assert!(parse_services("no block", "system").is_empty());
        let sys = parse_services("\tservices = {\n\t\t 1 - com.apple.x\n\t}\n", "system");
        assert_eq!(sys[0].file_name(), "com.apple.x [system]");
    }

    #[test]
    fn parses_launchctl_service() {
        assert_eq!(print_value(SVC, "state"), Some("running"));
        assert_eq!(print_value(SVC, "nope"), None);
        let s = apply_detail(parse_services(GUI, "gui/501").remove(1), SVC);
        assert_eq!(
            s.plist,
            "/System/Library/LaunchAgents/com.apple.Finder.plist"
        );
        assert_eq!(
            s.binary,
            "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
        );
        assert_eq!(s.last_exit, "(never exited)");
        let r = s.report();
        assert!(r.contains("Domain:       gui/501") && r.contains("Plist:        /System"));
        assert!(!r.contains("Start type"));
    }

    #[test]
    fn parses_info_plist() {
        assert_eq!(
            plist_string(PLIST, "CFBundleIdentifier").unwrap(),
            "com.microsoft.VSCode"
        );
        assert_eq!(plist_string(PLIST, "LSRequiresNativeExecution"), None);
        assert_eq!(plist_string(PLIST, "Missing"), None);
        let p = app_program("/Applications/Visual Studio Code.app", PLIST);
        assert_eq!(p.file_name(), "Visual Studio Code 1.96.2");
        assert_eq!(p.publisher, "Copyright \u{a9} 2024 Microsoft & Co. <MIT>");
        assert!(p.report().contains("Bundle ID:    com.microsoft.VSCode"));
        // No / unreadable Info.plist: still listed by its bundle name.
        assert_eq!(app_program("/Applications/X.app", "").file_name(), "X");
        assert_eq!(unescape("a &bogus; &#x41;&#66;&"), "a &bogus; AB&");
    }

    #[test]
    fn trash_and_errors() {
        assert!(check_trashable("/Applications/X.app").is_ok());
        for bad in ["/System/Applications/Mail.app", "/Applications", "X.app"] {
            assert!(check_trashable(bad).is_err(), "{bad}");
        }
        let e = launchctl_error(
            "system/x",
            "Operation not permitted while System Integrity...",
        );
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(e.to_string().contains("needs administrator"));
        let e = launchctl_error("gui/501/y", "Could not find service \"y\" in domain\n");
        assert_eq!(e.kind(), std::io::ErrorKind::Other);
    }
}

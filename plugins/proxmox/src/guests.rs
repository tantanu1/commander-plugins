//! Guest rows at `pve://<server>/`: their columns (from the one `/cluster/resources` call), the
//! power actions valid for their status, and a container's address (pure, no I/O).
use crate::fs::GuestInfo;
use crate::path::Guest;
use commander_plugin_abi::glue::{self, Action};
use serde_json::Value;

/// Column keys, in plugin.toml `[[vfs.columns]]` order.
#[cfg(test)]
pub const COLUMNS: [&str; 6] = ["status", "cpu", "memory", "uptime", "net_rx", "net_tx"];

/// The tab-separated raw column values of a guest row: status (text), cpu (percent), memory
/// (`used/total` bytes), uptime (seconds), net in / out (bytes).
pub fn cols(g: &GuestInfo) -> String {
    let r = &g.raw;
    let n = |k: &str| r[k].as_u64().map(|v| v.to_string()).unwrap_or_default();
    let cpu = r["cpu"]
        .as_f64()
        .map(|c| format!("{:.2}", c * 100.0))
        .unwrap_or_default();
    let mem = match (r["mem"].as_u64(), r["maxmem"].as_u64()) {
        (Some(u), Some(t)) => format!("{u}/{t}"),
        _ => String::new(),
    };
    let status = match (g.status.as_str(), r["lock"].as_str()) {
        ("stopped", Some("suspended")) => "hibernated".to_owned(),
        (s, _) => s.to_owned(),
    };
    glue::cols(&[status, cpu, mem, n("uptime"), n("netin"), n("netout")])
}

fn act(id: &str, label: &str) -> Action {
    Action::new(id, label)
}

fn confirm(a: Action) -> Action {
    Action { confirm: true, ..a }
}

/// The SSH login actions' ids.
pub const SSH_LOGIN: &str = "ssh_login";
pub const SSH_LOGOUT: &str = "ssh_logout";

/// The actions valid for `g` now (`has_login`: a CT with a saved SSH login).
pub fn actions(g: &GuestInfo, has_login: bool) -> Vec<Action> {
    if g.template {
        return Vec::new();
    }
    let hibernated = g.raw["lock"].as_str() == Some("suspended");
    let mut v = match (g.kind, g.status.as_str()) {
        (_, "running") => {
            let mut v = vec![
                act("shutdown", "Shutdown"),
                act("reboot", "Reboot"),
                confirm(act("stop", "Stop")),
            ];
            if g.kind == Guest::Qemu {
                v.push(confirm(act("hibernate", "Hibernate")));
            }
            v
        }
        (Guest::Qemu, "paused" | "suspended") => {
            vec![act("resume", "Resume"), confirm(act("stop", "Stop"))]
        }
        (Guest::Qemu, "stopped") if hibernated => vec![act("start", "Resume")],
        (_, "stopped") => vec![act("start", "Start")],
        _ => Vec::new(),
    };
    if g.kind == Guest::Lxc {
        v.push(Action {
            sep: true,
            prompt: vec!["user".into(), "password".into()],
            ..act(SSH_LOGIN, "SSH login...")
        });
        if has_login {
            v.push(act(SSH_LOGOUT, "Clear SSH login"));
        }
    }
    v
}

/// The PVE `status/<cmd>` call (+ params) of a power action.
pub fn power_call(id: &str) -> Option<(&'static str, &'static [(&'static str, &'static str)])> {
    Some(match id {
        "start" => ("start", &[]),
        "shutdown" => ("shutdown", &[]),
        "stop" => ("stop", &[]),
        "reboot" => ("reboot", &[]),
        "hibernate" => ("suspend", &[("todisk", "1")]),
        "resume" => ("resume", &[]),
        _ => return None,
    })
}

/// A container's first global IPv4 (`/nodes/{n}/lxc/{id}/interfaces`: not `lo`, not loopback /
/// link-local), without the prefix length.
pub fn ct_ipv4(ifaces: &Value) -> Option<String> {
    ifaces.as_array()?.iter().find_map(|i| {
        if i["name"].as_str() == Some("lo") {
            return None;
        }
        let ip = i["inet"].as_str()?.split('/').next()?;
        let ok = ip.parse::<std::net::Ipv4Addr>().ok()?;
        (!ok.is_loopback() && !ok.is_link_local() && !ok.is_unspecified()).then(|| ip.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn g(kind: Guest, status: &str, raw: Value) -> GuestInfo {
        GuestInfo {
            vmid: 1,
            node: "n".into(),
            kind,
            name: "x".into(),
            status: status.into(),
            template: false,
            raw,
        }
    }

    fn ids(v: &[Action]) -> Vec<String> {
        v.iter().map(|a| a.id.clone()).collect()
    }

    #[test]
    fn manifest_columns_match() {
        let m: toml::Table = toml::from_str(include_str!("../plugin.toml")).unwrap();
        let keys: Vec<&str> = m["vfs"]["columns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["key"].as_str().unwrap())
            .collect();
        assert_eq!(keys, COLUMNS);
    }

    #[test]
    fn columns() {
        let r = json!({"cpu": 0.0345, "mem": 512, "maxmem": 2048, "uptime": 99,
                       "netin": 10, "netout": 20});
        assert_eq!(
            cols(&g(Guest::Qemu, "running", r)),
            "running\t3.45\t512/2048\t99\t10\t20"
        );
        assert_eq!(
            cols(&g(Guest::Lxc, "stopped", json!({}))),
            "stopped\t\t\t\t\t"
        );
        let hib = g(Guest::Qemu, "stopped", json!({"lock": "suspended"}));
        assert!(cols(&hib).starts_with("hibernated\t"));
        assert_eq!(
            cols(&g(Guest::Lxc, "a\tb", json!({}))).split('\t').count(),
            6
        );
    }

    #[test]
    fn actions_by_status() {
        let none = json!({});
        let vm = |s: &str| ids(&actions(&g(Guest::Qemu, s, none.clone()), false));
        assert_eq!(vm("running"), ["shutdown", "reboot", "stop", "hibernate"]);
        assert_eq!(vm("stopped"), ["start"]);
        assert_eq!(vm("paused"), ["resume", "stop"]);
        assert!(vm("unknown").is_empty());
        let hib = actions(
            &g(Guest::Qemu, "stopped", json!({"lock": "suspended"})),
            false,
        );
        assert_eq!(
            (hib[0].id.as_str(), hib[0].label.as_str()),
            ("start", "Resume")
        );
        let ct = |s: &str, l| ids(&actions(&g(Guest::Lxc, s, none.clone()), l));
        assert_eq!(
            ct("running", false),
            ["shutdown", "reboot", "stop", SSH_LOGIN]
        );
        assert_eq!(ct("stopped", true), ["start", SSH_LOGIN, SSH_LOGOUT]);
        let mut tpl = g(Guest::Lxc, "stopped", none);
        tpl.template = true;
        assert!(actions(&tpl, true).is_empty(), "templates: nothing");
        let stop = actions(&g(Guest::Qemu, "running", json!({})), false);
        assert_eq!(stop[2].line(), "stop\tStop\tconfirm");
        let login = actions(&g(Guest::Lxc, "running", json!({})), false);
        assert_eq!(
            login[3].line(),
            "ssh_login\tSSH login...\tprompt=user,password\tsep"
        );
        assert_eq!(
            power_call("hibernate"),
            Some(("suspend", &[("todisk", "1")][..]))
        );
        for id in ["start", "shutdown", "stop", "reboot", "resume"] {
            assert_eq!(power_call(id).unwrap().0, id);
        }
        assert_eq!(power_call(SSH_LOGIN), None);
    }

    #[test]
    fn container_address() {
        let v = json!([
            {"name": "lo", "inet": "127.0.0.1/8"},
            {"name": "eth0", "inet6": "fe80::1/64"},
            {"name": "eth1", "inet": "169.254.3.4/16"},
            {"name": "eth2", "inet": "192.0.2.60/24", "inet6": "fd00::1/64"},
            {"name": "eth3", "inet": "10.0.0.9/8"}
        ]);
        assert_eq!(ct_ipv4(&v).as_deref(), Some("192.0.2.60"));
        assert_eq!(
            ct_ipv4(&json!([{"name": "lo", "inet": "127.0.0.1/8"}])),
            None
        );
        assert_eq!(ct_ipv4(&json!([{"name": "e", "inet": "x/8"}])), None);
        assert_eq!(ct_ipv4(&json!({})), None);
    }
}

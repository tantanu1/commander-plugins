//! Test-only servers ([`crate::fake_server`]): the in-memory SFTP tree reached either over an
//! in-process pipe ([`dial`], no SSH) or through a real SSH server on 127.0.0.1 ([`ssh_server`]).
use crate::config::Target;
pub use crate::fake_server::*;
use crate::ssh::{self, Conn};
use commander_plugin_abi as abi;
use commander_plugin_abi::glue::{Error, Result};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, OnceLock};

fn registry() -> &'static Mutex<HashMap<u16, Shared>> {
    static R: OnceLock<Mutex<HashMap<u16, Shared>>> = OnceLock::new();
    R.get_or_init(Mutex::default)
}

/// Registers `st` for [`dial`]; returns the mount authority (`u@fake:<id>`).
pub fn start(st: Shared) -> String {
    static NEXT: AtomicU16 = AtomicU16::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    registry().lock().unwrap().insert(id, st);
    format!("u@fake:{id}")
}

/// A [`crate::fs::Dial`]: SFTP over an in-process pipe to the tree registered under `t.port`.
pub fn dial(t: &Target) -> Result<Conn> {
    let st = registry().lock().unwrap().get(&t.port).cloned();
    let st = st.ok_or_else(|| Error::new(abi::IO, "fake: no such server"))?;
    ssh::rt()?.block_on(async {
        let (client, server) = tokio::io::duplex(1 << 16);
        russh_sftp::server::run(server, Srv::new(st)).await;
        let sftp = russh_sftp::client::SftpSession::new(client)
            .await
            .map_err(|e| Error::new(abi::IO, e.to_string()))?;
        Ok(Conn { sftp, ssh: None })
    })
}

/// [`crate::fake_server::ssh_server`] on the plugin's runtime; returns the port.
pub fn ssh_server(st: Shared, pass: &'static str) -> u16 {
    crate::fake_server::ssh_server(ssh::rt().unwrap(), st, pass)
}

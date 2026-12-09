//! OneDrive vfs plugin (C ABI v1): `onedrive://<account>/path` over Microsoft Graph. This file
//! maps `drive` onto the shared ABI glue; sign-in / tokens live in `auth`, HTTP in `http`.
mod auth;
mod drive;
mod http;

use commander_plugin_abi::{glue, glue::Result};
use drive::{Lister, OneDrive, SIGN_IN, Writer};
use std::io::Read;
use std::sync::Arc;

impl glue::Fs for OneDrive {
    type Error = glue::Error;
    type Lister = Lister;
    type Writer = Writer;
    const NAME: &'static str = "onedrive";

    fn open(config: &str) -> Result<Self> {
        OneDrive::open(config)
    }

    fn list(self: &Arc<Self>, dir: &str) -> Result<Lister> {
        OneDrive::list(self, dir)
    }

    fn next_batch(
        l: &mut Lister,
        cap: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<glue::Item>> {
        l.next_batch(cap, cancelled)
    }

    fn icon(l: &Lister, it: &glue::Item) -> u32 {
        match it.name != SIGN_IN {
            true => l.icon,
            false => 0,
        }
    }

    fn stat(&self, path: &str) -> Result<glue::Item> {
        OneDrive::stat(self, path)
    }

    fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        OneDrive::reader(self, path, offset)
    }

    fn writer(self: &Arc<Self>, path: &str, overwrite: bool, hint: u64) -> Result<Writer> {
        OneDrive::writer(self, path, overwrite, hint, None)
    }

    fn writer_job(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        hint: u64,
        cancelled: glue::Cancel,
    ) -> Result<Writer> {
        OneDrive::writer(self, path, overwrite, hint, Some(cancelled))
    }

    fn write(w: &mut Writer, data: &[u8]) -> Result<()> {
        w.write(data)
    }

    fn finish(w: Writer) -> Result<()> {
        w.finish()
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        OneDrive::mkdir(self, path)
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        OneDrive::remove_file(self, path)
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        OneDrive::remove_dir(self, path)
    }

    fn rename(&self, from: &str, to: &str, _cancelled: &dyn Fn() -> bool) -> Result<()> {
        OneDrive::rename(self, from, to)
    }

    fn actions(&self, path: &str) -> Result<Vec<glue::Action>> {
        Ok(match path == SIGN_IN || path.is_empty() {
            true => vec![glue::Action::new(
                "sign-in",
                "Sign in to OneDrive (opens the browser)",
            )],
            false => Vec::new(),
        })
    }

    fn run_action(
        &self,
        _path: &str,
        id: &str,
        _args: &[&str],
        cancelled: &dyn Fn() -> bool,
    ) -> Option<Result<()>> {
        (id == "sign-in").then(|| self.sign_in(cancelled).map(drop))
    }
}

commander_plugin_abi::export_vfs!(
    OneDrive,
    glue::vtable::<OneDrive>(),
    glue::commands::<OneDrive>()
);

#[cfg(test)]
mod tests;

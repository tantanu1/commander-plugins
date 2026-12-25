//! OneDrive vfs plugin (C ABI v1): `onedrive://<account>/path`. Accounts of the installed
//! OneDrive desktop client are its synced folders (`local`, plain std::fs); without the client,
//! Microsoft Graph (`drive`; sign-in / tokens in `auth`, HTTP in `http`). This file maps both
//! onto the shared ABI glue.
mod auth;
mod drive;
mod local;

use cloudauth::http;
use commander_plugin_abi::{self as abi, glue, glue::Result};
use drive::{Lister, OneDrive, SIGN_IN};
use std::io::Read;
use std::sync::Arc;

/// A Graph upload or a write into a desktop-client folder.
pub enum Writer {
    Graph(drive::Writer),
    Local(local::PartWriter),
}

impl OneDrive {
    fn any_writer(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        hint: u64,
        cancel: Option<glue::Cancel>,
    ) -> Result<Writer> {
        match self.local(path) {
            Some(p) => local::writer(&p?, overwrite, cancel).map(Writer::Local),
            None => OneDrive::writer(self, path, overwrite, hint, cancel).map(Writer::Graph),
        }
    }
}

impl glue::Fs for OneDrive {
    type Error = glue::Error;
    type Lister = Lister;
    type Writer = Writer;
    const NAME: &'static str = "onedrive";

    fn open(config: &str) -> Result<Self> {
        OneDrive::open(config)
    }

    fn list(self: &Arc<Self>, dir: &str) -> Result<Lister> {
        match self.local(dir) {
            Some(p) => Ok(Lister::ready(self, local::list(&p?)?)),
            None => OneDrive::list(self, dir),
        }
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
        match self.local(path) {
            Some(p) => local::stat(&p?),
            None => OneDrive::stat(self, path),
        }
    }

    fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        match self.local(path) {
            Some(p) => local::reader(&p?, offset),
            None => OneDrive::reader(self, path, offset, None),
        }
    }

    fn reader_job(
        &self,
        path: &str,
        offset: u64,
        cancelled: glue::Cancel,
    ) -> Result<Box<dyn Read + Send>> {
        match self.local(path) {
            Some(p) => local::reader(&p?, offset),
            None => OneDrive::reader(self, path, offset, Some(cancelled)),
        }
    }

    fn writer(self: &Arc<Self>, path: &str, overwrite: bool, hint: u64) -> Result<Writer> {
        self.any_writer(path, overwrite, hint, None)
    }

    fn writer_job(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        hint: u64,
        cancelled: glue::Cancel,
    ) -> Result<Writer> {
        self.any_writer(path, overwrite, hint, Some(cancelled))
    }

    fn write(w: &mut Writer, data: &[u8]) -> Result<()> {
        match w {
            Writer::Graph(w) => w.write(data),
            Writer::Local(w) => w.write(data),
        }
    }

    fn finish(w: Writer) -> Result<()> {
        match w {
            Writer::Graph(w) => w.finish(),
            Writer::Local(w) => w.finish(),
        }
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        match self.local(path) {
            Some(p) => local::mkdir(&p?),
            None => OneDrive::mkdir(self, path),
        }
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        match self.local(path) {
            Some(p) => local::remove_file(&p?),
            None => OneDrive::remove_file(self, path),
        }
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        match self.local(path) {
            // the account folder itself: the client owns it
            Some(_) if self.is_local_root(path) => Err(glue::Error::new(
                abi::INVALID,
                "onedrive: a OneDrive app folder: sign out in the OneDrive app",
            )),
            Some(p) => local::remove_dir(&p?),
            None => OneDrive::remove_dir(self, path),
        }
    }

    fn rename(&self, from: &str, to: &str, _cancelled: &dyn Fn() -> bool) -> Result<()> {
        match (self.local(from), self.local(to)) {
            _ if self.is_local_root(from) || self.is_local_root(to) => Err(glue::Error::new(
                abi::INVALID,
                "onedrive: a OneDrive app folder: rename it in the OneDrive app",
            )),
            (Some(a), Some(b)) => local::rename(&a?, &b?),
            (None, None) => OneDrive::rename(self, from, to),
            _ => Err(glue::Error::new(
                abi::UNSUPPORTED,
                "onedrive: between the OneDrive app folder and a signed-in account: copy instead",
            )),
        }
    }

    fn actions(&self, path: &str) -> Result<Vec<glue::Action>> {
        // The app folders hide <Sign in>: their right-click still offers it (other accounts).
        Ok(
            match path == SIGN_IN || path.is_empty() || self.is_local_root(path) {
                true => vec![glue::Action::new(
                    "sign-in",
                    "Sign in to OneDrive (opens the browser)",
                )],
                false => Vec::new(),
            },
        )
    }

    fn run_action(
        &self,
        _path: &str,
        id: &str,
        _args: &[&str],
        cancelled: &dyn Fn() -> bool,
        _job: &commander_plugin_abi::Job,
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

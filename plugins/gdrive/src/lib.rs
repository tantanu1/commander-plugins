//! Google Drive vfs plugin (C ABI v1): `gdrive://<account>/path` over the Drive API v3
//! (`drive`; sign-in / tokens in `auth`, HTTP in `http`). This file maps it onto the shared
//! ABI glue.
mod auth;
mod drive;

use cloudauth::http;
use commander_plugin_abi::{glue, glue::Result};
use drive::{GDrive, Lister, SIGN_IN, Writer};
use std::io::Read;
use std::sync::Arc;

impl glue::Fs for GDrive {
    type Error = glue::Error;
    type Lister = Lister;
    type Writer = Writer;
    const NAME: &'static str = "gdrive";

    fn open(config: &str) -> Result<Self> {
        GDrive::open(config)
    }

    fn list(self: &Arc<Self>, dir: &str) -> Result<Lister> {
        GDrive::list(self, dir)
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
        GDrive::stat(self, path)
    }

    fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        GDrive::reader(self, path, offset, None)
    }

    fn reader_job(
        &self,
        path: &str,
        offset: u64,
        cancelled: glue::Cancel,
    ) -> Result<Box<dyn Read + Send>> {
        GDrive::reader(self, path, offset, Some(cancelled))
    }

    fn writer(self: &Arc<Self>, path: &str, overwrite: bool, _hint: u64) -> Result<Writer> {
        GDrive::writer(self, path, overwrite, None)
    }

    fn writer_job(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        _hint: u64,
        cancelled: glue::Cancel,
    ) -> Result<Writer> {
        GDrive::writer(self, path, overwrite, Some(cancelled))
    }

    fn write(w: &mut Writer, data: &[u8]) -> Result<()> {
        w.write(data)
    }

    fn finish(w: Writer) -> Result<()> {
        w.finish()
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        GDrive::mkdir(self, path)
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        GDrive::remove_file(self, path)
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        GDrive::remove_dir(self, path)
    }

    fn rename(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        GDrive::rename(self, from, to, cancelled)
    }

    fn copy(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Option<Result<()>> {
        Some(GDrive::copy(self, from, to, cancelled))
    }

    fn properties(&self, path: &str, cancelled: &dyn Fn() -> bool) -> Option<Result<glue::Props>> {
        GDrive::properties(self, path, cancelled)
    }

    fn actions(&self, path: &str) -> Result<Vec<glue::Action>> {
        Ok(match path == SIGN_IN || path.is_empty() {
            true => vec![glue::Action::new(
                "sign-in",
                "Sign in to Google Drive (opens the browser)",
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
        _job: &commander_plugin_abi::Job,
    ) -> Option<Result<()>> {
        (id == "sign-in").then(|| self.sign_in(cancelled).map(drop))
    }
}

// vtable_ext: `properties` (its `dir_size` answers UNSUPPORTED: the host walks the listing).
commander_plugin_abi::export_vfs!(
    GDrive,
    glue::vtable_ext::<GDrive>(),
    glue::commands::<GDrive>()
);

#[cfg(test)]
mod tests;

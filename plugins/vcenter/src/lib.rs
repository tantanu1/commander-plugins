//! VMware vCenter / ESXi vfs plugin (C ABI v1): `vc://` lists the `vc.toml` bookmarks,
//! `vc://<name>/` that server's datacenters, each with `datastores/` (datastore files) and
//! `vms/` (each VM's files and, with VMware Tools running, its guest file system). vSphere Web
//! Services (SOAP) + the `/folder` HTTP file endpoint over HTTPS. This file only maps `fs` onto
//! the shared ABI glue.
mod config;
mod fs;
mod soap;

use commander_plugin_abi::glue::{self, Item, Result};
use fs::{Lister, Vc, Writer};
use std::io::Read;
use std::sync::Arc;

impl glue::Fs for Vc {
    type Error = glue::Error;
    type Lister = Lister;
    type Writer = Writer;
    const NAME: &'static str = "vcenter";

    fn open(config: &str) -> Result<Self> {
        Vc::open(config)
    }

    fn list(self: &Arc<Self>, dir: &str) -> Result<Lister> {
        Vc::list(self, dir)
    }

    fn next_batch(l: &mut Lister, cap: usize, _: &dyn Fn() -> bool) -> Result<Vec<Item>> {
        Ok(l.by_ref().take(cap).collect())
    }

    fn stat(&self, path: &str) -> Result<Item> {
        Vc::stat(self, path)
    }

    fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        Vc::reader(self, path, offset)
    }

    fn writer(self: &Arc<Self>, path: &str, overwrite: bool, hint: u64) -> Result<Writer> {
        Vc::writer(self, path, overwrite, hint, Box::new(|| false))
    }

    fn writer_job(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        hint: u64,
        c: glue::Cancel,
    ) -> Result<Writer> {
        Vc::writer(self, path, overwrite, hint, c)
    }

    fn write(w: &mut Writer, data: &[u8]) -> Result<()> {
        w.write(data)
    }

    fn finish(w: Writer) -> Result<()> {
        w.finish()
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        Vc::mkdir(self, path)
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        Vc::remove_file(self, path)
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        Vc::remove_dir(self, path)
    }

    fn rename(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        Vc::rename(self, from, to, cancelled)
    }
}

commander_plugin_abi::export_vfs!(Vc, glue::vtable::<Vc>());

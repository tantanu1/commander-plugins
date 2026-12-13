//! Proxmox VE vfs plugin (C ABI v1): `pve://` lists the `pve.toml` bookmarks, `pve://<name>/`
//! lists that cluster's guests (each folder = the guest's own file system) and `_storage`
//! (nodes, storage content, VM / container disks). API over HTTPS (ticket
//! or API token), raw volume bytes over the system `ssh`. This file only maps `fs` onto the
//! shared ABI glue.
mod api;
mod config;
mod fs;
mod guests;
mod logins;
mod path;
mod ssh;
mod top;

use commander_plugin_abi::glue::{self, Item, Result};
use commander_plugin_abi::iofs::SharedFlag;
use fs::{Lister, Pve, Writer};
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

impl glue::Fs for Pve {
    type Error = glue::Error;
    type Lister = Lister;
    type Writer = Writer;
    const NAME: &'static str = "proxmox";

    fn open(config: &str) -> Result<Self> {
        Pve::open(config)
    }

    fn list(self: &Arc<Self>, dir: &str) -> Result<Lister> {
        Pve::list(self, dir)
    }

    fn next_batch(l: &mut Lister, cap: usize, _: &dyn Fn() -> bool) -> Result<Vec<Item>> {
        Ok(l.next_batch(cap))
    }

    fn icon(l: &Lister, item: &Item) -> u32 {
        l.icon(item)
    }

    fn stat(&self, path: &str) -> Result<Item> {
        Pve::stat(self, path)
    }

    fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        Pve::reader(self, path, offset, None)
    }

    fn reader_job(&self, path: &str, offset: u64, c: glue::Cancel) -> Result<Box<dyn Read + Send>> {
        Pve::reader(self, path, offset, Some(c))
    }

    fn writer(self: &Arc<Self>, path: &str, overwrite: bool, _: u64) -> Result<Writer> {
        Pve::writer(self, path, overwrite, Box::new(|| false))
    }

    fn writer_job(
        self: &Arc<Self>,
        path: &str,
        overwrite: bool,
        _: u64,
        c: glue::Cancel,
    ) -> Result<Writer> {
        Pve::writer(self, path, overwrite, c)
    }

    fn write(w: &mut Writer, data: &[u8]) -> Result<()> {
        w.write(data)
    }

    fn finish(w: Writer) -> Result<()> {
        w.finish()
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        Pve::mkdir(self, path)
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        Pve::remove_file(self, path)
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        Pve::remove_dir(self, path)
    }

    fn rename(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        Pve::rename(self, from, to, cancelled)
    }

    fn dir_size(
        &self,
        path: &str,
        cancelled: &dyn Fn() -> bool,
        _: &dyn Fn(u64),
    ) -> Option<Result<(u64, u64)>> {
        // ponytail: no progress (one listing / one remote command).
        with_cancel(cancelled, |c| Pve::dir_size(self, path, c))
    }

    fn properties(&self, path: &str, cancelled: &dyn Fn() -> bool) -> Option<Result<glue::Props>> {
        with_cancel(cancelled, |c| Pve::properties(self, path, c))
    }

    fn actions(&self, path: &str) -> Result<Vec<glue::Action>> {
        Pve::actions(self, path)
    }

    fn run_action(
        &self,
        path: &str,
        id: &str,
        args: &[&str],
        cancelled: &dyn Fn() -> bool,
        _job: &commander_plugin_abi::Job,
    ) -> Option<Result<()>> {
        Pve::run_action(self, path, id, args, cancelled)
    }
}

/// Runs `f` on a scoped thread while this one polls the host's `cancelled` (not `Send`) into a
/// flag `f` can hand to a guest shell.
fn with_cancel<T: Send>(cancelled: &dyn Fn() -> bool, f: impl FnOnce(SharedFlag) -> T + Send) -> T {
    let flag = Arc::new(AtomicBool::new(cancelled()));
    let shared: SharedFlag = flag.clone();
    std::thread::scope(|s| {
        let h = s.spawn(move || f(shared));
        while !h.is_finished() {
            if cancelled() {
                flag.store(true, Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        h.join().unwrap_or_else(|p| std::panic::resume_unwind(p))
    })
}

commander_plugin_abi::export_vfs!(Pve, glue::vtable_ext::<Pve>(), glue::commands::<Pve>());

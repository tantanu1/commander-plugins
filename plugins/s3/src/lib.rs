//! S3 vfs plugin (C ABI v1). Mount `s3://` (bucket list) or `s3://bucket/...`; the gcs plugin
//! (a manifest only) mounts `gs://` with this same library (Google Cloud Storage, `config::Flavor`).
//! This file only maps `fs` onto the shared ABI glue (`commander_plugin_abi::glue`); S3
//! semantics live in `fs`, HTTP/signing in `client`/`sign`.
mod client;
mod config;
mod download;
mod fs;
mod google;
mod settings;
mod sign;
mod verify;
mod xml;

use client::{Error, Result};
pub(crate) use commander_plugin_abi::lock;
use commander_plugin_abi::{self as abi, glue};
use fs::{Item, Lister, S3, Writer};
use std::io::Read;
use std::sync::{Arc, Condvar, MutexGuard, PoisonError};
use std::time::Duration;

/// `cv.wait_timeout`, going on if a thread panicked holding the lock.
pub(crate) fn wait_timeout<'a, T>(
    cv: &Condvar,
    g: MutexGuard<'a, T>,
    t: Duration,
) -> MutexGuard<'a, T> {
    cv.wait_timeout(g, t)
        .unwrap_or_else(PoisonError::into_inner)
        .0
}

impl From<Error> for glue::Error {
    fn from(e: Error) -> Self {
        glue::Error::new(e.status, e.msg)
    }
}

impl From<Item> for glue::Item {
    fn from(it: Item) -> Self {
        glue::Item {
            name: it.name,
            kind: if it.dir {
                abi::KIND_DIR
            } else {
                abi::KIND_FILE
            },
            size: it.size,
            mtime: it.mtime,
            link: false,
            ..Default::default()
        }
    }
}

impl glue::Fs for S3 {
    type Error = Error;
    type Lister = Lister;
    type Writer = Writer;
    const NAME: &'static str = "s3";

    fn open(config: &str) -> Result<Self> {
        S3::open(config)
    }

    fn list(self: &Arc<Self>, dir: &str) -> Result<Lister> {
        S3::list(self, dir)
    }

    fn next_batch(
        l: &mut Lister,
        cap: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<glue::Item>> {
        Ok(l.next_batch(cap, cancelled)?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    fn icon(l: &Lister, it: &glue::Item) -> u32 {
        // `<New connection>` stays a plain folder.
        match it.kind == abi::KIND_DIR && it.name != fs::NEW_CONNECTION {
            true => l.icon,
            false => 0,
        }
    }

    fn stat(&self, path: &str) -> Result<glue::Item> {
        S3::stat(self, path).map(Into::into)
    }

    fn reader(&self, path: &str, offset: u64) -> Result<Box<dyn Read + Send>> {
        S3::reader(self, path, offset, None)
    }

    fn reader_job(&self, path: &str, offset: u64, c: glue::Cancel) -> Result<Box<dyn Read + Send>> {
        S3::reader(self, path, offset, Some(c))
    }

    fn writer(self: &Arc<Self>, path: &str, overwrite: bool, hint: u64) -> Result<Writer> {
        S3::writer(self, path, overwrite, hint)
    }

    fn write(w: &mut Writer, data: &[u8]) -> Result<()> {
        w.write(data)
    }

    fn finish(w: Writer) -> Result<()> {
        w.finish()
    }

    fn mkdir(&self, path: &str) -> Result<()> {
        S3::mkdir(self, path)
    }

    fn remove_file(&self, path: &str) -> Result<()> {
        S3::remove_file(self, path)
    }

    fn remove_dir(&self, path: &str) -> Result<()> {
        S3::remove_dir(self, path)
    }

    fn rename(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Result<()> {
        S3::rename(self, from, to, cancelled, &|_, _| {})
    }

    fn rename_progress(
        &self,
        from: &str,
        to: &str,
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64, u64),
    ) -> Result<()> {
        S3::rename(self, from, to, cancelled, progress)
    }

    fn remove_tree(
        &self,
        path: &str,
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64, u64),
    ) -> Option<Result<()>> {
        Some(S3::remove_tree(self, path, cancelled, progress))
    }

    fn copy(&self, from: &str, to: &str, cancelled: &dyn Fn() -> bool) -> Option<Result<()>> {
        Some(S3::copy(self, from, to, cancelled))
    }

    fn public_url(&self, path: &str) -> Option<String> {
        S3::public_url(self, path)
    }

    fn dir_size(
        &self,
        path: &str,
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64),
    ) -> Option<Result<(u64, u64)>> {
        Some(S3::dir_size(self, path, cancelled, progress))
    }

    fn properties(&self, path: &str, cancelled: &dyn Fn() -> bool) -> Option<Result<glue::Props>> {
        Some(S3::properties(self, path, cancelled))
    }
}

commander_plugin_abi::export_vfs!(S3, glue::vtable_ext::<S3>());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_and_open() {
        let e: glue::Error = Error::new(abi::AUTH, "no creds").into();
        assert_eq!((e.status, e.msg.as_str()), (abi::AUTH, "no creds"));
        let file = Item {
            name: "k".into(),
            dir: false,
            size: 5,
            mtime: Some(1),
        };
        let g: glue::Item = file.into();
        assert_eq!((g.kind, g.size, g.mtime), (abi::KIND_FILE, 5, Some(1)));
        let dir = Item {
            name: "d".into(),
            dir: true,
            size: 0,
            mtime: None,
        };
        assert_eq!(glue::Item::from(dir).kind, abi::KIND_DIR);
        let bad = <S3 as glue::Fs>::open("http://x");
        assert_eq!(bad.err().map(|e| e.status), Some(abi::INVALID));
    }
}

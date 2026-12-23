//! F8 on a folder in one call (B89, glue `remove_tree`), like `aws s3 rm --recursive`: the
//! listing streams into batches of [`BATCH`] keys, deleted while the listing goes on (S3: one
//! DeleteObjects per batch, several batches at once; GCS: single DELETEs, `parallel_files` at
//! once - its XML API has no multi-object delete). ~1000x fewer requests than the host's walk
//! (a listing per folder + a HEAD, DELETE and marker check per object). Only keys under the
//! prefix are ever deleted: a listed key outside it stops everything.
use super::mv::{BATCH, Listed, cancel_error, named, outside_msg, poll_until_done, push, take};
use super::{Flavor, Store, lock};
use crate::client::{Error, Result};
use commander_plugin_abi as abi;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, mpsc};

/// DeleteObjects requests in flight at once (the aws cli's `max_concurrent_requests` is 10).
const S3_BATCHES: usize = 10;

impl Store {
    /// Every key of `b` under `pre` (`dir/`: never "" nor without its trailing `/`, so `a/b`
    /// never reaches `a/bc`). A cancel or the first failure stops new deletes; deletes on the
    /// wire end. `progress(objects deleted, objects listed so far)` from the calling thread.
    /// Errors say how many went and name the keys that did not; nothing listed = NOT_FOUND.
    pub(super) fn remove_tree(
        &self,
        b: &str,
        pre: &str,
        cancelled: &dyn Fn() -> bool,
        progress: &dyn Fn(u64, u64),
    ) -> Result<()> {
        let scheme = self.c.flavor().scheme();
        if pre.len() < 2 || !pre.ends_with('/') || pre.starts_with('/') {
            let msg = format!("{scheme}: {b}/{pre}: not a folder prefix");
            return Err(Error::new(abi::INVALID, msg));
        }
        let files = self.tuning().files;
        // (batches at once, single DELETEs at once per batch)
        let (batches, singles) = match self.c.flavor() {
            Flavor::S3 => {
                let n = files.clamp(1, S3_BATCHES);
                (n, files.div_ceil(n)) // singles only on a server without DeleteObjects
            }
            Flavor::Gcs => (1, files),
        };
        let stop = &AtomicBool::new(false);
        let (listed, gone) = (&AtomicU64::new(0), &AtomicU64::new(0));
        let listing: &Mutex<Listed> = &Mutex::default();
        let stuck = &Mutex::new(Vec::new());
        let (tx, rx) = mpsc::sync_channel::<Vec<String>>(batches);
        let rx = &Mutex::new(rx);
        std::thread::scope(|s| {
            let mut hs = vec![s.spawn(move || {
                let mut batch = Vec::with_capacity(BATCH);
                let end = self.stream_listing(b, pre, stop, |o| {
                    listed.fetch_add(1, Relaxed);
                    batch.push(o.key);
                    batch.len() < BATCH || push(&tx, std::mem::take(&mut batch), stop)
                });
                *lock(listing) = match end {
                    Listed::All if !batch.is_empty() && !push(&tx, batch, stop) => Listed::Stopped,
                    end => end,
                };
            })];
            for _ in 0..batches {
                hs.push(s.spawn(move || {
                    while !stop.load(Relaxed) {
                        let Ok(batch) = lock(rx).recv() else { break };
                        let keys: Vec<&str> = batch.iter().map(String::as_str).collect();
                        let (n, failed) = self.delete_keys(b, &keys, singles, stop);
                        gone.fetch_add(n as u64, Relaxed);
                        if !failed.is_empty() {
                            lock(stuck).extend(failed);
                            stop.store(true, Relaxed);
                        }
                    }
                }));
            }
            poll_until_done(&hs, stop, cancelled, || {
                progress(gone.load(Relaxed), listed.load(Relaxed))
            });
        });
        let (gone, listed) = (gone.load(Relaxed), listed.load(Relaxed));
        progress(gone, listed);
        lock(&self.dirs).clear(); // it and anything cached below it are gone
        let k = pre.trim_end_matches('/');
        let stuck = take(stuck);
        let (all_listed, list_err, outside) = take(listing).split();
        if all_listed && gone == listed && stuck.is_empty() {
            if listed == 0 {
                let msg = format!("{scheme}: {b}/{k}: not found");
                return Err(Error::new(abi::NOT_FOUND, msg));
            }
            self.keep_parent(b, k);
            return Ok(());
        }
        if gone > 0 {
            self.keep_parent(b, k);
        }
        let of = match all_listed {
            true => format!(" of {listed}"),
            false => String::new(),
        };
        let mut msg = format!(
            "{scheme}: deleted {gone}{of} objects under {b}/{pre}; the rest are still there"
        );
        if let Some(e) = &list_err {
            msg += &format!("\nlisting failed: {}", e.msg);
        }
        if let Some(key) = &outside {
            msg += &format!("\n{}", outside_msg(key, pre));
        }
        if !stuck.is_empty() {
            msg += &format!("\nnot deleted:{}", named(&stuck, stuck.len()));
        }
        let status = match (stuck.first(), list_err, outside) {
            (Some((_, e)), ..) => e.status,
            (None, Some(e), _) => e.status,
            (None, None, Some(_)) => abi::IO,
            (None, None, None) => cancel_error().status,
        };
        Err(Error::new(status, msg))
    }
}

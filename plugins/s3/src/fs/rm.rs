//! F8 on a folder in one call (B89, glue `remove_tree`), like `aws s3 rm --recursive`: the
//! listing streams into batches of [`BATCH`] keys, deleted while the listing goes on (S3: one
//! DeleteObjects per batch, several batches at once; GCS: single DELETEs, `parallel_files` at
//! once - its XML API has no multi-object delete). ~1000x fewer requests than the host's walk
//! (a listing per folder + a HEAD, DELETE and marker check per object). Only keys under the
//! prefix are ever deleted: a listed key outside it stops everything.
use super::mv::{BATCH, POLL, cancel_error, named, push, take};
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
        let listing_done = &AtomicBool::new(false);
        let list_err: &Mutex<Option<Error>> = &Mutex::new(None);
        let outside: &Mutex<Option<String>> = &Mutex::new(None);
        let stuck = &Mutex::new(Vec::new());
        let (tx, rx) = mpsc::sync_channel::<Vec<String>>(batches);
        let rx = &Mutex::new(rx);
        std::thread::scope(|s| {
            let mut hs = vec![s.spawn(move || {
                let mut token = None;
                let mut batch = Vec::with_capacity(BATCH);
                while !stop.load(Relaxed) {
                    let page = match self.page_until(b, pre, token.as_deref(), stop) {
                        Ok(p) => p,
                        Err(e) => {
                            *lock(list_err) = Some(e);
                            stop.store(true, Relaxed);
                            return;
                        }
                    };
                    for o in page.files {
                        // the server ignored the prefix (a broken proxy?): delete nothing more
                        if !o.key.starts_with(pre) {
                            *lock(outside) = Some(o.key);
                            stop.store(true, Relaxed);
                            return;
                        }
                        listed.fetch_add(1, Relaxed);
                        batch.push(o.key);
                        if batch.len() == BATCH && !push(&tx, std::mem::take(&mut batch), stop) {
                            return;
                        }
                    }
                    token = page.next;
                    if token.is_none() {
                        if batch.is_empty() || push(&tx, batch, stop) {
                            listing_done.store(true, Relaxed);
                        }
                        return;
                    }
                }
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
            while !hs.iter().all(|h| h.is_finished()) {
                if cancelled() {
                    stop.store(true, Relaxed);
                }
                progress(gone.load(Relaxed), listed.load(Relaxed));
                std::thread::sleep(POLL);
            }
        });
        let (gone, listed) = (gone.load(Relaxed), listed.load(Relaxed));
        progress(gone, listed);
        lock(&self.dirs).clear(); // it and anything cached below it are gone
        let k = pre.trim_end_matches('/');
        let (stuck, list_err, outside) = (take(stuck), take(list_err), take(outside));
        let all_listed = listing_done.load(Relaxed);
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
            msg += &format!("\nthe server listed {key:?}, which is not under {pre:?}: stopped");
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

//! In-memory [`Session`] for the plugin-layer tests (no network): shares of `path -> None (dir)
//! | Some(bytes)`, plus knobs that make the next calls fail (or drop the "connection").
use crate::fs::{Batches, Fail, ReadAt, Session, Upload, Xfer};
use commander_plugin_abi as abi;
use commander_plugin_abi::glue::{Error, Item, Result};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

type Tree = BTreeMap<String, Option<Vec<u8>>>;

#[derive(Default)]
pub struct State {
    pub shares: BTreeMap<String, Tree>,
    /// Renames fail with DENIED.
    pub rename_fail: bool,
    /// Creates fail with DENIED.
    pub create_fail: bool,
    /// Stats fail with IO.
    pub stat_fail: bool,
    /// The next N stats fail with IO (server still away).
    pub stat_down: usize,
    /// The next N creates find their name taken (someone else's file appears there).
    pub squat: usize,
    /// Connection epoch: a handle opened before a drop fails `lost`.
    pub epoch: u64,
    /// Each read / write reaching past the first of these file offsets drops the connection
    /// and uses it up (a write lands the bytes before it first).
    pub cut: Vec<u64>,
    /// The next call of each named op drops the connection: "checkpoint", "finish", "rename"
    /// (nothing renamed) and "renamed" (renamed, the answer lost).
    pub drop_on: Vec<&'static str>,
    /// ...and deletes the file being read / written.
    pub vanish: bool,
    /// The next N reopens / resumes fail `lost` (server still away).
    pub down: usize,
    /// Reopens + resumes so far.
    pub reopens: usize,
    /// Every read_at as (offset, len).
    pub reads: Vec<(u64, u64)>,
}

fn err(st: abi::Status, share: &str, p: &str) -> Error {
    Error::new(st, format!("fake: {share}/{p}"))
}

fn lost(share: &str, p: &str) -> Fail {
    Fail {
        err: err(abi::IO, share, p),
        lost: true,
    }
}

fn parent(p: &str) -> &str {
    p.rsplit_once('/').map_or("", |(d, _)| d)
}

impl State {
    pub fn add_share(&mut self, name: &str) {
        self.shares.insert(name.into(), Tree::new());
    }

    pub fn put(&mut self, share: &str, p: &str, data: &[u8]) {
        self.shares
            .get_mut(share)
            .unwrap()
            .insert(p.into(), Some(data.to_vec()));
    }

    /// Every entry as `share/path`.
    pub fn paths(&self) -> Vec<String> {
        let all = self
            .shares
            .iter()
            .flat_map(|(s, t)| t.keys().map(move |p| format!("{s}/{p}")));
        all.collect()
    }

    fn tree(&mut self, share: &str) -> Result<&mut Tree> {
        self.shares
            .get_mut(share)
            .ok_or_else(|| err(abi::NOT_FOUND, share, ""))
    }

    /// The parent of `p` is an existing dir.
    /// Drop the connection if `cut` lies before `end`: true = dropped (`vanish` deletes `p`).
    fn cut(&mut self, share: &str, p: &str, end: u64) -> bool {
        match self.cut.first() {
            Some(&c) if c < end => {
                self.cut.remove(0);
                self.epoch += 1;
                if self.vanish {
                    self.shares.get_mut(share).map(|t| t.remove(p));
                }
                true
            }
            _ => false,
        }
    }

    /// Whether `op` drops the connection now (named in `drop_on`; used up).
    fn drops(&mut self, op: &str) -> bool {
        let at = self.drop_on.iter().position(|o| *o == op);
        at.map(|i| self.drop_on.remove(i)).is_some_and(|_| {
            self.epoch += 1;
            true
        })
    }

    /// A reopen / resume: counted, maybe refused `lost`.
    fn reopen(&mut self, share: &str, p: &str) -> Xfer<()> {
        self.reopens += 1;
        match self.down {
            0 => Ok(()),
            _ => {
                self.down -= 1;
                Err(lost(share, p))
            }
        }
    }

    /// The file `p` (`NOT_FOUND` if gone or a dir).
    pub fn file(&mut self, share: &str, p: &str) -> Result<&mut Vec<u8>> {
        match self.tree(share)?.get_mut(p) {
            Some(Some(d)) => Ok(d),
            _ => Err(err(abi::NOT_FOUND, share, p)),
        }
    }

    fn dir_ok(&mut self, share: &str, p: &str) -> Result<&mut Tree> {
        let t = self.tree(share)?;
        match parent(p) {
            "" => Ok(t),
            d if t.get(d) == Some(&None) => Ok(t),
            _ => Err(err(abi::NOT_FOUND, share, p)),
        }
    }
}

#[derive(Clone, Default)]
pub struct Fake {
    pub st: Arc<Mutex<State>>,
}

impl Fake {
    fn with<T, E>(
        &self,
        f: impl FnOnce(&mut State) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        f(&mut self.st.lock().unwrap())
    }
}

impl Session for Fake {
    fn shares(&self) -> Result<Vec<String>> {
        self.with(|s| Ok(s.shares.keys().cloned().collect()))
    }

    /// Batches of 2 (a listing spans several server answers).
    fn list(&self, share: &str, dir: &str) -> Result<Box<dyn Batches>> {
        let me = self.clone();
        let t = self.with(|s| s.tree(share).cloned())?;
        if !dir.is_empty() && t.get(dir) != Some(&None) {
            return Err(err(abi::NOT_FOUND, share, dir));
        }
        let items = t.keys().filter(|p| parent(p) == dir && !p.is_empty());
        let names = items.map(|p| p.rsplit('/').next().unwrap_or(p).to_owned());
        let full = |n: &str| match dir {
            "" => n.to_owned(),
            d => format!("{d}/{n}"),
        };
        let all = names
            .collect::<Vec<_>>()
            .into_iter()
            .map(|n| me.stat(share, &full(&n)).map(|i| Item { name: n, ..i }))
            .collect::<Result<Vec<_>>>()?;
        let batches: Vec<Vec<Item>> = all.chunks(2).map(<[Item]>::to_vec).collect();
        Ok(Box::new(batches.into_iter()))
    }

    fn stat(&self, share: &str, p: &str) -> Result<Item> {
        self.with(|s| {
            if s.stat_fail || s.stat_down > 0 {
                s.stat_down = s.stat_down.saturating_sub(1);
                return Err(err(abi::IO, share, p));
            }
            let t = s.tree(share)?;
            match (p, t.get(p)) {
                ("", _) | (_, Some(None)) => Ok(Item::dir("")),
                (_, Some(Some(d))) => Ok(Item {
                    name: String::new(),
                    kind: abi::KIND_FILE,
                    size: d.len() as u64,
                    mtime: Some(0),
                    link: false,
                    ..Default::default()
                }),
                (_, None) => Err(err(abi::NOT_FOUND, share, p)),
            }
        })
    }

    fn open(&self, share: &str, p: &str) -> Result<Box<dyn ReadAt>> {
        let (size, epoch) =
            self.with(|s| Ok::<_, Error>((s.file(share, p)?.len() as u64, s.epoch)))?;
        Ok(Box::new(Rd {
            fake: self.clone(),
            share: share.into(),
            path: p.into(),
            size,
            epoch,
        }))
    }

    fn create(&self, share: &str, p: &str, _inflight: usize) -> Result<Box<dyn Upload>> {
        let epoch = self.with(|s| {
            if s.create_fail {
                return Err(err(abi::DENIED, share, p));
            }
            let squat = s.squat > 0;
            s.squat = s.squat.saturating_sub(1);
            let t = s.dir_ok(share, p)?;
            if squat || t.contains_key(p) {
                t.entry(p.into()).or_insert(Some(b"squatter".to_vec()));
                return Err(err(abi::EXISTS, share, p));
            }
            t.insert(p.into(), Some(Vec::new()));
            Ok(s.epoch)
        })?;
        Ok(Box::new(Up {
            fake: self.clone(),
            share: share.into(),
            path: p.into(),
            pos: 0,
            ck: 0,
            epoch,
        }))
    }

    fn mkdir(&self, share: &str, p: &str) -> Result<()> {
        self.with(|s| {
            let t = s.dir_ok(share, p)?;
            if t.contains_key(p) {
                return Err(err(abi::EXISTS, share, p));
            }
            t.insert(p.into(), None);
            Ok(())
        })
    }

    fn remove_file(&self, share: &str, p: &str) -> Result<()> {
        self.with(|s| match s.tree(share)?.remove(p) {
            Some(_) => Ok(()),
            None => Err(err(abi::NOT_FOUND, share, p)),
        })
    }

    fn remove_dir(&self, share: &str, p: &str) -> Result<()> {
        self.with(|s| {
            let t = s.tree(share)?;
            if t.keys().any(|k| parent(k) == p) {
                return Err(err(abi::NOT_EMPTY, share, p));
            }
            t.remove(p)
                .map(drop)
                .ok_or_else(|| err(abi::NOT_FOUND, share, p))
        })
    }

    fn rename(&self, share: &str, from: &str, to: &str, replace: bool) -> Xfer<()> {
        self.with(|s| {
            if s.rename_fail {
                return Err(err(abi::DENIED, share, from).into());
            }
            if s.drops("rename") {
                return Err(lost(share, from));
            }
            let reply_lost = s.drops("renamed");
            let t = s.dir_ok(share, to)?;
            if !replace && t.contains_key(to) {
                return Err(err(abi::EXISTS, share, to).into());
            }
            let v = t
                .remove(from)
                .ok_or_else(|| err(abi::NOT_FOUND, share, from))?;
            t.insert(to.into(), v);
            match reply_lost {
                true => Err(lost(share, from)),
                false => Ok(()),
            }
        })
    }
}

/// An open file: reads fail `lost` once its connection dropped; `reopen` checks the size.
struct Rd {
    fake: Fake,
    share: String,
    path: String,
    size: u64,
    epoch: u64,
}

impl ReadAt for Rd {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, off: u64, len: u64) -> Xfer<Vec<u8>> {
        let (sh, p) = (&self.share, &self.path);
        self.fake.with(|s| {
            s.reads.push((off, len));
            if s.epoch != self.epoch || s.cut(sh, p, off + len) {
                return Err(lost(sh, p));
            }
            let d = s.file(sh, p)?;
            let at = (off as usize).min(d.len());
            Ok(d[at..(at + len as usize).min(d.len())].to_vec())
        })
    }

    fn reopen(&self) -> Xfer<Box<dyn ReadAt>> {
        let (sh, p) = (&self.share, &self.path);
        let epoch = self.fake.with(|s| {
            s.reopen(sh, p)?;
            match s.file(sh, p)?.len() as u64 == self.size {
                true => Ok(s.epoch),
                false => Err(Fail::from(err(abi::IO, sh, p))), // changed
            }
        })?;
        Ok(Box::new(Rd {
            epoch,
            ..self.clone()
        }))
    }
}

impl Clone for Rd {
    fn clone(&self) -> Self {
        Self {
            fake: self.fake.clone(),
            share: self.share.clone(),
            path: self.path.clone(),
            ..*self
        }
    }
}

/// Positioned writes at `pos`; `resume` goes back to the last checkpoint `ck`.
struct Up {
    fake: Fake,
    share: String,
    path: String,
    pos: u64,
    ck: u64,
    epoch: u64,
}

impl Upload for Up {
    fn write(&mut self, data: &[u8]) -> Xfer<()> {
        let (sh, p, pos) = (&self.share, &self.path, self.pos as usize);
        self.fake.with(|s| {
            if s.epoch != self.epoch {
                return Err(lost(sh, p));
            }
            // Bytes before a cut land; the rest is lost with the connection.
            let keep = match s.cut.first() {
                Some(&c) if c < (pos + data.len()) as u64 => (c as usize).saturating_sub(pos),
                _ => data.len(),
            };
            let d = s.file(sh, p)?;
            d.resize(d.len().max(pos + keep), 0);
            d[pos..pos + keep].copy_from_slice(&data[..keep]);
            match s.cut(sh, p, (pos + data.len()) as u64) {
                true => Err(lost(sh, p)),
                false => Ok(()),
            }
        })?;
        self.pos += data.len() as u64;
        Ok(())
    }

    fn checkpoint(&mut self) -> Xfer<()> {
        let mut s = self.fake.st.lock().unwrap();
        if s.drops("checkpoint") || s.epoch != self.epoch {
            return Err(lost(&self.share, &self.path));
        }
        self.ck = self.pos;
        Ok(())
    }

    fn resume(&mut self) -> Xfer<()> {
        let (sh, p, ck) = (&self.share, &self.path, self.ck);
        self.epoch = self.fake.with(|s| {
            s.reopen(sh, p)?;
            match s.file(sh, p)?.len() as u64 >= ck {
                true => Ok(s.epoch),
                false => Err(Fail::from(err(abi::IO, sh, p))), // shorter than the checkpoint
            }
        })?;
        self.pos = ck;
        Ok(())
    }

    fn resumable(&self) -> bool {
        true
    }

    fn finish(&mut self) -> Xfer<()> {
        let mut s = self.fake.st.lock().unwrap();
        match s.drops("finish") || s.epoch != self.epoch {
            true => Err(lost(&self.share, &self.path)),
            false => Ok(()),
        }
    }
}

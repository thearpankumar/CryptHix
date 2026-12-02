//! A folder that loses what was not synced, for the crash tests of the queue's file I/O (M-44).
//!
//! Model, as the local backend's tests use it. Every file is an inode with the bytes written and
//! the bytes at its last fsync. Names live in a volatile namespace and, after `sync_dir`, in a
//! durable one. A crash keeps one of three images: only what was synced (`Lost`), or every name
//! with the file contents at the last fsync (`KeptEmpty`) or with half of the unsynced bytes
//! (`KeptTorn`). Creating a file is three steps (name, bytes, fsync), each a crash point.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

use crypthix_bus::QueueFs;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Image {
    Lost,
    KeptEmpty,
    KeptTorn,
}

pub(crate) const IMAGES: [Image; 3] = [Image::Lost, Image::KeptEmpty, Image::KeptTorn];

#[derive(Clone, Default, Debug)]
struct Inode {
    data: Vec<u8>,
    synced: Vec<u8>,
}

#[derive(Clone, Default, Debug)]
struct State {
    inodes: Vec<Inode>,
    files: BTreeMap<String, usize>,
    durable: BTreeMap<String, usize>,
    ops: u64,
    crash_after: Option<u64>,
    fail_sync_dir: bool,
    /// Reads after this many more reads fail, until healed.
    fail_reads_after: Option<u64>,
    reads: u64,
    dir_syncs: u64,
    file_syncs: u64,
}

#[derive(Debug, Default)]
pub(crate) struct SimFs {
    state: Mutex<State>,
}

fn crashed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the machine crashed")
}

impl SimFs {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("a test thread panicked")
    }

    /// Crashes the machine after `n` more steps: every later call fails and changes nothing.
    pub(crate) fn crash_after(&self, n: u64) {
        let mut state = self.guard();
        state.crash_after = Some(state.ops + n);
    }

    pub(crate) fn ops(&self) -> u64 {
        self.guard().ops
    }

    /// Makes every later `sync_dir` fail, as a disk that reports a failed flush.
    pub(crate) fn fail_sync_dir(&self) {
        self.guard().fail_sync_dir = true;
    }

    /// Makes every read fail after `n` more reads, as a disk with a bad sector (EIO). Nothing is
    /// changed on the disk by a read, so [`heal_reads`](Self::heal_reads) undoes it.
    pub(crate) fn fail_reads_after(&self, n: u64) {
        let mut state = self.guard();
        state.fail_reads_after = Some(state.reads + n);
    }

    pub(crate) fn heal_reads(&self) {
        self.guard().fail_reads_after = None;
    }

    pub(crate) fn syncs(&self) -> (u64, u64) {
        let state = self.guard();
        (state.file_syncs, state.dir_syncs)
    }

    /// The disk after a crash and a restart.
    pub(crate) fn image(&self, image: Image) -> SimFs {
        let state = self.guard();
        let names = match image {
            Image::Lost => &state.durable,
            Image::KeptEmpty | Image::KeptTorn => &state.files,
        };
        let mut next = State::default();
        for (name, inode) in names {
            let old = &state.inodes[*inode];
            let mut data = old.synced.clone();
            if image == Image::KeptTorn && old.data.len() > data.len() {
                data = old.data[..old.data.len().div_ceil(2).max(data.len())].to_vec();
            }
            next.inodes.push(Inode {
                synced: data.clone(),
                data,
            });
            next.files.insert(name.clone(), next.inodes.len() - 1);
        }
        next.durable = next.files.clone();
        SimFs {
            state: Mutex::new(next),
        }
    }

    pub(crate) fn content(&self, name: &str) -> Option<Vec<u8>> {
        let state = self.guard();
        state.files.get(name).map(|i| state.inodes[*i].data.clone())
    }

    pub(crate) fn names(&self) -> Vec<String> {
        self.guard().files.keys().cloned().collect()
    }

    /// Puts a file on the disk as already durable.
    pub(crate) fn plant(&self, name: &str, bytes: &[u8]) {
        let mut state = self.guard();
        state.inodes.push(Inode {
            data: bytes.to_vec(),
            synced: bytes.to_vec(),
        });
        let inode = state.inodes.len() - 1;
        state.files.insert(name.to_owned(), inode);
        state.durable.insert(name.to_owned(), inode);
    }
}

impl State {
    fn step(&mut self) -> io::Result<()> {
        if self.crash_after.is_some_and(|limit| self.ops >= limit) {
            return Err(crashed());
        }
        self.ops += 1;
        Ok(())
    }
}

impl QueueFs for SimFs {
    fn lock(&self) -> io::Result<bool> {
        Ok(true)
    }

    fn create_synced(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let mut state = self.guard();
        state.step()?;
        if state.files.contains_key(name) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.inodes.push(Inode::default());
        let inode = state.inodes.len() - 1;
        state.files.insert(name.to_owned(), inode);
        state.step()?;
        state.inodes[inode].data = bytes.to_vec();
        state.step()?;
        state.inodes[inode].synced = bytes.to_vec();
        state.file_syncs += 1;
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let mut state = self.guard();
        state.step()?;
        let inode = state.files.remove(from).ok_or(io::ErrorKind::NotFound)?;
        state.files.insert(to.to_owned(), inode);
        Ok(())
    }

    fn sync_dir(&self) -> io::Result<()> {
        let mut state = self.guard();
        state.step()?;
        if state.fail_sync_dir {
            return Err(io::Error::other("the flush failed"));
        }
        state.dir_syncs += 1;
        state.durable = state.files.clone();
        Ok(())
    }

    fn remove(&self, name: &str) -> io::Result<bool> {
        let mut state = self.guard();
        state.step()?;
        Ok(state.files.remove(name).is_some())
    }

    fn read(&self, name: &str, max_len: u64) -> io::Result<Vec<u8>> {
        let mut state = self.guard();
        state.step()?;
        if state
            .fail_reads_after
            .is_some_and(|limit| state.reads >= limit)
        {
            return Err(io::Error::other("a bad sector"));
        }
        state.reads += 1;
        let inode = *state.files.get(name).ok_or(io::ErrorKind::NotFound)?;
        let data = &state.inodes[inode].data;
        let end = usize::try_from(max_len)
            .unwrap_or(usize::MAX)
            .min(data.len());
        Ok(data[..end].to_vec())
    }

    fn list(&self, visit: &mut dyn FnMut(&str, u64) -> bool) -> io::Result<()> {
        let entries: Vec<(String, u64)> = {
            let mut state = self.guard();
            state.step()?;
            state
                .files
                .iter()
                .map(|(name, i)| (name.clone(), state.inodes[*i].data.len() as u64))
                .collect()
        };
        for (name, len) in entries {
            if !visit(&name, len) {
                break;
            }
        }
        Ok(())
    }
}

/// A `SimFs` the test keeps hold of while the queue owns this handle.
#[derive(Clone, Debug)]
pub(crate) struct Shared(pub(crate) Arc<SimFs>);

impl QueueFs for Shared {
    fn lock(&self) -> io::Result<bool> {
        self.0.lock()
    }
    fn create_synced(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.0.create_synced(name, bytes)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.0.rename(from, to)
    }
    fn sync_dir(&self) -> io::Result<()> {
        self.0.sync_dir()
    }
    fn remove(&self, name: &str) -> io::Result<bool> {
        self.0.remove(name)
    }
    fn read(&self, name: &str, max_len: u64) -> io::Result<Vec<u8>> {
        self.0.read(name, max_len)
    }
    fn list(&self, visit: &mut dyn FnMut(&str, u64) -> bool) -> io::Result<()> {
        self.0.list(visit)
    }
}

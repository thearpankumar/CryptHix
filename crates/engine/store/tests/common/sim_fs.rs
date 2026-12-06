//! A file system that loses what was not synced, for the crash tests of the file I/O itself
//! (M-44). It sits under the local backend as an [`Fs`], so torn writes and lost unsynced data
//! are faults below the `Backend` trait.
//!
//! Model. Every file is an inode with the bytes written and the bytes at its last fsync. Names
//! live in a volatile namespace and, after `sync_dir` of their folder, in a durable one. A
//! crash keeps one of three images of what the disk may hold: only what was synced (`Lost`),
//! or every name with the file contents at the last fsync (`KeptEmpty`) or with half of the
//! unsynced bytes (`KeptTorn`): the states a journal that wrote the name but not the data
//! leaves. Creating a file is three steps (name, bytes, fsync), each a crash point.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::sync::Mutex;

use crypthix_store::{Fs, FsEntry, FsMeta};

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
    durable_files: BTreeMap<String, usize>,
    dirs: BTreeSet<String>,
    durable_dirs: BTreeSet<String>,
    ops: u64,
    crash_after: Option<u64>,
    counts: Counts,
}

/// What the tests count.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Counts {
    pub(crate) file_syncs: u64,
    pub(crate) dir_syncs: u64,
    pub(crate) lists: u64,
    pub(crate) opens: u64,
    pub(crate) listed_entries: u64,
}

#[derive(Debug)]
pub(crate) struct SimFs {
    state: Mutex<State>,
}

fn key(path: &Path) -> String {
    path.to_str().expect("utf-8 test paths").to_owned()
}

fn parent(name: &str) -> &str {
    name.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn crashed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the machine crashed")
}

impl SimFs {
    /// An empty disk with the layout of a vault, all of it durable.
    pub(crate) fn with_layout() -> Self {
        let fs = Self {
            state: Mutex::new(State::default()),
        };
        {
            let mut state = fs.lock();
            for dir in [
                "store",
                "store/configs",
                "store/roots",
                "store/keys",
                "store/devices",
                "store/log",
                "store/shards",
                "store/snapshots",
                "device",
                "device/tmp",
            ] {
                state.dirs.insert(dir.to_owned());
                state.durable_dirs.insert(dir.to_owned());
            }
        }
        fs
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("a test thread panicked")
    }

    /// Crashes the machine after `n` more steps: every later call fails and changes nothing.
    pub(crate) fn crash_after(&self, n: u64) {
        let mut state = self.lock();
        state.crash_after = Some(state.ops + n);
    }

    /// Steps taken so far (every call of the file system, reads included).
    pub(crate) fn ops(&self) -> u64 {
        self.lock().ops
    }

    pub(crate) fn counts(&self) -> Counts {
        self.lock().counts
    }

    /// The disk after a crash and a restart.
    pub(crate) fn image(&self, image: Image) -> SimFs {
        let state = self.lock();
        let mut next = State::default();
        let (files, dirs) = match image {
            Image::Lost => (&state.durable_files, &state.durable_dirs),
            Image::KeptEmpty | Image::KeptTorn => (&state.files, &state.dirs),
        };
        // A folder whose name never reached the disk takes its files with it.
        let reachable = |name: &str| {
            let mut dir = parent(name);
            while !dir.is_empty() {
                if !dirs.contains(dir) {
                    return false;
                }
                dir = parent(dir);
            }
            true
        };
        for (name, inode) in files.iter().filter(|(name, _)| reachable(name)) {
            let old = &state.inodes[*inode];
            let data = match image {
                Image::Lost | Image::KeptEmpty => old.synced.clone(),
                Image::KeptTorn => {
                    let mut data = old.synced.clone();
                    if old.data.len() > data.len() {
                        data = old.data[..old.data.len().div_ceil(2).max(data.len())].to_vec();
                    }
                    data
                }
            };
            next.inodes.push(Inode {
                synced: data.clone(),
                data,
            });
            next.files.insert(name.clone(), next.inodes.len() - 1);
        }
        // Hard links share one inode on the real disk; the image keeps them apart, which only
        // matters for later writes, and the files are never written twice.
        next.durable_files = next.files.clone();
        next.dirs.clone_from(dirs);
        next.durable_dirs.clone_from(dirs);
        SimFs {
            state: Mutex::new(next),
        }
    }

    /// The content of a file as a restarted machine sees it.
    pub(crate) fn content(&self, path: &str) -> Option<Vec<u8>> {
        let state = self.lock();
        state.files.get(path).map(|i| state.inodes[*i].data.clone())
    }

    /// Everything a restarted machine sees: each file with its content, and the folders. Two
    /// images with the same disk are the same to any reader.
    pub(crate) fn disk(&self) -> (BTreeMap<String, Vec<u8>>, BTreeSet<String>) {
        let state = self.lock();
        let files = state
            .files
            .iter()
            .map(|(name, inode)| (name.clone(), state.inodes[*inode].data.clone()))
            .collect();
        (files, state.dirs.clone())
    }

    /// Every file name.
    pub(crate) fn names(&self) -> Vec<String> {
        self.lock().files.keys().cloned().collect()
    }

    /// Puts a file on the disk as already durable (a vault made earlier).
    pub(crate) fn plant(&self, path: &str, bytes: &[u8]) {
        let mut state = self.lock();
        state.inodes.push(Inode {
            data: bytes.to_vec(),
            synced: bytes.to_vec(),
        });
        let inode = state.inodes.len() - 1;
        state.files.insert(path.to_owned(), inode);
        state.durable_files.insert(path.to_owned(), inode);
        let mut dir = parent(path).to_owned();
        while !dir.is_empty() {
            state.dirs.insert(dir.clone());
            state.durable_dirs.insert(dir.clone());
            dir = parent(&dir).to_owned();
        }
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

    fn need_dir(&self, name: &str) -> io::Result<()> {
        if self.dirs.contains(parent(name)) {
            Ok(())
        } else {
            Err(io::ErrorKind::NotFound.into())
        }
    }
}

impl Fs for SimFs {
    fn mkdir(&self, dir: &Path) -> io::Result<bool> {
        let mut state = self.lock();
        state.step()?;
        let name = key(dir);
        state.need_dir(&name)?;
        Ok(state.dirs.insert(name))
    }

    fn create_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let name = key(path);
        let mut state = self.lock();
        state.step()?;
        state.need_dir(&name)?;
        if state.files.contains_key(&name) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.inodes.push(Inode::default());
        let inode = state.inodes.len() - 1;
        state.files.insert(name, inode);
        state.step()?;
        state.inodes[inode].data = bytes.to_vec();
        state.step()?;
        state.inodes[inode].synced = bytes.to_vec();
        state.counts.file_syncs += 1;
        Ok(())
    }

    fn link_new(&self, from: &Path, to: &Path) -> io::Result<()> {
        let (from, to) = (key(from), key(to));
        let mut state = self.lock();
        state.step()?;
        state.need_dir(&to)?;
        let inode = *state.files.get(&from).ok_or(io::ErrorKind::NotFound)?;
        if state.files.contains_key(&to) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.files.insert(to, inode);
        Ok(())
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let (from, to) = (key(from), key(to));
        let mut state = self.lock();
        state.step()?;
        state.need_dir(&to)?;
        let inode = state.files.remove(&from).ok_or(io::ErrorKind::NotFound)?;
        state.files.insert(to, inode);
        Ok(())
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        let dir = key(dir);
        let mut state = self.lock();
        state.step()?;
        if !state.dirs.contains(&dir) {
            return Err(io::ErrorKind::NotFound.into());
        }
        state.counts.dir_syncs += 1;
        let State {
            files,
            durable_files,
            dirs,
            durable_dirs,
            ..
        } = &mut *state;
        durable_files.retain(|name, _| parent(name) != dir);
        for (name, inode) in files.iter().filter(|(name, _)| parent(name) == dir) {
            durable_files.insert(name.clone(), *inode);
        }
        durable_dirs.retain(|name| parent(name) != dir);
        for name in dirs.iter().filter(|name| parent(name) == dir) {
            durable_dirs.insert(name.clone());
        }
        Ok(())
    }

    fn remove(&self, path: &Path) -> io::Result<bool> {
        let name = key(path);
        let mut state = self.lock();
        state.step()?;
        Ok(state.files.remove(&name).is_some())
    }

    fn read_at(&self, path: &Path, start: u64, len: u64, _uncached: bool) -> io::Result<Vec<u8>> {
        let mut state = self.lock();
        state.step()?;
        state.counts.opens += 1;
        let inode = *state.files.get(&key(path)).ok_or(io::ErrorKind::NotFound)?;
        let data = &state.inodes[inode].data;
        let start = usize::try_from(start).unwrap_or(usize::MAX).min(data.len());
        let end = start.saturating_add(usize::try_from(len).unwrap_or(usize::MAX));
        Ok(data[start..end.min(data.len())].to_vec())
    }

    fn stat(&self, path: &Path) -> io::Result<Option<FsMeta>> {
        let mut state = self.lock();
        state.step()?;
        Ok(state.files.get(&key(path)).map(|i| FsMeta {
            len: state.inodes[*i].data.len() as u64,
            regular: true,
        }))
    }

    fn list_dir(&self, dir: &Path, visit: &mut dyn FnMut(FsEntry) -> bool) -> io::Result<()> {
        let dir = key(dir);
        let entries: Vec<FsEntry> = {
            let mut state = self.lock();
            state.step()?;
            state.counts.lists += 1;
            let mut entries = Vec::new();
            for (name, inode) in &state.files {
                if parent(name) == dir {
                    entries.push(FsEntry {
                        name: OsString::from(&name[dir.len() + usize::from(!dir.is_empty())..]),
                        directory: false,
                        len: Some(state.inodes[*inode].data.len() as u64),
                    });
                }
            }
            for name in &state.dirs {
                if parent(name) == dir && !name.is_empty() {
                    entries.push(FsEntry {
                        name: OsString::from(&name[dir.len() + usize::from(!dir.is_empty())..]),
                        directory: true,
                        len: None,
                    });
                }
            }
            state.counts.listed_entries += entries.len() as u64;
            entries
        };
        for entry in entries {
            if !visit(entry) {
                break;
            }
        }
        Ok(())
    }
}

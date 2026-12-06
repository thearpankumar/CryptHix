//! What the handlers remember: inodes, open files, open directories and staged changes.

use std::collections::HashMap;

use crate::backend::{NodeKind, Stat};
use crate::decision::Caller;
use crate::staging::Staging;

/// The root directory's inode number.
pub(crate) const ROOT_INO: u64 = 1;

/// A file with changes that are not in the vault yet.
pub(crate) struct Staged {
    pub(crate) staging: Staging,
    /// Whether the file is not in the vault at all yet.
    pub(crate) new: bool,
    /// The policy's code for the file's first bytes as the vault has them, taken before the
    /// first change since the last commit (a truncation counts) and `None` until then (A7).
    pub(crate) format: Option<u8>,
}

/// One entry the kernel knows.
pub(crate) struct Inode {
    /// The path; for an entry that was removed or replaced, the path it had.
    pub(crate) path: Vec<u8>,
    /// Whether the entry was removed or replaced while it was open: no path leads to it.
    pub(crate) orphan: bool,
    pub(crate) stat: Stat,
    /// The backend's generation when `stat` was read; `None` when it is not known to be current.
    pub(crate) generation: Option<u64>,
    /// The mode and time shown and stored for a file.
    pub(crate) mode: u16,
    pub(crate) mtime_ns: u64,
    pub(crate) lookups: u64,
    pub(crate) opens: u32,
    pub(crate) staged: Option<Staged>,
    /// Whether the last commit this file's changes went into failed: a later `flush` or
    /// `release` of the file reports it, as a write-back error is reported (R-87).
    pub(crate) commit_failed: bool,
}

impl Inode {
    pub(crate) const fn kind(&self) -> NodeKind {
        self.stat.kind
    }

    /// Whether the file has changes the vault should still get: an orphan's are never committed.
    pub(crate) fn dirty(&self) -> bool {
        !self.orphan && self.staged.is_some()
    }
}

/// An open file.
pub(crate) struct FileHandle {
    pub(crate) ino: u64,
    pub(crate) write: bool,
    /// Who opened it: a request that no process made (write-back, read-ahead) is served as
    /// this caller, after the policy is asked about it (M-1, T-02, T-03).
    pub(crate) opener: Caller,
    /// Small writes that were not told to the policy yet: one run of bytes that follow each
    /// other, by place only (the bytes are in the staging).
    pub(crate) run: Option<Run>,
}

/// A run of small writes that follow one another.
#[derive(Clone, Copy)]
pub(crate) struct Run {
    pub(crate) start: u64,
    pub(crate) len: usize,
}

/// An open directory: its listing, made when it was opened.
pub(crate) struct DirHandle {
    /// The directory's path: every request for a page asks the policy again about it and about
    /// each entry, for the caller that asks (M-23, T-02, T-65).
    pub(crate) path: Vec<u8>,
    pub(crate) items: Vec<(Vec<u8>, NodeKind, u64)>,
}

/// All of it, behind one lock.
pub(crate) struct State {
    pub(crate) next_ino: u64,
    pub(crate) next_fh: u64,
    pub(crate) inodes: HashMap<u64, Inode>,
    pub(crate) by_path: HashMap<Vec<u8>, u64>,
    pub(crate) files: HashMap<u64, FileHandle>,
    pub(crate) dirs: HashMap<u64, DirHandle>,
    /// The bytes of staged blocks held, over all files.
    pub(crate) held: u64,
    /// When the oldest file that waits for the group's commit started to wait (nanoseconds).
    pub(crate) group_since: Option<u64>,
    /// No commit of the group is tried before this time, after one failed.
    pub(crate) group_retry: u64,
    /// How many files a commit of the group could not land, counted over the mount's life.
    pub(crate) group_failures: u64,
}

impl State {
    pub(crate) fn new(mode: u16, mtime_ns: u64) -> Self {
        let root = Inode {
            path: Vec::new(),
            orphan: false,
            stat: Stat {
                kind: NodeKind::Dir,
                size: 0,
                secret: false,
                mode: None,
                mtime_ns: None,
            },
            generation: None,
            mode,
            mtime_ns,
            lookups: 1,
            opens: 0,
            staged: None,
            commit_failed: false,
        };
        let mut inodes = HashMap::new();
        inodes.insert(ROOT_INO, root);
        let mut by_path = HashMap::new();
        by_path.insert(Vec::new(), ROOT_INO);
        Self {
            next_ino: ROOT_INO + 1,
            next_fh: 1,
            inodes,
            by_path,
            files: HashMap::new(),
            dirs: HashMap::new(),
            held: 0,
            group_since: None,
            group_retry: 0,
            group_failures: 0,
        }
    }

    pub(crate) fn add(&mut self, path: Vec<u8>, stat: Stat, mode: u16, mtime_ns: u64) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        self.by_path.insert(path.clone(), ino);
        self.inodes.insert(
            ino,
            Inode {
                path,
                orphan: false,
                stat,
                generation: None,
                mode,
                mtime_ns,
                lookups: 0,
                opens: 0,
                staged: None,
                commit_failed: false,
            },
        );
        ino
    }
}

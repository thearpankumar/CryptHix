//! What the handlers remember: inodes, open files, open directories and staged changes.

use std::collections::HashMap;

use crate::backend::{NodeKind, Stat};
use crate::staging::Staging;

/// The root directory's inode number.
pub const ROOT_INO: u64 = 1;

/// A file with changes that are not in the vault yet.
pub struct Staged {
    pub(crate) staging: Staging,
    /// Whether the file is not in the vault at all yet.
    pub(crate) new: bool,
}

/// One entry the kernel knows.
pub struct Inode {
    /// The path; for an entry that was removed or replaced, the path it had.
    pub(crate) path: Vec<u8>,
    /// Whether the entry was removed or replaced while it was open: no path leads to it.
    pub(crate) orphan: bool,
    pub(crate) stat: Stat,
    /// The mode and time shown and stored for a file.
    pub(crate) mode: u16,
    pub(crate) mtime_ns: u64,
    pub(crate) lookups: u64,
    pub(crate) opens: u32,
    pub(crate) staged: Option<Staged>,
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
pub struct FileHandle {
    pub(crate) ino: u64,
    pub(crate) write: bool,
}

/// An open directory: its listing, made when it was opened.
pub struct DirHandle {
    pub(crate) items: Vec<(Vec<u8>, NodeKind, u64)>,
}

/// All of it, behind one lock.
pub struct State {
    pub(crate) next_ino: u64,
    pub(crate) next_fh: u64,
    pub(crate) inodes: HashMap<u64, Inode>,
    pub(crate) by_path: HashMap<Vec<u8>, u64>,
    pub(crate) files: HashMap<u64, FileHandle>,
    pub(crate) dirs: HashMap<u64, DirHandle>,
    /// The bytes of staged blocks held, over all files.
    pub(crate) held: u64,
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
            mode,
            mtime_ns,
            lookups: 1,
            opens: 0,
            staged: None,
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
                mode,
                mtime_ns,
                lookups: 0,
                opens: 0,
                staged: None,
            },
        );
        ino
    }
}

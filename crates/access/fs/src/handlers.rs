//! The handlers: every request of the kernel's file-system protocol, for one vault owner.

use std::sync::{Mutex, MutexGuard};

use crypthix_crypto::secure_mem::SecretBuf;

use crate::attr::{Attr, DIR_MODE, FILE_MODE, LINK_MODE};
use crate::backend::{FsBackend, NodeKind, Stat};
use crate::decision::{Caller, Decision, Operation, PathClass, Verdict};
use crate::errno::Errno;
use crate::request;
use crate::staging::Base;
use crate::state::{DirHandle, FileHandle, Inode, ROOT_INO, State};

/// The rename flag that fails if the target exists.
pub const RENAME_NOREPLACE: u32 = 1;
/// The rename flag that swaps two entries; not supported.
pub const RENAME_EXCHANGE: u32 = 2;

/// Settings of a mount.
#[derive(Clone, Copy, Debug)]
pub struct FsConfig {
    /// The vault's owner: the only user whose requests are served.
    pub owner_uid: u32,
    /// The owner's group, shown as every entry's group.
    pub owner_gid: u32,
    /// The size of a staging block.
    pub block: usize,
    /// The most bytes of staged changes held at once, over all files.
    pub staging_bytes: u64,
    /// The largest file that can be written.
    pub max_file: u64,
    /// The time, in nanoseconds since the Unix epoch.
    pub clock: fn() -> u64,
}

/// An entry the kernel looked up or was just given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    /// The inode number.
    pub ino: u64,
    /// The attributes.
    pub attr: Attr,
}

/// An open file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Opened {
    /// The handle.
    pub fh: u64,
    /// Whether the kernel must send every read and write here, with no page cache: the file
    /// is of the secret class (M-1). Pages of the file are never kept after it is opened, in
    /// either mode.
    pub direct_io: bool,
}

/// One entry of a directory listing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DirItem {
    /// The inode number, or a placeholder for an entry that was never looked up.
    pub ino: u64,
    /// The cookie to continue after this entry.
    pub next: u64,
    /// What it is.
    pub kind: NodeKind,
    /// The name.
    pub name: Vec<u8>,
}

/// The numbers `statfs` gives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StatFs {
    /// Block size.
    pub block_size: u32,
    /// The longest name.
    pub name_max: u32,
}

/// How a file is opened.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct OpenFlags {
    /// Opened for writing.
    pub write: bool,
    /// Truncate to zero on open.
    pub truncate: bool,
}

/// The handlers.
pub struct FsCore<B, D> {
    pub(crate) backend: B,
    pub(crate) decision: D,
    pub(crate) config: FsConfig,
    pub(crate) state: Mutex<State>,
}

/// The vault's version of one file, as the base of its staged changes.
pub(crate) struct BackendBase<'a, B> {
    pub(crate) backend: &'a B,
    pub(crate) path: &'a [u8],
}

impl<B: FsBackend> Base for BackendBase<'_, B> {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, Errno> {
        let got = self.backend.read(self.path, offset, out.len())?;
        let bytes = got.as_slice();
        let n = bytes.len().min(out.len());
        out[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }
}

impl<B: FsBackend, D: Decision> FsCore<B, D> {
    /// A mount of `backend` for the owner in `config`.
    pub fn new(backend: B, decision: D, config: FsConfig) -> Self {
        let now = (config.clock)();
        Self {
            backend,
            decision,
            config,
            state: Mutex::new(State::new(DIR_MODE, now)),
        }
    }

    /// The caller must be the owner, and a real process: a request with no process behind it
    /// (write-back, a kernel thread) is not the owner's (M-15, T-03, T-10). Checked first, on
    /// every request, before the policy or the vault is touched.
    pub(crate) fn gate(&self, caller: &Caller) -> Result<(), Errno> {
        if caller.uid == self.config.owner_uid && caller.pid != 0 {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        // A poisoned lock is a bug in a handler (style guide): the mount stops answering.
        self.state
            .lock()
            .expect("the handler state is not poisoned")
    }

    pub(crate) fn allowed(&self, caller: &Caller, path: &[u8], op: Operation) -> bool {
        self.decision.decide(caller, path, op) == Verdict::Allow
    }

    /// The attributes of an inode as they are now.
    pub(crate) fn attr_of(&self, ino: u64, inode: &Inode) -> Attr {
        let (size, mode) = match inode.kind() {
            NodeKind::Dir => (0, DIR_MODE),
            NodeKind::Symlink => (inode.stat.size, LINK_MODE),
            NodeKind::File => (
                inode
                    .staged
                    .as_ref()
                    .map_or(inode.stat.size, |s| s.staging.len()),
                inode.mode,
            ),
        };
        Attr {
            ino,
            kind: inode.kind(),
            size,
            mode,
            mtime_ns: inode.mtime_ns,
            uid: self.config.owner_uid,
            gid: self.config.owner_gid,
        }
    }

    /// Whether a file is opened with direct I/O: stored as secret, or a path the policy calls
    /// secret (the safer of the two).
    pub(crate) fn secret(&self, inode: &Inode) -> bool {
        inode.stat.secret || self.decision.class_of(&inode.path) == PathClass::Secret
    }

    /// Looks `name` up in the directory `parent`.
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`] for another user, [`Errno::ENOENT`] for no such entry or one the
    /// policy hides, [`Errno::EINVAL`] or [`Errno::ENAMETOOLONG`] for a bad name.
    pub fn lookup(&self, caller: &Caller, parent: u64, name: &[u8]) -> Result<Entry, Errno> {
        self.gate(caller)?;
        request::check_name(name)?;
        let mut state = self.lock();
        let dir = state.inodes.get(&parent).ok_or(Errno::ENOENT)?;
        if dir.kind() != NodeKind::Dir {
            return Err(Errno::ENOTDIR);
        }
        let path = request::join(&dir.path, name)?;
        // A hidden entry is answered exactly like one that is not there (M-23).
        if !self.allowed(caller, &path, Operation::Lookup) {
            return Err(Errno::ENOENT);
        }
        let ino = if let Some(ino) = state.by_path.get(&path) {
            *ino
        } else {
            let stat = self.backend.stat(&path)?.ok_or(Errno::ENOENT)?;
            let (mode, mtime) = self.shown(&stat);
            state.add(path, stat, mode, mtime)
        };
        let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        inode.lookups += 1;
        let attr = self.attr_of(ino, inode);
        Ok(Entry { ino, attr })
    }

    /// The mode and time shown for what the vault stored.
    pub(crate) fn shown(&self, stat: &Stat) -> (u16, u64) {
        let mode = match stat.kind {
            NodeKind::File => stat.mode.unwrap_or(FILE_MODE),
            NodeKind::Dir => DIR_MODE,
            NodeKind::Symlink => LINK_MODE,
        };
        (mode, stat.mtime_ns.unwrap_or_else(|| (self.config.clock)()))
    }

    /// The kernel forgets `count` lookups of `ino`.
    pub fn forget(&self, ino: u64, count: u64) {
        if ino == ROOT_INO {
            return;
        }
        let mut state = self.lock();
        let Some(inode) = state.inodes.get_mut(&ino) else {
            return;
        };
        inode.lookups = inode.lookups.saturating_sub(count);
        if inode.lookups == 0 && inode.opens == 0 && !inode.dirty() {
            let path = inode.path.clone();
            let orphan = inode.orphan;
            state.inodes.remove(&ino);
            if !orphan && state.by_path.get(&path) == Some(&ino) {
                state.by_path.remove(&path);
            }
        }
    }

    /// The attributes of `ino`.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup).
    pub fn getattr(&self, caller: &Caller, ino: u64) -> Result<Attr, Errno> {
        self.gate(caller)?;
        let state = self.lock();
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        if !self.allowed(caller, &inode.path, Operation::GetAttr) {
            return Err(Errno::ENOENT);
        }
        Ok(self.attr_of(ino, inode))
    }

    /// Opens the directory `ino` for listing: the listing is made now, from what the caller
    /// may see.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::ENOTDIR`].
    pub fn opendir(&self, caller: &Caller, ino: u64) -> Result<u64, Errno> {
        self.gate(caller)?;
        let mut state = self.lock();
        let dir = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        if dir.kind() != NodeKind::Dir {
            return Err(Errno::ENOTDIR);
        }
        let path = dir.path.clone();
        if !self.allowed(caller, &path, Operation::List) {
            return Err(Errno::EACCES);
        }
        let mut entries = self.children_of(&state, &path)?;
        entries.retain(|(name, _)| {
            request::join(&path, name)
                .is_ok_and(|child| self.allowed(caller, &child, Operation::List))
        });
        let mut items = vec![
            (b".".to_vec(), NodeKind::Dir, ino),
            (b"..".to_vec(), NodeKind::Dir, ROOT_INO),
        ];
        for (name, kind) in entries {
            let child = request::join(&path, &name)?;
            let id = state
                .by_path
                .get(&child)
                .copied()
                .unwrap_or_else(|| placeholder(&child));
            items.push((name, kind, id));
        }
        let fh = state.next_fh;
        state.next_fh += 1;
        state.dirs.insert(fh, DirHandle { items });
        Ok(fh)
    }

    /// The children of the directory at `path` that the vault has, with those made and not yet
    /// flushed, in name order and without repeats.
    fn children_of(&self, state: &State, path: &[u8]) -> Result<Vec<(Vec<u8>, NodeKind)>, Errno> {
        const PAGE: usize = 4096;
        const MAX_ENTRIES: usize = 1 << 21;
        let mut all: Vec<(Vec<u8>, NodeKind)> = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = self.backend.children(path, after.as_deref(), PAGE)?;
            let done = page.len() < PAGE;
            after = page.last().map(|c| c.name.clone());
            all.extend(page.into_iter().map(|c| (c.name, c.kind)));
            if all.len() > MAX_ENTRIES {
                return Err(Errno::EIO);
            }
            if done {
                break;
            }
        }
        for inode in state.inodes.values() {
            let fresh = inode.staged.as_ref().is_some_and(|s| s.new) && !inode.orphan;
            if fresh && parent_of(&inode.path) == path {
                all.push((name_of(&inode.path).to_vec(), inode.kind()));
            }
        }
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all.dedup_by(|a, b| a.0 == b.0);
        Ok(all)
    }

    /// Up to `max` entries of an open directory after the cookie `offset`.
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`] for another user, [`Errno::EBADF`] for an unknown handle.
    pub fn readdir(
        &self,
        caller: &Caller,
        fh: u64,
        offset: u64,
        max: usize,
    ) -> Result<Vec<DirItem>, Errno> {
        self.gate(caller)?;
        let state = self.lock();
        let dir = state.dirs.get(&fh).ok_or(Errno::EBADF)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(dir.items.len());
        Ok(dir.items[start..]
            .iter()
            .take(max)
            .enumerate()
            .map(|(i, (name, kind, ino))| DirItem {
                ino: *ino,
                next: (start + i + 1) as u64,
                kind: *kind,
                name: name.clone(),
            })
            .collect())
    }

    /// Closes a directory handle.
    pub fn releasedir(&self, fh: u64) {
        self.lock().dirs.remove(&fh);
    }

    /// Opens the file `ino`.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::EACCES`] when the policy refuses,
    /// [`Errno::EISDIR`].
    pub fn open(&self, caller: &Caller, ino: u64, flags: OpenFlags) -> Result<Opened, Errno> {
        self.gate(caller)?;
        let mut state = self.lock();
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        match inode.kind() {
            NodeKind::Dir => return Err(Errno::EISDIR),
            NodeKind::Symlink => return Err(Errno::EINVAL),
            NodeKind::File => {}
        }
        let path = inode.path.clone();
        if !self.allowed(caller, &path, Operation::Read)
            || (flags.write && !self.allowed(caller, &path, Operation::Write))
        {
            return Err(Errno::EACCES);
        }
        if flags.truncate {
            if !flags.write {
                return Err(Errno::EINVAL);
            }
            self.truncate_staged(&mut state, ino, 0)?;
        }
        self.open_handle(&mut state, ino, flags.write)
    }

    pub(crate) fn open_handle(
        &self,
        state: &mut State,
        ino: u64,
        write: bool,
    ) -> Result<Opened, Errno> {
        let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        inode.opens += 1;
        let direct_io = self.secret(inode);
        let fh = state.next_fh;
        state.next_fh += 1;
        state.files.insert(fh, FileHandle { ino, write });
        Ok(Opened { fh, direct_io })
    }

    /// Reads up to `size` bytes at `offset`; the bytes are in protected memory.
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`], [`Errno::EBADF`], [`Errno::EINVAL`] for a bad size or offset,
    /// [`Errno::EIO`] when the data failed a check.
    pub fn read(
        &self,
        caller: &Caller,
        fh: u64,
        offset: u64,
        size: u32,
    ) -> Result<SecretBuf, Errno> {
        self.gate(caller)?;
        request::check_read(offset, size)?;
        let state = self.lock();
        let handle = state.files.get(&fh).ok_or(Errno::EBADF)?;
        let inode = state.inodes.get(&handle.ino).ok_or(Errno::EBADF)?;
        // Asked again on every read, with this request's caller: a descriptor that another
        // program holds is that program's question (T-02).
        if !self.allowed(caller, &inode.path, Operation::Read) {
            return Err(Errno::EACCES);
        }
        let empty = || SecretBuf::try_copy_from(&[]).map_err(|_| Errno::ENOMEM);
        if let Some(staged) = &inode.staged {
            let len = staged.staging.len();
            if offset >= len {
                return empty();
            }
            let want = usize::try_from((len - offset).min(u64::from(size))).unwrap_or(0);
            let mut buf = SecretBuf::try_zeroed(want).map_err(|_| Errno::ENOMEM)?;
            let base = BackendBase {
                backend: &self.backend,
                path: &inode.path,
            };
            let n = staged.staging.read(&base, offset, buf.as_mut_slice())?;
            if n != want {
                return Err(Errno::EIO);
            }
            return Ok(buf);
        }
        if offset >= inode.stat.size {
            return empty();
        }
        let want = usize::try_from((inode.stat.size - offset).min(u64::from(size))).unwrap_or(0);
        self.backend.read(&inode.path, offset, want)
    }

    /// Where the link `ino` points.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::EINVAL`] for something that is not a link.
    pub fn readlink(&self, caller: &Caller, ino: u64) -> Result<Vec<u8>, Errno> {
        self.gate(caller)?;
        let state = self.lock();
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        if inode.kind() != NodeKind::Symlink {
            return Err(Errno::EINVAL);
        }
        if !self.allowed(caller, &inode.path, Operation::ReadLink) {
            return Err(Errno::EACCES);
        }
        self.backend.readlink(&inode.path)
    }

    /// An extended attribute: none exists, for any caller and any file (OQ-14). The policy is
    /// asked, so a denial is logged, but its answer changes nothing: a denied program and an
    /// allowed one get the same reply, and no reply depends on the class of the file.
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`] for another user, [`Errno::ENODATA`] otherwise.
    pub fn getxattr(&self, caller: &Caller, ino: u64, name: &[u8]) -> Result<Vec<u8>, Errno> {
        self.gate(caller)?;
        request::check_xattr_name(name)?;
        self.no_xattrs(caller, ino)?;
        Err(Errno::ENODATA)
    }

    /// The list of extended attributes: always empty (OQ-14).
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`] for another user.
    pub fn listxattr(&self, caller: &Caller, ino: u64) -> Result<Vec<u8>, Errno> {
        self.gate(caller)?;
        self.no_xattrs(caller, ino)?;
        Ok(Vec::new())
    }

    fn no_xattrs(&self, caller: &Caller, ino: u64) -> Result<(), Errno> {
        let state = self.lock();
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        let _ = self
            .decision
            .decide(caller, &inode.path, Operation::GetXattr);
        Ok(())
    }

    /// Setting an extended attribute: refused (OQ-14).
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`] for another user, [`Errno::EOPNOTSUPP`] otherwise.
    pub fn setxattr(&self, caller: &Caller, ino: u64, name: &[u8]) -> Result<(), Errno> {
        self.gate(caller)?;
        let _ = (ino, name);
        Err(Errno::EOPNOTSUPP)
    }

    /// The numbers `statfs` gives.
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`] for another user.
    pub fn statfs(&self, caller: &Caller) -> Result<StatFs, Errno> {
        self.gate(caller)?;
        Ok(StatFs {
            block_size: 4096,
            name_max: u32::try_from(request::MAX_NAME).unwrap_or(255),
        })
    }

    /// The policy changed: the inodes whose cached pages and attributes the kernel must drop.
    pub fn policy_changed(&self) -> Vec<u64> {
        self.lock().inodes.keys().copied().collect()
    }
}

/// The directory part of a path.
pub(crate) fn parent_of(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(&b""[..], |i| &path[..i])
}

/// The last component of a path.
pub(crate) fn name_of(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(path, |i| &path[i + 1..])
}

/// An inode number for a listed entry that nothing looked up: the kernel asks again when it
/// needs the real one.
fn placeholder(path: &[u8]) -> u64 {
    let hash = path.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    });
    hash | (1 << 63)
}

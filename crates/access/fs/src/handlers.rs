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

/// The most entries one directory listing holds; a directory with more is an input/output
/// error to list.
pub const MAX_LISTING: usize = 1 << 21;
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
    /// How the commits of changed files are grouped.
    pub group: GroupCommit,
}

/// How long and how much the mount gathers before it commits the files that were written and
/// closed, as one root. A window of 0 turns grouping off: a flush or a release commits at once.
///
/// A file is durable only when `fsync`, `fsyncdir` or the unmount returns, as on any file system;
/// before that a crash loses it whole, never torn (R-36 (6), R-87). Only closed files wait: a
/// file a program still has open is committed by its own `fsync`, by `fsyncdir` and by the
/// unmount, never by the window.
#[derive(Clone, Copy, Debug)]
pub struct GroupCommit {
    /// The longest time, in nanoseconds of [`clock`](Self::clock), a closed file waits for its
    /// commit, besides the time the commit takes.
    pub window_ns: u64,
    /// The most bytes of staged blocks held before the group is committed.
    pub held_bytes: u64,
    /// The most closed files that wait before the group is committed. A commit never holds
    /// more than [`MAX_GROUP_FILES`] files: a larger group is committed in slices.
    pub held_files: usize,
    /// A clock that never goes back, in nanoseconds from any fixed start, for the window and
    /// the delay after a failure. The wall clock of [`FsConfig::clock`] only stamps files: it
    /// can be set back, which would stretch the window (T-77).
    pub clock: fn() -> u64,
}

/// The most files one root of a group holds: a commit of the mount's channel takes at most
/// 65,536 changes and 32 MiB of change heads, and 4,096 files of paths of 4 KiB are 17 MiB of
/// heads. A group of more files is committed in slices of this many.
pub const MAX_GROUP_FILES: usize = 4096;

impl GroupCommit {
    /// No grouping: every flush and release commits.
    pub const OFF: Self = Self {
        window_ns: 0,
        held_bytes: 0,
        held_files: 0,
        clock: || 0,
    };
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

/// What `create` does when the name is already taken.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Existing {
    /// Refuse (`O_EXCL`).
    Refuse,
    /// Open the file that is there; a directory or a link is still refused.
    Open,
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

    /// Whether `op` on `path` is allowed, waiting for the user's answer when the policy asks
    /// (`Ask` after the wait is a refusal). Never call it with the state locked.
    fn permitted(&self, caller: &Caller, path: &[u8], op: Operation) -> bool {
        match self.decision.decide(caller, path, op) {
            Verdict::Allow => true,
            Verdict::Ask => self.decision.decide_waiting(caller, path, op) == Verdict::Allow,
            _ => false,
        }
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
            let ino = *ino;
            self.refresh(&mut state, ino)?;
            ino
        } else {
            let generation = self.backend.generation();
            let stat = self.backend.stat(&path)?.ok_or(Errno::ENOENT)?;
            let (mode, mtime) = self.shown(&stat);
            let ino = state.add(path, stat, mode, mtime);
            if let Some(inode) = state.inodes.get_mut(&ino) {
                inode.generation = generation;
            }
            ino
        };
        let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        inode.lookups += 1;
        let attr = self.attr_of(ino, inode);
        Ok(Entry { ino, attr })
    }

    /// Reads the entry again when the vault has changed since it was read (the daemon's own
    /// `put` commits to the same vault): the size, mode and class are the vault's, and a read
    /// or a later commit must not build on a length that is gone. Files with changes staged
    /// here, orphans and directories keep what they have.
    pub(crate) fn refresh(&self, state: &mut State, ino: u64) -> Result<(), Errno> {
        let Some(inode) = state.inodes.get(&ino) else {
            return Ok(());
        };
        if inode.orphan || inode.staged.is_some() || inode.kind() == NodeKind::Dir {
            return Ok(());
        }
        let generation = self.backend.generation();
        if generation.is_some() && generation == inode.generation {
            return Ok(());
        }
        let stat = self
            .backend
            .stat(&inode.path)?
            .filter(|s| s.kind == inode.kind())
            .ok_or(Errno::ENOENT)?;
        let (mode, mtime) = self.shown(&stat);
        if let Some(inode) = state.inodes.get_mut(&ino) {
            inode.stat = stat;
            inode.mode = mode;
            inode.mtime_ns = mtime;
            inode.generation = generation;
        }
        Ok(())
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
        let mut state = self.lock();
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        if !self.allowed(caller, &inode.path, Operation::GetAttr) {
            return Err(Errno::ENOENT);
        }
        self.refresh(&mut state, ino)?;
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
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
        let mut entries = self.children_up_to(&state, &path, MAX_LISTING)?;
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
        state.dirs.insert(fh, DirHandle { path, items });
        Ok(fh)
    }

    /// The children of the directory at `path` that the vault has, with those made and not yet
    /// flushed, in name order and without repeats.
    ///
    /// # Errors
    ///
    /// [`Errno::EIO`] for more than `limit` entries (a listing is held whole, in memory).
    fn children_up_to(
        &self,
        state: &State,
        path: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, NodeKind)>, Errno> {
        const PAGE: usize = 4096;
        let mut all: Vec<(Vec<u8>, NodeKind)> = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let page = self.backend.children(path, after.as_deref(), PAGE)?;
            let done = page.len() < PAGE;
            after = page.last().map(|c| c.name.clone());
            all.extend(page.into_iter().map(|c| (c.name, c.kind)));
            if all.len() > limit {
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
        // A directory descriptor can reach another program (T-02) and the policy can change
        // after `opendir`: the question is asked again, for this caller, about the directory
        // and about each entry before it is shown (M-23, T-65).
        if !self.allowed(caller, &dir.path, Operation::List) {
            return Err(Errno::EACCES);
        }
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(dir.items.len());
        let mut page = Vec::new();
        for (index, (name, kind, ino)) in dir.items.iter().enumerate().skip(start) {
            if page.len() >= max {
                break;
            }
            let dots = name.as_slice() == b"." || name.as_slice() == b"..";
            let shown = dots
                || request::join(&dir.path, name)
                    .is_ok_and(|child| self.allowed(caller, &child, Operation::List));
            if shown {
                page.push(DirItem {
                    ino: *ino,
                    next: (index + 1) as u64,
                    kind: *kind,
                    name: name.clone(),
                });
            }
        }
        Ok(page)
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
        self.refresh(&mut state, ino)?;
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        match inode.kind() {
            NodeKind::Dir => return Err(Errno::EISDIR),
            NodeKind::Symlink => return Err(Errno::EINVAL),
            NodeKind::File => {}
        }
        let path = inode.path.clone();
        // The policy is asked with the state unlocked: a program that is asked about waits for
        // the user here, and the rest of the mount goes on meanwhile (A3).
        drop(state);
        let mut permitted = self.permitted(caller, &path, Operation::Read);
        if flags.write {
            permitted = permitted && self.permitted(caller, &path, Operation::Write);
        }
        let mut state = self.lock();
        self.refresh(&mut state, ino)?;
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        if !permitted || inode.path != path {
            // Refused, or the file moved or went while the user was asked: this open is not the
            // one that was decided.
            return Err(Errno::EACCES);
        }
        if flags.truncate {
            if !flags.write {
                return Err(Errno::EINVAL);
            }
            self.truncate_staged(&mut state, ino, 0)?;
        }
        self.open_handle(&mut state, caller, ino, flags.write)
    }

    pub(crate) fn open_handle(
        &self,
        state: &mut State,
        caller: &Caller,
        ino: u64,
        write: bool,
    ) -> Result<Opened, Errno> {
        let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        inode.opens += 1;
        let direct_io = self.secret(inode);
        let fh = state.next_fh;
        state.next_fh += 1;
        state.files.insert(
            fh,
            FileHandle {
                ino,
                write,
                opener: *caller,
                run: None,
            },
        );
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
        let kernel = caller.is_kernel() && self.config.owner_uid != 0;
        if !kernel {
            self.gate(caller)?;
        }
        request::check_read(offset, size)?;
        let state = self.lock();
        let handle = state.files.get(&fh).ok_or(Errno::EBADF)?;
        let inode = state.inodes.get(&handle.ino).ok_or(Errno::EBADF)?;
        // Asked again on every read, with this request's caller: a descriptor that another
        // program holds is that program's question (T-02). A read the kernel makes on its own
        // (read-ahead) is the opener's question (M-1).
        let asking = if kernel { &handle.opener } else { caller };
        if !self.allowed(asking, &inode.path, Operation::Read) {
            return Err(Errno::EACCES);
        }
        let empty = || SecretBuf::try_copy_from(&[]).map_err(|_| Errno::ENOMEM);
        if inode.orphan && inode.staged.is_none() {
            // Its content could not be kept, and its path now leads elsewhere or nowhere.
            return Err(Errno::EIO);
        }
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
        // The vault answers at the end of the file with fewer bytes or none, so a length this
        // mount read earlier never clips a read.
        let got = self.backend.read(&inode.path, offset, size as usize)?;
        if got.as_slice().is_empty() {
            empty()
        } else {
            Ok(got)
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Child;

    /// A vault that has `count` files in its root and nothing else.
    struct Many(usize);

    impl FsBackend for Many {
        fn stat(&self, _: &[u8]) -> Result<Option<Stat>, Errno> {
            Ok(None)
        }

        fn children(
            &self,
            _: &[u8],
            after: Option<&[u8]>,
            max: usize,
        ) -> Result<Vec<Child>, Errno> {
            let first = after.map_or(0, |a| {
                String::from_utf8_lossy(&a[1..])
                    .parse::<usize>()
                    .unwrap_or(0)
                    + 1
            });
            Ok((first..self.0.min(first + max))
                .map(|n| Child {
                    name: format!("f{n:08}").into_bytes(),
                    kind: NodeKind::File,
                })
                .collect())
        }

        fn read(&self, _: &[u8], _: u64, _: usize) -> Result<SecretBuf, Errno> {
            Err(Errno::ENOENT)
        }

        fn readlink(&self, _: &[u8]) -> Result<Vec<u8>, Errno> {
            Err(Errno::ENOENT)
        }

        fn commit(&self, _: Vec<crate::backend::Change<'_>>) -> Result<(), Errno> {
            Err(Errno::EIO)
        }
    }

    struct Allow;

    impl Decision for Allow {
        fn decide(&self, _: &Caller, _: &[u8], _: Operation) -> Verdict {
            Verdict::Allow
        }

        fn class_of(&self, _: &[u8]) -> PathClass {
            PathClass::Ordinary
        }
    }

    fn core(count: usize) -> FsCore<Many, Allow> {
        FsCore::new(
            Many(count),
            Allow,
            FsConfig {
                owner_uid: 1,
                owner_gid: 1,
                block: 1 << 20,
                staging_bytes: 1 << 20,
                max_file: 1 << 20,
                clock: || 0,
                group: GroupCommit::OFF,
            },
        )
    }

    // The limit is tested at its value and one above, with the page size straddled (a count of
    // 4,096 pages and a bit).
    #[test]
    fn a_listing_of_exactly_the_limit_is_made_and_one_more_is_refused() {
        for limit in [1, 4_095, 4_096, 4_097, 9_000] {
            let at = core(limit);
            let state = at.lock();
            let listed = at.children_up_to(&state, b"", limit).map(|v| v.len());
            assert_eq!(
                listed,
                Ok(limit),
                "{limit} entries under a limit of {limit}"
            );
            drop(state);
            let over = core(limit + 1);
            let state = over.lock();
            let listed = over.children_up_to(&state, b"", limit).map(|v| v.len());
            assert_eq!(listed, Err(Errno::EIO), "{} entries", limit + 1);
        }
    }
}

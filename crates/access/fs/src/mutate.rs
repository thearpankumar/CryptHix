//! The handlers that change a file: create, write, truncate, flush and release. What is written
//! is staged; a commit takes the whole file to the vault in one root (FS-87, FS-88).

use crate::attr::{Attr, SetAttr};
use crate::backend::{Change, FsBackend, NodeKind, Stat};
use crate::decision::{Caller, Decision, Operation, PathClass};
use crate::errno::Errno;
use crate::handlers::{BackendBase, Entry, Existing, FsCore, Opened};
use crate::request;
use crate::staging::Staging;
use crate::state::{Inode, Staged, State};

/// The bits of a mode a file keeps: the set-user-ID, set-group-ID and sticky bits are not
/// stored (the mount is `nosuid`, and no file of the vault should ask for them).
const MODE_MASK: u16 = 0o777;

impl<B: FsBackend, D: Decision> FsCore<B, D> {
    /// What may still be staged: the budget less what is held.
    fn allowance(&self, state: &State) -> u64 {
        self.config.staging_bytes.saturating_sub(state.held)
    }

    /// Makes sure the file has a staging area over the vault's version.
    pub(crate) fn ensure_staging(&self, state: &mut State, ino: u64) -> Result<(), Errno> {
        // The base's length is the vault's now, not what was known when the file was looked up.
        self.refresh(state, ino)?;
        let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        if inode.orphan && inode.staged.is_none() {
            // An orphan's content is its staging alone: its path now leads elsewhere or nowhere.
            return Err(Errno::EIO);
        }
        if inode.staged.is_none() {
            inode.staged = Some(Staged {
                staging: Staging::over(self.config.block, inode.stat.size),
                new: false,
            });
        }
        Ok(())
    }

    /// Cuts or extends the staged file to `len`.
    pub(crate) fn truncate_staged(
        &self,
        state: &mut State,
        ino: u64,
        len: u64,
    ) -> Result<(), Errno> {
        if len > self.config.max_file {
            return Err(Errno::EFBIG);
        }
        self.ensure_staging(state, ino)?;
        let now = (self.config.clock)();
        let State { inodes, held, .. } = state;
        let inode = inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        let staged = inode.staged.as_mut().ok_or(Errno::EIO)?;
        let before = staged.staging.held_bytes();
        staged.staging.truncate(len);
        *held = *held - before + staged.staging.held_bytes();
        inode.mtime_ns = now;
        Ok(())
    }

    /// Drops the staged changes of a file, giving back their memory.
    pub(crate) fn clear_staging(state: &mut State, ino: u64) {
        let State { inodes, held, .. } = state;
        if let Some(staged) = inodes.get_mut(&ino).and_then(|i| i.staged.take()) {
            *held = held.saturating_sub(staged.staging.held_bytes());
        }
    }

    /// Loads the rest of the file's base into its staging, so that the staging is the whole
    /// content and a commit needs nothing else.
    pub(crate) fn materialize(&self, state: &mut State, ino: u64) -> Result<(), Errno> {
        let allowance = self.allowance(state);
        let State { inodes, held, .. } = state;
        let inode = inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        let path = inode.path.clone();
        let staged = inode.staged.as_mut().ok_or(Errno::EIO)?;
        let before = staged.staging.held_bytes();
        let base = BackendBase {
            backend: &self.backend,
            path: &path,
        };
        let result = if staged.new {
            Ok(())
        } else {
            staged.staging.materialize(&base, allowance)
        };
        *held = *held - before + staged.staging.held_bytes();
        result
    }

    /// Commits the staged file, if there is one: its whole content with its mode and time, in
    /// one root. What is staged stays if the commit fails.
    pub(crate) fn commit_inode(&self, state: &mut State, ino: u64) -> Result<(), Errno> {
        let Some(inode) = state.inodes.get(&ino) else {
            return Ok(());
        };
        if inode.staged.is_none() {
            return Ok(());
        }
        if inode.orphan {
            // Never committed, and kept while it is open: it is all the descriptor still has.
            return Ok(());
        }
        self.materialize(state, ino)?;
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        let staged = inode.staged.as_ref().ok_or(Errno::EIO)?;
        let len = staged.staging.len();
        self.backend.commit(vec![Change::Put {
            path: inode.path.clone(),
            secret: inode.stat.secret,
            mode: inode.mode & MODE_MASK,
            mtime_ns: inode.mtime_ns,
            content: Box::new(staged.staging.reader()),
        }])?;
        let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        inode.stat.size = len;
        inode.stat.mode = Some(inode.mode & MODE_MASK);
        inode.stat.mtime_ns = Some(inode.mtime_ns);
        Self::clear_staging(state, ino);
        Ok(())
    }

    /// Whether closed files wait for a group commit.
    fn grouping(&self) -> bool {
        self.config.group.window_ns > 0
    }

    /// What a flush or a release does with the file `ino`: commit it (and, with grouping, with
    /// everything that waits) when grouping is off or the file is of the secret class, which
    /// never waits (M-1); else let it wait for the group, and commit the group if it is due.
    fn after_close(&self, state: &mut State, ino: u64) -> Result<(), Errno> {
        if !self.grouping() {
            return self.commit_inode(state, ino);
        }
        let Some(inode) = state.inodes.get(&ino) else {
            return Ok(());
        };
        if !inode.dirty() {
            return Ok(());
        }
        if self.secret(inode) {
            return self.commit_group(state);
        }
        if state.group_since.is_none() {
            state.group_since = Some((self.config.clock)());
        }
        // A failure shows at the next `fsync`, which finds the files still staged: a close
        // reports no error for files other than its own, as a write-back error would not.
        let _ = self.commit_if_due(state);
        Ok(())
    }

    /// Commits the group when it has waited the window, or holds the bytes bound.
    fn commit_if_due(&self, state: &mut State) -> Result<(), Errno> {
        let Some(since) = state.group_since else {
            return Ok(());
        };
        let now = (self.config.clock)();
        let group = self.config.group;
        let due = now.saturating_sub(since) >= group.window_ns || state.held >= group.held_bytes;
        if due && now >= state.group_retry {
            self.commit_group(state)
        } else {
            Ok(())
        }
    }

    /// Commits every file with staged changes in one root. What failed to be loaded or to
    /// land stays staged, and no new try is made before another window has passed.
    pub(crate) fn commit_group(&self, state: &mut State) -> Result<(), Errno> {
        let mut dirty: Vec<(Vec<u8>, u64)> = state
            .inodes
            .iter()
            .filter(|(_, i)| i.dirty())
            .map(|(ino, i)| (i.path.clone(), *ino))
            .collect();
        dirty.sort();
        let mut ready = Vec::new();
        let mut unloaded = false;
        for (_, ino) in dirty {
            if self.materialize(state, ino).is_ok() {
                ready.push(ino);
            } else {
                unloaded = true;
            }
        }
        let now = (self.config.clock)();
        if ready.is_empty() {
            state.group_since = unloaded.then_some(now);
            return if unloaded { Err(Errno::EIO) } else { Ok(()) };
        }
        let mut changes = Vec::with_capacity(ready.len());
        let mut lengths = Vec::with_capacity(ready.len());
        for ino in &ready {
            let inode = state.inodes.get(ino).ok_or(Errno::ENOENT)?;
            let staged = inode.staged.as_ref().ok_or(Errno::EIO)?;
            lengths.push(staged.staging.len());
            changes.push(Change::Put {
                path: inode.path.clone(),
                secret: inode.stat.secret,
                mode: inode.mode & MODE_MASK,
                mtime_ns: inode.mtime_ns,
                content: Box::new(staged.staging.reader()),
            });
        }
        if let Err(error) = self.backend.commit(changes) {
            state.group_retry = now.saturating_add(self.config.group.window_ns);
            return Err(error);
        }
        state.group_retry = 0;
        for (ino, len) in ready.into_iter().zip(lengths) {
            if let Some(inode) = state.inodes.get_mut(&ino) {
                inode.stat.size = len;
                inode.stat.mode = Some(inode.mode & MODE_MASK);
                inode.stat.mtime_ns = Some(inode.mtime_ns);
            }
            Self::clear_staging(state, ino);
            Self::reap_if_idle(state, ino);
        }
        state.group_since = state.inodes.values().any(Inode::dirty).then_some(now);
        if unloaded { Err(Errno::EIO) } else { Ok(()) }
    }

    /// Forgets an inode nothing refers to any more: not looked up, not open, nothing staged.
    fn reap_if_idle(state: &mut State, ino: u64) {
        let idle = state
            .inodes
            .get(&ino)
            .is_some_and(|i| i.opens == 0 && i.lookups == 0 && !i.dirty());
        if idle
            && let Some(inode) = state.inodes.remove(&ino)
            && !inode.orphan
            && state.by_path.get(&inode.path) == Some(&ino)
        {
            state.by_path.remove(&inode.path);
        }
    }

    /// Commits the group before returning: `fsync` and `fdatasync` of a file. A file of a
    /// mount with grouping lands together with every file that waits, in one root.
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`], [`Errno::EBADF`], [`Errno::EIO`] when the commit failed; the files
    /// stay staged and a later call tries again.
    pub fn fsync(&self, caller: &Caller, fh: u64) -> Result<(), Errno> {
        self.gate(caller)?;
        let mut state = self.lock();
        let ino = state.files.get(&fh).ok_or(Errno::EBADF)?.ino;
        if self.grouping() {
            self.commit_group(&mut state)
        } else {
            self.commit_inode(&mut state, ino)
        }
    }

    /// Commits the group before returning: `fsyncdir` (a file's directory entry is not durable
    /// before its directory is synced, fsync(2)) and a sync of the whole mount.
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`], [`Errno::EIO`] when the commit failed.
    pub fn sync_all(&self, caller: &Caller) -> Result<(), Errno> {
        self.gate(caller)?;
        let mut state = self.lock();
        self.commit_group(&mut state)
    }

    /// Called by the mount's timer: commits the group when its oldest file has waited the
    /// window.
    ///
    /// # Errors
    ///
    /// [`Errno::EIO`] when the commit failed; the files stay staged.
    pub fn tick(&self) -> Result<(), Errno> {
        let mut state = self.lock();
        self.commit_if_due(&mut state)
    }

    /// Commits every file that has staged changes: the unmount's last act. Returns how many
    /// files could not be committed (their changes are lost with the mount); each is tried.
    pub fn flush_all(&self) -> usize {
        let mut state = self.lock();
        if self.grouping() {
            return match self.commit_group(&mut state) {
                Ok(()) => 0,
                Err(_) => state.inodes.values().filter(|i| i.dirty()).count(),
            };
        }
        let dirty: Vec<u64> = state
            .inodes
            .iter()
            .filter(|(_, i)| i.dirty())
            .map(|(ino, _)| *ino)
            .collect();
        dirty
            .into_iter()
            .filter(|ino| self.commit_inode(&mut state, *ino).is_err())
            .count()
    }

    /// Makes a file in `parent`; it exists in the vault when it is flushed.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::EEXIST`].
    pub fn create(
        &self,
        caller: &Caller,
        parent: u64,
        name: &[u8],
        mode: u16,
        existing: Existing,
    ) -> Result<(Entry, Opened), Errno> {
        self.gate(caller)?;
        request::check_name(name)?;
        let mut state = self.lock();
        let dir = state.inodes.get(&parent).ok_or(Errno::ENOENT)?;
        if dir.kind() != NodeKind::Dir {
            return Err(Errno::ENOTDIR);
        }
        let path = request::join(&dir.path, name)?;
        if !self.allowed(caller, &path, Operation::Create)
            || !self.allowed(caller, &path, Operation::Lookup)
        {
            // A path the caller may not look up gets one answer whether or not an entry is
            // there, never "exists" or "is a directory" (M-23, T-65).
            return Err(Errno::EACCES);
        }
        if let Some((kind, known)) = self.entry_kind(&state, &path)? {
            if existing == Existing::Refuse {
                return Err(Errno::EEXIST);
            }
            if kind != NodeKind::File {
                return Err(if kind == NodeKind::Dir {
                    Errno::EISDIR
                } else {
                    Errno::EEXIST
                });
            }
            if !self.allowed(caller, &path, Operation::Write) {
                return Err(Errno::EACCES);
            }
            let ino = known.map_or_else(|| self.adopt(&mut state, &path), Ok)?;
            let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
            inode.lookups += 1;
            let attr = self.attr_of(ino, inode);
            let opened = self.open_handle(&mut state, caller, ino, true)?;
            return Ok((Entry { ino, attr }, opened));
        }
        let now = (self.config.clock)();
        let secret = self.decision.class_of(&path) == PathClass::Secret;
        let stat = Stat {
            kind: NodeKind::File,
            size: 0,
            secret,
            mode: Some(mode & MODE_MASK),
            mtime_ns: Some(now),
        };
        let ino = state.add(path, stat, mode & MODE_MASK, now);
        let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        inode.lookups = 1;
        inode.staged = Some(Staged {
            staging: Staging::empty(self.config.block),
            new: true,
        });
        let attr = self.attr_of(ino, inode);
        let opened = self.open_handle(&mut state, caller, ino, true)?;
        Ok((Entry { ino, attr }, opened))
    }

    /// Makes an inode for an entry the vault has and the table does not know.
    pub(crate) fn adopt(&self, state: &mut State, path: &[u8]) -> Result<u64, Errno> {
        let stat = self.backend.stat(path)?.ok_or(Errno::ENOENT)?;
        let (mode, mtime) = self.shown(&stat);
        Ok(state.add(path.to_vec(), stat, mode, mtime))
    }

    /// Writes `data` at `offset` into the staged copy of the file; returns the bytes written.
    ///
    /// # Errors
    ///
    /// [`Errno::EACCES`], [`Errno::EBADF`], [`Errno::EINVAL`], [`Errno::EFBIG`],
    /// [`Errno::ENOSPC`] when the staging memory is used up.
    pub fn write(
        &self,
        caller: &Caller,
        fh: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let kernel = caller.is_kernel() && self.config.owner_uid != 0;
        if !kernel {
            self.gate(caller)?;
        }
        request::check_write(offset, data.len(), self.config.max_file)?;
        let mut state = self.lock();
        let handle = state.files.get(&fh).ok_or(Errno::EBADF)?;
        if !handle.write {
            return Err(Errno::EBADF);
        }
        let ino = handle.ino;
        // Write-back of a mapped page arrives with no process and no user (T-03): it is the
        // opener's write, and the policy is asked about the opener again (M-1).
        let asking = if kernel { handle.opener } else { *caller };
        let inode = state.inodes.get(&ino).ok_or(Errno::EBADF)?;
        if !self.allowed(&asking, &inode.path, Operation::Write) {
            return Err(Errno::EACCES);
        }
        self.ensure_staging(&mut state, ino)?;
        let allowance = self.allowance(&state);
        let now = (self.config.clock)();
        let State { inodes, held, .. } = &mut *state;
        let inode = inodes.get_mut(&ino).ok_or(Errno::EBADF)?;
        let path = inode.path.clone();
        let staged = inode.staged.as_mut().ok_or(Errno::EIO)?;
        let before = staged.staging.held_bytes();
        let base = BackendBase {
            backend: &self.backend,
            path: &path,
        };
        let result = staged.staging.write(&base, offset, data, allowance);
        *held = *held - before + staged.staging.held_bytes();
        result?;
        inode.mtime_ns = now;
        Ok(data.len())
    }

    /// Commits what was written to the file, if anything. Used for `flush` and `fsync`.
    ///
    /// # Errors
    ///
    /// [`Errno::EIO`] when the commit failed; what was written is kept, so a later flush
    /// retries.
    pub fn flush(&self, caller: &Caller, fh: u64) -> Result<(), Errno> {
        self.gate(caller)?;
        let mut state = self.lock();
        let ino = state.files.get(&fh).ok_or(Errno::EBADF)?.ino;
        self.after_close(&mut state, ino)
    }

    /// Closes a file handle; what was written and not committed is committed now. If that
    /// fails the changes stay staged: a later flush, or the unmount, tries again.
    ///
    /// # Errors
    ///
    /// [`Errno::EIO`] when the commit failed.
    pub fn release(&self, fh: u64) -> Result<(), Errno> {
        let mut state = self.lock();
        let ino = state.files.remove(&fh).ok_or(Errno::EBADF)?.ino;
        if let Some(inode) = state.inodes.get_mut(&ino) {
            inode.opens = inode.opens.saturating_sub(1);
        }
        let result = self.after_close(&mut state, ino);
        let idle = state
            .inodes
            .get(&ino)
            .is_some_and(|i| i.opens == 0 && i.lookups == 0 && !i.dirty());
        if idle {
            Self::clear_staging(&mut state, ino);
            if let Some(inode) = state.inodes.remove(&ino)
                && !inode.orphan
                && state.by_path.get(&inode.path) == Some(&ino)
            {
                state.by_path.remove(&inode.path);
            }
        } else if state
            .inodes
            .get(&ino)
            .is_some_and(|i| i.orphan && i.opens == 0)
        {
            Self::clear_staging(&mut state, ino);
        }
        result
    }

    /// Changes the mode, length or time of `ino`.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), and the errors of the commit.
    pub fn setattr(&self, caller: &Caller, ino: u64, set: &SetAttr) -> Result<Attr, Errno> {
        self.gate(caller)?;
        let mut state = self.lock();
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        // Every setattr answers with the attributes: what getattr refuses, it refuses alike
        // (M-23).
        if !self.allowed(caller, &inode.path, Operation::GetAttr) {
            return Err(Errno::ENOENT);
        }
        let changes = set.mode.is_some() || set.size.is_some() || set.mtime_ns.is_some();
        if changes && !self.allowed(caller, &inode.path, Operation::Write) {
            return Err(Errno::EACCES);
        }
        match inode.kind() {
            // A directory and a link keep the mode the mount shows: the vault stores none.
            NodeKind::Dir if set.size.is_some() => return Err(Errno::EISDIR),
            NodeKind::Symlink if set.size.is_some() => return Err(Errno::EINVAL),
            NodeKind::Dir | NodeKind::Symlink => return Ok(self.attr_of(ino, inode)),
            NodeKind::File => {}
        }
        // An orphan's path leads to another file or none: its changes stay in memory.
        let keep = inode.dirty() || inode.orphan;
        let is_new = inode.staged.as_ref().is_some_and(|s| s.new);
        let (old_mode, old_mtime) = (inode.mode, inode.mtime_ns);
        // A truncation is committed now; a mode or time on a file with changes staged goes
        // with them, and on a file never flushed there is nothing in the vault to change.
        let staged_change = set.size.is_some() && !is_new;
        if let Some(size) = set.size {
            self.truncate_staged(&mut state, ino, size)?;
        }
        let now = (self.config.clock)();
        let inode = state.inodes.get_mut(&ino).ok_or(Errno::ENOENT)?;
        if let Some(mode) = set.mode {
            inode.mode = mode & MODE_MASK;
        }
        if let Some(mtime) = set.mtime_ns {
            inode.mtime_ns = mtime.unwrap_or(now);
        }
        let result = if staged_change && self.grouping() {
            // A truncation waits for the group like a write does, unless the file is secret.
            let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
            if self.secret(inode) {
                self.commit_group(&mut state)
            } else {
                if state.group_since.is_none() {
                    state.group_since = Some((self.config.clock)());
                }
                let _ = self.commit_if_due(&mut state);
                Ok(())
            }
        } else if staged_change {
            self.commit_inode(&mut state, ino)
        } else if !keep && (set.mode.is_some() || set.mtime_ns.is_some()) {
            let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
            let retag = Change::Retag {
                path: inode.path.clone(),
                mode: inode.mode,
                mtime_ns: inode.mtime_ns,
            };
            self.backend.commit(vec![retag]).map(|()| {
                if let Some(inode) = state.inodes.get_mut(&ino) {
                    inode.stat.mode = Some(inode.mode);
                    inode.stat.mtime_ns = Some(inode.mtime_ns);
                }
            })
        } else {
            Ok(())
        };
        if let Err(error) = result {
            // Nothing landed: the old mode and time stay (a staged change stays staged).
            if let Some(inode) = state.inodes.get_mut(&ino)
                && !inode.dirty()
            {
                (inode.mode, inode.mtime_ns) = (old_mode, old_mtime);
            }
            return Err(error);
        }
        let inode = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        Ok(self.attr_of(ino, inode))
    }
}

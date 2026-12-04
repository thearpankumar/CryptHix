//! The handlers that change the tree: directories, links, removal and rename. Each lands in
//! one commit, with the content of any file below the change that was written and not flushed,
//! so one root holds the whole change (FS-87).

use crate::backend::{Change, FsBackend, NodeKind, Stat};
use crate::decision::{Caller, Decision, Operation};
use crate::errno::Errno;
use crate::handlers::{Entry, FsCore, RENAME_NOREPLACE, parent_of};
use crate::request;
use crate::state::State;

const MODE_MASK: u16 = 0o777;

impl<B: FsBackend, D: Decision> FsCore<B, D> {
    /// What is at `path`: the table first (it holds files made and not yet flushed), then the
    /// vault. The inode number is given when the table knows the entry.
    pub(crate) fn entry_kind(
        &self,
        state: &State,
        path: &[u8],
    ) -> Result<Option<(NodeKind, Option<u64>)>, Errno> {
        if let Some(ino) = state.by_path.get(path)
            && let Some(inode) = state.inodes.get(ino)
        {
            return Ok(Some((inode.kind(), Some(*ino))));
        }
        Ok(self.backend.stat(path)?.map(|stat| (stat.kind, None)))
    }

    /// Whether the directory at `path` has any child, in the vault or only in memory.
    fn has_children(&self, state: &State, path: &[u8]) -> Result<bool, Errno> {
        if !self.backend.children(path, None, 1)?.is_empty() {
            return Ok(true);
        }
        Ok(state.inodes.values().any(|inode| {
            !inode.orphan
                && inode.staged.as_ref().is_some_and(|s| s.new)
                && parent_of(&inode.path) == path
        }))
    }

    /// Before a file that is open is removed or replaced: its content is loaded into its
    /// staging, so the descriptor keeps working on what the file was.
    fn prepare_orphan(&self, state: &mut State, ino: u64) {
        let Some(inode) = state.inodes.get(&ino) else {
            return;
        };
        if inode.opens == 0 || inode.kind() != NodeKind::File {
            return;
        }
        let loaded = self
            .ensure_staging(state, ino)
            .and_then(|()| self.materialize(state, ino));
        if loaded.is_err() {
            // Too large to keep: reads of the descriptor fail rather than show other bytes.
            Self::clear_staging(state, ino);
        }
    }

    /// After a path stopped leading to `ino`: no path leads to it; it lives while it is open.
    fn finish_orphan(state: &mut State, ino: u64) {
        let Some(inode) = state.inodes.get_mut(&ino) else {
            return;
        };
        inode.orphan = true;
        let path = inode.path.clone();
        let idle = inode.opens == 0 && inode.lookups == 0;
        if state.by_path.get(&path) == Some(&ino) {
            state.by_path.remove(&path);
        }
        if idle {
            Self::clear_staging(state, ino);
            state.inodes.remove(&ino);
        } else if state.inodes.get(&ino).is_some_and(|i| i.opens == 0) {
            Self::clear_staging(state, ino);
        }
    }

    /// The parent directory's path, checked to be a directory.
    fn dir_path(state: &State, ino: u64) -> Result<Vec<u8>, Errno> {
        let dir = state.inodes.get(&ino).ok_or(Errno::ENOENT)?;
        if dir.kind() == NodeKind::Dir {
            Ok(dir.path.clone())
        } else {
            Err(Errno::ENOTDIR)
        }
    }

    fn add_entry(&self, state: &mut State, path: Vec<u8>, stat: Stat) -> Entry {
        let (mode, mtime) = self.shown(&stat);
        let ino = state.add(path, stat, mode, mtime);
        let inode = state.inodes.get_mut(&ino).expect("just added");
        inode.lookups = 1;
        Entry {
            ino,
            attr: self.attr_of(ino, inode),
        }
    }

    /// Makes a directory.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::EEXIST`].
    pub fn mkdir(&self, caller: &Caller, parent: u64, name: &[u8]) -> Result<Entry, Errno> {
        self.gate(caller)?;
        request::check_name(name)?;
        let mut state = self.lock();
        let path = request::join(&Self::dir_path(&state, parent)?, name)?;
        if !self.allowed(caller, &path, Operation::Create) {
            return Err(Errno::EACCES);
        }
        if self.entry_kind(&state, &path)?.is_some() {
            return Err(Errno::EEXIST);
        }
        self.backend.commit(vec![Change::Mkdir(path.clone())])?;
        let stat = Stat {
            kind: NodeKind::Dir,
            size: 0,
            secret: false,
            mode: None,
            mtime_ns: Some((self.config.clock)()),
        };
        Ok(self.add_entry(&mut state, path, stat))
    }

    /// Makes a symbolic link.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::EEXIST`].
    pub fn symlink(
        &self,
        caller: &Caller,
        parent: u64,
        name: &[u8],
        target: &[u8],
    ) -> Result<Entry, Errno> {
        self.gate(caller)?;
        request::check_name(name)?;
        request::check_target(target)?;
        let mut state = self.lock();
        let path = request::join(&Self::dir_path(&state, parent)?, name)?;
        if !self.allowed(caller, &path, Operation::Create) {
            return Err(Errno::EACCES);
        }
        if self.entry_kind(&state, &path)?.is_some() {
            return Err(Errno::EEXIST);
        }
        self.backend.commit(vec![Change::Symlink {
            path: path.clone(),
            target: target.to_vec(),
        }])?;
        let stat = Stat {
            kind: NodeKind::Symlink,
            size: target.len() as u64,
            secret: false,
            mode: None,
            mtime_ns: Some((self.config.clock)()),
        };
        Ok(self.add_entry(&mut state, path, stat))
    }

    /// Removes a file or link.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::EISDIR`].
    pub fn unlink(&self, caller: &Caller, parent: u64, name: &[u8]) -> Result<(), Errno> {
        self.remove(caller, parent, name, false)
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::ENOTDIR`], [`Errno::ENOTEMPTY`].
    pub fn rmdir(&self, caller: &Caller, parent: u64, name: &[u8]) -> Result<(), Errno> {
        self.remove(caller, parent, name, true)
    }

    fn remove(&self, caller: &Caller, parent: u64, name: &[u8], dir: bool) -> Result<(), Errno> {
        self.gate(caller)?;
        request::check_name(name)?;
        let mut state = self.lock();
        let path = request::join(&Self::dir_path(&state, parent)?, name)?;
        if !self.allowed(caller, &path, Operation::Remove) {
            return Err(Errno::EACCES);
        }
        let (kind, known) = self.entry_kind(&state, &path)?.ok_or(Errno::ENOENT)?;
        match (dir, kind) {
            (true, NodeKind::Dir) | (false, NodeKind::File | NodeKind::Symlink) => {}
            (true, _) => return Err(Errno::ENOTDIR),
            (false, _) => return Err(Errno::EISDIR),
        }
        if dir && self.has_children(&state, &path)? {
            return Err(Errno::ENOTEMPTY);
        }
        let unflushed = known
            .and_then(|ino| state.inodes.get(&ino))
            .is_some_and(|i| i.staged.as_ref().is_some_and(|s| s.new));
        if !unflushed {
            if let Some(ino) = known {
                self.prepare_orphan(&mut state, ino);
            }
            self.backend.commit(vec![Change::Remove(path)])?;
        }
        if let Some(ino) = known {
            Self::finish_orphan(&mut state, ino);
        }
        Ok(())
    }

    /// Moves an entry.
    ///
    /// # Errors
    ///
    /// As [`lookup`](Self::lookup), [`Errno::EEXIST`] with `RENAME_NOREPLACE`,
    /// [`Errno::ENOTEMPTY`], [`Errno::EINVAL`].
    pub fn rename(
        &self,
        caller: &Caller,
        parent: u64,
        name: &[u8],
        new_parent: u64,
        new_name: &[u8],
        flags: u32,
    ) -> Result<(), Errno> {
        self.gate(caller)?;
        request::check_name(name)?;
        request::check_name(new_name)?;
        if flags & !RENAME_NOREPLACE != 0 {
            return Err(Errno::EINVAL);
        }
        let mut state = self.lock();
        let from = request::join(&Self::dir_path(&state, parent)?, name)?;
        let to = request::join(&Self::dir_path(&state, new_parent)?, new_name)?;
        if !self.allowed(caller, &from, Operation::Rename)
            || !self.allowed(caller, &to, Operation::Rename)
        {
            return Err(Errno::EACCES);
        }
        let (kind, _) = self.entry_kind(&state, &from)?.ok_or(Errno::ENOENT)?;
        if from == to {
            return Ok(());
        }
        if to.starts_with(&[from.as_slice(), b"/"].concat()) {
            return Err(Errno::EINVAL);
        }
        let target = self.entry_kind(&state, &to)?;
        if let Some((target_kind, _)) = target {
            self.check_target(&state, kind, target_kind, flags, &to)?;
        }
        let dirty = Self::dirty_under(&state, &from);
        for ino in &dirty {
            self.materialize(&mut state, *ino)?;
        }
        if let Some((_, Some(ino))) = target {
            self.prepare_orphan(&mut state, ino);
        }
        self.commit_rename(&state, &dirty, &from, &to, target.is_some())?;
        // Landed: the staged files are in the vault, the paths follow the move, and what the
        // move replaced lives on only through its open descriptors.
        for ino in dirty {
            if let Some(inode) = state.inodes.get_mut(&ino) {
                if let Some(staged) = &inode.staged {
                    inode.stat.size = staged.staging.len();
                }
                inode.stat.mode = Some(inode.mode & MODE_MASK);
                inode.stat.mtime_ns = Some(inode.mtime_ns);
            }
            Self::clear_staging(&mut state, ino);
        }
        if let Some((_, Some(ino))) = target {
            Self::finish_orphan(&mut state, ino);
        }
        Self::rekey(&mut state, &from, &to);
        Ok(())
    }

    fn check_target(
        &self,
        state: &State,
        kind: NodeKind,
        target: NodeKind,
        flags: u32,
        to: &[u8],
    ) -> Result<(), Errno> {
        if flags & RENAME_NOREPLACE != 0 {
            return Err(Errno::EEXIST);
        }
        match (kind == NodeKind::Dir, target == NodeKind::Dir) {
            (true, false) => Err(Errno::ENOTDIR),
            (false, true) => Err(Errno::EISDIR),
            (true, true) if self.has_children(state, to)? => Err(Errno::ENOTEMPTY),
            _ => Ok(()),
        }
    }

    /// The files at or below `from` with changes staged, in path order.
    fn dirty_under(state: &State, from: &[u8]) -> Vec<u64> {
        let below = [from, b"/"].concat();
        let mut found: Vec<(&Vec<u8>, u64)> = state
            .inodes
            .iter()
            .filter(|(_, i)| i.dirty() && (i.path == from || i.path.starts_with(&below)))
            .map(|(ino, i)| (&i.path, *ino))
            .collect();
        found.sort();
        found.into_iter().map(|(_, ino)| ino).collect()
    }

    fn commit_rename(
        &self,
        state: &State,
        dirty: &[u64],
        from: &[u8],
        to: &[u8],
        replace: bool,
    ) -> Result<(), Errno> {
        let mut changes = Vec::new();
        for ino in dirty {
            let inode = state.inodes.get(ino).ok_or(Errno::ENOENT)?;
            let staged = inode.staged.as_ref().ok_or(Errno::EIO)?;
            changes.push(Change::Put {
                path: inode.path.clone(),
                secret: inode.stat.secret,
                mode: inode.mode & MODE_MASK,
                mtime_ns: inode.mtime_ns,
                content: Box::new(staged.staging.reader()),
            });
        }
        if replace {
            changes.push(Change::Remove(to.to_vec()));
        }
        changes.push(Change::Rename {
            from: from.to_vec(),
            to: to.to_vec(),
        });
        self.backend.commit(changes)
    }

    /// Moves every inode at or below `from` to the same place below `to`.
    fn rekey(state: &mut State, from: &[u8], to: &[u8]) {
        let below = [from, b"/"].concat();
        let moved: Vec<(Vec<u8>, u64)> = state
            .by_path
            .iter()
            .filter(|(path, _)| path.as_slice() == from || path.starts_with(&below))
            .map(|(path, ino)| (path.clone(), *ino))
            .collect();
        for (old, _) in &moved {
            state.by_path.remove(old);
        }
        for (old, ino) in moved {
            let mut new = to.to_vec();
            new.extend_from_slice(&old[from.len()..]);
            if let Some(inode) = state.inodes.get_mut(&ino) {
                inode.path.clone_from(&new);
            }
            state.by_path.insert(new, ino);
        }
    }
}

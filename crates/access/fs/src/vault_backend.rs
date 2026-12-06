//! A held vault as the mount's backend.

use std::sync::{Arc, Mutex};

use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_vault::error::VaultError;
use crypthix_vault::fs::{FsChange, FsKind};
use crypthix_vault::held::HeldVault;

use crate::backend::{Change, Child, FsBackend, NodeKind, Stat};
use crate::errno::Errno;

/// A held vault shared with whatever else serves it (the daemon's own requests), behind one
/// lock: the vault has one owner at a time. The owner takes the vault out (`None`) when it gives
/// it up (a lock, or a write it could not follow), which drops the vault and its writer lock
/// whoever else holds this handle: a mount that is still up then answers every request with an
/// input/output error.
pub type SharedVault = Arc<Mutex<Option<HeldVault>>>;

/// A held vault as the mount's backend.
pub struct VaultBackend {
    vault: SharedVault,
    clock: fn() -> u64,
}

impl VaultBackend {
    /// The mount's view of `vault`; `clock` gives Unix seconds for the roots it commits.
    #[must_use]
    pub const fn new(vault: SharedVault, clock: fn() -> u64) -> Self {
        Self { vault, clock }
    }

    /// Runs `f` on the vault. A vault that was given up and a lock that a panic poisoned are
    /// both an input/output error, never a panic of this thread (style guide: poison is a bug,
    /// and a data path never panics).
    fn run<T>(&self, f: impl FnOnce(&mut HeldVault) -> Result<T, VaultError>) -> Result<T, Errno> {
        let mut guard = self.vault.lock().map_err(|_| Errno::EIO)?;
        let vault = guard.as_mut().ok_or(Errno::EIO)?;
        f(vault).map_err(|e| errno_of(&e))
    }
}

/// What a vault's failure is, to the caller of the mount: a missing file and a change the
/// vault's rules refuse are told apart by the kind of error, everything else (damage, a lock)
/// is an input/output error and the text never reaches the caller.
fn errno_of(error: &VaultError) -> Errno {
    match error {
        VaultError::NotFound(_) => Errno::ENOENT,
        VaultError::Refused(_) | VaultError::Usage(_) => Errno::EINVAL,
        _ => Errno::EIO,
    }
}

const fn kind_of(kind: FsKind) -> NodeKind {
    match kind {
        FsKind::Dir => NodeKind::Dir,
        FsKind::Symlink => NodeKind::Symlink,
        FsKind::File => NodeKind::File,
    }
}

impl FsBackend for VaultBackend {
    fn generation(&self) -> Option<u64> {
        self.run(|vault| Ok(vault.fs_generation())).ok()
    }

    fn stat(&self, path: &[u8]) -> Result<Option<Stat>, Errno> {
        let stat = self.run(|vault| vault.fs_stat(path))?;
        Ok(stat.map(|s| Stat {
            kind: kind_of(s.kind),
            size: s.size,
            secret: s.secret,
            mode: s.mode,
            mtime_ns: s.mtime_ns,
        }))
    }

    fn children(&self, dir: &[u8], after: Option<&[u8]>, max: usize) -> Result<Vec<Child>, Errno> {
        let children = self.run(|vault| vault.fs_children(dir, after, max))?;
        Ok(children
            .into_iter()
            .map(|c| Child {
                name: c.name,
                kind: kind_of(c.kind),
            })
            .collect())
    }

    fn read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, Errno> {
        self.run(|vault| vault.fs_read(path, offset, len))
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.run(|vault| vault.fs_readlink(path))
    }

    fn commit(&self, changes: Vec<Change<'_>>) -> Result<(), Errno> {
        let converted: Vec<FsChange<'_>> = changes
            .into_iter()
            .map(|change| match change {
                Change::Put {
                    path,
                    secret,
                    mode,
                    mtime_ns,
                    content,
                } => FsChange::Put {
                    path,
                    secret,
                    mode,
                    mtime_ns,
                    source: content,
                },
                Change::Retag {
                    path,
                    mode,
                    mtime_ns,
                } => FsChange::Retag {
                    path,
                    mode,
                    mtime_ns,
                },
                Change::Mkdir(path) => FsChange::Mkdir(path),
                Change::Symlink { path, target } => FsChange::Symlink { path, target },
                Change::Remove(path) => FsChange::Remove(path),
                Change::Rename { from, to } => FsChange::Rename { from, to },
            })
            .collect();
        let now = (self.clock)();
        self.run(|vault| vault.fs_commit(converted, now).map(|_| ()))
    }
}

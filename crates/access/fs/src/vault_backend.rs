//! A held vault as the mount's backend.

use std::sync::{Arc, Mutex, MutexGuard};

use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_vault::error::VaultError;
use crypthix_vault::fs::{FsChange, FsKind};
use crypthix_vault::held::HeldVault;

use crate::backend::{Change, Child, FsBackend, NodeKind, Stat};
use crate::errno::Errno;

/// A held vault, shared with whatever else serves it (the daemon's own requests), behind one
/// lock: the vault has one owner at a time.
pub struct VaultBackend {
    vault: Arc<Mutex<HeldVault>>,
    clock: fn() -> u64,
}

impl VaultBackend {
    /// The mount's view of `vault`; `clock` gives Unix seconds for the roots it commits.
    #[must_use]
    pub const fn new(vault: Arc<Mutex<HeldVault>>, clock: fn() -> u64) -> Self {
        Self { vault, clock }
    }

    fn held(&self) -> Result<MutexGuard<'_, HeldVault>, Errno> {
        self.vault.lock().map_err(|_| Errno::EIO)
    }
}

/// What a vault's failure is, to the caller of the mount: the text of a missing file is told
/// apart, everything else (damage, a lock, a refused change) is an input/output error and the
/// text never reaches the caller.
fn errno_of(error: &VaultError) -> Errno {
    if error.to_string().starts_with("NotFound") {
        Errno::ENOENT
    } else {
        Errno::EIO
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
    fn stat(&self, path: &[u8]) -> Result<Option<Stat>, Errno> {
        let stat = self.held()?.fs_stat(path).map_err(|e| errno_of(&e))?;
        Ok(stat.map(|s| Stat {
            kind: kind_of(s.kind),
            size: s.size,
            secret: s.secret,
            mode: s.mode,
            mtime_ns: s.mtime_ns,
        }))
    }

    fn children(&self, dir: &[u8], after: Option<&[u8]>, max: usize) -> Result<Vec<Child>, Errno> {
        let children = self
            .held()?
            .fs_children(dir, after, max)
            .map_err(|e| errno_of(&e))?;
        Ok(children
            .into_iter()
            .map(|c| Child {
                name: c.name,
                kind: kind_of(c.kind),
            })
            .collect())
    }

    fn read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, Errno> {
        self.held()?
            .fs_read(path, offset, len)
            .map_err(|e| errno_of(&e))
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.held()?.fs_readlink(path).map_err(|e| errno_of(&e))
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
        self.held()?
            .fs_commit(converted, now)
            .map(|_| ())
            .map_err(|e| errno_of(&e))
    }
}

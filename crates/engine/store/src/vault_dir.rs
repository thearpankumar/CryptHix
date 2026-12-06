//! The folder of one vault and its single-writer lock (FS-89, FS-92).

use std::error::Error;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::fs::RealFs;
use crate::local::LocalBackend;

/// Why a writer lock was not taken.
#[non_exhaustive]
#[derive(Debug)]
pub enum LockError {
    /// Another writer holds it.
    Held,
    /// An I/O error.
    Io(io::Error),
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LockError::Held => f.write_str("another writer holds the vault lock"),
            LockError::Io(_) => f.write_str("the vault folder could not be used"),
        }
    }
}

impl Error for LockError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            LockError::Held => None,
            LockError::Io(error) => Some(error),
        }
    }
}

/// The one writer of a vault. The lock is released when this is dropped or the process dies.
#[derive(Debug)]
pub struct WriterLock {
    _file: File,
    /// Device and inode of the lock file, so the lock is known to belong to one vault.
    identity: (u64, u64),
}

impl WriterLock {
    /// Whether this lock is the one on `vault`'s `device/lock`, and not a lock of another
    /// vault: a sweep or a marking commit under the wrong vault's lock would run with no
    /// protection against that vault's writer.
    #[must_use]
    pub fn guards(&self, vault: &VaultDir) -> bool {
        fs::symlink_metadata(vault.root.join("device/lock"))
            .is_ok_and(|named| (named.dev(), named.ino()) == self.identity)
    }
}

/// A vault folder on disk.
#[derive(Debug)]
pub struct VaultDir {
    root: PathBuf,
}

/// The folders of a vault (format spec section 18). `store/` holds exactly what a backend
/// holds, `device/` never leaves the machine and `config/` changes only through the API.
const FOLDERS: [&str; 13] = [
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
    "device/queue",
    "device/cache",
    "config",
];

/// Opens without following a symlink: a lock file that is a link would let anyone who can
/// plant one point two vaults at one file, or one vault at a file nobody holds.
const NOFOLLOW: i32 = rustix::fs::OFlags::NOFOLLOW.bits().cast_signed();

impl VaultDir {
    /// Makes the layout of a new vault under `root`.
    ///
    /// # Errors
    ///
    /// An I/O error, or `AlreadyExists` if `root` holds a vault, or `Unsupported` if the file
    /// system has no no-replace links.
    pub fn create(root: &Path) -> io::Result<Self> {
        if root.join("store").exists() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let mut builder = DirBuilder::new();
        builder.recursive(true).mode(0o700);
        for folder in FOLDERS {
            builder.create(root.join(folder))?;
        }
        let vault = Self {
            root: root.to_owned(),
        };
        vault.probe_links(&|from, to| fs::hard_link(from, to))?;
        vault.sync_layout()?;
        Ok(vault)
    }

    /// Opens an existing vault folder.
    ///
    /// # Errors
    ///
    /// `NotFound` if the layout is missing.
    pub fn open(root: &Path) -> io::Result<Self> {
        for folder in FOLDERS {
            if !root.join(folder).is_dir() {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        Ok(Self {
            root: root.to_owned(),
        })
    }

    /// Checks that the store supports links that fail when the name exists: the
    /// compare-and-swap of a root. A store that does not is refused (FS-87).
    fn probe_links(&self, link_with: &dyn Fn(&Path, &Path) -> io::Result<()>) -> io::Result<()> {
        let tmp = self.root.join("device/tmp");
        let (one, two) = (tmp.join("probe-a"), tmp.join("probe-b"));
        let result = (|| {
            fs::write(&one, b"probe")?;
            fs::write(&two, b"probe")?;
            let link = tmp.join("probe-link");
            match link_with(&one, &link) {
                Ok(()) => {}
                Err(error) if crate::local::is_no_links(&error) => {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                Err(error) => return Err(error),
            }
            // The second link to the same name must fail, and leave the first untouched.
            let refused = link_with(&two, &link);
            let kept = fs::read(&link)?;
            let _ = fs::remove_file(&link);
            match refused {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && kept == b"probe" => {
                    Ok(())
                }
                _ => Err(io::ErrorKind::Unsupported.into()),
            }
        })();
        let _ = fs::remove_file(&one);
        let _ = fs::remove_file(&two);
        result
    }

    /// Makes the layout durable: every folder and its parent.
    fn sync_layout(&self) -> io::Result<()> {
        for folder in FOLDERS {
            File::open(self.root.join(folder))?.sync_all()?;
        }
        File::open(&self.root)?.sync_all()
    }

    /// The backend over `store/`, for a caller that holds the writer lock: it refuses a lock of
    /// another vault. The backend must not outlive the lock (the daemon owns that rule; the
    /// type does not tie them).
    ///
    /// # Errors
    ///
    /// [`LockError::Io`] if `lock` is not this vault's.
    pub fn writer_backend(&self, lock: &WriterLock) -> Result<LocalBackend<RealFs>, LockError> {
        if lock.guards(self) {
            Ok(self.backend())
        } else {
            Err(LockError::Io(io::Error::other(
                "the lock belongs to another vault",
            )))
        }
    }

    /// The backend over `store/` for reading and for what needs no lock (a reader, `init`).
    #[must_use]
    pub fn backend(&self) -> LocalBackend<RealFs> {
        LocalBackend::new(RealFs::new(self.root.clone()))
    }

    /// The vault folder.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Takes the single-writer lock (`flock` on `device/lock`) and removes the temporary files
    /// of a writer that died. The kernel drops the lock when the process dies, so a lock file
    /// left behind blocks nobody.
    ///
    /// # Errors
    ///
    /// [`LockError::Held`] if another writer has it.
    pub fn lock_writer(&self) -> Result<WriterLock, LockError> {
        let path = self.root.join("device/lock");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(NOFOLLOW)
            .open(&path)
            .map_err(LockError::Io)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(LockError::Held),
            Err(TryLockError::Error(error)) => return Err(LockError::Io(error)),
        }
        // A holder that deleted and recreated the file would let a second writer lock the new
        // one: the file we locked must still be the file at the name.
        let (ours, named) = (
            file.metadata().map_err(LockError::Io)?,
            fs::symlink_metadata(&path).map_err(LockError::Io)?,
        );
        if (ours.dev(), ours.ino()) != (named.dev(), named.ino()) {
            return Err(LockError::Io(io::Error::other(
                "the lock file was replaced",
            )));
        }
        self.clean_temp_files().map_err(LockError::Io)?;
        Ok(WriterLock {
            _file: file,
            identity: (ours.dev(), ours.ino()),
        })
    }

    /// [`lock_writer`](Self::lock_writer) that waits for a holder, at most `wait`: a commit that
    /// starts while a rotation runs (one writer per vault, FS-89) waits for the lock for a bounded
    /// time and is then refused with [`LockError::Held`], which the caller can retry. It polls
    /// every 20 ms; a zero `wait` is one try, and a `wait` too long to add to the clock (for
    /// example `Duration::MAX`) waits for the holder with no deadline, and never panics.
    ///
    /// # Errors
    ///
    /// [`LockError::Held`] if another writer still has it after `wait`, [`LockError::Io`] for
    /// any other failure, at once.
    pub fn lock_writer_for(&self, wait: std::time::Duration) -> Result<WriterLock, LockError> {
        const POLL: std::time::Duration = std::time::Duration::from_millis(20);
        let deadline = std::time::Instant::now().checked_add(wait);
        loop {
            match self.lock_writer() {
                Err(LockError::Held) => {
                    let pause = match deadline {
                        Some(deadline) => {
                            let left =
                                deadline.saturating_duration_since(std::time::Instant::now());
                            if left.is_zero() {
                                return Err(LockError::Held);
                            }
                            left.min(POLL)
                        }
                        None => POLL,
                    };
                    std::thread::sleep(pause);
                }
                other => return other,
            }
        }
    }

    /// Removes what a writer that died left in `device/tmp`. Only the lock holder calls it.
    fn clean_temp_files(&self) -> io::Result<()> {
        for entry in fs::read_dir(self.root.join("device/tmp"))? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> VaultDir {
        // Beside the test binary, in the build folder, and not in /tmp (which is memory).
        let exe = std::env::current_exe().expect("the test binary");
        let root = exe
            .parent()
            .expect("its folder")
            .join(format!("probe-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("device/tmp")).expect("makes the folder");
        VaultDir { root }
    }

    /// A link that behaves as a store without no-replace links: a second link to a name that
    /// exists replaces it and succeeds.
    #[test]
    fn a_store_whose_second_link_replaces_the_name_is_refused() {
        let dir = folder("replaces");
        let result = dir.probe_links(&|from, to| {
            let _ = fs::remove_file(to);
            fs::hard_link(from, to)
        });
        assert_eq!(
            result.expect_err("refused").kind(),
            io::ErrorKind::Unsupported
        );
        assert!(
            fs::read_dir(dir.root.join("device/tmp"))
                .expect("lists")
                .next()
                .is_none(),
            "the probe leaves nothing"
        );
        let _ = fs::remove_dir_all(&dir.root);
    }

    /// A refusal of links with `EPERM` (a file system that has none) is `Unsupported`; any
    /// other failure of the first link is passed on as it is, and a second link that fails for
    /// another reason than the name existing is `Unsupported` too.
    #[test]
    fn a_store_that_has_no_links_or_fails_them_is_refused_and_says_why() {
        let dir = folder("no-links");
        let perm = || io::Error::from_raw_os_error(rustix::io::Errno::PERM.raw_os_error());
        let result = dir.probe_links(&|_, _| Err(perm()));
        assert_eq!(
            result.expect_err("refused").kind(),
            io::ErrorKind::Unsupported
        );
        let result = dir.probe_links(&|_, _| Err(io::Error::from(io::ErrorKind::OutOfMemory)));
        assert_eq!(
            result.expect_err("passed on").kind(),
            io::ErrorKind::OutOfMemory
        );
        let first = std::cell::Cell::new(true);
        let result = dir.probe_links(&|from, to| {
            if first.replace(false) {
                fs::hard_link(from, to)
            } else {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        });
        assert_eq!(
            result.expect_err("refused").kind(),
            io::ErrorKind::Unsupported,
            "a second link that fails for another reason does not prove the compare-and-swap"
        );
        // And a file system that does it right passes.
        assert!(dir.probe_links(&|from, to| fs::hard_link(from, to)).is_ok());
        let _ = fs::remove_dir_all(&dir.root);
    }
}

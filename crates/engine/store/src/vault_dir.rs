//! The folder of one vault and its single-writer lock (FS-89, FS-92).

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

/// The one writer of a vault. The lock is released when this is dropped or the process dies.
#[derive(Debug)]
pub struct WriterLock {
    _file: File,
}

/// A vault folder on disk.
#[derive(Debug)]
pub struct VaultDir {
    root: PathBuf,
}

/// The folders of a vault (format spec section 18). `store/` holds exactly what a backend
/// holds, `device/` never leaves the machine and `config/` changes only through the API.
const FOLDERS: [&str; 11] = [
    "store",
    "store/configs",
    "store/roots",
    "store/keys",
    "store/devices",
    "store/shards",
    "device",
    "device/tmp",
    "device/queue",
    "device/cache",
    "config",
];

/// Opens without following a symlink: a lock file that is a link would let anyone who can
/// plant one point two vaults at one file, or one vault at a file nobody holds.
const NOFOLLOW: i32 = {
    // O_NOFOLLOW on Linux; the value is the same on every architecture Linux runs on here.
    #[cfg(target_os = "linux")]
    {
        rustix::fs::OFlags::NOFOLLOW.bits().cast_signed()
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
};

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
        vault.probe_links()?;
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
    fn probe_links(&self) -> io::Result<()> {
        let tmp = self.root.join("device/tmp");
        let (one, two) = (tmp.join("probe-a"), tmp.join("probe-b"));
        let result = (|| {
            fs::write(&one, b"probe")?;
            fs::write(&two, b"probe")?;
            let link = tmp.join("probe-link");
            match fs::hard_link(&one, &link) {
                Ok(()) => {}
                Err(error) if error.raw_os_error() == Some(1) => {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                Err(error) => return Err(error),
            }
            // The second link to the same name must fail, and leave the first untouched.
            let refused = fs::hard_link(&two, &link);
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

    /// The backend over `store/`.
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
        Ok(WriterLock { _file: file })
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

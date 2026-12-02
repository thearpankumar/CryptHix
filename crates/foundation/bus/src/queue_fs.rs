//! The file operations the queue is built from.

#[cfg(target_os = "linux")]
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::thread;

#[cfg(target_os = "linux")]
use rustix::fs::OFlags;
#[cfg(target_os = "linux")]
use rustix::io::Errno;

/// File operations in one queue folder. The real implementation talks to the kernel; the tests
/// put one under the queue that loses unsynced writes, so crashes of the file I/O itself can be
/// tested (M-44). Names are relative to the folder.
pub trait QueueFs: Send + Sync {
    /// Takes the exclusive lock of the folder, which no one can free by removing files in it.
    /// `Ok(false)` if another holder has it.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn lock(&self) -> io::Result<bool>;

    /// Creates a new file (mode 0600), writes `bytes` and fsyncs the file. `AlreadyExists` if the
    /// name exists. The name is durable only after [`sync_dir`](Self::sync_dir).
    ///
    /// # Errors
    ///
    /// Any I/O error, a failed fsync included. Never retried.
    fn create_synced(&self, name: &str, bytes: &[u8]) -> io::Result<()>;

    /// [`create_synced`](Self::create_synced) for several files, which an implementation may
    /// sync together.
    ///
    /// # Errors
    ///
    /// The first error; some files may have been made.
    fn create_synced_many(&self, files: &[(String, Vec<u8>)]) -> io::Result<()> {
        files
            .iter()
            .try_for_each(|(name, bytes)| self.create_synced(name, bytes))
    }

    /// Renames `from` to `to`, replacing `to`.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;

    /// Fsyncs the folder, so the names made, renamed and removed in it are durable.
    ///
    /// # Errors
    ///
    /// Any I/O error. Never retried.
    fn sync_dir(&self) -> io::Result<()>;

    /// Removes a file. `Ok(false)` if there was none.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn remove(&self, name: &str) -> io::Result<bool>;

    /// Reads at most `max_len` bytes of a regular file, never following a symlink.
    ///
    /// # Errors
    ///
    /// `NotFound`, `InvalidData` for anything but a regular file, or any I/O error.
    fn read(&self, name: &str, max_len: u64) -> io::Result<Vec<u8>>;

    /// Calls `visit` with the name and size of each regular file with a UTF-8 name, in no order,
    /// until it returns `false`.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn list(&self, visit: &mut dyn FnMut(&str, u64) -> bool) -> io::Result<()>;
}

/// The kernel's file system, in one folder.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct RealQueueFs {
    dir: PathBuf,
    lock_file: Mutex<Option<File>>,
}

/// The most files synced at once by [`RealQueueFs::create_synced_many`]. File systems that group
/// the commits of concurrent fsyncs (btrfs, ext4) make a batch cost about one sync, not one for
/// each file.
#[cfg(target_os = "linux")]
const SYNC_THREADS: usize = 16;

/// `O_NOFOLLOW`, so a symlink in the folder is an error and never followed, and `O_NONBLOCK`, so
/// opening a FIFO planted in it does not hang the reader.
#[cfg(target_os = "linux")]
#[expect(
    clippy::cast_possible_wrap,
    reason = "the flag bits of Linux fit an i32, which is what `custom_flags` takes"
)]
const READ_FLAGS: i32 = (OFlags::NOFOLLOW.bits() | OFlags::NONBLOCK.bits()) as i32;

#[cfg(target_os = "linux")]
impl RealQueueFs {
    /// The folder `dir`, which must exist.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    pub fn new(dir: &Path) -> io::Result<Self> {
        if !fs::metadata(dir)?.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a folder"));
        }
        Ok(Self {
            dir: dir.to_owned(),
            lock_file: Mutex::new(None),
        })
    }

    fn at(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

#[cfg(target_os = "linux")]
impl QueueFs for RealQueueFs {
    fn lock(&self) -> io::Result<bool> {
        let mut held = self
            .lock_file
            .lock()
            .map_err(|_| io::Error::other("the lock state is poisoned"))?;
        if held.is_some() {
            return Ok(true);
        }
        // The lock is on the folder itself, not on a file in it: a name can be unlinked while its
        // holder runs, which would let a second process lock a fresh file and open the same jobs
        // and marks (one owner, as FS-89 asks of the store), and a folder that holds files
        // cannot be removed.
        let file = File::open(&self.dir)?;
        match file.try_lock() {
            Ok(()) => {
                *held = Some(file);
                Ok(true)
            }
            Err(TryLockError::WouldBlock) => Ok(false),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }

    fn create_synced(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.at(name))?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn create_synced_many(&self, files: &[(String, Vec<u8>)]) -> io::Result<()> {
        let workers = files.len().min(SYNC_THREADS);
        if workers <= 1 {
            return files
                .iter()
                .try_for_each(|(name, bytes)| self.create_synced(name, bytes));
        }
        let first_error = Mutex::new(None);
        thread::scope(|scope| {
            for worker in 0..workers {
                let first_error = &first_error;
                scope.spawn(move || {
                    for (name, bytes) in files.iter().skip(worker).step_by(workers) {
                        if let Err(error) = self.create_synced(name, bytes) {
                            if let Ok(mut slot) = first_error.lock() {
                                slot.get_or_insert(error);
                            }
                            return;
                        }
                    }
                });
            }
        });
        match first_error.into_inner() {
            Ok(None) => Ok(()),
            Ok(Some(error)) => Err(error),
            Err(_) => Err(io::Error::other("the error slot is poisoned")),
        }
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        fs::rename(self.at(from), self.at(to))
    }

    fn sync_dir(&self) -> io::Result<()> {
        File::open(&self.dir)?.sync_all()
    }

    fn remove(&self, name: &str) -> io::Result<bool> {
        match fs::remove_file(self.at(name)) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn read(&self, name: &str, max_len: u64) -> io::Result<Vec<u8>> {
        let not_regular = || io::Error::new(io::ErrorKind::InvalidData, "not a regular file");
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(READ_FLAGS)
            .open(self.at(name))
        {
            Ok(file) => file,
            // O_NOFOLLOW on a symlink fails with ELOOP.
            Err(error) if error.raw_os_error() == Some(Errno::LOOP.raw_os_error()) => {
                return Err(not_regular());
            }
            Err(error) => return Err(error),
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(not_regular());
        }
        let want = max_len.min(meta.len());
        let mut bytes =
            Vec::with_capacity(usize::try_from(want).map_err(|_| io::ErrorKind::OutOfMemory)?);
        file.take(max_len).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn list(&self, visit: &mut dyn FnMut(&str, u64) -> bool) -> io::Result<()> {
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !visit(&name, entry.metadata()?.len()) {
                break;
            }
        }
        Ok(())
    }
}

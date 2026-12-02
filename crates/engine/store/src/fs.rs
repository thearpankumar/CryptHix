//! The file operations the local backend is built from.
//!
//! [`Fs`] is the seam below the [`Backend`](crypthix_types::backend::Backend) trait: the real
//! implementation talks to the kernel, and the tests put one under it that loses unsynced
//! writes, so crash and power-loss behaviour of the file I/O itself can be tested (M-44).
//! Every path is relative to the root the implementation was made for.

use std::error::Error;
use std::ffi::OsString;
use std::fmt;
#[cfg(target_os = "linux")]
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
#[cfg(target_os = "linux")]
use std::io::{Read, Seek, SeekFrom, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

#[cfg(target_os = "linux")]
use rustix::fs::{Advice, OFlags, fadvise};
#[cfg(target_os = "linux")]
use rustix::io::Errno;

/// What [`Fs::stat`] reports about a name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FsMeta {
    /// Size in bytes.
    pub len: u64,
    /// Whether it is a regular file (not a directory, a symlink or anything else).
    pub regular: bool,
}

/// One name of a directory listing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FsEntry {
    /// The name, not the path.
    pub name: OsString,
    /// Whether the entry is a directory.
    pub directory: bool,
    /// Size of a regular file; `None` for anything else.
    pub len: Option<u64>,
}

/// The error of a read of something that is not a regular file, such as a symlink (FS-92).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NotRegular;

impl fmt::Display for NotRegular {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a regular file")
    }
}

impl Error for NotRegular {}

/// File operations below the local backend.
pub trait Fs: Send + Sync {
    /// Creates a directory with mode 0700. `Ok(true)` if it was made, `Ok(false)` if it
    /// already was a directory. The parent must exist. The caller fsyncs the parent.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn mkdir(&self, dir: &Path) -> io::Result<bool>;

    /// Creates a new file with mode 0600, writes `bytes` and fsyncs the file. Fails with
    /// `AlreadyExists` if the name exists. The name is not durable until its directory is
    /// synced.
    ///
    /// # Errors
    ///
    /// Any I/O error, a failed fsync included. A failed fsync is never retried.
    fn create_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()>;

    /// Gives `from` a second name `to`, atomically, failing with `AlreadyExists` if `to`
    /// exists (`linkat` without replace).
    ///
    /// # Errors
    ///
    /// `AlreadyExists`, or any I/O error.
    fn link_new(&self, from: &Path, to: &Path) -> io::Result<()>;

    /// Renames `from` to `to`, replacing `to`.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;

    /// Fsyncs a directory, so the names created, renamed and removed in it are durable.
    ///
    /// # Errors
    ///
    /// Any I/O error. Never retried.
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;

    /// Removes a file name. `Ok(false)` if there was none.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn remove(&self, path: &Path) -> io::Result<bool>;

    /// Reads at most `len` bytes from `start`, without following symlinks. With `uncached` the
    /// kernel's cached pages of the file are dropped first, so the bytes come from the medium
    /// (FS-88). Anything but a regular file fails with [`NotRegular`] as the error's source.
    ///
    /// # Errors
    ///
    /// `NotFound`, [`NotRegular`] or any I/O error.
    fn read_at(&self, path: &Path, start: u64, len: u64, uncached: bool) -> io::Result<Vec<u8>>;

    /// What a name is, without following a symlink; `None` if there is none.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn stat(&self, path: &Path) -> io::Result<Option<FsMeta>>;

    /// Calls `visit` for each name of a directory, in no order, until it returns `false`. A
    /// directory that does not exist lists nothing.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    fn list_dir(&self, dir: &Path, visit: &mut dyn FnMut(FsEntry) -> bool) -> io::Result<()>;
}

/// The kernel's file system, under a root folder.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct RealFs {
    root: PathBuf,
}

#[cfg(target_os = "linux")]
impl RealFs {
    /// Files under `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn at(&self, path: &Path) -> PathBuf {
        self.root.join(path)
    }
}

/// `O_NOFOLLOW`, so a symlink in the store is an error and never followed (FS-92), and
/// `O_NONBLOCK`, so opening a FIFO planted in the store does not hang the reader.
#[cfg(target_os = "linux")]
#[expect(
    clippy::cast_possible_wrap,
    reason = "the flag bits of Linux fit an i32, which is what `custom_flags` takes"
)]
const READ_FLAGS: i32 = (OFlags::NOFOLLOW.bits() | OFlags::NONBLOCK.bits()) as i32;

#[cfg(target_os = "linux")]
impl Fs for RealFs {
    fn mkdir(&self, dir: &Path) -> io::Result<bool> {
        let path = self.at(dir);
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if fs::symlink_metadata(&path)?.is_dir() {
                    Ok(false)
                } else {
                    Err(error)
                }
            }
            Err(error) => Err(error),
        }
    }

    fn create_synced(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.at(path))?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn link_new(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::hard_link(self.at(from), self.at(to))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(self.at(from), self.at(to))
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        File::open(self.at(dir))?.sync_all()
    }

    fn remove(&self, path: &Path) -> io::Result<bool> {
        match fs::remove_file(self.at(path)) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn read_at(&self, path: &Path, start: u64, len: u64, uncached: bool) -> io::Result<Vec<u8>> {
        let not_regular = || io::Error::new(io::ErrorKind::InvalidData, NotRegular);
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(READ_FLAGS)
            .open(self.at(path))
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
        if uncached {
            fadvise(&file, 0, None, Advice::DontNeed).map_err(io::Error::from)?;
        }
        file.seek(SeekFrom::Start(start))?;
        // Sized from the file, so the vector has no room to spare: a 16 MiB pack read by growing
        // would briefly hold up to twice its bytes (R-27).
        let want = len.min(meta.len().saturating_sub(start));
        let mut bytes =
            Vec::with_capacity(usize::try_from(want).map_err(|_| io::ErrorKind::OutOfMemory)?);
        file.take(len).read_to_end(&mut bytes)?;
        bytes.shrink_to_fit();
        Ok(bytes)
    }

    fn stat(&self, path: &Path) -> io::Result<Option<FsMeta>> {
        match fs::symlink_metadata(self.at(path)) {
            Ok(meta) => Ok(Some(FsMeta {
                len: meta.len(),
                regular: meta.is_file(),
            })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn list_dir(&self, dir: &Path, visit: &mut dyn FnMut(FsEntry) -> bool) -> io::Result<()> {
        let entries = match fs::read_dir(self.at(dir)) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let kind = entry.file_type()?;
            let len = if kind.is_file() {
                Some(entry.metadata()?.len())
            } else {
                None
            };
            let item = FsEntry {
                name: entry.file_name(),
                directory: kind.is_dir(),
                len,
            };
            if !visit(item) {
                break;
            }
        }
        Ok(())
    }
}

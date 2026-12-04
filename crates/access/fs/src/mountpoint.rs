//! Opening the place a vault is to be mounted, without following a link anywhere on the way
//! (CVE-2010-0789 and CVE-2010-3879 were fusermount following a link to something that was not
//! the user's), and checking the one directory that was opened.
//!
//! The path is resolved from the root in one call that refuses every symbolic link and magic
//! link, to a descriptor that stays attached to that very directory; every check and the mount
//! itself use the descriptor, never the path again, so nothing the user changes afterwards
//! can move the mount.

use std::fmt;
use std::os::fd::OwnedFd;

use rustix::fs::{self as fs, FileType, Mode, OFlags, ResolveFlags};

use crate::helper_proto::valid_path;

/// Why a path is not a mount point for a user.
#[derive(Debug)]
#[non_exhaustive]
pub enum MountpointError {
    /// The path breaks the rules of the helper's protocol.
    Invalid,
    /// It does not resolve: missing, a link on the way, or not reachable.
    Unreachable(std::io::Error),
    /// It is not a directory.
    NotDirectory,
    /// Another user owns it.
    NotOwner,
    /// Its mode lets another user write to it, or the owner cannot, or it is sticky.
    BadMode,
    /// Something is already mounted there.
    AlreadyMounted,
}

impl fmt::Display for MountpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => f.write_str("the path is not a mount point path"),
            Self::Unreachable(error) => {
                write!(f, "the path cannot be reached without a link: {error}")
            }
            Self::NotDirectory => f.write_str("the mount point is not a directory"),
            Self::NotOwner => f.write_str("the mount point belongs to another user"),
            Self::BadMode => {
                f.write_str("the mount point's mode is not one a user's own mount may have")
            }
            Self::AlreadyMounted => f.write_str("something is already mounted at the mount point"),
        }
    }
}

impl std::error::Error for MountpointError {}

/// Opens `path` for `user`: a directory the user owns, that only the user can write, that is
/// not sticky and not already a mount point, reached through no link.
///
/// # Errors
///
/// [`MountpointError`].
pub fn open_mountpoint(path: &[u8], user: u32) -> Result<OwnedFd, MountpointError> {
    if !valid_path(path) {
        return Err(MountpointError::Invalid);
    }
    let unreachable = |errno: rustix::io::Errno| MountpointError::Unreachable(errno.into());
    let top = fs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(unreachable)?;
    // One resolution, from the root, that refuses every link and magic link on the way.
    let relative = path.strip_prefix(b"/").unwrap_or(path);
    let fd = fs::openat2(
        &top,
        relative,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(unreachable)?;
    let stat = fs::fstat(&fd).map_err(unreachable)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Err(MountpointError::NotDirectory);
    }
    if stat.st_uid != user {
        return Err(MountpointError::NotOwner);
    }
    // Only the user may change what is in it: no write for group or others, not sticky, and
    // the user can write and search it.
    let mode = stat.st_mode & 0o7777;
    if mode & 0o022 != 0 || mode & 0o1000 != 0 || mode & 0o300 != 0o300 {
        return Err(MountpointError::BadMode);
    }
    // A directory on the same device as its parent has nothing mounted on it.
    let above = fs::openat(
        &fd,
        "..",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(unreachable)?;
    if fs::fstat(&above).map_err(unreachable)?.st_dev != stat.st_dev {
        return Err(MountpointError::AlreadyMounted);
    }
    Ok(fd)
}

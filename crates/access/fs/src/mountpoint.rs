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
    /// It is on a file system that is not an ordinary one for files: a kernel interface
    /// (`proc`, `sysfs`, control groups and the like) or another FUSE mount.
    FileSystem,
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
            Self::FileSystem => {
                f.write_str("the mount point is not on a file system that holds ordinary files")
            }
        }
    }
}

impl std::error::Error for MountpointError {}

/// The file systems a mount point may be on (`statfs` magic numbers, `linux/magic.h`): those that
/// hold users' files. Every other one is refused, kernel interfaces (`proc`, `sysfs`, `cgroup`,
/// `devpts`, `debugfs`, `securityfs`, ...) and FUSE included, as `fusermount3` does.
const ORDINARY: [u32; 15] = [
    0xEF53,      // ext2, ext3, ext4
    0x5846_5342, // xfs
    0x9123_683E, // btrfs
    0x0102_1994, // tmpfs
    0x8584_58F6, // ramfs
    0xF2F5_2010, // f2fs
    0xCA45_1A4E, // bcachefs
    0x2FC1_2FC1, // zfs
    0x794C_7630, // overlayfs
    0x3153_464A, // jfs
    0x5265_4973, // reiserfs
    0x3434,      // nilfs2
    0x6969,      // nfs
    0xFF53_4D42, // cifs
    0xFE53_4D42, // smb2
];

/// Whether a `statfs` type is one of [`ORDINARY`].
fn ordinary(kind: u32) -> bool {
    ORDINARY.contains(&kind)
}

/// Opens `path` for `user`: a directory on an ordinary file system, that the user owns, that
/// only the user can write, that is not sticky and not already a mount point, reached through
/// no link.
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
    // The magic numbers are 32-bit; the field is wider on some targets, and signed.
    #[allow(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "statfs magic numbers are 32-bit"
    )]
    let kind = fs::fstatfs(&fd).map_err(unreachable)?.f_type as u32;
    if !ordinary(kind) {
        return Err(MountpointError::FileSystem);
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

#[cfg(test)]
mod tests {
    use super::ordinary;

    #[test]
    fn only_file_systems_that_hold_files_are_ordinary() {
        for kind in [0xEF53, 0x9123_683E, 0x0102_1994, 0x5846_5342] {
            assert!(ordinary(kind), "{kind:x}");
        }
        // proc, sysfs, cgroup2, cgroup, devpts, debugfs, securityfs, fuse, tracefs, bpf.
        for kind in [
            0x9FA0,
            0x6265_6572,
            0x6367_7270,
            0x0027_E0EB,
            0x1CD1,
            0x6462_6720,
            0x7363_6673,
            0x6573_5546,
            0x7472_6163,
            0xCAFE_4A11,
        ] {
            assert!(!ordinary(kind), "{kind:x}");
        }
    }
}

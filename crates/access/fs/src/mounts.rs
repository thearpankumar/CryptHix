//! The two system calls the helper exists for, and the checks that go with them.
//!
//! A mount is made with `mount(2)` on the directory descriptor that [`crate::mountpoint`]
//! opened (through `/proc/self/fd`, so the path is never resolved again), as a `fuse.crypthix`
//! file system with `nosuid` and `nodev`, owned by the user, with the kernel's own permission
//! check on and **no** `allow_other`: only the user's own processes reach it, so
//! `user_allow_other` is never needed (M-21, T-62). The helper never reads from the new mount:
//! nothing serves it until the descriptor reaches the daemon, and a read would wait for it.
//!
//! An unmount takes down only what the helper made: the directory is opened through no link,
//! its mount is looked up in `/proc/self/mountinfo` by the mount ID the descriptor itself
//! reports, and it must be a `fuse.crypthix` mount of that user at that very path.

use std::collections::HashSet;
use std::error::Error;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};

use rustix::fs::{self as fs, Mode, OFlags, ResolveFlags};
use rustix::mount::{MountFlags, UnmountFlags};

/// The file system type shown in the mount table.
pub const MOUNT_FSTYPE: &str = "fuse.crypthix";
/// The source shown in the mount table.
pub const MOUNT_SOURCE: &str = "crypthix";

/// The option string of a mount: the descriptor, the root's mode, the user and group that may
/// use it, and the kernel's permission check. Nothing in it comes from a request, and it never
/// holds `allow_other`.
#[must_use]
pub fn mount_data(device: i32, user: u32, group: u32) -> String {
    format!("fd={device},rootmode=40755,user_id={user},group_id={group},default_permissions")
}

/// One line of `/proc/self/mountinfo`, the fields the helper looks at.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MountInfo {
    /// The mount ID.
    pub id: u32,
    /// The kernel number of the file system's device (`major << 20 | minor`, the `s_dev` the
    /// BPF guard sees), or none when the table's `major:minor` does not fit it.
    pub device: Option<u32>,
    /// Where it is mounted, with the escapes undone.
    pub mount_point: Vec<u8>,
    /// The file system type.
    pub fstype: String,
    /// The source.
    pub source: String,
    /// The options of the file system itself.
    pub super_options: String,
}

/// The lines of a mount table that parse; a malformed line is skipped.
#[must_use]
pub fn parse_mountinfo(text: &[u8]) -> Vec<MountInfo> {
    text.split(|byte| *byte == b'\n')
        .filter_map(parse_line)
        .collect()
}

/// `id parent major:minor root mount-point options [optional...] - type source super-options`.
fn parse_line(line: &[u8]) -> Option<MountInfo> {
    let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
    let dash = fields.iter().skip(6).position(|f| *f == b"-")? + 6;
    let (fstype, source, super_options) = (
        fields.get(dash + 1)?,
        fields.get(dash + 2)?,
        fields.get(dash + 3)?,
    );
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).ok();
    Some(MountInfo {
        id: std::str::from_utf8(fields.first()?).ok()?.parse().ok()?,
        device: fields.get(2).and_then(|field| parse_device(field)),
        mount_point: unescape(fields.get(4)?),
        fstype: text(fstype)?,
        source: text(source)?,
        super_options: text(super_options)?,
    })
}

/// `major:minor` as the kernel's device number: the major below 2^12 and the minor below 2^20.
fn parse_device(field: &[u8]) -> Option<u32> {
    let (major, minor) = std::str::from_utf8(field).ok()?.split_once(':')?;
    let (major, minor): (u32, u32) = (major.parse().ok()?, minor.parse().ok()?);
    (major < 1 << 12 && minor < 1 << 20).then_some(major << 20 | minor)
}

/// The device numbers of the `fuse.crypthix` mounts in a mount table (O4: the BPF guard refuses
/// an unmount of these by anyone but the helper).
#[must_use]
pub fn vault_devices(table: &[MountInfo]) -> HashSet<u32> {
    table
        .iter()
        .filter(|mount| mount.fstype == MOUNT_FSTYPE)
        .filter_map(|mount| mount.device)
        .collect()
}

/// Undoes the octal escapes of the mount table (`\040` is a space).
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut at = 0;
    while at < field.len() {
        let octal = field
            .get(at + 1..at + 4)
            .filter(|_| field[at] == b'\\')
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| u8::from_str_radix(d, 8).ok());
        if let Some(byte) = octal {
            out.push(byte);
            at += 4;
        } else {
            out.push(field[at]);
            at += 1;
        }
    }
    out
}

/// The mount ID from the text of `/proc/self/fdinfo/<fd>`.
#[must_use]
pub fn parse_mnt_id(fdinfo: &str) -> Option<u32> {
    fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|id| id.trim().parse().ok())
}

/// Whether mount `id` is a `fuse.crypthix` mount of `user` at `path`.
#[must_use]
pub fn authorizes(table: &[MountInfo], id: u32, user: u32, path: &[u8]) -> bool {
    let owner = format!("user_id={user}");
    table.iter().any(|mount| {
        mount.id == id
            && mount.fstype == MOUNT_FSTYPE
            && mount.source == MOUNT_SOURCE
            && mount.mount_point == path
            // Whole options, so that user 1000 is not user 10000.
            && mount.super_options.split(',').any(|option| option == owner)
    })
}

/// Why an unmount did not happen.
#[derive(Debug)]
#[non_exhaustive]
pub enum UnmountError {
    /// Nothing the helper mounted for that user is at the path.
    NotMounted,
    /// The system refused.
    Failed(io::Error),
}

impl fmt::Display for UnmountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotMounted => f.write_str("nothing of the helper's is mounted there"),
            Self::Failed(error) => write!(f, "the system refused to unmount: {error}"),
        }
    }
}

impl Error for UnmountError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Failed(error) => Some(error),
            Self::NotMounted => None,
        }
    }
}

/// What the helper does to the system.
pub trait MountOps {
    /// Mounts a new FUSE file system on the directory `target`, for `user` and `group`, and
    /// returns the `/dev/fuse` descriptor that serves it.
    ///
    /// # Errors
    ///
    /// The system's error; nothing is left mounted and no descriptor is open.
    fn mount(&mut self, target: &OwnedFd, user: u32, group: u32) -> io::Result<OwnedFd>;

    /// Takes down the mount of `user` at `path`.
    ///
    /// # Errors
    ///
    /// [`UnmountError`].
    fn unmount(&mut self, user: u32, path: &[u8]) -> Result<(), UnmountError>;
}

/// The real thing: it needs root, and is run only in a virtual machine.
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelMounts;

impl MountOps for KernelMounts {
    fn mount(&mut self, target: &OwnedFd, user: u32, group: u32) -> io::Result<OwnedFd> {
        let device = fs::open("/dev/fuse", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())?;
        let data = CString::new(mount_data(device.as_raw_fd(), user, group))
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let at = format!("/proc/self/fd/{}", target.as_raw_fd());
        rustix::mount::mount(
            MOUNT_SOURCE,
            at.as_str(),
            MOUNT_FSTYPE,
            MountFlags::NOSUID | MountFlags::NODEV,
            data.as_c_str(),
        )?;
        Ok(device)
    }

    fn unmount(&mut self, user: u32, path: &[u8]) -> Result<(), UnmountError> {
        let not_mounted = |_| UnmountError::NotMounted;
        let top = fs::open(
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| UnmountError::Failed(e.into()))?;
        let relative = path.strip_prefix(b"/").ok_or(UnmountError::NotMounted)?;
        let fd = fs::openat2(
            &top,
            relative,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(not_mounted)?;
        let at = format!("/proc/self/fd/{}", fd.as_raw_fd());
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))
            .map_err(UnmountError::Failed)?;
        let id = parse_mnt_id(&info).ok_or(UnmountError::NotMounted)?;
        let table =
            parse_mountinfo(&std::fs::read("/proc/self/mountinfo").map_err(UnmountError::Failed)?);
        if !authorizes(&table, id, user, path) {
            return Err(UnmountError::NotMounted);
        }
        // The descriptor names this mount and no other: what is unmounted is what was checked.
        // The descriptor is itself a reference to the mount, which a plain unmount would find
        // busy (measured in a kernel), and the mount point cannot be named again without a race
        // that the descriptor exists to close: the unmount is lazy, so the mount leaves the
        // tree at once and is cleaned up when the last program that still has a file or a
        // working directory in it lets go. Every request of such a program still goes through
        // the handlers and the policy.
        rustix::mount::unmount(at.as_str(), UnmountFlags::DETACH)
            .map_err(|e| UnmountError::Failed(e.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &[u8] = b"22 29 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw
97 24 0:50 / /home/u/vault rw,nosuid,nodev,relatime shared:55 - fuse.crypthix crypthix rw,user_id=1000,group_id=100,default_permissions
98 24 0:51 / /home/u/my\\040vault rw,nosuid,nodev,relatime - fuse.crypthix crypthix rw,user_id=1000,group_id=100
99 24 0:52 / /home/v/sshfs rw,nosuid,nodev,relatime - fuse.sshfs u@h:/ rw,user_id=1000,group_id=100
100 24 0:53 / /home/w/vault rw,nosuid,nodev,relatime - fuse.crypthix crypthix rw,user_id=10000,group_id=100
garbage line
101 24 0:54 / /home/x/vault rw -
";

    #[test]
    fn the_option_string_is_fixed_and_names_no_other_user() {
        let data = mount_data(7, 1000, 100);
        assert_eq!(
            data,
            "fd=7,rootmode=40755,user_id=1000,group_id=100,default_permissions"
        );
        for forbidden in ["allow_other", "allow_root", "suid", "dev", "exec"] {
            assert!(!data.contains(forbidden), "{forbidden}");
        }
    }

    #[test]
    fn the_mount_table_is_read_with_its_escapes() {
        let table = parse_mountinfo(TABLE);
        assert_eq!(
            table.len(),
            5,
            "the two broken lines are skipped: {table:?}"
        );
        let ours = &table[1];
        assert_eq!(ours.id, 97);
        assert_eq!(ours.mount_point, b"/home/u/vault");
        assert_eq!(
            (ours.fstype.as_str(), ours.source.as_str()),
            (MOUNT_FSTYPE, MOUNT_SOURCE)
        );
        assert_eq!(
            ours.super_options,
            "rw,user_id=1000,group_id=100,default_permissions"
        );
        assert_eq!(table[2].mount_point, b"/home/u/my vault");
    }

    #[test]
    fn the_mount_id_comes_from_the_descriptors_own_report() {
        assert_eq!(
            parse_mnt_id("pos:\t0\nflags:\t02000000\nmnt_id:\t97\nino:\t5\n"),
            Some(97)
        );
        assert_eq!(parse_mnt_id("pos:\t0\nflags:\t0\n"), None);
        assert_eq!(parse_mnt_id("mnt_id:\tabc\n"), None);
        assert_eq!(parse_mnt_id("mnt_id:\t4294967296\n"), None);
    }

    #[test]
    fn only_a_crypthix_mount_of_that_user_at_that_path_is_the_helpers_to_unmount() {
        let table = parse_mountinfo(TABLE);
        assert!(authorizes(&table, 97, 1000, b"/home/u/vault"));
        assert!(authorizes(&table, 98, 1000, b"/home/u/my vault"));
        // Another user, a user whose number merely starts the same way, another path, another
        // mount, another file system, a mount that is not in the table.
        assert!(!authorizes(&table, 97, 1001, b"/home/u/vault"));
        assert!(!authorizes(&table, 100, 1000, b"/home/w/vault"));
        assert!(!authorizes(&table, 97, 1000, b"/home/u/vault2"));
        assert!(!authorizes(&table, 97, 1000, b"/home/u"));
        assert!(!authorizes(&table, 22, 1000, b"/sys"));
        assert!(!authorizes(&table, 99, 1000, b"/home/v/sshfs"));
        assert!(!authorizes(&table, 5000, 1000, b"/home/u/vault"));
        assert!(!authorizes(&[], 97, 1000, b"/home/u/vault"));
    }

    #[test]
    fn only_crypthix_mounts_are_vault_devices() {
        let table = parse_mountinfo(TABLE);
        assert_eq!(vault_devices(&table), HashSet::from([50, 51, 53]));
        let other = parse_mountinfo(
            b"40 25 259:2 / / rw - ext4 /dev/nvme0n1p2 rw\n41 25 0:33 / /mnt/f rw - fuse.other o rw\n",
        );
        assert!(vault_devices(&other).is_empty());
    }

    #[test]
    fn a_device_the_kernel_cannot_number_is_left_out_at_its_edges() {
        let line = |dev: &str| format!("1 2 {dev} / /x rw - fuse.crypthix c rw\n");
        let devices = |dev: &str| vault_devices(&parse_mountinfo(line(dev).as_bytes()));
        assert_eq!(devices("4095:1048575"), [4095 << 20 | 1_048_575].into());
        assert!(devices("4096:1").is_empty(), "major one over");
        assert!(devices("1:1048576").is_empty(), "minor one over");
        assert!(devices("x:1").is_empty());
        assert!(devices("1").is_empty());
        // The line itself still reads: only its device is missing.
        assert_eq!(parse_mountinfo(line("4096:1").as_bytes()).len(), 1);
    }
}

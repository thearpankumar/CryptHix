//! The mount point checks, on real directories (no root needed: nothing is mounted).
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

use std::fs;
use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use crypthix_fs::mountpoint::{MountpointError, open_mountpoint};
use std::os::fd::OwnedFd;

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

fn scratch(name: &str) -> PathBuf {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("mp-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
    dir
}

fn dir_with_mode(parent: &Path, name: &str, mode: u32) -> PathBuf {
    let dir = parent.join(name);
    fs::create_dir(&dir).expect("dir");
    fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).expect("mode");
    dir
}

fn open(path: &Path, user: u32) -> Result<OwnedFd, MountpointError> {
    open_mountpoint(path.as_os_str().as_bytes(), user)
}

#[test]
fn a_directory_of_the_user_that_only_the_user_writes_is_a_mount_point() {
    let root = scratch("ok");
    for mode in [0o755, 0o700, 0o750, 0o710] {
        let dir = dir_with_mode(&root, &format!("m{mode:o}"), mode);
        let fd = open(&dir, me()).unwrap_or_else(|e| panic!("{mode:o}: {e}"));
        // The descriptor is the directory that was named.
        let stat = rustix::fs::fstat(fd.as_fd()).expect("fstat");
        assert_eq!(stat.st_ino, fs::metadata(&dir).expect("meta").ino());
    }
}

#[test]
fn another_users_directory_is_refused() {
    let root = scratch("owner");
    let dir = dir_with_mode(&root, "m", 0o755);
    assert!(matches!(
        open(&dir, me() + 1),
        Err(MountpointError::NotOwner)
    ));
}

#[test]
fn a_mode_another_user_could_exploit_is_refused() {
    let root = scratch("mode");
    for (name, mode) in [
        ("group", 0o775),
        ("world", 0o757),
        ("both", 0o777),
        ("sticky", 0o1755),
        ("ro", 0o555),
        ("nox", 0o600),
    ] {
        let dir = dir_with_mode(&root, name, mode);
        assert!(
            matches!(open(&dir, me()), Err(MountpointError::BadMode)),
            "{name}"
        );
    }
}

#[test]
fn a_link_anywhere_on_the_way_is_never_followed() {
    let root = scratch("links");
    let real = dir_with_mode(&root, "real", 0o755);
    let inner = dir_with_mode(&real, "inner", 0o755);
    // The last component.
    let link = root.join("link");
    symlink(&inner, &link).expect("link");
    assert!(matches!(
        open(&link, me()),
        Err(MountpointError::Unreachable(_))
    ));
    // A component in the middle.
    let through = root.join("link2");
    symlink(&real, &through).expect("link");
    assert!(matches!(
        open(&through.join("inner"), me()),
        Err(MountpointError::Unreachable(_))
    ));
    // The same directories by their real names work.
    assert!(open(&inner, me()).is_ok());
    // A link to the magic place of a descriptor.
    assert!(matches!(
        open_mountpoint(b"/proc/self/cwd", me()),
        Err(MountpointError::Unreachable(_))
    ));
    assert!(matches!(
        open_mountpoint(b"/proc/self/root", me()),
        Err(MountpointError::Unreachable(_))
    ));
}

#[test]
fn what_is_not_a_directory_or_not_there_is_refused() {
    let root = scratch("kinds");
    let file = root.join("file");
    fs::write(&file, b"x").expect("file");
    assert!(matches!(
        open(&file, me()),
        Err(MountpointError::NotDirectory)
    ));
    assert!(matches!(
        open(&root.join("missing"), me()),
        Err(MountpointError::Unreachable(_))
    ));
    for path in [&b"relative"[..], b"/a/../b", b"/a//b", b"/", b""] {
        assert!(
            matches!(open_mountpoint(path, me()), Err(MountpointError::Invalid)),
            "{path:?}"
        );
    }
}

#[test]
fn something_already_mounted_there_is_refused() {
    // The user's runtime folder is a mount of their own, owned by them, when there is one.
    let run = PathBuf::from(format!("/run/user/{}", me()));
    let (Ok(here), Ok(above)) = (fs::metadata(&run), fs::metadata("/run/user")) else {
        let _ = writeln!(std::io::stderr(), "skipped: no /run/user/{} here", me());
        return;
    };
    if here.dev() == above.dev() || here.mode() & 0o022 != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "skipped: {} is not a mount of its own",
            run.display()
        );
        return;
    }
    assert!(matches!(
        open(&run, me()),
        Err(MountpointError::AlreadyMounted)
    ));
}

#[test]
fn a_directory_of_the_user_on_a_kernel_file_system_is_refused() {
    // systemd gives each user a control group folder of their own, mode 0755: the user's, and
    // writable by the user alone, but a mount over it would hide the kernel's files.
    let cgroup = PathBuf::from(format!(
        "/sys/fs/cgroup/user.slice/user-{0}.slice/user@{0}.service",
        me()
    ));
    let Ok(meta) = fs::symlink_metadata(&cgroup) else {
        let _ = writeln!(std::io::stderr(), "skipped: no {}", cgroup.display());
        return;
    };
    assert_eq!(meta.uid(), me());
    assert!(matches!(
        open(&cgroup, me()),
        Err(MountpointError::FileSystem)
    ));
}

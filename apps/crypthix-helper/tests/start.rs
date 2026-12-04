//! The helper as a program, as the user that runs the test: it starts, makes a private socket,
//! answers the daemon, refuses a second copy, and never reaches a real mount (every request
//! here fails its checks first, so nothing is mounted on this machine).
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::assert_is_empty,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    reason = "tests"
)]

use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crypthix_fs::helper_client::{ClientError, request_mount, request_unmount};
use crypthix_fs::helper_proto::Status;

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

fn scratch(name: &str) -> PathBuf {
    // A socket path is limited to about 107 bytes.
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("h-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(store: &Path, socket: &Path) -> Running {
    let child = Command::new(env!("CARGO_BIN_EXE_crypthix-helper"))
        .args([
            "--store",
            store.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < until, "the helper made no socket");
        std::thread::sleep(Duration::from_millis(20));
    }
    Running(child)
}

#[test]
fn the_helper_serves_only_its_socket_refuses_what_is_not_the_users_and_runs_once() {
    let root = scratch("start");
    let store = root.join("store");
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let human = me() + 1;
    fs::create_dir(store.join(human.to_string())).unwrap();
    fs::set_permissions(
        store.join(human.to_string()),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let socket = root.join("h.sock");
    let helper = start(&store, &socket);
    let meta = fs::metadata(&socket).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o600);
    assert_eq!(meta.uid(), me());
    // A mount point the human does not own (it belongs to this user) is refused, with the reason;
    // the daemon here is this user, which owns the store.
    let point = root.join("vault");
    fs::create_dir(&point).unwrap();
    let path = point.to_str().unwrap().as_bytes();
    let refused = request_mount(&socket, human, 100, path).unwrap_err();
    assert!(
        matches!(refused, ClientError::Refused(Status::BadMountpoint)),
        "{refused:?}"
    );
    // A user with no folder.
    let refused = request_mount(&socket, human + 1, 100, path).unwrap_err();
    assert!(
        matches!(refused, ClientError::Refused(Status::NoVault)),
        "{refused:?}"
    );
    // Nothing of the helper's is mounted there.
    let refused = request_unmount(&socket, human, 100, path).unwrap_err();
    assert!(
        matches!(refused, ClientError::Refused(Status::NotMounted)),
        "{refused:?}"
    );
    // A second helper on the same socket refuses to start and leaves the first alone.
    let second = Command::new(env!("CARGO_BIN_EXE_crypthix-helper"))
        .args([
            "--store",
            store.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already listening"));
    assert!(UnixStream::connect(&socket).is_ok());
    drop(helper);
    // Bad arguments.
    for args in [
        &["--store"][..],
        &["--bogus", "x"],
        &[],
        &["--store", "/nonexistent", "--socket", "/tmp/x"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_crypthix-helper"))
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{args:?}");
    }
    // A store with a mode that lets others in is no store.
    let loose = root.join("loose");
    fs::create_dir(&loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_crypthix-helper"))
        .args([
            "--store",
            loose.to_str().unwrap(),
            "--socket",
            root.join("l.sock").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let _ = File::open(&socket);
}

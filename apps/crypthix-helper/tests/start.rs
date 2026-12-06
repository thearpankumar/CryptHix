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
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crypthix_fs::helper_client::{ClientError, register_holder, request_mount, request_unmount};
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

/// The exit code of the child that began in the helper's own start tick.
const SAME_TICK: i32 = 3;

/// When process `pid` ("self" for this one) started, in clock ticks since boot.
fn start_ticks(pid: &str) -> u64 {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    stat.rsplit_once(')')
        .unwrap()
        .1
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse()
        .unwrap()
}

/// The mode of this test binary that plays the key holder: it runs as a child of the test, so it
/// began after the helper did, registers, and makes the requests. It does nothing unless the
/// test started it with the environment set.
#[test]
fn key_holder_child_mode() {
    let Some(socket) = std::env::var_os("CRYPTHIX_TEST_SOCKET") else {
        return;
    };
    let socket = PathBuf::from(socket);
    let human: u32 = std::env::var("CRYPTHIX_TEST_HUMAN")
        .unwrap()
        .parse()
        .unwrap();
    let point = std::env::var("CRYPTHIX_TEST_POINT").unwrap();
    let path = point.as_bytes();
    // Begun in the helper's own tick it could not register: stop with a code the test knows.
    let after: u64 = std::env::var("CRYPTHIX_TEST_AFTER")
        .unwrap()
        .parse()
        .unwrap();
    if start_ticks("self") <= after {
        std::process::exit(SAME_TICK);
    }
    register_holder(&socket).unwrap();
    // A mount point the human does not own is refused, with the reason.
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
}

/// Runs `key_holder_child_mode` in a child of this test (so it began after the helper) and
/// expects it to pass; and checks that this process, which never registered, gets no mount.
fn requests_as_key_holder(socket: &Path, helper_pid: u32, human: u32, point: &Path) {
    let path = point.to_str().unwrap().as_bytes();
    let refused = request_mount(socket, human, 100, path).unwrap_err();
    assert!(
        matches!(refused, ClientError::Refused(Status::NotAllowed)),
        "{refused:?}"
    );
    let after = start_ticks(&helper_pid.to_string());
    // A child that began in the helper's own tick is run again.
    let out = loop {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "key_holder_child_mode", "--nocapture"])
            .env("CRYPTHIX_TEST_SOCKET", socket)
            .env("CRYPTHIX_TEST_HUMAN", human.to_string())
            .env("CRYPTHIX_TEST_POINT", point)
            .env("CRYPTHIX_TEST_AFTER", after.to_string())
            .output()
            .unwrap();
        if out.status.code() != Some(SAME_TICK) {
            break out;
        }
    };
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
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
    // The checks run in a process that registered as the key holder.
    requests_as_key_holder(&socket, helper.0.id(), human, &point);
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

/// Starts the helper and expects it to stop at once, refusing; returns what it said.
fn refused_start(store: &Path, socket: &Path) -> String {
    refused_start_with(store, socket, &[])
}

/// The same, with more arguments.
fn refused_start_with(store: &Path, socket: &Path, more: &[&str]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_crypthix-helper"))
        .args([
            "--store",
            store.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
        ])
        .args(more)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the helper started with its socket at {}", socket.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(!status.success());
    let mut said = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut said).unwrap();
    said
}

#[test]
fn the_socket_goes_only_in_a_folder_that_nobody_else_can_change() {
    let root = scratch("folder");
    let store = root.join("store");
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    // A folder others can write: they could put a link where the socket is and have the helper
    // change the owner of what it points to.
    for mode in [0o777, 0o1777, 0o770, 0o757] {
        let open = root.join(format!("open{mode:o}"));
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(mode)).unwrap();
        let said = refused_start(&store, &open.join("h.sock"));
        assert!(said.contains("socket's folder"), "{mode:o}: {said}");
        assert!(!open.join("h.sock").exists());
    }
    // A folder above it that others can write is as bad.
    let above = root.join("above");
    fs::create_dir(&above).unwrap();
    fs::set_permissions(&above, fs::Permissions::from_mode(0o777)).unwrap();
    let inner = above.join("inner");
    fs::create_dir(&inner).unwrap();
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o755)).unwrap();
    let said = refused_start(&store, &inner.join("h.sock"));
    assert!(said.contains("socket's folder"), "{said}");
    // A link on the way.
    let real = root.join("real");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
    let link = root.join("link");
    symlink(&real, &link).unwrap();
    let said = refused_start(&store, &link.join("h.sock"));
    assert!(said.contains("socket's folder"), "{said}");
    assert!(!real.join("h.sock").exists());
    // A relative path, or one that climbs.
    let said = refused_start(&store, Path::new("h.sock"));
    assert!(said.contains("socket"), "{said}");
    let said = refused_start(&store, &real.join("../real/h.sock"));
    assert!(said.contains("socket"), "{said}");
}

/// O2: once it listens the helper has no new privileges and a seccomp allowlist (it has no
/// Landlock rules: Landlock refuses the mount calls of a sandboxed process), and still answers.
#[test]
fn the_helper_runs_under_no_new_privs_and_a_filter_and_still_answers() {
    let dir = scratch("sandbox");
    let store = dir.join("store");
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.join("h.sock");
    let helper = start(&store, &socket);
    let pid = helper.0.id();
    let field = |name: &str| {
        fs::read_to_string(format!("/proc/{pid}/status"))
            .unwrap()
            .lines()
            .find_map(|l| {
                l.strip_prefix(&format!("{name}:"))
                    .map(|v| v.trim().to_owned())
            })
            .unwrap_or_default()
    };
    assert_eq!(field("NoNewPrivs"), "1");
    assert_eq!(field("Seccomp"), "2");
    // It still answers, through the checks that open the mount point and read the store: a
    // mount point the human does not own is refused with its reason, nothing is mounted.
    let human = me() + 1;
    fs::create_dir(store.join(human.to_string())).unwrap();
    fs::set_permissions(
        store.join(human.to_string()),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let point = dir.join("vault");
    fs::create_dir(&point).unwrap();
    requests_as_key_holder(&socket, helper.0.id(), human, &point);
    let source = include_str!("../src/run.rs");
    let listen = source.find("let listener = listen(").unwrap();
    let sandbox = source.find("sandbox::apply").unwrap();
    let accept = source.find("listener.accept()").unwrap();
    assert!(
        listen < sandbox && sandbox < accept,
        "the sandbox comes after the setup and before the first request"
    );
}

/// R-132: the guard flags are never ignored in silence. `--protect` alone, and `--bpf-guard` in a
/// build without the feature or without what a guard needs, stop the helper with the reason (and
/// before it listens for a mount).
#[test]
fn the_guard_flags_are_refused_when_nothing_would_enforce_them() {
    let root = scratch("flags");
    let store = root.join("store");
    fs::create_dir(&store).unwrap();
    fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = root.join("h.sock");
    let said = refused_start_with(&store, &socket, &["--protect", "/usr/bin/true"]);
    assert!(said.contains("--protect needs --bpf-guard"), "{said}");
    let said = refused_start_with(&store, &socket, &["--bpf-guard"]);
    let why = if cfg!(feature = "bpf-lsm") {
        "--bpf-guard needs --daemon-exe"
    } else {
        "built without the `bpf-lsm` feature"
    };
    assert!(said.contains(why), "{said}");
    let said = refused_start_with(
        &store,
        &socket,
        &["--bpf-guard", "--daemon-exe", "/usr/bin/true"],
    );
    let why = if cfg!(feature = "bpf-lsm") {
        "at least one --protect"
    } else {
        "built without the `bpf-lsm` feature"
    };
    assert!(said.contains(why), "{said}");
}

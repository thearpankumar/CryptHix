//! The helper's checks and its protocol, with the system calls replaced by a recorder: no root,
//! no mount. What the real calls do is run in a virtual machine (`tests/kernel_mount.rs`).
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
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crypthix_api::fds;
use crypthix_fs::guard_proto::Query;
use crypthix_fs::helper_client::read_answer;
use crypthix_fs::helper_proto::{Operation, Request, Status};
use crypthix_fs::helper_server::{Helper, HelperConfig, Peer, admit};
use crypthix_fs::mounts::{MountOps, UnmountError};

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

#[derive(Default)]
struct Calls {
    mounts: Vec<(u32, u32)>,
    unmounts: Vec<(u32, Vec<u8>)>,
    fail_mount: bool,
    unmount_answer: Option<bool>,
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Calls>>);

impl MountOps for Recorder {
    fn mount(&mut self, _target: &OwnedFd, user: u32, group: u32) -> io::Result<OwnedFd> {
        let mut calls = self.0.lock().unwrap();
        if calls.fail_mount {
            return Err(io::Error::from_raw_os_error(1));
        }
        calls.mounts.push((user, group));
        Ok(OwnedFd::from(File::open("/dev/null").unwrap()))
    }

    fn unmount(&mut self, user: u32, path: &[u8]) -> Result<(), UnmountError> {
        let mut calls = self.0.lock().unwrap();
        calls.unmounts.push((user, path.to_vec()));
        if calls.unmount_answer == Some(false) {
            Err(UnmountError::NotMounted)
        } else {
            Ok(())
        }
    }
}

struct Setup {
    root: PathBuf,
    store: PathBuf,
    helper: Helper<Recorder>,
    calls: Recorder,
    daemon: Peer,
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("helper-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn dir(parent: &Path, name: &str, mode: u32) -> PathBuf {
    let path = parent.join(name);
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

/// The human is this test's user; the daemon is another user number; the store belongs to the
/// test's user, so that its folder passes the owner check.
fn setup(name: &str) -> Setup {
    let root = scratch(name);
    let store = dir(&root, "store", 0o700);
    dir(&store, &me().to_string(), 0o700);
    let calls = Recorder::default();
    let daemon_uid = me() + 7;
    let helper = Helper::new(
        HelperConfig {
            store_root: store.clone(),
            store_uid: me(),
            daemon_uid,
            daemon_exe: None,
        },
        calls.clone(),
    );
    Setup {
        root,
        store,
        helper,
        calls,
        daemon: Peer {
            uid: daemon_uid,
            pid: 1,
        },
    }
}

fn mount(path: &Path, user: u32) -> Request {
    use std::os::unix::ffi::OsStrExt;
    Request {
        operation: Operation::Mount,
        user,
        group: 100,
        path: path.as_os_str().as_bytes().to_vec(),
    }
}

#[test]
fn a_user_with_a_vault_folder_and_a_mount_point_of_their_own_is_mounted() {
    let mut s = setup("ok");
    let point = dir(&s.root, "vault", 0o755);
    let reply = s.helper.handle(&s.daemon, &mount(&point, me()));
    assert_eq!(reply.status, Status::Ok);
    assert!(reply.device.is_some());
    assert_eq!(s.calls.0.lock().unwrap().mounts, [(me(), 100)]);
}

#[test]
fn only_the_daemon_is_served_and_nothing_is_touched_for_anyone_else() {
    let mut s = setup("peer");
    let point = dir(&s.root, "vault", 0o755);
    for uid in [0, me(), me() + 1, me() + 8] {
        let reply = s.helper.handle(&Peer { uid, pid: 5 }, &mount(&point, me()));
        assert_eq!(reply.status, Status::NotAllowed, "uid {uid}");
        assert!(reply.device.is_none());
    }
    let unmount = Request {
        operation: Operation::Unmount,
        ..mount(&point, me())
    };
    assert_eq!(
        s.helper
            .handle(&Peer { uid: me(), pid: 5 }, &unmount)
            .status,
        Status::NotAllowed
    );
    let calls = s.calls.0.lock().unwrap();
    assert!(calls.mounts.is_empty() && calls.unmounts.is_empty());
}

#[test]
fn a_user_without_a_proper_vault_folder_gets_nothing() {
    let mut s = setup("folder");
    let point = dir(&s.root, "vault", 0o755);
    let other = me() + 1;
    // No folder.
    assert_eq!(
        s.helper.handle(&s.daemon, &mount(&point, other)).status,
        Status::NoVault
    );
    // A link where the folder should be.
    symlink(
        s.store.join(me().to_string()),
        s.store.join(other.to_string()),
    )
    .unwrap();
    assert_eq!(
        s.helper.handle(&s.daemon, &mount(&point, other)).status,
        Status::NoVault
    );
    // A file.
    let third = me() + 2;
    File::create(s.store.join(third.to_string())).unwrap();
    assert_eq!(
        s.helper.handle(&s.daemon, &mount(&point, third)).status,
        Status::NoVault
    );
    // A folder with a mode that lets others in.
    let fourth = me() + 3;
    dir(&s.store, &fourth.to_string(), 0o755);
    assert_eq!(
        s.helper.handle(&s.daemon, &mount(&point, fourth)).status,
        Status::NoVault
    );
    // The daemon's own user is no human.
    dir(&s.store, &s.daemon.uid.to_string(), 0o700);
    assert_eq!(
        s.helper
            .handle(&s.daemon, &mount(&point, s.daemon.uid))
            .status,
        Status::NoVault
    );
    // A folder that the store's owner does not own: the helper is told another owner.
    let mut strict = setup("folder-owner");
    strict.helper = Helper::new(
        HelperConfig {
            store_root: strict.store.clone(),
            store_uid: me() + 50,
            daemon_uid: strict.daemon.uid,
            daemon_exe: None,
        },
        strict.calls.clone(),
    );
    let point = dir(&strict.root, "vault", 0o755);
    assert_eq!(
        strict
            .helper
            .handle(&strict.daemon, &mount(&point, me()))
            .status,
        Status::NoVault
    );
    assert!(s.calls.0.lock().unwrap().mounts.is_empty());
    assert!(strict.calls.0.lock().unwrap().mounts.is_empty());
}

#[test]
fn a_mount_point_that_is_not_the_users_is_refused_before_any_mount() {
    let mut s = setup("point");
    let wide = dir(&s.root, "wide", 0o777);
    assert_eq!(
        s.helper.handle(&s.daemon, &mount(&wide, me())).status,
        Status::BadMountpoint
    );
    let real = dir(&s.root, "real", 0o755);
    let link = s.root.join("link");
    symlink(&real, &link).unwrap();
    assert_eq!(
        s.helper.handle(&s.daemon, &mount(&link, me())).status,
        Status::BadMountpoint
    );
    let file = s.root.join("file");
    File::create(&file).unwrap();
    assert_eq!(
        s.helper.handle(&s.daemon, &mount(&file, me())).status,
        Status::BadMountpoint
    );
    // Someone else's directory: this user is not its owner.
    let theirs = dir(&s.root, "theirs", 0o755);
    s.helper = Helper::new(
        HelperConfig {
            store_root: s.store.clone(),
            store_uid: me(),
            daemon_uid: s.daemon.uid,
            daemon_exe: None,
        },
        s.calls.clone(),
    );
    dir(&s.store, &(me() + 1).to_string(), 0o700);
    assert_eq!(
        s.helper.handle(&s.daemon, &mount(&theirs, me() + 1)).status,
        Status::BadMountpoint
    );
    assert!(s.calls.0.lock().unwrap().mounts.is_empty());
}

#[test]
fn a_failed_mount_is_reported_and_leaves_no_descriptor() {
    let mut s = setup("fail");
    let point = dir(&s.root, "vault", 0o755);
    s.calls.0.lock().unwrap().fail_mount = true;
    let reply = s.helper.handle(&s.daemon, &mount(&point, me()));
    assert_eq!(reply.status, Status::MountFailed);
    assert!(reply.device.is_none());
}

#[test]
fn an_unmount_goes_to_the_system_with_the_users_own_number_and_path() {
    let mut s = setup("unmount");
    let point = dir(&s.root, "vault", 0o755);
    let request = Request {
        operation: Operation::Unmount,
        ..mount(&point, me())
    };
    assert_eq!(s.helper.handle(&s.daemon, &request).status, Status::Ok);
    s.calls.0.lock().unwrap().unmount_answer = Some(false);
    assert_eq!(
        s.helper.handle(&s.daemon, &request).status,
        Status::NotMounted
    );
    let calls = s.calls.0.lock().unwrap();
    assert_eq!(calls.unmounts.len(), 2);
    assert_eq!(calls.unmounts[0].0, me());
    assert_eq!(calls.unmounts[0].1, request.path);
    assert!(calls.mounts.is_empty());
}

#[test]
fn the_daemon_is_told_from_everyone_by_the_kernels_record_of_the_connection() {
    let (a, b) = UnixStream::pair().unwrap();
    let root = scratch("admit");
    let config = |uid: u32, exe: Option<PathBuf>| HelperConfig {
        store_root: root.clone(),
        store_uid: me(),
        daemon_uid: uid,
        daemon_exe: exe,
    };
    assert_eq!(admit(&a, &config(me(), None)).map(|p| p.uid), Ok(me()));
    assert_eq!(admit(&b, &config(me() + 1, None)), Err(Status::NotAllowed));
    assert_eq!(admit(&a, &config(0, None)), Err(Status::NotAllowed));
    // The executable, when one is configured, must be the one that runs.
    let this = std::env::current_exe().unwrap();
    assert!(admit(&a, &config(me(), Some(this))).is_ok());
    assert_eq!(
        admit(&a, &config(me(), Some(PathBuf::from("/usr/bin/true")))),
        Err(Status::NotAllowed)
    );
}

/// Sends `body` as a frame, then lets `helper` serve the other end, and reads the answer.
fn exchange_as_is(
    helper: &mut Helper<Recorder>,
    body: &[u8],
) -> (io::Result<()>, Option<(Status, bool)>) {
    let (client, server) = UnixStream::pair().unwrap();
    fds::send_frame(&client, body, &[]).unwrap();
    let served = helper.serve(&server);
    drop(server);
    let answer = read_answer(&client)
        .ok()
        .map(|(status, device)| (status, device.is_some()));
    (served, answer)
}

/// The same, after this process has registered as the key holder, the one process that asks for
/// mounts.
fn exchange(helper: Helper<Recorder>, body: &[u8]) -> (io::Result<()>, Option<(Status, bool)>) {
    // This process plays the key holder, which began before this helper did.
    let mut helper = helper.with_holder_start_after(0);
    let _ = exchange_as_is(&mut helper, &Query::RegisterHolder.encode());
    exchange_as_is(&mut helper, body)
}

fn wire_setup(name: &str, daemon_uid: u32) -> (Setup, PathBuf) {
    let mut s = setup(name);
    s.helper = Helper::new(
        HelperConfig {
            store_root: s.store.clone(),
            store_uid: me(),
            daemon_uid,
            daemon_exe: None,
        },
        s.calls.clone(),
    );
    dir(&s.store, &(me() + 1).to_string(), 0o700);
    let point = dir(&s.root, "vault", 0o755);
    (s, point)
}

#[test]
fn a_request_over_a_socket_is_answered_with_its_reason() {
    // The daemon is this test's own user; the human is another number whose folder exists; the
    // mount point belongs to this test's user and not to the human, so it is refused.
    let (s, point) = wire_setup("wire", me());
    let body = mount(&point, me() + 1).encode().unwrap();
    let (served, answer) = exchange(s.helper, &body);
    served.unwrap();
    assert_eq!(answer, Some((Status::BadMountpoint, false)));
    assert!(s.calls.0.lock().unwrap().mounts.is_empty());
}

#[test]
fn a_stranger_gets_no_answer_to_what_it_asked_and_nothing_is_done() {
    let (s, point) = wire_setup("stranger", me() + 1);
    let body = mount(&point, me() + 1).encode().unwrap();
    let (served, answer) = exchange(s.helper, &body);
    served.unwrap();
    assert_eq!(answer, Some((Status::NotAllowed, false)));
    assert!(s.calls.0.lock().unwrap().mounts.is_empty());
}

#[test]
fn bytes_that_are_not_a_request_are_refused_and_an_oversized_frame_ends_the_connection() {
    for body in [
        &[0u8, 0, 0][..],
        &[1, 1, 0, 0, 0, 5, 0, 0, 0, 100, 0, 1, b'x'],
        &[],
    ] {
        let (s, _) = wire_setup("garbage", me());
        let (served, answer) = exchange(s.helper, body);
        served.unwrap();
        assert_eq!(answer, Some((Status::BadRequest, false)), "{body:?}");
    }
    let (s, _) = wire_setup("huge", me());
    let (served, answer) = exchange(
        s.helper,
        &vec![1u8; crypthix_fs::helper_proto::MAX_REQUEST + 1],
    );
    assert!(served.is_err(), "the frame is refused before it is read");
    assert_eq!(answer, None);
    assert!(s.calls.0.lock().unwrap().mounts.is_empty());
}

/// When process `pid` started, in clock ticks since boot (`/proc/<pid>/stat`, field 22).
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

/// A process of the daemon's user that is not this one, held by a pidfd, that began at a later
/// tick than `after` (a child begun within the same tick is stopped and begun again).
fn another_process(after: u64) -> (std::process::Child, OwnedFd, u32) {
    loop {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let id = child.id();
        if start_ticks(&id.to_string()) <= after {
            child.kill().unwrap();
            child.wait().unwrap();
            continue;
        }
        let pid = rustix::process::Pid::from_raw(i32::try_from(id).unwrap()).unwrap();
        let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();
        return (child, pidfd, id);
    }
}

#[test]
fn only_the_process_that_registered_as_the_key_holder_asks_for_mounts() {
    // The decider is a process of the daemon's user and of its executable, and it may ask the
    // helper what it asks of the guard: it may not ask for a mount or an unmount.
    // This process plays the decider: the helper is told it began at this process's own tick, so
    // this process did not begin after it, however fast the test runs.
    let (mut s, point) = wire_setup("holder", me());
    let began = start_ticks("self");
    s.helper = Helper::new(
        HelperConfig {
            store_root: s.store.clone(),
            store_uid: me(),
            daemon_uid: me(),
            daemon_exe: None,
        },
        s.calls.clone(),
    )
    .with_holder_start_after(began);
    let body = mount(&point, me() + 1).encode().unwrap();
    // A process that began before the helper is not taken as the key holder, nobody's place is
    // held, and still its registration is refused: a helper that restarted under a running
    // daemon takes no key holder from the daemon's processes.
    let (_, answer) = exchange_as_is(&mut s.helper, &Query::RegisterHolder.encode());
    assert_eq!(
        answer,
        Some((Status::NotAllowed, false)),
        "a decider registering"
    );
    let (_, answer) = exchange_as_is(&mut s.helper, &body);
    assert_eq!(
        answer,
        Some((Status::NotAllowed, false)),
        "and then mounting"
    );
    // Nobody registered: a mount is refused whoever asks.
    let (_, answer) = exchange_as_is(&mut s.helper, &body);
    assert_eq!(answer, Some((Status::NotAllowed, false)));
    // The key holder registers at its start; this process plays the decider.
    let (mut holder, pidfd, pid) = another_process(began);
    let key_holder = Peer { uid: me(), pid };
    assert_eq!(s.helper.register_holder(&key_holder, pidfd), Status::Ok);
    let (_, answer) = exchange_as_is(&mut s.helper, &body);
    assert_eq!(
        answer,
        Some((Status::NotAllowed, false)),
        "a decider's mount"
    );
    let unmount = Request {
        operation: Operation::Unmount,
        ..mount(&point, me() + 1)
    };
    let (_, answer) = exchange_as_is(&mut s.helper, &unmount.encode().unwrap());
    assert_eq!(
        answer,
        Some((Status::NotAllowed, false)),
        "a decider's unmount"
    );
    // It cannot take the place of the key holder while that one lives.
    let (_, answer) = exchange_as_is(&mut s.helper, &Query::RegisterHolder.encode());
    assert_eq!(answer, Some((Status::NotAllowed, false)));
    let (_, answer) = exchange_as_is(&mut s.helper, &body);
    assert_eq!(answer, Some((Status::NotAllowed, false)));
    assert!(s.calls.0.lock().unwrap().mounts.is_empty());
    // Once the key holder is gone its number is no longer admitted; this process, which began
    // before the helper, still cannot take its place.
    holder.kill().unwrap();
    holder.wait().unwrap();
    let (_, answer) = exchange_as_is(&mut s.helper, &Query::RegisterHolder.encode());
    assert_eq!(answer, Some((Status::NotAllowed, false)));
    let (_, answer) = exchange_as_is(&mut s.helper, &body);
    assert_eq!(answer, Some((Status::NotAllowed, false)));
}

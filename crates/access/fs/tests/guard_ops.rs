//! The helper's questions about its BPF guard (O4, O6, M-20, M-28) over a real socket: the same
//! peer check as a mount, the bounds of every answer, and a helper with no guard.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, reason = "tests")]

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use crypthix_fs::guard_client::{HelperRecords, exec_record, guard_status, telemetry};
use crypthix_fs::guard_proto::GuardQueries;
use crypthix_fs::helper_client::ClientError;
use crypthix_fs::helper_proto::Status;
use crypthix_fs::helper_server::{Helper, HelperConfig, Served};
use crypthix_fs::mounts::{MountOps, UnmountError};
use crypthix_hardening::bpf::exec_check::ExecRecords;
use crypthix_hardening::bpf::layout::{ExecRecord, FileKey};
use crypthix_hardening::bpf::telemetry::{Counts, ProgramRates, Snapshot};

struct NoMounts;

impl MountOps for NoMounts {
    fn mount(&mut self, _: &OwnedFd, _: u32, _: u32) -> io::Result<OwnedFd> {
        Err(io::Error::other("no mounts here"))
    }

    fn unmount(&mut self, _: u32, _: &[u8]) -> Result<(), UnmountError> {
        Err(UnmountError::NotMounted)
    }
}

struct Fake {
    whole: bool,
    fail_telemetry: bool,
}

fn record() -> ExecRecord {
    ExecRecord {
        dev: 7,
        kind: 1,
        ino: 99,
        cgroup: 5,
        uid: 990,
        at_ns: 123_000_000_000,
    }
}

fn snapshot() -> Snapshot {
    Snapshot {
        programs: vec![ProgramRates {
            exe: FileKey { dev: 7, ino: 3 },
            pid: 42,
            start_ns: 1_000,
            own: Counts {
                opens: 5,
                renames: 1,
                unlinks: 0,
            },
            tree: Counts {
                opens: 50,
                renames: 2,
                unlinks: 1,
            },
            spawns: 3,
        }],
        new_drops: 4,
        total_drops: 9,
        ..Snapshot::default()
    }
}

impl GuardQueries for Fake {
    fn guard_status(&mut self) -> (bool, String) {
        if self.whole {
            (true, String::new())
        } else {
            (false, "a pin is gone".to_owned())
        }
    }

    fn exec_record(&mut self, tgid: u32, start_ticks: u64) -> Result<Option<ExecRecord>, String> {
        Ok((tgid == 42 && start_ticks == 4_200).then(record))
    }

    fn telemetry(&mut self) -> Result<Snapshot, String> {
        if self.fail_telemetry {
            Err("not running".to_owned())
        } else {
            Ok(snapshot())
        }
    }
}

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Serves `connections` connections on a socket in a scratch folder; `guard` is `None` for a
/// helper with no BPF guard and `daemon_uid` is the user the helper takes questions from.
fn serve(
    name: &str,
    daemon_uid: u32,
    guard: Option<Fake>,
    connections: usize,
) -> (PathBuf, std::thread::JoinHandle<Vec<Served>>) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("guard-ops-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("h.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let handle = std::thread::spawn(move || {
        let mut helper = Helper::new(
            HelperConfig {
                store_root: PathBuf::from("/nonexistent"),
                store_uid: 0,
                daemon_uid,
                daemon_exe: None,
            },
            NoMounts,
        );
        let mut guard = guard;
        let mut served = Vec::new();
        for _ in 0..connections {
            let (stream, _) = listener.accept().unwrap();
            let one = match guard.as_mut() {
                Some(g) => helper.serve_with(&stream, Some(g)),
                None => helper.serve_with(&stream, None),
            };
            served.extend(one.ok());
        }
        served
    });
    (socket, handle)
}

#[test]
fn the_state_the_record_and_the_telemetry_reach_the_daemon_through_the_socket() {
    let (socket, server) = serve(
        "ok",
        me(),
        Some(Fake {
            whole: false,
            fail_telemetry: false,
        }),
        5,
    );
    assert_eq!(
        guard_status(&socket).unwrap(),
        (false, "a pin is gone".to_owned())
    );
    assert_eq!(exec_record(&socket, 42, 4_200).unwrap(), Some(record()));
    assert_eq!(
        exec_record(&socket, 42, 4_201).unwrap(),
        None,
        "another start time, another process"
    );
    assert_eq!(telemetry(&socket).unwrap().programs, snapshot().programs);
    assert_eq!(
        HelperRecords::new(&socket).record(42, 4_200).unwrap(),
        Some(record())
    );
    // Five questions, and none of them is a request that moves the mount table: the helper's
    // loop does not rerun its whole tick for them (M-28).
    assert_eq!(server.join().unwrap(), [Served::Query; 5]);
}

#[test]
fn a_request_that_is_not_a_question_is_a_request_for_the_loop() {
    let (socket, server) = serve("req", me(), None, 1);
    let stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    crypthix_api::fds::send_frame(&stream, &[0xEE, 1, 2], &[]).unwrap();
    let _ = crypthix_api::fds::recv_frame(&stream, 16, 0);
    assert_eq!(server.join().unwrap(), [Served::Request]);
}

#[test]
fn a_whole_guard_is_told_whole() {
    let (socket, server) = serve(
        "whole",
        me(),
        Some(Fake {
            whole: true,
            fail_telemetry: false,
        }),
        1,
    );
    assert_eq!(guard_status(&socket).unwrap(), (true, String::new()));
    server.join().unwrap();
}

#[test]
fn a_helper_with_no_guard_says_so_and_refuses_the_other_questions() {
    let (socket, server) = serve("none", me(), None, 3);
    let (whole, why) = guard_status(&socket).unwrap();
    assert!(!whole && why.contains("no BPF guard"), "{why}");
    assert!(matches!(
        exec_record(&socket, 42, 1),
        Err(ClientError::Refused(Status::NoGuard))
    ));
    assert!(matches!(
        telemetry(&socket),
        Err(ClientError::Refused(Status::NoGuard))
    ));
    server.join().unwrap();
}

#[test]
fn a_telemetry_that_cannot_be_read_is_refused_not_invented() {
    let (socket, server) = serve(
        "fail",
        me(),
        Some(Fake {
            whole: true,
            fail_telemetry: true,
        }),
        1,
    );
    assert!(matches!(
        telemetry(&socket),
        Err(ClientError::Refused(Status::NoGuard))
    ));
    server.join().unwrap();
}

#[test]
fn a_caller_that_is_not_the_daemon_is_told_nothing() {
    let (socket, server) = serve(
        "stranger",
        me() + 7,
        Some(Fake {
            whole: true,
            fail_telemetry: false,
        }),
        3,
    );
    assert!(matches!(
        guard_status(&socket),
        Err(ClientError::Refused(Status::NotAllowed))
    ));
    assert!(matches!(
        exec_record(&socket, 42, 4_200),
        Err(ClientError::Refused(Status::NotAllowed))
    ));
    assert!(matches!(
        telemetry(&socket),
        Err(ClientError::Refused(Status::NotAllowed))
    ));
    server.join().unwrap();
}

#[test]
fn a_question_that_is_not_one_is_a_bad_request() {
    use crypthix_api::fds;
    use std::os::unix::net::UnixStream;
    let (socket, server) = serve(
        "bad",
        me(),
        Some(Fake {
            whole: true,
            fail_telemetry: false,
        }),
        2,
    );
    for body in [
        &[1_u8, 3, 9][..],
        &[1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let stream = UnixStream::connect(&socket).unwrap();
        fds::send_frame(&stream, body, &[]).unwrap();
        let (reply, _) = fds::recv_frame(&stream, 16, 0).unwrap();
        assert_eq!(reply, [Status::BadRequest.code()], "{body:?}");
    }
    server.join().unwrap();
}

/// A helper that accepts and never answers costs the daemon about a second, and the source of
/// records then leaves it alone for a while instead of asking again at once (M-28, R-36 (11)).
#[test]
fn a_helper_that_does_not_answer_costs_a_second_and_is_left_alone_after() {
    use std::time::{Duration, Instant};
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("chx-mute-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("m.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let holder = std::thread::spawn(move || {
        let held = listener.accept().unwrap();
        std::thread::sleep(Duration::from_millis(2500));
        drop(held);
    });
    let source = HelperRecords::new(&socket);
    let started = Instant::now();
    assert!(source.record(42, 4_200).is_err());
    let first = started.elapsed();
    assert!(first >= Duration::from_millis(900), "{first:?}");
    assert!(first < Duration::from_millis(2400), "{first:?}");
    let again = Instant::now();
    let error = source.record(42, 4_200).unwrap_err();
    assert!(
        again.elapsed() < Duration::from_millis(100),
        "no second wait"
    );
    assert!(error.contains("a moment ago"), "{error}");
    holder.join().unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

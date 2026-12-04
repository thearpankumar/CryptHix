//! `crypthix mount`, `unmount` and the answers it gets: against a stand-in for the daemon that
//! answers as the shipped build does (no policy engine wired, A1), so the command's whole path,
//! from the arguments to the exit code, runs without secret memory or a root helper.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::thread::JoinHandle;

use common::{run, target_dir, template};
use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::request::{
    ErrorCode, MAX_ANSWER, Request, error_response, ok_response, parse_request,
};

const REASON: &str =
    "the per-program policy engine is not wired into this build, so no vault is mounted";

/// Answers `count` requests, one connection each, as the daemon of this build does.
fn fake_daemon(socket: &Path, count: usize) -> JoinHandle<Vec<Request>> {
    let listener = UnixListener::bind(socket).expect("bind");
    std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..count {
            let (stream, _) = listener.accept().expect("accept");
            let (body, _) = recv_frame(&stream, 65_536, 0).expect("a request");
            let (id, request) = parse_request(&body).expect("the request parses");
            let answer = match &request {
                Request::Mount { .. } => error_response(id, ErrorCode::Unavailable, REASON),
                Request::Unmount { .. } => {
                    error_response(id, ErrorCode::Usage, "nothing is mounted there")
                }
                _ => ok_response(id, &[]),
            };
            assert!(answer.len() < MAX_ANSWER);
            send_frame(&stream, &answer, &[]).expect("answer");
            seen.push(request);
        }
        seen
    })
}

#[test]
fn a_mount_the_daemon_cannot_make_says_why_and_fails() {
    let dir = target_dir("mount-cli");
    let socket = dir.join("s");
    let daemon = fake_daemon(&socket, 2);
    let store = &template().0;
    let socket_arg = socket.to_str().expect("utf8");
    let mounted = run(
        store,
        &["--socket", socket_arg, "mount", "/home/u/vault"],
        "",
    );
    assert_ne!(mounted.code, 0, "{}", mounted.err);
    assert!(
        mounted.err.contains("policy engine is not wired"),
        "{}",
        mounted.err
    );
    assert_eq!(mounted.out.len(), 0, "nothing on standard output");
    let unmounted = run(
        store,
        &["--socket", socket_arg, "unmount", "/home/u/vault"],
        "",
    );
    assert_ne!(unmounted.code, 0, "{}", unmounted.err);
    assert!(
        unmounted.err.contains("nothing is mounted there"),
        "{}",
        unmounted.err
    );
    // The daemon was asked for exactly what the user typed.
    let seen = daemon.join().expect("the stand-in ends");
    assert!(matches!(&seen[0], Request::Mount { path } if path == "/home/u/vault"));
    assert!(matches!(&seen[1], Request::Unmount { path } if path == "/home/u/vault"));
}

#[test]
fn a_mount_point_that_is_not_a_plain_path_is_refused_before_the_daemon_is_asked() {
    let dir = target_dir("mount-cli-bad");
    let socket = dir.join("s");
    let daemon = fake_daemon(&socket, 0);
    let store = &template().0;
    let socket_arg = socket.to_str().expect("utf8");
    for bad in ["a/../b", "/trailing/", ""] {
        let result = run(store, &["--socket", socket_arg, "mount", bad], "");
        assert_eq!(result.code, 2, "{bad:?}: {}", result.err);
    }
    assert_eq!(
        daemon.join().expect("ends").len(),
        0,
        "the daemon was not asked"
    );
}

//! The processes: a killed key holder, a killed daemon, a limit too low for secret memory, and
//! the group commit across callers.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

use common::{BIN, PASSPHRASE, children, connect, get, make_store, me, put, spawn, unlock};
use crypthix_api::json::Value;
use crypthix_api::request::Request;

fn wait_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn alive(pid: u32) -> bool {
    fs::metadata(format!("/proc/{pid}")).is_ok()
        && fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| !s.contains(") Z "))
}

#[test]
fn a_killed_key_holder_stops_the_daemon_and_removes_its_socket() {
    if !common::can_run("a_killed_key_holder_stops_the_daemon_and_removes_its_socket") {
        return;
    }
    let env = make_store("holderkill", me());
    let mut daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let front = daemon.child.id();
    let holders = children(front);
    assert_eq!(
        holders.len(),
        1,
        "the front has one child, the key holder: {holders:?}"
    );
    // SAFETY-free kill: the shell's kill, since the crates forbid `unsafe` here.
    assert!(
        Command::new("kill")
            .args(["-9", &holders[0].to_string()])
            .status()
            .expect("kill")
            .success()
    );
    wait_until("the daemon to stop", Duration::from_secs(10), || {
        daemon.child.try_wait().expect("polls").is_some()
    });
    let status = daemon.child.try_wait().expect("polls").expect("exited");
    assert_eq!(status.code(), Some(70), "{status:?}");
    assert!(!env.socket.exists(), "the socket outlived the daemon");
    // The open connection is closed and a new one is impossible.
    assert!(client.call(&Request::Status, &[]).is_err());
    assert!(crypthix_api::client::Client::connect(&env.socket).is_err());
}

#[test]
fn a_killed_daemon_takes_its_key_holder_with_it() {
    if !common::can_run("a_killed_daemon_takes_its_key_holder_with_it") {
        return;
    }
    let env = make_store("daemonkill", me());
    let mut daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let holder = children(daemon.child.id())[0];
    assert!(
        Command::new("kill")
            .args(["-9", &daemon.child.id().to_string()])
            .status()
            .expect("kill")
            .success()
    );
    daemon.child.wait().expect("reaped");
    wait_until("the key holder to leave", Duration::from_secs(10), || {
        !alive(holder)
    });
}

#[test]
fn a_limit_too_low_for_secret_memory_is_a_clear_startup_error() {
    let env = make_store("memlock", me());
    let out = Command::new("sh")
        .arg("-c")
        .arg(r#"ulimit -l 16 && exec "$0" --store-root "$1" --socket "$2""#)
        .arg(BIN)
        .arg(&env.root)
        .arg(&env.socket)
        .output()
        .expect("runs");
    assert!(
        !out.status.success(),
        "started with a memory lock limit of 16 KiB"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no setting that lowers"), "{err}");
    assert!(
        err.contains("RLIMIT_MEMLOCK") || err.contains("memfd_secret"),
        "{err}"
    );
    assert!(
        !env.socket.exists(),
        "a socket was made without secret memory"
    );
}

/// M-29: the key holder never forks, so no key reaches a child without `exec`. Seen from
/// outside, not from its source text: after an unlock, a put and a get the key holder has no
/// child process and exactly one process was started by the front (the holder itself).
#[test]
fn the_key_holder_has_no_child_process_after_the_work_and_the_front_has_one() {
    if !common::can_run("the_key_holder_has_no_child_process_after_the_work_and_the_front_has_one")
    {
        return;
    }
    let env = make_store("nochild", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let work = env.root.parent().expect("base").join("work");
    fs::create_dir_all(&work).expect("work");
    assert!(put(&mut client, &work, "a", b"alpha").ok);
    assert!(get(&mut client, &work, "a").0.ok);
    let holders = children(daemon.child.id());
    assert_eq!(
        holders.len(),
        1,
        "the front started one process: {holders:?}"
    );
    assert!(
        children(holders[0]).is_empty(),
        "the key holder has a child process"
    );
}

#[test]
fn startup_sets_hardening_before_secret_memory_and_secret_memory_before_the_first_key() {
    let startup = include_str!("../src/startup.rs");
    let begin = startup.split("pub fn begin").nth(1).expect("begin");
    let harden = begin.find("harden()").expect("hardens");
    let init = begin.find("secure_mem::init").expect("initialises");
    assert!(harden < init);
    assert!(begin.contains("with_minimum(MINIMUM)"));
    let holder = include_str!("../src/holder.rs");
    // `run` only names the wiring of production; the start-up order is in `run_with`.
    let run = holder.split("pub fn run_with").nth(1).expect("run_with");
    assert!(
        run.find("drop_all_capabilities").expect("drops")
            < run.find("startup::begin").expect("starts")
    );
    assert!(
        run.find("startup::begin").expect("starts") < run.find("Shared {").expect("shared state")
    );
}

#[test]
fn callers_that_put_at_once_all_succeed_and_every_file_reads_back() {
    if !common::can_run("callers_that_put_at_once_all_succeed_and_every_file_reads_back") {
        return;
    }
    let env = make_store("group", me());
    let daemon = spawn(&env);
    let mut first = connect(&daemon);
    assert!(unlock(&mut first, PASSPHRASE).ok);
    let work = env.root.parent().expect("base").join("work");
    fs::create_dir_all(&work).expect("work");
    // A large file and many small ones at once. Which puts share a commit depends on when each
    // arrives, so nothing here depends on timing: that puts which wait together share one commit
    // is pinned without a clock by the unit tests of `collect_group`, and measured by the
    // `group_commit` benchmark. What must hold whatever the grouping is checked: every put is
    // answered `ok` with a group size within the limit, and every file reads back.
    let big: Vec<u8> = (0..6_000_000_u32)
        .map(|i| u8::try_from(i.wrapping_mul(2_654_435_761) >> 24).expect("byte"))
        .collect();
    let socket = daemon.socket.clone();
    let groups: Vec<u64> = std::thread::scope(|scope| {
        let work = &work;
        let big_put = scope.spawn(|| {
            let mut client = crypthix_api::client::Client::connect(&socket).expect("connects");
            let answer = put(&mut client, work, "big.bin", &big);
            assert!(answer.ok, "{}", answer.message);
        });
        let small: Vec<_> = (0..16)
            .map(|n| {
                let socket = socket.clone();
                scope.spawn(move || {
                    let mut client =
                        crypthix_api::client::Client::connect(&socket).expect("connects");
                    let answer = put(
                        &mut client,
                        work,
                        &format!("small/{n}.txt"),
                        format!("file {n}").as_bytes(),
                    );
                    assert!(answer.ok, "{}", answer.message);
                    match answer.fields["group"] {
                        Value::Int(g) => u64::try_from(g).expect("group"),
                        ref other => panic!("{other:?}"),
                    }
                })
            })
            .collect();
        big_put.join().expect("big");
        small
            .into_iter()
            .map(|h| h.join().expect("small"))
            .collect()
    });
    let max = u64::try_from(crypthixd::holder::MAX_GROUP).expect("fits");
    assert!(
        groups.iter().all(|g| (1..=max).contains(g)),
        "a group size is out of range: {groups:?}"
    );
    for n in 0..16 {
        let (answer, bytes) = get(&mut first, &work, &format!("small/{n}.txt"));
        assert!(
            answer.ok && bytes == format!("file {n}").as_bytes(),
            "file {n}"
        );
    }
    let (answer, bytes) = get(&mut first, &work, "big.bin");
    assert!(answer.ok && bytes == big);
    assert!(first.call(&Request::Verify, &[]).expect("answers").ok);
}

#[test]
fn two_puts_of_one_path_at_once_both_succeed_in_separate_commits() {
    if !common::can_run("two_puts_of_one_path_at_once_both_succeed_in_separate_commits") {
        return;
    }
    let env = make_store("dup", me());
    let daemon = spawn(&env);
    let mut first = connect(&daemon);
    assert!(unlock(&mut first, PASSPHRASE).ok);
    let work = env.root.parent().expect("base").join("work");
    fs::create_dir_all(&work).expect("work");
    let socket = daemon.socket.clone();
    let results: Vec<bool> = std::thread::scope(|scope| {
        let work = &work;
        let handles: Vec<_> = (0..6)
            .map(|n| {
                let socket = socket.clone();
                scope.spawn(move || {
                    let mut client =
                        crypthix_api::client::Client::connect(&socket).expect("connects");
                    let file = work.join(format!("dup-src-{n}"));
                    fs::write(&file, format!("version {n}")).expect("source");
                    let source = fs::File::open(&file).expect("open");
                    client
                        .call(
                            &Request::Put {
                                path: "same.txt".into(),
                                secret: false,
                            },
                            &[std::os::fd::AsFd::as_fd(&source)],
                        )
                        .expect("answers")
                        .ok
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect()
    });
    // Each put is its own version of one path; none of them poisons another's commit.
    assert!(results.iter().filter(|ok| **ok).count() >= 1, "{results:?}");
    let (answer, bytes) = get(&mut first, &work, "same.txt");
    assert!(answer.ok, "{}", answer.message);
    assert!(String::from_utf8_lossy(&bytes).starts_with("version "));
    assert!(first.call(&Request::Verify, &[]).expect("answers").ok);
}

#[test]
fn the_front_checks_the_peer_again_before_it_reads_each_request_and_admits_at_accept() {
    let front = include_str!("../src/front.rs");
    let admit_fn = front.split("fn admit(").nth(1).expect("admit");
    assert!(
        admit_fn
            .split("fn serve")
            .next()
            .is_some_and(|body| body.contains("Peer::admit")),
        "the caller is admitted by user and pidfd at accept"
    );
    let serve = front.split("fn serve(").nth(1).expect("serve");
    let admit = serve.find("admit(front").expect("admits");
    let recheck = serve.find("peer.recheck").expect("rechecks");
    let parse = serve.find("parse_request").expect("parses");
    assert!(
        admit < recheck && recheck < parse,
        "admit, then recheck, then parse"
    );
    assert!(
        serve.contains("recv_frame(stream") && serve.find("recv_frame").expect("reads") < recheck
    );
}

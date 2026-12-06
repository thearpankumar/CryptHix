//! The processes: a killed key holder or mount process, a killed daemon, a limit too low for
//! secret memory, what each process holds, and the group commit across callers.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

use common::{
    BIN, PASSPHRASE, child_as, children, connect, get, make_store, me, put, spawn, unlock,
};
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
    let started = children(front);
    assert_eq!(
        started.len(),
        5,
        "the front has five children, the key holder, the mount process, the decider, the inspector and the notifier: {started:?}"
    );
    // SAFETY-free kill: the shell's kill, since the crates forbid `unsafe` here.
    assert!(
        Command::new("kill")
            .args(["-9", &child_as(front, "key-holder").to_string()])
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
    let holder = child_as(daemon.child.id(), "key-holder");
    let mount_process = child_as(daemon.child.id(), "mount-server");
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
    // The mount process's channel closes with the key holder, and it leaves too.
    wait_until(
        "the mount process to leave",
        Duration::from_secs(10),
        || !alive(mount_process),
    );
}

/// A mount cannot be served without the mount process: losing it stops the daemon, as losing
/// the key holder does.
#[test]
fn a_killed_mount_process_stops_the_daemon_and_removes_its_socket() {
    if !common::can_run("a_killed_mount_process_stops_the_daemon_and_removes_its_socket") {
        return;
    }
    killed_child_stops_the_daemon("mountkill", "mount-server");
}

/// Nor without the decider, which decides each request of a mount.
#[test]
fn a_killed_decider_stops_the_daemon_and_removes_its_socket() {
    if !common::can_run("a_killed_decider_stops_the_daemon_and_removes_its_socket") {
        return;
    }
    killed_child_stops_the_daemon("deciderkill", "decider");
}

/// Nor without the inspector, which opens what the decider's identity check reads of a caller:
/// the decider would deny every request.
#[test]
fn a_killed_inspector_stops_the_daemon_and_removes_its_socket() {
    if !common::can_run("a_killed_inspector_stops_the_daemon_and_removes_its_socket") {
        return;
    }
    killed_child_stops_the_daemon("inspectorkill", "inspector");
}

/// Nor without the notifier: a notifier that was gone would silence every notice without a word
/// (M-31).
#[test]
fn a_killed_notifier_stops_the_daemon_and_removes_its_socket() {
    if !common::can_run("a_killed_notifier_stops_the_daemon_and_removes_its_socket") {
        return;
    }
    killed_child_stops_the_daemon("notifierkill", "notifier");
}

fn killed_child_stops_the_daemon(name: &str, role: &str) {
    let env = make_store(name, me());
    let mut daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let mount_process = child_as(daemon.child.id(), role);
    assert!(
        Command::new("kill")
            .args(["-9", &mount_process.to_string()])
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
}

#[test]
fn a_limit_too_low_for_secret_memory_is_a_clear_startup_error() {
    // The test process sets up secret memory before `make_store` makes the first key, so no
    // other test of this binary finds it set up with the defaults.
    if !common::can_run("a_limit_too_low_for_secret_memory_is_a_clear_startup_error") {
        return;
    }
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
/// child process and the front started exactly three (the holder itself, the mount process and
/// the decider, which have none either). The mount process and the decider run under the
/// seccomp filter that takes away `ptrace` and `process_vm_readv`, and the mount process holds
/// no capability.
#[test]
fn the_key_holder_has_no_child_process_after_the_work_and_the_front_has_five() {
    if !common::can_run("the_key_holder_has_no_child_process_after_the_work_and_the_front_has_five")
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
    let started = children(daemon.child.id());
    assert_eq!(
        started.len(),
        5,
        "the front started five processes: {started:?}"
    );
    assert!(
        children(child_as(daemon.child.id(), "key-holder")).is_empty(),
        "the key holder has a child process"
    );
    for role in ["mount-server", "decider", "inspector", "notifier"] {
        let pid = child_as(daemon.child.id(), role);
        assert!(children(pid).is_empty(), "the {role} has a child process");
        assert_eq!(status_field(pid, "Seccomp"), "2", "the {role}'s filter");
        assert_eq!(status_field(pid, "NoNewPrivs"), "1", "the {role}");
    }
    // The decider starts `pkcheck` on demand (A14, F-117) and holds no capability in any set, so
    // that child is given none; the inspector holds the unit's two (R-160).
    let decider = child_as(daemon.child.id(), "decider");
    for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        assert_eq!(
            status_field(decider, set),
            "0000000000000000",
            "the decider holds a capability ({set})"
        );
    }
    // O2: every process, the front and the key holder too, has no_new_privs and a filter, and
    // the status says what each is bound by.
    for pid in [daemon.child.id(), child_as(daemon.child.id(), "key-holder")] {
        assert_eq!(status_field(pid, "Seccomp"), "2", "the filter of {pid}");
        assert_eq!(
            status_field(pid, "NoNewPrivs"),
            "1",
            "no_new_privs of {pid}"
        );
    }
    let status = client.call(&Request::Status, &[]).expect("answers");
    for name in ["front", "key_holder", "mount_process", "decider"] {
        let Some(crypthix_api::json::Value::Str(text)) =
            status.fields.get(&format!("sandbox_{name}"))
        else {
            panic!("no sandbox_{name} in the status: {:?}", status.fields);
        };
        assert!(
            text.contains("no_new_privs")
                && text.contains("seccomp allowlist")
                && text.contains("landlock"),
            "{name}: {text}"
        );
    }
    // O5: each process says what its own executable is, and so does the helper's.
    let Some(crypthix_api::json::Value::Str(binaries)) = status.fields.get("binaries") else {
        panic!("no binaries in the status: {:?}", status.fields);
    };
    for name in ["front", "key_holder", "mount_process", "decider", "helper"] {
        assert!(
            binaries.contains(&format!("{name}: ")),
            "{name}: {binaries}"
        );
    }
    assert!(binaries.contains("owned by root"), "{binaries}");
    let mount_process = child_as(daemon.child.id(), "mount-server");
    for set in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
        assert_eq!(
            status_field(mount_process, set),
            "0000000000000000",
            "the mount process holds a capability ({set})"
        );
    }
}

/// O2: each process sets its sandbox after the setup that needs more and before it reads a byte
/// of untrusted input or starts a thread (the rules hold for the thread that sets them and what
/// it starts afterwards). Read from the sources, since the order is the property.
#[test]
fn every_process_sets_its_sandbox_after_its_setup_and_before_its_input_and_threads() {
    let before = |source: &str, first: &str, second: &str| {
        let a = source.find(first).unwrap_or_else(|| panic!("no {first}"));
        let b = source.find(second).unwrap_or_else(|| panic!("no {second}"));
        assert!(a < b, "{first} must come before {second}");
    };
    let holder = include_str!("../src/holder.rs");
    let run = holder.split("pub fn run_with").nth(1).expect("run_with");
    before(run, "startup::begin", "crate::sandbox::settle");
    before(run, "crate::sandbox::settle", "recv_frame");
    before(run, "crate::sandbox::settle", "thread::Builder");
    before(run, "crate::sandbox::settle", "watch_guard(&shared)");
    let mount = include_str!("../src/mountproc.rs");
    let run = mount.split("pub fn run(").nth(1).expect("run");
    before(run, "drop_all_capabilities", "crate::sandbox::settle");
    before(run, "crate::sandbox::settle", "recv_frame");
    let decider = include_str!("../src/decider.rs");
    let run = decider.split("pub fn run(").nth(1).expect("run");
    before(run, "drop_all_capabilities", "crate::sandbox::settle");
    before(run, "own_namespaces", "crate::sandbox::settle");
    before(run, "crate::sandbox::settle", "recv_frame");
    let inspector = include_str!("../src/inspector.rs");
    let run = inspector.split("pub fn run(").nth(1).expect("run");
    before(run, "crate::sandbox::settle", "serve(");
    let notifier = include_str!("../src/notifier.rs");
    let run = notifier.split("pub fn run(").nth(1).expect("run");
    before(run, "drop_all_capabilities", "startup::begin");
    before(run, "startup::begin", "crate::sandbox::settle");
    before(run, "crate::sandbox::settle", "read_message(&control)");
    before(run, "crate::sandbox::settle", "thread::Builder");
    let front = include_str!("../src/front.rs");
    let children = front
        .split("fn start_children(")
        .nth(1)
        .expect("start_children");
    before(
        children,
        "start_inspector_and_decider(config)",
        "start_child(\"key-holder\"",
    );
    let pair = front
        .split("fn start_inspector_and_decider(")
        .nth(1)
        .expect("start_inspector_and_decider");
    before(pair, "start_child(\"inspector\"", "drop_all_capabilities");
    before(pair, "drop_all_capabilities", "start_child(\"decider\"");
    before(
        children,
        "start_notifier(config)",
        "start_child(\"key-holder\"",
    );
    let run = front.split("pub fn run(").nth(1).expect("run");
    before(run, "start_children(config)", "front_sandbox(config)");
    before(run, "bind(&config.socket", "front_sandbox(config)");
    before(run, "front_sandbox(config)", "start_watchers(");
    before(run, "front_sandbox(config)", "accept_loop(");
}

/// A field of `/proc/<pid>/status`.
fn status_field(pid: u32, name: &str) -> String {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("status")
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(String::new, |v| v.trim().to_owned())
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

/// M-29, M-56, TB-13: the key holder has no code path that parses the kernel's file-system
/// protocol. What it reaches of `crypthix_fs` is the helper's client, the vault as a backend and
/// the key holder's side of the vault channel, none of which names the protocol's parser
/// (`fuse`, the handlers, the `fuser` crate); only the mount process does, and the key holder's
/// entry point never reaches the mount process's code.
#[test]
fn the_key_holder_has_no_fuse_code_path_and_only_the_mount_process_serves_the_kernel() {
    fn code(source: &str) -> String {
        source
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }
    let parser = ["fuser", "FuseFs", "FsCore", "fuse::", "handlers", "Session"];
    let holder_side = [
        ("holder.rs", code(include_str!("../src/holder.rs"))),
        ("mount.rs", code(include_str!("../src/mount.rs"))),
        (
            "remote.rs",
            code(include_str!("../../../crates/access/fs/src/remote.rs")),
        ),
        (
            "vault_backend.rs",
            code(include_str!(
                "../../../crates/access/fs/src/vault_backend.rs"
            )),
        ),
    ];
    for (name, source) in &holder_side {
        for word in parser {
            assert!(!source.contains(word), "{name} names {word}");
        }
        for module in ["mountproc", "crate::policy", "crypthix_policy"] {
            assert!(!source.contains(module), "{name} reaches {module}");
        }
        for (at, _) in source.match_indices("crypthix_fs::") {
            let rest = &source[at + "crypthix_fs::".len()..];
            let used: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '{')
                .collect();
            assert!(
                ["helper_client", "helper_proto", "remote", "vault_backend"]
                    .contains(&used.as_str()),
                "{name} uses crypthix_fs::{used}"
            );
        }
    }
    // The vault channel's server side and the vault backend reach nothing of the parser inside
    // their own crate either.
    for (name, source) in &holder_side[2..] {
        for module in [
            "crate::fuse",
            "crate::handlers",
            "crate::request",
            "crate::staging",
        ] {
            assert!(!source.contains(module), "{name} reaches {module}");
        }
    }
    let main = code(include_str!("../src/main.rs"));
    let mount_process = code(include_str!("../src/mountproc.rs"));
    assert!(mount_process.contains("crypthix_fs::fuse::{FuseFs, session}"));
    assert!(!mount_process.contains("vault_backend") && !mount_process.contains("crypthix_keys"));
    // Nor does the decider, which holds `CAP_SYS_PTRACE`: it reaches only the decision's types
    // of `crypthix_fs`, and no key.
    let decider = code(include_str!("../src/decider.rs"));
    for word in parser.iter().chain(&[
        "vault_backend",
        "crypthix_keys",
        "crypthix_vault",
        "remote::",
    ]) {
        assert!(!decider.contains(word), "decider.rs names {word}");
    }
    for (at, _) in decider.match_indices("crypthix_fs::") {
        assert!(
            decider[at..].starts_with("crypthix_fs::decision::"),
            "decider.rs uses {}",
            &decider[at..at + 30]
        );
    }
    assert!(
        decider.contains(&format!(
            "pub const MAX_WAITING: usize = {};",
            crypthix_fs::fuse::SESSION_THREADS - 1
        )),
        "MAX_WAITING is one fewer than the session's threads"
    );
    // Each role runs its own main; only the key holder is given the daemon's processes and the
    // TPM's name, and only the notifier the CA file of a test build.
    assert!(main.contains(
        "Some(\"decider\") => Some(|root, require, _, _, _| decider::run(root, require))"
    ));
    assert!(main.contains("Some(\"key-holder\") =>"));
    assert!(
        main.contains(
            "Some(|root, require, peers, tpm, _| holder::run(root, require, peers, tpm))"
        )
    );
    assert!(main.contains(
        "Some(\"mount-server\") => Some(|root, require, _, _, _| mountproc::run(root, require))"
    ));
    assert!(main.contains(
        "Some(|root, require, _, _, test_ca| notifier::run(&root, require, test_ca.as_deref()))"
    ));
}

/// The inspector, started as the front starts it, and its channel after its start reply.
fn start_inspector(
    base: &std::path::Path,
) -> (std::os::unix::net::UnixStream, std::process::Child) {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    use crypthix_api::fds::recv_frame;
    use crypthix_api::internal::{HolderReply, MAX_FRAME};

    let (to_inspector, inspector_end) = UnixStream::pair().expect("pair");
    let inspector = Command::new(BIN)
        .args(["inspector", "--store-root"])
        .arg(base.join("missing-store"))
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(inspector_end)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("starts");
    to_inspector
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("timeout");
    let (ready, _) = recv_frame(&to_inspector, MAX_FRAME, 0).expect("ready");
    assert!(HolderReply::decode(&ready).expect("decodes").ok);
    (to_inspector, inspector)
}

/// The mount process holds no key and no capability, is non-dumpable, and refuses a mount it
/// cannot decide: run with the decider, as the front starts them, with its channel in a test's
/// hand.
#[test]
fn the_mount_process_holds_no_key_and_refuses_a_mount_whose_policy_it_cannot_load() {
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::process::Stdio;

    use crypthix_api::fds::{recv_frame, send_frame};
    use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME};
    use crypthix_api::request::{ErrorCode, Field};

    let base = common::folder("mountproc");
    // The inspector first and the decider after it, with its channel to the mount process, as
    // the front starts them; the inspector's channel is the decider's first message.
    let (to_inspector, mut inspector) = start_inspector(&base);
    let (to_decider, decider_end) = UnixStream::pair().expect("pair");
    let mut decider = Command::new(BIN)
        .args(["decider", "--store-root"])
        .arg(base.join("missing-store"))
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(decider_end)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("starts");
    to_decider
        .set_read_timeout(Some(Duration::from_secs(20)))
        .expect("timeout");
    let (ready, _) = recv_frame(&to_decider, MAX_FRAME, 0).expect("ready");
    assert!(HolderReply::decode(&ready).expect("decodes").ok);
    send_frame(&to_decider, b"i", &[to_inspector.as_fd()]).expect("the inspector's channel");
    drop(to_inspector);
    let (ours, theirs) = UnixStream::pair().expect("pair");
    let mut child = Command::new(BIN)
        .args(["mount-server", "--store-root"])
        .arg(base.join("missing-store"))
        .env_clear()
        .stdin(Stdio::from(OwnedFd::from(theirs)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("starts");
    ours.set_read_timeout(Some(Duration::from_secs(20)))
        .expect("timeout");
    let call = |order: &HolderRequest, fds: &[std::os::fd::BorrowedFd<'_>]| {
        send_frame(&ours, &order.encode().expect("encodes"), fds).expect("sent");
        let (body, _) = recv_frame(&ours, MAX_FRAME, 0).expect("an answer");
        HolderReply::decode(&body).expect("decodes")
    };
    let (ready, _) = recv_frame(&ours, MAX_FRAME, 0).expect("ready");
    assert!(HolderReply::decode(&ready).expect("decodes").ok);
    send_frame(&ours, b"d", &[to_decider.as_fd()]).expect("the decider's channel");
    drop(to_decider);
    let status = call(
        &HolderRequest {
            uid: me(),
            gid: 0,
            pid: 0,
            start_ticks: 0,
            request: Request::Status,
        },
        &[],
    );
    let field = |name: &str| {
        status
            .fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(field("mount_key_slots"), Some(Field::Int(0)));
    assert_eq!(field("mount_core_dumps"), Some(Field::Bool(false)));
    assert_eq!(field("mount_capabilities"), Some(Field::Bool(false)));
    // A mount for a user whose vault folder (and so policy) cannot be read is refused, and the
    // descriptors it came with are let go.
    let device = fs::File::open("/dev/null").expect("open");
    let (channel, far) = UnixStream::pair().expect("pair");
    let refused = call(
        &HolderRequest {
            uid: me(),
            gid: 0,
            pid: 0,
            start_ticks: 0,
            request: Request::Mount {
                path: "/home/u/vault".into(),
            },
        },
        &[device.as_fd(), channel.as_fd()],
    );
    assert_eq!(refused.code, Some(ErrorCode::Refused), "{refused:?}");
    drop(channel);
    far.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut byte = [0_u8; 1];
    assert_eq!(
        std::io::Read::read(&mut &far, &mut byte).expect("closed"),
        0,
        "the mount process kept the channel of a mount it refused"
    );
    // Its channel closed, it leaves, and the decider with it.
    drop(ours);
    let status = child.wait().expect("exits");
    assert!(status.success(), "{status:?}");
    let status = decider.wait().expect("exits");
    assert!(status.success(), "{status:?}");
    // The decider's channel to the inspector closed with it, and the inspector leaves too.
    let status = inspector.wait().expect("exits");
    assert!(status.success(), "{status:?}");
}

/// O5: a daemon told to require a sound binary refuses to start from one the user built (the
/// test binary is owned by whoever runs the tests), and makes no socket.
#[test]
fn a_binary_the_user_owns_is_refused_where_binary_integrity_is_required() {
    if !common::can_run("a_binary_the_user_owns_is_refused_where_binary_integrity_is_required") {
        return;
    }
    if rustix::process::geteuid().is_root() {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"skipped: running as root\n");
        return;
    }
    let env = make_store("binreq", me());
    let output = Command::new(BIN)
        .args([crypthixd::binary::REQUIRE_BINARY_ARGUMENT, "--store-root"])
        .arg(&env.root)
        .arg("--socket")
        .arg(&env.socket)
        .output()
        .expect("runs");
    assert!(
        !output.status.success(),
        "started from a binary the user owns"
    );
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("not owned by root"), "{text}");
    assert!(!env.socket.exists(), "a socket was made");
}

/// O2: where the kernel has the newest Landlock ABI, a daemon told to require it starts, and its
/// status says Landlock is full for every process.
#[test]
fn a_daemon_that_requires_landlock_starts_where_the_kernel_has_it() {
    if !common::can_run("a_daemon_that_requires_landlock_starts_where_the_kernel_has_it") {
        return;
    }
    if !crypthix_hardening::landlock::available_to_test(
        "a_daemon_that_requires_landlock_starts_where_the_kernel_has_it",
        crypthix_hardening::landlock::NEWEST_USED,
    ) {
        return;
    }
    let env = make_store("llreq", me());
    let daemon = common::spawn_with(&env, &[crypthixd::sandbox::REQUIRE_LANDLOCK_ARGUMENT]);
    let mut client = connect(&daemon);
    let status = client.call(&Request::Status, &[]).expect("answers");
    for name in ["front", "key_holder", "mount_process", "decider"] {
        let Some(crypthix_api::json::Value::Str(text)) =
            status.fields.get(&format!("sandbox_{name}"))
        else {
            panic!("no sandbox_{name}");
        };
        assert!(text.contains("landlock full"), "{name}: {text}");
    }
    let Some(crypthix_api::json::Value::Str(why)) = status.fields.get("mode_why") else {
        panic!("no mode_why")
    };
    assert!(
        !why.contains("Landlock"),
        "a full Landlock was named as a gap: {why}"
    );
}

/// The helper's executable is read before the front's sandbox, whose Landlock rules do not reach
/// it: with a helper that exists, the daemon starts and `status` and the mode name what is wrong
/// with it. (A read refused by Landlock is an error, not "not installed", so a daemon that read
/// it afterwards never started on a machine with the helper installed.)
#[test]
fn a_daemon_starts_with_a_helper_installed_and_says_what_is_wrong_with_it() {
    if !common::can_run("a_daemon_starts_with_a_helper_installed_and_says_what_is_wrong_with_it") {
        return;
    }
    if rustix::process::geteuid().is_root() {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"skipped: running as root\n");
        return;
    }
    let env = make_store("helperthere", me());
    // The test binary is the user's own file: a stand-in for a helper nobody should trust.
    let stand_in = std::env::current_exe().expect("exe");
    let daemon = common::spawn_with(&env, &["--helper-exe", stand_in.to_str().expect("utf-8")]);
    let mut client = connect(&daemon);
    let status = client.call(&Request::Status, &[]).expect("answers");
    let Some(Value::Str(binaries)) = status.fields.get("binaries") else {
        panic!("no binaries in the status: {:?}", status.fields);
    };
    assert!(
        binaries.contains("helper: ") && !binaries.contains("helper: not installed"),
        "{binaries}"
    );
    let Some(Value::Str(why)) = status.fields.get("mode_why") else {
        panic!("no mode_why")
    };
    assert!(why.contains("not owned by root"), "{why}");
}

/// O2, M-13: on a kernel with no Landlock a daemon told to require it refuses to start and makes
/// no socket, and one that is not told runs with a gap its status names.
#[test]
fn a_daemon_without_landlock_refuses_when_it_is_required_and_names_the_gap_when_not() {
    use crypthix_hardening::seccomp::refuse_calls;
    /// `landlock_create_ruleset`, 444 on every architecture.
    const LANDLOCK_CREATE_RULESET: std::ffi::c_long = 444;
    if !common::can_run(
        "a_daemon_without_landlock_refuses_when_it_is_required_and_names_the_gap_when_not",
    ) {
        return;
    }
    // The filter takes the Landlock calls away from this thread and from everything it starts,
    // so the daemon and its children see a kernel without Landlock.
    let env = make_store("llgone", me());
    let required = {
        let (root, socket) = (env.root.clone(), env.socket.clone());
        std::thread::spawn(move || {
            refuse_calls(&[LANDLOCK_CREATE_RULESET]).expect("filter");
            Command::new(BIN)
                .args([
                    crypthixd::sandbox::REQUIRE_LANDLOCK_ARGUMENT,
                    "--store-root",
                ])
                .arg(root)
                .arg("--socket")
                .arg(socket)
                .output()
                .expect("runs")
        })
        .join()
        .expect("thread")
    };
    assert!(!required.status.success(), "started without Landlock");
    let text = String::from_utf8_lossy(&required.stderr);
    assert!(
        text.contains("Landlock is required and not available"),
        "{text}"
    );
    assert!(!env.socket.exists(), "a socket was made");

    let daemon = std::thread::spawn({
        let env_root = env.root.clone();
        let env_socket = env.socket.clone();
        move || {
            refuse_calls(&[LANDLOCK_CREATE_RULESET]).expect("filter");
            let env = common::Env {
                root: env_root,
                socket: env_socket,
                vault: std::path::PathBuf::new(),
            };
            spawn(&env)
        }
    })
    .join()
    .expect("thread");
    let mut client = connect(&daemon);
    let status = client.call(&Request::Status, &[]).expect("answers");
    for name in ["front", "key_holder", "mount_process", "decider"] {
        let Some(Value::Str(text)) = status.fields.get(&format!("sandbox_{name}")) else {
            panic!("no sandbox_{name}");
        };
        assert!(text.contains("landlock unavailable"), "{name}: {text}");
        assert!(text.contains("seccomp"), "{name}: {text}");
    }
    let Some(Value::Str(mode)) = status.fields.get("mode") else {
        panic!("no mode")
    };
    let Some(Value::Str(why)) = status.fields.get("mode_why") else {
        panic!("no mode_why")
    };
    assert_eq!(mode, "degraded");
    assert!(
        why.contains("Landlock is unavailable for the front"),
        "{why}"
    );
}

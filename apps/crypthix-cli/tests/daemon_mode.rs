//! The command line against the daemon: when its socket answers every command but `init` goes
//! through it, `--direct` opens the vault in the process, and `status` says which was used.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use common::{PASSPHRASE, Run, copy_dir, run, target_dir, template, text};

/// Whether this system gives the secret memory the daemon requires (OQ-18): where it does not,
/// a test that starts a daemon says so on standard error and passes, and it fails where
/// `CRYPTHIX_REQUIRE_SECRETMEM=1` says the system has it (style guide, Testing).
fn can_run(test: &str) -> bool {
    use crypthix_crypto::secure_mem::{self, Config, Level};
    static SECRET: OnceLock<Result<(), String>> = OnceLock::new();
    match SECRET.get_or_init(|| {
        secure_mem::init(Config::default().with_minimum(Level::Secret))
            .map(|_| ())
            .map_err(|error| format!("{error:?}"))
    }) {
        Ok(()) => true,
        Err(error) => {
            assert!(
                std::env::var_os("CRYPTHIX_REQUIRE_SECRETMEM").is_none_or(|v| v != "1"),
                "{test}: this system must have secret memory: {error}"
            );
            let _ = std::io::Write::write_fmt(
                &mut std::io::stderr(),
                format_args!("skipped {test}: this system cannot give secret memory: {error}\n"),
            );
            false
        }
    }
}

/// Builds `crypthixd` (the daemon is another package, so its binary is not built for these
/// tests) and returns its path. It is built with the daemon's own test feature: the daemon's tests
/// share this file in the target folder when a whole workspace is tested, and a build without
/// the feature would replace the binary that they need.
fn daemon_binary() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let exe = std::env::current_exe().expect("test exe");
        let release = exe.components().any(|c| c.as_os_str() == "release");
        let target = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .parent()
            .expect("target dir");
        let profile_dir = target.join(if release { "release" } else { "debug" });
        let mut build = Command::new(env!("CARGO"));
        build.args([
            "build",
            "-p",
            "crypthixd",
            "--features",
            "test-tls",
            "--offline",
        ]);
        if release {
            build.arg("--release");
        }
        let status = build.status().expect("runs cargo");
        assert!(status.success(), "building crypthixd");
        let path = profile_dir.join("crypthixd");
        assert!(path.exists(), "{}", path.display());
        path
    })
}

struct Daemon {
    child: Child,
    socket: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn private(dir: &Path) {
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
}

/// The template vault under `<root>/<uid>/`, owned by this user, with the daemon's folder rules.
fn daemon_store(name: &str) -> (PathBuf, PathBuf) {
    let base = target_dir(name);
    let root = base.join("store");
    let uid = rustix::process::geteuid().as_raw().to_string();
    let user = root.join(&uid);
    copy_dir(&template().0, &user);
    let vault = common::vault_folder(&user);
    for dir in [&root, &user, &vault] {
        private(dir);
    }
    let run_dir = base.join("run");
    std::fs::create_dir_all(&run_dir).expect("run dir");
    private(&run_dir);
    (root, run_dir.join("s"))
}

fn start(root: &Path, socket: &Path) -> Daemon {
    let child = Command::new(daemon_binary())
        .arg("--store-root")
        .arg(root)
        .arg("--socket")
        .arg(socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("starts");
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        assert!(Instant::now() < deadline, "no socket");
        std::thread::sleep(Duration::from_millis(10));
    }
    Daemon {
        child,
        socket: socket.to_path_buf(),
    }
}

fn cli(store: &Path, socket: &Path, args: &[&str], stdin: &str) -> Run {
    let mut all = vec!["--socket", socket.to_str().expect("utf8")];
    all.extend_from_slice(args);
    run(store, &all, stdin)
}

/// M-26: this process is no approver (no installed `crypthix` on a terminal), so a proposal for
/// the policy is refused with the one text, after the user was shown what it holds; a file that
/// is no proposal is refused before the daemon is asked.
fn agent_add_is_refused_for_a_process_that_is_no_approver(
    store: &Path,
    socket: &Path,
    work: &Path,
) {
    let proposal = work.join("proposal.toml");
    std::fs::write(
        &proposal,
        "[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\nallow = [\"src/**\"]\n",
    )
    .expect("proposal");
    let proposal_path = proposal.to_str().expect("utf8");
    let refused = cli(
        store,
        socket,
        &["agent", "add", "--polkit", proposal_path],
        "",
    );
    assert_eq!(refused.code, 1, "{}", refused.err);
    assert!(
        text(&refused).contains("name = \"mine\""),
        "the proposal is shown first: {}",
        text(&refused)
    );
    assert!(
        refused.err.contains("not come from the installed crypthix"),
        "{}",
        refused.err
    );
    let empty = work.join("empty.toml");
    std::fs::write(&empty, "").expect("empty");
    let bad = cli(
        store,
        socket,
        &["agent", "add", empty.to_str().expect("utf8")],
        "",
    );
    assert_eq!(bad.code, 2, "{}", bad.err);
}

/// A5: with no policy loaded there is nothing to take back, a number that names nothing is a
/// usage error, and a prompt that is not there is told before anything is asked or sent.
fn revoke_and_approve_say_what_is_there_before_they_send(store: &Path, socket: &Path) {
    let listed = cli(store, socket, &["revoke"], "");
    assert_eq!(listed.code, 0, "{}", listed.err);
    assert!(
        text(&listed).contains("no standing approval"),
        "{}",
        text(&listed)
    );
    let missing = cli(store, socket, &["revoke", "0"], "");
    assert_eq!(missing.code, 2, "{}", missing.err);
    assert!(missing.err.contains("no standing approval of that number"));
    let none = cli(store, socket, &["approve", "99", "once"], "y\n");
    assert_eq!(none.code, 1, "{}", none.err);
    assert!(none.err.contains("no such prompt"), "{}", none.err);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one session in order: the order is the test"
)]
fn every_command_goes_through_the_daemon_when_it_answers() {
    if !can_run("every_command_goes_through_the_daemon_when_it_answers") {
        return;
    }
    let (root, socket) = daemon_store("cli-daemon");
    let daemon = start(&root, &socket);
    let store = target_dir("cli-unused-store");
    let work = target_dir("cli-work");
    let status = cli(&store, &daemon.socket, &["status"], "");
    assert_eq!(status.code, 0, "{}", status.err);
    assert!(
        text(&status).contains("access: daemon"),
        "{}",
        text(&status)
    );
    assert!(text(&status).contains("unlocked: no"), "{}", text(&status));
    assert!(
        text(&status).contains("hardening mode: degraded"),
        "{}",
        text(&status)
    );
    assert!(
        text(&status).contains("minimum secret"),
        "{}",
        text(&status)
    );
    // O2, O5: each process's sandbox and each executable are shown (M-77, M-78).
    for name in [
        "front",
        "key_holder",
        "mount_process",
        "decider",
        "notifier",
    ] {
        assert!(
            text(&status).contains(&format!("sandbox {name}: no_new_privs, ")),
            "{name}: {}",
            text(&status)
        );
    }
    assert!(
        text(&status).contains("binaries: front: ") && text(&status).contains("helper: "),
        "{}",
        text(&status)
    );
    let source = work.join("in.txt");
    std::fs::write(&source, b"through the daemon").expect("source");
    let src = source.to_str().expect("utf8");
    let locked = cli(&store, &daemon.socket, &["put", src, "docs/in.txt"], "");
    assert_eq!(locked.code, 1);
    assert!(
        locked.err.contains("locked") && locked.err.contains("crypthix unlock"),
        "{}",
        locked.err
    );
    let wrong = cli(&store, &daemon.socket, &["unlock"], "not the passphrase\n");
    assert_eq!(wrong.code, 1, "{}", wrong.err);
    let unlocked = cli(&store, &daemon.socket, &["unlock"], &common::pass());
    assert_eq!(unlocked.code, 0, "{}", unlocked.err);
    assert!(!unlocked.err.contains(PASSPHRASE) && !text(&unlocked).contains(PASSPHRASE));
    let put = cli(&store, &daemon.socket, &["put", src, "docs/in.txt"], "");
    assert_eq!(put.code, 0, "{}", put.err);
    // Root 2 is the snapshot the key holder took when the vault was unlocked (E11), root 3 the
    // start of learning mode (A16); the canaries wait for enough real files to imitate (A6).
    assert!(text(&put).contains("committed root 4"), "{}", text(&put));
    // Nothing waits for an answer, and an answer to a prompt that is not there is refused.
    let none = cli(&store, &daemon.socket, &["prompts"], "");
    assert_eq!(none.code, 0, "{}", none.err);
    assert!(
        text(&none).contains("no program is waiting"),
        "{}",
        text(&none)
    );
    let gone = cli(&store, &daemon.socket, &["approve", "99", "once"], "");
    assert_eq!(gone.code, 1, "{}", gone.err);
    // An always answer without presence (a wrong passphrase) changes nothing and says so alike
    // whatever the reason.
    let absent = cli(
        &store,
        &daemon.socket,
        &["approve", "99", "always"],
        "wrong\n",
    );
    assert_eq!(absent.code, 1, "{}", absent.err);
    agent_add_is_refused_for_a_process_that_is_no_approver(&store, &daemon.socket, &work);
    revoke_and_approve_say_what_is_there_before_they_send(&store, &daemon.socket);
    let out = work.join("out.txt");
    let out_path = out.to_str().expect("utf8");
    let got = cli(
        &store,
        &daemon.socket,
        &["get", "docs/in.txt", out_path],
        "",
    );
    assert_eq!(got.code, 0, "{}", got.err);
    assert_eq!(std::fs::read(&out).expect("read"), b"through the daemon");
    // The target exists: refused without --force, replaced with it; a failed get leaves nothing.
    assert_eq!(
        cli(
            &store,
            &daemon.socket,
            &["get", "docs/in.txt", out_path],
            ""
        )
        .code,
        1
    );
    assert_eq!(
        cli(
            &store,
            &daemon.socket,
            &["get", "--force", "docs/in.txt", out_path],
            ""
        )
        .code,
        0
    );
    let missing = work.join("missing.txt");
    let failed = cli(
        &store,
        &daemon.socket,
        &["get", "nope", missing.to_str().expect("utf8")],
        "",
    );
    assert_eq!(failed.code, 1);
    assert!(!missing.exists());
    let leftovers: Vec<_> = std::fs::read_dir(&work)
        .expect("reads")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
    let verify = cli(&store, &daemon.socket, &["verify"], "");
    assert_eq!(verify.code, 0, "{}", verify.err);
    // The log is read through the same request path (no new privileged one): the whole chain is
    // checked by the key holder, and the newest entries are listed without any path.
    let log = cli(&store, &daemon.socket, &["log"], "");
    assert_eq!(log.code, 0, "{}", log.err);
    assert!(text(&log).contains("Put"), "{}", text(&log));
    let log_verify = cli(&store, &daemon.socket, &["log", "--verify"], "");
    assert_eq!(log_verify.code, 0, "{}", log_verify.err);
    assert!(
        text(&log_verify).contains("entries"),
        "{}",
        text(&log_verify)
    );
    let all = cli(&store, &daemon.socket, &["log", "--all"], "");
    assert_eq!(all.code, 2, "{}", all.err);
    let rotate = cli(&store, &daemon.socket, &["rotate"], "");
    assert_eq!(rotate.code, 0, "{}", rotate.err);
    assert!(
        text(&rotate).contains("rotated to epoch 2"),
        "{}",
        text(&rotate)
    );
    let status = cli(&store, &daemon.socket, &["status"], "");
    assert!(
        text(&status).contains("unlocked: yes") && text(&status).contains("active epoch: 2"),
        "{}",
        text(&status)
    );
    // A command that opens the vault itself cannot take the daemon's writer lock.
    let direct = run(
        &root.join(rustix::process::geteuid().as_raw().to_string()),
        &["--direct", "put", src, "x"],
        &common::pass(),
    );
    assert_eq!(direct.code, 1, "{}", direct.err);
    assert_eq!(cli(&store, &daemon.socket, &["lock"], "").code, 0);
    assert!(text(&cli(&store, &daemon.socket, &["status"], "")).contains("unlocked: no"));
}

#[test]
fn without_a_daemon_the_command_opens_the_vault_itself_and_says_so() {
    let store = common::vault("cli-direct");
    // A short path that names no socket: a long test folder could pass the 107-byte limit.
    let nowhere = std::path::PathBuf::from("/nonexistent-crypthix-socket/none.sock");
    let status = cli(&store, &nowhere, &["status"], &common::pass());
    assert_eq!(status.code, 0, "{}", status.err);
    assert!(
        text(&status).contains("access: direct"),
        "{}",
        text(&status)
    );
    let forced = cli(&store, &nowhere, &["--direct", "status"], &common::pass());
    assert!(text(&forced).contains("access: direct"));
}

#[test]
fn a_daemon_that_does_not_keep_a_vault_for_the_user_is_an_error_and_never_a_silent_direct_open() {
    if !can_run("a_daemon_that_does_not_keep_a_vault_for_the_user_is_an_error") {
        return;
    }
    let base = target_dir("cli-nouser");
    let root = base.join("store");
    std::fs::create_dir_all(&root).expect("root");
    private(&root);
    let other = root.join((rustix::process::geteuid().as_raw() + 1).to_string());
    std::fs::create_dir_all(&other).expect("other");
    private(&other);
    let run_dir = base.join("run");
    std::fs::create_dir_all(&run_dir).expect("run");
    private(&run_dir);
    let daemon = start(&root, &run_dir.join("s"));
    let store = common::vault("cli-nouser-direct");
    let refused = cli(&store, &daemon.socket, &["status"], &common::pass());
    assert_eq!(refused.code, 1);
    assert!(refused.err.contains("--direct"), "{}", refused.err);
    let direct = cli(
        &store,
        &daemon.socket,
        &["--direct", "status"],
        &common::pass(),
    );
    assert_eq!(direct.code, 0, "{}", direct.err);
}

#[test]
fn snapshots_go_through_the_daemon_and_a_whole_vault_restore_needs_the_passphrase() {
    if !can_run("snapshots_go_through_the_daemon_and_a_whole_vault_restore_needs_the_passphrase") {
        return;
    }
    let (root, socket) = daemon_store("cli-daemon-snap");
    let daemon = start(&root, &socket);
    let store = target_dir("cli-snap-unused-store");
    let work = target_dir("cli-snap-work");
    let source = work.join("in.txt");
    let src = source.to_str().expect("utf8");
    assert_eq!(
        cli(&store, &daemon.socket, &["unlock"], &common::pass()).code,
        0
    );
    std::fs::write(&source, b"one").expect("source");
    assert_eq!(cli(&store, &daemon.socket, &["put", src, "a"], "").code, 0);
    // The key holder took one snapshot at the unlock; this is the second. The start of learning
    // mode is a root of its own (A16), so the put made root 4 and the snapshot is of it.
    let made = cli(&store, &daemon.socket, &["snapshot", "create"], "");
    assert_eq!(made.code, 0, "{}", made.err);
    assert_eq!(text(&made), "snapshot 2 of root 4\n");
    let listed = cli(&store, &daemon.socket, &["snapshot", "list"], "");
    assert_eq!(listed.code, 0, "{}", listed.err);
    assert_eq!(text(&listed).lines().count(), 2, "{}", text(&listed));
    std::fs::write(&source, b"two").expect("source");
    assert_eq!(cli(&store, &daemon.socket, &["put", src, "a"], "").code, 0);
    let restored = cli(&store, &daemon.socket, &["restore", "a", "--at", "2"], "");
    assert_eq!(restored.code, 0, "{}", restored.err);
    assert!(
        text(&restored).starts_with("restored a from snapshot 2: 1 change"),
        "{}",
        text(&restored)
    );
    let out = work.join("out.txt");
    let got = cli(
        &store,
        &daemon.socket,
        &["get", "a", out.to_str().expect("utf8")],
        "",
    );
    assert_eq!(got.code, 0, "{}", got.err);
    assert_eq!(std::fs::read(&out).expect("read"), b"one");
    // A whole-vault restore goes through the daemon with presence: a wrong passphrase is
    // refused and changes nothing; the right one restores and keeps the tree as a pin.
    std::fs::write(&source, b"two").expect("source");
    assert_eq!(cli(&store, &daemon.socket, &["put", src, "a"], "").code, 0);
    let denied = cli(
        &store,
        &daemon.socket,
        &["restore", "--all", "--at", "2"],
        "not the passphrase at all",
    );
    assert_eq!(denied.code, 1, "{}", denied.err);
    let whole = cli(
        &store,
        &daemon.socket,
        &["restore", "--all", "--at", "2"],
        &common::pass(),
    );
    assert_eq!(whole.code, 0, "{}", whole.err);
    assert!(
        text(&whole).starts_with("restored the whole vault from snapshot 2: 1 change"),
        "{}",
        text(&whole)
    );
    assert!(
        text(&whole).contains("kept as pinned snapshot"),
        "{}",
        text(&whole)
    );
    let got = cli(
        &store,
        &daemon.socket,
        &["get", "a", out.to_str().expect("utf8"), "--force"],
        "",
    );
    assert_eq!(got.code, 0, "{}", got.err);
    assert_eq!(std::fs::read(&out).expect("read"), b"one");
}

#[test]
fn a_delete_waits_through_the_daemon_with_the_passphrase_and_a_cancel_removes_it() {
    if !can_run("a_delete_waits_through_the_daemon_with_the_passphrase_and_a_cancel_removes_it") {
        return;
    }
    let (root, socket) = daemon_store("cli-daemon-lock");
    let daemon = start(&root, &socket);
    let store = target_dir("cli-lock-unused-store");
    assert_eq!(
        cli(&store, &daemon.socket, &["unlock"], &common::pass()).code,
        0
    );
    // The key holder took snapshot 1 at the unlock. A wrong passphrase asks for nothing.
    let denied = cli(
        &store,
        &daemon.socket,
        &["snapshot", "delete", "1"],
        "not the passphrase at all",
    );
    assert_eq!(denied.code, 1, "{}", denied.err);
    let none = cli(&store, &daemon.socket, &["snapshot", "pending"], "");
    assert_eq!(none.code, 0, "{}", none.err);
    assert!(
        text(&none).starts_with("no change is pending"),
        "{}",
        text(&none)
    );
    let asked = cli(
        &store,
        &daemon.socket,
        &["snapshot", "delete", "1"],
        &common::pass(),
    );
    assert_eq!(asked.code, 0, "{}", asked.err);
    // The change waits, and the snapshot is still listed.
    let pending = cli(&store, &daemon.socket, &["snapshot", "pending"], "");
    assert_eq!(pending.code, 0, "{}", pending.err);
    assert!(
        text(&pending).starts_with("1: delete snapshot 1"),
        "{}",
        text(&pending)
    );
    assert!(text(&cli(&store, &daemon.socket, &["snapshot", "list"], "")).contains("snapshot 1 "));
    // A cancel needs no passphrase, and a second one is refused.
    let cancelled = cli(&store, &daemon.socket, &["snapshot", "cancel", "1"], "");
    assert_eq!(cancelled.code, 0, "{}", cancelled.err);
    assert_eq!(
        cli(&store, &daemon.socket, &["snapshot", "cancel", "1"], "").code,
        1
    );
    let pending = cli(&store, &daemon.socket, &["snapshot", "pending"], "");
    assert!(
        text(&pending).starts_with("no change is pending"),
        "{}",
        text(&pending)
    );
}

#[test]
fn guard_status_and_canaries_go_through_the_daemon_and_the_canaries_wait_for_real_files() {
    // The planner makes 4 to 24; the log names at most 32.
    const MOST: u64 = 24;
    if !can_run("guard_status_and_canaries_go_through_the_daemon") {
        return;
    }
    let (root, socket) = daemon_store("cli-daemon-guard");
    let daemon = start(&root, &socket);
    let store = target_dir("cli-guard-unused");
    let work = target_dir("cli-guard-work");
    let count = |args: &[&str]| -> u64 {
        let run = cli(&store, &daemon.socket, args, "");
        assert_eq!(run.code, 0, "{}", run.err);
        text(&run)
            .trim()
            .parse()
            .unwrap_or_else(|_| panic!("{}", text(&run)))
    };
    assert_eq!(
        cli(&store, &daemon.socket, &["unlock"], &common::pass()).code,
        0
    );
    // A vault with no files has no canaries: the planner would have nothing to imitate.
    assert_eq!(count(&["guard", "canaries"]), 0);
    for n in 0..crypthix_vault::canary::MIN_REAL_FILES {
        let source = work.join(format!("f{n}.txt"));
        std::fs::write(&source, vec![b'a'; 100 + n * 31]).expect("source");
        let put = cli(
            &store,
            &daemon.socket,
            &[
                "put",
                source.to_str().expect("utf8"),
                &format!("src/f{n}.txt"),
            ],
            "",
        );
        assert_eq!(put.code, 0, "{}", put.err);
    }
    // The key holder places them soon after the files that make a sample (it asks again at most
    // every few seconds), and tells the decider.
    let mut canaries = 0;
    for _ in 0..80 {
        canaries = count(&["guard", "canaries"]);
        if canaries > 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!((4..=MOST).contains(&canaries), "{canaries} canaries");
    let status = cli(&store, &daemon.socket, &["guard", "status"], "");
    assert_eq!(status.code, 0, "{}", status.err);
    assert_eq!(
        text(&status),
        format!(
            "canaries watched: {canaries}\nalerts raised: 0\nalerts held back by the rate bound: \
             0\nprograms with a score: 0\nplaybook: nothing frozen, throttled or in a quiet period\n"
        )
    );
    // Counts only: nothing of a path or a hash is in the answer.
    assert!(!text(&status).contains("env") && !text(&status).contains("ssh"));
}

#[test]
fn guard_learning_shows_the_state_and_guard_except_asks_for_the_passphrase() {
    if !can_run("guard_learning_shows_the_state_and_guard_except_asks_for_the_passphrase") {
        return;
    }
    let (root, socket) = daemon_store("cli-daemon-learn");
    let daemon = start(&root, &socket);
    let store = target_dir("cli-learning-unused");
    assert_eq!(
        cli(&store, &daemon.socket, &["unlock"], &common::pass()).code,
        0
    );
    // The first unlock starts the week of learning; the owner thread tells the decider just after
    // it answers, so ask until the state is there.
    let mut shown = String::new();
    for _ in 0..80 {
        let run = cli(&store, &daemon.socket, &["guard", "learning"], "");
        assert_eq!(run.code, 0, "{}", run.err);
        shown = text(&run);
        if shown.contains("alert-only") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    assert!(shown.contains("learning mode: alert-only"), "{shown}");
    assert!(shown.contains("exceptions: 0"), "{shown}");
    let hash = "5a".repeat(32);
    // A wrong passphrase is refused and holds nothing.
    let wrong = cli(
        &store,
        &daemon.socket,
        &["guard", "except", &hash],
        "not the passphrase",
    );
    assert_ne!(wrong.code, 0);
    let right = cli(
        &store,
        &daemon.socket,
        &["guard", "except", &hash],
        &common::pass(),
    );
    assert_eq!(right.code, 0, "{}", right.err);
    assert!(
        text(&right).contains("never excuses a canary touch (1 held)"),
        "{}",
        text(&right)
    );
    let after = cli(&store, &daemon.socket, &["guard", "learning"], "");
    assert!(text(&after).contains("exceptions: 1"), "{}", text(&after));
}

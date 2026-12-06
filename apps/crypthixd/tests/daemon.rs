//! The daemon as a process: start, socket, callers, a killed key holder, a killed daemon.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::{PASSPHRASE, connect, get, make_store, me, put, spawn, unlock};
use crypthix_api::request::{Decision, Request, RollbackMode, RollbackScope};

#[test]
fn status_before_unlock_shows_mode_memory_and_that_it_is_locked() {
    if !common::can_run("status_before_unlock_shows_mode_memory_and_that_it_is_locked") {
        return;
    }
    let env = make_store("status", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    let answer = client.call(&Request::Status, &[]).expect("answers");
    assert!(answer.ok, "{}", answer.message);
    let text = |k: &str| match &answer.fields[k] {
        crypthix_api::json::Value::Str(s) => s.clone(),
        other => panic!("{k}: {other:?}"),
    };
    assert_eq!(text("mode"), "degraded");
    assert!(
        text("mode_why").contains("root helper"),
        "{}",
        text("mode_why")
    );
    assert_eq!(text("minimum_level"), "secret");
    assert_eq!(text("served_by"), "daemon");
    assert_eq!(
        answer.fields["unlocked"],
        crypthix_api::json::Value::Bool(false)
    );
    assert_eq!(
        answer.fields["core_dumps"],
        crypthix_api::json::Value::Bool(false)
    );
    // The front process holds no key and no protected memory, and is non-dumpable too.
    assert_eq!(text("front_memory"), "key_slots=0 pool=false");
    assert_eq!(
        answer.fields["front_core_dumps"],
        crypthix_api::json::Value::Bool(false)
    );
    // The mount process, which parses the kernel's protocol, holds no key and is non-dumpable.
    assert_eq!(
        answer.fields["mount_key_slots"],
        crypthix_api::json::Value::Int(0)
    );
    assert_eq!(
        answer.fields["mount_core_dumps"],
        crypthix_api::json::Value::Bool(false)
    );
}

#[test]
fn a_vault_unlocks_stores_reads_back_verifies_and_rotates() {
    if !common::can_run("a_vault_unlocks_stores_reads_back_verifies_and_rotates") {
        return;
    }
    let env = make_store("roundtrip", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    let work = env.root.parent().expect("base").join("work");
    fs::create_dir_all(&work).expect("work");
    // Before the unlock nothing works.
    let locked = put(&mut client, &work, "a.txt", b"alpha");
    assert!((!locked.ok) && locked.code == "locked", "{locked:?}");
    let wrong = unlock(&mut client, "a different passphrase entirely");
    assert!(!wrong.ok, "wrong passphrase unlocked");
    assert_eq!(wrong.code, "failed", "{wrong:?}");
    let opened = unlock(&mut client, PASSPHRASE);
    assert!(opened.ok, "{}: {}", opened.code, opened.message);
    assert_eq!(
        unlock(&mut client, PASSPHRASE).code,
        "usage",
        "a second unlock"
    );
    let stored = put(&mut client, &work, "dir/a.txt", &[9; 10_000]);
    assert!(stored.ok, "{}", stored.message);
    let (read, bytes) = get(&mut client, &work, "dir/a.txt");
    assert!(read.ok, "{}", read.message);
    assert_eq!(bytes, vec![9; 10_000]);
    let (missing, _) = get(&mut client, &work, "nope");
    assert!(!missing.ok);
    assert_eq!(missing.code, "failed", "{missing:?}");
    assert!(missing.message.contains("NotFound"), "{missing:?}");
    let verified = client.call(&Request::Verify, &[]).expect("answers");
    assert!(verified.ok, "{}", verified.message);
    let rotated = client.call(&Request::Rotate, &[]).expect("answers");
    assert!(rotated.ok, "{}", rotated.message);
    let (again, again_bytes) = get(&mut client, &work, "dir/a.txt");
    assert!(again.ok && again_bytes == vec![9; 10_000]);
    let status = client.call(&Request::Status, &[]).expect("answers");
    assert_eq!(
        status.fields["unlocked"],
        crypthix_api::json::Value::Bool(true)
    );
    assert_eq!(status.fields["epoch"], crypthix_api::json::Value::Int(2));
    // With the vault unlocked and used, the keys are the key holder's alone.
    assert_eq!(
        status.fields["mount_key_slots"],
        crypthix_api::json::Value::Int(0)
    );
    let locked_again = client.call(&Request::Lock, &[]).expect("answers");
    assert!(locked_again.ok);
    assert_eq!(put(&mut client, &work, "b", b"x").code, "locked");
}

#[test]
fn a_user_without_a_vault_folder_is_refused_at_accept() {
    if !common::can_run("a_user_without_a_vault_folder_is_refused_at_accept") {
        return;
    }
    let env = make_store("nouser", me() + 1);
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    // The refusal is sent at accept, before any request.
    let result = client.call(&Request::Status, &[]);
    // The refusal sent at accept reaches the caller as the answer to its first request.
    let answer = result.expect("the refusal");
    assert!(
        !answer.ok && answer.code == "refused",
        "served a user with no folder: {answer:?}"
    );
    let raw = std::os::unix::net::UnixStream::connect(&daemon.socket).expect("connects");
    raw.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let (body, _) = crypthix_api::fds::recv_frame(&raw, 4096, 0).expect("a refusal frame");
    let answer = crypthix_api::request::parse_answer(&body).expect("answer");
    assert_eq!((answer.ok, answer.code.as_str()), (false, "refused"));
}

#[test]
fn a_store_with_the_wrong_mode_is_a_startup_error() {
    use std::os::unix::fs::PermissionsExt;
    let env = make_store("mode", me());
    fs::set_permissions(&env.root, fs::Permissions::from_mode(0o755)).expect("chmod");
    let out = std::process::Command::new(common::BIN)
        .arg("--store-root")
        .arg(&env.root)
        .arg("--socket")
        .arg(&env.socket)
        .output()
        .expect("runs");
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("0700") && err.contains("WrongMode"), "{err}");
    assert!(
        !env.socket.exists(),
        "a socket was made for a refused store"
    );
}

#[test]
fn the_daemon_refuses_every_answer_and_change_from_a_caller_that_is_not_the_installed_command_line()
{
    // M-26, T-121: this test process stands in for the VS Code extension, an editor, or a script
    // of the user's own. The decider resolves the process the kernel reports and takes an answer
    // only from the installed `crypthix` on a terminal (`admin::is_approver`), so every answer,
    // review and policy change is refused with the one text, whatever it asks for.
    if !common::can_run(
        "the_daemon_refuses_every_answer_and_change_from_a_caller_that_is_not_the_installed_command_line",
    ) {
        return;
    }
    let env = make_store("editor", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    let opened = unlock(&mut client, PASSPHRASE);
    assert!(opened.ok, "{}: {}", opened.code, opened.message);
    let refused = [
        Request::Approve {
            id: 1,
            decision: Decision::Once,
            polkit: false,
        },
        Request::Approve {
            id: 1,
            decision: Decision::Deny,
            polkit: false,
        },
        Request::Approve {
            id: 1,
            decision: Decision::Always,
            polkit: true,
        },
        Request::Review { polkit: true },
        Request::AgentAdd {
            section: "[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\n".to_owned(),
            polkit: true,
        },
        Request::Revoke {
            rule: 0,
            policy: [0; 32],
        },
    ];
    for request in refused {
        let answer = client.call(&request, &[]).expect("answers");
        assert!(!answer.ok, "{request:?} was taken");
        assert_eq!(answer.code, "refused", "{request:?}: {}", answer.message);
        assert_eq!(
            answer.message,
            crypthixd::admin::NOT_AN_APPROVER,
            "{request:?}"
        );
    }
    // Nothing was written: no policy file appeared under the vault folder.
    let policy = fs::read_dir(&env.root)
        .expect("store")
        .flatten()
        .any(|entry| entry.path().join("config").join("policy.toml").exists());
    assert!(!policy, "a policy file was written");
}

#[test]
fn the_key_holder_takes_snapshots_on_its_own_and_on_request_and_restores_a_path() {
    use crypthix_api::json::Value;
    use crypthix_api::request::SnapshotAt;

    if !common::can_run(
        "the_key_holder_takes_snapshots_on_its_own_and_on_request_and_restores_a_path",
    ) {
        return;
    }
    let env = make_store("snapshots", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    let work = env.root.parent().expect("base").join("work");
    fs::create_dir_all(&work).expect("work");
    // Locked: nothing.
    assert_eq!(
        client
            .call(&Request::SnapshotList, &[])
            .expect("answers")
            .code,
        "locked"
    );
    assert!(unlock(&mut client, PASSPHRASE).ok);
    // The timer's first question is asked at once: the vault has a snapshot of its own making.
    let count = |client: &mut crypthix_api::client::Client| {
        let a = client.call(&Request::SnapshotList, &[]).expect("answers");
        assert!(a.ok, "{}", a.message);
        match a.fields["count"] {
            Value::Int(n) => u64::try_from(n).unwrap(),
            ref other => panic!("{other:?}"),
        }
    };
    let mut waited = 0;
    while count(&mut client) == 0 {
        waited += 1;
        assert!(waited < 100, "no hourly snapshot after ten seconds");
        std::thread::sleep(Duration::from_millis(100));
    }
    // A second question within the hour makes none, so the next count is from the request.
    assert!(put(&mut client, &work, "a.txt", b"one").ok);
    let made = client.call(&Request::SnapshotCreate, &[]).expect("answers");
    assert!(made.ok, "{}", made.message);
    let seq = match made.fields["snapshot"] {
        Value::Int(n) => u64::try_from(n).unwrap(),
        ref other => panic!("{other:?}"),
    };
    // A second one by hand within the minute is refused, and a whole-vault restore without
    // presence is refused too and changes nothing.
    let again = client.call(&Request::SnapshotCreate, &[]).expect("answers");
    assert!(!again.ok && again.code == "refused", "{again:?}");
    let all = client
        .call(
            &Request::SnapshotRestoreAll {
                at: SnapshotAt::Seq(seq),
                polkit: true,
            },
            &[],
        )
        .expect("answers");
    assert!(!all.ok && all.code == "refused", "{all:?}");
    assert!(put(&mut client, &work, "a.txt", b"two").ok);
    let restored = client
        .call(
            &Request::SnapshotRestore {
                path: "a.txt".into(),
                at: SnapshotAt::Seq(seq),
            },
            &[],
        )
        .expect("answers");
    assert!(restored.ok, "{}", restored.message);
    let (got, bytes) = get(&mut client, &work, "a.txt");
    assert!(got.ok);
    assert_eq!(bytes, b"one");
    // Refused: a snapshot that is not there. (An empty path never reaches the holder: the
    // front's parser refuses it, a unit test of the API.)
    let missing = client
        .call(
            &Request::SnapshotRestore {
                path: "a.txt".into(),
                at: SnapshotAt::Seq(9999),
            },
            &[],
        )
        .expect("answers");
    assert!(!missing.ok && missing.code == "failed", "{missing:?}");
    let listed = client.call(&Request::SnapshotList, &[]).expect("answers");
    let Value::Str(lines) = &listed.fields["lines"] else {
        panic!("lines")
    };
    assert!(lines.contains(&format!("snapshot {seq} ")), "{lines}");
}

#[test]
fn the_snapshot_lock_refuses_a_delete_without_presence_and_takes_a_tightening_at_once() {
    use crypthix_api::json::Value;
    use crypthix_api::request::Offer;

    if !common::can_run(
        "the_snapshot_lock_refuses_a_delete_without_presence_and_takes_a_tightening_at_once",
    ) {
        return;
    }
    let env = make_store("snaplock", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let int = |a: &crypthix_api::request::Answer, key: &str| match a.fields[key] {
        Value::Int(n) => u64::try_from(n).unwrap(),
        ref other => panic!("{other:?}"),
    };
    let pending = client
        .call(&Request::SnapshotPending, &[])
        .expect("answers");
    assert!(pending.ok, "{}", pending.message);
    assert_eq!(int(&pending, "count"), 0);
    // The default retention in force is shown, so a caller can tell a shortening.
    assert_eq!(
        (
            int(&pending, "hourly"),
            int(&pending, "daily"),
            int(&pending, "weekly")
        ),
        (48, 30, 12)
    );
    // A delete with polkit that nobody answers is refused and nothing is pending.
    let delete = client
        .call(
            &Request::SnapshotDelete {
                seq: 1,
                polkit: true,
            },
            &[],
        )
        .expect("answers");
    assert!(!delete.ok && delete.code == "refused", "{delete:?}");
    // A shortening with no presence is refused; a longer one is applied at once.
    let shorter = client
        .call(
            &Request::RetentionSet {
                hourly: 1,
                daily: 0,
                weekly: 0,
                presence: Offer::None,
            },
            &[],
        )
        .expect("answers");
    assert!(!shorter.ok && shorter.code == "refused", "{shorter:?}");
    let longer = client
        .call(
            &Request::RetentionSet {
                hourly: 72,
                daily: 30,
                weekly: 12,
                presence: Offer::None,
            },
            &[],
        )
        .expect("answers");
    assert!(longer.ok, "{longer:?}");
    let pending = client
        .call(&Request::SnapshotPending, &[])
        .expect("answers");
    assert_eq!(int(&pending, "hourly"), 72);
    retention_limits_are_refused(&mut client);
    // A cancel of a number that is not pending is refused; none is pending.
    let cancel = client
        .call(&Request::SnapshotCancel { id: 99 }, &[])
        .expect("answers");
    assert!(!cancel.ok, "{cancel:?}");
}

/// A second change that keeps more within the minute, and a window past the most, are refused.
fn retention_limits_are_refused(client: &mut crypthix_api::client::Client) {
    use crypthix_api::request::Offer;
    // A second change that keeps more, within the minute, is refused: each is a root and a log
    // entry that needs no presence.
    let again = client
        .call(
            &Request::RetentionSet {
                hourly: 73,
                daily: 30,
                weekly: 12,
                presence: Offer::None,
            },
            &[],
        )
        .expect("answers");
    assert!(!again.ok && again.code == "refused", "{again:?}");
    assert!(again.message.contains("one a minute"), "{}", again.message);
    // A window past the most a policy takes is a usage error, whatever the presence.
    let huge = client
        .call(
            &Request::RetentionSet {
                hourly: 1_000_000,
                daily: 30,
                weekly: 12,
                presence: Offer::None,
            },
            &[],
        )
        .expect("answers");
    assert!(!huge.ok && huge.code == "usage", "{huge:?}");
}

/// The number of the snapshot the timer takes at unlock, once it is listed.
fn first_snapshot(client: &mut crypthix_api::client::Client) -> u64 {
    use crypthix_api::json::Value;
    let mut waited = 0;
    loop {
        let listed = client.call(&Request::SnapshotList, &[]).expect("answers");
        assert!(listed.ok, "{}", listed.message);
        if matches!(listed.fields["count"], Value::Int(n) if n > 0) {
            let Value::Str(lines) = &listed.fields["lines"] else {
                panic!("lines");
            };
            return lines
                .strip_prefix("snapshot ")
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("a snapshot line: {lines}"));
        }
        waited += 1;
        assert!(waited < 100, "no hourly snapshot after ten seconds");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_delete_and_a_shortened_retention_wait_with_presence_and_a_cancel_removes_them() {
    use crypthix_api::json::Value;
    use crypthix_api::request::Offer;
    use rustix::fd::AsFd;

    if !common::can_run(
        "a_delete_and_a_shortened_retention_wait_with_presence_and_a_cancel_removes_them",
    ) {
        return;
    }
    let env = make_store("snaplockwait", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let int = |a: &crypthix_api::request::Answer, key: &str| match a.fields[key] {
        Value::Int(n) => u64::try_from(n).unwrap(),
        ref other => panic!("{other:?}"),
    };
    let text = |a: &crypthix_api::request::Answer, key: &str| match &a.fields[key] {
        Value::Str(s) => s.clone(),
        other => panic!("{other:?}"),
    };
    let snapshot = first_snapshot(&mut client);
    // A wrong passphrase is a refusal and nothing is pending.
    let wrong = common::credential("not the passphrase");
    let refused = client
        .call(
            &Request::SnapshotDelete {
                seq: snapshot,
                polkit: false,
            },
            &[wrong.as_fd()],
        )
        .expect("answers");
    assert!(!refused.ok && refused.code == "refused", "{refused:?}");
    // The right passphrase: the delete waits, it does not happen.
    let right = common::credential(PASSPHRASE);
    let delete = client
        .call(
            &Request::SnapshotDelete {
                seq: snapshot,
                polkit: false,
            },
            &[right.as_fd()],
        )
        .expect("answers");
    assert!(delete.ok, "{delete:?}");
    // A shortened retention waits too.
    let right = common::credential(PASSPHRASE);
    let shorter = client
        .call(
            &Request::RetentionSet {
                hourly: 24,
                daily: 7,
                weekly: 2,
                presence: Offer::Passphrase,
            },
            &[right.as_fd()],
        )
        .expect("answers");
    assert!(shorter.ok, "{shorter:?}");
    let pending = client
        .call(&Request::SnapshotPending, &[])
        .expect("answers");
    assert!(pending.ok, "{}", pending.message);
    assert_eq!(int(&pending, "count"), 2, "{}", text(&pending, "lines"));
    let lines = text(&pending, "lines");
    assert!(
        lines.contains(&format!("delete snapshot {snapshot}")),
        "{lines}"
    );
    assert!(lines.contains("keep 24 hours, 7 days, 2 weeks"), "{lines}");
    // The retention in force has not changed, and the snapshot is still listed.
    assert_eq!(int(&pending, "hourly"), 48);
    let listed = client.call(&Request::SnapshotList, &[]).expect("answers");
    assert!(
        text(&listed, "lines").contains(&format!("snapshot {snapshot} ")),
        "{}",
        text(&listed, "lines")
    );
    // The number of the delete is the first pending number: cancel it, with no presence.
    let cancel = client
        .call(&Request::SnapshotCancel { id: 1 }, &[])
        .expect("answers");
    assert!(cancel.ok, "{cancel:?}");
    assert_eq!(int(&cancel, "cancelled"), 1);
    let pending = client
        .call(&Request::SnapshotPending, &[])
        .expect("answers");
    assert_eq!(int(&pending, "count"), 1);
    assert!(!text(&pending, "lines").contains("delete snapshot"));
    // The same number again is refused.
    let again = client
        .call(&Request::SnapshotCancel { id: 1 }, &[])
        .expect("answers");
    assert!(!again.ok, "{again:?}");
    let work = env.root.parent().expect("base").join("work");
    fs::create_dir_all(&work).expect("work");
    unpin_waits_and_takes_only_a_pin(&mut client, &work, snapshot);
}

/// A whole-vault restore keeps the current tree as a pinned snapshot; removing that pin is a
/// protected request that waits, and a snapshot that is no pin is refused.
fn unpin_waits_and_takes_only_a_pin(
    client: &mut crypthix_api::client::Client,
    work: &Path,
    snapshot: u64,
) {
    use crypthix_api::json::Value;
    use rustix::fd::AsFd;

    let text = |a: &crypthix_api::request::Answer, key: &str| match &a.fields[key] {
        Value::Str(s) => s.clone(),
        other => panic!("{other:?}"),
    };
    // A file the first snapshot lacks, so that the restore has something to remove.
    assert!(put(client, work, "b.txt", b"after").ok);
    let right = common::credential(PASSPHRASE);
    let all = client
        .call(
            &Request::SnapshotRestoreAll {
                at: crypthix_api::request::SnapshotAt::Seq(snapshot),
                polkit: false,
            },
            &[right.as_fd()],
        )
        .expect("answers");
    assert!(all.ok, "{all:?}");
    let listed = client.call(&Request::SnapshotList, &[]).expect("answers");
    let lines = text(&listed, "lines");
    let pin: u64 = lines
        .lines()
        .find(|line| line.ends_with("pinned"))
        .and_then(|line| line.strip_prefix("snapshot "))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("a pinned snapshot: {lines}"));
    // The first snapshot is the timer's, not a pin: refused, nothing pending for it.
    let right = common::credential(PASSPHRASE);
    let not_a_pin = client
        .call(
            &Request::SnapshotUnpin {
                seq: snapshot,
                polkit: false,
            },
            &[right.as_fd()],
        )
        .expect("answers");
    assert!(!not_a_pin.ok, "{not_a_pin:?}");
    // With a wrong passphrase the pin stays; with the right one, the removal waits.
    let wrong = common::credential("not the passphrase");
    let wrong = client
        .call(
            &Request::SnapshotUnpin {
                seq: pin,
                polkit: false,
            },
            &[wrong.as_fd()],
        )
        .expect("answers");
    assert!(!wrong.ok && wrong.code == "refused", "{wrong:?}");
    let right = common::credential(PASSPHRASE);
    let asked = client
        .call(
            &Request::SnapshotUnpin {
                seq: pin,
                polkit: false,
            },
            &[right.as_fd()],
        )
        .expect("answers");
    assert!(asked.ok, "{asked:?}");
    let pending = client
        .call(&Request::SnapshotPending, &[])
        .expect("answers");
    let lines = text(&pending, "lines");
    assert!(lines.contains(&format!("unpin snapshot {pin}")), "{lines}");
    let listed = client.call(&Request::SnapshotList, &[]).expect("answers");
    assert!(
        text(&listed, "lines").contains(&format!("snapshot {pin} ")),
        "the pin is still listed while its removal waits"
    );
}

/// Learning mode starts at the first unlock and an exception is a protected change that waits for
/// presence, is logged with its approval and survives a lock and an unlock (A16, W7, M-30).
#[test]
fn learning_starts_at_unlock_and_an_exception_needs_presence_and_survives_a_relock() {
    use crypthix_api::json::Value;
    use rustix::fd::AsFd;

    if !common::can_run(
        "learning_starts_at_unlock_and_an_exception_needs_presence_and_survives_a_relock",
    ) {
        return;
    }
    let env = make_store("learning", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let int = |a: &crypthix_api::request::Answer, key: &str| match a.fields[key] {
        Value::Int(n) => u64::try_from(n).unwrap(),
        ref other => panic!("{other:?}"),
    };
    // The owner thread answers the unlock first and then tells the decider, so ask until told.
    let mut first = client.call(&Request::GuardLearning, &[]).expect("answers");
    for _ in 0..200 {
        if int(&first, "started") > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
        first = client.call(&Request::GuardLearning, &[]).expect("answers");
    }
    assert!(first.ok, "{}", first.message);
    let started = int(&first, "started");
    assert!(started > 1_700_000_000, "a start from the clock: {started}");
    assert_eq!(int(&first, "learning"), 1);
    assert_eq!(int(&first, "ends"), started + 7 * 86_400);
    assert_eq!(int(&first, "exceptions"), 0);
    // No presence: polkit that nobody answers, and a wrong passphrase, are refused.
    let program = [0x5a_u8; 32];
    let polkit = client
        .call(
            &Request::GuardExcept {
                program,
                polkit: true,
            },
            &[],
        )
        .expect("answers");
    assert!(!polkit.ok && polkit.code == "refused", "{polkit:?}");
    let wrong = common::credential("not the passphrase");
    let refused = client
        .call(
            &Request::GuardExcept {
                program,
                polkit: false,
            },
            &[wrong.as_fd()],
        )
        .expect("answers");
    assert!(!refused.ok && refused.code == "refused", "{refused:?}");
    assert_eq!(
        int(
            &client.call(&Request::GuardLearning, &[]).expect("a"),
            "exceptions"
        ),
        0
    );
    // The right passphrase: the exception is held and is in the log with its approval.
    let right = common::credential(PASSPHRASE);
    let done = client
        .call(
            &Request::GuardExcept {
                program,
                polkit: false,
            },
            &[right.as_fd()],
        )
        .expect("answers");
    assert!(done.ok, "{done:?}");
    let now = client.call(&Request::GuardLearning, &[]).expect("answers");
    assert_eq!(int(&now, "exceptions"), 1);
    assert_eq!(int(&now, "started"), started, "the start does not move");
    let log = client.call(&Request::Log, &[]).expect("answers");
    let Value::Str(lines) = &log.fields["lines"] else {
        panic!("{log:?}");
    };
    assert!(lines.contains("guard-exception"), "{lines}");
    assert!(lines.contains("learning mode from"), "{lines}");
    // Lock and unlock again: the log gives the same start and the exception back.
    assert!(client.call(&Request::Lock, &[]).expect("answers").ok);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let mut again = client.call(&Request::GuardLearning, &[]).expect("answers");
    for _ in 0..200 {
        if int(&again, "started") > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
        again = client.call(&Request::GuardLearning, &[]).expect("answers");
    }
    assert_eq!(int(&again, "started"), started);
    assert_eq!(int(&again, "exceptions"), 1);
}

/// The playbook's user-facing requests through the real daemon: the status shows no frozen scope
/// at the start, and an unfreeze and a `guard.toml` change are refused from a sender that is not
/// the installed command line on a terminal, with a wrong or a right passphrase (A8, W29). The
/// accepting paths run against the real decider, presence gate and log in `prompts_flow.rs`.
#[test]
fn guard_status_unfreeze_and_config_through_the_daemon_are_refused_from_a_test_sender() {
    use crypthix_api::json::Value;
    use rustix::fd::AsFd;

    if !common::can_run(
        "guard_status_unfreeze_and_config_through_the_daemon_are_refused_from_a_test_sender",
    ) {
        return;
    }
    let env = make_store("playbook", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let status = client.call(&Request::GuardStatus, &[]).expect("answers");
    assert!(status.ok, "{status:?}");
    if let Some(Value::Str(scopes)) = status.fields.get("scopes") {
        assert!(!scopes.contains("freeze"), "nothing is frozen: {scopes}");
    }
    let wrong = || common::credential("not the passphrase");
    let right = || common::credential(PASSPHRASE);
    let unfreeze = Request::GuardUnfreeze {
        scope: None,
        polkit: false,
    };
    let refused = client.call(&unfreeze, &[wrong().as_fd()]).expect("answers");
    assert!(!refused.ok && refused.code == "refused", "{refused:?}");
    let config = |text: &str| Request::GuardConfig {
        text: text.to_owned(),
        polkit: false,
    };
    let refused = client
        .call(
            &config("[playbook]\nfreeze_score = 260\n"),
            &[wrong().as_fd()],
        )
        .expect("answers");
    assert!(!refused.ok && refused.code == "refused", "{refused:?}");
    let bad = client
        .call(
            &config("[playbook]\nfreeze_score = 0\n"),
            &[right().as_fd()],
        )
        .expect("answers");
    assert!(!bad.ok, "a text that does not read is refused: {bad:?}");
    // The right passphrase from a test is still not the installed command line on a terminal:
    // the sender check comes first, so nothing is logged and nothing is lifted.
    let done = client
        .call(
            &config("[playbook]\nfreeze_score = 260\n"),
            &[right().as_fd()],
        )
        .expect("answers");
    assert!(!done.ok && done.code == "refused", "{done:?}");
    let log = client.call(&Request::Log, &[]).expect("answers");
    let Value::Str(lines) = &log.fields["lines"] else {
        panic!("{log:?}");
    };
    assert!(!lines.contains("guard-settings"), "{lines}");
    assert!(client.call(&Request::Lock, &[]).expect("answers").ok);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let status = client.call(&Request::GuardStatus, &[]).expect("answers");
    assert!(status.ok, "{status:?}");
}

/// A rollback through the real daemon (U3): locked it answers nothing, a dry run names no
/// anomaly when the log holds none, the real one needs presence before anything else and writes
/// nothing for a program the log has never flagged. The rollback itself, with clean edits kept
/// and the same-commit log entry, runs on a real vault in `crypthix-vault/tests/rollback.rs`.
#[test]
fn a_rollback_through_the_daemon_needs_the_log_to_name_an_anomaly_and_presence_for_the_real_one() {
    use crypthix_api::json::Value;
    use rustix::fd::AsFd;

    if !common::can_run(
        "a_rollback_through_the_daemon_needs_the_log_to_name_an_anomaly_and_presence_for_the_real_one",
    ) {
        return;
    }
    let env = make_store("rollback", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    let dry = Request::Rollback {
        offender: None,
        scope: RollbackScope::Affected,
        mode: RollbackMode::DryRun,
        snapshot: None,
    };
    assert_eq!(client.call(&dry, &[]).expect("answers").code, "locked");
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let none = client.call(&dry, &[]).expect("answers");
    assert!(!none.ok && none.code == "usage", "{none:?}");
    assert!(none.message.contains("no anomaly"), "{}", none.message);
    // The real one: a wrong passphrase is refused before the vault is looked at.
    let real = Request::Rollback {
        offender: Some([7; 32]),
        scope: RollbackScope::Vault,
        mode: RollbackMode::Passphrase,
        snapshot: Some(1),
    };
    // A real one that names no snapshot is refused before presence is asked for.
    let unnamed = Request::Rollback {
        offender: Some([7; 32]),
        scope: RollbackScope::Vault,
        mode: RollbackMode::Passphrase,
        snapshot: None,
    };
    let right = common::credential(PASSPHRASE);
    let refused = client.call(&unnamed, &[right.as_fd()]).expect("answers");
    assert!(!refused.ok && refused.code == "usage", "{refused:?}");
    assert!(refused.message.contains("dry run"), "{}", refused.message);
    let wrong = common::credential("not the passphrase");
    let refused = client.call(&real, &[wrong.as_fd()]).expect("answers");
    assert!(!refused.ok && refused.code == "refused", "{refused:?}");
    // With presence, a program the log never flagged has no clean point: nothing is written.
    let right = common::credential(PASSPHRASE);
    let unknown = client.call(&real, &[right.as_fd()]).expect("answers");
    assert!(!unknown.ok && unknown.code == "failed", "{unknown:?}");
    assert!(unknown.message.contains("anomaly"), "{}", unknown.message);
    let log = client.call(&Request::Log, &[]).expect("answers");
    let Value::Str(lines) = &log.fields["lines"] else {
        panic!("{log:?}");
    };
    assert!(!lines.contains("Rollback"), "{lines}");
}

/// The incident requests through the real daemon (A15): locked it answers nothing, a vault with
/// no incident lists none, and an incident number the log does not show (a made-up one, the
/// first entry of the log, a huge one) is refused for a view and for a close, and a close is
/// refused before any presence is asked: with the right passphrase and with a wrong one the
/// answer is the same and nothing is written.
#[test]
fn a_made_up_incident_is_refused_without_a_prompt_and_nothing_is_written() {
    use crypthix_api::json::Value;
    use rustix::fd::AsFd;

    if !common::can_run("a_made_up_incident_is_refused_without_a_prompt_and_nothing_is_written") {
        return;
    }
    let env = make_store("incident", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert_eq!(
        client
            .call(&Request::IncidentList, &[])
            .expect("answers")
            .code,
        "locked"
    );
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let list = client.call(&Request::IncidentList, &[]).expect("answers");
    assert!(list.ok, "{list:?}");
    assert_eq!(list.fields["count"], Value::Int(0));
    for incident in [1, 7, 4_000_000] {
        let shown = client
            .call(&Request::IncidentShow { incident }, &[])
            .expect("answers");
        assert!(!shown.ok, "{shown:?}");
        let close = Request::IncidentClose {
            incident,
            polkit: false,
        };
        for secret in [PASSPHRASE, "not the passphrase"] {
            let given = common::credential(secret);
            let refused = client.call(&close, &[given.as_fd()]).expect("answers");
            assert!(!refused.ok, "{refused:?}");
            assert_ne!(
                refused.code, "refused",
                "the log is asked first, so presence is never asked for a made-up incident: {refused:?}"
            );
        }
    }
    let log = client.call(&Request::Log, &[]).expect("answers");
    let Value::Str(lines) = &log.fields["lines"] else {
        panic!("{log:?}");
    };
    assert!(!lines.contains("Incident"), "{lines}");
}

/// With enough real files the daemon places canaries and tells the decider's guard where they
/// are, and a put and a get of real files through the API score nothing (A6, A7). That a touch of
/// a canary alerts is shown at the decider's side (the admin tests): the paths of the canaries
/// are known to the vault alone, so no client of the API can name one.
#[test]
fn a_put_and_a_get_through_the_api_work_with_the_guard_watching() {
    use crypthix_api::json::Value;

    if !common::can_run("a_put_and_a_get_through_the_api_work_with_the_guard_watching") {
        return;
    }
    let env = make_store("apitouch", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let work = env.root.parent().expect("base").join("apitouch-work");
    fs::create_dir_all(&work).expect("work");
    assert!(put(&mut client, &work, "docs/a.txt", b"one").ok);
    let (answer, bytes) = get(&mut client, &work, "docs/a.txt");
    assert!(answer.ok && bytes == b"one");
    let int = |a: &crypthix_api::request::Answer, key: &str| match a.fields[key] {
        Value::Int(n) => u64::try_from(n).unwrap(),
        ref other => panic!("{other:?}"),
    };
    let none = client.call(&Request::GuardStatus, &[]).expect("answers");
    assert_eq!(int(&none, "canaries"), 0, "too few real files to imitate");
    // Enough real files: the owner thread places the canaries soon after the puts and tells the
    // decider, which counts them.
    for n in 0..10 {
        let name = format!("docs/file-{n}.txt");
        assert!(put(&mut client, &work, &name, format!("content {n}").as_bytes()).ok);
    }
    let mut status = client.call(&Request::GuardStatus, &[]).expect("answers");
    for _ in 0..400 {
        if int(&status, "canaries") > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
        status = client.call(&Request::GuardStatus, &[]).expect("answers");
    }
    assert!(
        int(&status, "canaries") > 0,
        "the canaries were placed and told"
    );
    let (answer, bytes) = get(&mut client, &work, "docs/file-3.txt");
    assert!(answer.ok && bytes == b"content 3");
    let status = client.call(&Request::GuardStatus, &[]).expect("answers");
    assert_eq!(status.fields["programs"], Value::Int(0));
    assert_eq!(status.fields["alerts"], Value::Int(0));
}

#[test]
fn a_scope_is_not_registered_for_a_caller_that_is_not_the_installed_command_line() {
    if !common::can_run(
        "a_scope_is_not_registered_for_a_caller_that_is_not_the_installed_command_line",
    ) {
        return;
    }
    let env = make_store("scope-refused", me());
    let daemon = spawn(&env);
    let mut client = connect(&daemon);
    // This test program is not `crypthix` at a place only root can change, so the decider
    // refuses, whatever the path and inode say.
    for (cgroup, id) in [
        ("/user.slice/crypthix-agent-codex-1.scope", 1),
        ("/", 1),
        ("/a/../crypthix-agent-codex-1.scope", 1),
    ] {
        let answer = client
            .call(
                &Request::AgentScope {
                    cgroup: cgroup.to_owned(),
                    id,
                },
                &[],
            )
            .expect("answers");
        assert!(!answer.ok, "{cgroup}");
        assert!(
            answer.message.contains("installed crypthix command line"),
            "{}",
            answer.message
        );
    }
}

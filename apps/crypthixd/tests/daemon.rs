//! The daemon as a process: start, socket, callers, a killed key holder, a killed daemon.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::time::Duration;

use common::{PASSPHRASE, connect, get, make_store, me, put, spawn, unlock};
use crypthix_api::request::Request;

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
    assert_eq!(
        answer.fields["front_key_slots"],
        crypthix_api::json::Value::Int(0)
    );
    assert_eq!(
        answer.fields["front_pool"],
        crypthix_api::json::Value::Bool(false)
    );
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

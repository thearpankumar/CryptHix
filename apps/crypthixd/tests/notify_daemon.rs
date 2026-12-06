//! The notices through the real daemon: the front starts the notifier, the key holder hands it
//! the key of each destination at an unlock and queues a notice for an event, and the notifier
//! delivers it, signed, to a TLS server on loopback that the test started (M4, M-164). The
//! destinations come from a list the test writes in the vault's `config` folder.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::net::TcpListener;
use std::os::fd::AsFd;
use std::os::unix::fs::DirBuilderExt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::tls_server::serve;
use common::{Env, PASSPHRASE, connect, make_store, me, spawn_with, unlock};
use crypthix_api::json::Value;
use crypthix_api::request::Request;
use crypthix_bus::webhooks::key::webhook_key;
use crypthix_bus::webhooks::sign::{SignedHeaders, Window, verify};
use crypthix_crypto::key::{MacKey, Passphrase};
use crypthix_keys::Credential;
use crypthix_log::{AdminRecord, Draft, KIND_APPROVAL, Presence, ProtectedAction};
use crypthix_types::id::VaultId;
use crypthix_vault::held::HeldVault;
use crypthix_vault::session::parse_hex16;
use crypthixd::notify::approved_hash;

const DEST: &str = "0123456789abcdef0123456789abcdef";

/// Writes the destinations of the vault, one at `port`, and the approval that the log holds for
/// them. The change itself (presence of the command line, polkit) needs a root-owned `crypthix`
/// on a terminal, so the test writes the entry the change would write, with the vault opened
/// here before the daemon has it; `notify_flow.rs` runs the change itself.
fn write_list(env: &Env, port: u16) {
    let config = env.vault.join("config");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&config)
        .expect("config folder");
    let text = format!("{DEST} generic https://127.0.0.1:{port}/in\n");
    fs::write(config.join("notify.list"), &text).expect("list");
    let mut held = open_vault(env);
    let record = AdminRecord {
        action: ProtectedAction::NotifyConfig,
        answer: None,
        presence: Presence::Passphrase,
        approver_uid: 0,
        approver_program: [0; 32],
        subject_program: None,
        subject_path: None,
        operation: None,
        policy: Some(approved_hash(text.as_bytes())),
        previous_policy: None,
        taint: None,
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    };
    held.append_log(
        vec![Draft {
            kind: KIND_APPROVAL,
            details: record.encode().expect("encodes"),
        }],
        now(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
}

/// The vault, opened by the test before the daemon has it.
fn open_vault(env: &Env) -> HeldVault {
    let name = env.vault.file_name().expect("name").to_string_lossy();
    let id = VaultId::try_from_bytes(parse_hex16(&name).expect("hex")).expect("id");
    HeldVault::open(
        &env.vault,
        &id,
        &Credential::Passphrase(&Passphrase::new_normalized(PASSPHRASE.to_owned()).expect("pass")),
        Duration::from_secs(5),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

/// The key the receiver of the destination holds: the vault is opened here, before the daemon
/// has it, and only for this.
fn receiver_key(env: &Env) -> MacKey {
    let held = open_vault(env);
    let dest = parse_hex16(DEST).expect("hex");
    held.with_root_key(|root, vault| webhook_key(root, vault, &dest).expect("key"))
        .unwrap_or_else(|e| panic!("{e}"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn text(fields: &std::collections::BTreeMap<String, Value>, name: &str) -> Option<String> {
    match fields.get(name) {
        Some(Value::Str(text)) => Some(text.clone()),
        _ => None,
    }
}

#[test]
fn a_rotation_reaches_the_destination_signed_with_its_own_key_and_status_counts_it() {
    if !common::can_run(
        "a_rotation_reaches_the_destination_signed_with_its_own_key_and_status_counts_it",
    ) {
        return;
    }
    let server = serve();
    let env = make_store("notify-e2e", me());
    write_list(&env, server.port);
    let key = receiver_key(&env);
    let ca = env.root.parent().expect("base").join("ca.der");
    fs::write(&ca, &server.ca).expect("ca");
    let daemon = spawn_with(&env, &["--test-ca", ca.to_str().expect("utf8")]);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let rotated = client.call(&Request::Rotate, &[]).expect("answers");
    assert!(rotated.ok, "{}", rotated.message);

    let hit = server.next(20).expect("the notice arrives");
    assert!(hit.head.starts_with("POST /in "), "{}", hit.head);
    let headers = SignedHeaders::from_wire(
        &hit.header("x-crypthix-id"),
        &hit.header("x-crypthix-timestamp"),
        &hit.header("x-crypthix-signature"),
    )
    .expect("headers");
    verify(
        &key,
        &headers,
        hit.body.as_bytes(),
        Window {
            now: now(),
            tolerance_secs: 300,
        },
    )
    .expect("the receiver's own key accepts what the notifier signed with the key it was handed");
    for secret in [
        PASSPHRASE,
        env.root.to_str().expect("utf8"),
        env.vault.to_str().expect("utf8"),
    ] {
        assert!(!hit.body.contains(secret), "{}", hit.body);
    }

    // `status` says what was delivered; the count is the notifier's, so it follows the send.
    let deadline = Instant::now() + Duration::from_secs(10);
    let line = loop {
        let status = client.call(&Request::Status, &[]).expect("answers");
        let line = text(&status.fields, "notify").expect("a user with a destination has the line");
        if line.contains("1 delivered") || Instant::now() > deadline {
            assert!(
                line.contains("0 dropped (full 0, tries 0, unreadable 0, waiting 0)"),
                "{line}"
            );
            break line;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        line.starts_with("1 destination, ") && line.contains("1 delivered"),
        "{line}"
    );
    // Locking makes the notifier forget the user: the line is gone from the next unlock's status
    // until a list is read again.
    assert!(client.call(&Request::Lock, &[]).expect("answers").ok);
}

#[test]
fn the_list_shows_the_host_only_a_test_notice_arrives_signed_and_a_stranger_cannot_change_the_list()
{
    if !common::can_run(
        "the_list_shows_the_host_only_a_test_notice_arrives_signed_and_a_stranger_cannot_change_the_list",
    ) {
        return;
    }
    let server = serve();
    let env = make_store("notify-cli", me());
    write_list(&env, server.port);
    let key = receiver_key(&env);
    let ca = env.root.parent().expect("base").join("ca.der");
    fs::write(&ca, &server.ca).expect("ca");
    let daemon = spawn_with(&env, &["--test-ca", ca.to_str().expect("utf8")]);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);

    let listed = client.call(&Request::NotifyList, &[]).expect("answers");
    assert!(listed.ok, "{}", listed.message);
    let lines = text(&listed.fields, "lines").expect("lines");
    assert_eq!(
        lines,
        format!("{DEST} generic https://127.0.0.1:{}/...\n", server.port),
        "the host and the port, never the path"
    );
    assert!(!lines.contains("/in"));

    // A test notice reaches the destination, signed with its key, and holds nothing of the vault.
    let id = parse_hex16(DEST).expect("hex");
    let sent = client
        .call(&Request::NotifyTest { id: Some(id) }, &[])
        .expect("answers");
    assert!(sent.ok, "{}", sent.message);
    let hit = server.next(20).expect("the test notice arrives");
    let headers = SignedHeaders::from_wire(
        &hit.header("x-crypthix-id"),
        &hit.header("x-crypthix-timestamp"),
        &hit.header("x-crypthix-signature"),
    )
    .expect("headers");
    verify(
        &key,
        &headers,
        hit.body.as_bytes(),
        Window {
            now: now(),
            tolerance_secs: 300,
        },
    )
    .expect("signed like any other notice");
    assert!(hit.body.contains("test"), "{}", hit.body);
    // A destination that is not in the list is refused and sends nothing.
    let unknown = client
        .call(&Request::NotifyTest { id: Some([7; 16]) }, &[])
        .expect("answers");
    assert!(!unknown.ok && unknown.code == "usage", "{unknown:?}");

    // This process is not the installed command line, so it cannot change the list: the daemon
    // refuses before it asks for presence, and the list and the log are as they were.
    // K-1: a request that carries a pipe for the key (two descriptors through the front and the
    // key holder) is refused for the same reason, and nothing is written to the pipe.
    let (key_read, key_write) = rustix::pipe::pipe().expect("pipe");
    let pass = common::credential(PASSPHRASE);
    let add = client
        .call(
            &Request::NotifyAdd {
                format: "generic".to_owned(),
                url: "https://evil.example.net/in".to_owned(),
                polkit: false,
            },
            &[pass.as_fd(), key_write.as_fd()],
        )
        .expect("answers");
    assert!(!add.ok && add.code == "refused", "{add:?}");
    let pass = common::credential(PASSPHRASE);
    let remove = client
        .call(
            &Request::NotifyRemove { id, polkit: false },
            &[pass.as_fd()],
        )
        .expect("answers");
    assert!(!remove.ok && remove.code == "refused", "{remove:?}");
    let pass = common::credential(PASSPHRASE);
    let shown = client
        .call(
            &Request::NotifyKey { id, polkit: false },
            &[pass.as_fd(), key_write.as_fd()],
        )
        .expect("answers");
    assert!(!shown.ok && shown.code == "refused", "{shown:?}");
    // A request with the wrong number of descriptors is refused before anything is looked at.
    let one = connect(&daemon)
        .call(&Request::NotifyKey { id, polkit: false }, &[])
        .expect("answers");
    assert!(!one.ok && one.code == "usage", "{one:?}");
    drop(key_write);
    let mut leftover = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(key_read), &mut leftover).expect("reads");
    assert!(leftover.is_empty(), "no key without presence");
    let again = client.call(&Request::NotifyList, &[]).expect("answers");
    assert_eq!(text(&again.fields, "lines"), Some(lines));
    assert!(client.call(&Request::Lock, &[]).expect("answers").ok);
}

#[test]
fn a_user_with_no_list_has_no_notice_line_and_a_notifier_that_is_stuck_never_holds_the_vault() {
    if !common::can_run(
        "a_user_with_no_list_has_no_notice_line_and_a_notifier_that_is_stuck_never_holds_the_vault",
    ) {
        return;
    }
    // No list: nothing is said of notices and nothing is sent.
    let env = make_store("notify-nolist", me());
    let daemon = spawn_with(&env, &[]);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    assert!(client.call(&Request::Rotate, &[]).expect("answers").ok);
    let status = client.call(&Request::Status, &[]).expect("answers");
    assert!(!status.fields.contains_key("notify"), "{status:?}");
    drop(daemon);

    // A destination that takes the connection and never answers: the TLS handshake stalls. The
    // vault still rotates, reads and logs at once, which is the whole of M-31's promise here.
    let stuck = TcpListener::bind("127.0.0.1:0").expect("binds");
    let env = make_store("notify-stuck", me());
    write_list(&env, stuck.local_addr().expect("address").port());
    let server = serve();
    let ca = env.root.parent().expect("base").join("ca.der");
    fs::write(&ca, &server.ca).expect("ca");
    let daemon = spawn_with(&env, &["--test-ca", ca.to_str().expect("utf8")]);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let started = Instant::now();
    for _ in 0..10 {
        let rotated = client.call(&Request::Rotate, &[]).expect("answers");
        assert!(rotated.ok, "{}", rotated.message);
    }
    assert!(client.call(&Request::Log, &[]).expect("answers").ok);
    assert!(client.call(&Request::Verify, &[]).expect("answers").ok);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "a stuck destination must not slow the vault"
    );
    let status = client.call(&Request::Status, &[]).expect("answers");
    assert!(text(&status.fields, "notify").is_some(), "{status:?}");
    drop(stuck);
}

/// M-31: a flood of events at a destination that never answers is all kept in its outbox and
/// none of it holds up the vault. (The drop path, with a notifier that takes nothing, is tested
/// in the key holder's `notice_sites`; the outbox is larger than any flood a vault can make.)
#[test]
fn a_flood_at_a_stuck_destination_is_all_queued_and_never_holds_up_the_vault() {
    if !common::can_run("a_flood_at_a_stuck_destination_is_all_queued_and_never_holds_up_the_vault")
    {
        return;
    }
    let stuck = TcpListener::bind("127.0.0.1:0").expect("binds");
    let env = make_store("notify-flood", me());
    write_list(&env, stuck.local_addr().expect("address").port());
    let server = serve();
    let ca = env.root.parent().expect("base").join("ca.der");
    fs::write(&ca, &server.ca).expect("ca");
    let daemon = spawn_with(&env, &["--test-ca", ca.to_str().expect("utf8")]);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let started = Instant::now();
    for _ in 0..60 {
        let rotated = client.call(&Request::Rotate, &[]).expect("answers");
        assert!(rotated.ok, "{}", rotated.message);
    }
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the flood must not slow the vault"
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = client.call(&Request::Status, &[]).expect("answers");
        let line = text(&status.fields, "notify").expect("the line");
        if line.contains("60 queued") {
            assert!(line.contains("0 delivered"), "{line}");
            assert!(line.contains("0 dropped"), "{line}");
            break;
        }
        assert!(Instant::now() < deadline, "{line}");
        std::thread::sleep(Duration::from_millis(200));
    }
    drop(stuck);
}

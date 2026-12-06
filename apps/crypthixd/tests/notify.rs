//! The notifier's state machine, driven by messages and an injected clock, against a TLS server
//! on loopback (M-164). No process, no sleep.
#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use crypthix_bus::queue_key;
use crypthix_bus::webhooks::body::Format;
use crypthix_bus::webhooks::config::DestinationSpec;
use crypthix_bus::webhooks::key::webhook_key;
use crypthix_bus::webhooks::notice::{NoticeKind, RawEvent, redact};
use crypthix_bus::webhooks::sign::{SignedHeaders, Window, verify};
use crypthix_bus::webhooks::target::AddrPolicy;
use crypthix_bus::webhooks::transport::{Limits, Timeouts, TlsTrust};
use crypthix_bus::webhooks::wire::{FromNotifier, Handout, ToNotifier};
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_types::id::{DeviceId, VaultId};
use crypthixd::notifier::{Notifier, Settings};

mod common;
use common::tls_server::{Server, serve};

const NOW: u64 = 1_700_000_000;

fn vault() -> VaultId {
    VaultId::try_from_bytes([7; 16]).expect("id")
}

fn root() -> &'static KdfKey {
    static ROOT: OnceLock<KdfKey> = OnceLock::new();
    ROOT.get_or_init(|| KdfKey::random().expect("key"))
}

fn signing(tag: u8) -> MacKey {
    webhook_key(root(), &vault(), &[tag; 16]).expect("derives")
}

fn handout(tag: u8, server: &Server, url_tail: &str) -> Handout {
    let queue = queue_key(
        root(),
        &vault(),
        &DeviceId::try_from_bytes([tag; 16]).expect("id"),
    )
    .expect("derives");
    Handout {
        spec: DestinationSpec {
            id: [tag; 16],
            format: Format::Generic,
            url: format!("https://127.0.0.1:{}{url_tail}", server.port),
        },
        signing: signing(tag),
        queue,
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("notify-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("folder");
    dir
}

fn notifier(name: &str, server: &Server, policy: AddrPolicy) -> Notifier {
    Notifier::new(Settings {
        dir: scratch(name),
        trust: TlsTrust::with_roots(std::slice::from_ref(&server.ca)).expect("roots"),
        limits: Limits {
            policy,
            timeouts: Timeouts {
                connect: Duration::from_secs(2),
                io: Duration::from_secs(2),
                total: Duration::from_secs(10),
            },
        },
        policy,
    })
}

fn destinations(uid: u32, list: Vec<Handout>) -> ToNotifier {
    ToNotifier::Destinations {
        uid,
        vault: *vault().as_bytes(),
        list,
    }
}

fn notice(uid: u32) -> ToNotifier {
    let mut raw = RawEvent::new(NoticeKind::FreezeVault, NOW);
    raw.count = 3;
    raw.path = Some("/home/alice/vault/.env".to_owned());
    ToNotifier::Notice {
        uid,
        only: None,
        notice: redact(&raw),
    }
}

fn done(took: u8) -> FromNotifier {
    FromNotifier::Done { took }
}

#[test]
fn a_notice_reaches_the_destination_signed_with_the_key_it_was_handed() {
    let server = serve();
    let notifier = notifier("signed", &server, AddrPolicy::WithLoopback);
    assert_eq!(
        notifier.handle(destinations(1000, vec![handout(1, &server, "/in")])),
        done(1)
    );
    assert_eq!(notifier.handle(notice(1000)), done(1));
    let report = notifier.tick(NOW + 5);
    assert_eq!(
        (report.delivered, report.retried, report.dropped),
        (1, 0, 0)
    );
    let hit = server.next(5).expect("a request");
    assert!(hit.head.starts_with("POST /in "), "{}", hit.head);
    let headers = SignedHeaders::from_wire(
        &hit.header("x-crypthix-id"),
        &hit.header("x-crypthix-timestamp"),
        &hit.header("x-crypthix-signature"),
    )
    .expect("headers");
    verify(
        &signing(1),
        &headers,
        hit.body.as_bytes(),
        Window {
            now: NOW + 5,
            tolerance_secs: 300,
        },
    )
    .expect("the receiver, which has the destination's key, accepts it");
    assert!(
        verify(
            &signing(2),
            &headers,
            hit.body.as_bytes(),
            Window {
                now: NOW + 5,
                tolerance_secs: 300
            }
        )
        .is_err(),
        "another destination's key does not"
    );
    assert!(
        !hit.body.contains("alice") && !hit.body.contains(".env"),
        "{}",
        hit.body
    );
}

#[test]
fn a_notice_goes_to_its_users_destinations_and_to_no_one_elses() {
    let (mine, other) = (serve(), serve());
    let notifier = notifier("users", &mine, AddrPolicy::WithLoopback);
    assert_eq!(
        notifier.handle(destinations(1000, vec![handout(1, &mine, "/")])),
        done(1)
    );
    assert_eq!(
        notifier.handle(destinations(2000, vec![handout(2, &other, "/")])),
        done(1)
    );
    assert_eq!(notifier.handle(notice(1000)), done(1));
    assert_eq!(
        notifier.handle(notice(3000)),
        done(0),
        "a user with no destination"
    );
    let _ = notifier.tick(NOW + 5);
    assert!(mine.next(5).is_some());
    assert!(
        other.next(1).is_none(),
        "another user's destination got a notice that was not its user's"
    );
}

#[test]
fn an_empty_list_makes_the_notifier_forget_the_user() {
    let server = serve();
    let notifier = notifier("forget", &server, AddrPolicy::WithLoopback);
    assert_eq!(
        notifier.handle(destinations(1000, vec![handout(1, &server, "/")])),
        done(1)
    );
    assert_eq!(notifier.handle(destinations(1000, Vec::new())), done(0));
    assert_eq!(notifier.handle(notice(1000)), done(0));
    let _ = notifier.tick(NOW + 5);
    assert!(server.next(1).is_none());
}

#[test]
fn a_destination_the_sender_would_never_dial_is_refused_whole() {
    let server = serve();
    // Loopback is allowed only where the policy says so: the daemon's own policy refuses it.
    let notifier = notifier("refused", &server, AddrPolicy::Internet);
    assert_eq!(
        notifier.handle(destinations(1000, vec![handout(1, &server, "/")])),
        FromNotifier::Refused
    );
    assert_eq!(notifier.handle(notice(1000)), done(0), "nothing was set up");
}

#[test]
fn the_counters_say_what_was_queued_delivered_and_dropped() {
    let server = serve();
    let notifier = notifier("counters", &server, AddrPolicy::WithLoopback);
    assert_eq!(
        notifier.handle(destinations(1000, vec![handout(1, &server, "/")])),
        done(1)
    );
    for _ in 0..2 {
        assert_eq!(notifier.handle(notice(1000)), done(1));
    }
    let _ = notifier.tick(NOW + 5);
    let FromNotifier::Status(users) = notifier.handle(ToNotifier::Status) else {
        panic!("a status");
    };
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].uid, 1000);
    let (id, stats) = &users[0].destinations[0];
    assert_eq!(id, &[1; 16]);
    assert_eq!(
        (stats.queued, stats.delivered, stats.dropped.total()),
        (2, 2, 0)
    );
}

#[test]
fn a_notice_for_one_destination_only_is_not_taken_until_a_test_can_ask() {
    // `only` is for `crypthix notify test`, which a later part brings: until then it is refused
    // and nothing is sent to anyone.
    let server = serve();
    let notifier = notifier("only", &server, AddrPolicy::WithLoopback);
    assert_eq!(
        notifier.handle(destinations(1000, vec![handout(1, &server, "/")])),
        done(1)
    );
    let ToNotifier::Notice { uid, notice, .. } = notice(1000) else {
        unreachable!()
    };
    let message = ToNotifier::Notice {
        uid,
        only: Some([1; 16]),
        notice,
    };
    assert_eq!(notifier.handle(message), FromNotifier::Refused);
}

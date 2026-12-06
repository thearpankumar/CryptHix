//! The delivery engine against TLS servers on loopback: fan-out, a key for each destination,
//! a retry that is signed again with the same id, and a destination that is down.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crypthix_bus::QueueLimits;
use crypthix_bus::webhooks::body::Format;
use crypthix_bus::webhooks::key::webhook_key;
use crypthix_bus::webhooks::notice::{NoticeKind, RawEvent};
use crypthix_bus::webhooks::outbox::{Outbox, RetryPolicy, Route};
use crypthix_bus::webhooks::sender::{
    Destination, DestinationConfig, MAX_PER_TICK, Sender, TickReport,
};
use crypthix_bus::webhooks::sign::{SignedHeaders, Window, verify};
use crypthix_bus::webhooks::target::{AddrPolicy, parse_https_url};
use crypthix_bus::webhooks::transport::{Limits, Timeouts, TlsTrust};
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_crypto::tls::test_support::TestPki;

mod common;
use common::{Shared, SimFs, TestClock, id, open_with, recipient};

struct Hit {
    head: String,
    body: String,
}

struct Server {
    port: u16,
    hits: Arc<Mutex<Vec<Hit>>>,
    ca: Vec<u8>,
}

/// Answers each connection with the next status of `statuses` (the last repeats).
fn serve(statuses: Vec<&'static str>) -> Server {
    let pki = TestPki::new(&["localhost"], true);
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let port = listener.local_addr().expect("addr").port();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let log = hits.clone();
    let server_pki = pki.clone();
    thread::spawn(move || {
        let mut n = 0;
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let Ok(mut tls) = server_pki.accept(stream) else {
                continue;
            };
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request[..end]).to_lowercase();
                    let want = head
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if request.len() >= end + 4 + want {
                        break;
                    }
                }
                match tls.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(k) => request.extend_from_slice(&chunk[..k]),
                }
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                log.lock().expect("lock").push(Hit {
                    head: head.to_owned(),
                    body: body.to_owned(),
                });
            }
            let status = statuses[n.min(statuses.len() - 1)];
            n += 1;
            let _ =
                tls.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes());
            let _ = tls.flush();
        }
    });
    Server {
        port,
        hits,
        ca: pki.ca(),
    }
}

fn header(hit: &Hit, name: &str) -> String {
    hit.head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(": ")?;
            k.eq_ignore_ascii_case(name).then(|| v.to_owned())
        })
        .unwrap_or_else(|| panic!("{name} missing"))
}

fn signed(hit: &Hit) -> SignedHeaders {
    SignedHeaders::from_wire(
        &header(hit, "x-crypthix-id"),
        &header(hit, "x-crypthix-timestamp"),
        &header(hit, "x-crypthix-signature"),
    )
    .expect("headers")
}

/// The key of destination `tag`, derived as the daemon does from the vault's root key.
fn key_of(tag: u8) -> MacKey {
    let rk = KdfKey::from_bytes([0x33; 32]).expect("key");
    webhook_key(&rk, &common::vault(), &[tag; 16]).expect("derives")
}

fn destination(tag: u8, server: &Server, format: Format) -> Destination {
    destination_with(tag, server, format, 16)
}

fn destination_with(tag: u8, server: &Server, format: Format, jobs: usize) -> Destination {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(1_000);
    let (queue, _) =
        open_with(Shared(fs), &clock, QueueLimits::new(jobs, 1 << 20, 4)).expect("opens");
    let outbox = Outbox::new(
        Box::new(queue),
        Route {
            sender: id(0x51),
            recipient: recipient(),
            epoch: crypthix_types::id::Epoch::try_new(1).expect("epoch"),
        },
        RetryPolicy {
            base_secs: 10,
            cap_secs: 60,
            max_attempts: 3,
        },
    );
    let target = parse_https_url(
        &format!("https://127.0.0.1:{}/in", server.port),
        AddrPolicy::WithLoopback,
    )
    .expect("url");
    Destination::new(
        DestinationConfig {
            id: [tag; 16],
            target,
            format,
        },
        key_of(tag),
        TlsTrust::with_roots(std::slice::from_ref(&server.ca)).expect("roots"),
        outbox,
    )
}

fn limits() -> Limits {
    Limits {
        policy: AddrPolicy::WithLoopback,
        timeouts: Timeouts {
            connect: Duration::from_secs(2),
            io: Duration::from_secs(2),
            total: Duration::from_secs(10),
        },
    }
}

fn window(now: u64) -> Window {
    Window {
        now,
        tolerance_secs: 300,
    }
}

fn event() -> RawEvent {
    let mut raw = RawEvent::new(NoticeKind::FreezeVault, 1_700_000_000);
    raw.count = 3;
    raw.path = Some("/home/alice/vault/.env".to_owned());
    raw
}

#[test]
fn one_event_reaches_every_destination_signed_with_its_own_key() {
    let (a, b) = (serve(vec!["200 OK"]), serve(vec!["204 No Content"]));
    let (key_a, key_b) = (key_of(1), key_of(2));
    let sender = Sender::new(
        vec![
            destination(1, &a, Format::Generic),
            destination(2, &b, Format::Slack),
        ],
        limits(),
    );
    assert_eq!(sender.notify(&event()), 2);
    let report = sender.tick(1_700_000_005);
    assert_eq!(
        (report.delivered, report.retried, report.dropped),
        (2, 0, 0)
    );
    let (hit_a, hit_b) = (
        &a.hits.lock().expect("lock")[0].body.clone(),
        &b.hits.lock().expect("lock")[0].body.clone(),
    );
    assert!(hit_a.contains("\"event\":\"freeze_vault\"") && !hit_a.contains(".env"));
    assert!(hit_b.starts_with("{\"text\":\"CryptHix: freeze_vault"));
    let sent_a = a.hits.lock().expect("lock");
    let headers_a = signed(&sent_a[0]);
    assert_eq!(
        verify(
            &key_a,
            &headers_a,
            sent_a[0].body.as_bytes(),
            window(1_700_000_006)
        ),
        Ok(())
    );
    assert!(
        verify(
            &key_b,
            &headers_a,
            sent_a[0].body.as_bytes(),
            window(1_700_000_006)
        )
        .is_err()
    );
    assert!(sender.status().iter().all(|s| s.stats.delivered == 1));
}

#[test]
fn a_retry_has_the_same_id_a_fresh_timestamp_and_a_valid_signature() {
    let server = serve(vec!["503 Service Unavailable", "200 OK"]);
    let key = key_of(1);
    let sender = Sender::new(vec![destination(1, &server, Format::Siem)], limits());
    sender.notify(&event());
    let first = sender.tick(1_700_000_000);
    assert_eq!((first.delivered, first.retried), (0, 1));
    assert_eq!(
        sender.tick(1_700_000_009).delivered,
        0,
        "backoff of 10 seconds not over"
    );
    assert_eq!(sender.tick(1_700_000_010).delivered, 1);
    let hits = server.hits.lock().expect("lock");
    assert_eq!(hits.len(), 2);
    let (one, two) = (signed(&hits[0]), signed(&hits[1]));
    assert_eq!(one.id, two.id, "a receiver can tell a retry");
    assert_eq!(
        (one.timestamp, two.timestamp),
        (1_700_000_000, 1_700_000_010)
    );
    assert_eq!(
        verify(&key, &two, hits[1].body.as_bytes(), window(1_700_000_010)),
        Ok(())
    );
    assert_eq!(hits[0].body, hits[1].body);
}

#[test]
fn a_destination_that_is_down_holds_up_only_itself_and_its_drops_are_counted() {
    let (up, down) = (
        serve(vec!["200 OK"]),
        serve(vec!["500 Internal Server Error"]),
    );
    let sender = Sender::new(
        vec![
            destination(1, &down, Format::Generic),
            destination(2, &up, Format::Generic),
        ],
        limits(),
    );
    sender.notify(&event());
    sender.notify(&event());
    let mut now = 1_700_000_000;
    let mut total = sender.tick(now);
    for _ in 0..4 {
        now += 60;
        let step = sender.tick(now);
        total.delivered += step.delivered;
        total.dropped += step.dropped;
    }
    assert_eq!(
        total.delivered, 3,
        "the healthy destination got both, and the notice that two were dropped elsewhere"
    );
    let status = sender.status();
    assert_eq!(status[1].stats.delivered, 3);
    assert!(status[0].stats.dropped.attempts >= 1 && status[0].stats.delivered == 0);
    let hits = up.hits.lock().expect("lock");
    assert_eq!(hits.len(), 3);
    assert!(hits[2].body.contains("outbox_drops") && hits[2].body.contains("\"count\":1"));
}

/// Sends `count` notices to one destination and ticks once; returns what the tick did.
fn one_tick_of(count: usize) -> (u64, u64, Server, Sender) {
    let server = serve(vec!["200 OK"]);
    let sender = Sender::new(
        vec![destination_with(1, &server, Format::Generic, 128)],
        limits(),
    );
    for _ in 0..count {
        assert_eq!(sender.notify(&event()), 1);
    }
    let report = sender.tick(1_700_000_000);
    let left = sender.status()[0].stats.queued - sender.status()[0].stats.delivered;
    (report.delivered, left, server, sender)
}

#[test]
fn one_tick_sends_at_most_the_bound_to_one_destination() {
    let bound = u64::try_from(MAX_PER_TICK).expect("small");
    let (delivered, left, _, _) = one_tick_of(MAX_PER_TICK);
    assert_eq!((delivered, left), (bound, 0), "at the bound");
    let (delivered, left, _, sender) = one_tick_of(MAX_PER_TICK + 1);
    assert_eq!((delivered, left), (bound, 1), "one above the bound");
    assert_eq!(
        sender.tick(1_700_000_001).delivered,
        1,
        "the next tick takes the rest"
    );
}

#[test]
fn drops_are_told_to_every_destination_in_one_notice_with_the_total() {
    let (a, b) = (serve(vec!["200 OK"]), serve(vec!["200 OK"]));
    let sender = Sender::new(
        vec![
            destination_with(1, &a, Format::Generic, 4),
            destination_with(2, &b, Format::Siem, 4),
        ],
        limits(),
    );
    // Six events into outboxes of four: two are dropped at each destination.
    for _ in 0..6 {
        sender.notify(&event());
    }
    let first = sender.tick(1_700_000_000);
    assert_eq!(first.delivered, 8);
    // Nothing is queued now, so the next tick tells both destinations the total of four.
    let second = sender.tick(1_700_000_001);
    assert_eq!(second.delivered, 2, "one outbox_drops notice for each");
    for (server, count) in [(&a, "\"count\":4"), (&b, "\"count\":4")] {
        let hits = server.hits.lock().expect("lock");
        let last = &hits.last().expect("a hit").body;
        assert!(
            last.contains("outbox_drops") && last.contains(count),
            "{last}"
        );
    }
    // Told once: a later tick has nothing more to say.
    assert_eq!(sender.tick(1_700_000_002).delivered, 0);
}

#[test]
fn a_drop_notice_that_no_outbox_can_take_is_told_at_the_next_tick() {
    let server = serve(vec!["200 OK"]);
    let sender = Sender::new(
        vec![destination_with(1, &server, Format::Generic, 2)],
        limits(),
    );
    for _ in 0..5 {
        sender.notify(&event());
    }
    // The outbox is full of two, so the tick cannot queue the drop notice (and does not count a
    // drop of its own); it delivers the two, and the next tick tells the three.
    let _ = sender.tick(1_700_000_000);
    assert_eq!(sender.status()[0].stats.dropped.full, 3);
    let _ = sender.tick(1_700_000_001);
    let hits = server.hits.lock().expect("lock");
    assert_eq!(hits.len(), 3);
    assert!(hits[2].body.contains("outbox_drops") && hits[2].body.contains("\"count\":3"));
    assert_eq!(
        sender.status()[0].stats.dropped.full,
        3,
        "no drop of its own"
    );
}

#[test]
fn a_closed_sender_sends_nothing_more_and_keeps_what_it_holds_queued() {
    let server = serve(vec!["200 OK"]);
    let sender = Sender::new(
        vec![destination_with(1, &server, Format::Generic, 128)],
        limits(),
    );
    assert_eq!(sender.notify(&event()), 1);
    assert!(!sender.is_closed());
    sender.close();
    assert!(sender.is_closed());
    let report = sender.tick(1_700_000_000);
    assert_eq!(report.delivered, 0, "a lock ends the sending at once");
    assert!(
        server.hits.lock().expect("lock").is_empty(),
        "nothing reached the server"
    );
    assert_eq!(
        sender.status()[0].stats.queued,
        1,
        "the notice waits in its outbox for the next unlock"
    );
}

#[test]
fn each_destination_can_be_ticked_alone_and_a_stalled_one_delays_no_other() {
    let (up, down) = (
        serve(vec!["200 OK"]),
        serve(vec!["500 Internal Server Error"]),
    );
    let sender = Sender::new(
        vec![
            destination(1, &down, Format::Generic),
            destination(2, &up, Format::Generic),
        ],
        limits(),
    );
    assert_eq!(sender.destination_count(), 2);
    assert_eq!(sender.notify(&event()), 2);
    let second = sender.tick_destination(1, 1_700_000_000);
    assert_eq!(second.delivered, 1);
    assert!(
        down.hits.lock().expect("lock").is_empty(),
        "the other was not tried by this call"
    );
    let first = sender.tick_destination(0, 1_700_000_000);
    assert_eq!((first.delivered, first.retried), (0, 1));
    assert_eq!(
        sender.tick_destination(9, 1_700_000_000),
        TickReport::default()
    );
}

#[test]
fn a_test_notice_for_one_destination_reaches_that_destination_alone_and_signed_with_its_key() {
    let (a, b) = (serve(vec!["200 OK"]), serve(vec!["200 OK"]));
    let (key_a, key_b) = (key_of(1), key_of(2));
    let sender = Sender::new(
        vec![
            destination(1, &a, Format::Generic),
            destination(2, &b, Format::Generic),
        ],
        limits(),
    );
    let raw = RawEvent::new(NoticeKind::Test, 1_700_000_000);
    assert_eq!(sender.notify_to(&[2; 16], &raw), 1);
    assert_eq!(sender.notify_to(&[9; 16], &raw), 0, "no such destination");
    let report = sender.tick(1_700_000_005);
    assert_eq!(report.delivered, 1);
    assert!(a.hits.lock().expect("lock").is_empty());
    let hits = b.hits.lock().expect("lock");
    assert!(
        hits[0].body.contains("\"event\":\"test\""),
        "{}",
        hits[0].body
    );
    let headers = signed(&hits[0]);
    assert_eq!(
        verify(
            &key_b,
            &headers,
            hits[0].body.as_bytes(),
            window(1_700_000_006)
        ),
        Ok(())
    );
    assert!(
        verify(
            &key_a,
            &headers,
            hits[0].body.as_bytes(),
            window(1_700_000_006)
        )
        .is_err()
    );
}

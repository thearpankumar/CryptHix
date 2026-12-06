//! The delivery engine against TLS servers on loopback: fan-out, a key for each destination,
//! a retry that is signed again with the same id, and a destination that is down.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crypthix_bus::QueueLimits;
use crypthix_bus::webhooks::body::Format;
use crypthix_bus::webhooks::notice::{NoticeKind, RawEvent};
use crypthix_bus::webhooks::outbox::{Outbox, RetryPolicy};
use crypthix_bus::webhooks::sender::{Destination, Sender};
use crypthix_bus::webhooks::sign::{SignedHeaders, verify};
use crypthix_bus::webhooks::target::{AddrPolicy, parse_https_url};
use crypthix_bus::webhooks::transport::{Timeouts, TlsTrust};
use crypthix_crypto::key::MacKey;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

mod common;
use common::{Shared, SimFs, TestClock, id, open_with, recipient};

struct Hit {
    head: String,
    body: String,
}

struct Server {
    port: u16,
    hits: Arc<Mutex<Vec<Hit>>>,
    ca: CertificateDer<'static>,
}

/// Answers each connection with the next status of `statuses` (the last repeats).
#[expect(deprecated, reason = "the ring provider, as the sender uses")]
fn serve(statuses: Vec<&'static str>) -> Server {
    let ca_key = KeyPair::generate().expect("key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test ca");
    let ca = ca_params.self_signed(&ca_key).expect("ca");
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().expect("key");
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let leaf = params.signed_by(&leaf_key, &issuer).expect("leaf");
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("cert"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let port = listener.local_addr().expect("addr").port();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let log = hits.clone();
    thread::spawn(move || {
        let mut n = 0;
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let Ok(connection) = ServerConnection::new(config.clone()) else {
                continue;
            };
            let mut tls = StreamOwned::new(connection, stream);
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
        ca: ca.der().clone(),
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

fn destination(tag: u8, server: &Server, format: Format, key: MacKey) -> Destination {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(1_000);
    let (queue, _) =
        open_with(Shared(fs), &clock, QueueLimits::new(16, 1 << 20, 4)).expect("opens");
    let outbox = Outbox::new(
        Box::new(queue),
        (
            id(0x51),
            recipient(),
            crypthix_types::id::Epoch::try_new(1).expect("epoch"),
        ),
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
        ([tag; 16], target, format),
        (
            key,
            TlsTrust::with_roots(vec![server.ca.clone()]).expect("roots"),
        ),
        outbox,
    )
}

fn limits() -> (AddrPolicy, Timeouts) {
    (
        AddrPolicy::WithLoopback,
        Timeouts {
            connect: Duration::from_secs(2),
            io: Duration::from_secs(2),
        },
    )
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
    let (key_a, key_b) = (
        MacKey::random().expect("key"),
        MacKey::random().expect("key"),
    );
    let sender = Sender::new(
        vec![
            destination(1, &a, Format::Generic, key_a.duplicate().expect("copy")),
            destination(2, &b, Format::Slack, key_b.duplicate().expect("copy")),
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
            (1_700_000_006, 300)
        ),
        Ok(())
    );
    assert!(
        verify(
            &key_b,
            &headers_a,
            sent_a[0].body.as_bytes(),
            (1_700_000_006, 300)
        )
        .is_err()
    );
    assert!(sender.status().iter().all(|s| s.stats.delivered == 1));
}

#[test]
fn a_retry_has_the_same_id_a_fresh_timestamp_and_a_valid_signature() {
    let server = serve(vec!["503 Service Unavailable", "200 OK"]);
    let key = MacKey::random().expect("key");
    let sender = Sender::new(
        vec![destination(
            1,
            &server,
            Format::Siem,
            key.duplicate().expect("copy"),
        )],
        limits(),
    );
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
        verify(&key, &two, hits[1].body.as_bytes(), (1_700_000_010, 300)),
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
            destination(1, &down, Format::Generic, MacKey::random().expect("key")),
            destination(2, &up, Format::Generic, MacKey::random().expect("key")),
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
    assert_eq!(total.delivered, 2, "the healthy destination got both");
    let status = sender.status();
    assert_eq!(status[1].stats.delivered, 2);
    assert!(status[0].stats.dropped.attempts >= 1 && status[0].stats.delivered == 0);
    assert_eq!(up.hits.lock().expect("lock").len(), 2);
}

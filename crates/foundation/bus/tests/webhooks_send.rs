//! The sender against a TLS server started on loopback by the test. Nothing leaves the machine.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use crypthix_bus::webhooks::body::{Format, render};
use crypthix_bus::webhooks::notice::{NoticeKind, RawEvent, redact};
use crypthix_bus::webhooks::sign::{Window, sign, verify};
use crypthix_bus::webhooks::target::{AddrPolicy, Target, parse_https_url};
use crypthix_bus::webhooks::transport::{
    Limits, MAX_REPLY_LINE, Request, SendError, Timeouts, TlsTrust, send,
};
use crypthix_crypto::key::MacKey;
use crypthix_crypto::tls::test_support::TestPki;

fn pki(names: &[&str], with_ip: bool) -> TestPki {
    TestPki::new(names, with_ip)
}

fn roots(pki: &TestPki) -> TlsTrust {
    TlsTrust::with_roots(&[pki.ca()]).expect("roots")
}

#[derive(Clone, Copy)]
enum Reply {
    Status(&'static str),
    /// A status line of exactly this many bytes before its newline.
    Line(usize),
    /// One byte of a line that never ends, every 100 ms, for ten seconds.
    Drip,
    NoNewline,
    Silent,
    PlainText,
}

struct Server {
    port: u16,
    seen: mpsc::Receiver<Vec<u8>>,
    connections: Arc<AtomicUsize>,
}

fn serve(pki: &TestPki, reply: Reply) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let port = listener.local_addr().expect("addr").port();
    let pki = pki.clone();
    let (tx, seen) = mpsc::channel();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = connections.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            counter.fetch_add(1, Ordering::SeqCst);
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            if matches!(reply, Reply::PlainText) {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                continue;
            }
            let Ok(mut tls) = pki.accept(stream) else {
                continue;
            };
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            while !complete(&request) {
                match tls.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => request.extend_from_slice(&chunk[..n]),
                }
            }
            if request.is_empty() {
                continue;
            }
            tx.send(request).ok();
            match reply {
                Reply::Status(line) => {
                    let _ = tls.write_all(
                        format!("HTTP/1.1 {line}\r\nContent-Length: 0\r\n\r\n").as_bytes(),
                    );
                }
                Reply::Line(length) => {
                    let mut line = b"HTTP/1.1 200 ".to_vec();
                    line.resize(length, b'a');
                    line.push(b'\n');
                    let _ = tls.write_all(&line);
                }
                Reply::Drip => {
                    for _ in 0..100 {
                        if tls.write_all(b"a").and_then(|()| tls.flush()).is_err() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
                Reply::NoNewline => {
                    let junk = vec![b'a'; 1 << 20];
                    let _ = tls.write_all(&junk);
                }
                Reply::Silent => thread::sleep(Duration::from_millis(600)),
                Reply::PlainText => {}
            }
            let _ = tls.flush();
        }
    });
    Server {
        port,
        seen,
        connections,
    }
}

fn complete(request: &[u8]) -> bool {
    let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&request[..end]).to_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .and_then(|n| n.trim().parse::<usize>().ok())
        .unwrap_or(0);
    request.len() >= end + 4 + length
}

fn notice_body() -> Vec<u8> {
    let mut raw = RawEvent::new(NoticeKind::FreezeTree, 1_700_000_000);
    raw.count = 2;
    render(&redact(&raw), &[5; 16], Format::Generic)
}

fn fast() -> Limits {
    Limits {
        policy: AddrPolicy::WithLoopback,
        timeouts: Timeouts {
            connect: Duration::from_secs(2),
            io: Duration::from_millis(300),
            total: Duration::from_secs(5),
        },
    }
}

fn post(port: u16, trust: &TlsTrust, key: &MacKey) -> Result<u16, SendError> {
    let target = parse_https_url(
        &format!("https://127.0.0.1:{port}/hook?a=1"),
        AddrPolicy::WithLoopback,
    )
    .expect("url");
    post_to(&target, trust, key, fast())
}

fn post_to(
    target: &Target,
    trust: &TlsTrust,
    key: &MacKey,
    limits: Limits,
) -> Result<u16, SendError> {
    let body = notice_body();
    let headers = sign(key, &[5; 16], 1_700_000_000, &body);
    send(
        trust,
        &Request {
            target,
            headers: &headers,
            body: &body,
        },
        limits,
    )
}

#[test]
fn a_signed_notice_arrives_whole_over_a_checked_tls_connection() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Status("204 No Content"));
    let key = MacKey::random().expect("key");
    let trust = roots(&pki);
    assert_eq!(post(server.port, &trust, &key), Ok(204));
    let request = String::from_utf8(
        server
            .seen
            .recv_timeout(Duration::from_secs(5))
            .expect("seen"),
    )
    .expect("utf-8");
    let (head, body) = request.split_once("\r\n\r\n").expect("head and body");
    let mut lines = head.lines();
    assert_eq!(lines.next(), Some("POST /hook?a=1 HTTP/1.1"));
    let header = |name: &str| {
        head.lines()
            .find_map(|l| {
                l.to_lowercase()
                    .strip_prefix(&format!("{name}: "))
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| panic!("{name} missing in {head}"))
    };
    assert_eq!(header("host"), format!("127.0.0.1:{}", server.port));
    assert_eq!(header("content-type"), "application/json");
    assert_eq!(header("connection"), "close");
    assert_eq!(header("content-length"), body.len().to_string());
    // The receiver verifies what arrived with the destination's key.
    let received = crypthix_bus::webhooks::sign::SignedHeaders::from_wire(
        &header("x-crypthix-id"),
        &header("x-crypthix-timestamp"),
        &header("x-crypthix-signature"),
    )
    .expect("headers parse");
    assert_eq!(
        verify(
            &key,
            &received,
            body.as_bytes(),
            Window {
                now: 1_700_000_010,
                tolerance_secs: 300
            }
        ),
        Ok(())
    );
    assert!(!body.contains('/'), "no path in a body");
}

#[test]
fn a_certificate_from_another_authority_is_refused_before_any_request() {
    let server_pki = pki(&["localhost"], true);
    let other = pki(&["localhost"], true);
    let server = serve(&server_pki, Reply::Status("200 OK"));
    let trust = roots(&other);
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Tls));
    assert!(
        server
            .seen
            .recv_timeout(Duration::from_millis(300))
            .is_err(),
        "no request was sent"
    );
}

#[test]
fn the_web_pki_roots_do_not_trust_a_private_authority() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Status("200 OK"));
    let key = MacKey::random().expect("key");
    assert_eq!(
        post(server.port, &TlsTrust::web_pki(), &key),
        Err(SendError::Tls)
    );
}

#[test]
fn a_certificate_for_another_name_is_refused() {
    let pki = pki(&["other.example.org"], false);
    let server = serve(&pki, Reply::Status("200 OK"));
    let trust = roots(&pki);
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Tls));
}

#[test]
fn plain_text_where_tls_was_expected_is_a_tls_error() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::PlainText);
    let trust = roots(&pki);
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Tls));
}

#[test]
fn a_redirect_is_a_failure_and_is_not_followed() {
    let pki = pki(&["localhost"], true);
    let server = serve(
        &pki,
        Reply::Status("302 Found\r\nLocation: https://127.0.0.1:1/"),
    );
    let trust = roots(&pki);
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Status(302)));
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

#[test]
fn a_server_error_is_its_status_and_nothing_else() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Status("500 Internal Server Error"));
    let trust = roots(&pki);
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Status(500)));
}

#[test]
fn a_reply_that_never_ends_its_first_line_is_cut_at_the_bound() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::NoNewline);
    let trust = roots(&pki);
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Reply));
}

#[test]
fn a_server_that_stays_silent_ends_at_the_io_limit() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Silent);
    let trust = roots(&pki);
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Io));
}

#[test]
fn the_internet_policy_never_dials_loopback_even_when_the_url_got_through() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Status("200 OK"));
    let trust = roots(&pki);
    let key = MacKey::random().expect("key");
    // The URL was accepted under the loopback policy (as a test would), the send is not.
    let target = parse_https_url(
        &format!("https://127.0.0.1:{}/", server.port),
        AddrPolicy::WithLoopback,
    )
    .expect("url");
    let limits = Limits {
        policy: AddrPolicy::Internet,
        ..fast()
    };
    assert_eq!(
        post_to(&target, &trust, &key, limits),
        Err(SendError::Address)
    );
    assert_eq!(
        server.connections.load(Ordering::SeqCst),
        0,
        "no connection was made"
    );
}

#[test]
fn a_name_that_resolves_to_loopback_is_refused_by_the_internet_policy() {
    // `localhost` resolves to 127.0.0.1 or ::1: every address is refused, so nothing is dialled.
    let target = parse_https_url("https://localhost:9/", AddrPolicy::Internet).expect("a name");
    let key = MacKey::random().expect("key");
    let limits = Limits {
        policy: AddrPolicy::Internet,
        ..fast()
    };
    assert_eq!(
        post_to(&target, &TlsTrust::web_pki(), &key, limits),
        Err(SendError::Address)
    );
}

#[test]
fn a_status_line_is_read_at_exactly_the_bound_and_refused_one_byte_above() {
    for (length, expected) in [
        (MAX_REPLY_LINE - 1, Ok(200)),
        (MAX_REPLY_LINE, Ok(200)),
        (MAX_REPLY_LINE + 1, Err(SendError::Reply)),
    ] {
        let pki = pki(&["localhost"], true);
        let server = serve(&pki, Reply::Line(length));
        let key = MacKey::random().expect("key");
        assert_eq!(post(server.port, &roots(&pki), &key), expected, "{length}");
    }
}

#[test]
fn a_server_that_drips_one_byte_at_a_time_ends_at_the_total_limit() {
    // Each byte arrives inside the 300 ms read limit, so only the limit on the whole send
    // can end this one (R-151).
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Drip);
    let key = MacKey::random().expect("key");
    let limits = Limits {
        timeouts: Timeouts {
            total: Duration::from_millis(1_200),
            ..fast().timeouts
        },
        ..fast()
    };
    let target = parse_https_url(
        &format!("https://127.0.0.1:{}/", server.port),
        AddrPolicy::WithLoopback,
    )
    .expect("url");
    let started = Instant::now();
    assert_eq!(
        post_to(&target, &roots(&pki), &key, limits),
        Err(SendError::Io)
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(1_000) && took < Duration::from_millis(2_500),
        "ended at {took:?}"
    );
}

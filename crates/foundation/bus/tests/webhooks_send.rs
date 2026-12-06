//! The sender against a TLS server started on loopback by the test. Nothing leaves the machine.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use crypthix_bus::webhooks::body::{Format, render};
use crypthix_bus::webhooks::notice::{NoticeKind, RawEvent, redact};
use crypthix_bus::webhooks::sign::{sign, verify};
use crypthix_bus::webhooks::target::{AddrPolicy, Target, parse_https_url};
use crypthix_bus::webhooks::transport::{Request, SendError, Timeouts, TlsTrust, send};
use crypthix_crypto::key::MacKey;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

struct Pki {
    ca: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    leaf_key: Vec<u8>,
}

fn pki(names: &[&str], with_ip: bool) -> Pki {
    let ca_key = KeyPair::generate().expect("key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test ca");
    let ca = ca_params.self_signed(&ca_key).expect("ca");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let leaf_key = KeyPair::generate().expect("key");
    let mut params =
        CertificateParams::new(names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>())
            .expect("params");
    if with_ip {
        params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
    let leaf = params.signed_by(&leaf_key, &issuer).expect("leaf");
    Pki {
        ca: ca.der().clone(),
        leaf: leaf.der().clone(),
        leaf_key: leaf_key.serialize_der(),
    }
}

#[derive(Clone, Copy)]
enum Reply {
    Status(&'static str),
    NoNewline,
    Silent,
    PlainText,
}

struct Server {
    port: u16,
    seen: mpsc::Receiver<Vec<u8>>,
    connections: Arc<AtomicUsize>,
}

#[expect(deprecated, reason = "the ring provider, as the sender uses")]
fn serve(pki: &Pki, reply: Reply) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let port = listener.local_addr().expect("addr").port();
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.leaf.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key.clone())),
            )
            .expect("cert"),
    );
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
            let Ok(connection) = ServerConnection::new(config.clone()) else {
                continue;
            };
            let mut tls = StreamOwned::new(connection, stream);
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

fn fast() -> (AddrPolicy, Timeouts) {
    (
        AddrPolicy::WithLoopback,
        Timeouts {
            connect: Duration::from_secs(2),
            io: Duration::from_millis(300),
        },
    )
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
    limits: (AddrPolicy, Timeouts),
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
    let trust = TlsTrust::with_roots(vec![pki.ca.clone()]).expect("roots");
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
        verify(&key, &received, body.as_bytes(), (1_700_000_010, 300)),
        Ok(())
    );
    assert!(!body.contains('/'), "no path in a body");
}

#[test]
fn a_certificate_from_another_authority_is_refused_before_any_request() {
    let server_pki = pki(&["localhost"], true);
    let other = pki(&["localhost"], true);
    let server = serve(&server_pki, Reply::Status("200 OK"));
    let trust = TlsTrust::with_roots(vec![other.ca.clone()]).expect("roots");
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
    let trust = TlsTrust::with_roots(vec![pki.ca.clone()]).expect("roots");
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Tls));
}

#[test]
fn plain_text_where_tls_was_expected_is_a_tls_error() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::PlainText);
    let trust = TlsTrust::with_roots(vec![pki.ca.clone()]).expect("roots");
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
    let trust = TlsTrust::with_roots(vec![pki.ca.clone()]).expect("roots");
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Status(302)));
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
}

#[test]
fn a_server_error_is_its_status_and_nothing_else() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Status("500 Internal Server Error"));
    let trust = TlsTrust::with_roots(vec![pki.ca.clone()]).expect("roots");
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Status(500)));
}

#[test]
fn a_reply_that_never_ends_its_first_line_is_cut_at_the_bound() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::NoNewline);
    let trust = TlsTrust::with_roots(vec![pki.ca.clone()]).expect("roots");
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Reply));
}

#[test]
fn a_server_that_stays_silent_ends_at_the_io_limit() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Silent);
    let trust = TlsTrust::with_roots(vec![pki.ca.clone()]).expect("roots");
    let key = MacKey::random().expect("key");
    assert_eq!(post(server.port, &trust, &key), Err(SendError::Io));
}

#[test]
fn the_internet_policy_never_dials_loopback_even_when_the_url_got_through() {
    let pki = pki(&["localhost"], true);
    let server = serve(&pki, Reply::Status("200 OK"));
    let trust = TlsTrust::with_roots(vec![pki.ca.clone()]).expect("roots");
    let key = MacKey::random().expect("key");
    // The URL was accepted under the loopback policy (as a test would), the send is not.
    let target = parse_https_url(
        &format!("https://127.0.0.1:{}/", server.port),
        AddrPolicy::WithLoopback,
    )
    .expect("url");
    let (_, timeouts) = fast();
    assert_eq!(
        post_to(&target, &trust, &key, (AddrPolicy::Internet, timeouts)),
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
    let (_, timeouts) = fast();
    assert_eq!(
        post_to(
            &target,
            &TlsTrust::web_pki(),
            &key,
            (AddrPolicy::Internet, timeouts)
        ),
        Err(SendError::Address)
    );
}

#[allow(dead_code, reason = "the stream type is named for the server above")]
fn _unused(_: TcpStream) {}

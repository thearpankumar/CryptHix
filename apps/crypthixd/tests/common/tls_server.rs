//! A TLS server on loopback, started by the test, that records each request it is sent and
//! answers 200. Nothing but loopback is ever dialled (M4).
#![allow(dead_code, reason = "each test file uses some of the helpers")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use crypthix_crypto::tls::test_support::TestPki;

/// One request the server took.
pub(crate) struct Hit {
    pub(crate) head: String,
    pub(crate) body: String,
}

impl Hit {
    pub(crate) fn header(&self, name: &str) -> String {
        self.head
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(": ")?;
                key.eq_ignore_ascii_case(name).then(|| value.to_owned())
            })
            .unwrap_or_else(|| panic!("{name} is missing from {}", self.head))
    }
}

pub(crate) struct Server {
    pub(crate) port: u16,
    pub(crate) hits: Receiver<Hit>,
    /// The CA's certificate, DER.
    pub(crate) ca: Vec<u8>,
}

impl Server {
    /// The next request, waiting at most `seconds`; the wait ends when it arrives.
    pub(crate) fn next(&self, seconds: u64) -> Option<Hit> {
        self.hits.recv_timeout(Duration::from_secs(seconds)).ok()
    }
}

pub(crate) fn serve() -> Server {
    let pki = TestPki::new(&["localhost"], true);
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    let port = listener.local_addr().expect("address").port();
    let (send, hits) = mpsc::channel();
    let server_pki = pki.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let Ok(mut tls) = server_pki.accept(stream) else {
                continue;
            };
            let mut request = Vec::new();
            let mut chunk = [0_u8; 4096];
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
                let _ = send.send(Hit {
                    head: head.to_owned(),
                    body: body.to_owned(),
                });
            }
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            let _ = tls.flush();
        }
    });
    Server {
        port,
        hits,
        ca: pki.ca(),
    }
}

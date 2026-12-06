//! The three texts the webhook sender reads that others write (M4, T-212): the destination URL
//! the owner typed, the status line a server answers with, and the three headers a receiver
//! reads off a request to check a signature.

use std::io::Read;
use std::net::IpAddr;

use crypthix_bus::webhooks::config::{MAX_DESTINATIONS, parse_list, render_list};
use crypthix_bus::webhooks::sign::{SignedHeaders, Window, sign, verify};
use crypthix_bus::webhooks::target::{AddrPolicy, MAX_URL_LEN, addr_allowed, parse_https_url};
use crypthix_bus::webhooks::transport::{MAX_REPLY_LINE, SendError, read_status};
use crypthix_bus::webhooks::wire::{
    decode_from_notifier, decode_to_notifier, encode_from_notifier, encode_to_notifier,
};
use crypthix_crypto::key::MacKey;

/// `data[0] % 6` selects the reader: 0 the URL, 1 the status line, 2 the signature headers (the
/// rest is `id`, `timestamp` and `signature` in three lines, then the body), 3 the list of
/// destinations, 4 a message to the notifier and 5 an answer of the notifier.
///
/// # Panics
///
/// If a URL is accepted that has no host, a zero port, a path that does not start with `/`, a
/// literal address the sender would never dial or a second reading that differs; if a status
/// line is accepted that is not `HTTP/1.0 ` or `HTTP/1.1 ` and three digits, or the reader takes
/// more than the bound; if a signature is accepted for a body, id or time that the signer
/// did not sign; if a list is accepted that is not in its canonical text or holds more than the
/// bound; or if a message between the key holder and the notifier is accepted that does not
/// encode back to the same bytes.
pub fn webhook_text(data: &[u8]) {
    let Some((selector, body)) = data.split_first() else {
        return;
    };
    match selector % 6 {
        0 => url(body),
        1 => status_line(body),
        2 => headers(body),
        3 => destination_list(body),
        4 => to_notifier(body),
        _ => from_notifier(body),
    }
}

fn destination_list(body: &[u8]) {
    let Ok(text) = std::str::from_utf8(body) else {
        return;
    };
    let Ok(list) = parse_list(text, AddrPolicy::Internet) else {
        return;
    };
    assert!(
        list.len() <= MAX_DESTINATIONS,
        "{} destinations",
        list.len()
    );
    assert_eq!(
        render_list(&list),
        text,
        "a list that is not canonical was taken"
    );
}

fn to_notifier(body: &[u8]) {
    let Ok(message) = decode_to_notifier(body) else {
        return;
    };
    let again = encode_to_notifier(&message).expect("a message that was read encodes");
    assert_eq!(
        again.as_slice(),
        body,
        "a message read differently than written"
    );
}

fn from_notifier(body: &[u8]) {
    let Ok(message) = decode_from_notifier(body) else {
        return;
    };
    let again = encode_from_notifier(&message).expect("an answer that was read encodes");
    assert_eq!(
        again.as_slice(),
        body,
        "an answer read differently than written"
    );
}

fn url(body: &[u8]) {
    let Ok(text) = std::str::from_utf8(body) else {
        return;
    };
    let Ok(target) = parse_https_url(text, AddrPolicy::Internet) else {
        return;
    };
    assert!(text.len() <= MAX_URL_LEN, "a URL over the bound was taken");
    assert!(!target.host.is_empty(), "an empty host was taken");
    assert_ne!(target.port, 0, "port 0 was taken");
    assert!(target.path.starts_with('/'), "{:?}", target.path);
    assert!(
        !text.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f),
        "a control or space byte was taken"
    );
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        assert!(
            addr_allowed(ip, AddrPolicy::Internet),
            "the address {ip} was taken"
        );
    }
    // The text of what was taken reads again as the same target.
    let host = if target.host.contains(':') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let authority = if target.port == 443 {
        host
    } else {
        format!("{host}:{}", target.port)
    };
    let again = format!("https://{authority}{}", target.path);
    assert_eq!(
        parse_https_url(&again, AddrPolicy::Internet).as_ref(),
        Ok(&target),
        "a URL of {} bytes read again differently",
        text.len()
    );
}

/// A reader that counts what it gives out.
struct Counting<'a> {
    data: &'a [u8],
    read: usize,
}

impl Read for Counting<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.len().min(buffer.len());
        buffer[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        self.read += n;
        Ok(n)
    }
}

fn status_line(body: &[u8]) {
    let mut stream = Counting {
        data: body,
        read: 0,
    };
    let result = read_status(&mut stream);
    assert!(
        stream.read <= MAX_REPLY_LINE + 1,
        "{} bytes read for one line",
        stream.read
    );
    // An independent reading of the first line.
    let line_end = body.iter().position(|byte| *byte == b'\n');
    let expected = line_end
        .filter(|end| *end <= MAX_REPLY_LINE)
        .and_then(|end| {
            let line = &body[..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let rest = line
                .strip_prefix(b"HTTP/1.1 ")
                .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
            let digits = rest.get(..3)?;
            if !digits.iter().all(u8::is_ascii_digit) || rest.get(3).is_some_and(|b| *b != b' ') {
                return None;
            }
            let status: u16 = std::str::from_utf8(digits).ok()?.parse().ok()?;
            (100..600).contains(&status).then_some(status)
        });
    match (result, expected) {
        (Ok(status), Some(expected)) => assert_eq!(status, expected),
        (Err(SendError::Reply | SendError::Io), None) => {}
        (other, expected) => panic!("{other:?} for {body:?}, expected {expected:?}"),
    }
}

fn headers(body: &[u8]) {
    let key = MacKey::from_bytes([0x44; 32]).expect("a non-zero key");
    let text = String::from_utf8_lossy(body);
    let mut lines = text.splitn(4, '\n');
    let (id, timestamp, signature) = (
        lines.next().unwrap_or_default(),
        lines.next().unwrap_or_default(),
        lines.next().unwrap_or_default(),
    );
    let payload = lines.next().unwrap_or_default().as_bytes();
    let Some(received) = SignedHeaders::from_wire(id, timestamp, signature) else {
        return;
    };
    let window = Window {
        now: received.timestamp,
        tolerance_secs: 300,
    };
    if verify(&key, &received, payload, window).is_ok() {
        // Only the signer's own headers verify: the same id, time and body signed again give
        // the same signature.
        let mut raw_id = [0u8; 16];
        for (byte, pair) in raw_id.iter_mut().zip(received.id.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).expect("hex"), 16)
                .expect("a verified id is hex");
        }
        assert_eq!(
            sign(&key, &raw_id, received.timestamp, payload),
            received,
            "headers verified that the signer did not make"
        );
    }
}

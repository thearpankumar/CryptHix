//! Inputs for the `notice_decode` and `webhook_text` fuzz targets at the edges the parsers care
//! about: a notice with eight and nine programs, a URL at its length bound and one over, the
//! hosts of the cloud metadata addresses in every wrapping, a status line at 8,192 and 8,193
//! bytes and headers that verify (M4, M-161, T-212).

use crypthix_bus::webhooks::body::hex;
use crypthix_bus::webhooks::notice::{NoticeKind, RawEvent, redact};
use crypthix_bus::webhooks::outbox::encode_notice;
use crypthix_bus::webhooks::sign::sign;
use crypthix_bus::webhooks::target::MAX_URL_LEN;
use crypthix_bus::webhooks::transport::MAX_REPLY_LINE;
use crypthix_crypto::key::MacKey;
use crypthix_fuzz_harness::{notice_decode, notice_decode_accepts, webhook_text};

fn text(selector: u8, body: &[u8]) -> Vec<u8> {
    [&[selector][..], body].concat()
}

#[test]
fn stored_notices_of_every_kind_and_at_the_program_bound() {
    for code in 1..=13u64 {
        let kind = NoticeKind::from_code(code).expect("a kind");
        let mut raw = RawEvent::new(kind, 1_700_000_000);
        raw.count = code * 1_000_000;
        raw.incident = (code % 2 == 0).then_some(code);
        let bytes = encode_notice(&redact(&raw)).expect("encodes");
        assert!(notice_decode_accepts(&bytes));
        notice_decode(&bytes);
        for bit in 0..bytes.len() * 8 {
            let mut flipped = bytes.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            notice_decode(&flipped);
        }
    }
    // Eight programs decode, nine are over the bound; both go through the target.
    let with = |count: usize| {
        let mut payload = vec![0xa4, 0x01, 0x01, 0x02, 0x00, 0x03, 0x00, 0x04];
        payload.push(0x80 + u8::try_from(count).expect("small"));
        for _ in 0..count {
            payload.extend_from_slice(&[0x58, 0x20]);
            payload.extend_from_slice(&[1; 32]);
        }
        payload
    };
    assert!(notice_decode_accepts(&with(8)));
    assert!(!notice_decode_accepts(&with(9)));
    notice_decode(&with(8));
    notice_decode(&with(9));
    for junk in [&[][..], &[0xff; 40], &[0xa0], &[0x01]] {
        notice_decode(junk);
    }
}

#[test]
fn urls_at_their_bound_and_the_hidden_forms_of_forbidden_addresses() {
    let exact = format!("https://example.org/{}", "a".repeat(MAX_URL_LEN - 20));
    assert_eq!(exact.len(), MAX_URL_LEN);
    for url in [
        exact.clone(),
        format!("{exact}a"),
        "https://example.org".into(),
        "https://example.org:8443/a?b=c".into(),
        "https://[2001:db8::1]:6514/".into(),
        "https://10.1.2.3/".into(),
        "https://127.0.0.1/".into(),
        "https://169.254.169.254/".into(),
        "https://[::ffff:169.254.169.254]/".into(),
        "https://[64:ff9b::a9fe:a9fe]/".into(),
        "https://[64:ff9b:1::1]/".into(),
        "https://[2002:a9fe:a9fe::1]/".into(),
        "https://[::a9fe:a9fe]/".into(),
        "https://100.100.100.200/".into(),
        "https://127.1/".into(),
        "https://example.org/a b".into(),
        "https://u:p@example.org/".into(),
        "http://example.org/".into(),
    ] {
        webhook_text(&text(0, url.as_bytes()));
    }
    webhook_text(&text(0, &[0xff, 0xfe]));
    webhook_text(&[0]);
}

#[test]
fn status_lines_at_the_bound_and_one_over() {
    let line = |length: usize| {
        let mut bytes = b"HTTP/1.1 200 ".to_vec();
        bytes.resize(length, b'a');
        bytes.push(b'\n');
        bytes
    };
    for body in [
        line(MAX_REPLY_LINE - 1),
        line(MAX_REPLY_LINE),
        line(MAX_REPLY_LINE + 1),
        vec![b'a'; MAX_REPLY_LINE * 2],
        b"HTTP/1.1 204 No Content\r\nX: y\r\n\r\n".to_vec(),
        b"HTTP/1.0 302 Found\n".to_vec(),
        b"HTTP/1.1 099 x\n".to_vec(),
        b"HTTP/1.1 200".to_vec(),
        b"HTTP/2 200 OK\n".to_vec(),
        Vec::new(),
    ] {
        webhook_text(&text(1, &body));
    }
}

#[test]
fn headers_that_verify_and_headers_that_nearly_do() {
    let key = MacKey::from_bytes([0x44; 32]).expect("a key");
    let id = [0x22; 16];
    let body = b"{\"v\":1}";
    let signed = sign(&key, &id, 1_700_000_000, body);
    let wire = |id: &str, timestamp: &str, signature: &str, payload: &[u8]| {
        let mut bytes = format!("{id}\n{timestamp}\n{signature}\n").into_bytes();
        bytes.extend_from_slice(payload);
        text(2, &bytes)
    };
    let good = wire(
        &signed.id,
        &signed.timestamp.to_string(),
        &signed.signature,
        body,
    );
    webhook_text(&good);
    for bit in 0..good.len() * 8 {
        let mut flipped = good.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        webhook_text(&flipped);
    }
    webhook_text(&wire(
        &hex(&[0x23; 16]),
        "1700000000",
        &signed.signature,
        body,
    ));
    webhook_text(&wire(&signed.id, "-1", &signed.signature, body));
    webhook_text(&wire(
        &signed.id,
        "18446744073709551616",
        &signed.signature,
        body,
    ));
    webhook_text(&wire(&signed.id, "1700000000", "v1=", body));
    webhook_text(&[2]);
}

#[test]
fn lists_and_messages_between_the_key_holder_and_the_notifier() {
    use crypthix_bus::webhooks::body::Format;
    use crypthix_bus::webhooks::config::{DestinationSpec, render_list};
    use crypthix_bus::webhooks::wire::{
        FromNotifier, Handout, ToNotifier, encode_from_notifier, encode_to_notifier,
    };
    use crypthix_crypto::handout::WebhookKeys;
    let spec = |n: u8| DestinationSpec {
        id: [n; 16],
        format: Format::Siem,
        url: format!("https://siem.example.org/{n}"),
    };
    let list = render_list(&[spec(1), spec(2)]);
    webhook_text(&text(3, list.as_bytes()));
    for bit in 0..list.len() * 8 {
        let mut flipped = list.clone().into_bytes();
        flipped[bit / 8] ^= 1 << (bit % 8);
        webhook_text(&text(3, &flipped));
    }
    let handout = |n: u8| Handout {
        spec: spec(n),
        keys: WebhookKeys::import(&[n; 64]).expect("keys"),
    };
    let message = encode_to_notifier(&ToNotifier::Destinations {
        uid: 1000,
        vault: [9; 16],
        list: vec![handout(1), handout(2)],
    })
    .expect("encodes");
    webhook_text(&text(4, message.as_slice()));
    for bit in 0..message.as_slice().len() * 8 {
        let mut flipped = message.as_slice().to_vec();
        flipped[bit / 8] ^= 1 << (bit % 8);
        webhook_text(&text(4, &flipped));
    }
    let answer = encode_from_notifier(&FromNotifier::Done { took: 2 }).expect("encodes");
    webhook_text(&text(5, answer.as_slice()));
    webhook_text(&text(5, &[2, 1, 0, 0, 3, 232, 1]));
    webhook_text(&text(4, &[]));
}

#[test]
fn the_notifier_link_takes_a_frame_of_the_limit_and_refuses_one_over_it() {
    use crypthix_bus::webhooks::wire::{MAX_MESSAGE, write_frame};
    use crypthix_fuzz_harness::{notifier_link, notifier_link_accepts};
    let frame = |length: usize| {
        let mut out = Vec::new();
        write_frame(&mut out, &vec![0xab; length]).expect("within the limit");
        out
    };
    for length in [0, 1, 3, 4_096, MAX_MESSAGE - 1, MAX_MESSAGE] {
        let bytes = frame(length);
        assert!(notifier_link_accepts(&bytes), "{length} bytes");
        notifier_link(&bytes);
        // Two frames and a cut third.
        let mut two = bytes.clone();
        two.extend_from_slice(&frame(2));
        two.extend_from_slice(&[0, 0, 1]);
        notifier_link(&two);
        // Every cut of the short ones.
        if length <= 4 {
            for cut in 0..bytes.len() {
                notifier_link(&bytes[..cut]);
            }
        }
    }
    // One over the limit, a length that wraps a 32-bit count and the largest: refused with no
    // body behind them, which a reader that allocated first would try to read.
    for claimed in [
        MAX_MESSAGE + 1,
        1 << 24,
        usize::try_from(u32::MAX).expect("fits"),
    ] {
        let mut bytes = u32::try_from(claimed).expect("fits").to_be_bytes().to_vec();
        assert!(!notifier_link_accepts(&bytes));
        notifier_link(&bytes);
        bytes.extend_from_slice(&[0; 64]);
        notifier_link(&bytes);
    }
    assert!(!notifier_link_accepts(&[]));
    assert!(!notifier_link_accepts(&[0, 0, 0, 5, 1]));
}

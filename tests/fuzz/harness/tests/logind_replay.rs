//! Inputs for the `logind_message` fuzz target: a `PrepareForSleep` signal and a session's lock
//! signals as the bus sends them,
//! every one-byte change and every cut of it, and the length limits at their value and one over
//! (M-11).

use crypthix_fuzz_harness::logind_message;
use crypthix_hardening::logind::{Event, MAX_MESSAGE, ParseError, classify, message_len, parse};

fn signal(value: u32) -> Vec<u8> {
    let mut m = vec![b'l', 4, 1, 1];
    m.extend_from_slice(&4_u32.to_le_bytes());
    m.extend_from_slice(&7_u32.to_le_bytes());
    let mut fields = Vec::new();
    let mut text = |code: u8, kind: u8, value: &[u8]| {
        while !fields.len().is_multiple_of(8) {
            fields.push(0);
        }
        fields.extend_from_slice(&[code, 1, kind, 0]);
        fields.extend_from_slice(&u32::try_from(value.len()).expect("small").to_le_bytes());
        fields.extend_from_slice(value);
        fields.push(0);
    };
    text(1, b'o', b"/org/freedesktop/login1");
    text(2, b's', b"org.freedesktop.login1.Manager");
    text(3, b's', b"PrepareForSleep");
    while !fields.len().is_multiple_of(8) {
        fields.push(0);
    }
    fields.extend_from_slice(&[8, 1, b'g', 0, 1, b'b', 0]);
    m.extend_from_slice(&u32::try_from(fields.len()).expect("small").to_le_bytes());
    m.extend_from_slice(&fields);
    while m.len() % 8 != 0 {
        m.push(0);
    }
    m.extend_from_slice(&value.to_le_bytes());
    m
}

/// A `Lock` signal of a session, and a `PropertiesChanged` with `LockedHint` true, laid out byte
/// by byte from the D-Bus specification.
fn session_signals() -> Vec<Vec<u8>> {
    let text = |fields: &mut Vec<u8>, code: u8, kind: u8, value: &[u8]| {
        while !fields.len().is_multiple_of(8) {
            fields.push(0);
        }
        fields.extend_from_slice(&[code, 1, kind, 0]);
        fields.extend_from_slice(&u32::try_from(value.len()).expect("small").to_le_bytes());
        fields.extend_from_slice(value);
        fields.push(0);
    };
    let build = |member: &[u8], interface: &[u8], signature: &[u8], body: &[u8]| {
        let mut fields = Vec::new();
        text(&mut fields, 1, b'o', b"/org/freedesktop/login1/session/_31");
        text(&mut fields, 2, b's', interface);
        text(&mut fields, 3, b's', member);
        text(&mut fields, 7, b's', b":1.5");
        if !signature.is_empty() {
            while !fields.len().is_multiple_of(8) {
                fields.push(0);
            }
            fields.extend_from_slice(&[
                8,
                1,
                b'g',
                0,
                u8::try_from(signature.len()).expect("small"),
            ]);
            fields.extend_from_slice(signature);
            fields.push(0);
        }
        let mut m = vec![b'l', 4, 1, 1];
        m.extend_from_slice(&u32::try_from(body.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&7_u32.to_le_bytes());
        m.extend_from_slice(&u32::try_from(fields.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&fields);
        while m.len() % 8 != 0 {
            m.push(0);
        }
        m.extend_from_slice(body);
        m
    };
    // Body: "org.freedesktop.login1.Session", then one entry {"LockedHint": b true}, then no names.
    let mut body = Vec::new();
    body.extend_from_slice(&30_u32.to_le_bytes());
    body.extend_from_slice(b"org.freedesktop.login1.Session\0");
    while body.len() % 4 != 0 {
        body.push(0);
    }
    let len_at = body.len();
    body.extend_from_slice(&0_u32.to_le_bytes());
    while body.len() % 8 != 0 {
        body.push(0);
    }
    let start = body.len();
    body.extend_from_slice(&10_u32.to_le_bytes());
    body.extend_from_slice(b"LockedHint\0");
    body.extend_from_slice(&[1, b'b', 0]);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    body.extend_from_slice(&1_u32.to_le_bytes());
    let len = u32::try_from(body.len() - start).expect("small");
    body[len_at..len_at + 4].copy_from_slice(&len.to_le_bytes());
    body.extend_from_slice(&0_u32.to_le_bytes());
    vec![
        build(b"Lock", b"org.freedesktop.login1.Session", b"", &[]),
        build(
            b"PropertiesChanged",
            b"org.freedesktop.DBus.Properties",
            b"sa{sv}as",
            &body,
        ),
    ]
}

#[test]
fn a_session_lock_every_change_of_it_and_every_cut() {
    for good in session_signals() {
        let read = parse(&good).expect("the seed reads");
        assert!(
            matches!(classify(&read), Event::Locked(_)),
            "the seed is a screen lock"
        );
        logind_message(&good);
        for at in 0..good.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut changed = good.clone();
                changed[at] ^= mask;
                logind_message(&changed);
            }
            logind_message(&good[..at]);
        }
    }
}

#[test]
fn a_signal_every_change_of_it_and_every_cut() {
    for value in [0, 1, 2, u32::MAX] {
        let good = signal(value);
        logind_message(&good);
        for at in 0..good.len() {
            for mask in [0x01, 0x80, 0xff] {
                let mut changed = good.clone();
                changed[at] ^= mask;
                logind_message(&changed);
            }
            logind_message(&good[..at]);
        }
    }
}

#[test]
fn the_limits_at_their_value_and_one_over() {
    let mut head = [0_u8; 16];
    head[0] = b'l';
    head[1] = 4;
    head[3] = 1;
    let room = u32::try_from(MAX_MESSAGE - 16).expect("small");
    for (body, fields, taken) in [
        (0_u32, 4096_u32, true),
        (0, 4097, false),
        (room, 0, true),
        (room + 1, 0, false),
        (u32::MAX, 0, false),
        (0, u32::MAX, false),
    ] {
        let mut input = head.to_vec();
        input[4..8].copy_from_slice(&body.to_le_bytes());
        input[8..12].copy_from_slice(&1_u32.to_le_bytes());
        input[12..16].copy_from_slice(&fields.to_le_bytes());
        let first: [u8; 16] = input[..16].try_into().expect("head");
        assert_eq!(
            message_len(&first).is_ok(),
            taken,
            "body {body} and fields {fields}"
        );
        if !taken {
            assert_eq!(message_len(&first), Err(ParseError::Limit));
        }
        logind_message(&input);
        input.resize(16 + 4096 + 8, 0);
        logind_message(&input);
    }
    logind_message(&[]);
    logind_message(&[b'B'; 16]);
}

//! TV-18: the queue job envelope (format spec section 16, FS-86).
//!
//! Written from the spec: the CBOR writer, the preamble and the keyed BLAKE3 of this crate, never
//! the code of `crypthix-bus`. `MAC(K_queue, preamble[0..16] ‖ canonical CBOR of keys -1 to -7)`.

use crate::cbor;
use crate::cx;
use crate::pre::{Pre, pre};
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

type Entries = Vec<(i64, Vec<u8>)>;

pub(crate) const KEY: [u8; 32] = [0x18; 32];
const OTHER_KEY: [u8; 32] = [0x19; 32];
const VAULT: [u8; 16] = [1; 16];
const RECIPIENT: [u8; 16] = [3; 16];
const SENDER: [u8; 16] = [2; 16];
/// The job of the first case: sender 2, sequence number 5, valid from 1000 to 2000.
const SEQ: u64 = 5;
const ISSUED: u64 = 1_000;
const EXPIRES: u64 = 2_000;

/// A job's fields as the encoded values of keys -1 to -7.
fn fields(sender: &[u8], seq: u64, window: (u64, u64), kind: u64, payload: Vec<u8>) -> Entries {
    vec![
        (-1, cbor::bstr(sender)),
        (-2, cbor::uint(seq)),
        (
            -3,
            cbor::array(&[cbor::uint(window.0), cbor::uint(window.1)]),
        ),
        (
            -4,
            cbor::map(&[(-1, cbor::bstr(&VAULT)), (-2, cbor::bstr(&RECIPIENT))]),
        ),
        (-5, cbor::uint(4)),
        (-6, cbor::uint(kind)),
        (-7, payload),
    ]
}

fn good() -> Entries {
    fields(
        &SENDER,
        SEQ,
        (ISSUED, EXPIRES),
        3,
        cbor::map(&[(1, cbor::uint(2))]),
    )
}

fn with(entries: &Entries, key: i64, value: Vec<u8>) -> Entries {
    let mut value = Some(value);
    entries
        .iter()
        .map(|(k, v)| {
            let new = if *k == key { value.take() } else { None };
            (*k, new.unwrap_or_else(|| v.clone()))
        })
        .collect()
}

fn without(entries: &Entries, key: i64) -> Entries {
    entries.iter().filter(|(k, _)| *k != key).cloned().collect()
}

/// The preamble of a job file for a body of `body_len` bytes.
fn preamble(typ: u8, body_len: usize) -> Vec<u8> {
    pre(typ, u32::try_from(body_len).expect("small"))
}

/// A job file: the MAC is over the preamble's first 16 bytes and `mac_over`, the canonical
/// map of `covered`; `extra` entries are added after it and are not under the MAC.
fn file_with(key: &[u8; 32], covered: &Entries, extra: &Entries, typ: u8) -> Vec<u8> {
    let context = preamble(typ, 0)[..16].to_vec();
    let mac = cx::mac(key, &[context, cbor::map(covered)].concat());
    let mut all = covered.clone();
    all.push((-8, cbor::bstr(&mac)));
    all.extend(extra.iter().cloned());
    let body = cbor::map(&all);
    [preamble(typ, body.len()), body].concat()
}

fn file(covered: &Entries) -> Vec<u8> {
    file_with(&KEY, covered, &Vec::new(), 0x0D)
}

fn open_case(
    comment: &'static str,
    flag: &'static str,
    expect: &'static str,
    bytes: &[u8],
) -> TestCase {
    TestCase::new(
        comment,
        &[flag],
        expect,
        vec![("key", Input::bytes(&KEY)), ("file", Input::bytes(bytes))],
    )
}

fn open_ok(
    comment: &'static str,
    flag: &'static str,
    covered: &Entries,
    extra: &Entries,
) -> TestCase {
    let bytes = file_with(&KEY, covered, extra, 0x0D);
    open_ok_case(open_case(comment, flag, "Ok", &bytes), covered)
}

/// The expected outputs of a file that opens.
fn open_ok_case(case: TestCase, covered: &Entries) -> TestCase {
    let mac = cx::mac(
        &KEY,
        &[preamble(0x0D, 0)[..16].to_vec(), cbor::map(covered)].concat(),
    );
    let value = |key: i64| {
        covered
            .iter()
            .find(|(k, _)| *k == key)
            .expect("field")
            .1
            .clone()
    };
    let seq = u64::from_be_bytes(be8(&value(-2)));
    case.with_extra_output("coveredMap", Input::Bytes(cbor::map(covered)))
        .with_extra_output("mac", Input::Bytes(mac.to_vec()))
        .with_extra_output("seq", Input::Text(seq.to_string()))
        .with_extra_output("payload", Input::Bytes(value(-7)))
}

/// Where the zeros of a padded file start: after the preamble, the map head of nine entries, the
/// key 7 and the head of a byte string with a four-byte length.
const PAD_AT: usize = 20 + 1 + 1 + 5;

/// A job file with `body_len` bytes after its preamble, made by an unknown non-critical key 7
/// (outside the MAC) holding zeros, written as the bytes before them, their count and the bytes
/// after them, so the vector file stays small. The preamble says `body_len`.
fn padded_file(body_len: usize) -> (Vec<u8>, usize, Vec<u8>) {
    let probe = 200_000;
    let build = |n: usize| {
        let extra = vec![(7, cbor::bstr(&vec![0; n]))];
        file_with(&KEY, &good(), &extra, 0x0D)
    };
    let base = build(probe);
    // The body grows by one byte for each byte of zeros while the length head keeps its size.
    let zeros = probe + (20 + body_len) - base.len();
    let file = build(zeros);
    assert_eq!(file.len(), 20 + body_len);
    assert!(file[PAD_AT..PAD_AT + zeros].iter().all(|b| *b == 0));
    assert_eq!(
        file[PAD_AT - 5],
        0x5a,
        "a byte string with a four-byte length"
    );
    (
        file[..PAD_AT].to_vec(),
        zeros,
        file[PAD_AT + zeros..].to_vec(),
    )
}

fn padded_case(
    comment: &'static str,
    expect: &'static str,
    (head, zeros, tail): (Vec<u8>, usize, Vec<u8>),
) -> TestCase {
    let case = TestCase::new(
        comment,
        &["BodyCap", "UnknownKey"],
        expect,
        vec![
            ("key", Input::bytes(&KEY)),
            ("fileHead", Input::Bytes(head)),
            (
                "fileZeros",
                Input::Int(i64::try_from(zeros).expect("small")),
            ),
            ("fileTail", Input::Bytes(tail)),
        ],
    );
    if expect == "Ok" {
        open_ok_case(case, &good())
    } else {
        case
    }
}

/// The value of an encoded unsigned integer as eight big-endian bytes (for the expected output).
fn be8(encoded: &[u8]) -> [u8; 8] {
    let (head, rest) = encoded.split_first().expect("a head");
    let value = match head & 0x1f {
        n @ 0..=23 => u64::from(n),
        24 => u64::from(rest[0]),
        25 => u64::from(u16::from_be_bytes([rest[0], rest[1]])),
        26 => u64::from(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]])),
        _ => u64::from_be_bytes(rest[..8].try_into().expect("eight bytes")),
    };
    value.to_be_bytes()
}

fn flip(file: &[u8], at: usize) -> Vec<u8> {
    let mut out = file.to_vec();
    out[at] ^= 1;
    out
}

/// `depth` maps nested in each other, the innermost empty.
fn nested(depth: usize) -> Vec<u8> {
    let mut out = cbor::map(&[]);
    for _ in 1..depth {
        out = cbor::map(&[(1, out)]);
    }
    out
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn open_tests() -> Vec<TestCase> {
    let g = good();
    let valid = file(&g);
    let mut tests = vec![open_ok("a valid job", "JobFile", &g, &Vec::new())];
    for kind in 1..=8 {
        tests.push(open_ok(
            "every job kind from 1 to 8",
            "JobKind",
            &with(&g, -6, cbor::uint(kind)),
            &Vec::new(),
        ));
    }
    tests.extend([
        open_ok(
            "the largest sequence number, times, epoch",
            "JobFile",
            &fields(
                &SENDER,
                u64::MAX,
                (u64::MAX - 1, u64::MAX),
                8,
                cbor::map(&[]),
            )
            .into_iter()
            .map(|(k, v)| {
                if k == -5 {
                    (k, cbor::uint(u64::from(u32::MAX)))
                } else {
                    (k, v)
                }
            })
            .collect(),
            &Vec::new(),
        ),
        open_ok(
            "an empty payload map",
            "JobFile",
            &with(&g, -7, cbor::map(&[])),
            &Vec::new(),
        ),
        open_ok(
            "a payload nested to the depth limit (the job map is level 1, the payload 2 to 8)",
            "Nesting",
            &with(&g, -7, nested(7)),
            &Vec::new(),
        ),
        open_case(
            "a payload one level deeper than the limit",
            "Nesting",
            "Limit",
            &file(&with(&g, -7, nested(8))),
        ),
        open_ok(
            "an unknown non-critical key outside the MAC is ignored (FS-20)",
            "UnknownKey",
            &g,
            &vec![(7, cbor::uint(1))],
        ),
        open_ok(
            "the reserved signature key 1 is ignored in format 0 and checks nothing",
            "ReservedSig",
            &g,
            &vec![(1, cbor::bstr(&[0; 64]))],
        ),
        open_ok(
            "a GREASE key of either sign is not critical",
            "UnknownKey",
            &g,
            &vec![(-0x0A0A, cbor::uint(1)), (0x0A0A, cbor::uint(1))],
        ),
        open_case(
            "an unknown critical key -9 beside a valid MAC",
            "UnknownKey",
            "UnknownCritical",
            &file_with(&KEY, &g, &vec![(-9, cbor::uint(1))], 0x0D),
        ),
        open_case(
            "an unknown critical key in the audience map",
            "UnknownKey",
            "UnknownCritical",
            &file(&with(
                &g,
                -4,
                cbor::map(&[
                    (-1, cbor::bstr(&VAULT)),
                    (-2, cbor::bstr(&RECIPIENT)),
                    (-3, cbor::uint(1)),
                ]),
            )),
        ),
        open_case(
            "a bad kind and an unknown critical key: the field is found first",
            "Order",
            "Schema",
            &file_with(
                &KEY,
                &with(&g, -6, cbor::uint(9)),
                &vec![(-9, cbor::uint(1))],
                0x0D,
            ),
        ),
    ]);
    // The MAC.
    tests.push(open_case(
        "a MAC under another key",
        "Mac",
        "Signature",
        &file_with(&OTHER_KEY, &g, &Vec::new(), 0x0D),
    ));
    for at in [valid.len() - 1, valid.len() - 32] {
        tests.push(open_case(
            "one bit of the MAC changed",
            "Mac",
            "Signature",
            &flip(&valid, at),
        ));
    }
    // Each field changed after the MAC was made.
    for (key, value, what) in [
        (-1, cbor::bstr(&[9; 16]), "the sender"),
        (-2, cbor::uint(6), "the sequence number"),
        (
            -3,
            cbor::array(&[cbor::uint(ISSUED), cbor::uint(EXPIRES + 1)]),
            "the expiry",
        ),
        (
            -4,
            cbor::map(&[(-1, cbor::bstr(&VAULT)), (-2, cbor::bstr(&[4; 16]))]),
            "the audience",
        ),
        (-5, cbor::uint(5), "the epoch"),
        (-6, cbor::uint(4), "the kind"),
        (-7, cbor::map(&[(1, cbor::uint(3))]), "the payload"),
    ] {
        let mut changed = g.clone();
        changed = with(&changed, key, value);
        let mac_of_good = &valid[valid.len() - 32..];
        let mut all = changed;
        all.push((-8, cbor::bstr(mac_of_good)));
        let body = cbor::map(&all);
        let bytes = [preamble(0x0D, body.len()), body].concat();
        let comment: &'static str = match what {
            "the sender" => "the sender changed after the MAC",
            "the sequence number" => "the sequence number changed after the MAC",
            "the expiry" => "the expiry changed after the MAC",
            "the audience" => "the audience changed after the MAC",
            "the epoch" => "the epoch changed after the MAC",
            "the kind" => "the kind changed after the MAC",
            _ => "the payload changed after the MAC",
        };
        tests.push(open_case(comment, "Mac", "Signature", &bytes));
    }
    // A MAC made the wrong way.
    let covered_with_mac = {
        let mut all = g.clone();
        all.push((-8, cbor::bstr(&[0; 32])));
        all
    };
    let wrong_input = |input: Vec<u8>| {
        let mac = cx::mac(&KEY, &input);
        let mut all = g.clone();
        all.push((-8, cbor::bstr(&mac)));
        let body = cbor::map(&all);
        [preamble(0x0D, body.len()), body].concat()
    };
    tests.extend([
        open_case(
            "a MAC over the map without the preamble",
            "MacInput",
            "Signature",
            &wrong_input(cbor::map(&g)),
        ),
        open_case(
            "a MAC over the whole preamble, body length included",
            "MacInput",
            "Signature",
            &{
                let body_len = cbor::map(&g).len() + 2 + 32 + 1;
                wrong_input([preamble(0x0D, body_len), cbor::map(&g)].concat())
            },
        ),
        open_case(
            "a MAC over the map with key -8 in it",
            "MacInput",
            "Signature",
            &wrong_input(
                [
                    preamble(0x0D, 0)[..16].to_vec(),
                    cbor::map(&covered_with_mac),
                ]
                .concat(),
            ),
        ),
        open_case(
            "a MAC under the preamble of another file type",
            "MacInput",
            "Signature",
            &wrong_input([preamble(0x0A, 0)[..16].to_vec(), cbor::map(&g)].concat()),
        ),
    ]);
    // Fields.
    let schema = |comment: &'static str, entries: Entries, expect: &'static str| {
        open_case(comment, "Field", expect, &file(&entries))
    };
    tests.extend([
        schema("kind 0", with(&g, -6, cbor::uint(0)), "Schema"),
        schema("kind 9", with(&g, -6, cbor::uint(9)), "Schema"),
        schema("kind 256", with(&g, -6, cbor::uint(256)), "Schema"),
        schema(
            "a kind that is not an integer",
            with(&g, -6, cbor::bstr(&[3])),
            "Schema",
        ),
        schema(
            "a payload that is an integer",
            with(&g, -7, cbor::uint(1)),
            "Schema",
        ),
        schema(
            "a payload that is a byte string",
            with(&g, -7, cbor::bstr(&[0xa0])),
            "Schema",
        ),
        schema(
            "a payload that is an array",
            with(&g, -7, cbor::array(&[])),
            "Schema",
        ),
        schema(
            "a payload that is null",
            with(&g, -7, cbor::null()),
            "Schema",
        ),
        schema(
            "sequence number 0",
            with(&g, -2, cbor::uint(0)),
            "ZeroValue",
        ),
        schema("epoch 0", with(&g, -5, cbor::uint(0)), "ZeroValue"),
        schema("epoch 2^32", with(&g, -5, cbor::uint(1 << 32)), "Schema"),
        schema(
            "an all-zero sender",
            with(&g, -1, cbor::bstr(&[0; 16])),
            "ZeroValue",
        ),
        schema(
            "a sender of 15 bytes",
            with(&g, -1, cbor::bstr(&[1; 15])),
            "Schema",
        ),
        schema(
            "a sender of 17 bytes",
            with(&g, -1, cbor::bstr(&[1; 17])),
            "Schema",
        ),
        schema(
            "an all-zero vault",
            with(
                &g,
                -4,
                cbor::map(&[(-1, cbor::bstr(&[0; 16])), (-2, cbor::bstr(&RECIPIENT))]),
            ),
            "ZeroValue",
        ),
        schema(
            "an all-zero recipient",
            with(
                &g,
                -4,
                cbor::map(&[(-1, cbor::bstr(&VAULT)), (-2, cbor::bstr(&[0; 16]))]),
            ),
            "ZeroValue",
        ),
        schema(
            "an audience without a recipient",
            with(&g, -4, cbor::map(&[(-1, cbor::bstr(&VAULT))])),
            "Schema",
        ),
        schema(
            "issued_at equal to expires_at",
            with(&g, -3, cbor::array(&[cbor::uint(2_000), cbor::uint(2_000)])),
            "Schema",
        ),
        schema(
            "issued_at after expires_at",
            with(&g, -3, cbor::array(&[cbor::uint(3_000), cbor::uint(2_000)])),
            "Schema",
        ),
        schema(
            "a lifetime of one item",
            with(&g, -3, cbor::array(&[cbor::uint(1_000)])),
            "Schema",
        ),
        schema(
            "a lifetime of three items",
            with(
                &g,
                -3,
                cbor::array(&[cbor::uint(1), cbor::uint(2), cbor::uint(3)]),
            ),
            "Schema",
        ),
    ]);
    for key in -7..=-1 {
        tests.push(open_case(
            "a field missing",
            "Field",
            "Schema",
            &file(&without(&g, key)),
        ));
    }
    tests.push(open_case("no MAC", "Mac", "Signature", &{
        let body = cbor::map(&g);
        [preamble(0x0D, body.len()), body].concat()
    }));
    let short_mac = {
        let mut all = g.clone();
        all.push((-8, cbor::bstr(&[7; 31])));
        let body = cbor::map(&all);
        [preamble(0x0D, body.len()), body].concat()
    };
    tests.push(open_case(
        "a MAC of 31 bytes",
        "Mac",
        "Signature",
        &short_mac,
    ));
    // The preamble and the document, in the order of FS-07 and FS-93.
    let body = valid[20..].to_vec();
    let bad_pre = |p: Pre| [p.bytes(), body.clone()].concat();
    let base = Pre {
        typ: 0x0D,
        body_len: u32::try_from(body.len()).expect("small"),
        ..Pre::KEYRING
    };
    tests.extend([
        open_case("a wrong magic", "Preamble", "Magic", &flip(&valid, 0)),
        open_case(
            "a file shorter than its preamble",
            "Preamble",
            "Truncated",
            &valid[..19],
        ),
        open_case(
            "another format version",
            "Preamble",
            "UnsupportedFormat",
            &bad_pre(Pre { fmt: 1, ..base }),
        ),
        open_case(
            "another suite",
            "Preamble",
            "UnsupportedSuite",
            &bad_pre(Pre { suite: 2, ..base }),
        ),
        open_case(
            "an unknown file type",
            "Preamble",
            "UnknownType",
            &bad_pre(Pre { typ: 0x1F, ..base }),
        ),
        open_case(
            "another struct version",
            "Preamble",
            "UnsupportedStruct",
            &bad_pre(Pre { sv: 2, ..base }),
        ),
        open_case(
            "flags set",
            "Preamble",
            "Flags",
            &bad_pre(Pre { flags: 1, ..base }),
        ),
        open_case(
            "a body length over the cap of 1 MiB",
            "Preamble",
            "Limit",
            &bad_pre(Pre {
                body_len: (1 << 20) + 1,
                ..base
            }),
        ),
        open_case(
            "a body shorter than declared",
            "Preamble",
            "Truncated",
            &valid[..valid.len() - 1],
        ),
        open_case(
            "a byte after the body",
            "Preamble",
            "TrailingBytes",
            &[valid.clone(), vec![0]].concat(),
        ),
        open_case(
            "a file of another type (a device state)",
            "Preamble",
            "NameMismatch",
            &file_with(&KEY, &g, &Vec::new(), 0x0A),
        ),
        open_case(
            "a body that is not deterministic CBOR (keys out of order)",
            "Document",
            "NonCanonical",
            &{
                let body = vec![0xa2, 0x20, 0x00, 0x01, 0x00];
                [preamble(0x0D, body.len()), body].concat()
            },
        ),
        open_case("a body that is not a map", "Document", "Schema", &{
            let body = cbor::array(&[]);
            [preamble(0x0D, body.len()), body].concat()
        }),
        open_case("an empty body", "Document", "Truncated", &preamble(0x0D, 0)),
    ]);
    // The MAC comes before the fields, whatever is missing (FS-86, FS-93).
    let no_mac_body = |entries: &Entries, mac: Option<Vec<u8>>| {
        let mut all = entries.clone();
        all.extend(mac.map(|mac| (-8, cbor::bstr(&mac))));
        let body = cbor::map(&all);
        [preamble(0x0D, body.len()), body].concat()
    };
    tests.extend([
        open_case(
            "a MAC of 33 bytes",
            "Mac",
            "Signature",
            &no_mac_body(&g, Some(vec![7; 33])),
        ),
        open_case(
            "a field missing and no MAC: the MAC comes first",
            "Order",
            "Signature",
            &no_mac_body(&without(&g, -5), None),
        ),
        open_case(
            "a field missing and a MAC of 31 bytes: the MAC comes first",
            "Order",
            "Signature",
            &no_mac_body(&without(&g, -5), Some(vec![7; 31])),
        ),
    ]);
    // The body cap of the type (FS-07), at its value and one above, with the bytes after the
    // preamble that many.
    tests.push(padded_case(
        "a body of exactly 2^20 bytes, the cap of the type",
        "Ok",
        padded_file(1 << 20),
    ));
    tests.push(padded_case(
        "a body of 2^20 + 1 bytes, one over the cap",
        "Limit",
        padded_file((1 << 20) + 1),
    ));
    tests
}

fn accept_case(
    comment: &'static str,
    flag: &'static str,
    expect: &'static str,
    (key, bytes): (&[u8; 32], &[u8]),
    (vault, recipient): (&[u8; 16], &[u8; 16]),
    (now, last): (u64, u64),
) -> TestCase {
    TestCase::new(
        comment,
        &[flag],
        expect,
        vec![
            ("key", Input::bytes(key)),
            ("file", Input::bytes(bytes)),
            ("vault", Input::bytes(vault)),
            ("recipient", Input::bytes(recipient)),
            ("now", Input::Text(now.to_string())),
            ("lastSeq", Input::Text(last.to_string())),
        ],
    )
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn accept_tests() -> Vec<TestCase> {
    let valid = file(&good());
    let ok = (&KEY, valid.as_slice());
    let to = (&VAULT, &RECIPIENT);
    let other_vault = [8u8; 16];
    let other_recipient = [9u8; 16];
    vec![
        accept_case(
            "a job in its window, no sequence number seen",
            "Accepted",
            "Ok",
            ok,
            to,
            (1_500, 0),
        ),
        accept_case(
            "the sender's last is just below",
            "Replay",
            "Ok",
            ok,
            to,
            (1_500, SEQ - 1),
        ),
        accept_case(
            "the last is the job's own sequence number",
            "Replay",
            "Replay",
            ok,
            to,
            (1_500, SEQ),
        ),
        accept_case(
            "the last is above",
            "Replay",
            "Replay",
            ok,
            to,
            (1_500, SEQ + 100),
        ),
        accept_case(
            "the last is the largest number",
            "Replay",
            "Replay",
            ok,
            to,
            (1_500, u64::MAX),
        ),
        accept_case(
            "the first second of the window",
            "Expiry",
            "Ok",
            ok,
            to,
            (ISSUED, 0),
        ),
        accept_case(
            "before the job was issued",
            "Expiry",
            "Ok",
            ok,
            to,
            (ISSUED - 1, 0),
        ),
        accept_case(
            "the last second before expiry",
            "Expiry",
            "Ok",
            ok,
            to,
            (EXPIRES - 1, 0),
        ),
        accept_case(
            "the second of expiry",
            "Expiry",
            "Expired",
            ok,
            to,
            (EXPIRES, 0),
        ),
        accept_case(
            "long after expiry",
            "Expiry",
            "Expired",
            ok,
            to,
            (u64::MAX, 0),
        ),
        accept_case(
            "another vault",
            "Audience",
            "Audience",
            ok,
            (&other_vault, &RECIPIENT),
            (1_500, 0),
        ),
        accept_case(
            "another recipient",
            "Audience",
            "Audience",
            ok,
            (&VAULT, &other_recipient),
            (1_500, 0),
        ),
        accept_case(
            "expired and replayed: expired comes first",
            "Order",
            "Expired",
            ok,
            to,
            (EXPIRES, SEQ),
        ),
        accept_case(
            "another vault and expired: the audience comes first",
            "Order",
            "Audience",
            ok,
            (&other_vault, &RECIPIENT),
            (EXPIRES, 0),
        ),
        accept_case(
            "another recipient and replayed: the audience comes first",
            "Order",
            "Audience",
            ok,
            (&VAULT, &other_recipient),
            (1_500, SEQ),
        ),
        accept_case(
            "a bad MAC, another vault, expired and replayed: the MAC comes first",
            "Order",
            "Signature",
            (&OTHER_KEY, valid.as_slice()),
            (&other_vault, &RECIPIENT),
            (EXPIRES, SEQ),
        ),
        accept_case(
            "a forged job with a huge sequence number and a bad MAC is not a replay of anything",
            "Order",
            "Signature",
            (
                &KEY,
                file_with(
                    &OTHER_KEY,
                    &fields(&SENDER, u64::MAX, (ISSUED, EXPIRES), 3, cbor::map(&[])),
                    &Vec::new(),
                    0x0D,
                )
                .as_slice(),
            ),
            to,
            (1_500, 0),
        ),
    ]
}

fn name_tests() -> Vec<TestCase> {
    let valid = file(&good());
    let case = |comment: &'static str, expect: &'static str, sender: &[u8; 16], seq: u64| {
        TestCase::new(
            comment,
            &["Name"],
            expect,
            vec![
                ("key", Input::bytes(&KEY)),
                ("file", Input::bytes(&valid)),
                ("nameSender", Input::bytes(sender)),
                ("nameSeq", Input::Text(seq.to_string())),
            ],
        )
    };
    vec![
        case(
            "the name carries the sender and sequence number",
            "Ok",
            &SENDER,
            SEQ,
        ),
        case(
            "a valid job under another sequence number",
            "NameMismatch",
            &SENDER,
            SEQ + 1,
        ),
        case(
            "a valid job under another sender",
            "NameMismatch",
            &[7; 16],
            SEQ,
        ),
    ]
}

/// The bodies of jobs for the fuzz target's second mode: the canonical map of keys -1 to -7,
/// which the target gives a MAC.
pub(crate) fn covered_maps() -> Vec<(&'static str, Vec<u8>)> {
    let g = good();
    vec![
        ("good", cbor::map(&g)),
        ("kind-9", cbor::map(&with(&g, -6, cbor::uint(9)))),
        ("payload-array", cbor::map(&with(&g, -7, cbor::array(&[])))),
        ("seq-zero", cbor::map(&with(&g, -2, cbor::uint(0)))),
        (
            "window-empty",
            cbor::map(&with(&g, -3, cbor::array(&[cbor::uint(2), cbor::uint(2)]))),
        ),
        ("no-audience", cbor::map(&without(&g, -4))),
        ("deep-payload", cbor::map(&with(&g, -7, nested(7)))),
    ]
}

#[allow(clippy::too_many_lines, reason = "one table of notes")]
pub(crate) fn set() -> VectorSet {
    VectorSet {
        file: "tv-18-queue-envelope.json",
        set: "TV-18",
        structure: "queue-job",
        seed: None,
        extra: vec![(
            "world",
            "K_queue [0x18;32] (another key [0x19;32]); vault [1;16]; sender [2;16]; recipient [3;16]; the job of the first case is sequence number 5, issued at 1000, expiring at 2000, epoch 4, kind 3 (scrub), payload {1: 2}",
        )],
        notes: vec![
            (
                "JobFile",
                &["FS-86", "M-12", "T-24"],
                "A queue job: preamble, the map of keys -1 to -8, the MAC of preamble[0..16] and the canonical map of keys -1 to -7.",
            ),
            (
                "JobKind",
                &["FS-86", "M-12"],
                "Job kinds 1 to 8; any other code is Schema.",
            ),
            (
                "Mac",
                &["FS-86", "FS-15", "M-12", "T-24"],
                "A MAC under another key, a changed MAC byte, a field changed after the MAC, or a MAC that is missing or not 32 bytes is Signature, found before any field is read.",
            ),
            (
                "MacInput",
                &["FS-86", "FS-13", "M-37", "T-83"],
                "What the MAC covers: preamble[0..16] and the canonical map of keys -1 to -7, no more and no less.",
            ),
            (
                "Field",
                &["FS-86", "FS-03", "FS-04", "FS-10", "T-24"],
                "A field that is missing, of the wrong type or size, or zero is Schema or ZeroValue, once the MAC holds (a MAC over the keys that are there).",
            ),
            (
                "Order",
                &["FS-86", "FS-93", "M-12", "T-52"],
                "Two faults at once: the MAC, then the fields, then the audience, then the expiry, then the replay window decide, in that order.",
            ),
            (
                "UnknownKey",
                &["FS-20", "FS-22", "FS-86", "T-39"],
                "An unknown critical key is refused; unknown non-critical and GREASE keys are ignored and are not under the MAC.",
            ),
            (
                "ReservedSig",
                &["FS-86", "FS-20", "M-12"],
                "The reserved signature key 1 (signed events, a later item) is ignored in format 0.",
            ),
            (
                "BodyCap",
                &["FS-07", "FS-11", "T-39", "T-102"],
                "A job file whose body is exactly the cap of its type, 2^20 bytes, opens; one byte more is Limit, found from the preamble before the body is read. The file is given as the bytes before an unknown key's zeros, their count and the bytes after them.",
            ),
            (
                "Nesting",
                &["FS-11", "T-39"],
                "The depth limit of CBOR applies to the payload inside the job.",
            ),
            (
                "Preamble",
                &["FS-06", "FS-07", "FS-93", "T-39"],
                "The preamble checks of a job file, in the order of FS-07.",
            ),
            (
                "Document",
                &["FS-08", "FS-93", "T-83"],
                "A body that is not deterministic CBOR or not a map.",
            ),
            (
                "Accepted",
                &["FS-86", "M-12"],
                "A job addressed to this vault and recipient, in its window, above the last sequence number.",
            ),
            (
                "Replay",
                &["FS-86", "M-12", "T-24", "T-52"],
                "A sequence number at or below the highest accepted from the sender is Replay.",
            ),
            (
                "Expiry",
                &["FS-86", "M-12", "T-52"],
                "A job is expired from expires_at on; it is not refused before issued_at (the clock is only roughly right).",
            ),
            (
                "Audience",
                &["FS-86", "M-12", "T-52"],
                "A job for another vault or recipient is Audience.",
            ),
            (
                "Name",
                &["FS-92", "FS-86", "T-52"],
                "The sender and sequence number in a file's name must be those in the file: a valid job renamed to dodge the window is NameMismatch.",
            ),
        ],
        groups: vec![
            ("JobOpen", open_tests()),
            ("JobAccept", accept_tests()),
            ("JobName", name_tests()),
        ],
    }
}

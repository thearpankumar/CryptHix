//! TV-25: the records of the guard that kind 8 (`GuardAlert`) entries hold (format spec 15,
//! v0.59, A6, A16): the canaries a vault holds, subtype 2, `{-1 2, -2 [path hashes]}`, and the
//! guard's state, subtype 3, `{-1 3, -2 learning started, -3 [exception hashes]}`.
//!
//! Written from the spec with this crate's own CBOR writer, never the code of `crypthix-log`.
//! A `CanarySet` test is the details' CBOR and what a read answers: `Ok` with the number of
//! hashes, or the first error of the rules in the order of FS-93.

use crate::cbor::{array, bstr, map, map_in_order, uint};
use crate::test_case::{Input, TestCase};
use crate::vector_set::VectorSet;

/// The hash made of `fill` repeated 32 times: sorted by its fill.
fn hash(fill: u8) -> Vec<u8> {
    bstr(&[fill; 32])
}

fn hashes(fills: &[u8]) -> Vec<u8> {
    array(&fills.iter().map(|f| hash(*f)).collect::<Vec<_>>())
}

fn details(subtype: u64, list: Vec<u8>) -> Vec<u8> {
    map(&[(-1, uint(subtype)), (-2, list)])
}

fn case(
    comment: &'static str,
    flag: &'static str,
    expect: &'static str,
    cbor: Vec<u8>,
) -> TestCase {
    TestCase::new(
        comment,
        &[flag],
        expect,
        vec![("details", Input::Bytes(cbor))],
    )
}

fn reads(comment: &'static str, fills: &[u8]) -> TestCase {
    case(comment, "Valid", "Ok", details(2, hashes(fills))).with_extra_output(
        "hashes",
        Input::Int(i64::try_from(fills.len()).unwrap_or(0)),
    )
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn tests() -> Vec<TestCase> {
    let many: Vec<u8> = (1..=33).collect();
    let mut non_minimal = details(2, hashes(&[1]));
    // The subtype 2 written as 0x18 0x02 instead of 0x02.
    non_minimal.splice(2..3, [0x18, 0x02]);
    let mut indefinite = vec![0xa2, 0x20, 0x02, 0x21, 0x9f];
    indefinite.extend(hash(1));
    indefinite.push(0xff);
    let mut critical = details(2, hashes(&[1]));
    critical[0] = 0xa3;
    critical.extend_from_slice(&[0x22, 0x01]);
    let mut ordinary = details(2, hashes(&[1]));
    ordinary[0] = 0xa3;
    ordinary.splice(1..1, [0x05, 0x01]);
    vec![
        reads("no canary", &[]),
        reads("one canary", &[1]),
        reads("two canaries", &[1, 2]),
        reads(
            "32 canaries, the most a record names",
            &(1..=32).collect::<Vec<u8>>(),
        ),
        case(
            "33 hashes: refused at the 33rd",
            "Cap",
            "Limit",
            details(2, hashes(&many)),
        ),
        case(
            "33 hashes, the first of 31 bytes: the count decides first",
            "Cap",
            "Schema",
            details(
                2,
                array(&{
                    let mut all: Vec<Vec<u8>> = many.iter().map(|f| hash(*f)).collect();
                    all[0] = bstr(&[1; 31]);
                    all
                }),
            ),
        ),
        case(
            "hashes out of order",
            "Order",
            "Schema",
            details(2, hashes(&[2, 1])),
        ),
        case(
            "the same hash twice",
            "Order",
            "Schema",
            details(2, hashes(&[1, 1])),
        ),
        case(
            "a hash of 31 bytes",
            "Shape",
            "Schema",
            details(2, array(&[bstr(&[1; 31])])),
        ),
        case(
            "a hash of 33 bytes",
            "Shape",
            "Schema",
            details(2, array(&[bstr(&[1; 33])])),
        ),
        case(
            "a hash that is text",
            "Shape",
            "Schema",
            details(2, array(&[vec![0x61, b'a']])),
        ),
        case(
            "subtype 1 (a deny summary) is no set",
            "Shape",
            "Schema",
            details(1, hashes(&[1])),
        ),
        case("subtype 3", "Shape", "Schema", details(3, hashes(&[1]))),
        case(
            "the list is a byte string",
            "Shape",
            "Schema",
            map(&[(-1, uint(2)), (-2, bstr(&[1; 32]))]),
        ),
        case("no list", "Shape", "Schema", map(&[(-1, uint(2))])),
        case("no subtype", "Shape", "Schema", map(&[(-2, hashes(&[1]))])),
        case(
            "an unknown critical key",
            "Canonical",
            "UnknownCritical",
            critical,
        ),
        case(
            "an unknown ordinary key is ignored",
            "Canonical",
            "Ok",
            ordinary,
        )
        .with_extra_output("hashes", Input::Int(1)),
        case(
            "keys out of order",
            "Canonical",
            "NonCanonical",
            map_in_order(&[(-2, hashes(&[1])), (-1, uint(2))]),
        ),
        case(
            "a subtype in two bytes",
            "Canonical",
            "NonCanonical",
            non_minimal,
        ),
        case(
            "a list of indefinite length",
            "Canonical",
            "NonCanonical",
            indefinite,
        ),
        case(
            "a byte after the map",
            "Canonical",
            "TrailingBytes",
            [details(2, hashes(&[1])), vec![0]].concat(),
        ),
    ]
}

fn state_details(subtype: u64, started: Vec<u8>, list: Vec<u8>) -> Vec<u8> {
    map(&[(-1, uint(subtype)), (-2, started), (-3, list)])
}

fn state_reads(comment: &'static str, started: u64, fills: &[u8]) -> TestCase {
    case(
        comment,
        "Valid",
        "Ok",
        state_details(3, uint(started), hashes(fills)),
    )
    .with_extra_output(
        "hashes",
        Input::Int(i64::try_from(fills.len()).unwrap_or(0)),
    )
    .with_extra_output("started", Input::Int(i64::try_from(started).unwrap_or(0)))
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn state_tests() -> Vec<TestCase> {
    let many: Vec<u8> = (1..=33).collect();
    let started = 1_800_000_000;
    let good = || state_details(3, uint(started), hashes(&[1]));
    let mut non_minimal = good();
    non_minimal.splice(2..3, [0x18, 0x03]);
    let mut critical = good();
    critical[0] = 0xa4;
    critical.extend_from_slice(&[0x23, 0x01]);
    let mut ordinary = good();
    ordinary[0] = 0xa4;
    ordinary.splice(1..1, [0x05, 0x01]);
    vec![
        state_reads("no exception", started, &[]),
        state_reads("one exception", started, &[1]),
        state_reads(
            "32 exceptions, the most a record names",
            started,
            &(1..=32).collect::<Vec<u8>>(),
        ),
        state_reads("a start in the far future", 1 << 62, &[1, 2]),
        state_reads("a start of one second", 1, &[]),
        case(
            "33 hashes: refused at the 33rd",
            "Cap",
            "Limit",
            state_details(3, uint(started), hashes(&many)),
        ),
        case(
            "33 hashes, the first of 31 bytes: the count decides first",
            "Cap",
            "Schema",
            state_details(
                3,
                uint(started),
                array(&{
                    let mut all: Vec<Vec<u8>> = many.iter().map(|f| hash(*f)).collect();
                    all[0] = bstr(&[1; 31]);
                    all
                }),
            ),
        ),
        case(
            "hashes out of order",
            "Order",
            "Schema",
            state_details(3, uint(started), hashes(&[2, 1])),
        ),
        case(
            "the same hash twice",
            "Order",
            "Schema",
            state_details(3, uint(started), hashes(&[1, 1])),
        ),
        case(
            "a start of zero",
            "Shape",
            "Schema",
            state_details(3, uint(0), hashes(&[1])),
        ),
        case(
            "a start that is text",
            "Shape",
            "Schema",
            state_details(3, vec![0x61, b'a'], hashes(&[1])),
        ),
        case(
            "a hash of 31 bytes",
            "Shape",
            "Schema",
            state_details(3, uint(started), array(&[bstr(&[1; 31])])),
        ),
        case(
            "subtype 2 (a canary set) is no state",
            "Shape",
            "Schema",
            state_details(2, uint(started), hashes(&[1])),
        ),
        case(
            "no start",
            "Shape",
            "Schema",
            map(&[(-1, uint(3)), (-3, hashes(&[1]))]),
        ),
        case(
            "no list",
            "Shape",
            "Schema",
            map(&[(-1, uint(3)), (-2, uint(started))]),
        ),
        case(
            "an unknown critical key",
            "Canonical",
            "UnknownCritical",
            critical,
        ),
        case(
            "an unknown ordinary key is ignored",
            "Canonical",
            "Ok",
            ordinary,
        )
        .with_extra_output("hashes", Input::Int(1))
        .with_extra_output("started", Input::Int(started.cast_signed())),
        case(
            "keys out of order",
            "Canonical",
            "NonCanonical",
            map_in_order(&[(-2, uint(started)), (-1, uint(3)), (-3, hashes(&[1]))]),
        ),
        case(
            "a subtype in two bytes",
            "Canonical",
            "NonCanonical",
            non_minimal,
        ),
        case(
            "a byte after the map",
            "Canonical",
            "TrailingBytes",
            [good(), vec![0]].concat(),
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    VectorSet {
        file: "tv-25-canary-set.json",
        set: "TV-25",
        structure: "guard-records",
        seed: None,
        extra: vec![(
            "limits",
            "at most 32 hashes of 32 bytes, strictly increasing; the details of a kind 8 entry of subtype 2 (canaries) or 3 (learning start and exceptions, a start of at least 1)",
        )],
        notes: vec![
            (
                "Valid",
                &["FS-84", "M-110", "T-160"],
                "A set that reads, with the number of hashes it names.",
            ),
            (
                "Cap",
                &["FS-11", "M-110", "T-160"],
                "32 hashes read; a 33rd is refused when it is reached, before its bytes are looked at.",
            ),
            (
                "Order",
                &["FS-93", "M-110", "T-160"],
                "Hashes are strictly increasing, so a canary is named once.",
            ),
            (
                "Shape",
                &["FS-10", "FS-93", "M-110"],
                "Subtype 2 and a list of byte strings of 32 bytes; both keys are required.",
            ),
            (
                "Canonical",
                &["FS-08", "FS-20", "M-110"],
                "Shortest heads, sorted keys, definite lengths, an unknown negative key refused and an unknown positive one ignored.",
            ),
        ],
        groups: vec![("CanarySet", tests()), ("GuardState", state_tests())],
    }
}

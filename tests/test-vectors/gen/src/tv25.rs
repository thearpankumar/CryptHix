//! TV-25: the records of the guard that kind 8 (`GuardAlert`) entries hold (format spec 15,
//! v0.59, A6, A16): the canaries a vault holds, subtype 2, `{-1 2, -2 [path hashes]}`, and the
//! guard's state, subtype 3, `{-1 3, -2 learning started, -3 [exception hashes]}`.
//!
//! The third group is the details of a kind 12 (`Restore`) entry (v0.63, U3): `{-1 snapshot,
//! -2 scope, -3 presence, -4 changes, -5 collisions, -6 kept, -7 flagged, -8 [flagged path
//! hashes], [-9 offender], [-10 pinned]}`.
//!
//! The fourth group is the details of a kind 11 (`Incident`) entry (A15): an open record
//! `{-1 1, -2 trigger, -3 offender, -4 first anomaly, -5 alerts, [-6 clean], [-7 pinned]}` or a
//! close record `{-1 2, -2 incident, -3 presence, -4 actions, -5 [action entries]}`.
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

/// A kind 12 record from the spec: the values of keys -1 to -10, any of which a case replaces
/// or leaves out.
fn restore(replace: &[(i64, Vec<u8>)], leave_out: &[i64]) -> Vec<u8> {
    let mut fields: Vec<(i64, Vec<u8>)> = vec![
        (-1, uint(7)),
        (-2, uint(1)),
        (-3, uint(1)),
        (-4, uint(500)),
        (-5, uint(2)),
        (-6, uint(40)),
        (-7, uint(2)),
        (-8, hashes(&[1, 2])),
        (-9, hash(9)),
    ];
    for (key, value) in replace {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some(field) => field.1.clone_from(value),
            None => fields.push((*key, value.clone())),
        }
    }
    fields.retain(|(k, _)| !leave_out.contains(k));
    map(&fields)
}

fn restore_reads(comment: &'static str, details: Vec<u8>, hashes_named: i64) -> TestCase {
    case(comment, "Valid", "Ok", details)
        .with_extra_output("hashes", Input::Int(hashes_named))
        .with_extra_output("snapshot", Input::Int(7))
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn restore_tests() -> Vec<TestCase> {
    let many: Vec<u8> = (1..=33).collect();
    let thirty_two: Vec<u8> = (1..=32).collect();
    let mut non_minimal = restore(&[], &[]);
    // The snapshot 7 written as 0x18 0x07 instead of 0x07.
    let at = non_minimal
        .windows(2)
        .position(|w| w == [0x20, 0x07])
        .map_or(0, |i| i + 1);
    non_minimal.splice(at..=at, [0x18, 0x07]);
    let mut critical = restore(&[], &[]);
    critical[0] += 1;
    critical.extend_from_slice(&[0x2a, 0x01]);
    let mut ordinary = restore(&[], &[]);
    ordinary[0] += 1;
    ordinary.splice(1..1, [0x05, 0x01]);
    let mut indefinite = restore(&[], &[-8, -9]);
    indefinite[0] += 1;
    indefinite.extend_from_slice(&[0x37, 0x9f]);
    indefinite.extend(hash(1));
    indefinite.push(0xff);
    vec![
        restore_reads(
            "the affected files, no list, no offender, no pin",
            restore(&[(-7, uint(0)), (-8, hashes(&[]))], &[-9]),
            0,
        ),
        restore_reads("two flagged hashes and an offender", restore(&[], &[]), 2),
        restore_reads(
            "the whole vault with polkit, an offender and the pin",
            restore(&[(-2, uint(2)), (-3, uint(2)), (-10, uint(12))], &[]),
            2,
        ),
        restore_reads(
            "32 flagged hashes, the most a record names, of a count of 5000",
            restore(&[(-7, uint(5_000)), (-8, hashes(&thirty_two))], &[]),
            32,
        ),
        case(
            "33 hashes: refused at the 33rd",
            "Cap",
            "Limit",
            restore(&[(-7, uint(33)), (-8, hashes(&many))], &[]),
        ),
        case(
            "hashes out of order",
            "Order",
            "Schema",
            restore(&[(-8, hashes(&[2, 1]))], &[]),
        ),
        case(
            "the same hash twice",
            "Order",
            "Schema",
            restore(&[(-8, hashes(&[1, 1]))], &[]),
        ),
        case(
            "more hashes listed than the count says",
            "Count",
            "Schema",
            restore(&[(-7, uint(1))], &[]),
        ),
        case(
            "a snapshot of 0",
            "Shape",
            "Schema",
            restore(&[(-1, uint(0))], &[]),
        ),
        case(
            "a scope of 0",
            "Shape",
            "Schema",
            restore(&[(-2, uint(0))], &[]),
        ),
        case(
            "a scope of 3",
            "Shape",
            "Schema",
            restore(&[(-2, uint(3))], &[]),
        ),
        case(
            "no presence (0)",
            "Shape",
            "Schema",
            restore(&[(-3, uint(0))], &[]),
        ),
        case(
            "presence 3",
            "Shape",
            "Schema",
            restore(&[(-3, uint(3))], &[]),
        ),
        case(
            "a pinned snapshot of 0",
            "Shape",
            "Schema",
            restore(&[(-10, uint(0))], &[]),
        ),
        case(
            "a hash of 31 bytes",
            "Shape",
            "Schema",
            restore(&[(-8, array(&[bstr(&[1; 31])]))], &[]),
        ),
        case(
            "an offender of 33 bytes",
            "Shape",
            "Schema",
            restore(&[(-9, bstr(&[9; 33]))], &[]),
        ),
        case("no list of hashes", "Shape", "Schema", restore(&[], &[-8])),
        case("no snapshot", "Shape", "Schema", restore(&[], &[-1])),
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
        .with_extra_output("hashes", Input::Int(2))
        .with_extra_output("snapshot", Input::Int(7)),
        case(
            "keys out of order",
            "Canonical",
            "NonCanonical",
            map_in_order(&[(-2, uint(1)), (-1, uint(7))]),
        ),
        case(
            "a snapshot in two bytes",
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
            [restore(&[], &[]), vec![0]].concat(),
        ),
    ]
}

/// A kind 11 open record from the spec: keys -1 to -7, any of which a case replaces or leaves out.
fn incident_open(replace: &[(i64, Vec<u8>)], leave_out: &[i64]) -> Vec<u8> {
    let mut fields: Vec<(i64, Vec<u8>)> = vec![
        (-1, uint(1)),
        (-2, uint(1)),
        (-3, hash(9)),
        (-4, uint(1_700_000_000)),
        (-5, uint(4)),
        (-6, uint(3)),
        (-7, uint(5)),
    ];
    for (key, value) in replace {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some(field) => field.1.clone_from(value),
            None => fields.push((*key, value.clone())),
        }
    }
    fields.retain(|(k, _)| !leave_out.contains(k));
    map(&fields)
}

/// A kind 11 close record from the spec: incident 40, passphrase, rollback and unfreeze (1 and 8)
/// and the entries 41 and 43.
fn incident_close(replace: &[(i64, Vec<u8>)], leave_out: &[i64]) -> Vec<u8> {
    let mut fields: Vec<(i64, Vec<u8>)> = vec![
        (-1, uint(2)),
        (-2, uint(40)),
        (-3, uint(1)),
        (-4, uint(9)),
        (-5, array(&[uint(41), uint(43)])),
    ];
    for (key, value) in replace {
        match fields.iter_mut().find(|(k, _)| k == key) {
            Some(field) => field.1.clone_from(value),
            None => fields.push((*key, value.clone())),
        }
    }
    fields.retain(|(k, _)| !leave_out.contains(k));
    map(&fields)
}

fn incident_reads(comment: &'static str, details: Vec<u8>, record: i64, number: i64) -> TestCase {
    case(comment, "Valid", "Ok", details)
        .with_extra_output("record", Input::Int(record))
        .with_extra_output("number", Input::Int(number))
}

fn seqs(first: u64, count: u64) -> Vec<u8> {
    array(&(first..first + count).map(uint).collect::<Vec<_>>())
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn incident_tests() -> Vec<TestCase> {
    let mut non_minimal = incident_close(&[], &[]);
    // The presence 1 written as 0x18 0x01 instead of 0x01.
    let at = non_minimal
        .windows(2)
        .position(|w| w == [0x22, 0x01])
        .map_or(0, |i| i + 1);
    non_minimal.splice(at..=at, [0x18, 0x01]);
    let mut critical = incident_close(&[], &[]);
    critical[0] += 1;
    critical.extend_from_slice(&[0x2a, 0x01]);
    let mut ordinary = incident_close(&[], &[]);
    ordinary[0] += 1;
    ordinary.splice(1..1, [0x05, 0x01]);
    let mut indefinite = incident_close(&[], &[-5]);
    indefinite[0] += 1;
    indefinite.extend_from_slice(&[0x24, 0x9f, 0x18, 0x29, 0xff]);
    vec![
        incident_reads(
            "opened by a freeze, with a clean snapshot and a pin",
            incident_open(&[], &[]),
            1,
            1_700_000_000,
        ),
        incident_reads(
            "opened by alerts, with no clean snapshot and no pin",
            incident_open(&[(-2, uint(2))], &[-6, -7]),
            1,
            1_700_000_000,
        ),
        incident_reads(
            "closed with two entries, rollback and unfreeze",
            incident_close(&[], &[]),
            2,
            40,
        ),
        incident_reads(
            "closed with no action and no entry",
            incident_close(&[(-4, uint(0)), (-5, array(&[]))], &[]),
            2,
            40,
        ),
        incident_reads(
            "closed with all four actions",
            incident_close(&[(-4, uint(15))], &[]),
            2,
            40,
        ),
        incident_reads(
            "closed with 16 entries (the cap)",
            incident_close(&[(-5, seqs(41, 16))], &[]),
            2,
            40,
        ),
        case(
            "closed with 17 entries",
            "Cap",
            "Limit",
            incident_close(&[(-5, seqs(41, 17))], &[]),
        ),
        case(
            "entries out of order",
            "Order",
            "Schema",
            incident_close(&[(-5, array(&[uint(43), uint(41)]))], &[]),
        ),
        case(
            "an entry repeated",
            "Order",
            "Schema",
            incident_close(&[(-5, array(&[uint(41), uint(41)]))], &[]),
        ),
        case(
            "the first entry is not after the incident",
            "Order",
            "Schema",
            incident_close(&[(-5, array(&[uint(40)]))], &[]),
        ),
        case(
            "an incident of 0",
            "Shape",
            "Schema",
            incident_close(&[(-2, uint(0))], &[]),
        ),
        case(
            "presence none",
            "Shape",
            "Schema",
            incident_close(&[(-3, uint(0))], &[]),
        ),
        case(
            "presence 3",
            "Shape",
            "Schema",
            incident_close(&[(-3, uint(3))], &[]),
        ),
        case(
            "an action set of 16",
            "Shape",
            "Schema",
            incident_close(&[(-4, uint(16))], &[]),
        ),
        case(
            "a record kind of 3",
            "Shape",
            "Schema",
            incident_open(&[(-1, uint(3))], &[]),
        ),
        case(
            "a trigger of 0",
            "Shape",
            "Schema",
            incident_open(&[(-2, uint(0))], &[]),
        ),
        case(
            "a trigger of 3",
            "Shape",
            "Schema",
            incident_open(&[(-2, uint(3))], &[]),
        ),
        case(
            "a first anomaly of 0",
            "Shape",
            "Schema",
            incident_open(&[(-4, uint(0))], &[]),
        ),
        case(
            "a clean snapshot of 0",
            "Shape",
            "Schema",
            incident_open(&[(-6, uint(0))], &[]),
        ),
        case(
            "no alert counted",
            "Shape",
            "Schema",
            incident_open(&[(-5, uint(0))], &[]),
        ),
        case(
            "a pinned snapshot of 0",
            "Shape",
            "Schema",
            incident_open(&[(-7, uint(0))], &[]),
        ),
        case(
            "no first anomaly",
            "Shape",
            "Schema",
            incident_open(&[], &[-4]),
        ),
        case(
            "no alert count",
            "Shape",
            "Schema",
            incident_open(&[], &[-5]),
        ),
        case(
            "an offender of 31 bytes",
            "Shape",
            "Schema",
            incident_open(&[(-3, bstr(&[9; 31]))], &[]),
        ),
        case("no offender", "Shape", "Schema", incident_open(&[], &[-3])),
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
        .with_extra_output("record", Input::Int(2))
        .with_extra_output("number", Input::Int(40)),
        case(
            "keys out of order",
            "Canonical",
            "NonCanonical",
            map_in_order(&[(-2, uint(1)), (-1, uint(2))]),
        ),
        case(
            "presence in two bytes",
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
            [incident_close(&[], &[]), vec![0]].concat(),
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
            "at most 32 hashes of 32 bytes, strictly increasing; the details of a kind 8 entry of subtype 2 (canaries) or 3 (learning start and exceptions, a start of at least 1), and of a kind 11 entry (an incident opened: a trigger 1 or 2, the offender, a first anomaly and a count of alerts, both from 1, a clean snapshot and a pin from 1 when named; or closed: the incident, presence 1 or 2, at most 15 as the set of actions, at most 16 entries strictly increasing and after the incident) and of a kind 12 entry (a rollback: the snapshot from 1, the scope 1 or 2, presence 1 or 2, the counts, at most 32 flagged path hashes no more than the count, the offender and the pinned snapshot)",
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
                "Count",
                &["FS-84", "M-47"],
                "The list names at most as many paths as the count says were flagged.",
            ),
            (
                "Canonical",
                &["FS-08", "FS-20", "M-110"],
                "Shortest heads, sorted keys, definite lengths, an unknown negative key refused and an unknown positive one ignored.",
            ),
        ],
        groups: vec![
            ("CanarySet", tests()),
            ("GuardState", state_tests()),
            ("RestoreRecord", restore_tests()),
            ("IncidentRecord", incident_tests()),
        ],
    }
}

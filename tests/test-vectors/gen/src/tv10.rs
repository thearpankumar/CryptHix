//! TV-10: storage tables and references (FS-58, format spec 10.5).
//!
//! Every byte comes from this crate's own reading of the format spec: the CBOR from [`cbor`], the
//! keys, AADs, nonces and seals from [`cx`], the packs and shards from the TV-11 and TV-12
//! builders. Seven groups: `StructureParse` (the CDDL of `ref`, `manifest-ref`, `pack-record`,
//! `located-ref` and the leaves of the key table and the location tree), `NodeParse` (one tree
//! node on its own: level, width, key order, child counts), `TreeRead` (small trees of sealed
//! nodes from the root reference down), `PackResolve` (a blob out of a real pack through its
//! record, FS-58), `InlineRecord` (a located ref's pack record against the pack table's), `LocatedTree` (a
//! location tree and a pack table read end to end through located refs and real packs) and
//! `DekWrapOpen` (a key-table entry's DEK wrap, FS-50).

use crypthix_crypto::test_rng::Stream;

use crate::cbor::{array, bstr, map, map_in_order, uint};
use crate::cx;
use crate::labels;
use crate::pre;
use crate::test_case::{Input, TestCase};
use crate::tv07;
use crate::tv11::{self, Entry, PackCtx};
use crate::tv12;
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-10").as_bytes()
}

pub(crate) type Fields = Vec<(i64, Vec<u8>)>;

fn int(value: usize) -> i64 {
    i64::try_from(value).expect("small")
}

pub(crate) fn b(n: u8, len: usize) -> Vec<u8> {
    bstr(&vec![n; len])
}

fn with(fields: &Fields, key: i64, value: Vec<u8>) -> Fields {
    let mut out: Fields = fields.iter().filter(|f| f.0 != key).cloned().collect();
    out.push((key, value));
    out
}

fn without(fields: &Fields, key: i64) -> Fields {
    fields.iter().filter(|f| f.0 != key).cloned().collect()
}

// ----------------------------------------------------------------------------------------------
// The structures of 10.5

fn ref_fields() -> Fields {
    vec![(-1, b(1, 32)), (-2, b(2, 32)), (-3, uint(2))]
}

fn manifest_ref_fields() -> Fields {
    vec![(-1, b(1, 32)), (-2, b(2, 32)), (-3, b(3, 16))]
}

fn record_fields(n: u8, seq: u64) -> Fields {
    vec![
        (-1, b(n, 16)),
        (-2, uint(seq)),
        (-3, uint(18)),
        (-4, uint(1)),
        (-5, uint(0)),
        (-6, array(&[b(n, 32)])),
        (-7, b(n ^ 0x40, 32)),
        (-8, uint(2)),
        (-9, b(n ^ 0x20, 104)),
        (-10, uint(2)),
    ]
}

fn located_fields(offset: u64, length: u64) -> Fields {
    vec![
        (-1, map(&ref_fields())),
        (-2, map(&record_fields(7, 1))),
        (-3, uint(offset)),
        (-4, uint(length)),
    ]
}

fn key_entry_fields() -> Fields {
    vec![
        (-1, b(1, 16)),
        (-2, b(2, 16)),
        (-3, b(3, 32)),
        (-4, uint(2)),
        (-5, b(4, 104)),
    ]
}

fn meta_loc_key() -> Vec<u8> {
    [&[2u8][..], &[7; 32]].concat()
}

fn location_fields() -> Fields {
    vec![(-1, bstr(&meta_loc_key())), (-2, b(5, 16))]
}

/// The most a pack of class 18 holds: 2^18 less the trailer and the smallest header.
const BODY18: u64 = (1 << 18) - 4 - 4096;

pub(crate) fn parse(
    structure: &'static str,
    comment: &'static str,
    flag: &'static str,
    cbor: Vec<u8>,
    expect: &'static str,
) -> TestCase {
    TestCase::new(
        comment,
        &[flag],
        expect,
        vec![
            ("structure", Input::text(structure)),
            ("cbor", Input::Bytes(cbor)),
        ],
    )
}

/// The generic cases of a map of fixed-size byte fields and small integers: each key missing,
/// of another type, one byte short and long, and all zero.
fn field_cases(
    structure: &'static str,
    base: &Fields,
    sizes: &[(i64, usize, bool)],
    tests: &mut Vec<TestCase>,
) {
    tests.push(parse(
        structure,
        "every field present",
        "Shape",
        map(base),
        "Ok",
    ));
    for (key, size, zero_is_invalid) in sizes {
        let name = |what: &str| -> &'static str {
            Box::leak(format!("{structure}: key {key} {what}").into_boxed_str())
        };
        tests.push(parse(
            structure,
            name("missing"),
            "Shape",
            map(&without(base, *key)),
            "Schema",
        ));
        tests.push(parse(
            structure,
            name("a number"),
            "Shape",
            map(&with(base, *key, uint(1))),
            "Schema",
        ));
        tests.push(parse(
            structure,
            name("one byte short"),
            "Shape",
            map(&with(base, *key, b(9, size - 1))),
            "Schema",
        ));
        tests.push(parse(
            structure,
            name("one byte long"),
            "Shape",
            map(&with(base, *key, b(9, size + 1))),
            "Schema",
        ));
        if *zero_is_invalid {
            tests.push(parse(
                structure,
                name("all zero"),
                "ZeroValues",
                map(&with(base, *key, b(0, *size))),
                "ZeroValue",
            ));
        }
    }
    tests.push(parse(
        structure,
        "an unknown critical key",
        "UnknownKeys",
        map(&with(base, -40, uint(1))),
        "UnknownCritical",
    ));
    tests.push(parse(
        structure,
        "unknown non-critical keys 1 and 4096 are ignored",
        "UnknownKeys",
        map(&with(&with(base, 1, uint(1)), 4096, b(1, 3))),
        "Ok",
    ));
    tests.push(parse(
        structure,
        "GREASE keys of both signs are ignored",
        "UnknownKeys",
        map(&with(&with(base, 0x0a0a, uint(1)), -0x0a0a, uint(1))),
        "Ok",
    ));
    tests.push(parse(
        structure,
        "keys out of order",
        "Canonical",
        map_in_order(&{
            let mut fields = base.clone();
            fields.swap(0, 1);
            fields
        }),
        "NonCanonical",
    ));
    let mut padded = map(base);
    padded.push(0);
    tests.push(parse(
        structure,
        "a byte after the item",
        "Canonical",
        padded,
        "TrailingBytes",
    ));
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn structure_tests() -> Vec<TestCase> {
    let mut tests = Vec::new();
    // The largest located ref the CDDL allows (10.5): 255 shard IDs and the widest numbers,
    // 8,952 bytes. A node must hold two of the largest child of every tree.
    let largest = widest_located();
    assert_eq!(largest.len(), 8952);
    tests.push(parse(
        "located-ref",
        "the largest located ref: 255 shard IDs and the widest numbers",
        "LargestEntry",
        largest,
        "Ok",
    ));
    // ref
    field_cases(
        "blob-ref",
        &ref_fields(),
        &[(-1, 32, true), (-2, 32, true)],
        &mut tests,
    );
    tests.push(parse(
        "blob-ref",
        "no epoch, as for a manifest",
        "Shape",
        map(&without(&ref_fields(), -3)),
        "Ok",
    ));
    tests.push(parse(
        "blob-ref",
        "epoch 0",
        "ZeroValues",
        map(&with(&ref_fields(), -3, uint(0))),
        "ZeroValue",
    ));
    tests.push(parse(
        "blob-ref",
        "epoch 2^32 − 1",
        "PackRecordRanges",
        map(&with(&ref_fields(), -3, uint(u64::from(u32::MAX)))),
        "Ok",
    ));
    tests.push(parse(
        "blob-ref",
        "epoch 2^32",
        "PackRecordRanges",
        map(&with(&ref_fields(), -3, uint(1 << 32))),
        "Schema",
    ));
    tests.push(parse(
        "blob-ref",
        "epoch as a byte string",
        "Shape",
        map(&with(&ref_fields(), -3, b(2, 1))),
        "Schema",
    ));
    // manifest-ref
    field_cases(
        "manifest-ref",
        &manifest_ref_fields(),
        &[(-1, 32, true), (-2, 32, true), (-3, 16, true)],
        &mut tests,
    );
    // key-table leaf
    field_cases(
        "key-entry",
        &key_entry_fields(),
        &[
            (-1, 16, true),
            (-2, 16, true),
            (-3, 32, true),
            (-5, 104, false),
        ],
        &mut tests,
    );
    tests.push(parse(
        "key-entry",
        "wrap epoch 0",
        "ZeroValues",
        map(&with(&key_entry_fields(), -4, uint(0))),
        "ZeroValue",
    ));
    tests.push(parse(
        "key-entry",
        "wrap epoch 2^32",
        "PackRecordRanges",
        map(&with(&key_entry_fields(), -4, uint(1 << 32))),
        "Schema",
    ));
    tests.push(parse(
        "key-entry",
        "wrap epoch missing",
        "Shape",
        map(&without(&key_entry_fields(), -4)),
        "Schema",
    ));
    // location leaf
    let data_key = [&[1u8][..], &[3; 16], &[7; 32]].concat();
    tests.push(parse(
        "location-entry",
        "a meta key",
        "Shape",
        map(&location_fields()),
        "Ok",
    ));
    tests.push(parse(
        "location-entry",
        "a data key",
        "Shape",
        map(&with(&location_fields(), -1, bstr(&data_key))),
        "Ok",
    ));
    tests.push(parse(
        "location-entry",
        "a meta key of kind 8, a garbage-collection candidate node, is located (v0.25)",
        "LocKeyShape",
        map(&with(
            &location_fields(),
            -1,
            bstr(&[&[8u8][..], &[7; 32]].concat()),
        )),
        "Ok",
    ));
    tests.push(parse(
        "location-entry",
        "a meta key of kind 7, a snapshot node, is located (v0.53)",
        "LocKeyShape",
        map(&with(
            &location_fields(),
            -1,
            bstr(&[&[7u8][..], &[7; 32]].concat()),
        )),
        "Ok",
    ));
    for (comment, key, expect) in [
        ("a 32-byte key", [&[2u8][..], &[7; 31]].concat(), "Schema"),
        ("a 34-byte key", [&[2u8][..], &[7; 33]].concat(), "Schema"),
        (
            "a meta key of kind 1",
            [&[1u8][..], &[7; 32]].concat(),
            "Schema",
        ),
        (
            "a meta key of kind 9",
            [&[9u8][..], &[7; 32]].concat(),
            "Schema",
        ),
        (
            "a 49-byte key that starts with 8",
            [&[8u8][..], &[7; 48]].concat(),
            "Schema",
        ),
        (
            "a data key marker on a 33-byte key",
            [&[1u8][..], &[7; 32]].concat(),
            "Schema",
        ),
        (
            "an all-zero blob ID",
            [&[2u8][..], &[0; 32]].concat(),
            "ZeroValue",
        ),
        (
            "an all-zero object ID",
            [&[1u8][..], &[0; 16], &[7; 32]].concat(),
            "ZeroValue",
        ),
    ] {
        tests.push(parse(
            "location-entry",
            comment,
            "LocKeyShape",
            map(&with(&location_fields(), -1, bstr(&key))),
            expect,
        ));
    }
    tests.push(parse(
        "location-entry",
        "pack ID of 15 bytes",
        "Shape",
        map(&with(&location_fields(), -2, b(5, 15))),
        "Schema",
    ));
    tests.push(parse(
        "location-entry",
        "pack ID all zero",
        "ZeroValues",
        map(&with(&location_fields(), -2, b(0, 16))),
        "ZeroValue",
    ));
    tests.push(parse(
        "location-entry",
        "key missing",
        "Shape",
        map(&without(&location_fields(), -1)),
        "Schema",
    ));
    tests.push(parse(
        "location-entry",
        "an unknown critical key",
        "UnknownKeys",
        map(&with(&location_fields(), -3, uint(1))),
        "UnknownCritical",
    ));
    tests.push(parse(
        "location-entry",
        "an unknown non-critical key",
        "UnknownKeys",
        map(&with(&location_fields(), 3, uint(1))),
        "Ok",
    ));
    // pack-record
    let record = record_fields(7, 1);
    field_cases(
        "pack-record",
        &record,
        &[(-1, 16, true), (-7, 32, true), (-9, 104, false)],
        &mut tests,
    );
    for key in [-2, -3, -4, -5, -6, -8, -10] {
        tests.push(parse(
            "pack-record",
            "a required key missing",
            "Shape",
            map(&without(&record, key)),
            "Schema",
        ));
    }
    let at = |key: i64, value: u64| map(&with(&record, key, uint(value)));
    for (comment, key, value, expect) in [
        ("pack_seq 0", -2, 0, "ZeroValue"),
        ("pack_seq 2^64 − 1", -2, u64::MAX, "Ok"),
        ("size class 17", -3, 17, "Schema"),
        ("size class 18", -3, 18, "Ok"),
        ("size class 24", -3, 24, "Ok"),
        ("size class 25", -3, 25, "Schema"),
        ("k 0", -4, 0, "Schema"),
        ("k 256", -4, 256, "Schema"),
        ("m 255", -5, 255, "Schema"),
        ("wrap epoch 0", -8, 0, "ZeroValue"),
        ("wrap epoch 2^32", -8, 1 << 32, "Schema"),
        ("pack kind 0", -10, 0, "Schema"),
        ("pack kind 1, data", -10, 1, "Ok"),
        ("pack kind 3", -10, 3, "Schema"),
    ] {
        let flag = if value == 0 && expect == "ZeroValue" {
            "ZeroValues"
        } else {
            "PackRecordRanges"
        };
        tests.push(parse("pack-record", comment, flag, at(key, value), expect));
    }
    let shards = |k: u64, m: u64, listed: usize| {
        let ids: Vec<Vec<u8>> = (0..listed)
            .map(|i| b(u8::try_from(i % 250).expect("small") + 1, 32))
            .collect();
        map(&with(
            &with(&with(&record, -4, uint(k)), -5, uint(m)),
            -6,
            array(&ids),
        ))
    };
    for (comment, k, m, listed, expect) in [
        ("k 1, m 0 with one shard", 1, 0, 1, "Ok"),
        ("k 2, m 1 with three shards", 2, 1, 3, "Ok"),
        ("k 255, m 0 with 255 shards", 255, 0, 255, "Ok"),
        ("k 1, m 254 with 255 shards", 1, 254, 255, "Ok"),
        ("k 255, m 1: 256 shards", 255, 1, 256, "Layout"),
        ("k 2, m 254: 256 shards", 2, 254, 256, "Layout"),
        ("no shard listed", 1, 0, 0, "Layout"),
        ("two shards listed for k 1, m 0", 1, 0, 2, "Layout"),
        ("two shards listed for k 2, m 1", 2, 1, 2, "Layout"),
        ("1,000 shards listed", 1, 0, 1000, "Layout"),
    ] {
        tests.push(parse(
            "pack-record",
            comment,
            "ShardList",
            shards(k, m, listed),
            expect,
        ));
    }
    tests.push(parse(
        "pack-record",
        "a shard ID of all zeros",
        "ZeroValues",
        map(&with(&record, -6, array(&[b(0, 32)]))),
        "ZeroValue",
    ));
    tests.push(parse(
        "pack-record",
        "a shard ID of 31 bytes",
        "Shape",
        map(&with(&record, -6, array(&[b(1, 31)]))),
        "Schema",
    ));
    tests.push(parse(
        "pack-record",
        "shard IDs as a byte string",
        "Shape",
        map(&with(&record, -6, b(1, 32))),
        "Schema",
    ));
    // A list that claims 2^20 shards in an input that holds none: refused from its head.
    let claims = map(&with(&record, -6, vec![0x9a, 0x00, 0x10, 0x00, 0x00]));
    tests.push(parse(
        "pack-record",
        "a shard list that claims 2^20 items in a few bytes",
        "ShardList",
        claims,
        "Limit",
    ));
    tests.push(parse(
        "pack-record",
        "the first failing key decides: key -2 before key -3",
        "Order",
        map(&with(&with(&record, -3, uint(99)), -2, uint(0))),
        "ZeroValue",
    ));
    // located-ref
    let located = located_fields(0, 200);
    for key in [-1, -2, -3, -4] {
        tests.push(parse(
            "located-ref",
            "a required key missing",
            "Shape",
            map(&without(&located, key)),
            "Schema",
        ));
    }
    tests.push(parse(
        "located-ref",
        "ref and record of a located blob",
        "Shape",
        map(&located),
        "Ok",
    ));
    tests.push(parse(
        "located-ref",
        "the ref has an unknown critical key",
        "UnknownKeys",
        map(&with(&located, -1, map(&with(&ref_fields(), -9, uint(1))))),
        "UnknownCritical",
    ));
    tests.push(parse(
        "located-ref",
        "the short form, which names no pack record, where a full located ref is read: a root reference or any place outside a node",
        "ShortRef",
        map(&short_fields(0, 200)),
        "Schema",
    ));
    tests.push(parse(
        "located-ref",
        "the record is not a pack record",
        "Shape",
        map(&with(&located, -2, map(&without(&record, -7)))),
        "Schema",
    ));
    tests.push(parse(
        "located-ref",
        "the ref has a zero hash",
        "ZeroValues",
        map(&with(&located, -1, map(&with(&ref_fields(), -2, b(0, 32))))),
        "ZeroValue",
    ));
    tests.push(parse(
        "located-ref",
        "an unknown non-critical key",
        "UnknownKeys",
        map(&with(&located, 9, uint(1))),
        "Ok",
    ));
    for (comment, offset, length, expect) in [
        ("length 71", 0, 71, "Layout"),
        ("length 72", 0, 72, "Ok"),
        ("length 0", 0, 0, "Layout"),
        ("the whole body of a class-18 pack", 0, BODY18, "Ok"),
        ("one byte past the body", 0, BODY18 + 1, "Layout"),
        ("the last 72 bytes of the body", BODY18 - 72, 72, "Ok"),
        ("one byte into the header", BODY18 - 71, 72, "Layout"),
        ("an offset of 2^64 − 1", u64::MAX, 72, "Layout"),
        ("a length of 2^64 − 1 at offset 1", 1, u64::MAX, "Layout"),
    ] {
        tests.push(parse(
            "located-ref",
            comment,
            "LocatedBounds",
            map(&located_fields(offset, length)),
            expect,
        ));
    }
    // Encodings.
    tests.push(parse(
        "blob-ref",
        "an empty input",
        "Canonical",
        Vec::new(),
        "Truncated",
    ));
    tests.push(parse(
        "blob-ref",
        "an array in place of the map",
        "Shape",
        array(&[]),
        "Schema",
    ));
    tests.push(parse(
        "blob-ref",
        "a key written in two bytes",
        "Canonical",
        vec![0xa1, 0x38, 0x00, 0x00],
        "NonCanonical",
    ));
    tests
}

// ----------------------------------------------------------------------------------------------
// Nodes

pub(crate) fn node(
    kind: &'static str,
    comment: &'static str,
    flag: &'static str,
    level: u64,
    cbor: Vec<u8>,
    expect: &'static str,
    count: Option<usize>,
) -> TestCase {
    let case = TestCase::new(
        comment,
        &[flag],
        expect,
        vec![
            ("kind", Input::text(kind)),
            ("level", Input::Int(i64::try_from(level).expect("small"))),
            ("cbor", Input::Bytes(cbor)),
        ],
    );
    match count {
        Some(count) => case.with_outputs(vec![("count", Input::Int(int(count)))]),
        None => case,
    }
}

/// The key of entry `n`, and its CBOR, of the key table: object `[n; 16]`, DEK `[n; 16]`.
fn kt_entry(n: u8) -> (Vec<u8>, Vec<u8>) {
    let fields: Fields = vec![
        (-1, b(n, 16)),
        (-2, b(n, 16)),
        (-3, b(3, 32)),
        (-4, uint(2)),
        (-5, b(4, 104)),
    ];
    ([vec![n; 16], vec![n; 16]].concat(), map(&fields))
}

pub(crate) fn leaf_of(entries: &[Vec<u8>]) -> Vec<u8> {
    map(&[(-1, uint(0)), (-2, array(entries))])
}

pub(crate) fn child(first: &[u8], blob: u8, count: u64) -> Vec<u8> {
    map(&[
        (-1, bstr(first)),
        (
            -2,
            map(&[(-1, b(blob, 32)), (-2, b(blob, 32)), (-3, uint(2))]),
        ),
        (-3, uint(count)),
    ])
}

pub(crate) fn inner_of(level: u64, children: &[Vec<u8>]) -> Vec<u8> {
    map(&[(-1, uint(level)), (-2, array(children))])
}

/// The widest reference to a tree node: the widest epoch.
fn widest_ref() -> Vec<u8> {
    map(&[
        (-1, b(1, 32)),
        (-2, b(2, 32)),
        (-3, uint(u64::from(u32::MAX))),
    ])
}

/// The largest pack record the CDDL allows: 255 shard IDs and the widest numbers.
fn widest_record(seq: u64) -> Vec<u8> {
    map(&[
        (-1, b(7, 16)),
        (-2, uint(seq)),
        (-3, uint(24)),
        (-4, uint(255)),
        (-5, uint(0)),
        (-6, array(&vec![b(7, 32); 255])),
        (-7, b(9, 32)),
        (-8, uint(u64::from(u32::MAX))),
        (-9, b(6, 104)),
        (-10, uint(2)),
    ])
}

/// The largest located ref: 8,952 bytes.
fn widest_located() -> Vec<u8> {
    map(&[
        (-1, widest_ref()),
        (-2, widest_record(u64::MAX)),
        (-3, uint(8_000_000)),
        (-4, uint(8_000_000)),
    ])
}

/// `NodeParse` cases of two of the largest entries (leaves) and children (inner nodes) of every
/// tree: a node must always hold two, or the tree could not grow (FS-95).
fn largest_node_tests() -> Vec<TestCase> {
    let key_entry = |n: u8| {
        map(&[
            (-1, b(n, 16)),
            (-2, b(n, 16)),
            (-3, b(3, 32)),
            (-4, uint(u64::from(u32::MAX))),
            (-5, b(4, 104)),
        ])
    };
    let location_entry = |n: u8| {
        let mut key = vec![1u8];
        key.extend_from_slice(&[n; 48]);
        map(&[(-1, bstr(&key)), (-2, b(0xFF, 16))])
    };
    let widest_child = |first: &[u8], located: Option<&[u8]>| {
        map(&[
            (-1, bstr(first)),
            (-2, located.map_or_else(widest_ref, <[u8]>::to_vec)),
            (-3, uint(4096)),
        ])
    };
    let located = widest_located();
    let loc_key = |n: u8| vec![n; 49];
    let mut tests = Vec::new();
    for (kind, comment, level, cbor) in [
        (
            "key-table",
            "two of the largest key-table entries (185 bytes each)",
            0,
            leaf_of(&[key_entry(1), key_entry(2)]),
        ),
        (
            "key-table",
            "two of the largest key-table children (a 32-byte first key, the widest epoch)",
            1,
            inner_of(
                1,
                &[widest_child(&[1; 32], None), widest_child(&[2; 32], None)],
            ),
        ),
        (
            "location",
            "two of the largest location entries (a 49-byte key and a pack ID, 71 bytes each)",
            0,
            leaf_of(&[location_entry(1), location_entry(2)]),
        ),
        (
            "location",
            "two of the largest location children (the largest located ref, 9,016 bytes each)",
            1,
            inner_of(
                1,
                &[
                    widest_child(&loc_key(1), Some(&located)),
                    widest_child(&loc_key(2), Some(&located)),
                ],
            ),
        ),
        (
            "pack-table",
            "two of the largest pack records (255 shard IDs, 8,860 bytes each)",
            0,
            leaf_of(&[widest_record(u64::MAX - 1), widest_record(u64::MAX)]),
        ),
        (
            "pack-table",
            "two of the largest pack-table children (the largest located ref, a pack_seq as first key)",
            1,
            inner_of(
                1,
                &[
                    widest_child(&(u64::MAX - 1).to_be_bytes(), Some(&located)),
                    widest_child(&u64::MAX.to_be_bytes(), Some(&located)),
                ],
            ),
        ),
    ] {
        tests.push(node(
            kind,
            comment,
            "LargestEntry",
            level,
            cbor,
            "Ok",
            // An inner node counts the entries below its children: two of 4,096.
            Some(if level == 0 { 2 } else { 8192 }),
        ));
    }
    tests
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn node_tests() -> Vec<TestCase> {
    let e: Vec<Vec<u8>> = (1..=3).map(|n| kt_entry(n).1).collect();
    let kt = "key-table";
    let mut tests = vec![
        node(
            kt,
            "a leaf of three entries",
            "NodeShape",
            0,
            leaf_of(&e),
            "Ok",
            Some(3),
        ),
        node(
            kt,
            "an empty leaf",
            "NodeShape",
            0,
            leaf_of(&[]),
            "Ok",
            Some(0),
        ),
        node(
            kt,
            "unknown non-critical keys in a node",
            "UnknownKeys",
            0,
            map(&[
                (-1, uint(0)),
                (-2, array(&[])),
                (1, uint(1)),
                (4096, uint(1)),
            ]),
            "Ok",
            Some(0),
        ),
        node(
            kt,
            "an unknown critical key",
            "UnknownKeys",
            0,
            map(&[(-1, uint(0)), (-2, array(&[])), (-3, uint(1))]),
            "UnknownCritical",
            None,
        ),
        node(
            kt,
            "no items",
            "NodeShape",
            0,
            map(&[(-1, uint(0))]),
            "Schema",
            None,
        ),
        node(
            kt,
            "no level",
            "NodeShape",
            0,
            map(&[(-2, array(&[]))]),
            "Schema",
            None,
        ),
        node(
            kt,
            "items that are not an array",
            "NodeShape",
            0,
            map(&[(-1, uint(0)), (-2, uint(1))]),
            "Schema",
            None,
        ),
        node(
            kt,
            "a leaf entry that breaks its schema",
            "NodeShape",
            0,
            leaf_of(&[map(&without(&key_entry_fields(), -5))]),
            "Schema",
            None,
        ),
        node(
            kt,
            "a leaf entry with a zero salt",
            "ZeroValues",
            0,
            leaf_of(&[map(&with(&key_entry_fields(), -3, b(0, 32)))]),
            "ZeroValue",
            None,
        ),
        node(
            kt,
            "the level is 0 and 1 is expected",
            "NodeLevel",
            1,
            leaf_of(&e),
            "Merkle",
            None,
        ),
        node(
            kt,
            "the level is 1 and 0 is expected",
            "NodeLevel",
            0,
            inner_of(1, &[child(&[1], 1, 1)]),
            "Merkle",
            None,
        ),
        node(
            kt,
            "the level is 2 and 1 is expected",
            "NodeLevel",
            1,
            inner_of(2, &[child(&[1], 1, 1)]),
            "Merkle",
            None,
        ),
        node(
            kt,
            "a level of 2^64 − 1",
            "NodeLevel",
            1,
            inner_of(u64::MAX, &[child(&[1], 1, 1)]),
            "Merkle",
            None,
        ),
        node(
            kt,
            "entries 2 then 1",
            "KeyOrder",
            0,
            leaf_of(&[kt_entry(2).1, kt_entry(1).1]),
            "Merkle",
            None,
        ),
        node(
            kt,
            "entry 1 twice",
            "KeyOrder",
            0,
            leaf_of(&[kt_entry(1).1, kt_entry(1).1]),
            "Merkle",
            None,
        ),
        node(
            kt,
            "the same key with another wrap",
            "KeyOrder",
            0,
            leaf_of(&[
                kt_entry(1).1,
                map(&with(&kt_entry_fields_n(1), -5, b(9, 104))),
            ]),
            "Merkle",
            None,
        ),
        node(
            kt,
            "three entries with a repeat in the last pair",
            "KeyOrder",
            0,
            leaf_of(&[kt_entry(1).1, kt_entry(2).1, kt_entry(2).1]),
            "Merkle",
            None,
        ),
    ];
    // Inner nodes.
    let three = [child(&[10], 1, 5), child(&[20], 2, 5), child(&[30], 3, 5)];
    tests.push(node(
        kt,
        "an inner node of three children",
        "NodeShape",
        1,
        inner_of(1, &three),
        "Ok",
        Some(15),
    ));
    tests.push(node(
        kt,
        "an inner node with no children",
        "ChildCounts",
        1,
        inner_of(1, &[]),
        "Merkle",
        None,
    ));
    tests.push(node(
        kt,
        "first keys 10, 10",
        "KeyOrder",
        1,
        inner_of(1, &[child(&[10], 1, 1), child(&[10], 2, 1)]),
        "Merkle",
        None,
    ));
    tests.push(node(
        kt,
        "first keys 20, 10",
        "KeyOrder",
        1,
        inner_of(1, &[child(&[20], 1, 1), child(&[10], 2, 1)]),
        "Merkle",
        None,
    ));
    tests.push(node(
        kt,
        "a child that holds no entry",
        "ChildCounts",
        1,
        inner_of(1, &[child(&[10], 1, 0)]),
        "Merkle",
        None,
    ));
    tests.push(node(
        kt,
        "a leaf child of 4,096 entries",
        "ChildCounts",
        1,
        inner_of(1, &[child(&[10], 1, 4096)]),
        "Ok",
        Some(4096),
    ));
    tests.push(node(
        kt,
        "a leaf child of 4,097 entries",
        "ChildCounts",
        1,
        inner_of(1, &[child(&[10], 1, 4097)]),
        "Merkle",
        None,
    ));
    tests.push(node(
        kt,
        "a level 1 child of 4,096 × 4,096 entries",
        "ChildCounts",
        2,
        inner_of(2, &[child(&[10], 1, 4096 * 4096)]),
        "Ok",
        Some(4096 * 4096),
    ));
    tests.push(node(
        kt,
        "a level 1 child of 4,096 × 4,096 + 1 entries",
        "ChildCounts",
        2,
        inner_of(2, &[child(&[10], 1, 4096 * 4096 + 1)]),
        "Merkle",
        None,
    ));
    tests.push(node(
        kt,
        "a child count of 2^64 − 1",
        "ChildCounts",
        1,
        inner_of(1, &[child(&[10], 1, u64::MAX)]),
        "Merkle",
        None,
    ));
    tests.push(node(
        kt,
        "two counts that sum past 2^64 at level 6",
        "ChildCounts",
        6,
        inner_of(6, &[child(&[10], 1, u64::MAX), child(&[20], 2, u64::MAX)]),
        "Merkle",
        None,
    ));
    tests.push(node(
        kt,
        "two counts that sum to exactly 2^64 − 1 at level 6",
        "ChildCounts",
        6,
        inner_of(6, &[child(&[10], 1, u64::MAX - 1), child(&[20], 2, 1)]),
        "Ok",
        None,
    ));
    tests.push(node(
        kt,
        "a child that is not a map",
        "NodeShape",
        1,
        inner_of(1, &[uint(1)]),
        "Schema",
        None,
    ));
    tests.push(node(
        kt,
        "a child without its leaf count",
        "NodeShape",
        1,
        inner_of(1, &[map(&[(-1, bstr(&[1])), (-2, map(&ref_fields()))])]),
        "Schema",
        None,
    ));
    // Width.
    let junk = |n: usize| map(&[(-1, uint(0)), (-2, array(&vec![uint(0); n]))]);
    tests.push(node(
        kt,
        "4,096 items that are not entries: refused for what they are",
        "NodeWidth",
        0,
        junk(4096),
        "Schema",
        None,
    ));
    tests.push(node(
        kt,
        "4,097 items that are not entries: refused for their number first",
        "NodeWidth",
        0,
        junk(4097),
        "Limit",
        None,
    ));
    let inner_junk = |n: usize| inner_of(1, &vec![uint(0); n]);
    tests.push(node(
        kt,
        "4,097 children that are not children",
        "NodeWidth",
        1,
        inner_junk(4097),
        "Limit",
        None,
    ));
    // Pattern leaves of exactly 4,096 and 4,097 entries, too long to write out.
    for (comment, count, expect) in [
        ("a leaf of exactly 4,096 location entries", 4096usize, "Ok"),
        ("a leaf of 4,097 location entries", 4097, "Limit"),
    ] {
        tests.push(
            TestCase::new(
                comment,
                &["NodeWidth"],
                expect,
                vec![
                    ("kind", Input::text("location")),
                    ("level", Input::Int(0)),
                    ("pattern", Input::text("location-sequence")),
                    ("count", Input::Int(int(count))),
                ],
            )
            .with_outputs(if expect == "Ok" {
                vec![("count", Input::Int(int(count)))]
            } else {
                Vec::new()
            }),
        );
    }
    // A node of exactly 2 MiB and one byte more (10.5): three entries or two children and an
    // unknown key 1 whose padding takes the rest. The size is decided from the length, before
    // anything is read.
    let leaf = leaf_of(&e);
    let inner = inner_of(1, &[child(&[10], 1, 5), child(&[20], 2, 5)]);
    for (comment, level, base, over, count) in [
        ("a leaf of exactly 2,097,152 bytes", 0, &leaf, false, 3),
        ("a leaf of 2,097,153 bytes", 0, &leaf, true, 3),
        (
            "an inner node of exactly 2,097,152 bytes",
            1,
            &inner,
            false,
            10,
        ),
        ("an inner node of 2,097,153 bytes", 1, &inner, true, 10),
    ] {
        tests.push(crate::split::padded_node(
            "key-table",
            level,
            base,
            comment,
            over,
            Some(count),
        ));
    }
    tests
}

fn kt_entry_fields_n(n: u8) -> Fields {
    vec![
        (-1, b(n, 16)),
        (-2, b(n, 16)),
        (-3, b(3, 32)),
        (-4, uint(2)),
        (-5, b(4, 104)),
    ]
}

// ----------------------------------------------------------------------------------------------
// Trees of sealed nodes

/// A key-table node that was sealed: its blob ID, the sealed bytes and what a parent says of it.
#[derive(Clone)]
pub(crate) struct Sealed {
    pub(crate) id: [u8; 32],
    pub(crate) bytes: Vec<u8>,
    pub(crate) first_key: Vec<u8>,
    pub(crate) count: u64,
}

impl Sealed {
    pub(crate) fn hash(&self) -> [u8; 32] {
        cx::h(labels::full("hash", "blob"), &self.bytes)
    }

    pub(crate) fn child(&self) -> Vec<u8> {
        self.child_with(&self.first_key, self.count)
    }

    pub(crate) fn child_with(&self, first_key: &[u8], count: u64) -> Vec<u8> {
        map(&[
            (-1, bstr(first_key)),
            (-2, self.reference(Some(2))),
            (-3, uint(count)),
        ])
    }

    pub(crate) fn reference(&self, epoch: Option<u64>) -> Vec<u8> {
        let mut fields: Fields = vec![(-1, bstr(&self.id)), (-2, bstr(&self.hash()))];
        if let Some(epoch) = epoch {
            fields.push((-3, uint(epoch)));
        }
        map(&fields)
    }
}

pub(crate) struct Forest {
    /// The `kind` input of the cases that read this forest.
    pub(crate) kind: &'static str,
    pub(crate) kek: [u8; 32],
    pub(crate) vault: [u8; 16],
    stream: Stream,
    blobs: Vec<Sealed>,
}

impl Forest {
    fn new(seed: &[u8; 32]) -> Self {
        Self::labelled(seed, "tree-read")
    }

    /// A forest whose keys and blob IDs come from the stream `label` of `seed`.
    pub(crate) fn labelled(seed: &[u8; 32], label: &str) -> Self {
        let mut stream = Stream::new(seed, label);
        Self {
            kind: "key-table",
            kek: stream.bytes(),
            vault: stream.bytes(),
            stream,
            blobs: Vec::new(),
        }
    }

    /// Seals `cbor` as a node of `kind` under `epoch` and keeps it.
    pub(crate) fn seal_as(
        &mut self,
        cbor: &[u8],
        kind: u8,
        epoch: u32,
        first_key: &[u8],
        count: u64,
    ) -> Sealed {
        let id: [u8; 32] = self.stream.bytes();
        let rand: [u8; 32] = self.stream.bytes();
        let key = tv07::meta_key(&self.kek, &self.vault, kind, epoch);
        let aad = tv07::meta_aad(&self.vault, kind, epoch, &id);
        let nonce = cx::hedged_nonce(&key, &aad, cbor, &rand);
        let sealed = Sealed {
            id,
            bytes: cx::seal(&key, &aad, cbor, &nonce),
            first_key: first_key.to_vec(),
            count,
        };
        self.blobs.push(sealed.clone());
        sealed
    }

    fn leaf(&mut self, ns: &[u8]) -> Sealed {
        let entries: Vec<Vec<u8>> = ns.iter().map(|n| kt_entry(*n).1).collect();
        self.seal_as(
            &leaf_of(&entries),
            4,
            2,
            &kt_entry(ns[0]).0,
            ns.len() as u64,
        )
    }

    fn inner(&mut self, level: u64, children: &[Vec<u8>], first_key: &[u8], count: u64) -> Sealed {
        self.seal_as(&inner_of(level, children), 4, 2, first_key, count)
    }
}

/// The root reference of a test, as the vault root would carry it.
pub(crate) struct Root {
    pub(crate) id: [u8; 32],
    pub(crate) hash: [u8; 32],
    pub(crate) epoch: u32,
    pub(crate) level: u64,
    pub(crate) count: String,
}

impl Root {
    pub(crate) fn of(node: &Sealed, level: u64) -> Self {
        Self {
            id: node.id,
            hash: node.hash(),
            epoch: 2,
            level,
            count: node.count.to_string(),
        }
    }
}

pub(crate) fn tree_case(
    forest: &Forest,
    (comment, flag): (&'static str, &'static str),
    root: &Root,
    blobs: &[Sealed],
    mode: &str,
    expect: &'static str,
    keys: Option<Vec<u8>>,
) -> TestCase {
    let mut inputs = vec![
        ("kek", Input::bytes(&forest.kek)),
        ("vaultId", Input::bytes(&forest.vault)),
        ("kind", Input::text(forest.kind)),
        ("rootBlobId", Input::bytes(&root.id)),
        ("rootBlobHash", Input::bytes(&root.hash)),
        ("rootEpoch", Input::Int(i64::from(root.epoch))),
        (
            "rootLevel",
            Input::Int(i64::try_from(root.level).expect("small")),
        ),
        ("rootCount", Input::text(&root.count)),
        (
            "blobIds",
            Input::Bytes(blobs.iter().flat_map(|s| s.id).collect()),
        ),
        (
            "blobLens",
            Input::Ints(blobs.iter().map(|s| int(s.bytes.len())).collect()),
        ),
        (
            "blobs",
            Input::Bytes(blobs.iter().flat_map(|s| s.bytes.clone()).collect()),
        ),
        ("mode", Input::text(mode)),
    ];
    if let Some(wanted) = &keys
        && mode == "get"
    {
        inputs.push(("key", Input::Bytes(wanted.clone())));
    }
    let case = TestCase::new(comment, &[flag], expect, inputs);
    match (expect, keys) {
        ("Ok", Some(keys)) if mode == "iterate" => {
            case.with_outputs(vec![("keys", Input::Bytes(keys))])
        }
        ("Ok", Some(_)) => case.with_outputs(vec![("found", Input::Int(1))]),
        ("Ok", None) => case.with_outputs(vec![("found", Input::Int(0))]),
        _ => case,
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn tree_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut forest = Forest::new(seed);
    let mut tests = Vec::new();
    let k = |ns: &[u8]| -> Vec<u8> { ns.iter().flat_map(|n| kt_entry(*n).0).collect() };

    let one = forest.leaf(&[1, 2, 3]);
    let root = Root::of(&one, 0);
    tests.push(tree_case(
        &forest,
        ("a tree of one leaf", "TreeShape"),
        &root,
        std::slice::from_ref(&one),
        "iterate",
        "Ok",
        Some(k(&[1, 2, 3])),
    ));
    tests.push(tree_case(
        &forest,
        ("a lookup that finds its entry", "TreeShape"),
        &root,
        std::slice::from_ref(&one),
        "get",
        "Ok",
        Some(kt_entry(2).0),
    ));
    tests.push(
        tree_case(
            &forest,
            ("a lookup that finds nothing", "TreeShape"),
            &root,
            std::slice::from_ref(&one),
            "get",
            "Ok",
            None,
        )
        .with_key(kt_entry(9).0),
    );
    let empty = forest.seal_as(&leaf_of(&[]), 4, 2, &[], 0);
    tests.push(tree_case(
        &forest,
        ("an empty tree", "TreeShape"),
        &Root::of(&empty, 0),
        std::slice::from_ref(&empty),
        "iterate",
        "Ok",
        Some(Vec::new()),
    ));

    // Two levels.
    let left = forest.leaf(&[1, 2]);
    let right = forest.leaf(&[5, 6, 7]);
    let top = forest.inner(1, &[left.child(), right.child()], &left.first_key, 5);
    let two = [left.clone(), right.clone(), top.clone()];
    let top_root = Root::of(&top, 1);
    tests.push(tree_case(
        &forest,
        ("two leaves under a root of level 1", "TreeShape"),
        &top_root,
        &two,
        "iterate",
        "Ok",
        Some(k(&[1, 2, 5, 6, 7])),
    ));
    tests.push(tree_case(
        &forest,
        ("a lookup in the right leaf", "TreeShape"),
        &top_root,
        &two,
        "get",
        "Ok",
        Some(kt_entry(6).0),
    ));
    tests.push(
        tree_case(
            &forest,
            ("a lookup before the first key", "TreeShape"),
            &top_root,
            &two,
            "get",
            "Ok",
            None,
        )
        .with_key(vec![0; 32]),
    );
    let root_with = |count: &str| Root {
        count: count.to_owned(),
        ..Root::of(&top, 1)
    };
    for (comment, count) in [
        ("the root count is one over", "6"),
        ("the root count is one short", "4"),
        ("the root count is 2^64 − 1", "18446744073709551615"),
        ("the root count is 0", "0"),
    ] {
        tests.push(tree_case(
            &forest,
            (comment, "TreeCounts"),
            &root_with(count),
            &two,
            "iterate",
            "Merkle",
            None,
        ));
    }
    tests.push(tree_case(
        &forest,
        ("the root's level is 2 where the node says 1", "NodeLevel"),
        &Root::of(&top, 2),
        &two,
        "iterate",
        "Merkle",
        None,
    ));
    tests.push(tree_case(
        &forest,
        ("the root's level is 0 where the node says 1", "NodeLevel"),
        &Root::of(&top, 0),
        &two,
        "iterate",
        "Merkle",
        None,
    ));

    // A parent that lies about a child.
    let lying = |forest: &mut Forest, first: &[u8], count: u64, second: &Sealed| {
        let lie = forest.inner(
            1,
            &[left.child_with(first, count), second.child()],
            first,
            5,
        );
        (Root::of(&lie, 1), [left.clone(), right.clone(), lie])
    };
    let (r, bl) = lying(&mut forest, &left.first_key, 1, &right);
    tests.push(tree_case(
        &forest,
        ("a child count one short", "ChildCounts"),
        &r,
        &bl,
        "iterate",
        "Merkle",
        None,
    ));
    let (r, bl) = lying(&mut forest, &left.first_key, 3, &right);
    tests.push(tree_case(
        &forest,
        ("a child count one over", "ChildCounts"),
        &r,
        &bl,
        "iterate",
        "Merkle",
        None,
    ));
    let (r, bl) = lying(&mut forest, &kt_entry(0).0, 2, &right);
    tests.push(tree_case(
        &forest,
        ("a first key that is not the child's", "FirstKey"),
        &r,
        &bl,
        "iterate",
        "Merkle",
        None,
    ));
    let lie = forest.inner(
        1,
        &[left.child(), right.child_with(&kt_entry(6).0, 3)],
        &left.first_key,
        5,
    );
    tests.push(tree_case(
        &forest,
        ("a first key that is the child's second", "FirstKey"),
        &Root::of(&lie, 1),
        &[left.clone(), right.clone(), lie.clone()],
        "iterate",
        "Merkle",
        None,
    ));
    let wide = forest.leaf(&[1, 2, 6]);
    let near = forest.leaf(&[6, 7]);
    let overlap = forest.inner(1, &[wide.child(), near.child()], &wide.first_key, 5);
    tests.push(tree_case(
        &forest,
        ("a child that holds a key of its sibling", "KeyRange"),
        &Root::of(&overlap, 1),
        &[wide, near, overlap.clone()],
        "iterate",
        "Merkle",
        None,
    ));
    let again = forest.inner(
        1,
        &[left.child(), left.child_with(&kt_entry(5).0, 2)],
        &left.first_key,
        4,
    );
    tests.push(tree_case(
        &forest,
        ("one node listed under two parents' keys", "KeyRange"),
        &Root::of(&again, 1),
        &[left.clone(), again.clone()],
        "iterate",
        "Merkle",
        None,
    ));
    let backwards = forest.inner(1, &[right.child(), left.child()], &right.first_key, 5);
    tests.push(tree_case(
        &forest,
        ("children in the wrong order", "KeyOrder"),
        &Root::of(&backwards, 1),
        &[left.clone(), right.clone(), backwards.clone()],
        "iterate",
        "Merkle",
        None,
    ));
    // A child at the wrong level.
    let skip = forest.inner(
        2,
        &[left.child_with(&left.first_key, 2)],
        &left.first_key,
        2,
    );
    tests.push(tree_case(
        &forest,
        ("a leaf where a node of level 1 is claimed", "NodeLevel"),
        &Root::of(&skip, 2),
        &[left.clone(), skip.clone()],
        "iterate",
        "Merkle",
        None,
    ));
    // A loop: a node of level 1 listed as the child of a node of level 1. A node cannot list
    // itself, since it would have to hold its own hash.
    let first = forest.inner(1, &[left.child()], &left.first_key, 2);
    let second = forest.inner(
        1,
        &[first.child_with(&left.first_key, 2)],
        &left.first_key,
        2,
    );
    tests.push(tree_case(
        &forest,
        (
            "a node of level 1 listed as the child of a node of level 1",
            "Loop",
        ),
        &Root::of(&second, 1),
        &[left.clone(), first.clone(), second.clone()],
        "iterate",
        "Merkle",
        None,
    ));

    // Depth.
    let mut chain = forest.leaf(&[1]);
    let mut chain_blobs = vec![chain.clone()];
    for level in 1..=15u64 {
        chain = forest.inner(level, &[chain.child()], &kt_entry(1).0, 1);
        chain_blobs.push(chain.clone());
    }
    tests.push(tree_case(
        &forest,
        ("a tree 16 levels deep: a root of level 15", "Depth"),
        &Root::of(&chain, 15),
        &chain_blobs,
        "iterate",
        "Ok",
        Some(k(&[1])),
    ));
    tests.push(tree_case(
        &forest,
        ("a lookup in a tree 16 levels deep", "Depth"),
        &Root::of(&chain, 15),
        &chain_blobs,
        "get",
        "Ok",
        Some(kt_entry(1).0),
    ));
    let over = forest.inner(16, &[chain.child()], &kt_entry(1).0, 1);
    chain_blobs.push(over.clone());
    tests.push(tree_case(
        &forest,
        ("a root of level 16: 17 levels deep", "Depth"),
        &Root::of(&over, 16),
        &chain_blobs,
        "iterate",
        "Limit",
        None,
    ));
    tests.push(tree_case(
        &forest,
        ("a root of level 255", "Depth"),
        &Root {
            level: 255,
            ..Root::of(&over, 16)
        },
        &chain_blobs,
        "iterate",
        "Limit",
        None,
    ));

    // Leaves that break the order.
    let unsorted = forest.seal_as(
        &leaf_of(&[kt_entry(2).1, kt_entry(1).1]),
        4,
        2,
        &kt_entry(2).0,
        2,
    );
    tests.push(tree_case(
        &forest,
        ("a leaf with keys 2, 1", "KeyOrder"),
        &Root::of(&unsorted, 0),
        std::slice::from_ref(&unsorted),
        "iterate",
        "Merkle",
        None,
    ));
    let repeated = forest.seal_as(
        &leaf_of(&[kt_entry(1).1, kt_entry(1).1]),
        4,
        2,
        &kt_entry(1).0,
        2,
    );
    tests.push(tree_case(
        &forest,
        ("a leaf with key 1 twice", "KeyOrder"),
        &Root::of(&repeated, 0),
        std::slice::from_ref(&repeated),
        "iterate",
        "Merkle",
        None,
    ));

    // The blob, its hash, its epoch and its kind.
    let mut flipped = one.clone();
    flipped.bytes[30] ^= 1;
    let mut flipped_root = Root::of(&one, 0);
    flipped_root.hash = one.hash();
    tests.push(tree_case(
        &forest,
        (
            "the sealed bytes changed: the hash fails before the seal is tried",
            "BlobHash",
        ),
        &flipped_root,
        &[flipped],
        "iterate",
        "Binding",
        None,
    ));
    let mut wrong_hash = Root::of(&one, 0);
    wrong_hash.hash[0] ^= 1;
    tests.push(tree_case(
        &forest,
        ("the reference holds another hash", "BlobHash"),
        &wrong_hash,
        std::slice::from_ref(&one),
        "iterate",
        "Binding",
        None,
    ));
    let mut no_epoch = Root::of(&one, 0);
    no_epoch.epoch = 0;
    tests.push(tree_case(
        &forest,
        (
            "a node reference without an epoch (rootEpoch 0 stands for absent)",
            "NodeEpoch",
        ),
        &no_epoch,
        std::slice::from_ref(&one),
        "iterate",
        "Schema",
        None,
    ));
    let mut other_epoch = Root::of(&one, 0);
    other_epoch.epoch = 9;
    tests.push(tree_case(
        &forest,
        ("an epoch the reader holds no key for", "NodeEpoch"),
        &other_epoch,
        std::slice::from_ref(&one),
        "iterate",
        "MissingKey",
        None,
    ));
    let entries: Vec<Vec<u8>> = [1u8, 2, 3].iter().map(|n| kt_entry(*n).1).collect();
    let as_location = forest.seal_as(&leaf_of(&entries), 5, 2, &kt_entry(1).0, 3);
    tests.push(tree_case(
        &forest,
        (
            "a node sealed as a location node, read as a key-table node",
            "NodeKind",
        ),
        &Root::of(&as_location, 0),
        std::slice::from_ref(&as_location),
        "iterate",
        "Decrypt",
        None,
    ));
    let other_epoch_sealed = forest.seal_as(&leaf_of(&entries), 4, 3, &kt_entry(1).0, 3);
    tests.push(tree_case(
        &forest,
        (
            "a node sealed under epoch 3 and referenced as epoch 2",
            "NodeEpoch",
        ),
        &Root::of(&other_epoch_sealed, 0),
        std::slice::from_ref(&other_epoch_sealed),
        "iterate",
        "Decrypt",
        None,
    ));
    tests
}

impl TestCase {
    /// A lookup key for a `get` test.
    fn with_key(mut self, key: Vec<u8>) -> Self {
        self.inputs.retain(|(name, _)| *name != "key");
        self.inputs.push(("key", Input::Bytes(key)));
        self
    }
}

// ----------------------------------------------------------------------------------------------
// A blob out of a pack, through its record

/// A meta pack of class 18 with three blobs, and what a record says of it.
#[derive(Clone)]
struct Pack {
    ctx: PackCtx,
    body: Vec<u8>,
    locs: Vec<Vec<u8>>,
    lens: Vec<u64>,
    /// The pack kind of its header: 1 data, 2 meta.
    kind: u8,
}

impl Pack {
    fn new(stream: &mut Stream) -> Self {
        let ctx = PackCtx::draw(stream);
        let lens = vec![100u64, 300, 72];
        let locs: Vec<Vec<u8>> = (0..3)
            .map(|_| [&[5u8][..], &stream.bytes::<32>()].concat())
            .collect();
        let body: Vec<u8> = lens
            .iter()
            .zip(1u8..)
            .flat_map(|(len, n)| vec![0xa0 + n; usize::try_from(*len).expect("small")])
            .collect();
        Self {
            ctx,
            body,
            locs,
            lens,
            kind: 2,
        }
    }

    fn entries(&self) -> Vec<Entry> {
        let mut offset = 0;
        self.locs
            .iter()
            .zip(&self.lens)
            .map(|(loc, length)| {
                let entry = Entry {
                    loc: loc.clone(),
                    offset,
                    length: *length,
                };
                offset += length;
                entry
            })
            .collect()
    }

    /// The sealed header with `pack_id` and `kind` written inside it and the given entries,
    /// sealed under this pack's keys for a meta pack.
    fn header(
        &self,
        inside_id: &[u8; 16],
        inside_kind: u64,
        entries: &[Entry],
        rand: &[u8; 32],
    ) -> Vec<u8> {
        let cbor = tv11::header_cbor(inside_id, inside_kind, entries);
        let plain = tv11::plaintext(&cbor, None, tv11::hdr_len_for(cbor.len()));
        tv11::seal_header(&self.ctx, self.kind, &plain, rand)
    }

    fn bytes(&self, header: &[u8]) -> Vec<u8> {
        let mut pack = self.body.clone();
        pack.resize((1 << 18) - 4 - header.len(), 0);
        pack.extend_from_slice(header);
        pack.extend_from_slice(&u32::try_from(header.len()).expect("small").to_be_bytes());
        pack
    }
}

struct Resolve {
    pack: Pack,
    header: Vec<u8>,
    record: Fields,
    loc: Vec<u8>,
    at: Option<(u64, u64)>,
    flip: Option<(usize, u8)>,
    held: Vec<i64>,
    kek: [u8; 32],
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn resolve_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "pack-resolve");
    let kek: [u8; 32] = stream.bytes();
    let pack = Pack::new(&mut stream);
    let rand: [u8; 32] = stream.bytes();
    let wrap_rand: [u8; 32] = stream.bytes();
    let ctx = pack.ctx.clone();
    let epoch = 2u32;

    // The pack-key wrap of section 9.7.
    let wrap_key = cx::kdf(
        &kek,
        None,
        labels::full("kdf", "pack-key-wrap"),
        &[&ctx.vault_id[..], &epoch.to_be_bytes()].concat(),
    );
    let wrap_aad = cx::aad(
        labels::full("aad", "pack-key-wrap"),
        &[&ctx.vault_id, &ctx.pack_id, &epoch.to_be_bytes()],
    );
    let wrap_nonce = cx::hedged_nonce(&wrap_key, &wrap_aad, &ctx.pack_key, &wrap_rand);
    let wrap = cx::seal(&wrap_key, &wrap_aad, &ctx.pack_key, &wrap_nonce);
    assert_eq!(wrap.len(), 104);

    let entries = pack.entries();
    let good_header = pack.header(&ctx.pack_id, 2, &entries, &rand);
    let shard_file = |pack: &Pack, header: &[u8]| -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let bytes = pack.bytes(header);
        let preamble = pre::pre(0x08, u32::try_from(168 + bytes.len()).expect("fits"));
        let shard_header = tv12::Header {
            pack_id: ctx.pack_id,
            index: 0,
            k: 1,
            m: 0,
            size_class: 18,
            pack_len: 1 << 18,
            stripe_len: 1 << 18,
            pack_hash: tv12::pack_hash(&bytes),
            reserved: [0; 36],
        };
        let sealed = tv12::Shard::seal(&ctx, &preamble[..16], 0, &shard_header.bytes());
        let file = [preamble.clone(), sealed.clone(), bytes.clone()].concat();
        (preamble, sealed, file)
    };
    let record_for = |header: &[u8], pack: &Pack| -> Fields {
        let (_, _, file) = shard_file(pack, header);
        let bytes = pack.bytes(header);
        vec![
            (-1, bstr(&ctx.pack_id)),
            (-2, uint(1)),
            (-3, uint(18)),
            (-4, uint(1)),
            (-5, uint(0)),
            (-6, array(&[bstr(&tv12::shard_id(&file))])),
            (-7, bstr(&tv12::pack_hash(&bytes))),
            (-8, uint(u64::from(epoch))),
            (-9, bstr(&wrap)),
            (-10, uint(2)),
        ]
    };
    let good_record = record_for(&good_header, &pack);

    let case = |comment: &'static str,
                flag: &'static str,
                r: &Resolve,
                expect: &'static str,
                blob: Option<&[u8]>|
     -> TestCase {
        let (preamble, sealed, _) = shard_file(&r.pack, &r.header);
        let mut inputs = vec![
            ("kek", Input::bytes(&r.kek)),
            ("vaultId", Input::bytes(&ctx.vault_id)),
            ("heldEpochs", Input::Ints(r.held.clone())),
            ("record", Input::Bytes(map(&r.record))),
            ("preamble", Input::Bytes(preamble)),
            ("sealedShardHeader", Input::Bytes(sealed)),
            ("body", Input::Bytes(r.pack.body.clone())),
            ("header", Input::Bytes(r.header.clone())),
            ("locKey", Input::Bytes(r.loc.clone())),
        ];
        if let Some((offset, length)) = r.at {
            inputs.push(("offset", Input::Int(i64::try_from(offset).expect("small"))));
            inputs.push(("length", Input::Int(i64::try_from(length).expect("small"))));
        }
        if let Some((at, by)) = r.flip {
            inputs.push(("flipAt", Input::Int(int(at))));
            inputs.push(("flipBy", Input::Int(i64::from(by))));
        }
        let test = TestCase::new(comment, &[flag], expect, inputs);
        match blob {
            Some(blob) => test.with_outputs(vec![("blob", Input::bytes(blob))]),
            None => test,
        }
    };
    let base = || Resolve {
        pack: pack.clone(),
        header: good_header.clone(),
        record: good_record.clone(),
        loc: pack.locs[1].clone(),
        at: None,
        flip: None,
        held: vec![2],
        kek,
    };

    let second = vec![0xa2u8; 300];
    let mut tests = vec![case(
        "a blob found by its location key",
        "PackResolve",
        &base(),
        "Ok",
        Some(&second),
    )];
    let mut r = base();
    r.at = Some((100, 300));
    tests.push(case(
        "a located ref's offset and length equal the header's entry",
        "PackResolve",
        &r,
        "Ok",
        Some(&second),
    ));
    for (comment, at) in [
        (
            "the located ref's offset is one over the header's",
            (101, 300),
        ),
        (
            "the located ref's offset is one under the header's",
            (99, 300),
        ),
        (
            "the located ref's length is one short of the header's",
            (100, 299),
        ),
        (
            "the located ref's length is one over the header's",
            (100, 301),
        ),
    ] {
        let mut r = base();
        r.at = Some(at);
        tests.push(case(comment, "EntryAgrees", &r, "Binding", None));
    }
    // The location tree names a pack whose header does not list the blob.
    let mut r = base();
    r.loc = [&[5u8][..], &[0x99; 32]].concat();
    tests.push(case(
        "the location tree names this pack for a blob its header does not list",
        "PackResolve",
        &r,
        "Binding",
        None,
    ));
    // A header that names another pack or kind, sealed under this pack's keys.
    let mut other_id = ctx.pack_id;
    other_id[0] ^= 1;
    for (comment, id, kind) in [
        ("a header that names another pack", other_id, 2u64),
        (
            "a header that names the data kind in a meta pack",
            ctx.pack_id,
            1,
        ),
    ] {
        let header = pack.header(&id, kind, &entries, &rand);
        let mut r = base();
        r.header.clone_from(&header);
        r.record = record_for(&header, &pack);
        tests.push(case(comment, "HeaderAgrees", &r, "Binding", None));
    }
    // A header that lists a key twice.
    let twice = vec![
        entries[0].clone(),
        Entry {
            loc: entries[0].loc.clone(),
            offset: 100,
            length: 300,
        },
    ];
    let header = pack.header(&ctx.pack_id, 2, &twice, &rand);
    let mut r = base();
    r.header.clone_from(&header);
    r.record = record_for(&header, &pack);
    r.loc.clone_from(&entries[0].loc);
    tests.push(case(
        "a header that lists the key twice",
        "HeaderAgrees",
        &r,
        "Binding",
        None,
    ));
    // The record against the pack.
    let mut r = base();
    r.record = with(
        &good_record,
        -7,
        bstr(&{
            let mut hash = tv12::pack_hash(&pack.bytes(&good_header));
            hash[0] ^= 1;
            hash
        }),
    );
    tests.push(case(
        "a pack hash in the record that is not the pack's",
        "RecordAgrees",
        &r,
        "ShardHash",
        None,
    ));
    let mut r = base();
    r.flip = Some((shard_file(&pack, &good_header).2.len() - 1, 1));
    tests.push(case(
        "a shard whose last byte changed, found by its name",
        "RecordAgrees",
        &r,
        "ShardHash",
        None,
    ));
    let mut r = base();
    r.record = with(&good_record, -3, uint(19));
    tests.push(case(
        "a record that says size class 19 for a pack of class 18",
        "RecordAgrees",
        &r,
        "Layout",
        None,
    ));
    let mut r = base();
    r.record = with(&good_record, -10, uint(1));
    tests.push(case(
        "a record that says data pack for a meta pack: the kind is in the header's AAD",
        "RecordAgrees",
        &r,
        "Decrypt",
        None,
    ));
    let mut r = base();
    r.record = with(
        &with(&with(&good_record, -4, uint(2)), -5, uint(1)),
        -6,
        array(&[b(1, 32), b(2, 32), b(3, 32)]),
    );
    tests.push(case(
        "a record with k = 2 and m = 1: erasure coding is Phase 4",
        "ErasureP4",
        &r,
        "Layout",
        None,
    ));
    // The pack-key wrap.
    let mut flipped = wrap.clone();
    flipped[103] ^= 1;
    let mut r = base();
    r.record = with(&good_record, -9, bstr(&flipped));
    tests.push(case(
        "a pack-key wrap with a changed tag",
        "PackKeyWrap",
        &r,
        "Decrypt",
        None,
    ));
    let mut r = base();
    r.record = with(&good_record, -1, bstr(&other_id));
    tests.push(case(
        "a wrap that was made for another pack ID",
        "PackKeyWrap",
        &r,
        "Decrypt",
        None,
    ));
    let mut r = base();
    r.record = with(&good_record, -8, uint(9));
    r.held = vec![2];
    tests.push(case(
        "a wrap under epoch 9, which the reader holds no key for",
        "PackKeyWrap",
        &r,
        "MissingKey",
        None,
    ));
    let mut r = base();
    r.record = with(&good_record, -8, uint(3));
    r.held = vec![2, 3];
    tests.push(case(
        "a wrap whose record says epoch 3: the epoch is in its AAD",
        "PackKeyWrap",
        &r,
        "Decrypt",
        None,
    ));
    tests
}

// ----------------------------------------------------------------------------------------------
// A located ref's record against the pack table

fn table_case(
    comment: &'static str,
    flag: &'static str,
    mode: &'static str,
    records: &[Fields],
    inline: Option<&Fields>,
    expect: &'static str,
) -> TestCase {
    let encoded: Vec<Vec<u8>> = records.iter().map(|r| map(r)).collect();
    let mut inputs = vec![
        ("mode", Input::text(mode)),
        ("records", Input::Bytes(encoded.concat())),
        (
            "recordLens",
            Input::Ints(encoded.iter().map(|r| int(r.len())).collect()),
        ),
    ];
    if let Some(inline) = inline {
        inputs.push(("inline", Input::Bytes(map(inline))));
    }
    TestCase::new(comment, &[flag], expect, inputs)
}

fn table_tests() -> Vec<TestCase> {
    let table: Vec<Fields> = (1..=3)
        .map(|n| record_fields(n, u64::from(n) * 10))
        .collect();
    let listed = record_fields(2, 20);
    vec![
        table_case(
            "the pack table lists the same record",
            "InlineRecord",
            "check",
            &table,
            Some(&listed),
            "Ok",
        ),
        table_case(
            "an inline record with another size class",
            "InlineRecord",
            "check",
            &table,
            Some(&with(&listed, -3, uint(19))),
            "Binding",
        ),
        table_case(
            "an inline record with another pack hash",
            "InlineRecord",
            "check",
            &table,
            Some(&with(&listed, -7, b(0x77, 32))),
            "Binding",
        ),
        table_case(
            "an inline record with another wrap",
            "InlineRecord",
            "check",
            &table,
            Some(&with(&listed, -9, b(0x77, 104))),
            "Binding",
        ),
        table_case(
            "an inline record with another sequence number",
            "InlineRecord",
            "check",
            &table,
            Some(&with(&listed, -2, uint(21))),
            "Binding",
        ),
        table_case(
            "an inline record of a pack the table does not list",
            "InlineRecord",
            "check",
            &table,
            Some(&record_fields(9, 90)),
            "MissingKey",
        ),
        table_case(
            "a table in pack_seq order with every pack_id once",
            "PackTable",
            "build",
            &table,
            None,
            "Ok",
        ),
        table_case("an empty table", "PackTable", "build", &[], None, "Ok"),
        table_case(
            "a pack_seq repeated",
            "PackTable",
            "build",
            &[record_fields(1, 10), record_fields(2, 10)],
            None,
            "Merkle",
        ),
        table_case(
            "pack_seq going down",
            "PackTable",
            "build",
            &[record_fields(1, 20), record_fields(2, 10)],
            None,
            "Merkle",
        ),
        table_case(
            "a pack_id twice",
            "PackTable",
            "build",
            &[record_fields(1, 10), record_fields(1, 20)],
            None,
            "Binding",
        ),
    ]
}

// ----------------------------------------------------------------------------------------------
// Trees reached through located refs

/// A meta pack of class 18, its shard in parts, its record, and where each blob lies.
pub(crate) struct Packed {
    pub(crate) ctx: PackCtx,
    pack: Pack,
    header: Vec<u8>,
    preamble: Vec<u8>,
    sealed_header: Vec<u8>,
    pub(crate) shard_id: [u8; 32],
    pub(crate) record: Fields,
    pub(crate) at: Vec<(u64, u64)>,
}

impl Packed {
    /// The shard file as `(prefix, zeros, suffix)`: the preamble, sealed shard header and blobs,
    /// then `zeros` zero bytes of fill, then the sealed pack header and its length.
    pub(crate) fn shard_pieces(&self) -> (Vec<u8>, usize, Vec<u8>) {
        let prefix = [
            self.preamble.clone(),
            self.sealed_header.clone(),
            self.pack.body.clone(),
        ]
        .concat();
        let suffix = [
            self.header.clone(),
            u32::try_from(self.header.len())
                .expect("small")
                .to_be_bytes()
                .to_vec(),
        ]
        .concat();
        let fill = (1usize << 18) - 4 - self.header.len() - self.pack.body.len();
        (prefix, fill, suffix)
    }
}

/// Packs `blobs` (location key and sealed bytes) into one meta pack of class 18 with the pack
/// key wrapped under `kek` at epoch 2, and the one shard that holds it.
pub(crate) fn packed(
    stream: &mut Stream,
    kek: &[u8; 32],
    ctx: &PackCtx,
    blobs: &[(Vec<u8>, Vec<u8>)],
    seq: u64,
) -> Packed {
    packed_of_kind(stream, kek, ctx, blobs, seq, 2)
}

/// [`packed`] for a pack of `kind` (1 data, 2 meta): the kind is in the header, its AAD and the
/// record.
pub(crate) fn packed_of_kind(
    stream: &mut Stream,
    kek: &[u8; 32],
    ctx: &PackCtx,
    blobs: &[(Vec<u8>, Vec<u8>)],
    seq: u64,
    kind: u8,
) -> Packed {
    let pack = Pack {
        ctx: ctx.clone(),
        body: blobs.iter().flat_map(|(_, bytes)| bytes.clone()).collect(),
        locs: blobs.iter().map(|(loc, _)| loc.clone()).collect(),
        lens: blobs.iter().map(|(_, bytes)| bytes.len() as u64).collect(),
        kind,
    };
    let entries = pack.entries();
    let at = entries.iter().map(|e| (e.offset, e.length)).collect();
    let (rand, wrap_rand): ([u8; 32], [u8; 32]) = (stream.bytes(), stream.bytes());
    let header = pack.header(&ctx.pack_id, u64::from(kind), &entries, &rand);
    let bytes = pack.bytes(&header);
    let preamble = pre::pre(0x08, u32::try_from(168 + bytes.len()).expect("fits"));
    let shard_header = tv12::Header {
        pack_id: ctx.pack_id,
        index: 0,
        k: 1,
        m: 0,
        size_class: 18,
        pack_len: 1 << 18,
        stripe_len: 1 << 18,
        pack_hash: tv12::pack_hash(&bytes),
        reserved: [0; 36],
    };
    let sealed_header = tv12::Shard::seal(ctx, &preamble[..16], 0, &shard_header.bytes());
    let file = [preamble.clone(), sealed_header.clone(), bytes.clone()].concat();
    let wrap_key = cx::kdf(
        kek,
        None,
        labels::full("kdf", "pack-key-wrap"),
        &[&ctx.vault_id[..], &2u32.to_be_bytes()].concat(),
    );
    let wrap_aad = cx::aad(
        labels::full("aad", "pack-key-wrap"),
        &[&ctx.vault_id, &ctx.pack_id, &2u32.to_be_bytes()],
    );
    let wrap_nonce = cx::hedged_nonce(&wrap_key, &wrap_aad, &ctx.pack_key, &wrap_rand);
    let wrap = cx::seal(&wrap_key, &wrap_aad, &ctx.pack_key, &wrap_nonce);
    let record = vec![
        (-1, bstr(&ctx.pack_id)),
        (-2, uint(seq)),
        (-3, uint(18)),
        (-4, uint(1)),
        (-5, uint(0)),
        (-6, array(&[bstr(&tv12::shard_id(&file))])),
        (-7, bstr(&tv12::pack_hash(&bytes))),
        (-8, uint(2)),
        (-9, bstr(&wrap)),
        (-10, uint(u64::from(kind))),
    ];
    Packed {
        ctx: ctx.clone(),
        pack,
        header,
        preamble,
        sealed_header,
        shard_id: tv12::shard_id(&file),
        record,
        at,
    }
}

/// A located ref: the reference to `node`, the pack record it names and where the blob lies.
pub(crate) fn located_ref(
    node: &Sealed,
    epoch: Option<u64>,
    record: &Fields,
    at: (u64, u64),
) -> Vec<u8> {
    map(&[
        (-1, node.reference(epoch)),
        (-2, map(record)),
        (-3, uint(at.0)),
        (-4, uint(at.1)),
    ])
}

/// What a located tree is read from: the packs that hold its nodes, its root and, for a location
/// tree, the pack table's records and the key to look up.
struct Load<'a> {
    kind: &'static str,
    kek: &'a [u8; 32],
    packs: Vec<&'a Packed>,
    root: Vec<u8>,
    level: u64,
    count: u64,
    records: Vec<Fields>,
    lookup: Option<Vec<u8>>,
}

/// A list of byte strings as two inputs: all of them joined, and their lengths.
fn parts(
    inputs: &mut Vec<(&'static str, Input)>,
    name: &'static str,
    lens: &'static str,
    items: &[Vec<u8>],
) {
    inputs.push((name, Input::Bytes(items.concat())));
    inputs.push((
        lens,
        Input::Ints(items.iter().map(|i| int(i.len())).collect()),
    ));
}

fn load_case(
    comment: &'static str,
    flag: &'static str,
    load: &Load<'_>,
    expect: &'static str,
    output: Option<Vec<u8>>,
) -> TestCase {
    let packs = &load.packs;
    let mut inputs = vec![
        ("kek", Input::bytes(load.kek)),
        ("vaultId", Input::bytes(&packs[0].ctx.vault_id)),
        ("heldEpochs", Input::Ints(vec![2])),
        ("kind", Input::text(load.kind)),
        ("root", Input::Bytes(load.root.clone())),
        (
            "rootLevel",
            Input::Int(i64::try_from(load.level).expect("small")),
        ),
        ("rootCount", Input::text(&load.count.to_string())),
    ];
    let each =
        |f: &dyn Fn(&Packed) -> Vec<u8>| -> Vec<Vec<u8>> { packs.iter().map(|p| f(p)).collect() };
    parts(
        &mut inputs,
        "shardIds",
        "shardIdLens",
        &each(&|p| p.shard_id.to_vec()),
    );
    parts(
        &mut inputs,
        "preambles",
        "preambleLens",
        &each(&|p| p.preamble.clone()),
    );
    parts(
        &mut inputs,
        "sealedShardHeaders",
        "sealedShardHeaderLens",
        &each(&|p| p.sealed_header.clone()),
    );
    parts(
        &mut inputs,
        "bodies",
        "bodyLens",
        &each(&|p| p.pack.body.clone()),
    );
    parts(
        &mut inputs,
        "headers",
        "headerLens",
        &each(&|p| p.header.clone()),
    );
    if let Some(key) = &load.lookup {
        let encoded: Vec<Vec<u8>> = load.records.iter().map(|r| map(r)).collect();
        parts(&mut inputs, "records", "recordLens", &encoded);
        inputs.push(("locKey", Input::Bytes(key.clone())));
    }
    let case = TestCase::new(comment, &[flag], expect, inputs);
    match output {
        Some(bytes) => case.with_outputs(vec![(
            if load.lookup.is_some() {
                "pack"
            } else {
                "packIds"
            },
            Input::Bytes(bytes),
        )]),
        None => case,
    }
}

/// A pack table of two leaves in pack `a` and a root in pack `r`, as the vault root would name
/// it: the root's located ref carries `r`'s record, and the root node's located refs carry `a`'s
/// record, with `tweak` applied to the second one. The second leaf holds `last`.
struct TableTree {
    a: Packed,
    r: Packed,
    root: Vec<u8>,
}

fn table_tree(
    forest: &mut Forest,
    stream: &mut Stream,
    ctxs: (&PackCtx, &PackCtx),
    first: &[Fields],
    last: &[Fields],
    tweak: Option<(i64, Vec<u8>)>,
) -> TableTree {
    let loc = |node: &Sealed| [&[6u8][..], &node.id].concat();
    let key = |n: u64| n.to_be_bytes().to_vec();
    let leaf1 = forest.seal_as(
        &leaf_of(&first.iter().map(|r| map(r)).collect::<Vec<_>>()),
        6,
        2,
        &key(1),
        first.len() as u64,
    );
    let leaf2 = forest.seal_as(
        &leaf_of(&last.iter().map(|r| map(r)).collect::<Vec<_>>()),
        6,
        2,
        &key(3),
        last.len() as u64,
    );
    let a = packed(
        stream,
        &forest.kek,
        ctxs.0,
        &[
            (loc(&leaf1), leaf1.bytes.clone()),
            (loc(&leaf2), leaf2.bytes.clone()),
        ],
        9,
    );
    let second = match tweak {
        Some((field, value)) => with(&a.record, field, value),
        None => a.record.clone(),
    };
    let children = [
        map(&[
            (-1, bstr(&leaf1.first_key)),
            (-2, located_ref(&leaf1, Some(2), &a.record, a.at[0])),
            (-3, uint(leaf1.count)),
        ]),
        map(&[
            (-1, bstr(&leaf2.first_key)),
            (-2, located_ref(&leaf2, Some(2), &second, a.at[1])),
            (-3, uint(leaf2.count)),
        ]),
    ];
    let node = forest.seal_as(
        &inner_of(1, &children),
        6,
        2,
        &key(1),
        leaf1.count + leaf2.count,
    );
    let r = packed(
        stream,
        &forest.kek,
        ctxs.1,
        &[(loc(&node), node.bytes.clone())],
        10,
    );
    let root = located_ref(&node, Some(2), &r.record, r.at[0]);
    TableTree { a, r, root }
}

/// The load of a pack table whose root and packs are `tree`'s.
fn table_load<'a>(kek: &'a [u8; 32], tree: &'a TableTree, count: u64) -> Load<'a> {
    Load {
        kind: "pack-table",
        kek,
        packs: vec![&tree.r, &tree.a],
        root: tree.root.clone(),
        level: 1,
        count,
        records: Vec::new(),
        lookup: None,
    }
}

/// How the nodes of a shared pack are laid out and named.
#[derive(Clone, Copy)]
enum Share {
    /// Leaves first, then the root, the root's children short and exact.
    Good,
    /// The second child is named at the root's own place.
    AtParent,
    /// The second child names a blob that the pack does not list.
    WrongBlob,
    /// The root first and the leaves after it.
    ParentFirst,
}

/// The load of a pack table whose nodes are all in `tree`'s one pack.
fn shared_load<'a>(kek: &'a [u8; 32], tree: &'a SharedTree) -> Load<'a> {
    Load {
        kind: "pack-table",
        kek,
        packs: vec![&tree.pack],
        root: tree.root.clone(),
        level: 1,
        count: 3,
        records: Vec::new(),
        lookup: None,
    }
}

/// A pack table whose two leaves and root lie in one pack, the root's children in the short form.
struct SharedTree {
    pack: Packed,
    root: Vec<u8>,
}

fn shared_table_tree(
    forest: &mut Forest,
    stream: &mut Stream,
    ctx: &PackCtx,
    first: &[Fields],
    last: &[Fields],
    share: Share,
) -> SharedTree {
    shared_tree(
        forest,
        stream,
        ctx,
        6,
        &[1u64, 3].map(|n| n.to_be_bytes().to_vec()),
        first,
        last,
        share,
    )
}

/// A tree of blob kind `kind` whose two leaves (first keys `keys`) and root lie in one pack.
#[allow(clippy::too_many_arguments, reason = "the parts of one fixture")]
fn shared_tree(
    forest: &mut Forest,
    stream: &mut Stream,
    ctx: &PackCtx,
    kind: u8,
    keys: &[Vec<u8>; 2],
    first: &[Fields],
    last: &[Fields],
    share: Share,
) -> SharedTree {
    let loc = |node: &Sealed| [&[kind][..], &node.id].concat();
    let leaf1 = forest.seal_as(
        &leaf_of(&first.iter().map(|r| map(r)).collect::<Vec<_>>()),
        kind,
        2,
        &keys[0],
        first.len() as u64,
    );
    let leaf2 = forest.seal_as(
        &leaf_of(&last.iter().map(|r| map(r)).collect::<Vec<_>>()),
        kind,
        2,
        &keys[1],
        last.len() as u64,
    );
    let (l1, l2) = (leaf1.bytes.len() as u64, leaf2.bytes.len() as u64);
    let short = |leaf: &Sealed, at: u64, len: u64| {
        map(&[
            (-1, leaf.reference(Some(2))),
            (-3, uint(at)),
            (-4, uint(len)),
        ])
    };
    // The root's bytes name offsets and its own length, which depend on its bytes: the numbers
    // are all of one width, so the length is found in a few rounds.
    let mut root_len = 600u64;
    let mut node;
    loop {
        let (at1, at2, own) = match share {
            Share::ParentFirst => (root_len, root_len + l1, 0),
            _ => (0, l1, l1 + l2),
        };
        let second = match share {
            Share::AtParent => short(&leaf2, own, root_len),
            Share::WrongBlob => map(&[
                (
                    -1,
                    map(&[(-1, b(0x99, 32)), (-2, b(0x98, 32)), (-3, uint(2))]),
                ),
                (-3, uint(at2)),
                (-4, uint(l2)),
            ]),
            _ => short(&leaf2, at2, l2),
        };
        let children = [
            map(&[
                (-1, bstr(&leaf1.first_key)),
                (-2, short(&leaf1, at1, l1)),
                (-3, uint(leaf1.count)),
            ]),
            map(&[
                (-1, bstr(&leaf2.first_key)),
                (-2, second),
                (-3, uint(leaf2.count)),
            ]),
        ];
        node = forest.seal_as(
            &inner_of(1, &children),
            kind,
            2,
            &keys[0],
            leaf1.count + leaf2.count,
        );
        let len = node.bytes.len() as u64;
        if len == root_len {
            break;
        }
        root_len = len;
        forest.blobs.pop();
    }
    let blobs = match share {
        Share::ParentFirst => vec![
            (loc(&node), node.bytes.clone()),
            (loc(&leaf1), leaf1.bytes.clone()),
            (loc(&leaf2), leaf2.bytes.clone()),
        ],
        _ => vec![
            (loc(&leaf1), leaf1.bytes.clone()),
            (loc(&leaf2), leaf2.bytes.clone()),
            (loc(&node), node.bytes.clone()),
        ],
    };
    let pack = packed(stream, &forest.kek, ctx, &blobs, 9);
    let at_root = match share {
        Share::ParentFirst => pack.at[0],
        _ => pack.at[2],
    };
    let root = located_ref(&node, Some(2), &pack.record, at_root);
    SharedTree { pack, root }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn located_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "located-tree");
    let kek: [u8; 32] = stream.bytes();
    let ctx = PackCtx::draw(&mut stream);
    let mut forest = Forest {
        kind: "key-table",
        kek,
        vault: ctx.vault_id,
        stream: Stream::new(seed, "located-nodes"),
        blobs: Vec::new(),
    };
    let mut tests = Vec::new();

    // A location tree of one leaf, in a pack the table lists; its second blob is in another.
    let other = record_fields(0x33, 3);
    let (k1, k2) = (
        [&[2u8][..], &[0x11; 32]].concat(),
        [&[3u8][..], &[0x22; 32]].concat(),
    );
    let entries = [
        map(&[(-1, bstr(&k1)), (-2, bstr(&ctx.pack_id))]),
        map(&[(-1, bstr(&k2)), (-2, b(0x33, 16))]),
    ];
    let leaf = forest.seal_as(&leaf_of(&entries), 5, 2, &k1, 2);
    let loc_key = [&[5u8][..], &leaf.id].concat();
    let pack = packed(&mut stream, &kek, &ctx, &[(loc_key, leaf.bytes.clone())], 2);
    let at = pack.at[0];
    let listed = pack.record.clone();
    let base = || Load {
        kind: "location",
        kek: &kek,
        packs: vec![&pack],
        root: located_ref(&leaf, Some(2), &listed, at),
        level: 0,
        count: 2,
        records: vec![listed.clone(), other.clone()],
        lookup: Some(k1.clone()),
    };
    tests.push(load_case(
        "a blob found through a located ref that agrees with the pack table",
        "LocatedRead",
        &base(),
        "Ok",
        Some(ctx.pack_id.to_vec()),
    ));
    let mut second = base();
    second.lookup = Some(k2.clone());
    tests.push(load_case(
        "the second blob is in another pack",
        "LocatedRead",
        &second,
        "Ok",
        Some(vec![0x33; 16]),
    ));
    let mut missing = base();
    missing.lookup = Some([&[2u8][..], &[0x99; 32]].concat());
    tests.push(load_case(
        "a blob the location tree does not list",
        "MissingKey",
        &missing,
        "MissingKey",
        None,
    ));
    let mut moved = base();
    moved.records = vec![with(&listed, -2, uint(1)), other.clone()];
    tests.push(load_case(
        "the pack table's record of the pack differs from the located ref's",
        "InlineRecord",
        &moved,
        "Binding",
        None,
    ));
    let mut unlisted = base();
    unlisted.records = vec![other.clone()];
    tests.push(load_case(
        "the pack table does not list the pack the located ref names",
        "InlineRecord",
        &unlisted,
        "MissingKey",
        None,
    ));
    let mut no_epoch = base();
    no_epoch.root = located_ref(&leaf, None, &listed, at);
    tests.push(load_case(
        "a located ref whose reference has no epoch",
        "LocatedRead",
        &no_epoch,
        "Schema",
        None,
    ));
    let mut offset = base();
    offset.root = located_ref(&leaf, Some(2), &listed, (at.0 + 1, at.1));
    tests.push(load_case(
        "a located ref whose offset is not the header's",
        "InlineRecord",
        &offset,
        "Binding",
        None,
    ));

    // A pack table of two leaves and a root, in two packs that the table does not list.
    let records: Vec<Fields> = (0x41..=0x43u8)
        .map(|n| record_fields(n, u64::from(n - 0x40)))
        .collect();
    let (ctx_a, mut ctx_r) = (PackCtx::draw(&mut stream), PackCtx::draw(&mut stream));
    forest.vault = ctx_a.vault_id;
    ctx_r.vault_id = ctx_a.vault_id;
    let ids: Vec<u8> = (0x41..=0x43u8).flat_map(|n| vec![n; 16]).collect();
    let good = table_tree(
        &mut forest,
        &mut stream,
        (&ctx_a, &ctx_r),
        &records[..2],
        &records[2..],
        None,
    );
    tests.push(load_case(
        "a pack table read through located refs",
        "PackTable",
        &table_load(&kek, &good, 3),
        "Ok",
        Some(ids),
    ));
    let disagree = table_tree(
        &mut forest,
        &mut stream,
        (&ctx_a, &ctx_r),
        &records[..2],
        &records[2..],
        Some((-2, uint(10))),
    );
    tests.push(load_case(
        "two located refs of one tree disagree about the pack that holds their nodes",
        "InlineRecord",
        &table_load(&kek, &disagree, 3),
        "Binding",
        None,
    ));
    let mut listed_a = record_fields(1, 4);
    listed_a = with(&listed_a, -1, bstr(&ctx_a.pack_id));
    let lists = table_tree(
        &mut forest,
        &mut stream,
        (&ctx_a, &ctx_r),
        &records[..2],
        &[records[2].clone(), listed_a],
        None,
    );
    tests.push(load_case(
        "the pack table lists the pack of its own nodes with a record that differs from theirs",
        "InlineRecord",
        &table_load(&kek, &lists, 4),
        "Binding",
        None,
    ));

    // The same table with its leaves and root in one pack, the root's children short.
    let ctx_s = PackCtx::draw(&mut stream);
    forest.vault = ctx_s.vault_id;
    let ids: Vec<u8> = (0x41..=0x43u8).flat_map(|n| vec![n; 16]).collect();
    let shared = |forest: &mut Forest, stream: &mut Stream, share: Share| {
        shared_table_tree(forest, stream, &ctx_s, &records[..2], &records[2..], share)
    };
    let good = shared(&mut forest, &mut stream, Share::Good);
    tests.push(load_case(
        "a pack table whose leaves and root share one pack, the root's children in the short form",
        "SharedPack",
        &shared_load(&kek, &good),
        "Ok",
        Some(ids),
    ));
    let cases = [
        (
            Share::AtParent,
            "a short child named at the root's own place in the pack",
            "Layout",
        ),
        (
            Share::WrongBlob,
            "a short child that names a blob the pack does not list at that place",
            "Binding",
        ),
        (
            Share::ParentFirst,
            "a short child that lies after its parent in the pack",
            "Layout",
        ),
    ];
    for (share, comment, expect) in cases {
        let tree = shared(&mut forest, &mut stream, share);
        tests.push(load_case(
            comment,
            "ShortRef",
            &shared_load(&kek, &tree),
            expect,
            None,
        ));
    }

    // The same for a location tree: two leaves and the root in one pack that the table lists,
    // the root's children short; the second entry names another pack.
    let ctx_l = PackCtx::draw(&mut stream);
    forest.vault = ctx_l.vault_id;
    let shared_loc = shared_tree(
        &mut forest,
        &mut stream,
        &ctx_l,
        5,
        &[k1.clone(), k2.clone()],
        &[vec![(-1, bstr(&k1)), (-2, bstr(&ctx_l.pack_id))]],
        &[vec![(-1, bstr(&k2)), (-2, b(0x33, 16))]],
        Share::Good,
    );
    tests.push(load_case(
        "a location tree whose leaves and root share one pack, the root's children in the short form",
        "SharedPack",
        &Load {
            kind: "location",
            kek: &kek,
            packs: vec![&shared_loc.pack],
            root: shared_loc.root.clone(),
            level: 1,
            count: 2,
            // The table lists packs in `pack_seq` order: the shared pack is number 9.
            records: vec![shared_loc.pack.record.clone(), record_fields(0x33, 10)],
            lookup: Some(k2.clone()),
        },
        "Ok",
        Some(vec![0x33; 16]),
    ));

    // A snapshot node (kind 0x07) shares the key K_loc_e with the location node: in the pack under
    // the location key of kind 0x05, only the kind byte of the AAD says it is not one.
    let as_snapshot = forest.seal_as(&leaf_of(&entries), 7, 2, &k1, 2);
    let snapshot_key = [&[5u8][..], &as_snapshot.id].concat();
    let snapshot_pack = packed(
        &mut stream,
        &kek,
        &ctx_l,
        &[(snapshot_key, as_snapshot.bytes.clone())],
        2,
    );
    tests.push(load_case(
        "a node sealed as a snapshot node (kind 0x07, the same key K_loc_e) does not open as a location node",
        "LocatedKind",
        &Load {
            kind: "location",
            kek: &kek,
            packs: vec![&snapshot_pack],
            root: located_ref(
                &as_snapshot,
                Some(2),
                &snapshot_pack.record,
                snapshot_pack.at[0],
            ),
            level: 0,
            count: 2,
            records: vec![snapshot_pack.record.clone()],
            lookup: Some(k1.clone()),
        },
        "Decrypt",
        None,
    ));
    tests
}

// ----------------------------------------------------------------------------------------------
// DEK wraps

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn dek_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "dek-wrap");
    let kek: [u8; 32] = stream.bytes();
    let vault: [u8; 16] = stream.bytes();
    let object: [u8; 16] = stream.bytes();
    let dek_id: [u8; 16] = stream.bytes();
    let salt: [u8; 32] = stream.bytes();
    let dek: [u8; 32] = stream.bytes();
    let rand: [u8; 32] = stream.bytes();
    let wrap_with = |label: &'static str,
                     aad_label: &'static str,
                     epoch: u32,
                     object: &[u8; 16],
                     dek_id: &[u8; 16],
                     salt: &[u8; 32],
                     plain: &[u8; 32]|
     -> Vec<u8> {
        let key = cx::kdf(
            &kek,
            None,
            labels::full("kdf", label),
            &[&vault[..], &epoch.to_be_bytes()].concat(),
        );
        let aad = if aad_label == "dek-wrap" {
            cx::aad(
                labels::full("aad", aad_label),
                &[&vault, object, dek_id, salt, &epoch.to_be_bytes()],
            )
        } else {
            cx::aad(
                labels::full("aad", aad_label),
                &[&vault, object, &epoch.to_be_bytes()],
            )
        };
        let nonce = cx::hedged_nonce(&key, &aad, plain, &rand);
        cx::seal(&key, &aad, plain, &nonce)
    };
    let wrap = wrap_with("dek-wrap", "dek-wrap", 2, &object, &dek_id, &salt, &dek);
    assert_eq!(wrap.len(), 104);
    let entry = |object: &[u8], dek_id: &[u8], salt: &[u8], epoch: u64, wrap: &[u8]| -> Vec<u8> {
        map(&[
            (-1, bstr(object)),
            (-2, bstr(dek_id)),
            (-3, bstr(salt)),
            (-4, uint(epoch)),
            (-5, bstr(wrap)),
        ])
    };
    let case = |comment: &'static str,
                flag: &'static str,
                held: &[i64],
                entry: Vec<u8>,
                expect: &'static str|
     -> TestCase {
        let test = TestCase::new(
            comment,
            &[flag],
            expect,
            vec![
                ("kek", Input::bytes(&kek)),
                ("vaultId", Input::bytes(&vault)),
                ("heldEpochs", Input::Ints(held.to_vec())),
                ("entry", Input::Bytes(entry)),
            ],
        );
        if expect == "Ok" {
            test.with_outputs(vec![("dek", Input::bytes(&dek))])
        } else {
            test
        }
    };
    let mut other = object;
    other[0] ^= 1;
    let mut other_dek = dek_id;
    other_dek[0] ^= 1;
    let mut other_salt = salt;
    other_salt[0] ^= 1;
    let mut flipped = wrap.clone();
    flipped[103] ^= 1;
    let mut zero_nonce = wrap.clone();
    zero_nonce[..24].fill(0);
    let zero_dek = wrap_with("dek-wrap", "dek-wrap", 2, &object, &dek_id, &salt, &[0; 32]);
    let pack_wrap = wrap_with(
        "pack-key-wrap",
        "pack-key-wrap",
        2,
        &object,
        &dek_id,
        &salt,
        &dek,
    );
    let epoch3 = wrap_with("dek-wrap", "dek-wrap", 3, &object, &dek_id, &salt, &dek);
    vec![
        case(
            "a DEK wrap that opens for its object, DEK, salt and epoch",
            "DekWrap",
            &[2],
            entry(&object, &dek_id, &salt, 2, &wrap),
            "Ok",
        ),
        case(
            "the wrap moved to another object",
            "DekWrap",
            &[2],
            entry(&other, &dek_id, &salt, 2, &wrap),
            "Decrypt",
        ),
        case(
            "the wrap moved to another DEK ID",
            "DekWrap",
            &[2],
            entry(&object, &other_dek, &salt, 2, &wrap),
            "Decrypt",
        ),
        case(
            "the wrap with another salt",
            "DekWrap",
            &[2],
            entry(&object, &dek_id, &other_salt, 2, &wrap),
            "Decrypt",
        ),
        case(
            "the wrap with its epoch changed to 3",
            "DekWrap",
            &[2, 3],
            entry(&object, &dek_id, &salt, 3, &wrap),
            "Decrypt",
        ),
        case(
            "a wrap made under epoch 3 and listed under epoch 3",
            "DekWrap",
            &[2, 3],
            entry(&object, &dek_id, &salt, 3, &epoch3),
            "Ok",
        ),
        case(
            "an epoch the reader holds no key for",
            "MissingKey",
            &[2],
            entry(&object, &dek_id, &salt, 4, &wrap),
            "MissingKey",
        ),
        case(
            "an epoch the reader holds no key for, whatever the wrap holds",
            "MissingKey",
            &[3],
            entry(&object, &dek_id, &salt, 2, &wrap),
            "MissingKey",
        ),
        case(
            "a changed tag",
            "DekWrap",
            &[2],
            entry(&object, &dek_id, &salt, 2, &flipped),
            "Decrypt",
        ),
        case(
            "an all-zero nonce",
            "DekWrap",
            &[2],
            entry(&object, &dek_id, &salt, 2, &zero_nonce),
            "ZeroValue",
        ),
        case(
            "a wrap of an all-zero key",
            "DekWrap",
            &[2],
            entry(&object, &dek_id, &salt, 2, &zero_dek),
            "ZeroValue",
        ),
        case(
            "a pack-key wrap in a key-table entry",
            "DekWrap",
            &[2],
            entry(&object, &dek_id, &salt, 2, &pack_wrap),
            "Decrypt",
        ),
    ]
}

#[allow(clippy::too_many_lines, reason = "one table of notes")]
fn notes() -> Vec<(&'static str, &'static [&'static str], &'static str)> {
    vec![
        (
            "SealedSize",
            &["FS-95", "FS-58", "FS-93", "T-39"],
            "a sealed node is checked in this order: its hash (Binding), its length against 2,097,152 plus the 72 bytes of a seal (Limit), then the seal (Decrypt)",
        ),
        (
            "LargestEntry",
            &["FS-58", "FS-11", "T-39"],
            "the largest located ref the CDDL allows, which a node must hold twice over",
        ),
        (
            "NodeSize",
            &["FS-11", "FS-72", "T-39"],
            "a node of at most 2,097,152 bytes: the size is decided from the length, before the node is read",
        ),
        (
            "SplitNatural",
            &["FS-58", "FS-72", "FS-11", "FS-95", "M-50", "T-98"],
            "a node ends after a candidate item (a keyed word with its leading bits zero) that comes at least the minimum of items after the last candidate: the cuts depend on the keys alone, never on the values or sizes, and the same content gives the same nodes",
        ),
        (
            "SplitMinItems",
            &["FS-58", "FS-72", "FS-11", "FS-95", "M-50", "T-98"],
            "a natural cut needs the minimum of items since the last candidate, so every node it closes holds at least that many and each level shrinks by that factor whatever the keys are; a key with a candidate at every item cuts at the bounds only",
        ),
        (
            "SplitGap",
            &["FS-58", "FS-72", "FS-11", "FS-95", "M-50", "T-98"],
            "the count of items runs from the last candidate and not from the last cut, so a cut is decided by the items around it and an edit moves only the cuts near it",
        ),
        (
            "SplitMixed",
            &["FS-58", "FS-72", "FS-11", "FS-95", "M-50", "T-98"],
            "a forced cut (the count or the size bound) and a natural cut in one level: a forced cut does not reset the count of items since the last candidate, so each natural cut is still decided by the items around it, and a node ends at whichever comes first",
        ),
        (
            "SplitByCount",
            &["FS-58", "FS-72", "FS-11", "T-86"],
            "with no natural cut a node takes the next entry unless it would pass 4,096 entries (a forced cut): the last node takes the remainder",
        ),
        (
            "SplitBySize",
            &["FS-58", "FS-72", "FS-11", "T-39", "T-86"],
            "a node also stops before it would pass the size bound (a forced cut), so the largest valid entries and children can always be written",
        ),
        (
            "SplitExact",
            &["FS-58", "FS-72", "FS-11", "T-86"],
            "the size counts the array head that grows with the number of items: a node of exactly the bound holds, one byte less splits",
        ),
        (
            "SplitLimit",
            &["FS-11", "T-39"],
            "an entry that does not fit a node alone is Limit",
        ),
        (
            "Shape",
            &["FS-58", "FS-10", "T-39"],
            "a structure of 10.5 with its keys, types and sizes",
        ),
        (
            "ZeroValues",
            &["FS-03", "FS-04", "FS-58", "T-39"],
            "an all-zero ID, hash or salt, and a counter or epoch of 0",
        ),
        (
            "UnknownKeys",
            &["FS-20", "FS-22", "FS-58", "T-83"],
            "an unknown critical key is refused, an unknown non-critical or GREASE key is ignored",
        ),
        (
            "Canonical",
            &["FS-08", "FS-58", "T-83"],
            "bytes that are not the deterministic encoding of their value",
        ),
        (
            "PackRecordRanges",
            &["FS-58", "FS-10", "T-39"],
            "size class 18 to 24, k 1 to 255, m 0 to 254, pack kind 1 or 2, epochs of 32 bits, at their exact edges",
        ),
        (
            "ShardList",
            &["FS-58", "FS-62", "T-39"],
            "k + m is at most 255 and the record lists k + m shard IDs, decided from the head of the list before an ID is read",
        ),
        (
            "Order",
            &["FS-93", "FS-58", "T-39"],
            "the first failing key in byte order decides",
        ),
        (
            "LocKeyShape",
            &["FS-58", "FS-60", "FS-03", "T-39"],
            "a location key is 33 bytes with a kind of 0x02 to 0x06 or 0x08 or 49 bytes starting 0x01, with no all-zero ID",
        ),
        (
            "LocatedBounds",
            &["FS-58", "FS-60", "T-47"],
            "a located blob is at least 72 bytes and ends before the header the smallest pack allows, in u64 arithmetic",
        ),
        (
            "NodeShape",
            &["FS-58", "FS-72", "T-39"],
            "a tree node is `{-1 level, -2 items}` of entries or children",
        ),
        (
            "NodeLevel",
            &["FS-72", "T-86"],
            "a node holds the level its parent says, which is one less than the parent's",
        ),
        (
            "KeyOrder",
            &["FS-72", "T-86", "T-83"],
            "keys strictly increase in a node and among its children: a repeat is as wrong as a swap",
        ),
        (
            "ChildCounts",
            &["FS-72", "T-86", "T-39"],
            "a child holds at least one entry and at most 4,096 to the power of its level plus one, and the counts add up without overflow",
        ),
        (
            "NodeWidth",
            &["FS-11", "FS-72", "T-39"],
            "at most 4,096 entries or children per node, decided from the head of the array",
        ),
        (
            "TreeShape",
            &["FS-72", "M-40", "T-86"],
            "a tree reads back as its sorted entries",
        ),
        (
            "TreeCounts",
            &["FS-72", "M-40", "T-86"],
            "the root's leaf count is what the tree holds",
        ),
        (
            "FirstKey",
            &["FS-72", "M-40", "T-86"],
            "a child's first key is the first key of the node it names",
        ),
        (
            "KeyRange",
            &["FS-72", "M-40", "T-86"],
            "no key of a child reaches the next child's first key, so a node listed twice repeats keys",
        ),
        (
            "Loop",
            &["FS-72", "FS-11", "T-39"],
            "a node that lists a node of its own level or above is refused: the level falls by one per step, so no loop is read",
        ),
        (
            "Depth",
            &["FS-11", "FS-72", "T-39"],
            "a tree is at most 16 levels deep, the root's level at most 15; a deeper root is refused before anything is read",
        ),
        (
            "BlobHash",
            &["FS-58", "T-47", "T-86"],
            "the sealed bytes are checked against blob_hash before they are decrypted",
        ),
        (
            "NodeEpoch",
            &["FS-57", "FS-58", "FS-30", "M-8"],
            "a node reference carries the epoch of its key; an absent epoch is refused, an unheld one is a missed key and a node under another epoch does not open",
        ),
        (
            "NodeKind",
            &["FS-57", "FS-58", "M-8"],
            "a node sealed as another kind of meta blob does not open",
        ),
        (
            "PackResolve",
            &["FS-58", "FS-60", "T-47", "T-86"],
            "a blob is found in the pack its record names, through the pack header",
        ),
        (
            "EntryAgrees",
            &["FS-58", "T-47", "T-86"],
            "the offset and length of a located ref equal the header's entry",
        ),
        (
            "HeaderAgrees",
            &["FS-58", "FS-60", "T-47", "T-86"],
            "the pack header names the record's pack and kind, lists the blob once and lists it at all",
        ),
        (
            "RecordAgrees",
            &["FS-58", "FS-62", "FS-64", "T-47"],
            "the shard, its pack hash, size class and kind are the record's",
        ),
        (
            "ErasureP4",
            &["FS-58", "FS-61", "FS-62", "T-47"],
            "erasure coding is Phase 4",
        ),
        (
            "PackKeyWrap",
            &["FS-50", "FS-58", "FS-30", "M-8"],
            "a pack-key wrap opens only for its pack and epoch",
        ),
        (
            "MissingKey",
            &["FS-30", "FS-58", "M-8"],
            "a key lookup that misses is MissingKey and never a stand-in key",
        ),
        (
            "InlineRecord",
            &["FS-58", "T-86", "T-47"],
            "a located ref's inline pack record equals the pack table's record for that pack",
        ),
        (
            "PackTable",
            &["FS-58", "FS-72", "T-86"],
            "the pack table is in pack_seq order with every pack_id once",
        ),
        (
            "LocatedRead",
            &["FS-58", "FS-72", "T-86", "T-47"],
            "a location tree or pack table is read through located refs, each carrying the pack record of the pack that holds its node",
        ),
        (
            "ShortRef",
            &["FS-58", "FS-93", "T-47", "T-86", "T-39"],
            "a child of a node of the location tree or the pack table may name a blob of the pack its node was read from without a pack record (the short form); it resolves against that pack, lies strictly before its node, and means nothing anywhere else",
        ),
        (
            "SharedPack",
            &["FS-58", "FS-87", "T-47", "T-86"],
            "the nodes of a tree may share a pack, a parent holding the short reference of a child in its own pack",
        ),
        (
            "CandidateEntry",
            &["FS-91", "FS-93", "FS-04", "T-39", "M-44"],
            "a candidate entry is [shard_id of 32 bytes, marked_at_seq from 1, marked_at_time]: any other field, type or number of fields is Schema",
        ),
        (
            "CandidateZero",
            &["FS-91", "FS-03", "FS-04", "T-39"],
            "an all-zero shard ID or a sequence of 0 in a candidate entry is ZeroValue",
        ),
        (
            "CandidateOrder",
            &["FS-91", "FS-93", "T-39"],
            "the first item that breaks a rule decides, in byte order: the head of the array, then the shard ID, the sequence and the time",
        ),
        (
            "CandidateCanonical",
            &["FS-08", "FS-91", "T-83"],
            "a candidate entry is deterministic CBOR: shortest integers, definite lengths, nothing after the item",
        ),
        (
            "CandidateTree",
            &["FS-72", "FS-91", "FS-95", "T-86", "M-44"],
            "a node of the candidate tree (kind 0x08) is checked as the nodes of every tree are, with the entries sorted by shard ID, strictly, and a child that is a reference (a short ref has no meaning there)",
        ),
        (
            "CandidateKind",
            &["FS-57", "FS-91", "M-8", "T-35", "T-86"],
            "a candidate node and a location node are sealed under the same key K_loc_e (10.4): only the kind byte of the AAD (FS-57) tells them apart, so a node sealed as another kind does not open as a candidate node (Decrypt)",
        ),
        (
            "LocatedKind",
            &["FS-57", "FS-58", "M-8", "T-35", "T-86"],
            "a snapshot node (kind 0x07) is sealed under the same key K_loc_e as a location node, so a node sealed as one does not open as the other: only the kind byte of the AAD tells them apart (Decrypt)",
        ),
        (
            "CandidateEdit",
            &["FS-95", "FS-91", "M-50", "T-98"],
            "an edit of the candidate tree gives the tree of a build from nothing of the entries that are left (FS-95 item 9)",
        ),
        (
            "DekWrap",
            &["FS-50", "FS-58", "M-8", "T-35"],
            "a DEK wrap opens only for its object, DEK ID, salt and epoch",
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-10-tables.json",
        set: "TV-10",
        structure: "storage-tables",
        seed: Some(seed),
        extra: Vec::new(),
        notes: notes(),
        groups: vec![
            ("StructureParse", structure_tests_all()),
            ("NodeParse", node_tests_all()),
            ("Split", crate::tv10_split::split_tests()),
            ("Edit", crate::tv10_candidates::edit_tests()),
            ("DekWrapOpen", dek_tests(&seed)),
        ],
    }
    .with_used_notes()
}

/// The groups of TV-10 that read a tree or a pack through real packs and sealed nodes, which
/// TV-22 holds since part 7d4 moved them out to keep TV-10 under the 1 MiB hygiene limit: the
/// same cases, byte for byte (the same seed and the same builders).
pub(crate) fn reads_set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-22-table-reads.json",
        set: "TV-22",
        structure: "table-reads",
        seed: Some(seed),
        extra: Vec::new(),
        notes: notes(),
        groups: vec![
            ("TreeRead", tree_read_tests(&seed)),
            ("PackResolve", resolve_tests(&seed)),
            ("InlineRecord", table_tests()),
            ("LocatedTree", located_tests(&seed)),
            (
                "TreeKind",
                vec![crate::tv10_candidates::tree_tests(&seed).1],
            ),
        ],
    }
    .with_used_notes()
}

/// `TreeRead`: the trees of sealed nodes and the sealed-size cases of FS-95.
fn tree_read_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut tests = tree_tests(seed);
    tests.extend(crate::tv10_candidates::tree_tests(seed).0);
    let forest = Forest::labelled(seed, "sealed-size");
    tests.extend(crate::split::sealed_size_cases(
        &forest.kek,
        &forest.vault,
        Some("key-table"),
    ));
    tests
}

fn structure_tests_all() -> Vec<TestCase> {
    let mut tests = structure_tests();
    tests.extend(crate::tv10_candidates::structure_tests());
    tests
}

fn node_tests_all() -> Vec<TestCase> {
    let mut tests = node_tests();
    tests.extend(crate::tv10_candidates::node_tests());
    tests.extend(largest_node_tests());
    tests.extend(short_node_tests());
    tests
}

/// The short form of a located ref, `{-1 ref, -3 offset, -4 length}`: a blob in the pack of the
/// node that holds the reference (FS-58, part 7d1), in the fields a writer gives it.
fn short_fields(offset: u64, length: u64) -> Fields {
    vec![
        (-1, map(&ref_fields())),
        (-3, uint(offset)),
        (-4, uint(length)),
    ]
}

/// A node at `level` 1 of the location tree or the pack table with one child, `reference`.
fn one_child(reference: Vec<u8>) -> Vec<u8> {
    inner_of(
        1,
        &[map(&[(-1, bstr(&[1])), (-2, reference), (-3, uint(5))])],
    )
}

/// A `NodeParse` case that reads the node through `parent`, the located ref of the node itself
/// (none where no reference can resolve a short child).
fn node_under(
    kind: &'static str,
    comment: &'static str,
    parent: Option<&Fields>,
    cbor: Vec<u8>,
    expect: &'static str,
    count: Option<usize>,
) -> TestCase {
    let mut case = node(kind, comment, "ShortRef", 1, cbor, expect, count);
    if let Some(parent) = parent {
        case.inputs.push(("parent", Input::Bytes(map(parent))));
    }
    case
}

/// `NodeParse` cases of the short form: where it resolves, where it has no meaning, and every
/// way a child can lie wrongly in its parent's pack.
#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn short_node_tests() -> Vec<TestCase> {
    // A parent at offset 1,000 of 300 bytes, in the pack of record 7.
    let parent = located_fields(1_000, 300);
    let (loc, pt) = ("location", "pack-table");
    let at = |offset: u64, length: u64| one_child(map(&short_fields(offset, length)));
    let mut tests = Vec::new();
    for kind in [loc, pt] {
        tests.push(node_under(
            kind,
            "a short child that ends exactly where its parent begins",
            Some(&parent),
            at(800, 200),
            "Ok",
            Some(5),
        ));
        tests.push(node_under(
            kind,
            "a short child that ends one byte after its parent begins",
            Some(&parent),
            at(801, 200),
            "Layout",
            None,
        ));
        tests.push(node_under(
            kind,
            "a short child at its parent's own place",
            Some(&parent),
            at(1_000, 300),
            "Layout",
            None,
        ));
        tests.push(node_under(
            kind,
            "a short child after its parent",
            Some(&parent),
            at(1_300, 200),
            "Layout",
            None,
        ));
        tests.push(node_under(
            kind,
            "a short child with no parent to resolve against",
            None,
            at(0, 200),
            "Schema",
            None,
        ));
        tests.push(node_under(
            kind,
            "a short child of 71 bytes, under the smallest blob",
            Some(&parent),
            at(0, 71),
            "Layout",
            None,
        ));
        tests.push(node_under(
            kind,
            "a short child whose offset and length overflow",
            Some(&parent),
            at(u64::MAX, 72),
            "Layout",
            None,
        ));
        tests.push(node_under(
            kind,
            "a full child in a node that has a parent keeps its own record",
            Some(&parent),
            one_child(map(&located_fields(0, 200))),
            "Ok",
            Some(5),
        ));
        tests.push(node_under(
            kind,
            "a short child with an unknown critical key",
            Some(&parent),
            one_child(map(&with(&short_fields(0, 200), -5, uint(1)))),
            "UnknownCritical",
            None,
        ));
        tests.push(node_under(
            kind,
            "a short child with a missing blob reference",
            Some(&parent),
            one_child(map(&without(&short_fields(0, 200), -1))),
            "Schema",
            None,
        ));
        tests.push(node_under(
            kind,
            "a short child with its keys out of order",
            Some(&parent),
            one_child(map_in_order(&[
                (-3, uint(0)),
                (-1, map(&ref_fields())),
                (-4, uint(200)),
            ])),
            "NonCanonical",
            None,
        ));
    }
    // A leaf holds entries and no references: a short ref where an entry is.
    for kind in [loc, pt] {
        tests.push(node(
            kind,
            "a leaf whose entry is a short located ref",
            "ShortRef",
            0,
            leaf_of(&[map(&short_fields(0, 200))]),
            "Schema",
            None,
        ));
    }
    // A tree whose nodes are not located never has the short form: its child is a reference
    // `{-1 blob_id, -2 blob_hash, -3 epoch}`, and a located ref's map has a map at -1.
    tests.push(node_under(
        "key-table",
        "a short located ref as the child of a key-table node",
        None,
        at(0, 200),
        "Schema",
        None,
    ));
    tests
}

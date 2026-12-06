//! The candidate entry and tree of TV-10 (format spec 10.5, 14.1, FS-91, FS-95; v0.25):
//! `StructureParse` of `gc-candidate`, `NodeParse` of kind `gc-candidate`, the `Split` rows of the
//! candidate tree and the `Edit` group (a tree after an edit, which FS-95 item 9 defines as the
//! tree of a build from nothing of the same content).
//!
//! Written from the CDDL of 10.5, `[shard_id: bstr .size 32, marked_at_seq: 1..2^64-1,
//! marked_at_time: uint .size 8]`, sorted by the bytes of `shard_id`, strictly. The pattern
//! `gc-candidate-sequence` is entry `i` from 1: the shard `24 zero bytes ‖ u64be(i)`, sequence 1
//! and time 0.

use crate::cbor::{array, bstr, map, uint};
use crate::split::{self, Bounds, Item, MAX_BYTES, REAL};
use crate::test_case::{Input, TestCase};
use crate::tv10::{b, child, inner_of, leaf_of, node, parse};

/// The shard of entry `n`: 24 zero bytes then `u64be(n)`.
fn shard(n: u64) -> Vec<u8> {
    [&[0u8; 24][..], &n.to_be_bytes()].concat()
}

/// The CBOR of the entry `[shard, seq, time]`.
fn entry(shard: &[u8], seq: u64, time: u64) -> Vec<u8> {
    array(&[bstr(shard), uint(seq), uint(time)])
}

/// Entry `n` of the pattern.
pub(crate) fn pattern_entry(n: u64) -> Item {
    Item::entry(shard(n), entry(&shard(n), 1, 0))
}

fn structure(
    comment: &'static str,
    flag: &'static str,
    cbor: Vec<u8>,
    expect: &'static str,
) -> TestCase {
    parse("gc-candidate", comment, flag, cbor, expect)
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub(crate) fn structure_tests() -> Vec<TestCase> {
    let s = shard(9);
    let f = "CandidateEntry";
    let mut tests = vec![
        structure("a candidate entry", f, entry(&s, 7, 1_700_000_000), "Ok"),
        structure("the smallest sequence, 1", f, entry(&s, 1, 0), "Ok"),
        structure(
            "the largest sequence, 2^64 - 1, and time",
            f,
            entry(&s, u64::MAX, u64::MAX),
            "Ok",
        ),
        structure("a time of 0 is any time", f, entry(&s, 5, 0), "Ok"),
        structure(
            "a shard ID that is all zero",
            "CandidateZero",
            entry(&[0; 32], 7, 1),
            "ZeroValue",
        ),
        structure(
            "a sequence of 0",
            "CandidateZero",
            entry(&s, 0, 1),
            "ZeroValue",
        ),
        structure("a shard ID of 31 bytes", f, entry(&s[..31], 7, 1), "Schema"),
        structure(
            "a shard ID of 33 bytes",
            f,
            entry(&[&s[..], &[1][..]].concat(), 7, 1),
            "Schema",
        ),
        structure(
            "a number where the shard ID is",
            f,
            array(&[uint(1), uint(7), uint(1)]),
            "Schema",
        ),
        structure(
            "a text string where the shard ID is",
            f,
            array(&[[&[0x60 | 0x18, 32][..], &s[..]].concat(), uint(7), uint(1)]),
            "Schema",
        ),
        structure(
            "a byte string where the sequence is",
            f,
            array(&[bstr(&s), bstr(&[7]), uint(1)]),
            "Schema",
        ),
        structure(
            "a byte string where the time is",
            f,
            array(&[bstr(&s), uint(7), bstr(&[1])]),
            "Schema",
        ),
        structure(
            "a negative number where the sequence is",
            f,
            array(&[bstr(&s), vec![0x20], uint(1)]),
            "Schema",
        ),
        structure("an array of two", f, array(&[bstr(&s), uint(7)]), "Schema"),
        structure(
            "an array of four",
            f,
            array(&[bstr(&s), uint(7), uint(1), uint(1)]),
            "Schema",
        ),
        structure("an empty array", f, array(&[]), "Schema"),
        structure(
            "a map in place of the array",
            f,
            map(&[(-1, bstr(&s)), (-2, uint(7)), (-3, uint(1))]),
            "Schema",
        ),
        structure(
            "a sequence of 0 and a time of the wrong type: the sequence is first",
            "CandidateOrder",
            array(&[bstr(&s), uint(0), bstr(&[1])]),
            "ZeroValue",
        ),
        structure(
            "a shard ID of all zero and a sequence of 0: the shard is first",
            "CandidateOrder",
            entry(&[0; 32], 0, 1),
            "ZeroValue",
        ),
        structure(
            "a shard ID of 31 bytes and a sequence of 0: the size is first",
            "CandidateOrder",
            entry(&s[..31], 0, 1),
            "Schema",
        ),
        structure(
            "an array of four whose sequence is 0: the head of the array is first",
            "CandidateOrder",
            array(&[bstr(&s), uint(0), uint(1), uint(1)]),
            "Schema",
        ),
        structure(
            "a sequence written in two bytes",
            "CandidateCanonical",
            [vec![0x83], bstr(&s), vec![0x18, 7], uint(1)].concat(),
            "NonCanonical",
        ),
        structure(
            "an array of indefinite length",
            "CandidateCanonical",
            [&[0x9f][..], &bstr(&s), &uint(7), &uint(1), &[0xff]].concat(),
            "NonCanonical",
        ),
    ];
    let mut padded = entry(&s, 7, 1);
    padded.push(0);
    tests.push(structure(
        "a byte after the entry",
        "CandidateCanonical",
        padded,
        "TrailingBytes",
    ));
    tests
}

fn nodes_of(count: u64) -> Vec<Vec<u8>> {
    (1..=count).map(|n| entry(&shard(n * 2), 1, n)).collect()
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub(crate) fn node_tests() -> Vec<TestCase> {
    let kind = "gc-candidate";
    let mut tests = vec![
        node(
            kind,
            "a leaf of three entries",
            "CandidateTree",
            0,
            leaf_of(&nodes_of(3)),
            "Ok",
            Some(3),
        ),
        node(
            kind,
            "an empty leaf",
            "CandidateTree",
            0,
            leaf_of(&[]),
            "Ok",
            Some(0),
        ),
        node(
            kind,
            "entries out of order",
            "CandidateTree",
            0,
            leaf_of(&[nodes_of(3)[1].clone(), nodes_of(3)[0].clone()]),
            "Merkle",
            None,
        ),
        node(
            kind,
            "a shard ID repeated",
            "CandidateTree",
            0,
            leaf_of(&[nodes_of(3)[0].clone(), nodes_of(3)[0].clone()]),
            "Merkle",
            None,
        ),
        node(
            kind,
            "an entry with a sequence of 0",
            "CandidateEntry",
            0,
            leaf_of(&[entry(&shard(2), 0, 1)]),
            "ZeroValue",
            None,
        ),
        node(
            kind,
            "an entry of two items",
            "CandidateEntry",
            0,
            leaf_of(&[array(&[bstr(&shard(2)), uint(1)])]),
            "Schema",
            None,
        ),
        node(
            kind,
            "a node of level 1 with two children, in the order of their first keys",
            "CandidateTree",
            1,
            inner_of(1, &[child(&shard(2), 1, 2), child(&shard(8), 2, 3)]),
            "Ok",
            Some(5),
        ),
        node(
            kind,
            "children out of order",
            "CandidateTree",
            1,
            inner_of(1, &[child(&shard(8), 1, 2), child(&shard(2), 2, 3)]),
            "Merkle",
            None,
        ),
        node(
            kind,
            "a child that is a short ref, which only the location tree and the pack table have",
            "CandidateTree",
            1,
            inner_of(
                1,
                &[map(&[
                    (-1, bstr(&shard(2))),
                    (
                        -2,
                        map(&[
                            (-1, map(&[(-1, b(1, 32)), (-2, b(2, 32)), (-3, uint(2))])),
                            (-3, uint(0)),
                            (-4, uint(100)),
                        ]),
                    ),
                    (-3, uint(1)),
                ])],
            ),
            "Schema",
            None,
        ),
    ];
    for (comment, count, expect) in [
        ("a leaf of exactly 4,096 entries", 4096, "Ok"),
        (
            "a leaf of 4,097 entries is Limit from the head of its array",
            4097,
            "Limit",
        ),
    ] {
        let mut case = TestCase::new(
            comment,
            &["CandidateTree"],
            expect,
            vec![
                ("kind", Input::text(kind)),
                ("level", Input::Int(0)),
                ("pattern", Input::text("gc-candidate-sequence")),
                ("count", Input::Int(count)),
            ],
        );
        if expect == "Ok" {
            case = case.with_outputs(vec![("count", Input::Int(count))]);
        }
        tests.push(case);
    }
    tests
}

/// The rows of the `Split` group for the candidate tree: (comment, flag, count, bounds).
pub(crate) fn split_rows() -> Vec<(&'static str, &'static str, usize, Bounds)> {
    vec![
        (
            "5,000 candidate entries at the format's parameters: nodes end at keyed boundaries",
            "SplitNatural",
            5000,
            REAL,
        ),
        (
            "4,097 candidate entries with every item a candidate: the bounds alone cut",
            "SplitMinItems",
            4097,
            Bounds {
                min_items: 16,
                target_shift: 0,
                ..REAL
            },
        ),
        (
            "5,000 candidate entries with small nodes: the inner levels end at keyed boundaries too",
            "SplitNatural",
            5000,
            Bounds {
                min_items: 4,
                target_shift: 3,
                ..REAL
            },
        ),
        (
            "3,000 candidate entries with the fan-out lowered to 24: forced cuts by count among keyed ones",
            "SplitMixed",
            3000,
            Bounds { fanout: 24, ..REAL },
        ),
    ]
}

/// The widths the rule gives the candidate tree of the entries `numbers` (by `n`).
pub(crate) fn widths(numbers: &[u64], bounds: Bounds) -> Option<Vec<Vec<usize>>> {
    let items: Vec<Item> = numbers.iter().map(|n| pattern_entry(*n)).collect();
    split::widths(items, &crate::tv10_split::blob_ref(), bounds, 0x08)
}

pub(crate) fn split_entries(count: usize) -> Vec<Item> {
    (1..=count as u64).map(pattern_entry).collect()
}

/// A tree after an edit. The base tree is the candidates `n = 2, 4, ..., 2 × count`; the edit
/// adds the entries `adds` (each `n` with sequence 1 and time 0, an even `n` already there being
/// the same entry) and removes the entries `removes`. FS-95 item 9 says the result is the tree
/// of a build from nothing of the entries left, so the expected widths come from the rule applied
/// to them.
fn edit_case(
    comment: &'static str,
    count: u64,
    adds: &[u64],
    removes: &[u64],
    bounds: Bounds,
) -> TestCase {
    let mut left: std::collections::BTreeSet<u64> = (1..=count).map(|i| i * 2).collect();
    for n in removes {
        left.remove(n);
    }
    for n in adds {
        left.insert(*n);
    }
    let numbers: Vec<u64> = left.into_iter().collect();
    let result = widths(&numbers, bounds);
    let inputs = vec![
        ("kind", Input::text("gc-candidate")),
        ("pattern", Input::text("gc-candidate-evens")),
        (
            "adds",
            Input::Ints(
                adds.iter()
                    .map(|n| i64::try_from(*n).expect("small"))
                    .collect(),
            ),
        ),
        (
            "removes",
            Input::Ints(
                removes
                    .iter()
                    .map(|n| i64::try_from(*n).expect("small"))
                    .collect(),
            ),
        ),
    ];
    let mut case = split::case(
        comment,
        "CandidateEdit",
        inputs,
        usize::try_from(count).expect("small"),
        bounds,
        result,
    );
    // `count` is the base tree's; the result holds the entries that are left.
    for (name, value) in &mut case.outputs {
        if *name == "count" {
            *value = Input::Int(i64::try_from(numbers.len()).expect("small"));
        }
    }
    case
}

pub(crate) fn edit_tests() -> Vec<TestCase> {
    let small = Bounds {
        min_items: 4,
        target_shift: 3,
        ..REAL
    };
    let tiny = Bounds {
        fanout: 6,
        min_items: 3,
        target_shift: 2,
        max_bytes: MAX_BYTES,
    };
    vec![
        edit_case(
            "three entries inserted in the middle of 600",
            600,
            &[301, 303, 305],
            &[],
            small,
        ),
        edit_case(
            "40 entries removed from the front of 600",
            600,
            &[],
            &(1..=40).map(|i| i * 2).collect::<Vec<_>>(),
            small,
        ),
        edit_case(
            "40 entries removed from the end of 600",
            600,
            &[],
            &(561..=600).map(|i| i * 2).collect::<Vec<_>>(),
            small,
        ),
        edit_case(
            "100 entries added after the last of 600",
            600,
            &(1201..1301).collect::<Vec<_>>(),
            &[],
            small,
        ),
        edit_case(
            "everything but five entries removed: the tree shrinks to one node",
            600,
            &[],
            &(6..=600).map(|i| i * 2).collect::<Vec<_>>(),
            small,
        ),
        edit_case(
            "a removal of an entry the tree does not hold and an entry put as it is change nothing",
            600,
            &[400],
            &[3, 5],
            small,
        ),
        edit_case(
            "entries added at the front and removed at the end together, in nodes of at most six",
            200,
            &[1, 3, 5, 7],
            &(190..=200).map(|i| i * 2).collect::<Vec<_>>(),
            tiny,
        ),
        edit_case(
            "two entries inserted in 3,000 at the format's parameters",
            3000,
            &[2999, 3001],
            &[],
            REAL,
        ),
    ]
}

// ----------------------------------------------------------------------------------------------
// Trees of sealed candidate nodes (the `TreeRead` group of TV-22)

use crate::tv10::{Forest, Root, Sealed, tree_case};

/// The sealed leaf of the entries `ns` (entry `n` is `[shard(n), 1, n]`), under `kind` and
/// `epoch`.
fn leaf(forest: &mut Forest, ns: &[u64], kind: u8, epoch: u32) -> Sealed {
    let entries: Vec<Vec<u8>> = ns.iter().map(|n| entry(&shard(*n), 1, *n)).collect();
    forest.seal_as(
        &leaf_of(&entries),
        kind,
        epoch,
        &shard(ns[0]),
        ns.len() as u64,
    )
}

fn keys(ns: &[u64]) -> Vec<u8> {
    ns.iter().flat_map(|n| shard(*n)).collect()
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
/// The cases of `TreeRead` and the one case of `TreeKind`, a separate group at the end of TV-22 so
/// that no earlier case changes its tcId.
pub(crate) fn tree_tests(seed: &[u8; 32]) -> (Vec<TestCase>, TestCase) {
    let mut forest = Forest::labelled(seed, "candidate-tree");
    forest.kind = "gc-candidate";
    let mut tests = Vec::new();
    let one = leaf(&mut forest, &[2, 4, 6], 0x08, 2);
    let root = Root::of(&one, 0);
    let single = std::slice::from_ref(&one);
    tests.push(tree_case(
        &forest,
        ("a candidate tree of one leaf", "CandidateTree"),
        &root,
        single,
        "iterate",
        "Ok",
        Some(keys(&[2, 4, 6])),
    ));
    tests.push(tree_case(
        &forest,
        ("a lookup that finds its shard", "CandidateTree"),
        &root,
        single,
        "get",
        "Ok",
        Some(shard(4)),
    ));
    let mut missing = tree_case(
        &forest,
        ("a lookup that finds nothing", "CandidateTree"),
        &root,
        single,
        "get",
        "Ok",
        None,
    );
    missing.inputs.push(("key", Input::Bytes(shard(5))));
    tests.push(missing);
    let empty = forest.seal_as(&leaf_of(&[]), 0x08, 2, &[], 0);
    tests.push(tree_case(
        &forest,
        (
            "a candidate tree of count 0 is one empty leaf",
            "CandidateTree",
        ),
        &Root::of(&empty, 0),
        std::slice::from_ref(&empty),
        "iterate",
        "Ok",
        Some(Vec::new()),
    ));
    // Two levels.
    let left = leaf(&mut forest, &[2, 4], 0x08, 2);
    let right = leaf(&mut forest, &[10, 12, 14], 0x08, 2);
    let top = forest.seal_as(
        &inner_of(1, &[left.child(), right.child()]),
        0x08,
        2,
        &left.first_key,
        5,
    );
    let two = [left.clone(), right.clone(), top.clone()];
    tests.push(tree_case(
        &forest,
        ("two leaves under a root of level 1", "CandidateTree"),
        &Root::of(&top, 1),
        &two,
        "iterate",
        "Ok",
        Some(keys(&[2, 4, 10, 12, 14])),
    ));
    tests.push(tree_case(
        &forest,
        ("the root count is one over", "TreeCounts"),
        &Root {
            count: "6".to_owned(),
            ..Root::of(&top, 1)
        },
        &two,
        "iterate",
        "Merkle",
        None,
    ));
    tests.push(tree_case(
        &forest,
        ("the root says level 1 for a leaf", "NodeLevel"),
        &Root::of(&one, 1),
        single,
        "iterate",
        "Merkle",
        None,
    ));
    // The same bytes sealed for another kind, another epoch or under another hash.
    let as_location = leaf(&mut forest, &[2, 4, 6], 0x05, 2);
    tests.push(tree_case(
        &forest,
        (
            "a node sealed as a location node (kind 0x05, the same key K_loc_e) does not open as a candidate node",
            "CandidateKind",
        ),
        &Root::of(&as_location, 0),
        std::slice::from_ref(&as_location),
        "iterate",
        "Decrypt",
        None,
    ));
    let as_key_table = leaf(&mut forest, &[2, 4, 6], 0x04, 2);
    tests.push(tree_case(
        &forest,
        (
            "a node sealed as a key-table node (another key) does not open as a candidate node",
            "CandidateKind",
        ),
        &Root::of(&as_key_table, 0),
        std::slice::from_ref(&as_key_table),
        "iterate",
        "Decrypt",
        None,
    ));
    let epoch3 = leaf(&mut forest, &[2, 4, 6], 0x08, 3);
    tests.push(tree_case(
        &forest,
        (
            "a node sealed under epoch 3 and named with epoch 2",
            "NodeEpoch",
        ),
        &Root::of(&epoch3, 0),
        std::slice::from_ref(&epoch3),
        "iterate",
        "Decrypt",
        None,
    ));
    tests.push(tree_case(
        &forest,
        (
            "a root whose hash is not the node's, checked before the seal",
            "BlobHash",
        ),
        &Root {
            hash: [0x77; 32],
            ..Root::of(&one, 0)
        },
        single,
        "iterate",
        "Binding",
        None,
    ));
    tests.push(tree_case(
        &forest,
        (
            "a root that names an epoch the reader holds no key for",
            "MissingKey",
        ),
        &Root {
            epoch: 7,
            ..Root::of(&one, 0)
        },
        single,
        "iterate",
        "MissingKey",
        None,
    ));
    let unsorted = {
        let cbor = leaf_of(&[entry(&shard(6), 1, 6), entry(&shard(2), 1, 2)]);
        forest.seal_as(&cbor, 0x08, 2, &shard(6), 2)
    };
    tests.push(tree_case(
        &forest,
        ("a sealed leaf whose shard IDs are out of order", "KeyOrder"),
        &Root::of(&unsorted, 0),
        std::slice::from_ref(&unsorted),
        "iterate",
        "Merkle",
        None,
    ));
    let zero_seq = {
        let cbor = leaf_of(&[entry(&shard(2), 0, 2)]);
        forest.seal_as(&cbor, 0x08, 2, &shard(2), 1)
    };
    tests.push(tree_case(
        &forest,
        (
            "a sealed leaf with an entry whose sequence is 0",
            "CandidateZero",
        ),
        &Root::of(&zero_seq, 0),
        std::slice::from_ref(&zero_seq),
        "iterate",
        "ZeroValue",
        None,
    ));
    let as_snapshot = leaf(&mut forest, &[2, 4, 6], 0x07, 2);
    let kind = tree_case(
        &forest,
        (
            "a node sealed as a snapshot node (kind 0x07, the same key K_loc_e) does not open as a candidate node",
            "CandidateKind",
        ),
        &Root::of(&as_snapshot, 0),
        std::slice::from_ref(&as_snapshot),
        "iterate",
        "Decrypt",
        None,
    );
    (tests, kind)
}

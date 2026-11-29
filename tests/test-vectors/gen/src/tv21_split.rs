//! The `Split` group of TV-21: how a tree of index entries is cut into nodes (format spec 10.5,
//! 12). The entries are not written out: the `index-paths` pattern gives entry `i` (from 0) a
//! path of `pathLen` bytes, a target of `targetLen` bytes (a file entry when -1) and
//! `unknownLen` bytes in an unknown key 1 (none when 0).
//!
//! The path is `pathLen` bytes of `a`, with a `/` at every 241st byte but the last (components
//! of 240 bytes, then the rest), and its first six bytes are `i` in decimal, so paths increase
//! with `i`. A file entry is `{-1 path, -2 1, -3 [0x01; 16], -4 1, -5 {-1 [0x01; 32], -2
//! [0x11; 32], -3 [0x01; 16]}, -6 1}`; a link is `{-1 path, -2 3, -7 target}` with a target of
//! bytes `0x74`; the unknown key holds `unknownLen` bytes `0xcd`. Every node is referred to by
//! `{-1 [0x01; 32], -2 [0x02; 32], -3 2}`. The result comes from [`split`], this crate's own
//! reading of the rule.

use crate::cbor::{bstr, map, uint};
use crate::split::{self, Bounds, FANOUT, Item, MAX_BYTES, REAL};
use crate::test_case::{Input, TestCase};

fn int(value: usize) -> i64 {
    i64::try_from(value).expect("small")
}

fn path_of(i: usize, len: usize) -> Vec<u8> {
    let mut path: Vec<u8> = (0..len)
        .map(|j| {
            if (j + 1) % 241 == 0 && j != len - 1 {
                b'/'
            } else {
                b'a'
            }
        })
        .collect();
    path[..6].copy_from_slice(format!("{i:06}").as_bytes());
    path
}

fn entry(i: usize, path_len: usize, target_len: i64, unknown_len: usize) -> Item {
    let path = path_of(i, path_len);
    let mut fields: Vec<(i64, Vec<u8>)> = vec![(-1, bstr(&path))];
    if target_len < 0 {
        fields.extend([
            (-2, uint(1)),
            (-3, bstr(&[1; 16])),
            (-4, uint(1)),
            (
                -5,
                map(&[
                    (-1, bstr(&[1; 32])),
                    (-2, bstr(&[0x11; 32])),
                    (-3, bstr(&[1; 16])),
                ]),
            ),
            (-6, uint(1)),
        ]);
    } else {
        fields.extend([
            (-2, uint(3)),
            (
                -7,
                bstr(&vec![b't'; usize::try_from(target_len).expect("small")]),
            ),
        ]);
    }
    if unknown_len > 0 {
        fields.push((1, bstr(&vec![0xcd; unknown_len])));
    }
    Item::entry(path, map(&fields))
}

fn reference() -> Vec<u8> {
    map(&[(-1, bstr(&[1; 32])), (-2, bstr(&[2; 32])), (-3, uint(2))])
}

/// The size of a node of the first `n` entries of a pattern.
fn node_of(n: usize, path_len: usize, target_len: i64) -> usize {
    let bytes: usize = (0..n)
        .map(|i| entry(i, path_len, target_len, 0).cbor.len())
        .sum();
    split::node_len(n, bytes)
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub(crate) fn split_tests() -> Vec<TestCase> {
    let mut tests = Vec::new();
    let mut add = |comment: &'static str,
                   flag: &'static str,
                   count: usize,
                   (path_len, target_len, unknown_len): (usize, i64, usize),
                   bounds: Bounds,
                   expect_ok: bool| {
        let entries: Vec<Item> = (0..count)
            .map(|i| entry(i, path_len, target_len, unknown_len))
            .collect();
        let result = split::widths(entries, &reference(), bounds, 0x03);
        assert_eq!(result.is_some(), expect_ok, "{comment}");
        tests.push(split::case(
            comment,
            flag,
            vec![
                ("kind", Input::text("index")),
                ("pattern", Input::text("index-paths")),
                ("pathLen", Input::Int(int(path_len))),
                ("targetLen", Input::Int(target_len)),
                ("unknownLen", Input::Int(int(unknown_len))),
            ],
            count,
            bounds,
            result,
        ));
    };
    let real = REAL;
    let forced = Bounds::forced(FANOUT, MAX_BYTES);
    // The minimum and the share of items that are candidates, at the format's bounds.
    let rule = |min_items, target_shift| Bounds {
        min_items,
        target_shift,
        ..REAL
    };
    // Natural boundaries at the format's parameters.
    add(
        "4,096 ordinary files at the format's parameters: nodes end at keyed boundaries",
        "SplitNatural",
        4096,
        (100, -1, 0),
        real,
        true,
    );
    add(
        "20,000 ordinary files: three levels",
        "SplitNatural",
        20_000,
        (100, -1, 0),
        real,
        true,
    );
    add(
        "4,096 files with paths of 4,096 bytes: half the target in each entry",
        "SplitNatural",
        4096,
        (4096, -1, 0),
        real,
        true,
    );
    add(
        "4,096 links with paths and targets of 4,096 bytes: the cut is by key and not by size",
        "SplitNatural",
        4096,
        (4096, 4096, 0),
        real,
        true,
    );
    add(
        "4,096 links of 4,096 bytes with 1,024 bytes of unknown keys: cut by key, so the nodes are as large as 227 of them allow",
        "SplitNatural",
        4096,
        (4096, 4096, 1020),
        real,
        true,
    );
    add(
        "every item is a candidate: it is never 16 items after the last one, so the bounds alone cut",
        "SplitMinItems",
        4097,
        (100, -1, 0),
        rule(16, 0),
        true,
    );
    add(
        "every other item is a candidate and the minimum is 4: candidates 2 apart cut nothing",
        "SplitGap",
        100,
        (100, -1, 0),
        rule(4, 1),
        true,
    );
    // Natural and forced cuts in one tree: a forced cut does not reset the count.
    add(
        "3,000 ordinary files with the fan-out lowered to 20: forced cuts by count fall between the keyed ones, in the leaves and above",
        "SplitMixed",
        3000,
        (100, -1, 0),
        Bounds { fanout: 20, ..REAL },
        true,
    );
    add(
        "2,000 ordinary files with the size bound lowered to 3,000 bytes: forced cuts by size among keyed ones, in the inner levels too",
        "SplitMixed",
        2000,
        (100, -1, 0),
        Bounds {
            max_bytes: 3000,
            ..REAL
        },
        true,
    );
    // No natural cut: the bounds alone.
    add(
        "4,096 ordinary files with no natural cut fit one node",
        "SplitByCount",
        4096,
        (100, -1, 0),
        forced,
        true,
    );
    add(
        "4,097 ordinary files with no natural cut: the count splits at 4,096",
        "SplitByCount",
        4097,
        (100, -1, 0),
        forced,
        true,
    );
    add(
        "4,096 files with paths of 4,096 bytes and no natural cut: the size splits the leaves",
        "SplitBySize",
        4096,
        (4096, -1, 0),
        forced,
        true,
    );
    add(
        "4,096 links with paths and targets of 4,096 bytes and no natural cut",
        "SplitBySize",
        4096,
        (4096, 4096, 0),
        forced,
        true,
    );
    add(
        "4,096 links of 4,096 bytes with 1,024 bytes of unknown keys and no natural cut",
        "SplitBySize",
        4096,
        (4096, 4096, 1020),
        forced,
        true,
    );
    // Small bounds, which test the rule where the real one would need too many entries.
    add(
        "a small bound splits leaves and inner nodes by size",
        "SplitBySize",
        300,
        (200, -1, 0),
        Bounds::forced(FANOUT, 2000),
        true,
    );
    add(
        "a small bound with long keys: inner nodes split by size too",
        "SplitBySize",
        40,
        (100, 100, 0),
        Bounds::forced(FANOUT, 1000),
        true,
    );
    add(
        "paths of 4,096 bytes, the largest child (4,189 bytes): two per inner node",
        "SplitBySize",
        40,
        (4096, -1, 0),
        Bounds::forced(FANOUT, 12_000),
        true,
    );
    add(
        "the largest entries (9,229 bytes) at a bound that holds two: leaves of two, inner nodes of four",
        "SplitBySize",
        40,
        (4096, 4096, 1020),
        Bounds::forced(FANOUT, 20_000),
        true,
    );
    add(
        "the count splits first when the entries are small",
        "SplitByCount",
        40,
        (8, -1, 0),
        Bounds::forced(7, 1 << 20),
        true,
    );
    // Exactly at the bound.
    let exact = node_of(7, 50, -1);
    add(
        "seven entries in a node of exactly their size",
        "SplitExact",
        7,
        (50, -1, 0),
        Bounds::forced(FANOUT, exact),
        true,
    );
    add(
        "the same entries with a bound one byte smaller split",
        "SplitExact",
        7,
        (50, -1, 0),
        Bounds::forced(FANOUT, exact - 1),
        true,
    );
    // The array head grows at 24 items: 24 entries fit only if the head's second byte does.
    let exact24 = node_of(24, 20, -1);
    add(
        "24 entries in a node of exactly their size, array head included",
        "SplitExact",
        24,
        (20, -1, 0),
        Bounds::forced(FANOUT, exact24),
        true,
    );
    add(
        "24 entries with a bound one byte smaller",
        "SplitExact",
        24,
        (20, -1, 0),
        Bounds::forced(FANOUT, exact24 - 1),
        true,
    );
    add(
        "an entry that does not fit a node alone",
        "SplitLimit",
        3,
        (400, -1, 0),
        Bounds::forced(FANOUT, 300),
        false,
    );
    tests
}

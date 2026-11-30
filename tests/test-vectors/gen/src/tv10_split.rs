//! The `Split` group of TV-10: how the key table, location tree and pack table are cut into
//! nodes (format spec 10.5). The entries are not written out; the `pattern` gives entry `i`:
//!
//! - `key-table-sequence`, `i` from 1: `{-1 u128be(i), -2 [0x02; 16], -3 [0x03; 32], -4 2,
//!   -5 [0x04; 104]}`, sorted by `object_id ‖ dek_id`, every node referred to by `{-1 [0x01; 32],
//!   -2 [0x02; 32], -3 2}`.
//! - `location-sequence`, `i` from 1: the location key `0x02 ‖ 24 zero bytes ‖ u64be(i)` and the
//!   pack `[0x11; 16]`; every node is referred to by a located ref of a pack record with
//!   `refShards` shard IDs.
//! - `pack-records`, `i` from 0: a pack record of `shards` shard IDs (k = `shards`, m = 0), pack
//!   `u128be(i + 1)`, `pack_seq` `i + 1`, sorted by `u64be(pack_seq)`; nodes by the same located
//!   ref as above.
//!
//! The located ref is counted in its widest form, `{-1 {-1 [0x01; 32], -2 [0x02; 32], -3 2},
//! -2 {-1 [0x07; 16], -2 2^64 - 1, -3 24, -4 refShards, -5 0, -6 [refShards × [0x07; 32]],
//! -7 [0x47; 32], -8 2^32 - 1, -9 [0x27; 104], -10 2}, -3 2^32 - 1, -4 2^32 - 1}` (FS-95 item 2). The result comes from [`split`], this crate's own reading of the rule.

use crate::cbor::{array, bstr, map, uint};
use crate::split::{self, Bounds, FANOUT, Item, MAX_BYTES, REAL};
use crate::test_case::{Input, TestCase};

fn int(value: usize) -> i64 {
    i64::try_from(value).expect("small")
}

pub(crate) fn blob_ref() -> Vec<u8> {
    map(&[(-1, bstr(&[1; 32])), (-2, bstr(&[2; 32])), (-3, uint(2))])
}

fn record(pack: &[u8; 16], seq: u64, shards: usize, shard_byte: u8) -> Vec<u8> {
    map(&[
        (-1, bstr(pack)),
        (-2, uint(seq)),
        (-3, uint(18)),
        (-4, uint(shards as u64)),
        (-5, uint(0)),
        (-6, array(&vec![bstr(&[shard_byte; 32]); shards])),
        (-7, bstr(&[0x47; 32])),
        (-8, uint(2)),
        (-9, bstr(&[0x27; 104])),
        (-10, uint(2)),
    ])
}

/// A located ref as the cut rule counts it (FS-95 item 2, part 7d1): the widest form, whatever
/// the place of the pack and the blob, so that no cut depends on where a pack was filled and the
/// short form, which is shorter, never makes a node longer than counted: `pack_seq` of 2^64 - 1,
/// size class 24, wrap epoch and the blob's offset and length of 2^32 - 1.
fn located(shards: usize) -> Vec<u8> {
    let wide: Vec<(i64, Vec<u8>)> = vec![
        (-1, bstr(&[7; 16])),
        (-2, uint(u64::MAX)),
        (-3, uint(24)),
        (-4, uint(shards as u64)),
        (-5, uint(0)),
        (-6, array(&vec![bstr(&[7; 32]); shards])),
        (-7, bstr(&[0x47; 32])),
        (-8, uint(u64::from(u32::MAX))),
        (-9, bstr(&[0x27; 104])),
        (-10, uint(2)),
    ];
    map(&[
        (-1, blob_ref()),
        (-2, map(&wide)),
        (-3, uint(u64::from(u32::MAX))),
        (-4, uint(u64::from(u32::MAX))),
    ])
}

fn key_table_entry(i: u128) -> Item {
    let object = i.to_be_bytes();
    let key = [&object[..], &[2u8; 16][..]].concat();
    let cbor = map(&[
        (-1, bstr(&object)),
        (-2, bstr(&[2; 16])),
        (-3, bstr(&[3; 32])),
        (-4, uint(2)),
        (-5, bstr(&[4; 104])),
    ]);
    Item::entry(key, cbor)
}

fn location_entry(i: u64) -> Item {
    let mut key = vec![2u8];
    key.extend_from_slice(&[0; 24]);
    key.extend_from_slice(&i.to_be_bytes());
    let cbor = map(&[(-1, bstr(&key)), (-2, bstr(&[0x11; 16]))]);
    Item::entry(key, cbor)
}

fn pack_record(i: u64, shards: usize) -> Item {
    let pack = (u128::from(i) + 1).to_be_bytes();
    Item::entry(
        (i + 1).to_be_bytes().to_vec(),
        record(&pack, i + 1, shards, 8),
    )
}

/// The size of one key-table entry, for the exact-fit case.
fn key_table_node(n: u128) -> usize {
    let bytes: usize = (1..=n).map(|i| key_table_entry(i).cbor.len()).sum();
    split::node_len(usize::try_from(n).expect("small"), bytes)
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
pub(crate) fn split_tests() -> Vec<TestCase> {
    let mut tests = Vec::new();
    let real = REAL;
    let forced = Bounds::forced(FANOUT, MAX_BYTES);
    // The minimum and the share of items that are candidates, at the format's bounds.
    let rule = |min_items, target_shift| Bounds {
        min_items,
        target_shift,
        ..REAL
    };
    // Small nodes, so inner levels are cut by keyed words too.
    let small_natural = Bounds {
        min_items: 4,
        target_shift: 3,
        ..REAL
    };
    // (comment, flag, kind, count, shards, refShards, bounds, ok)
    #[allow(clippy::type_complexity, reason = "one table of cases")]
    let table: Vec<(
        &'static str,
        &'static str,
        &'static str,
        usize,
        usize,
        usize,
        Bounds,
        bool,
    )> = vec![
        (
            "5,000 key-table entries at the format's parameters: nodes end at keyed boundaries",
            "SplitNatural",
            "key-table",
            5000,
            0,
            0,
            real,
            true,
        ),
        (
            "20,000 location entries at the format's parameters",
            "SplitNatural",
            "location",
            20_000,
            0,
            1,
            real,
            true,
        ),
        (
            "600 pack records of one shard at the format's parameters",
            "SplitNatural",
            "pack-table",
            600,
            1,
            1,
            real,
            true,
        ),
        (
            "5,000 key-table entries with small nodes: the inner levels end at keyed boundaries too",
            "SplitNatural",
            "key-table",
            5000,
            0,
            0,
            small_natural,
            true,
        ),
        (
            "every item is a candidate: it is never 16 items after the last one, so the bounds alone cut",
            "SplitMinItems",
            "key-table",
            4097,
            0,
            0,
            rule(16, 0),
            true,
        ),
        (
            "every other item is a candidate and the minimum is 4: candidates 2 apart cut nothing, and the count runs from the last candidate",
            "SplitGap",
            "key-table",
            100,
            0,
            0,
            rule(4, 1),
            true,
        ),
        (
            "a candidate in four and the minimum is 3: a cut waits until 3 items have passed since the last candidate",
            "SplitGap",
            "location",
            400,
            0,
            1,
            rule(3, 2),
            true,
        ),
        (
            "3,000 key-table entries with the fan-out lowered to 24: forced cuts by count fall between the keyed ones, in the leaves and in the inner levels, and a forced cut does not reset the count since the last candidate",
            "SplitMixed",
            "key-table",
            3000,
            0,
            0,
            Bounds { fanout: 24, ..REAL },
            true,
        ),
        (
            "6,000 location entries with the fan-out lowered to 30: forced cuts by count among keyed ones",
            "SplitMixed",
            "location",
            6000,
            0,
            1,
            Bounds { fanout: 30, ..REAL },
            true,
        ),
        (
            "800 pack records with the size bound lowered to 3,000 bytes: forced cuts by size among keyed ones, and in the inner levels, whose children are as large as the records",
            "SplitMixed",
            "pack-table",
            800,
            1,
            1,
            Bounds {
                max_bytes: 3000,
                ..REAL
            },
            true,
        ),
        (
            "2,000 key-table entries with a minimum of 4, a candidate in 8 and a fan-out of 12: every kind of cut in one tree",
            "SplitMixed",
            "key-table",
            2000,
            0,
            0,
            Bounds {
                fanout: 12,
                min_items: 4,
                target_shift: 3,
                ..REAL
            },
            true,
        ),
        (
            "600 pack records of 255 shard IDs: the cut is by key and not by size, so a node holds as many large records as small ones",
            "SplitNatural",
            "pack-table",
            600,
            255,
            1,
            real,
            true,
        ),
        (
            "4,097 key-table entries with no natural cut: the count splits at 4,096",
            "SplitByCount",
            "key-table",
            4097,
            0,
            0,
            forced,
            true,
        ),
        (
            "4,097 location entries with no natural cut: the count splits at 4,096",
            "SplitByCount",
            "location",
            4097,
            0,
            1,
            forced,
            true,
        ),
        (
            "4,096 pack records of 255 shard IDs with no natural cut: the size splits the leaves",
            "SplitBySize",
            "pack-table",
            4096,
            255,
            1,
            forced,
            true,
        ),
        (
            "a small bound that holds two of the largest records and located refs per node",
            "SplitBySize",
            "pack-table",
            16,
            255,
            255,
            Bounds::forced(FANOUT, 20_000),
            true,
        ),
        (
            "a pack record that does not fit a node alone",
            "SplitLimit",
            "pack-table",
            3,
            255,
            1,
            Bounds::forced(FANOUT, 8000),
            false,
        ),
        (
            "ten key-table entries in a node of exactly their size",
            "SplitExact",
            "key-table",
            10,
            0,
            0,
            Bounds::forced(FANOUT, key_table_node(10)),
            true,
        ),
        (
            "the same entries with a bound one byte smaller split",
            "SplitExact",
            "key-table",
            10,
            0,
            0,
            Bounds::forced(FANOUT, key_table_node(10) - 1),
            true,
        ),
    ];
    let mut table = table;
    for (comment, flag, count, bounds) in crate::tv10_candidates::split_rows() {
        table.push((comment, flag, "gc-candidate", count, 0, 0, bounds, true));
    }
    for (comment, flag, kind, count, shards, ref_shards, bounds, ok) in table {
        let (entries, reference, pattern): (Vec<Item>, Vec<u8>, &str) = match kind {
            "key-table" => (
                (1..=count as u128).map(key_table_entry).collect(),
                blob_ref(),
                "key-table-sequence",
            ),
            "location" => (
                (1..=count as u64).map(location_entry).collect(),
                located(ref_shards),
                "location-sequence",
            ),
            "gc-candidate" => (
                crate::tv10_candidates::split_entries(count),
                blob_ref(),
                "gc-candidate-sequence",
            ),
            _ => (
                (0..count as u64).map(|i| pack_record(i, shards)).collect(),
                located(ref_shards),
                "pack-records",
            ),
        };
        let kind_byte = match kind {
            "key-table" => 0x04,
            "location" => 0x05,
            "gc-candidate" => 0x08,
            _ => 0x06,
        };
        let result = split::widths(entries, &reference, bounds, kind_byte);
        assert_eq!(result.is_some(), ok, "{comment}");
        let mut inputs = vec![
            ("kind", Input::text(kind)),
            ("pattern", Input::text(pattern)),
        ];
        if kind == "pack-table" {
            inputs.push(("shards", Input::Int(int(shards))));
        }
        if kind != "key-table" && kind != "gc-candidate" {
            inputs.push(("refShards", Input::Int(int(ref_shards))));
        }
        tests.push(split::case(comment, flag, inputs, count, bounds, result));
    }
    tests
}

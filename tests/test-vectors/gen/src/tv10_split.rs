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
//! The located ref is `{-1 {-1 [0x01; 32], -2 [0x02; 32], -3 2}, -2 {-1 [0x07; 16], -2 1,
//! -3 18, -4 refShards, -5 0, -6 [refShards × [0x07; 32]], -7 [0x47; 32], -8 2, -9 [0x27; 104],
//! -10 2}, -3 0, -4 200}`. The result comes from [`split`], this crate's own reading of the rule.

use crate::cbor::{array, bstr, map, uint};
use crate::split::{self, FANOUT, Item, MAX_BYTES};
use crate::test_case::{Input, TestCase};

fn int(value: usize) -> i64 {
    i64::try_from(value).expect("small")
}

fn blob_ref() -> Vec<u8> {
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

fn located(shards: usize) -> Vec<u8> {
    map(&[
        (-1, blob_ref()),
        (-2, record(&[7; 16], 1, shards, 7)),
        (-3, uint(0)),
        (-4, uint(200)),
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
    let real = (FANOUT, MAX_BYTES);
    // (comment, flag, kind, pattern, count, shards, refShards, bounds, ok)
    #[allow(clippy::type_complexity, reason = "one table of cases")]
    let table: Vec<(
        &'static str,
        &'static str,
        &'static str,
        usize,
        usize,
        usize,
        (usize, usize),
        bool,
    )> = vec![
        (
            "4,097 key-table entries: the count splits at 4,096",
            "SplitByCount",
            "key-table",
            4097,
            0,
            0,
            real,
            true,
        ),
        (
            "4,097 location entries: the count splits at 4,096",
            "SplitByCount",
            "location",
            4097,
            0,
            1,
            real,
            true,
        ),
        (
            "4,096 pack records of 255 shard IDs: the size splits the leaves",
            "SplitBySize",
            "pack-table",
            4096,
            255,
            1,
            real,
            true,
        ),
        (
            "a small bound that holds two of the largest records and located refs per node",
            "SplitBySize",
            "pack-table",
            16,
            255,
            255,
            (FANOUT, 20_000),
            true,
        ),
        (
            "a pack record that does not fit a node alone",
            "SplitLimit",
            "pack-table",
            3,
            255,
            1,
            (FANOUT, 8000),
            false,
        ),
        (
            "ten key-table entries in a node of exactly their size",
            "SplitExact",
            "key-table",
            10,
            0,
            0,
            (FANOUT, key_table_node(10)),
            true,
        ),
        (
            "the same entries with a bound one byte smaller split",
            "SplitExact",
            "key-table",
            10,
            0,
            0,
            (FANOUT, key_table_node(10) - 1),
            true,
        ),
    ];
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
            _ => (
                (0..count as u64).map(|i| pack_record(i, shards)).collect(),
                located(ref_shards),
                "pack-records",
            ),
        };
        let result = split::widths(entries, &reference, bounds.0, bounds.1);
        assert_eq!(result.is_some(), ok, "{comment}");
        let mut inputs = vec![
            ("kind", Input::text(kind)),
            ("pattern", Input::text(pattern)),
        ];
        if kind == "pack-table" {
            inputs.push(("shards", Input::Int(int(shards))));
        }
        if kind != "key-table" {
            inputs.push(("refShards", Input::Int(int(ref_shards))));
        }
        tests.push(split::case(comment, flag, inputs, count, bounds, result));
    }
    tests
}

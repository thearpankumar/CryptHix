//! Runs the `SnapshotNode` and `SnapshotSet` groups of TV-23 (format spec 10.5 and 14.1, v0.53):
//! a node of the snapshot tree (kind 0x07) read on its own at a level, and the count a root names
//! for the tree against the entries it holds. `SnapshotRecord` and `SnapshotFile` are run by
//! `crypthix-snapshot`.
//!
//! A node of the pattern `snapshot-sequence` has `count` entries, entry `i` (from 1) being
//! `[i, [i % 250 + 1; 32], 1700000000 + i, i % 5 == 0]`. A set test gives the node and the
//! `rootCount` as a decimal text; the checks are those of `VaultReader::snapshot_entries`: a count
//! over 4,096 is `Limit` and 0 is `ZeroValue` before anything is read, then the entries read must
//! be exactly that many (`Merkle`).

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use common::{VectorSet, comment, expect};
use crypthix_core::error::ReadError;
use crypthix_core::read::checked_snapshot_count;
use crypthix_core::table::{BlobRef, SnapshotEntry};
use crypthix_core::tree::{TreeEntry, node_count};
use crypthix_crypto::hash::Hash32;
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::SnapshotSeq;
use crypthix_types::registry::SnapshotOrigin;
use serde_json::Value;

const FILE: &str = "crypthix/v0/tv-23-snapshots.json";
const GROUPS: [(&str, usize); 4] = [
    ("SnapshotRecord", 46),
    ("SnapshotNode", 22),
    ("SnapshotSet", 7),
    ("SnapshotFile", 15),
];

/// The CBOR of a leaf of `count` entries of the pattern.
fn sequence(count: usize) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.uint(0);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.array(|e| {
                    for i in 1..=count as u64 {
                        let byte = u8::try_from(i % 250).expect("small") + 1;
                        SnapshotEntry {
                            seq: SnapshotSeq::try_new(i)?,
                            record_hash: Hash32::try_from_bytes([byte; 32])?,
                            created_at: 1_700_000_000 + i,
                            origin: SnapshotOrigin::from_code(i % 3)?,
                        }
                        .write(e)?;
                    }
                    Ok(())
                })
            })
        })
        .expect("encodes");
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

fn node(test: &Value) -> Result<u64, FormatError> {
    let bytes = if common::has_input(test, "pattern") {
        assert_eq!(common::text(test, "pattern"), "snapshot-sequence");
        sequence(common::usize_of(common::int(test, "count")))
    } else {
        common::input(test, "cbor")
    };
    let level = u8::try_from(common::int(test, "level")).expect("small");
    node_count::<SnapshotEntry, BlobRef>(&bytes, level, None)
}

/// The set's count rules are the reader's own function, so the vectors fail when it changes.
fn set(test: &Value) -> Result<u64, FormatError> {
    let count: u64 = common::text(test, "rootCount")
        .parse()
        .expect("a decimal text");
    checked_snapshot_count(count, || node(test).map_err(ReadError::from)).map_err(|error| {
        match error {
            ReadError::Format(format) => format,
            other => panic!("not a format error: {other:?}"),
        }
    })
}

fn check(test: &Value, result: Result<u64, FormatError>) {
    match result {
        Ok(count) => {
            assert_eq!(expect(test), "Ok", "{}", comment(test));
            if test.get("count").is_some() {
                assert_eq!(
                    count,
                    common::output_int(test, "count"),
                    "{}",
                    comment(test)
                );
            }
        }
        Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
    }
}

#[test]
fn a_node_of_the_snapshot_tree_reads_or_fails_as_the_vector_says() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for group in set.test_groups.iter().filter(|g| g.kind == "SnapshotNode") {
        for test in &group.tests {
            check(test, node(test));
        }
    }
}

#[test]
fn the_count_a_root_names_is_bounded_and_the_tree_holds_that_many() {
    let sets = VectorSet::load_exact(FILE, &GROUPS);
    for group in sets.test_groups.iter().filter(|g| g.kind == "SnapshotSet") {
        for test in &group.tests {
            check(test, set(test));
        }
    }
}

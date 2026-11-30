//! What an edit reads and writes: the nodes of the paths it touches, never the tree.

use std::cell::Cell;
use std::collections::BTreeMap;

use super::{EditOutcome, edit_tree};
use crate::blob::seal_meta_blob;
use crate::table::BlobRef;
use crate::tree::test_support::{Item, Store, item, node_key, ring, split};
use crate::tree::{NodeLimits, TreeReader, TreeRoot, TreeWriter};

const LIMITS: NodeLimits = NodeLimits::FORMAT_0;

fn built(store: &Store, count: u32) -> TreeRoot<BlobRef> {
    let mut writer = TreeWriter::with_limits(
        |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&node_key(), cbor)?)),
        split(),
        LIMITS,
    );
    for key in 0..count {
        writer.push(item(key * 4)).expect("pushes");
    }
    writer.finish().expect("finishes")
}

/// Fetches and node writes of one edit.
struct Cost {
    fetches: usize,
    writes: usize,
    level: u8,
}

fn cost_of(store: &Store, root: &TreeRoot<BlobRef>, changes: &[(u32, Option<u8>)]) -> Cost {
    let keys = ring();
    let writes = Cell::new(0usize);
    let before = store.fetches.get();
    let mut reader =
        TreeReader::<Item, _, _>::with_limits(root.clone(), &keys, store.source(), LIMITS)
            .expect("opens");
    let by_key: BTreeMap<Vec<u8>, Option<Item>> = changes
        .iter()
        .map(|(key, change)| {
            (
                key.to_be_bytes().to_vec(),
                change.map(|value| Item { key: *key, value }),
            )
        })
        .collect();
    let outcome = edit_tree(
        &mut reader,
        by_key,
        |_level: u8, cbor: &[u8]| {
            writes.set(writes.get() + 1);
            Ok(store.put(seal_meta_blob(&node_key(), cbor)?))
        },
        split(),
        LIMITS,
        crate::table::test_support::epoch(2),
    )
    .expect("edits");
    let level = match outcome {
        EditOutcome::Changed(new) => new.level,
        EditOutcome::Unchanged => root.level,
    };
    Cost {
        fetches: store.fetches.get() - before,
        writes: writes.get(),
        level,
    }
}

#[test]
fn one_change_reads_and_writes_the_nodes_of_its_path_and_a_few_neighbours() {
    let store = Store::default();
    let root = built(&store, 20_000);
    assert!(root.level >= 2, "a tree of {} levels", root.level + 1);
    let depth = usize::from(root.level) + 1;
    for key in [0u32, 40_000, 79_996] {
        // A value changed.
        let value = cost_of(&store, &root, &[(key, Some(250))]);
        // One node per level is written, and the reads are the path, the neighbour that tells
        // where a region starts and the one that tells where it ends, at each level.
        assert_eq!(value.writes, depth, "writes for key {key}");
        assert!(
            value.fetches <= 3 * depth,
            "{} fetches for key {key}",
            value.fetches
        );
        // An entry inserted between two others and one removed.
        let insert = cost_of(&store, &root, &[(key + 1, Some(1))]);
        assert!(insert.writes <= 2 * depth, "writes {}", insert.writes);
        assert!(
            insert.fetches <= 3 * depth + 2,
            "fetches {}",
            insert.fetches
        );
        let removal = cost_of(&store, &root, &[(key, None)]);
        assert!(removal.writes <= 2 * depth, "writes {}", removal.writes);
        assert!(removal.fetches <= 3 * depth + 2);
        assert_eq!(value.level, root.level);
    }
}

#[test]
fn the_cost_follows_the_change_and_not_the_size_of_the_tree() {
    let small = Store::default();
    let big = Store::default();
    let small_root = built(&small, 2_000);
    let big_root = built(&big, 40_000);
    let a = cost_of(&small, &small_root, &[(4_000, Some(9))]);
    let b = cost_of(&big, &big_root, &[(80_000, Some(9))]);
    // Twenty times the entries: at most the extra levels more nodes.
    let extra = usize::from(big_root.level - small_root.level);
    assert!(b.writes <= a.writes + extra + 1);
    assert!(b.fetches <= a.fetches + 3 * extra + 2);
    // Ten changes spread over the tree cost about ten paths, not the tree.
    let spread: Vec<(u32, Option<u8>)> = (0..10).map(|n| (n * 16_000 + 400, Some(7))).collect();
    let many = cost_of(&big, &big_root, &spread);
    let depth = usize::from(big_root.level) + 1;
    assert!(many.writes <= 10 * 2 * depth, "{} writes", many.writes);
    assert!(
        many.fetches <= 10 * (3 * depth + 2),
        "{} fetches",
        many.fetches
    );
}

#[test]
fn a_change_that_changes_nothing_reads_its_path_and_writes_nothing() {
    let store = Store::default();
    let root = built(&store, 5_000);
    let same = cost_of(&store, &root, &[(400, Some(item(400).value))]);
    // Key 400 is entry 100 of the tree, and this is the entry it has: nothing changes.
    assert_eq!(same.writes, 0);
}

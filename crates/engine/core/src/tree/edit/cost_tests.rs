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
    built_with(store, count, LIMITS)
}

fn built_with(store: &Store, count: u32, limits: NodeLimits) -> TreeRoot<BlobRef> {
    let mut writer = TreeWriter::with_limits(
        |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&node_key(), cbor)?)),
        split(),
        limits,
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
    cost_with(store, root, changes, LIMITS)
}

fn cost_with(
    store: &Store,
    root: &TreeRoot<BlobRef>,
    changes: &[(u32, Option<u8>)],
    limits: NodeLimits,
) -> Cost {
    let keys = ring();
    let writes = Cell::new(0usize);
    let before = store.fetches.get();
    let mut reader =
        TreeReader::<Item, _, _>::with_limits(root.clone(), &keys, store.source(), limits)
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
        limits,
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_change_that_changes_nothing_reads_its_path_and_writes_nothing() {
    let store = Store::default();
    let root = built(&store, 5_000);
    let same = cost_of(&store, &root, &[(400, Some(item(400).value))]);
    // Key 400 is entry 100 of the tree, and this is the entry it has: nothing changes.
    assert_eq!(same.writes, 0);
}

/// Small nodes (at most 6 items, a natural cut at 1 in 4 after 3), so that 200, 2,000 and 20,000
/// entries make trees of 3 to 7 levels.
const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

/// A key of the tree (`entry * 4`) at the front, in the middle and at the end, and keys that are
/// not there: below every key, between two, past the last.
fn places(count: u32) -> [u32; 3] {
    [0, (count / 2) * 4, (count - 1) * 4]
}

/// A change that changes nothing, alone, reads the nodes of its own path and nothing else: the
/// tree is not read to the end of a level, whatever its size, and nothing is written.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_change_that_changes_nothing_reads_exactly_its_path() {
    for count in [200u32, 2_000, 20_000] {
        let store = Store::default();
        let root = built_with(&store, count, SMALL);
        let depth = usize::from(root.level) + 1;
        for place in places(count) {
            // A removal of a key that is not there (between two entries), and an entry put as it is.
            for change in [(place + 1, None), (place, Some(item(place).value))] {
                let cost = cost_with(&store, &root, &[change], SMALL);
                assert_eq!(cost.writes, 0, "{count} entries, key {place}");
                assert_eq!(
                    cost.fetches, depth,
                    "{count} entries ({depth} levels), key {place}: node reads"
                );
            }
        }
        // Past the last key and below the first.
        for key in [count * 4 + 7, u32::MAX] {
            let cost = cost_with(&store, &root, &[(key, None)], SMALL);
            assert_eq!(
                (cost.writes, cost.fetches),
                (0, depth),
                "{count} entries, key {key}"
            );
        }
    }
}

/// Changes that change nothing beside a real change cost their own paths and no more.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn changes_that_change_nothing_beside_a_real_change_cost_one_path_each() {
    for count in [200u32, 2_000, 20_000] {
        let store = Store::default();
        let root = built_with(&store, count, SMALL);
        let depth = usize::from(root.level) + 1;
        for real_at in places(count) {
            let real = cost_with(&store, &root, &[(real_at, Some(250))], SMALL);
            for noop_at in places(count) {
                for noop in [(noop_at + 1, None), (noop_at, Some(item(noop_at).value))] {
                    if noop.0 == real_at {
                        continue;
                    }
                    let mixed = cost_with(&store, &root, &[(real_at, Some(250)), noop], SMALL);
                    assert_eq!(mixed.writes, real.writes, "{count} entries");
                    assert!(
                        mixed.fetches <= real.fetches + depth,
                        "{count} entries ({depth} levels): real change at {real_at} reads {}, \
                         with a no-op at {noop_at} {}",
                        real.fetches,
                        mixed.fetches
                    );
                }
            }
        }
    }
}

type Changes = Vec<(u32, Option<u8>)>;

/// Every kind of change (a value, an insert, a removal, a run of each) reads and writes at most
/// its own path, a few neighbours at each level and, for a run of `r` changes, the nodes the run
/// covers (at most `r` leaves, and one parent per `min_items` of them above): never the level.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn every_kind_of_change_reads_and_writes_what_it_covers_and_the_depth() {
    let store = Store::default();
    let count = 20_000u32;
    let root = built_with(&store, count, SMALL);
    let depth = usize::from(root.level) + 1;
    for at in places(count) {
        for run in [1u32, 10, 100] {
            let keys = |step: u32, offset: u32| -> Vec<u32> {
                (0..run)
                    .map(|n| at.saturating_add(n * step + offset))
                    .collect()
            };
            let kinds: [(&str, Changes); 4] = [
                (
                    "values",
                    keys(4, 0).into_iter().map(|k| (k, Some(250))).collect(),
                ),
                (
                    "inserts",
                    keys(4, 1).into_iter().map(|k| (k, Some(1))).collect(),
                ),
                (
                    "removals",
                    keys(4, 0).into_iter().map(|k| (k, None)).collect(),
                ),
                (
                    "mixed",
                    keys(2, 0)
                        .into_iter()
                        .map(|k| (k, (k % 4 == 0).then_some(9)))
                        .collect(),
                ),
            ];
            for (kind, changes) in kinds {
                let r = usize::try_from(run).expect("small");
                let cost = cost_with(&store, &root, &changes, SMALL);
                assert!(
                    cost.fetches <= 6 * depth + 3 * r,
                    "{kind} x{run} at {at}: {} reads, depth {depth}",
                    cost.fetches
                );
                assert!(
                    cost.writes <= 3 * depth + 2 * r,
                    "{kind} x{run} at {at}: {} writes, depth {depth}",
                    cost.writes
                );
            }
        }
    }
}

/// The default bound of the cache is what the memory of a folder change was measured with: a
/// decoded node takes about seven times its CBOR, so 2 MiB of CBOR held about 15 MiB in the
/// rename of 500,000 entries and 512 KiB took 19 MiB off its peak with no cost in time (R-27,
/// FS-87). A larger bound is a change of those figures.
#[test]
fn the_default_bound_of_the_cache_of_old_nodes_is_the_one_the_memory_was_measured_with() {
    assert_eq!(super::old_levels::CACHE_BYTES, 512 << 10);
}

/// The cache of old nodes is bounded in bytes of node CBOR, not in nodes: a bound of two nodes'
/// bytes holds no more, a node over the bound is read and not kept, and what fits is not read
/// again.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_cache_of_old_nodes_is_bounded_in_bytes() {
    let store = Store::default();
    let root = built_with(&store, 2_000, SMALL);
    let keys = ring();
    let read_twice = |limit: usize| {
        let mut reader =
            TreeReader::<Item, _, _>::with_limits(root.clone(), &keys, store.source(), SMALL)
                .expect("opens");
        let mut levels =
            super::old_levels::OldLevels::with_cache_limit(&mut reader, root.clone(), limit);
        let mut peak = 0;
        for key in [0u32, 4_000, 7_996, 0, 4_000, 7_996] {
            let rec = levels.descend(0, &key.to_be_bytes()).expect("descends");
            levels.node(0, &rec).expect("reads");
            peak = peak.max(levels.cached_bytes);
        }
        (levels.reads, peak)
    };
    let (roomy_reads, _) = read_twice(1 << 20);
    let (tight_reads, tight_peak) = read_twice(300);
    let (none_reads, none_peak) = read_twice(0);
    assert!(
        tight_reads > roomy_reads,
        "{tight_reads} reads against {roomy_reads}"
    );
    assert!(
        tight_peak <= 300,
        "{tight_peak} bytes cached under a bound of 300"
    );
    assert_eq!(none_peak, 0, "nothing is kept under a bound of 0");
    assert!(none_reads >= tight_reads);
}

/// Every node in the cache is in the eviction order and in the byte count, the root included
/// (a second entry for the root under its first key would outlive its eviction and hold up to
/// 2 MiB beyond the bound).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn every_cached_node_is_counted_and_can_be_evicted() {
    let store = Store::default();
    let root = built_with(&store, 2_000, SMALL);
    let keys = ring();
    for limit in [0usize, 300, 1 << 20] {
        let mut reader =
            TreeReader::<Item, _, _>::with_limits(root.clone(), &keys, store.source(), SMALL)
                .expect("opens");
        let mut levels =
            super::old_levels::OldLevels::with_cache_limit(&mut reader, root.clone(), limit);
        for key in [0u32, 4_000, 7_996, 0, 4_000] {
            let rec = levels.descend(0, &key.to_be_bytes()).expect("descends");
            levels.node(0, &rec).expect("reads");
            let (entries, ordered, held) = levels.accounts();
            assert_eq!(
                entries, ordered,
                "limit {limit}: an entry outside the order"
            );
            assert_eq!(
                held, levels.cached_bytes,
                "limit {limit}: bytes not counted"
            );
            assert!(held <= limit, "limit {limit}: {held} bytes held");
        }
    }
}

/// A change of every entry of a level holds the old nodes of one emitted node at a time and not
/// the level (the records of the nodes it replaces are kept, a few hundred bytes each).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_change_of_a_whole_level_holds_a_few_old_nodes_and_not_the_level() {
    let store = Store::default();
    let count = 2_000u32;
    let root = built_with(&store, count, SMALL);
    let keys = ring();
    let mut reader =
        TreeReader::<Item, _, _>::with_limits(root.clone(), &keys, store.source(), SMALL)
            .expect("opens");
    let mut levels = super::old_levels::OldLevels::new(&mut reader, root.clone());
    let mut editor = super::level_edit::LevelEditor::new(
        &mut levels,
        |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&node_key(), cbor)?)),
        split(),
        SMALL,
        crate::table::test_support::epoch(2),
    );
    let changes: BTreeMap<Vec<u8>, Option<super::level_edit::Item<Item, BlobRef, BlobRef>>> = (0
        ..count)
        .map(|n| {
            (
                (n * 4).to_be_bytes().to_vec(),
                Some(super::level_edit::Item::Entry(Item {
                    key: n * 4,
                    value: 77,
                })),
            )
        })
        .collect();
    let out = editor
        .edit_level(0, Box::new(changes.into_iter()))
        .expect("edits");
    let nodes = out.whole.map_or(0, |whole| whole.len());
    assert!(nodes > 100, "a level of {nodes} nodes");
    assert!(
        editor.peak_olds <= 4,
        "{} old nodes held at once",
        editor.peak_olds
    );
}

/// A removal of a long stretch of a level holds the old nodes of one emitted node at a time too,
/// though it emits none inside the stretch: an old node that no later node can equal is let
/// go as the edit passes it, and not held until a node is emitted after the stretch.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_removal_of_a_stretch_of_a_level_holds_a_few_old_nodes_and_not_the_stretch() {
    let store = Store::default();
    let count = 2_000u32;
    let root = built_with(&store, count, SMALL);
    let old_nodes = store.len();
    let keys = ring();
    let mut reader =
        TreeReader::<Item, _, _>::with_limits(root.clone(), &keys, store.source(), SMALL)
            .expect("opens");
    let mut levels = super::old_levels::OldLevels::new(&mut reader, root.clone());
    let mut editor = super::level_edit::LevelEditor::new(
        &mut levels,
        |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&node_key(), cbor)?)),
        split(),
        SMALL,
        crate::table::test_support::epoch(2),
    );
    // The entries from the 100th to the 1,900th, in the middle of a level of 2,000.
    let changes: BTreeMap<Vec<u8>, Option<super::level_edit::Item<Item, BlobRef, BlobRef>>> = (100
        ..1_900u32)
        .map(|n| ((n * 4).to_be_bytes().to_vec(), None))
        .collect();
    let out = editor
        .edit_level(0, Box::new(changes.into_iter()))
        .expect("edits");
    assert!(
        out.next.len() > 100,
        "{} changes for the level above: the stretch is more than 100 nodes",
        out.next.len()
    );
    assert!(
        editor.peak_olds <= 4,
        "{} old nodes held at once",
        editor.peak_olds
    );
    // What still grows is a record for each node the edit replaces or writes: counted here, one
    // change for the level above for each old node of the stretch that goes and each node
    // stored, and none for the entries.
    let new_nodes = store.len() - old_nodes;
    assert!(
        out.next.len() <= old_nodes + new_nodes,
        "{} records for {old_nodes} old nodes and {new_nodes} new ones",
        out.next.len()
    );
}

/// A run of lookups in key order reads each leaf once and answers as `get` does, in any order,
/// for keys that are there, between two, below the first and past the last.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_run_of_lookups_reads_each_leaf_once_and_answers_as_get_does() {
    let store = Store::default();
    let count = 2_000u32;
    let root = built_with(&store, count, SMALL);
    let keys = ring();
    let mut reader =
        TreeReader::<Item, _, _>::with_limits(root.clone(), &keys, store.source(), SMALL)
            .expect("opens");
    let asked: Vec<u32> = (0..count * 4 + 8).step_by(2).collect();
    let before = store.fetches.get();
    let mut leaf = None;
    let mut answers = Vec::new();
    for key in &asked {
        let found = reader
            .lookup(&key.to_be_bytes(), &mut leaf, |entry| entry.map(|e| e.key))
            .expect("looks up");
        answers.push(found);
    }
    let fetches = store.fetches.get() - before;
    let wanted: Vec<Option<u32>> = asked
        .iter()
        .map(|k| (k % 4 == 0 && *k < count * 4).then_some(*k))
        .collect();
    assert_eq!(answers, wanted);
    // 4,000 lookups of 2,000 entries in about 500 leaves: the path of each leaf, once, where a
    // `get` for each key reads a whole path every time.
    let depth = usize::from(root.level) + 1;
    assert!(
        fetches * 8 < asked.len() * depth,
        "{fetches} node reads for {} lookups in a tree of {depth} levels",
        asked.len()
    );
    // Any order gives the same answers as `get`.
    let mut leaf = None;
    for key in asked.iter().rev().step_by(37) {
        let a = reader
            .lookup(&key.to_be_bytes(), &mut leaf, |e| e.map(|e| e.key))
            .expect("looks up");
        let b = reader.get(&key.to_be_bytes()).expect("gets").map(|e| e.key);
        assert_eq!(a, b);
    }
}

/// Where no cut is natural (every cut forced), a region starts at the front of the level and
/// re-cuts every node up to the change; the nodes that come out as they were are kept, so the
/// edit still writes the path of the change and not the nodes it passed.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn nodes_a_region_cuts_again_that_come_out_the_same_are_not_written() {
    use crate::blob::Force;
    let store = Store::default();
    let key = crate::tree::test_support::forced(Force::Never);
    let mut builder = TreeWriter::with_limits(
        |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&node_key(), cbor)?)),
        key,
        SMALL,
    );
    for n in 0..600u32 {
        builder.push(item(n * 4)).expect("pushes");
    }
    let root = builder.finish().expect("finishes");
    let keys = ring();
    let writes = Cell::new(0usize);
    let mut reader =
        TreeReader::<Item, _, _>::with_limits(root.clone(), &keys, store.source(), SMALL)
            .expect("opens");
    let changes = BTreeMap::from([(
        2_396u32.to_be_bytes().to_vec(),
        Some(Item {
            key: 2_396,
            value: 9,
        }),
    )]);
    let outcome = edit_tree(
        &mut reader,
        changes,
        |_level: u8, cbor: &[u8]| {
            writes.set(writes.get() + 1);
            Ok(store.put(seal_meta_blob(&node_key(), cbor)?))
        },
        key,
        SMALL,
        crate::table::test_support::epoch(2),
    )
    .expect("edits");
    assert!(matches!(outcome, EditOutcome::Changed(_)));
    let depth = usize::from(root.level) + 1;
    assert!(
        writes.get() <= 2 * depth,
        "{} writes in a tree of {depth} levels",
        writes.get()
    );
}

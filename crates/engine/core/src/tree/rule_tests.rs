//! Tests of the split rule (FS-95) through the writer: against a plain model of the rule, at
//! its parameters, and under keys that make every item a boundary or none.

use proptest::prelude::*;

use crate::blob::Force;
use crate::error::WriteError;
use crate::table::BlobRef;
use crate::table::test_support::{blob_ref, epoch};
use crate::tree::node::{Body, Node};
use crate::tree::test_support::{Fat, forced, model_widths, ref_cbor, split};
use crate::tree::{NodeLimits, TreeRoot, TreeWriter};

type Placed = Vec<(u8, Vec<u8>)>;

fn fake_ref() -> BlobRef {
    let mut reference = blob_ref(1);
    reference.epoch = Some(epoch(2));
    reference
}

fn ref_len() -> usize {
    ref_cbor(&fake_ref()).len()
}

/// Writes `entries` with `limits` under `key`, every node referred to by one reference.
fn write(
    entries: &[Fat],
    limits: NodeLimits,
    key: &crate::blob::SplitKey,
) -> Result<(Placed, TreeRoot<BlobRef>), WriteError> {
    let mut placed: Placed = Vec::new();
    let mut writer = TreeWriter::with_limits(
        |level: u8, bytes: &[u8]| {
            placed.push((level, bytes.to_vec()));
            Ok(fake_ref())
        },
        key,
        limits,
    );
    for entry in entries {
        writer.push(entry.clone())?;
    }
    let root = writer.finish()?;
    Ok((placed, root))
}

/// The number of items in every node, level by level (nodes in the order they were placed,
/// which is key order within a level).
fn widths(placed: &Placed, limits: NodeLimits) -> Vec<Vec<usize>> {
    let top = placed.iter().map(|(level, _)| *level).max().unwrap_or(0);
    (0..=top)
        .map(|level| {
            placed
                .iter()
                .filter(|(l, _)| *l == level)
                .map(|(l, bytes)| {
                    let node = Node::<Fat, BlobRef>::decode_with(bytes, *l, limits)
                        .expect("every placed node reads back");
                    match node.body {
                        Body::Leaf(entries) => entries.len(),
                        Body::Inner(children) => children.len(),
                    }
                })
                .collect()
        })
        .collect()
}

fn fats(n: u32, key_len: usize, pad: usize) -> Vec<Fat> {
    (1..=n).map(|i| Fat::new(i, key_len, pad)).collect()
}

/// Small nodes, so a few hundred entries make several levels: a candidate in four.
const SMALL: NodeLimits = NodeLimits {
    fanout: 64,
    max_bytes: 4000,
    min_items: 3,
    target_shift: 2,
};

proptest! {

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_writer_cuts_where_the_model_does(
        sizes in proptest::collection::vec((4usize..40, 0usize..600), 1..400),
    ) {
        let entries: Vec<Fat> = sizes
            .iter()
            .enumerate()
            .map(|(i, (key_len, pad))| Fat::new(u32::try_from(i).expect("small"), *key_len, *pad))
            .collect();
        for limits in [SMALL, NodeLimits::FORMAT_0] {
            let (placed, root) = write(&entries, limits, split()).expect("writes");
            prop_assert_eq!(
                widths(&placed, limits),
                model_widths(&entries, ref_len(), limits, split())
            );
            prop_assert_eq!(root.count, entries.len() as u64);
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn natural_boundaries_cut_a_big_level_into_nodes_of_at_least_the_minimum() {
    let limits = NodeLimits::FORMAT_0;
    let entries = fats(20_000, 8, 60);
    let (placed, root) = write(&entries, limits, split()).expect("writes");
    let leaves = &widths(&placed, limits)[0];
    assert!(leaves.len() > 100, "{} leaves", leaves.len());
    let (last, closed) = leaves.split_last().expect("leaves");
    assert!(closed.iter().all(|w| *w >= limits.min_items), "{closed:?}");
    assert!(*last >= 1);
    // A node cut by the keyed word and not by a bound.
    assert!(closed.iter().all(|w| *w < limits.fanout));
    assert_eq!(root.count, 20_000);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_candidate_too_close_to_the_last_one_cuts_nothing_and_counts_from_the_last_candidate() {
    // Small nodes with a minimum of 3 and a candidate in four: the model and the writer agree
    // on every prefix of a long run, and no closed node is under the minimum.
    let entries = fats(300, 8, 20);
    for n in 1..=300 {
        let part = &entries[..n];
        let (placed, _) = write(part, SMALL, split()).expect("writes");
        assert_eq!(
            widths(&placed, SMALL),
            model_widths(part, ref_len(), SMALL, split()),
            "{n} entries"
        );
    }
    let (placed, _) = write(&entries, SMALL, split()).expect("writes");
    let leaves = &widths(&placed, SMALL)[0];
    let (_, closed) = leaves.split_last().expect("leaves");
    assert!(closed.iter().all(|w| *w >= SMALL.min_items), "{closed:?}");
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_key_under_which_every_item_is_a_candidate_cuts_nowhere_but_at_the_bounds() {
    // Every item is a candidate, so each is one item after the last: never the minimum of 16.
    let limits = NodeLimits::FORMAT_0;
    let entries = fats(10_000, 8, 20);
    let (placed, _) = write(&entries, limits, forced(Force::Always)).expect("writes");
    let widths = widths(&placed, limits);
    let (last, closed) = widths[0].split_last().expect("leaves");
    assert!(closed.iter().all(|w| *w == 4096), "{widths:?}");
    assert_eq!(*last, 10_000 - 2 * 4096);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_key_under_which_no_item_is_a_candidate_cuts_nowhere_but_at_the_bounds() {
    let limits = NodeLimits::FORMAT_0;
    let entries = fats(10_000, 8, 20);
    let (placed, _) = write(&entries, limits, forced(Force::Never)).expect("writes");
    let widths = widths(&placed, limits);
    let (last, closed) = widths[0].split_last().expect("leaves");
    assert!(closed.iter().all(|w| *w == 4096), "{widths:?}");
    assert_eq!(*last, 10_000 - 2 * 4096);
}

#[test]
fn sixteen_levels_of_the_minimum_hold_every_count_the_format_allows() {
    // FS-95, item 5: every level has at least `MIN_NODE_ITEMS` times fewer nodes (less one), so
    // `MIN_NODE_ITEMS`^16 must reach 2^64, the most entries a count can name.
    assert!(
        (crate::tree::MIN_NODE_ITEMS as u128).pow(16) >= 1u128 << 64,
        "16 levels of the minimum must hold 2^64 entries"
    );
}

/// The largest entry the format allows is 9,229 bytes (FS-95 item 1); a `Fat` of this key and
/// padding takes 9,200.
fn largest(n: u32, key_len: usize) -> Fat {
    let pad = 9_200 - 6 - key_len.max(4);
    Fat::new(n, key_len, pad)
}

/// The bounds of FS-95 hold under every key, for every order and size of entries: nodes of at
/// most 4,096 items and 2 MiB, and every level above the leaves with at most `(N - 1) / 16 + 1`
/// nodes for `N` nodes below. Keys that make every item a candidate or none are included, so
/// the bounds do not depend on luck.
fn check_bounds(entries: &[Fat], label: &str) {
    let limits = NodeLimits::FORMAT_0;
    for key in [split(), forced(Force::Always), forced(Force::Never)] {
        let (placed, root) = write(entries, limits, key).expect(label);
        let shape = widths(&placed, limits);
        for (level, w) in shape.iter().enumerate() {
            assert!(
                w.iter().all(|n| *n <= limits.fanout),
                "{label}: level {level}"
            );
        }
        for (level, bytes) in placed.iter().map(|(l, b)| (*l, b.len())) {
            assert!(
                bytes <= limits.max_bytes,
                "{label}: level {level} node of {bytes}"
            );
        }
        for pair in shape.windows(2) {
            let (below, above) = (pair[0].len(), pair[1].len());
            assert!(
                above <= (below - 1) / limits.min_items + 1,
                "{label}: {below} -> {above}"
            );
            assert!(above < below, "{label}: a level that does not shrink");
        }
        assert!(usize::from(root.level) < 16);
        assert_eq!(root.count, entries.len() as u64);
        // The root has at least two children above level 0.
        if let Some(top) = shape.last() {
            assert_eq!(top.len(), 1);
            if shape.len() > 1 {
                assert!(top[0] >= 2, "{label}: a root with one child");
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_bounds_hold_for_the_largest_the_smallest_and_mixed_entries_under_every_key() {
    // 1,000 of the largest entries (a size cut every 227), then very small ones, then mixed.
    check_bounds(
        &(0..1000).map(|n| largest(n, 100)).collect::<Vec<_>>(),
        "largest",
    );
    check_bounds(&fats(6000, 4, 0), "smallest");
    let mixed: Vec<Fat> = (0..1500u32)
        .map(|n| Fat::new(n, 4 + (n as usize * 7) % 300, (n as usize * 131) % 9000))
        .collect();
    check_bounds(&mixed, "mixed");
    // A tree of one entry and an empty tree.
    check_bounds(&fats(1, 4, 0), "one entry");
    check_bounds(&[], "empty");
}

proptest! {
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_bounds_hold_for_keys_with_long_shared_prefixes_runs_and_any_sizes(
        shapes in proptest::collection::vec((4usize..300, 0usize..9000), 1..300),
        prefix in 0usize..200,
    ) {
        // Keys share a prefix of up to 200 bytes and then count up: the hostile order of names
        // that differ only at the end.
        let entries: Vec<Fat> = shapes
            .iter()
            .enumerate()
            .map(|(i, (key_len, pad))| {
                let mut fat = Fat::new(u32::try_from(i).expect("small"), (*key_len).max(4), *pad);
                let mut key = vec![0x41; prefix];
                key.extend_from_slice(&fat.key);
                fat.key = key;
                fat
            })
            .collect();
        check_bounds(&entries, "prefixes");
    }
}

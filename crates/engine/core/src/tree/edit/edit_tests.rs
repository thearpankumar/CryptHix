//! The edit against a sorted-map model and against a build from nothing.

use std::collections::BTreeMap;
use std::fmt::Debug;

use super::{EditOutcome, edit_tree};
use crate::blob::{Force, SplitKey, seal_meta_blob};
use crate::error::WriteError;
use crate::table::BlobRef;
use crate::tree::node::Body;
use crate::tree::test_support::{Fat, Item, Store, forced, item, node_key, ring, split};
use crate::tree::{NodeLimits, TreeEntry, TreeReader, TreeRoot, TreeWriter};

/// A small node: at most 6 items, natural cuts at 1 in 4 after at least 3 items.
const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

/// Entries the tests make from a number and a variant.
trait Entry: TreeEntry + Clone + PartialEq + Debug {
    fn make(key: u32, variant: u8) -> Self;
}

impl Entry for Item {
    fn make(key: u32, variant: u8) -> Self {
        Item {
            key,
            value: variant,
        }
    }
}

impl Entry for Fat {
    fn make(key: u32, variant: u8) -> Self {
        Fat::new(key, 8, 10 + usize::from(variant % 90))
    }
}

/// What a tree looks like, apart from its references: per level the first key, count and width
/// of every node, and the entries in order.
type Shape<E> = (Vec<Vec<(Vec<u8>, u64, usize)>>, Vec<E>);

fn placer(store: &Store) -> impl FnMut(u8, &[u8]) -> Result<BlobRef, WriteError> + '_ {
    |_level, cbor| Ok(store.put(seal_meta_blob(&node_key(), cbor)?))
}

fn build<E: Entry>(
    store: &Store,
    limits: NodeLimits,
    split: &SplitKey,
    model: &BTreeMap<u32, E>,
) -> TreeRoot<BlobRef> {
    let mut writer = TreeWriter::with_limits(placer(store), split, limits);
    for entry in model.values() {
        writer.push(entry.clone()).expect("pushes");
    }
    writer.finish().expect("finishes")
}

fn shape<E: Entry>(store: &Store, root: &TreeRoot<BlobRef>, limits: NodeLimits) -> Shape<E> {
    let keys = ring();
    let mut reader =
        TreeReader::<E, BlobRef, _>::with_limits(root.clone(), &keys, store.source(), limits)
            .expect("opens");
    let mut levels: Vec<Vec<(Vec<u8>, u64, usize)>> = Vec::new();
    let mut current = vec![(root.reference, Vec::new(), root.count)];
    let mut first = true;
    for level in (0..=root.level).rev() {
        let mut next = Vec::new();
        let mut row = Vec::new();
        for (reference, first_key, count) in &current {
            let key = (!first).then_some(first_key.as_slice());
            let node = reader
                .load(reference, level, key, None, *count)
                .expect("loads");
            match node.body {
                Body::Leaf(entries) => {
                    row.push((
                        entries
                            .first()
                            .map_or_else(Vec::new, |e| e.key().into_owned()),
                        node.count,
                        entries.len(),
                    ));
                }
                Body::Inner(children) => {
                    row.push((children[0].first_key.clone(), node.count, children.len()));
                    for child in children {
                        next.push((child.reference, child.first_key, child.count));
                    }
                }
            }
        }
        first = false;
        levels.push(row);
        current = next;
    }
    let entries: Vec<E> = reader.iter().map(|e| e.expect("reads")).collect();
    (levels, entries)
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self, below: u32) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        u32::try_from((self.0 >> 33) % u64::from(below)).expect("small")
    }
}

/// A tree and the model it must equal.
#[derive(Clone)]
struct Fixture<E: Entry> {
    store: Store,
    model: BTreeMap<u32, E>,
    root: TreeRoot<BlobRef>,
    limits: NodeLimits,
    split: &'static SplitKey,
}

impl<E: Entry> Fixture<E> {
    fn new(limits: NodeLimits, split: &'static SplitKey, keys: impl Iterator<Item = u32>) -> Self {
        let store = Store::default();
        let model: BTreeMap<u32, E> = keys.map(|k| (k, E::make(k, 1))).collect();
        let root = build(&store, limits, split, &model);
        Self {
            store,
            model,
            root,
            limits,
            split,
        }
    }

    /// Applies the changes to the model and to the tree by an edit, and checks the result.
    fn apply(&mut self, changes: &BTreeMap<u32, Option<u8>>, what: &str) {
        let before = self.model.clone();
        let old_root = self.root.clone();
        let mut by_key: BTreeMap<Vec<u8>, Option<E>> = BTreeMap::new();
        for (key, change) in changes {
            let entry = change.map(|variant| E::make(*key, variant));
            match &entry {
                Some(entry) => self.model.insert(*key, entry.clone()),
                None => self.model.remove(key),
            };
            let bytes = E::make(*key, 0).key().into_owned();
            by_key.insert(bytes, entry);
        }
        let keys = ring();
        let mut reader =
            TreeReader::with_limits(self.root.clone(), &keys, self.store.source(), self.limits)
                .expect("opens");
        let outcome = edit_tree(
            &mut reader,
            by_key,
            placer(&self.store),
            self.split,
            self.limits,
            crate::table::test_support::epoch(2),
        )
        .expect("edits");
        // Unchanged exactly when the new tree is the old tree: same content, same root.
        let unchanged = matches!(outcome, EditOutcome::Unchanged);
        assert_eq!(
            unchanged,
            before == self.model,
            "{what}: Unchanged iff the content is the old content"
        );
        match outcome {
            EditOutcome::Unchanged => assert_eq!(self.root, old_root, "{what}"),
            EditOutcome::Changed(new) => self.root = new,
        }
        self.check(what);
    }

    /// The tree equals a build of the model: level, count, shape and entries.
    fn check(&self, what: &str) {
        let fresh_store = Store::default();
        let fresh = build(&fresh_store, self.limits, self.split, &self.model);
        assert_eq!(self.root.level, fresh.level, "{what}");
        assert_eq!(self.root.count, fresh.count, "{what}");
        let edited: Shape<E> = shape(&self.store, &self.root, self.limits);
        let built: Shape<E> = shape(&fresh_store, &fresh, self.limits);
        assert_eq!(edited, built, "{what}");
        let wanted: Vec<E> = self.model.values().cloned().collect();
        assert_eq!(edited.1, wanted, "{what}");
    }
}

/// Random batches of inserts, removals and value changes.
fn run<E: Entry>(
    limits: NodeLimits,
    split: &'static SplitKey,
    seed: u64,
    start: u32,
    span: u32,
    batches: usize,
) {
    let mut fixture: Fixture<E> = Fixture::new(limits, split, (0..start).map(|k| k * 2));
    let mut rng = Lcg(seed);
    for batch in 0..batches {
        let mut changes: BTreeMap<u32, Option<u8>> = BTreeMap::new();
        for _ in 0..=rng.next(5) {
            let key = rng.next(span);
            let change = match rng.next(3) {
                0 => None,
                _ => Some(u8::try_from(rng.next(250)).expect("small")),
            };
            changes.insert(key, change);
        }
        fixture.apply(&changes, &format!("seed {seed} batch {batch}"));
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn edits_equal_a_build_from_nothing_with_natural_cuts() {
    for seed in 0..12 {
        run::<Item>(SMALL, split(), seed, 60, 200, 25);
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn edits_equal_a_build_from_nothing_when_every_cut_is_forced() {
    let limits = NodeLimits::sized(5, 1 << 21);
    for seed in 0..6 {
        run::<Item>(limits, split(), seed, 40, 120, 20);
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn edits_equal_a_build_when_every_item_or_none_is_a_candidate() {
    for force in [Force::Always, Force::Never] {
        for seed in 0..6 {
            run::<Item>(SMALL, forced(force), seed, 40, 120, 20);
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn an_empty_tree_grows_and_a_tree_empties() {
    run::<Item>(SMALL, split(), 99, 0, 30, 30);
    run::<Item>(SMALL, split(), 98, 3, 8, 40);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn edits_equal_a_build_in_a_deep_tree() {
    let narrow = NodeLimits {
        fanout: 4,
        max_bytes: 1 << 21,
        min_items: 2,
        target_shift: 2,
    };
    for seed in 0..4 {
        run::<Item>(narrow, split(), seed, 400, 1000, 25);
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn edits_equal_a_build_when_sizes_force_the_cuts() {
    // Entries of 25 to 120 bytes in nodes of 300: size cuts fall between natural ones.
    // Candidates that a minimum of items suppresses, then a forced cut by size: the pairs of
    // (candidate rate, minimum) and node sizes below make that happen in some node of every
    // run, which `(3, 3)` and `(0, 2)` alone rarely did (the minimum was too small for a
    // suppressed candidate to end a node that a size cut then closes).
    for (shift, min_items) in [(3, 3), (0, 2), (1, 3), (1, 4), (2, 6), (3, 8), (0, 16)] {
        for max_bytes in [300, 500] {
            let limits = NodeLimits {
                fanout: 40,
                max_bytes,
                min_items,
                target_shift: shift,
            };
            for seed in 0..5 {
                run::<Fat>(limits, split(), seed, 80, 260, 25);
            }
        }
    }
    run::<Fat>(
        NodeLimits::sized(40, 300),
        forced(Force::Never),
        7,
        80,
        260,
        25,
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn ranges_the_front_the_end_and_everything_are_edited_like_single_entries() {
    for limits in [SMALL, NodeLimits::sized(5, 1 << 21)] {
        let mut fixture: Fixture<Item> = Fixture::new(limits, split(), (0..300).map(|k| k * 2));
        let range = |from: u32, to: u32, change: Option<u8>| -> BTreeMap<u32, Option<u8>> {
            (from..to).map(|k| (k, change)).collect()
        };
        fixture.apply(&range(0, 40, None), "front removed");
        fixture.apply(&range(560, 700, None), "end removed");
        fixture.apply(&range(200, 260, None), "middle removed");
        fixture.apply(&range(0, 30, Some(5)), "front inserted");
        fixture.apply(&range(900, 960, Some(5)), "end inserted");
        fixture.apply(&range(300, 340, Some(9)), "middle values changed");
        fixture.apply(&range(0, 2000, None), "everything removed");
        fixture.apply(&range(10, 400, Some(1)), "grown again");
        fixture.apply(&range(0, 2000, Some(2)), "everything replaced");
    }
}

/// What goes beside a removal of a range: nothing, or a change that changes nothing, in or
/// before the first node, in the last kept node and past the end.
fn noop_beside(changes: &mut BTreeMap<u32, Option<u8>>, noop: u8, keep: u32) {
    match noop {
        0 => {}
        // An entry written again as it is.
        1 => {
            changes.insert(0, Some(1));
        }
        // A key that is not there, between two entries of the first node.
        2 => {
            changes.insert(1, None);
        }
        // A missing key below every key (keys are even, so this is below the first entry's
        // neighbour only when the tree starts at 0: use a key past the last).
        3 => {
            changes.insert(10_001, None);
        }
        // The last kept entry written again, and a missing key right after it.
        4 => {
            changes.insert((keep - 1) * 2, Some(1));
            changes.insert(keep * 2 - 1, None);
        }
        // A real change that is undone by the removal range (insert then remove).
        _ => {
            changes.insert(keep * 2 + 1, Some(3));
            changes.insert(keep * 2 + 1, None);
        }
    }
}

/// Every limit set the edit is tested under: natural cuts, forced cuts only, every item or no
/// item a candidate, narrow nodes (deep trees).
fn limit_sets() -> Vec<(NodeLimits, &'static SplitKey)> {
    let narrow = NodeLimits {
        fanout: 3,
        max_bytes: 1 << 21,
        min_items: 2,
        target_shift: 2,
    };
    vec![
        (SMALL, split()),
        (NodeLimits::sized(5, 1 << 21), split()),
        (SMALL, forced(Force::Always)),
        (SMALL, forced(Force::Never)),
        (narrow, split()),
    ]
}

/// Removing all but a prefix, at every length, with a change that changes nothing beside it: the
/// tree shrinks by one level or by several, and a kept node may become the root.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn removing_all_but_a_prefix_at_every_length_equals_a_build() {
    for (limits, key) in limit_sets() {
        for noop in 0..6u8 {
            for keep in 1u32..=79 {
                let mut f: Fixture<Item> = Fixture::new(limits, key, (0..80).map(|k| k * 2));
                let mut changes: BTreeMap<u32, Option<u8>> =
                    (keep..80).map(|k| (k * 2, None)).collect();
                noop_beside(&mut changes, noop, keep);
                f.apply(&changes, &format!("prefix {keep} noop {noop} {limits:?}"));
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn removing_all_but_a_suffix_at_every_length_equals_a_build() {
    for (limits, key) in limit_sets() {
        for noop in 0..3u8 {
            for keep in 1u32..=79 {
                let mut f: Fixture<Item> = Fixture::new(limits, key, (0..80).map(|k| k * 2));
                let mut changes: BTreeMap<u32, Option<u8>> =
                    (0..80 - keep).map(|k| (k * 2, None)).collect();
                noop_beside(&mut changes, noop, 80 - keep);
                f.apply(&changes, &format!("suffix {keep} noop {noop} {limits:?}"));
            }
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn removing_all_but_a_middle_range_at_every_length_equals_a_build() {
    for (limits, key) in limit_sets() {
        for noop in 0..3u8 {
            for from in [10u32, 31, 40] {
                for len in 1u32..=(80 - from).min(30) {
                    let mut f: Fixture<Item> = Fixture::new(limits, key, (0..80).map(|k| k * 2));
                    let mut changes: BTreeMap<u32, Option<u8>> = (0..80)
                        .filter(|k| *k < from || *k >= from + len)
                        .map(|k| (k * 2, None))
                        .collect();
                    noop_beside(&mut changes, noop, from + 1);
                    f.apply(
                        &changes,
                        &format!("middle {from}+{len} noop {noop} {limits:?}"),
                    );
                }
            }
        }
    }
}

/// A removal that shrinks the tree and a later edit that grows it again.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_tree_that_shrank_grows_again_and_equals_a_build() {
    for (limits, key) in limit_sets() {
        for keep in [1u32, 2, 5, 17, 40] {
            let mut f: Fixture<Item> = Fixture::new(limits, key, (0..80).map(|k| k * 2));
            let removal: BTreeMap<u32, Option<u8>> = (keep..80).map(|k| (k * 2, None)).collect();
            f.apply(&removal, "shrunk");
            let growth: BTreeMap<u32, Option<u8>> =
                (0..120).map(|k| (k * 2 + 1, Some(2))).collect();
            f.apply(&growth, "grown again");
        }
    }
}

/// A removal of keys that are not in the tree, alone, anywhere: the old root stands and
/// nothing is written.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn removals_of_missing_keys_alone_return_the_old_root_and_write_nothing() {
    for (limits, key) in limit_sets() {
        let mut f: Fixture<Item> = Fixture::new(limits, key, (0..80).map(|k| k * 2));
        let before = f.store.len();
        for missing in [
            vec![1u32],
            vec![159],
            vec![1, 3, 5, 159, 1000],
            (0..80).map(|k| k * 2 + 1).collect(),
        ] {
            let changes: BTreeMap<u32, Option<u8>> =
                missing.into_iter().map(|k| (k, None)).collect();
            f.apply(&changes, "missing keys");
            assert_eq!(f.store.len(), before, "nothing written");
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_change_that_changes_nothing_keeps_the_old_root_and_writes_nothing() {
    let mut fixture: Fixture<Item> = Fixture::new(SMALL, split(), (0..100).map(|k| k * 2));
    let before = fixture.store.len();
    let root = fixture.root.clone();
    // The same entry again, a removal of a key that is not there.
    let mut changes: BTreeMap<u32, Option<u8>> = BTreeMap::new();
    changes.insert(40, Some(1));
    changes.insert(41, None);
    fixture.apply(&changes, "no change");
    assert_eq!(fixture.root, root);
    // Entries made with variant 1 equal the ones built, so the leaf came out the same.
    assert_eq!(fixture.store.len(), before, "nothing was written");
    fixture.apply(&BTreeMap::new(), "empty changes");
    assert_eq!(fixture.store.len(), before);
}

/// An edit of `changes` over a tree of `count` entries with `limits`, with the error it gives.
fn edit_error<E: Entry>(
    limits: NodeLimits,
    count: u32,
    changes: BTreeMap<Vec<u8>, Option<E>>,
) -> Option<crate::tree::RebuildError> {
    let fixture: Fixture<E> = Fixture::new(limits, split(), (0..count).map(|k| k * 2));
    let keys = ring();
    let mut reader = TreeReader::<E, _, _>::with_limits(
        fixture.root.clone(),
        &keys,
        fixture.store.source(),
        limits,
    )
    .expect("opens");
    edit_tree(
        &mut reader,
        changes,
        placer(&fixture.store),
        split(),
        limits,
        crate::table::test_support::epoch(2),
    )
    .err()
}

fn is_format(
    error: Option<&crate::tree::RebuildError>,
    wanted: crypthix_types::format_error::FormatError,
) -> bool {
    matches!(error, Some(crate::tree::RebuildError::Write(WriteError::Format(found))) if *found == wanted)
}

/// What the full rebuild checked on every entry it carried, and the edit still checks on the
/// ones it writes: an entry under another key than the one it is listed under is `Schema`.
#[test]
fn an_added_entry_listed_under_another_key_is_schema_even_beside_a_change_that_changes_nothing() {
    for count in [0u32, 5, 60] {
        let wrong = BTreeMap::from([
            (Item::make(7, 1).key().into_owned(), None),
            (Item::make(9, 1).key().into_owned(), Some(Item::make(11, 1))),
        ]);
        let error = edit_error::<Item>(SMALL, count, wrong);
        assert!(
            is_format(
                error.as_ref(),
                crypthix_types::format_error::FormatError::Schema
            ),
            "{count} entries: {error:?}"
        );
    }
}

/// An entry that does not fit an empty node is `Limit` (FS-95 item 2), as the rebuild gave.
#[test]
fn an_entry_that_fits_no_node_is_limit() {
    let limits = NodeLimits {
        fanout: 40,
        max_bytes: 300,
        min_items: 3,
        target_shift: 3,
    };
    for count in [0u32, 30] {
        let huge = BTreeMap::from([(
            Fat::new(1, 8, 400).key().into_owned(),
            Some(Fat::new(1, 8, 400)),
        )]);
        let error = edit_error::<Fat>(limits, count, huge);
        assert!(
            is_format(
                error.as_ref(),
                crypthix_types::format_error::FormatError::Limit
            ),
            "{count} entries: {error:?}"
        );
    }
}

/// A tree of 2^16 entries in nodes of two has 16 levels and one entry more would need 17: `Limit`.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_tree_that_would_pass_sixteen_levels_is_limit() {
    let limits = NodeLimits::sized(2, 1 << 21);
    let all = |n: u32| -> BTreeMap<Vec<u8>, Option<Item>> {
        (0..n)
            .map(|k| (Item::make(k, 1).key().into_owned(), Some(Item::make(k, 1))))
            .collect()
    };
    let fits = edit_error::<Item>(limits, 0, all(1 << 16));
    assert!(fits.is_none(), "{fits:?}");
    let error = edit_error::<Item>(limits, 0, all((1 << 16) + 1));
    assert!(
        is_format(
            error.as_ref(),
            crypthix_types::format_error::FormatError::Limit
        ),
        "{error:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_node_of_another_epoch_is_never_kept_and_its_tree_is_rebuilt_whole() {
    let fixture: Fixture<Item> =
        Fixture::new(NodeLimits::FORMAT_0, split(), (0..3000).map(|k| k * 2));
    let keys = ring();
    let other = crate::table::test_support::epoch(3);
    let change = |key: u32| -> BTreeMap<Vec<u8>, Option<Item>> {
        BTreeMap::from([(key.to_be_bytes().to_vec(), Some(item(key)))])
    };
    // The edit itself refuses to keep a node of epoch 2 when epoch 3 is active. It may have
    // stored nodes of lower levels by then: they are unreferenced, and the error stops the
    // commit before any root is put.
    let mut reader = TreeReader::with_limits(
        fixture.root.clone(),
        &keys,
        fixture.store.source(),
        NodeLimits::FORMAT_0,
    )
    .expect("opens");
    let refused = edit_tree(
        &mut reader,
        change(7),
        placer(&fixture.store),
        split(),
        NodeLimits::FORMAT_0,
        other,
    );
    assert!(matches!(
        refused,
        Err(crate::tree::RebuildError::OtherEpoch)
    ));
    let before = fixture.store.len();
    // The public edit rebuilds the tree whole: every node of the new tree is stored again, and
    // the tree is the tree of the new content.
    let mut reader = TreeReader::with_limits(
        fixture.root.clone(),
        &keys,
        fixture.store.source(),
        NodeLimits::FORMAT_0,
    )
    .expect("opens");
    let root = crate::tree::edit(
        &mut reader,
        change(7),
        placer(&fixture.store),
        split(),
        other,
    )
    .expect("rebuilds");
    let mut model = fixture.model.clone();
    model.insert(7, item(7));
    let fresh_store = Store::default();
    let fresh = build(&fresh_store, NodeLimits::FORMAT_0, split(), &model);
    assert_eq!(
        shape::<Item>(&fixture.store, &root, NodeLimits::FORMAT_0),
        shape::<Item>(&fresh_store, &fresh, NodeLimits::FORMAT_0)
    );
    assert_eq!(
        fixture.store.len() - before,
        fresh_store.len(),
        "every node of the new tree is stored again"
    );
}

/// A tree whose root and inner nodes name epoch 3 but whose leaves still name epoch 2 (a re-seal
/// that stopped half way, FS-90): a commit edits it whatever its nodes name, by rebuilding it
/// whole, and never fails with a format error.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_tree_that_is_part_way_through_a_re_seal_is_rebuilt_and_not_refused() {
    let mut both = ring();
    both.insert(
        crate::table::EpochKeys::derive(
            &crate::table::epoch_keys_tests::kek(5),
            crate::table::epoch_keys_tests::vault(),
            crate::table::test_support::epoch(3),
        )
        .expect("derives"),
    )
    .expect("inserts");
    let key3 = crate::blob::MetaKey::derive(
        &crate::table::epoch_keys_tests::kek(5),
        crate::blob::MetaContext::new(
            crate::table::epoch_keys_tests::vault(),
            crate::blob::MetaKind::KeyTable,
            crate::table::test_support::epoch(3),
        ),
    )
    .expect("derives");
    let store = Store::default();
    let model: BTreeMap<u32, Item> = (0..400).map(|k| (k * 2, item(k * 2))).collect();
    let mut writer = TreeWriter::with_limits(
        |level: u8, cbor: &[u8]| -> Result<BlobRef, WriteError> {
            if level == 0 {
                Ok(store.put(seal_meta_blob(&node_key(), cbor)?))
            } else {
                Ok(store.put_in(seal_meta_blob(&key3, cbor)?, 3))
            }
        },
        split(),
        SMALL,
    );
    for entry in model.values() {
        writer.push(*entry).expect("pushes");
    }
    let root = writer.finish().expect("finishes");
    assert!(root.level >= 2, "inner nodes of epoch 3 below the root");
    let mut reader =
        TreeReader::<Item, BlobRef, _>::with_limits(root, &both, store.source(), SMALL)
            .expect("opens");
    let changes = BTreeMap::from([(7u32.to_be_bytes().to_vec(), Some(item(7)))]);
    let edited = super::edit_with(
        &mut reader,
        changes,
        placer(&store),
        split(),
        SMALL,
        crate::table::test_support::epoch(3),
    )
    .expect("edits by rebuilding");
    let mut model = model;
    model.insert(7, item(7));
    let fresh_store = Store::default();
    let fresh = build(&fresh_store, SMALL, split(), &model);
    assert_eq!(
        shape::<Item>(&store, &edited, SMALL),
        shape::<Item>(&fresh_store, &fresh, SMALL)
    );
}

/// Changes in clusters, close enough that one run of the cut rule meets another, in trees whose
/// natural cuts are far apart (at least 8 items) so a run ends only where the rule says.
fn clustered<E: Entry>(limits: NodeLimits, seed: u64) {
    let mut fixture: Fixture<E> = Fixture::new(limits, split(), (0..300).map(|k| k * 2));
    let mut rng = Lcg(seed);
    for batch in 0..20 {
        let mut changes: BTreeMap<u32, Option<u8>> = BTreeMap::new();
        for _ in 0..=rng.next(3) {
            let centre = rng.next(620);
            for _ in 0..=rng.next(7) {
                let key = centre + rng.next(40);
                let change = match rng.next(3) {
                    0 => None,
                    _ => Some(u8::try_from(rng.next(250)).expect("small")),
                };
                changes.insert(key, change);
            }
        }
        fixture.apply(&changes, &format!("seed {seed} batch {batch}"));
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn clustered_edits_equal_a_build_from_nothing() {
    let limits = NodeLimits {
        fanout: 40,
        max_bytes: 1 << 21,
        min_items: 8,
        target_shift: 2,
    };
    let forced_often = NodeLimits {
        fanout: 12,
        max_bytes: 1 << 21,
        min_items: 8,
        target_shift: 3,
    };
    for seed in 0..40 {
        clustered::<Item>(limits, seed);
        clustered::<Item>(forced_often, 1000 + seed);
    }
}

/// Every tree of a small universe of keys edited into every other: all pairs of subsets of six
/// keys, under limits that make three levels of them (narrow nodes, forced cuts only, every
/// item or no item a candidate).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn every_subset_of_a_small_set_of_keys_is_edited_into_every_other() {
    let narrow = NodeLimits {
        fanout: 3,
        max_bytes: 1 << 21,
        min_items: 2,
        target_shift: 1,
    };
    let sets: [(NodeLimits, &'static SplitKey); 4] = [
        (narrow, split()),
        (NodeLimits::sized(2, 1 << 21), split()),
        (narrow, forced(Force::Always)),
        (narrow, forced(Force::Never)),
    ];
    for (limits, key) in sets {
        for from in 0u32..64 {
            let keys = |mask: u32| {
                (0..6u32)
                    .filter(move |k| mask & (1 << k) != 0)
                    .map(|k| k * 2)
            };
            for to in 0u32..64 {
                let mut f: Fixture<Item> = Fixture::new(limits, key, keys(from));
                let mut changes: BTreeMap<u32, Option<u8>> = BTreeMap::new();
                for k in 0..6u32 {
                    match (from & (1 << k) != 0, to & (1 << k) != 0) {
                        (true, false) => {
                            changes.insert(k * 2, None);
                        }
                        (false, true) => {
                            changes.insert(k * 2, Some(1));
                        }
                        // Kept: written again as it is, half of the time.
                        (true, true) if (from ^ to) & 1 == 0 => {
                            changes.insert(k * 2, Some(1));
                        }
                        // Not there and not wanted: removed (a change that changes nothing).
                        (false, false) if k % 2 == 0 => {
                            changes.insert(k * 2, None);
                        }
                        _ => {}
                    }
                }
                f.apply(&changes, &format!("{from:06b} -> {to:06b} {limits:?}"));
            }
        }
    }
}

mod properties {
    //! Any sequence of edits, in any key order, equals a sorted map and a build from nothing.

    use proptest::prelude::*;

    use super::*;

    /// The cases of a run: `PROPTEST_CASES` as for every property test, and `default` without it,
    /// since one case builds and checks trees node by node in debug code.
    fn cases(default: u32) -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(default)
    }

    /// A key: the front, anywhere, or past the end of the first tree, so inserts at the edges,
    /// ranges and removals of everything are drawn.
    fn key() -> impl Strategy<Value = u32> {
        prop_oneof![0u32..12, 0u32..320, 280u32..360]
    }

    /// One batch: runs of keys (mostly one) with one change each.
    fn batch() -> impl Strategy<Value = BTreeMap<u32, Option<u8>>> {
        prop::collection::vec(
            (
                key(),
                prop_oneof![8 => 1u32..2, 2 => 2u32..40],
                prop::option::of(0u8..250),
            ),
            1..8,
        )
        .prop_map(|runs| {
            let mut changes = BTreeMap::new();
            for (from, len, change) in runs {
                for key in from..from + len {
                    changes.insert(key, change);
                }
            }
            changes
        })
    }

    fn go<E: Entry>(
        limits: NodeLimits,
        split: &'static SplitKey,
        start: u32,
        batches: &[BTreeMap<u32, Option<u8>>],
    ) {
        let mut fixture: Fixture<E> = Fixture::new(limits, split, (0..start).map(|k| k * 2));
        for (n, changes) in batches.iter().enumerate() {
            fixture.apply(changes, &format!("batch {n}"));
        }
    }

    /// What a batch does to the tree as it stands, drawn from seeds: removes all but a prefix, a
    /// suffix or a middle range at any length, changes nothing beside real changes, grows it
    /// again, or changes a few entries at a place.
    fn shaped(model: &BTreeMap<u32, Item>, kind: u8, a: u32, b: u32) -> BTreeMap<u32, Option<u8>> {
        let keys: Vec<u32> = model.keys().copied().collect();
        let mut changes: BTreeMap<u32, Option<u8>> = BTreeMap::new();
        let keep = if keys.is_empty() {
            0
        } else {
            usize::try_from(a).expect("small") % (keys.len() + 1)
        };
        let from = match kind % 6 {
            0 => 0,
            1 => keys.len() - keep,
            _ => usize::try_from(b).expect("small") % (keys.len() - keep + 1),
        };
        match kind % 8 {
            // All but a prefix, a suffix or a middle range.
            0..=2 => {
                for (at, key) in keys.iter().enumerate() {
                    if at < from || at >= from + keep {
                        changes.insert(*key, None);
                    }
                }
                // A change that changes nothing beside them, in the first node or past the end.
                match b % 3 {
                    0 => {}
                    1 => {
                        if let Some(first) = keys.first() {
                            changes.entry(*first).or_insert(Some(1));
                        }
                    }
                    _ => {
                        changes.insert(5000 + b % 7, None);
                    }
                }
            }
            // Grows: a run of new keys at a place.
            3 | 4 => {
                let start = a % 400;
                for key in start..start + 1 + b % 60 {
                    changes.insert(key * 2 + 1, Some(2));
                }
            }
            // Changes that change nothing beside one real change.
            5 => {
                for key in keys.iter().take(1 + (b as usize) % 5) {
                    changes.insert(*key, Some(1));
                }
                changes.insert(a % 300 * 2 + 1, None);
                changes.insert(a % 300 * 2, Some(7));
            }
            // Everything removed, then it grows again in the next batch.
            6 => {
                for key in &keys {
                    changes.insert(*key, None);
                }
            }
            _ => {
                for key in a % 100..a % 100 + 1 + b % 30 {
                    changes.insert(key * 2, if b.is_multiple_of(2) { None } else { Some(3) });
                }
            }
        }
        changes
    }

    fn go_shaped(limits: NodeLimits, split: &'static SplitKey, start: u32, ops: &[(u8, u32, u32)]) {
        let mut fixture: Fixture<Item> = Fixture::new(limits, split, (0..start).map(|k| k * 2));
        for (n, (kind, a, b)) in ops.iter().enumerate() {
            let changes = shaped(&fixture.model, *kind, *a, *b);
            fixture.apply(&changes, &format!("shaped batch {n} ({kind} {a} {b})"));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases(24)))]

        /// Shrinks by one level and by several, grows again, and puts changes that change nothing
        /// beside real ones, in deep trees, under natural, forced and size cuts.
        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn shrinking_growing_and_empty_changes_equal_a_build_from_nothing(
            pick in 0usize..6,
            start in 0u32..220,
            ops in prop::collection::vec((any::<u8>(), any::<u32>(), any::<u32>()), 1..9),
        ) {
            let narrow = NodeLimits { fanout: 3, max_bytes: 1 << 21, min_items: 2, target_shift: 2 };
            match pick {
                0 => go_shaped(SMALL, split(), start, &ops),
                1 => go_shaped(NodeLimits::sized(5, 1 << 21), split(), start, &ops),
                2 => go_shaped(narrow, split(), start, &ops),
                3 => go_shaped(SMALL, forced(Force::Always), start, &ops),
                4 => go_shaped(SMALL, forced(Force::Never), start, &ops),
                _ => go_shaped(NodeLimits::sized(2, 1 << 21), split(), start.min(120), &ops),
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(cases(24)))]

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn edits_equal_a_sorted_map_and_a_build_from_nothing(
            pick in 0usize..7,
            start in 0u32..160,
            batches in prop::collection::vec(batch(), 1..10),
        ) {
            match pick {
                0 => go::<Item>(SMALL, split(), start, &batches),
                1 => go::<Item>(NodeLimits::sized(5, 1 << 21), split(), start, &batches),
                2 => go::<Item>(
                    NodeLimits { fanout: 4, max_bytes: 1 << 21, min_items: 2, target_shift: 2 },
                    split(), start, &batches),
                3 => go::<Item>(SMALL, forced(Force::Always), start, &batches),
                4 => go::<Item>(SMALL, forced(Force::Never), start, &batches),
                // Entries of 25 to 120 bytes in nodes of 300: size cuts between natural ones.
                5 => go::<Fat>(
                    NodeLimits { fanout: 40, max_bytes: 300, min_items: 3, target_shift: 3 },
                    split(), start, &batches),
                _ => go::<Fat>(NodeLimits::sized(40, 300), forced(Force::Never), start, &batches),
            }
        }
    }
}

/// A split key made for another kind of tree is refused by the edit (`Binding`), before any
/// node is read or written.
#[test]
fn a_split_key_of_another_kind_of_tree_is_binding() {
    let other = crate::blob::MetaKey::derive(
        &crate::table::epoch_keys_tests::kek(5),
        crate::blob::MetaContext::new(
            crate::table::epoch_keys_tests::vault(),
            crate::blob::MetaKind::Index,
            crate::table::test_support::epoch(2),
        ),
    )
    .expect("derives");
    let other: &'static crate::blob::MetaKey = Box::leak(Box::new(other));
    let fixture: Fixture<Item> = Fixture::new(SMALL, split(), (0..30).map(|k| k * 2));
    let keys = ring();
    let mut reader = TreeReader::<Item, _, _>::with_limits(
        fixture.root.clone(),
        &keys,
        fixture.store.source(),
        SMALL,
    )
    .expect("opens");
    let fetches = fixture.store.fetches.get();
    let refused = edit_tree(
        &mut reader,
        BTreeMap::from([(Item::make(5, 1).key().into_owned(), Some(Item::make(5, 1)))]),
        placer(&fixture.store),
        other.split_key(),
        SMALL,
        crate::table::test_support::epoch(2),
    );
    assert!(matches!(
        refused,
        Err(crate::tree::RebuildError::Write(WriteError::Format(
            crypthix_types::format_error::FormatError::Binding
        )))
    ));
    assert_eq!(fixture.store.fetches.get(), fetches, "nothing was read");
}

/// A kept node that has one child (the tail of a level can) is not the root: the lowest node
/// under it that has two children, or a leaf, is.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_kept_node_with_one_child_gives_the_root_to_the_node_below_it() {
    use crate::tree::node::Body;
    let mut checked = 0;
    for count in 1u32..400 {
        let fixture: Fixture<Item> = Fixture::new(SMALL, split(), (0..count).map(|k| k * 2));
        let keys = ring();
        let mut reader = TreeReader::<Item, _, _>::with_limits(
            fixture.root.clone(),
            &keys,
            fixture.store.source(),
            SMALL,
        )
        .expect("opens");
        // The right edge of the tree: (level, first key, reference, count) of each node.
        let mut edge = Vec::new();
        let (mut reference, mut level, mut first, mut total) = (
            fixture.root.reference,
            fixture.root.level,
            None::<Vec<u8>>,
            fixture.root.count,
        );
        loop {
            let node = reader
                .load(&reference, level, first.as_deref(), None, total)
                .expect("loads");
            edge.push((
                level,
                first.clone(),
                reference,
                total,
                matches!(&node.body, Body::Inner(c) if c.len() == 1),
            ));
            let Body::Inner(children) = node.body else {
                break;
            };
            let last = children.last().expect("a child").clone();
            (reference, level, first, total) =
                (last.reference, level - 1, Some(last.first_key), last.count);
        }
        let Some(at) = edge.iter().position(|(level, .., one)| *one && *level > 0) else {
            continue;
        };
        // The expected root: follow the single children from `at` down.
        let end = edge[at..]
            .iter()
            .position(|(.., one)| !*one)
            .map_or(edge.len() - 1, |n| at + n);
        let (want_level, _, want_ref, want_count, _) = &edge[end];
        let (level, first, reference, total, _) = &edge[at];
        let mut levels = super::old_levels::OldLevels::new(&mut reader, fixture.root.clone());
        let mut editor = super::level_edit::LevelEditor::new(
            &mut levels,
            placer(&fixture.store),
            split(),
            SMALL,
            crate::table::test_support::epoch(2),
        );
        let rec = super::old_levels::Rec {
            first_key: first.clone().unwrap_or_default(),
            reference: *reference,
            count: *total,
            hi: None,
        };
        let root = editor.kept_root(*level, rec).expect("a root");
        assert_eq!(
            (root.level, root.reference, root.count),
            (*want_level, *want_ref, *want_count)
        );
        assert!(
            root.level < *level,
            "the node with one child is not the root"
        );
        checked += 1;
    }
    assert!(checked > 0, "a tree with a node of one child was found");
}

/// A node can end in a candidate that the minimum of items suppressed and then in a forced cut by
/// size, which depends on the size of the next item: an edit that shrinks or removes the first
/// item after that cut must start its region earlier, at a node whose end the node alone does not
/// prove natural (`ends_naturally`: the gap before the last candidate and the short node with no
/// other candidate). Every one of the 60 entries of a tree of mixed sizes is removed and
/// changed to the smallest size in turn, under seven candidate rates and minimums; each edit must equal a build from nothing. A random batch of changes (the test above)
/// rarely changes exactly that item alone, which is why it missed both safeguards.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_first_item_after_a_forced_cut_that_shrinks_or_goes_is_edited_like_a_build() {
    for (shift, min_items) in [
        (0u32, 2usize),
        (0, 16),
        (1, 3),
        (1, 4),
        (2, 6),
        (3, 3),
        (3, 8),
    ] {
        for max_bytes in [300usize] {
            let limits = NodeLimits {
                fanout: 40,
                max_bytes,
                min_items,
                target_shift: shift,
            };
            for pattern in 0..3u32 {
                let sizes: BTreeMap<u32, Option<u8>> = (0..60u32)
                    .map(|k| {
                        let size = (k * 37 + pattern * 11) % 90;
                        (k * 2, Some(u8::try_from(size).expect("below 90")))
                    })
                    .collect();
                // The tree is built once for each set of sizes and copied for each edit.
                let mut tree: Fixture<Fat> = Fixture::new(limits, split(), std::iter::empty());
                tree.apply(&sizes, "the tree");
                for key in 0..60u32 {
                    for change in [None, Some(0u8)] {
                        let mut fixture = tree.clone();
                        let what = format!(
                            "rate {shift} minimum {min_items} bytes {max_bytes} pattern {pattern} key {key} {change:?}"
                        );
                        fixture.apply(&BTreeMap::from([(key * 2, change)]), &what);
                    }
                }
            }
        }
    }
}

/// An entry of a key whose length depends on the key (4 to 43 bytes), so the children of the
/// inner levels, which carry the first key of the node below, have sizes that change when an edit
/// changes which entry starts a node.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Long(Fat);

impl TreeEntry for Long {
    const KIND: crate::blob::MetaKind = Fat::KIND;

    fn key(&self) -> std::borrow::Cow<'_, [u8]> {
        self.0.key()
    }

    fn write(
        &self,
        encoder: &mut crypthix_types::cbor::Encoder,
    ) -> Result<(), crypthix_types::format_error::FormatError> {
        self.0.write(encoder)
    }

    fn read(
        item: crypthix_types::cbor::Decoder<'_>,
    ) -> Result<Self, crypthix_types::format_error::FormatError> {
        Fat::read(item).map(Self)
    }
}

impl Entry for Long {
    fn make(key: u32, variant: u8) -> Self {
        let key_len = 4 + usize::try_from(key.wrapping_mul(2_654_435_761) >> 27).expect("below 32");
        Self(Fat::new(key, key_len, 10 + usize::from(variant % 20)))
    }
}

/// The inner levels cut by size too: a child's size depends on its first key, so removing or
/// inserting the entry that starts a node changes the size of the first item after a forced cut
/// of the level above, which follows a candidate the minimum suppressed. As at the leaves, an
/// edit must start before the node that ends there (`ends_naturally`) and equal a build.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn an_edit_that_changes_the_first_key_of_a_node_is_edited_like_a_build_in_the_inner_levels() {
    // Rates, minimums and node sizes found by a sweep of the sizes: the first three catch a
    // missing check of the gap before the last candidate, the last two (rate 1/16, minimum 16,
    // where the one candidate of a short node is its last item) a short node taken for one that
    // ends naturally.
    for (shift, min_items, max_bytes) in [
        (0u32, 2usize, 420usize),
        (1, 4, 420),
        (2, 6, 420),
        (1, 8, 560),
        (4, 16, 590),
        (4, 16, 610),
    ] {
        let limits = NodeLimits {
            fanout: 40,
            max_bytes,
            min_items,
            target_shift: shift,
        };
        let tree: Fixture<Long> = Fixture::new(limits, split(), (0..110).map(|k| k * 3));
        assert!(tree.root.level >= 2, "the tree has inner levels to cut");
        for key in 0..110u32 {
            let mut removed = tree.clone();
            let what = format!("rate {shift} minimum {min_items} removed {key}");
            removed.apply(&BTreeMap::from([(key * 3, None)]), &what);
            let mut inserted = tree.clone();
            let what = format!("rate {shift} minimum {min_items} inserted {key}");
            inserted.apply(&BTreeMap::from([(key * 3 + 1, Some(1))]), &what);
        }
    }
}

mod feeds {
    //! Edits over a stream of changes, not a map: the same trees, the errors of the stream, and a
    //! stream read again by the rebuild an edit falls back to.

    use std::cell::Cell;

    use super::*;
    use crate::error::ReadError;
    use crate::tree::change_feed::{ChangeFeed, Stream};

    /// An exact feed over a list; the stream fails at item `fail_at` if given, and counts how
    /// many times it was started.
    struct ListFeed {
        items: Vec<(Vec<u8>, Option<Item>)>,
        fail_at: Option<usize>,
        streams: Cell<usize>,
    }

    impl ListFeed {
        fn new(items: Vec<(Vec<u8>, Option<Item>)>) -> Self {
            Self {
                items,
                fail_at: None,
                streams: Cell::new(0),
            }
        }
    }

    impl ChangeFeed<Item> for ListFeed {
        fn stream(&self) -> Stream<'_, Item> {
            self.streams.set(self.streams.get() + 1);
            Box::new(self.items.iter().enumerate().map(|(at, (key, change))| {
                if self.fail_at == Some(at) {
                    Err(ReadError::NotFound)
                } else {
                    Ok((key.clone(), *change))
                }
            }))
        }

        fn change_at(&self, key: &[u8]) -> Result<Option<Option<Item>>, ReadError> {
            Ok(self.items.iter().find(|(k, _)| k == key).map(|(_, c)| *c))
        }

        fn put_below(&self, prefix: &[u8]) -> Result<bool, ReadError> {
            Ok(self
                .items
                .iter()
                .any(|(key, change)| key.starts_with(prefix) && change.is_some()))
        }

        fn exact(&self) -> bool {
            true
        }
    }

    /// The changes of `batch` that change `model`, as a feed would give them.
    fn real(model: &BTreeMap<u32, Item>, batch: &BTreeMap<u32, Option<u8>>) -> ListFeed {
        let mut items = Vec::new();
        for (key, change) in batch {
            let entry = change.map(|variant| Item {
                key: *key,
                value: variant,
            });
            if model.get(key).copied() != entry {
                items.push((key.to_be_bytes().to_vec(), entry));
            }
        }
        ListFeed::new(items)
    }

    fn edit_by_feed(
        fixture: &Fixture<Item>,
        feed: &ListFeed,
        active: u32,
    ) -> Result<EditOutcome<BlobRef>, crate::tree::RebuildError> {
        let keys = ring();
        let mut reader = TreeReader::with_limits(
            fixture.root.clone(),
            &keys,
            fixture.store.source(),
            fixture.limits,
        )
        .expect("opens");
        super::super::edit_tree_feed(
            &mut reader,
            feed,
            placer(&fixture.store),
            fixture.split,
            fixture.limits,
            crate::table::test_support::epoch(active),
            None,
        )
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn an_exact_feed_edits_exactly_as_the_map_does() {
        for seed in 0..8 {
            let mut fixture: Fixture<Item> = Fixture::new(SMALL, split(), (0..60).map(|k| k * 2));
            let mut rng = Lcg(seed);
            for batch in 0..20 {
                let mut changes: BTreeMap<u32, Option<u8>> = BTreeMap::new();
                for _ in 0..=rng.next(6) {
                    let key = rng.next(200);
                    let change = match rng.next(3) {
                        0 => None,
                        _ => Some(u8::try_from(rng.next(250)).expect("small")),
                    };
                    changes.insert(key, change);
                }
                let feed = real(&fixture.model, &changes);
                let before = fixture.model.clone();
                for (key, change) in &changes {
                    match change {
                        Some(variant) => fixture.model.insert(
                            *key,
                            Item {
                                key: *key,
                                value: *variant,
                            },
                        ),
                        None => fixture.model.remove(key),
                    };
                }
                let what = format!("seed {seed} batch {batch}");
                let outcome = edit_by_feed(&fixture, &feed, 2).expect("edits");
                assert_eq!(
                    matches!(outcome, EditOutcome::Unchanged),
                    before == fixture.model,
                    "{what}"
                );
                if let EditOutcome::Changed(root) = outcome {
                    fixture.root = root;
                }
                fixture.check(&what);
            }
        }
    }

    #[test]
    fn a_feed_without_changes_leaves_the_tree_unchanged_and_writes_nothing() {
        let fixture: Fixture<Item> = Fixture::new(SMALL, split(), (0..60).map(|k| k * 2));
        let before = fixture.store.len();
        let outcome = edit_by_feed(&fixture, &ListFeed::new(Vec::new()), 2).expect("edits");
        assert!(matches!(outcome, EditOutcome::Unchanged));
        assert_eq!(fixture.store.len(), before);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_error_of_the_stream_is_the_edits_error() {
        let fixture: Fixture<Item> = Fixture::new(SMALL, split(), (0..60).map(|k| k * 2));
        for fail_at in 0..3 {
            let mut feed = ListFeed::new(
                [1u32, 41, 99]
                    .iter()
                    .map(|k| (k.to_be_bytes().to_vec(), Some(item(*k))))
                    .collect(),
            );
            feed.fail_at = Some(fail_at);
            let result = edit_by_feed(&fixture, &feed, 2);
            assert!(
                matches!(
                    result,
                    Err(crate::tree::RebuildError::Read(ReadError::NotFound))
                ),
                "fail at {fail_at}: {result:?}"
            );
        }
    }

    #[test]
    fn an_entry_listed_under_another_key_is_schema() {
        let fixture: Fixture<Item> = Fixture::new(SMALL, split(), (0..60).map(|k| k * 2));
        let feed = ListFeed::new(vec![(1u32.to_be_bytes().to_vec(), Some(item(3)))]);
        let result = edit_by_feed(&fixture, &feed, 2);
        assert!(
            matches!(
                result,
                Err(crate::tree::RebuildError::Write(WriteError::Format(
                    crypthix_types::format_error::FormatError::Schema
                )))
            ),
            "{result:?}"
        );
    }

    /// A feed that says it is exact but holds a change that changes nothing (an entry equal to
    /// the one the tree has, a removal of a key it lacks) still gives the old tree, and not an
    /// error: the edit ends where no node of the level changed.
    #[test]
    fn a_change_that_changes_nothing_in_an_exact_feed_leaves_the_tree_unchanged() {
        let fixture: Fixture<Item> = Fixture::new(SMALL, split(), (0..60).map(|k| k * 2));
        let before = fixture.store.len();
        let feed = ListFeed::new(vec![
            (1u32.to_be_bytes().to_vec(), None),
            (10u32.to_be_bytes().to_vec(), Some(fixture.model[&10])),
            (200u32.to_be_bytes().to_vec(), None),
        ]);
        let outcome = edit_by_feed(&fixture, &feed, 2).expect("edits");
        assert!(matches!(outcome, EditOutcome::Unchanged));
        assert_eq!(fixture.store.len(), before, "nothing written");
    }

    /// The error of a stream is the error of the rebuild an edit falls back to, too.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_error_of_the_stream_is_the_rebuilds_error_too() {
        let fixture: Fixture<Item> =
            Fixture::new(NodeLimits::FORMAT_0, split(), (0..3000).map(|k| k * 2));
        let keys = ring();
        let mut feed = ListFeed::new(vec![(7u32.to_be_bytes().to_vec(), Some(item(7)))]);
        feed.fail_at = Some(0);
        let mut reader = TreeReader::with_limits(
            fixture.root.clone(),
            &keys,
            fixture.store.source(),
            NodeLimits::FORMAT_0,
        )
        .expect("opens");
        // Epoch 3 is active and the tree is of epoch 2: the tree is rebuilt, not edited.
        let result = super::super::edit_feed(
            &mut reader,
            &feed,
            placer(&fixture.store),
            split(),
            NodeLimits::FORMAT_0,
            crate::table::test_support::epoch(3),
            None,
        );
        assert!(
            matches!(
                result,
                Err(crate::tree::RebuildError::Read(ReadError::NotFound))
            ),
            "{result:?}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_rebuild_after_an_edit_gives_up_reads_the_same_stream_again() {
        // A tree whose root and inner nodes name epoch 3 and whose leaves still name epoch 2
        // (a re-seal part way, FS-90): the edit stores nodes and gives up at a leaf, and the
        // rebuild that follows reads the stream from its start.
        let mut both = ring();
        both.insert(
            crate::table::EpochKeys::derive(
                &crate::table::epoch_keys_tests::kek(5),
                crate::table::epoch_keys_tests::vault(),
                crate::table::test_support::epoch(3),
            )
            .expect("derives"),
        )
        .expect("inserts");
        let key3 = crate::blob::MetaKey::derive(
            &crate::table::epoch_keys_tests::kek(5),
            crate::blob::MetaContext::new(
                crate::table::epoch_keys_tests::vault(),
                crate::blob::MetaKind::KeyTable,
                crate::table::test_support::epoch(3),
            ),
        )
        .expect("derives");
        let store = Store::default();
        let model: BTreeMap<u32, Item> = (0..400).map(|k| (k * 2, item(k * 2))).collect();
        let mut writer = TreeWriter::with_limits(
            |level: u8, cbor: &[u8]| -> Result<BlobRef, WriteError> {
                if level == 0 {
                    Ok(store.put(seal_meta_blob(&node_key(), cbor)?))
                } else {
                    Ok(store.put_in(seal_meta_blob(&key3, cbor)?, 3))
                }
            },
            split(),
            SMALL,
        );
        for entry in model.values() {
            writer.push(*entry).expect("pushes");
        }
        let root = writer.finish().expect("finishes");
        let feed = ListFeed::new(vec![(7u32.to_be_bytes().to_vec(), Some(item(7)))]);
        let mut reader =
            TreeReader::<Item, BlobRef, _>::with_limits(root, &both, store.source(), SMALL)
                .expect("opens");
        let edited = super::super::edit_feed(
            &mut reader,
            &feed,
            placer(&store),
            split(),
            SMALL,
            crate::table::test_support::epoch(3),
            None,
        )
        .expect("rebuilds");
        assert_eq!(
            feed.streams.get(),
            2,
            "the edit read it, and so did the rebuild"
        );
        let mut model = model;
        model.insert(7, item(7));
        let fresh_store = Store::default();
        let fresh = build(&fresh_store, SMALL, split(), &model);
        assert_eq!(
            shape::<Item>(&store, &edited, SMALL),
            shape::<Item>(&fresh_store, &fresh, SMALL)
        );
    }
}

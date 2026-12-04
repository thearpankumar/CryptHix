//! The walk over the new nodes of an edited tree: what it reads, and every way a link to a kept
//! node can be wrong.

use std::collections::{BTreeMap, HashSet};

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch};

use crate::blob::{SplitKey, seal_meta_blob};
use crate::error::{ReadError, WriteError};
use crate::table::BlobRef;
use crate::tree::edit::{BaseNodes, edit_with};
use crate::tree::test_support::{
    ChildSpec, Item, Store, inner_cbor, item, key_bytes, node_key, ring, split,
};
use crate::tree::{NodeLimits, TreeReader, TreeRoot, TreeWriter};

const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

fn epoch(n: u32) -> Epoch {
    crate::table::test_support::epoch(n)
}

fn placer(store: &Store) -> impl FnMut(u8, &[u8]) -> Result<BlobRef, WriteError> + '_ {
    |_level, cbor| Ok(store.put(seal_meta_blob(&node_key(), cbor)?))
}

fn build(
    store: &Store,
    keys: impl IntoIterator<Item = u32>,
    split: &SplitKey,
) -> TreeRoot<BlobRef> {
    let mut writer = TreeWriter::with_limits(placer(store), split, SMALL);
    for key in keys {
        writer.push(item(key)).expect("pushes");
    }
    writer.finish().expect("finishes")
}

fn reader<'k>(
    root: &TreeRoot<BlobRef>,
    keys: &'k crate::table::EpochKeyring,
    store: &'k Store,
) -> TreeReader<'k, Item, BlobRef, impl FnMut(&BlobRef) -> Result<Vec<u8>, ReadError> + 'k> {
    TreeReader::with_limits(root.clone(), keys, store.source(), SMALL).expect("opens")
}

/// A base tree and the edit of it by `changes`: the stores, the roots and the new nodes.
struct Edited {
    store: Store,
    base: TreeRoot<BlobRef>,
    new_root: TreeRoot<BlobRef>,
    new: HashSet<BlobId>,
}

fn edited(count: u32, changes: &[(u32, Option<u8>)]) -> Edited {
    let store = Store::default();
    let base = build(&store, (0..count).map(|k| k * 2), split());
    let before = store.ids();
    let keys = ring();
    let by_key: BTreeMap<Vec<u8>, Option<Item>> = changes
        .iter()
        .map(|(key, value)| {
            (
                key_bytes(*key),
                value.map(|value| Item { key: *key, value }),
            )
        })
        .collect();
    let new_root = {
        let mut old = reader(&base, &keys, &store);
        edit_with(&mut old, by_key, placer(&store), split(), SMALL, epoch(2)).expect("edits")
    };
    let new = store.ids().difference(&before).copied().collect();
    Edited {
        store,
        base,
        new_root,
        new,
    }
}

fn walk(
    e: &Edited,
    root: &TreeRoot<BlobRef>,
    new: &HashSet<BlobId>,
    base: &TreeRoot<BlobRef>,
    active: Epoch,
) -> Result<HashSet<BlobId>, ReadError> {
    let keys = ring();
    let mut base_reader = reader(base, &keys, &e.store);
    let mut finder = BaseNodes::new(&mut base_reader);
    let mut new_reader = reader(root, &keys, &e.store);
    new_reader.walk_new(
        new,
        active,
        root == base,
        &mut |level, child| finder.says(level, child),
        &mut |_| Ok(()),
    )
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_walk_reads_exactly_the_new_nodes_and_not_the_kept_ones() {
    let e = edited(300, &[(101, Some(7))]);
    assert!(!e.new.is_empty());
    let fetches = e.store.fetches.get();
    let reached = walk(&e, &e.new_root, &e.new, &e.base, epoch(2)).expect("walks");
    assert_eq!(reached, e.new, "every new node is reached, and no other");
    let used = e.store.fetches.get() - fetches;
    let total = e.store.len();
    assert!(used < total / 2, "{used} fetches for {total} stored nodes");
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_new_node_that_the_walk_does_not_reach_is_left_out_of_what_it_reaches() {
    let e = edited(300, &[(101, Some(7))]);
    // A node written that no path from the new root leads to.
    let stray = e.store.put(
        seal_meta_blob(&node_key(), &crate::tree::test_support::leaf_cbor(&[999])).expect("seals"),
    );
    let mut new = e.new.clone();
    new.insert(stray.blob_id);
    let reached = walk(&e, &e.new_root, &new, &e.base, epoch(2)).expect("walks");
    assert!(!reached.contains(&stray.blob_id));
    assert_eq!(
        reached, e.new,
        "the caller sees that reached differs from written"
    );
    assert_ne!(reached, new);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_node_that_is_neither_new_nor_in_the_base_tree_is_refused() {
    let e = edited(300, &[(101, Some(7))]);
    // The same edit checked against a base of other content: its kept nodes are not that tree's.
    let other_store = Store::default();
    let other = build(&other_store, (0..300).map(|k| k * 2 + 1), split());
    let keys = ring();
    let mut base_reader = reader(&other, &keys, &other_store);
    let mut finder = BaseNodes::new(&mut base_reader);
    let mut new_reader = reader(&e.new_root, &keys, &e.store);
    let walked = new_reader.walk_new(
        &e.new,
        epoch(2),
        false,
        &mut |level, child| finder.says(level, child),
        &mut |_| Ok(()),
    );
    assert!(matches!(
        walked,
        Err(ReadError::Format(FormatError::Binding))
    ));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_kept_node_that_names_another_epoch_than_the_active_one_is_refused() {
    let e = edited(300, &[(101, Some(7))]);
    let walked = walk(&e, &e.new_root, &e.new, &e.base, epoch(3));
    assert!(matches!(
        walked,
        Err(ReadError::Format(FormatError::Binding))
    ));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_root_that_is_not_new_must_be_the_base_root() {
    let e = edited(300, &[(101, Some(7))]);
    let none = HashSet::new();
    // Not new and not the base root.
    assert!(matches!(
        walk(&e, &e.new_root, &none, &e.base, epoch(2)),
        Err(ReadError::Format(FormatError::Binding))
    ));
    // The base root as it was.
    assert_eq!(
        walk(&e, &e.base, &none, &e.base, epoch(2)).expect("walks"),
        HashSet::new()
    );
}

/// A new root over `children` at level 1, with the leaf under every field as given.
fn hand_made(e: &Edited, children: &[ChildSpec]) -> (TreeRoot<BlobRef>, HashSet<BlobId>) {
    let reference = e
        .store
        .put(seal_meta_blob(&node_key(), &inner_cbor(1, children)).expect("seals"));
    let total = children.iter().map(|c| c.2).sum();
    (
        TreeRoot::new(reference, 1, total),
        HashSet::from([reference.blob_id]),
    )
}

/// The leaves of a base tree of level 1: `(first key, reference, count)`.
fn base_leaves(store: &Store, root: &TreeRoot<BlobRef>) -> Vec<ChildSpec> {
    let keys = ring();
    let mut r = reader(root, &keys, store);
    let node = r
        .load(&root.reference, root.level, None, None, root.count)
        .expect("loads");
    match node.body {
        crate::tree::node::Body::Inner(children) => children
            .into_iter()
            .map(|c| (c.first_key, c.reference, c.count))
            .collect(),
        crate::tree::node::Body::Leaf(_) => panic!("a level 1 root"),
    }
}

fn level_one() -> (Edited, Vec<ChildSpec>) {
    // 20 keys with a small fan-out give a root of level 1 or more; find a base of level 1.
    for count in 8..60 {
        let e = edited(count, &[]);
        if e.base.level == 1 {
            let leaves = base_leaves(&e.store, &e.base);
            if leaves.len() >= 3 {
                return (e, leaves);
            }
        }
    }
    panic!("a tree of level 1");
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn every_field_of_a_link_to_a_kept_node_is_checked_against_the_base_tree() {
    let (e, leaves) = level_one();
    let honest = hand_made(&e, &leaves);
    assert!(
        walk(&e, &honest.0, &honest.1, &e.base, epoch(2)).is_ok(),
        "the base's own children are kept links"
    );
    // The reference of another leaf in its place.
    let mut swapped = leaves.clone();
    swapped[1].1 = leaves[2].1;
    let (root, new) = hand_made(&e, &swapped);
    assert!(
        walk(&e, &root, &new, &e.base, epoch(2)).is_err(),
        "reference"
    );
    // A wrong count (the parent's own total is kept equal to the sum, so only the link is wrong).
    let mut counted = leaves.clone();
    counted[1].2 += 1;
    let (root, new) = hand_made(&e, &counted);
    assert!(walk(&e, &root, &new, &e.base, epoch(2)).is_err(), "count");
    // A wrong first key (still in order).
    let mut keyed = leaves.clone();
    keyed[1].0 = key_bytes(u32::from_be_bytes(keyed[1].0[..4].try_into().expect("4")) + 1);
    let (root, new) = hand_made(&e, &keyed);
    assert!(
        walk(&e, &root, &new, &e.base, epoch(2)).is_err(),
        "first key"
    );
    // A leaf listed twice, and the order of two swapped.
    let mut twice = leaves.clone();
    twice[1] = twice[0].clone();
    let (root, new) = hand_made(&e, &twice);
    assert!(walk(&e, &root, &new, &e.base, epoch(2)).is_err(), "twice");
    let mut order = leaves.clone();
    order.swap(0, 1);
    let (root, new) = hand_made(&e, &order);
    assert!(walk(&e, &root, &new, &e.base, epoch(2)).is_err(), "order");
    // Every link is a leaf at level 0: a node listed one level too high is refused.
    let (root, new) = {
        let reference = e
            .store
            .put(seal_meta_blob(&node_key(), &inner_cbor(2, &leaves)).expect("seals"));
        let total = leaves.iter().map(|c| c.2).sum();
        (
            TreeRoot::new(reference, 2, total),
            HashSet::from([reference.blob_id]),
        )
    };
    assert!(walk(&e, &root, &new, &e.base, epoch(2)).is_err(), "level");
}

#[test]
fn a_new_key_inside_the_range_of_a_kept_node_is_found_by_reading_it() {
    let (e, leaves) = level_one();
    // A new leaf whose key lies inside the first kept leaf's range, listed after it.
    let first_key = u32::from_be_bytes(leaves[0].0[..4].try_into().expect("4"));
    let inside = first_key + 1;
    let intruder = e.store.put(
        seal_meta_blob(
            &node_key(),
            &crate::tree::test_support::leaf_cbor(&[inside]),
        )
        .expect("seals"),
    );
    let children: Vec<ChildSpec> = vec![leaves[0].clone(), (key_bytes(inside), intruder, 1)];
    let (root, mut new) = hand_made(&e, &children);
    new.insert(intruder.blob_id);
    let walked = walk(&e, &root, &new, &e.base, epoch(2));
    assert!(
        walked.is_err(),
        "the kept leaf holds keys at and above the next first key"
    );
}

#[test]
fn a_new_node_listed_twice_is_refused_by_the_key_order_of_its_parent() {
    let (e, _) = level_one();
    let leaf = e.store.put(
        seal_meta_blob(&node_key(), &crate::tree::test_support::leaf_cbor(&[999])).expect("seals"),
    );
    let (root, mut new) = hand_made(&e, &[(key_bytes(999), leaf, 1), (key_bytes(999), leaf, 1)]);
    new.insert(leaf.blob_id);
    assert!(matches!(
        walk(&e, &root, &new, &e.base, epoch(2)),
        Err(ReadError::Format(FormatError::Merkle))
    ));
}

#[test]
fn the_base_tree_says_yes_only_to_a_child_it_holds_exactly() {
    let (e, leaves) = level_one();
    let keys = ring();
    let mut base_reader = reader(&e.base, &keys, &e.store);
    let mut finder = BaseNodes::new(&mut base_reader);
    let child = |at: usize| crate::tree::Child {
        first_key: leaves[at].0.clone(),
        reference: leaves[at].1,
        count: leaves[at].2,
    };
    // The node after it is the next child's first key, or none for the last.
    assert_eq!(
        finder.says(0, &child(0)).expect("asks"),
        Some(Some(leaves[1].0.clone()))
    );
    assert_eq!(
        finder.says(0, &child(leaves.len() - 1)).expect("asks"),
        Some(None)
    );
    // Each field wrong in turn.
    let mut other_count = child(1);
    other_count.count += 1;
    assert_eq!(finder.says(0, &other_count).expect("asks"), None);
    let mut other_ref = child(1);
    other_ref.reference = leaves[2].1;
    assert_eq!(finder.says(0, &other_ref).expect("asks"), None);
    let mut other_key = child(1);
    other_key.first_key = leaves[2].0.clone();
    assert_eq!(finder.says(0, &other_key).expect("asks"), None);
    // The right child at the wrong level, and a level above the base's root.
    assert_eq!(finder.says(1, &child(1)).expect("asks"), None);
    assert_eq!(finder.says(5, &child(1)).expect("asks"), None);
}

/// The edit of a tree of 300 entries that removes every entry from `keep` on: the tree is the
/// kept lower nodes of the base, and its root is one of them.
fn shrunk(keep: u32) -> Edited {
    let changes: Vec<(u32, Option<u8>)> = (keep..300).map(|k| (k * 2, None)).collect();
    edited(300, &changes)
}

/// Shrunk trees whose root is a node of the base tree (an old node that came out as it was),
/// by the number of entries kept: a leaf, an inner node, a chain of levels that went at once.
fn kept_roots() -> Vec<(u32, Edited)> {
    let found: Vec<(u32, Edited)> = (1..300u32)
        .map(|keep| (keep, shrunk(keep)))
        .filter(|(_, e)| {
            e.new_root.level < e.base.level && !e.new.contains(&e.new_root.reference.blob_id)
        })
        .collect();
    assert!(
        found.iter().any(|(_, e)| e.new_root.level == 0),
        "a kept leaf"
    );
    assert!(
        found.iter().any(|(_, e)| e.new_root.level >= 1),
        "a kept inner node"
    );
    assert!(
        found
            .iter()
            .any(|(_, e)| e.base.level - e.new_root.level >= 2),
        "several levels gone at once"
    );
    found
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_kept_lower_node_of_the_base_tree_is_accepted_as_the_new_root() {
    for (keep, e) in kept_roots() {
        let reached = walk(&e, &e.new_root, &e.new, &e.base, epoch(2));
        assert_eq!(reached, Ok(e.new.clone()), "keep {keep}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_kept_root_is_refused_for_each_field_that_is_wrong() {
    let (_, e) = kept_roots()
        .into_iter()
        .find(|(_, e)| e.new_root.level >= 1)
        .expect("a kept inner node");
    let root = e.new_root.clone();
    let refused = |wrong: &TreeRoot<BlobRef>, active: Epoch| {
        walk(&e, wrong, &e.new, &e.base, active).is_err()
    };
    assert!(!refused(&root, epoch(2)));
    // Epoch.
    assert!(refused(&root, epoch(3)), "epoch");
    // Count and level, each alone.
    assert!(
        refused(
            &TreeRoot::new(root.reference, root.level, root.count + 1),
            epoch(2)
        ),
        "count"
    );
    assert!(
        refused(
            &TreeRoot::new(root.reference, root.level + 1, root.count),
            epoch(2)
        ),
        "level"
    );
    assert!(
        refused(
            &TreeRoot::new(root.reference, root.level - 1, root.count),
            epoch(2)
        ),
        "level below"
    );
    // The first key is read from the loaded node (a root cannot name another), so a wrong first
    // key can only be that of a node the base tree does not hold: the case below.
    // A reference that is not in the base tree at all: a node of another tree.
    let other_store = Store::default();
    let other = build(&other_store, (0..300).map(|k| k * 2 + 1), split());
    let foreign = TreeRoot::new(other.reference, other.level, other.count);
    let keys = ring();
    let mut new_reader = reader(&foreign, &keys, &other_store);
    let mut base_reader = reader(&e.base, &keys, &e.store);
    let mut finder = BaseNodes::new(&mut base_reader);
    let walked = new_reader.walk_new(
        &HashSet::new(),
        epoch(2),
        false,
        &mut |level, child| finder.says(level, child),
        &mut |_| Ok(()),
    );
    assert!(
        matches!(walked, Err(ReadError::Format(FormatError::Binding))),
        "reference"
    );
    // The base root itself is accepted only as "unchanged".
    assert!(walk(&e, &e.base, &HashSet::new(), &e.base, epoch(2)).is_ok());
}

/// The first key of the last leaf under `node` and the last key it holds, down the right edge.
fn right_edge(e: &Edited, reference: &BlobRef, level: u8, count: u64) -> (u32, u32) {
    let keys = ring();
    let mut r = reader(&e.base, &keys, &e.store);
    let (mut reference, mut level, mut count) = (*reference, level, count);
    let mut first: Option<Vec<u8>> = None;
    loop {
        let node = r
            .load(&reference, level, first.as_deref(), None, count)
            .expect("loads");
        match node.body {
            crate::tree::node::Body::Leaf(entries) => {
                let first_key = entries.first().expect("a leaf").key;
                let last_key = entries.last().expect("a leaf").key;
                return (first_key, last_key);
            }
            crate::tree::node::Body::Inner(children) => {
                let last = children.last().expect("a child").clone();
                (reference, level, count, first) =
                    (last.reference, level - 1, last.count, Some(last.first_key));
            }
        }
    }
}

/// A chain of nodes from `level` down to a leaf, each with one child, holding one key.
fn chain(e: &Edited, level: u8, key: u32) -> (BlobRef, Vec<u8>, Vec<BlobId>) {
    let mut ids = Vec::new();
    let mut reference = e.store.put(
        seal_meta_blob(&node_key(), &crate::tree::test_support::leaf_cbor(&[key])).expect("seals"),
    );
    ids.push(reference.blob_id);
    for at in 1..=level {
        reference = e.store.put(
            seal_meta_blob(
                &node_key(),
                &inner_cbor(u64::from(at), &[(key_bytes(key), reference, 1)]),
            )
            .expect("seals"),
        );
        ids.push(reference.blob_id);
    }
    (reference, key_bytes(key), ids)
}

/// A kept inner node of the base followed by a new node that starts inside its last leaf: the
/// last leaf starts below the new bound and ends at or above it, found only down the right edge.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_kept_inner_node_whose_last_leaf_reaches_the_new_bound_is_refused_at_every_depth() {
    let e = edited(300, &[]);
    let keys = ring();
    // The kept node is the first of its level in the base tree (an upper bound the base gives
    // it) and the last (the base gives none: the new bound is the only one), at two depths each.
    let mut found = [0, 0];
    for (variant, depth) in (0..2).flat_map(|v| (1..e.base.level).map(move |d| (v, d))) {
        let last_child = variant == 1;
        // The children of the base root's level, at `depth` below the root's children.
        let mut r = reader(&e.base, &keys, &e.store);
        let root = r
            .load(&e.base.reference, e.base.level, None, None, e.base.count)
            .expect("loads");
        let crate::tree::node::Body::Inner(top) = root.body else {
            panic!("inner root")
        };
        // Pick a child at level `depth` (a child of the root has level root - 1; descend).
        let pick = |list: &[crate::tree::node::Child<BlobRef>]| {
            if last_child {
                list.last()
            } else {
                list.first()
            }
            .expect("a child")
            .clone()
        };
        let mut spec = pick(&top);
        let mut at = e.base.level - 1;
        while at > depth {
            let node = r
                .load(&spec.reference, at, Some(&spec.first_key), None, spec.count)
                .expect("loads");
            let crate::tree::node::Body::Inner(children) = node.body else {
                panic!("inner")
            };
            spec = pick(&children);
            at -= 1;
        }
        let (last_first, last_last) = right_edge(&e, &spec.reference, depth, spec.count);
        if last_last < last_first + 2 {
            continue;
        }
        found[variant] += 1;
        // The intruder starts between the last leaf's first key and its last key.
        let inside = last_first + 1;
        let (intruder, intruder_key, ids) = chain(&e, depth, inside);
        let reference = e.store.put(
            seal_meta_blob(
                &node_key(),
                &inner_cbor(
                    u64::from(depth) + 1,
                    &[
                        (spec.first_key.clone(), spec.reference, spec.count),
                        (intruder_key, intruder, 1),
                    ],
                ),
            )
            .expect("seals"),
        );
        let mut new: HashSet<BlobId> = ids.into_iter().collect();
        new.insert(reference.blob_id);
        // The hand-made tree's root is new, the kept node is the base's: only a read of the last
        // leaf can show that it reaches the new bound.
        let root = TreeRoot::new(reference, depth + 1, spec.count + 1);
        // The base finder must find the kept node: it is the base's own node.
        let walked = walk(&e, &root, &new, &e.base, epoch(2));
        assert_eq!(
            walked,
            Err(ReadError::Format(FormatError::Merkle)),
            "depth {depth}, last of its level in the base: {last_child}"
        );
    }
    assert!(
        found[0] >= 2 && found[1] >= 2,
        "two depths were tested for each, {found:?}"
    );
}

/// A new level-1 node over leaves that hold the given keys, and the IDs of everything it made.
fn parent_of_leaves(e: &Edited, leaves: &[&[u32]]) -> (ChildSpec, Vec<BlobId>) {
    let mut ids = Vec::new();
    let mut children: Vec<ChildSpec> = Vec::new();
    for keys in leaves {
        let leaf = e.store.put(
            seal_meta_blob(&node_key(), &crate::tree::test_support::leaf_cbor(keys))
                .expect("seals"),
        );
        ids.push(leaf.blob_id);
        children.push((key_bytes(keys[0]), leaf, keys.len() as u64));
    }
    let parent = e
        .store
        .put(seal_meta_blob(&node_key(), &inner_cbor(1, &children)).expect("seals"));
    ids.push(parent.blob_id);
    let total = children.iter().map(|c| c.2).sum();
    ((key_bytes(leaves[0][0]), parent, total), ids)
}

/// A root of level 2 over `parents`, and everything new.
fn root_over(
    e: &Edited,
    parents: &[ChildSpec],
    mut ids: Vec<BlobId>,
) -> (TreeRoot<BlobRef>, HashSet<BlobId>) {
    let reference = e
        .store
        .put(seal_meta_blob(&node_key(), &inner_cbor(2, parents)).expect("seals"));
    ids.push(reference.blob_id);
    let total = parents.iter().map(|c| c.2).sum();
    (
        TreeRoot::new(reference, 2, total),
        ids.into_iter().collect(),
    )
}

/// A node that two parents list, or a parent lists twice, is refused by the key order and the
/// ranges alone: this is why the walk keeps no set of the nodes it has been to.
#[test]
fn a_node_reached_twice_is_refused_by_the_ranges_whatever_the_parents() {
    let e = edited(8, &[]);
    // Honest: two parents over four leaves.
    let (a, mut ids) = parent_of_leaves(&e, &[&[10, 11], &[20, 21]]);
    let (b, more) = parent_of_leaves(&e, &[&[30, 31], &[40, 41]]);
    ids.extend(more);
    let (root, new) = root_over(&e, &[a.clone(), b.clone()], ids.clone());
    assert_eq!(
        walk(&e, &root, &new, &e.base, epoch(2)).map(|r| r.len()),
        Ok(new.len())
    );
    // The same parent listed twice.
    let (root, new) = root_over(&e, &[a.clone(), a.clone()], ids.clone());
    assert_eq!(
        walk(&e, &root, &new, &e.base, epoch(2)),
        Err(ReadError::Format(FormatError::Merkle))
    );
    // A leaf of the first parent listed again as the first child of the second: its first key
    // is below the second parent's own first key.
    let leaf = base_of(&e, &a, 0);
    let (b2, mut ids2) = parent_of_leaves(&e, &[&[30, 31]]);
    let reference = e.store.put(
        seal_meta_blob(
            &node_key(),
            &inner_cbor(
                1,
                &[
                    (leaf.0.clone(), leaf.1, leaf.2),
                    (key_bytes(30), base_of(&e, &b2, 0).1, 2),
                ],
            ),
        )
        .expect("seals"),
    );
    ids2.push(reference.blob_id);
    ids2.extend(ids.iter().copied());
    let twice = (key_bytes(30), reference, leaf.2 + 2);
    let (root, new) = root_over(&e, &[a, twice], ids2);
    assert!(walk(&e, &root, &new, &e.base, epoch(2)).is_err());
}

/// The child `at` of a new level-1 node.
fn base_of(e: &Edited, parent: &ChildSpec, at: usize) -> ChildSpec {
    let keys = ring();
    let mut r = reader(&e.base, &keys, &e.store);
    let node = r
        .load(&parent.1, 1, Some(&parent.0), None, parent.2)
        .expect("loads");
    match node.body {
        crate::tree::node::Body::Inner(children) => {
            let c = &children[at];
            (c.first_key.clone(), c.reference, c.count)
        }
        crate::tree::node::Body::Leaf(_) => panic!("inner"),
    }
}

/// A kept node listed twice (under one parent) is the same refusal, and an empty leaf is no
/// child at all (a child holds at least one entry).
#[test]
fn a_kept_node_listed_twice_and_an_empty_leaf_are_refused() {
    let (e, leaves) = level_one();
    let twice = vec![leaves[0].clone(), leaves[0].clone()];
    let (root, new) = hand_made(&e, &twice);
    assert!(walk(&e, &root, &new, &e.base, epoch(2)).is_err(), "twice");
    let empty = e.store.put(
        seal_meta_blob(&node_key(), &crate::tree::test_support::leaf_cbor(&[])).expect("seals"),
    );
    let (root, mut new) = hand_made(&e, &[(leaves[0].0.clone(), empty, 0), leaves[1].clone()]);
    new.insert(empty.blob_id);
    assert!(
        walk(&e, &root, &new, &e.base, epoch(2)).is_err(),
        "empty leaf"
    );
}

/// A node of the base tree with one child (the tail of a level can have one) is no root: a root has
/// two children or more, and the root of the tree it makes is the node below it.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_kept_root_with_one_child_is_refused() {
    use crate::tree::node::Body;
    let mut refused = 0;
    for count in 1u32..400 {
        let e = edited(count, &[]);
        let keys = ring();
        let mut r = reader(&e.base, &keys, &e.store);
        let (mut reference, mut level, mut first, mut total) = (
            e.base.reference,
            e.base.level,
            None::<Vec<u8>>,
            e.base.count,
        );
        loop {
            let node = r
                .load(&reference, level, first.as_deref(), None, total)
                .expect("loads");
            let Body::Inner(children) = node.body else {
                break;
            };
            if children.len() == 1 && first.is_some() {
                let claim = TreeRoot::new(reference, level, total);
                assert!(
                    matches!(
                        walk(&e, &claim, &HashSet::new(), &e.base, epoch(2)),
                        Err(ReadError::Format(FormatError::Merkle))
                    ),
                    "count {count}, level {level}"
                );
                refused += 1;
                break;
            }
            let last = children.last().expect("a child").clone();
            (reference, level, first, total) =
                (last.reference, level - 1, Some(last.first_key), last.count);
        }
    }
    assert!(refused > 0, "a tree with a node of one child was found");
}

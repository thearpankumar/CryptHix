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
    new_reader.walk_new(new, active, root == base, &mut |level, child| {
        finder.says(level, child)
    })
}

#[test]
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
fn a_node_that_is_neither_new_nor_in_the_base_tree_is_refused() {
    let e = edited(300, &[(101, Some(7))]);
    // The same edit checked against a base of other content: its kept nodes are not that tree's.
    let other_store = Store::default();
    let other = build(&other_store, (0..300).map(|k| k * 2 + 1), split());
    let keys = ring();
    let mut base_reader = reader(&other, &keys, &other_store);
    let mut finder = BaseNodes::new(&mut base_reader);
    let mut new_reader = reader(&e.new_root, &keys, &e.store);
    let walked = new_reader.walk_new(&e.new, epoch(2), false, &mut |level, child| {
        finder.says(level, child)
    });
    assert!(matches!(
        walked,
        Err(ReadError::Format(FormatError::Binding))
    ));
}

#[test]
fn a_kept_node_that_names_another_epoch_than_the_active_one_is_refused() {
    let e = edited(300, &[(101, Some(7))]);
    let walked = walk(&e, &e.new_root, &e.new, &e.base, epoch(3));
    assert!(matches!(
        walked,
        Err(ReadError::Format(FormatError::Binding))
    ));
}

#[test]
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

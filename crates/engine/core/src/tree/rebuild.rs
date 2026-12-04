//! Building a changed tree from an old one.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crypthix_types::format_error::FormatError;

use crate::blob::SplitKey;
use crate::error::{ReadError, WriteError};
use crate::tree::change_feed::{ChangeFeed, Checked, MapFeed};
use crate::tree::{
    NodeLimits, NodePlacer, NodeSource, TreeEntry, TreeReader, TreeRef, TreeRoot, TreeWriter,
};

/// Why a tree could not be rebuilt.
#[non_exhaustive]
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RebuildError {
    /// The old tree did not read.
    Read(ReadError),
    /// The new tree could not be written.
    Write(WriteError),
    /// A node the edit would keep names another epoch than the active one: the tree was cut
    /// under another key and is rebuilt, never edited (FS-95 item 6, FS-90).
    OtherEpoch,
}

impl fmt::Display for RebuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RebuildError::Read(_) => "the old tree did not read",
            RebuildError::Write(_) => "the new tree could not be written",
            RebuildError::OtherEpoch => "a node to keep names another epoch than the active one",
        })
    }
}

impl Error for RebuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            RebuildError::Read(error) => Some(error),
            RebuildError::Write(error) => Some(error),
            RebuildError::OtherEpoch => None,
        }
    }
}

impl From<ReadError> for RebuildError {
    fn from(error: ReadError) -> Self {
        RebuildError::Read(error)
    }
}

impl From<WriteError> for RebuildError {
    fn from(error: WriteError) -> Self {
        RebuildError::Write(error)
    }
}

/// Builds the tree of `old` with `changes` applied: `Some(entry)` adds or replaces the entry
/// under that key, `None` removes it (a key that is not there is ignored). The nodes are cut
/// under `split`, the key of the epoch that writes them, whatever key cut the old ones.
///
/// The old tree is read in order, merged with the changes, and written again through a
/// [`TreeWriter`], so the result is exactly the tree of the new content: the same entries under
/// the same key give the same nodes, whatever the history (section 10.5). Memory is that of one pass of the
/// reader and the writer, never the whole tree. The old tree is checked as it is read (FS-72),
/// so a damaged old tree stops the rebuild with the reader's error. The cost is one pass over
/// the whole tree, and every node of the new tree is sealed and stored again. Reusing the
/// unchanged nodes is part 7d: the split rule (FS-95) already makes a change local, so the
/// unchanged nodes are the same nodes, but this function still reads the old tree whole and
/// writes the new one whole.
///
/// # Errors
///
/// [`RebuildError::Read`] for the first error of the old tree, [`RebuildError::Write`] for an
/// error of the writer or `place`, or `Schema` if an added entry's key is not the one it is
/// listed under.
pub fn rebuild<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    place: P,
    split: &SplitKey,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    rebuild_with_limits(old, changes, place, split, NodeLimits::for_writing())
}

/// [`rebuild`] with a narrower fan-out, to test deep trees without millions of entries.
#[cfg(test)]
pub(crate) fn rebuild_with_fanout<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    place: P,
    split: &SplitKey,
    fanout: usize,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    rebuild_with_limits(old, changes, place, split, NodeLimits::with_fanout(fanout))
}

/// [`rebuild`] with both bounds of a node given, to test size splits with small nodes.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the changes are given by value, as every caller owns them; the feed reads them by reference"
)]
pub(crate) fn rebuild_with_limits<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    place: P,
    split: &SplitKey,
    limits: NodeLimits,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    if changes.iter().any(|(key, change)| {
        change
            .as_ref()
            .is_some_and(|entry| entry.key().as_ref() != key.as_slice())
    }) {
        return Err(WriteError::Format(FormatError::Schema).into());
    }
    rebuild_feed(old, &MapFeed(&changes), place, split, limits)
}

/// [`rebuild_with_limits`] over a feed of changes read as a stream: the old tree and the stream
/// are merged in key order and nothing but the node being written is held.
pub(crate) fn rebuild_feed<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    feed: &dyn ChangeFeed<E>,
    place: P,
    split: &SplitKey,
    limits: NodeLimits,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry + Clone,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    let failure: Cell<Option<RebuildError>> = Cell::new(None);
    let mut writer = TreeWriter::with_limits(place, split, limits);
    let mut changes = Checked::new(feed.stream(), &failure).peekable();
    for entry in old.iter() {
        let entry = entry?;
        let key: Vec<u8> = entry.key().into_owned();
        while let Some((_, change)) = changes.next_if(|(changed, _)| *changed < key) {
            if let Some(added) = change {
                writer.push(added)?;
            }
        }
        match changes.next_if(|(changed, _)| *changed == key) {
            Some((_, Some(replacement))) => writer.push(replacement)?,
            Some((_, None)) => {}
            None => writer.push(entry)?,
        }
    }
    for (_, change) in changes {
        if let Some(added) = change {
            writer.push(added)?;
        }
    }
    if let Some(error) = failure.take() {
        return Err(error);
    }
    Ok(writer.finish()?)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crypthix_types::format_error::FormatError;

    use super::*;
    use crate::blob::seal_meta_blob;
    use crate::table::BlobRef;
    use crate::table::test_support::epoch;
    use crate::tree::test_support::{Item, Store, item, key_bytes, node_key, ring, split};
    use crate::tree::{TreeWriter, write_sealed_tree};

    type Placed = Vec<(u8, Vec<u8>)>;
    type Rebuilt = (Placed, TreeRoot<BlobRef>, BTreeMap<u32, Item>);

    /// The nodes (as CBOR, with references that depend on placement order only) of a tree.
    fn nodes_of(entries: &BTreeMap<u32, Item>) -> (Placed, TreeRoot<BlobRef>) {
        let mut placed: Placed = Vec::new();
        let mut writer = TreeWriter::new(
            |level: u8, bytes: &[u8]| {
                placed.push((level, bytes.to_vec()));
                Ok(fake_ref(placed.len()))
            },
            split(),
        );
        for entry in entries.values() {
            writer.push(*entry).expect("pushes");
        }
        let root = writer.finish().expect("finishes");
        (placed, root)
    }

    fn fake_ref(n: usize) -> BlobRef {
        let mut id = [1u8; 32];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        BlobRef::new(
            crypthix_types::id::BlobId::try_from_bytes(id).expect("non-zero"),
            crate::table::test_support::hash(1),
            Some(epoch(2)),
        )
    }

    /// Rebuilds the sealed tree of `old` with `changes`, and returns the new nodes the way
    /// `nodes_of` shows them (the CBOR is what is compared).
    fn changed(
        old: &BTreeMap<u32, Item>,
        changes: &BTreeMap<u32, Option<Item>>,
    ) -> Result<Rebuilt, RebuildError> {
        let keys = ring();
        let store = Store::default();
        let (blobs, root) =
            write_sealed_tree(old.values().copied(), &node_key()).expect("builds the old tree");
        for blob in blobs {
            store.put(blob);
        }
        let mut reader = TreeReader::new(root, &keys, store.source()).expect("opens");
        let mut placed: Placed = Vec::new();
        let by_key: BTreeMap<Vec<u8>, Option<Item>> = changes
            .iter()
            .map(|(key, change)| (key_bytes(*key), *change))
            .collect();
        let new_root = rebuild(
            &mut reader,
            by_key,
            |level: u8, bytes: &[u8]| {
                placed.push((level, bytes.to_vec()));
                Ok(fake_ref(placed.len()))
            },
            split(),
        )?;
        let mut model = old.clone();
        for (key, change) in changes {
            match change {
                Some(entry) => model.insert(*key, *entry),
                None => model.remove(key),
            };
        }
        Ok((placed, new_root, model))
    }

    fn map_of(keys: impl IntoIterator<Item = u32>) -> BTreeMap<u32, Item> {
        keys.into_iter().map(|key| (key, item(key))).collect()
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_changed_tree_has_the_bytes_of_a_tree_built_from_the_new_content() {
        let old = map_of((0..9000).map(|i| i * 2));
        let mut changes = BTreeMap::new();
        changes.insert(0, None);
        changes.insert(1, Some(item(1)));
        changes.insert(
            4000,
            Some(Item {
                key: 4000,
                value: 250,
            }),
        );
        changes.insert(4001, None);
        changes.insert(17_998, None);
        changes.insert(99_999, Some(item(99_999)));
        let (placed, root, model) = changed(&old, &changes).expect("rebuilds");
        let (fresh, fresh_root) = nodes_of(&model);
        assert_eq!(placed, fresh);
        assert_eq!(root, fresh_root);
        assert_eq!(model.len() as u64, root.count);
    }

    mod model {
        use proptest::collection::{btree_map, btree_set};
        use proptest::prelude::*;

        use super::*;

        proptest! {
            /// A tree rebuilt from random changes, at any narrow fan-out, has the entries
            /// and the node bytes of a tree built from the model (a sorted map) with the
            /// same changes applied.
            #[test]
            #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
            fn a_rebuilt_tree_is_the_tree_of_the_model(
                old in btree_set(0u32..300, 0..120),
                changes in btree_map(0u32..320, proptest::option::of(0u8..255), 0..60),
                fanout in prop_oneof![Just(2usize), Just(3), Just(5), Just(16)],
            ) {
                let keys = ring();
                let store = Store::default();
                let mut blobs = Vec::new();
                let mut writer = TreeWriter::with_fanout(
                    |_: u8, bytes: &[u8]| {
                        let sealed = seal_meta_blob(&node_key(), bytes)?;
                        let reference =
                            BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch(2)));
                        blobs.push(sealed);
                        Ok(reference)
                    },
                    split(), fanout,
                );
                for key in &old {
                    writer.push(item(*key)).expect("pushes");
                }
                let old_root = writer.finish().expect("finishes");
                for blob in blobs {
                    store.put(blob);
                }
                let mut model: BTreeMap<u32, Item> = old.iter().map(|k| (*k, item(*k))).collect();
                let mut by_key: BTreeMap<Vec<u8>, Option<Item>> = BTreeMap::new();
                for (key, change) in &changes {
                    let change = change.map(|value| Item { key: *key, value });
                    match change {
                        Some(entry) => model.insert(*key, entry),
                        None => model.remove(key),
                    };
                    by_key.insert(key_bytes(*key), change);
                }
                let mut reader =
                    TreeReader::with_fanout(old_root, &keys, store.source(), fanout).expect("opens");
                let mut placed: Placed = Vec::new();
                let new_root = rebuild_with_fanout(
                    &mut reader,
                    by_key,
                    |level: u8, bytes: &[u8]| {
                        placed.push((level, bytes.to_vec()));
                        Ok(fake_ref(placed.len()))
                    },
                    split(), fanout,
                )
                .expect("rebuilds");
                let mut fresh: Placed = Vec::new();
                let mut fresh_writer = TreeWriter::with_fanout(
                    |level: u8, bytes: &[u8]| {
                        fresh.push((level, bytes.to_vec()));
                        Ok(fake_ref(fresh.len()))
                    },
                    split(), fanout,
                );
                for entry in model.values() {
                    fresh_writer.push(*entry).expect("pushes");
                }
                let fresh_root = fresh_writer.finish().expect("finishes");
                prop_assert_eq!(new_root.count, model.len() as u64);
                prop_assert_eq!(new_root, fresh_root);
                prop_assert_eq!(placed, fresh);
            }
        }
    }

    mod sizes {
        use proptest::collection::btree_map;
        use proptest::prelude::*;

        use super::*;
        use crate::tree::test_support::{Fat, model_widths, ref_cbor, split};

        type Shape = (usize, usize);

        /// The key's length depends on the key alone (4 to 39 bytes), so a replacement of an
        /// entry has the old entry's key.
        fn fat(key: u32, (_, pad): Shape) -> Fat {
            Fat::new(key, 4 + key as usize % 36, pad)
        }

        /// Nodes of the entries, with references that depend on placement order only.
        fn build(entries: &BTreeMap<u32, Fat>, limits: NodeLimits) -> (Placed, TreeRoot<BlobRef>) {
            build_with(entries, limits, &|n, _| fake_ref(n))
        }

        /// As [`build`], with the reference of each node made by `make` from its place and
        /// its CBOR.
        fn build_with(
            entries: &BTreeMap<u32, Fat>,
            limits: NodeLimits,
            make: &dyn Fn(usize, &[u8]) -> BlobRef,
        ) -> (Placed, TreeRoot<BlobRef>) {
            let mut placed: Placed = Vec::new();
            let mut writer = TreeWriter::with_limits(
                |level: u8, bytes: &[u8]| {
                    placed.push((level, bytes.to_vec()));
                    Ok(make(placed.len(), bytes))
                },
                split(),
                limits,
            );
            for entry in entries.values() {
                writer
                    .push(entry.clone())
                    .expect("no valid entry is refused");
            }
            let root = writer.finish().expect("finishes");
            (placed, root)
        }

        /// Seals the tree of `old` and rebuilds it with `changes` applied.
        fn rebuilt(
            old: &BTreeMap<u32, Fat>,
            changes: &BTreeMap<u32, Option<Fat>>,
            limits: NodeLimits,
        ) -> (Placed, TreeRoot<BlobRef>) {
            rebuilt_with(old, changes, limits, &|n, _| fake_ref(n))
        }

        /// As [`rebuilt`], with the references of the new nodes made by `make`.
        fn rebuilt_with(
            old: &BTreeMap<u32, Fat>,
            changes: &BTreeMap<u32, Option<Fat>>,
            limits: NodeLimits,
            make: &dyn Fn(usize, &[u8]) -> BlobRef,
        ) -> (Placed, TreeRoot<BlobRef>) {
            let keys = ring();
            let store = Store::default();
            let mut writer = TreeWriter::with_limits(
                |_: u8, bytes: &[u8]| {
                    let sealed = seal_meta_blob(&node_key(), bytes)?;
                    Ok(store.put(sealed))
                },
                split(),
                limits,
            );
            for entry in old.values() {
                writer.push(entry.clone()).expect("pushes");
            }
            let old_root = writer.finish().expect("finishes");
            let mut reader =
                TreeReader::<Fat, _, _>::with_limits(old_root, &keys, store.source(), limits)
                    .expect("opens");
            let by_key: BTreeMap<Vec<u8>, Option<Fat>> = changes
                .iter()
                .map(|(key, change)| {
                    let at = match (change, old.get(key)) {
                        (Some(entry), _) | (None, Some(entry)) => entry.key.clone(),
                        (None, None) => fat(*key, (4, 0)).key,
                    };
                    (at, change.clone())
                })
                .collect();
            let mut placed: Placed = Vec::new();
            let root = rebuild_with_limits(
                &mut reader,
                by_key,
                |level: u8, bytes: &[u8]| {
                    placed.push((level, bytes.to_vec()));
                    Ok(make(placed.len(), bytes))
                },
                split(),
                limits,
            )
            .expect("rebuilds");
            (placed, root)
        }

        fn apply(
            old: &BTreeMap<u32, Fat>,
            changes: &BTreeMap<u32, Option<Fat>>,
        ) -> BTreeMap<u32, Fat> {
            let mut model = old.clone();
            for (key, change) in changes {
                match change {
                    Some(entry) => model.insert(*key, entry.clone()),
                    None => model.remove(key),
                };
            }
            model
        }

        /// Bounds that hold two of the largest entries and children these tests make.
        fn limits(fanout: usize, slack: usize) -> NodeLimits {
            // An entry: key up to 40 bytes, padding up to 250. A child: the key, a reference and
            // a count of up to 9 bytes.
            let entry = Fat::new(0, 40, 250).encoded_len();
            let child = 1 + (1 + 2 + 40) + (1 + ref_cbor(&fake_ref(1)).len()) + 10;
            NodeLimits::sized(fanout, 4 + 3 + 2 * entry.max(child) + slack)
        }

        proptest! {
            /// Mixed sizes and small bounds: a built tree has the nodes of the simple model of
            /// the rule, every node reads back, a rebuilt tree equals the fresh one whatever
            /// the changes and whether they come at once or one by one in reverse, and no
            /// entry is refused.
            #[test]
            #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
            fn build_and_rebuild_give_the_nodes_of_the_model(
                old in btree_map(0u32..200, (4usize..40, 0usize..250), 0..60),
                changes in btree_map(0u32..220, proptest::option::of((4usize..40, 0usize..250)), 0..30),
                fanout in prop_oneof![Just(2usize), Just(3), Just(7), Just(4096)],
                slack in 0usize..500,
            ) {
                let limits = limits(fanout, slack);
                let old: BTreeMap<u32, Fat> = old.into_iter().map(|(k, s)| (k, fat(k, s))).collect();
                let changes: BTreeMap<u32, Option<Fat>> = changes
                    .into_iter()
                    .map(|(k, s)| (k, s.map(|s| fat(k, s))))
                    .collect();
                let (nodes, root) = build(&old, limits);
                let ref_len = ref_cbor(&fake_ref(1)).len();
                let entries: Vec<Fat> = old.values().cloned().collect();
                let widths = model_widths(&entries, ref_len, limits, split());
                let top = usize::from(root.level);
                prop_assert_eq!(widths.len(), top + 1);
                for (level, expected) in widths.iter().enumerate() {
                    let actual: Vec<usize> = nodes
                        .iter()
                        .filter(|(l, _)| usize::from(*l) == level)
                        .map(|(l, bytes)| {
                            assert!(bytes.len() <= limits.max_bytes);
                            let node = crate::tree::node::Node::<Fat, BlobRef>::decode_with(bytes, *l, limits)
                                .expect("reads back");
                            match node.body {
                                crate::tree::node::Body::Leaf(e) => e.len(),
                                crate::tree::node::Body::Inner(c) => c.len(),
                            }
                        })
                        .collect();
                    prop_assert_eq!(&actual, expected);
                }
                let model = apply(&old, &changes);
                let fresh = build(&model, limits);
                prop_assert_eq!(rebuilt(&old, &changes, limits), fresh.clone());
                // Changes one at a time, last key first (the first few, to stay fast): each
                // step is the tree of its content, whatever the steps before it were.
                let mut current = old.clone();
                for (key, change) in changes.iter().rev().take(4) {
                    let one: BTreeMap<u32, Option<Fat>> = [(*key, change.clone())].into();
                    let next = apply(&current, &one);
                    prop_assert_eq!(rebuilt(&current, &one, limits), build(&next, limits));
                    current = next;
                }
            }
        }

        /// A reference whose width depends on the node it names: an epoch of 1 to 5 bytes, as
        /// epochs and located refs of different widths give (FS-95 item 2).
        fn varied_ref(n: usize, bytes: &[u8]) -> BlobRef {
            let width = bytes.iter().fold(n, |sum, byte| sum + usize::from(*byte)) % 5;
            let sealed_under = [1u32, 24, 256, 65_536, 1 << 24][width];
            BlobRef::new(
                fake_ref(n).blob_id,
                crate::table::test_support::hash(1),
                Some(epoch(sealed_under)),
            )
        }

        proptest! {
            /// References of mixed widths: the nodes still depend on the content and the
            /// references it is given, not on how the tree came to be, so a rebuild gives the
            /// nodes of a fresh build, every node is within the bound and reads back.
            #[test]
            #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
            fn mixed_reference_widths_give_the_same_nodes_whatever_the_history(
                old in btree_map(0u32..200, (4usize..40, 0usize..250), 0..60),
                changes in btree_map(0u32..220, proptest::option::of((4usize..40, 0usize..250)), 0..30),
                fanout in prop_oneof![Just(2usize), Just(3), Just(7), Just(4096)],
                slack in 0usize..500,
            ) {
                let limits = limits(fanout, slack);
                let old: BTreeMap<u32, Fat> = old.into_iter().map(|(k, s)| (k, fat(k, s))).collect();
                let changes: BTreeMap<u32, Option<Fat>> = changes
                    .into_iter()
                    .map(|(k, s)| (k, s.map(|s| fat(k, s))))
                    .collect();
                let fresh = build_with(&apply(&old, &changes), limits, &varied_ref);
                for (level, bytes) in &fresh.0 {
                    prop_assert!(bytes.len() <= limits.max_bytes);
                    prop_assert!(
                        crate::tree::node::Node::<Fat, BlobRef>::decode_with(bytes, *level, limits).is_ok()
                    );
                }
                prop_assert_eq!(rebuilt_with(&old, &changes, limits, &varied_ref), fresh);
            }
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_rebuild_that_removes_most_entries_merges_the_small_leaves() {
            let limits = limits(4096, 0);
            let old: BTreeMap<u32, Fat> = (0..400).map(|k| (k, fat(k, (0, 150)))).collect();
            let changes: BTreeMap<u32, Option<Fat>> = (0..400)
                .filter(|k| k % 10 != 0)
                .map(|k| (k, None))
                .collect();
            let (before, _) = build(&old, limits);
            let (after, root) = rebuilt(&old, &changes, limits);
            let fresh = build(&apply(&old, &changes), limits);
            assert_eq!((after.clone(), root), fresh);
            assert!(
                after.len() < before.len() / 4,
                "leaves are merged, not kept small"
            );
            // Every leaf but the last is as full as the rule allows.
            let leaves: Vec<usize> = after
                .iter()
                .filter(|(l, _)| *l == 0)
                .map(|(_, b)| b.len())
                .collect();
            for len in &leaves[..leaves.len() - 1] {
                assert!(*len + fat(0, (0, 150)).encoded_len() > limits.max_bytes);
            }
        }
    }

    #[test]
    fn no_changes_and_every_entry_removed() {
        let old = map_of(1..=50);
        let (placed, root, model) = changed(&old, &BTreeMap::new()).expect("rebuilds");
        assert_eq!(placed, nodes_of(&old).0);
        assert_eq!((root.count, model.len()), (50, 50));
        let removed: BTreeMap<u32, Option<Item>> = (1..=50).map(|k| (k, None)).collect();
        let (placed, root, _) = changed(&old, &removed).expect("rebuilds");
        assert_eq!((placed.len(), root.count, root.level), (1, 0, 0));
        let from_empty = map_of([]);
        let added: BTreeMap<u32, Option<Item>> = (1..=5).map(|k| (k, Some(item(k)))).collect();
        let (_, root, _) = changed(&from_empty, &added).expect("rebuilds");
        assert_eq!(root.count, 5);
    }

    #[test]
    fn an_entry_under_another_key_is_refused() {
        let old = map_of(1..=3);
        let mut changes = BTreeMap::new();
        changes.insert(2, Some(item(9)));
        assert_eq!(
            changed(&old, &changes).map(|_| ()),
            Err(RebuildError::Write(WriteError::Format(FormatError::Schema)))
        );
    }

    #[test]
    fn a_bad_old_tree_stops_the_rebuild_with_the_reader_error() {
        let keys = ring();
        let store = Store::default();
        let (blobs, root) = write_sealed_tree((1..=20).map(item), &node_key()).expect("builds");
        let reference = root.reference;
        for blob in blobs {
            store.put(blob);
        }
        store.tamper(&reference, |bytes| bytes[40] ^= 1);
        let mut reader = TreeReader::<Item, _, _>::new(root, &keys, store.source()).expect("opens");
        let result = rebuild(
            &mut reader,
            BTreeMap::new(),
            |_: u8, bytes: &[u8]| {
                let sealed = seal_meta_blob(&node_key(), bytes)?;
                Ok(BlobRef::to_sealed(
                    *sealed.blob_id(),
                    sealed.sealed(),
                    Some(epoch(2)),
                ))
            },
            split(),
        );
        assert_eq!(
            result.map(|_| ()),
            Err(RebuildError::Read(ReadError::Format(FormatError::Binding)))
        );
    }

    #[test]
    fn the_error_names_its_cause() {
        let read = RebuildError::from(ReadError::NotFound);
        let write = RebuildError::from(WriteError::Sequence);
        assert_ne!(read.to_string(), write.to_string());
        assert_eq!(
            read.source().map(ToString::to_string),
            Some(ReadError::NotFound.to_string())
        );
        assert_eq!(
            write.source().map(ToString::to_string),
            Some(WriteError::Sequence.to_string())
        );
    }
}

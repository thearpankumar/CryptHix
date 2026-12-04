//! Building an index and building a changed one.

use crypthix_types::format_error::FormatError;
use crypthix_types::id::Epoch;

use crate::blob::{MetaKey, SealedMeta, SplitKey};
use crate::error::WriteError;

use crate::index::writer_rules::{BuildCheck, check_changes};
use crate::index::{IndexChanges, IndexEntry, IndexRoot};
use crate::table::BlobRef;
use crate::tree::change_feed::{ChangeFeed, MapFeed};
use crate::tree::edit::edit_feed;
use crate::tree::{
    NodeLimits, NodePlacer, NodeSource, RebuildError, TreeReader, rebuild_feed, write_sealed_tree,
};

/// Builds the index of `entries`, which must come in strictly increasing path order, and seals
/// every node under `key` (the key of kind 0x03 of an epoch). The blobs and the root come back;
/// storing the blobs and committing the root are the caller's work.
///
/// Every entry has passed FS-71 already (an [`IndexPath`](crate::index::IndexPath) cannot hold
/// anything else), and every node is read back with the reader's checks before it is sealed.
///
/// # Errors
///
/// [`WriteError::Format`] with `Merkle` if a path does not follow the one before it (a repeat
/// as much as a swap), with `Binding` if `key` is not for index nodes; the other errors of
/// [`write_sealed_tree`](crate::tree::write_sealed_tree).
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after `key` was made.
pub fn build_index(
    entries: impl IntoIterator<Item = IndexEntry>,
    key: &MetaKey,
) -> Result<(Vec<SealedMeta>, IndexRoot), WriteError> {
    let mut check = BuildCheck::default();
    let mut refused: Option<FormatError> = None;
    // The checked entries end at the first one that breaks a rule of FS-96.
    let checked = entries
        .into_iter()
        .map_while(|entry| match check.check(&entry) {
            Ok(()) => Some(entry),
            Err(error) => {
                refused = Some(error);
                None
            }
        });
    let (blobs, root) = write_sealed_tree(checked, key)?;
    if let Some(error) = refused {
        return Err(error.into());
    }
    Ok((blobs, root.into()))
}

/// Builds the index of `old` with `changes` applied, handing each new node to `place` (see
/// [`rebuild`](crate::tree::rebuild)). The old index is read and checked as it is merged, so a
/// damaged one stops the rebuild with the reader's error, and the result is exactly the index
/// of the new content under `split` (the index key of the epoch that writes it), whatever its
/// history.
///
/// # Errors
///
/// [`RebuildError::Read`] for the first error of the old index, [`RebuildError::Write`] for an
/// error of the writer or of `place`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the changes are given by value, as every caller owns them; the feed reads them by reference"
)]
pub fn rebuild_index<S, P>(
    old: &mut TreeReader<'_, IndexEntry, BlobRef, S>,
    changes: IndexChanges,
    place: P,
    split: &SplitKey,
) -> Result<IndexRoot, RebuildError>
where
    S: NodeSource<BlobRef>,
    P: NodePlacer<Ref = BlobRef>,
{
    rebuild_index_feed(old, &MapFeed(&changes.changes), place, split)
}

/// [`rebuild_index`] over a feed of changes, read as a stream.
///
/// # Errors
///
/// As [`rebuild_index`], and the read error of the stream.
pub(crate) fn rebuild_index_feed<S, P>(
    old: &mut TreeReader<'_, IndexEntry, BlobRef, S>,
    changes: &dyn ChangeFeed<IndexEntry>,
    place: P,
    split: &SplitKey,
) -> Result<IndexRoot, RebuildError>
where
    S: NodeSource<BlobRef>,
    P: NodePlacer<Ref = BlobRef>,
{
    check_changes(old, changes)?;
    Ok(rebuild_feed(old, changes, place, split, NodeLimits::for_writing())?.into())
}

/// Applies `changes` to the index of `old`, writing only the nodes they touch (see
/// [`edit`](crate::tree::edit)), after the checks of [`rebuild_index`]: the writer rules of
/// FS-96 for every changed path (`Path`).
///
/// # Errors
///
/// [`RebuildError::Read`] for the first error of the old index, [`RebuildError::Write`] for an
/// error of the writer or of `place`.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the changes are given by value, as every caller owns them; the feed reads them by reference"
)]
pub fn edit_index<S, P>(
    old: &mut TreeReader<'_, IndexEntry, BlobRef, S>,
    changes: IndexChanges,
    place: P,
    split: &SplitKey,
    active: Epoch,
) -> Result<IndexRoot, RebuildError>
where
    S: NodeSource<BlobRef>,
    P: NodePlacer<Ref = BlobRef>,
{
    edit_index_feed(old, &MapFeed(&changes.changes), place, split, active, None)
}

/// [`edit_index`] over a feed of changes, read as a stream, that keeps no node `avoid` names
/// (FS-91) if one is given.
///
/// # Errors
///
/// As [`edit_index`], and the read error of the stream.
pub(crate) fn edit_index_feed<S, P>(
    old: &mut TreeReader<'_, IndexEntry, BlobRef, S>,
    changes: &dyn ChangeFeed<IndexEntry>,
    place: P,
    split: &SplitKey,
    active: Epoch,
    avoid: crate::tree::edit::Avoid<'_, BlobRef>,
) -> Result<IndexRoot, RebuildError>
where
    S: NodeSource<BlobRef>,
    P: NodePlacer<Ref = BlobRef>,
{
    check_changes(old, changes)?;
    let root = edit_feed(
        old,
        changes,
        place,
        split,
        NodeLimits::for_writing(),
        active,
        avoid,
    )?;
    Ok(root.into())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crypthix_types::format_error::FormatError;

    use super::*;
    use crate::blob::seal_meta_blob;
    use crate::index::test_support::{build, dir, file, index_key, link, path, reader, ring};
    use crate::table::test_support::epoch;
    use crate::tree::TreeEntry;
    use crate::tree::test_support::Store;

    fn model(entries: &[IndexEntry]) -> BTreeMap<Vec<u8>, IndexEntry> {
        entries
            .iter()
            .map(|entry| (entry.key().into_owned(), entry.clone()))
            .collect()
    }

    fn read_all(store: &Store, root: IndexRoot) -> Vec<IndexEntry> {
        let keys = ring();
        let mut tree = reader(store, root.into(), &keys, 4096);
        tree.iter().collect::<Result<_, _>>().expect("reads")
    }

    #[test]
    fn an_index_is_built_from_entries_in_path_order_and_reads_back() {
        let entries = vec![
            dir("a"),
            file("a/b", 1),
            file("a-b", 2),
            link("c", b"../a/b"),
        ];
        let mut sorted = entries.clone();
        sorted.sort_by(|x, y| x.key().cmp(&y.key()));
        let (blobs, root) = build_index(sorted.clone(), &index_key()).expect("builds");
        assert_eq!((root.level, root.leaf_count, blobs.len()), (0, 4, 1));
        assert_eq!(root.reference.epoch, Some(epoch(2)));
        let store = Store::default();
        for blob in blobs {
            store.put(blob);
        }
        assert_eq!(read_all(&store, root), sorted);
        // An empty index is one empty leaf.
        let (blobs, empty) = build_index(Vec::new(), &index_key()).expect("builds");
        assert_eq!((empty.level, empty.leaf_count, blobs.len()), (0, 0, 1));
    }

    #[test]
    fn paths_out_of_order_or_repeated_are_refused() {
        for entries in [
            vec![dir("b"), dir("a")],
            vec![dir("a"), dir("a")],
            vec![dir("a"), dir("a/b"), dir("a")],
        ] {
            let result = build_index(entries, &index_key());
            assert_eq!(
                result.map(|_| ()),
                Err(WriteError::Format(FormatError::Merkle))
            );
        }
        // Not an index key.
        let other = crate::tree::test_support::node_key();
        assert_eq!(
            build_index(Vec::new(), &other).map(|_| ()),
            Err(WriteError::Format(FormatError::Binding))
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_changed_index_adds_replaces_and_removes_and_is_the_index_of_the_new_content() {
        let old: Vec<IndexEntry> = (0..40u8)
            .map(|n| file(&format!("d/f{n:02}"), n + 1))
            .chain([dir("d"), file("z", 99)])
            .collect();
        let store = Store::default();
        let root = build(&store, &old, 4096);
        let keys = ring();
        let mut tree = reader(&store, root.clone(), &keys, 4096);
        let mut changes = IndexChanges::new();
        changes.put(file("d/f05", 200)); // replace
        changes.put(file("d/new", 201)); // add
        changes.put(dir("a")); // add before everything
        changes.remove(&path("d/f10")); // remove
        changes.remove(&path("not-there")); // ignored
        let key = index_key();
        let mut placed = Vec::new();
        let new_root = rebuild_index(
            &mut tree,
            changes,
            |_level: u8, cbor: &[u8]| {
                let sealed = seal_meta_blob(&key, cbor)?;
                let reference = store.put(sealed);
                placed.push(reference);
                Ok(reference)
            },
            key.split_key(),
        )
        .expect("rebuilds");
        let mut expected = model(&old);
        expected.insert(b"d/f05".to_vec(), file("d/f05", 200));
        expected.insert(b"d/new".to_vec(), file("d/new", 201));
        expected.insert(b"a".to_vec(), dir("a"));
        expected.remove(b"d/f10".as_slice());
        assert_eq!(new_root.leaf_count, expected.len() as u64);
        assert_eq!(
            read_all(&store, new_root),
            expected.values().cloned().collect::<Vec<_>>()
        );
        // The old index is untouched.
        assert_eq!(read_all(&store, root.into()), {
            let mut sorted = old;
            sorted.sort_by(|x, y| x.key().cmp(&y.key()));
            sorted
        });
    }

    #[test]
    fn a_rebuild_copies_the_unknown_keys_of_the_entries_it_carries_over() {
        // FS-20: a key from 0 to 4,095 is copied, one of 4,096 and above is dropped.
        use crate::table::test_support::{bstr, map, uint};
        let kept = IndexEntry::decode(&map(&[
            (5, bstr(b"later")),
            (-1, bstr(b"a")),
            (-2, uint(2)),
            (4096, uint(1)),
        ]))
        .expect("reads");
        let old = vec![kept.clone(), file("b", 1)];
        let store = Store::default();
        let root = build(&store, &old, 4096);
        let keys = ring();
        let key = index_key();
        let mut tree = reader(&store, root, &keys, 4096);
        let mut changes = IndexChanges::new();
        changes.put(file("c", 2));
        let new_root = rebuild_index(
            &mut tree,
            changes,
            |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&key, cbor)?)),
            key.split_key(),
        )
        .expect("rebuilds");
        let read = read_all(&store, new_root);
        assert_eq!(read[0], kept, "the entry that was not touched is the same");
        let mut again = crypthix_types::cbor::Encoder::new();
        read[0].write_map(&mut again).expect("writes");
        assert_eq!(
            again
                .finish(&crypthix_types::cbor::Limits::FORMAT_0)
                .expect("one item"),
            map(&[(5, bstr(b"later")), (-1, bstr(b"a")), (-2, uint(2))]),
            "key 5 stays, key 4096 went"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_big_changed_index_has_levels_and_a_damaged_old_one_stops_the_rebuild() {
        let old: Vec<IndexEntry> = (0..5000u32).map(|n| file(&format!("f{n:05}"), 1)).collect();
        let store = Store::default();
        let root = build(&store, &old, 4096);
        assert_eq!(root.level, 1);
        let keys = ring();
        let key = index_key();
        let mut tree = reader(&store, root.clone(), &keys, 4096);
        let mut changes = IndexChanges::new();
        changes.remove(&path("f00000"));
        changes.put(file("g", 2));
        let new_root = rebuild_index(
            &mut tree,
            changes,
            |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&key, cbor)?)),
            key.split_key(),
        )
        .expect("rebuilds");
        // The new tree is written with the format's rule and has the levels it gives; the old one was
        // filled to 4,096 by the test helper.
        assert_eq!(new_root.leaf_count, 5000);
        assert!(new_root.level >= 1);
        // A damaged node of the old index stops it with the reader's error.
        store.tamper(&root.reference, |bytes| bytes[50] ^= 1);
        let mut tree = reader(&store, root, &keys, 4096);
        let result = rebuild_index(
            &mut tree,
            IndexChanges::new(),
            |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&key, cbor)?)),
            key.split_key(),
        );
        assert_eq!(
            result.map(|_| ()),
            Err(RebuildError::Read(crate::error::ReadError::Format(
                FormatError::Binding
            )))
        );
    }

    /// Entries as large as the format allows no longer make a node too big to seal.
    mod worst_case {
        use std::collections::BTreeMap;

        use super::*;
        use crate::blob::open_meta_blob;
        use crate::index::IndexPath;
        use crate::table::test_support::{bstr, map, uint};
        use crate::tree::MAX_NODE_BYTES;

        /// The 16 directories above every long path: components of 240 bytes.
        fn parents() -> Vec<IndexEntry> {
            let component = "a".repeat(240);
            (1..=16)
                .map(|depth| dir(&vec![component.as_str(); depth].join("/")))
                .collect()
        }

        /// A path of exactly 4,096 bytes: 16 shared components of 240 bytes (the entries of
        /// `parents`, which a writer must have, FS-96) and a last one of 240 bytes, numbered so
        /// that paths increase with `n`.
        fn long_path(n: u32) -> String {
            let first = format!("{n:06}");
            let last = format!("{first}{}", "b".repeat(240 - first.len()));
            let path = format!("{}/{last}", vec!["a".repeat(240); 16].join("/"));
            assert_eq!(path.len(), 4096);
            path
        }

        /// `entries` after their parents, in path order.
        fn with_parents(entries: impl IntoIterator<Item = IndexEntry>) -> Vec<IndexEntry> {
            parents().into_iter().chain(entries).collect()
        }

        fn target() -> Vec<u8> {
            vec![b't'; 4096]
        }

        /// An entry of the largest size a symlink can take, with `unknown` bytes of unknown keys.
        fn fat_link(n: u32, unknown: bool) -> IndexEntry {
            let mut fields = vec![
                (-1, bstr(long_path(n).as_bytes())),
                (-2, uint(3)),
                (-7, bstr(&target())),
            ];
            if unknown {
                // Key 1 and a byte string: 1 + 3 + 1020 = 1,024 bytes.
                fields.insert(0, (1, bstr(&[0xCD; 1020])));
            }
            IndexEntry::decode(&map(&fields)).expect("valid")
        }

        fn fat_file(n: u32) -> IndexEntry {
            file(&long_path(n), 1)
        }

        /// Builds the index of `entries`, checks every node and reads the entries back.
        fn builds_and_reads_back(entries: &[IndexEntry]) -> usize {
            let (blobs, root) = build_index(entries.to_vec(), &index_key()).expect("builds");
            assert_eq!(root.leaf_count, entries.len() as u64);
            let store = Store::default();
            for blob in &blobs {
                assert!(blob.sealed().len() <= MAX_NODE_BYTES + 72);
            }
            for blob in blobs.iter().cloned() {
                store.put(blob);
            }
            let nodes = blobs.len();
            assert_eq!(read_all(&store, root), entries);
            nodes
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn four_thousand_ninety_six_entries_with_the_longest_paths_build_and_read_back() {
            let entries = with_parents((0..4096).map(fat_file));
            assert!(builds_and_reads_back(&entries) > 2);
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn four_thousand_ninety_six_links_with_the_longest_paths_and_targets_build() {
            let entries = with_parents((0..4096).map(|n| fat_link(n, false)));
            assert!(builds_and_reads_back(&entries) > 4);
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn the_largest_entries_with_the_most_unknown_keys_build_and_read_back() {
            let entries = with_parents((0..4096).map(|n| fat_link(n, true)));
            builds_and_reads_back(&entries);
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_rebuild_of_the_largest_entries_is_the_index_of_the_new_content() {
            let old = with_parents((0..4096).map(|n| fat_link(n * 2, false)));
            let store = Store::default();
            let (blobs, root) = build_index(old.clone(), &index_key()).expect("builds");
            for blob in blobs {
                store.put(blob);
            }
            let keys = ring();
            let mut tree = reader(&store, root.into(), &keys, 4096);
            let mut changes = IndexChanges::new();
            changes.put(fat_link(1, true));
            changes.put(fat_file(8191));
            changes.remove(&IndexPath::try_new(long_path(100).as_bytes()).expect("path"));
            let mut placed: Vec<Vec<u8>> = Vec::new();
            let new_root = rebuild_index(
                &mut tree,
                changes,
                |_level: u8, cbor: &[u8]| {
                    placed.push(cbor.to_vec());
                    Ok(store.put(seal_meta_blob(&index_key(), cbor)?))
                },
                index_key().split_key(),
            )
            .expect("a rebuild never fails because of sizes");
            let mut expected: BTreeMap<Vec<u8>, IndexEntry> = model(&old);
            expected.insert(long_path(1).into_bytes(), fat_link(1, true));
            expected.insert(long_path(8191).into_bytes(), fat_file(8191));
            expected.remove(long_path(100).as_bytes());
            let expected: Vec<IndexEntry> = expected.into_values().collect();
            let mut fresh: Vec<Vec<u8>> = Vec::new();
            let (blobs, fresh_root) = build_index(expected.clone(), &index_key()).expect("builds");
            assert_eq!(fresh_root.leaf_count, new_root.leaf_count);
            assert_eq!(fresh_root.level, new_root.level);
            for blob in &blobs {
                let opened = open_meta_blob(&index_key(), blob.blob_id(), blob.sealed());
                fresh.push(opened.expect("opens").as_slice().to_vec());
            }
            // The sealed bytes differ by nonce and the inner nodes hold the random IDs and hashes
            // of their children, so the leaves are compared by their CBOR and the inner nodes by
            // their number and size.
            let split = |nodes: Vec<Vec<u8>>| -> (Vec<Vec<u8>>, Vec<usize>) {
                let (mut leaves, inner): (Vec<_>, Vec<_>) = nodes
                    .into_iter()
                    .partition(|node| node.starts_with(&[0xA2, 0x20, 0x00]));
                leaves.sort();
                (leaves, inner.iter().map(Vec::len).collect())
            };
            let (placed_leaves, placed_inner) = split(placed.clone());
            let (fresh_leaves, fresh_inner) = split(fresh);
            assert_eq!(placed_leaves, fresh_leaves, "the same leaves");
            assert_eq!(placed_inner, fresh_inner, "the same inner nodes");
            assert_eq!(read_all(&store, new_root), expected);
            // Every placed node is in the bound.
            assert!(placed.iter().all(|node| node.len() <= MAX_NODE_BYTES));
        }
    }
}

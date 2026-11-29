//! Building an index and building a changed one.

use crate::blob::{MetaKey, SealedMeta};
use crate::error::WriteError;
use crate::index::{IndexChanges, IndexEntry, IndexRoot};
use crate::table::BlobRef;
use crate::tree::{NodeSource, RebuildError, TreeReader, rebuild, write_sealed_tree};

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
    let (blobs, root) = write_sealed_tree(entries, key)?;
    Ok((blobs, root.into()))
}

/// Builds the index of `old` with `changes` applied, handing each new node to `place` (see
/// [`rebuild`](crate::tree::rebuild)). The old index is read and checked as it is merged, so a
/// damaged one stops the rebuild with the reader's error, and the result is exactly the index
/// of the new content, whatever its history.
///
/// # Errors
///
/// [`RebuildError::Read`] for the first error of the old index, [`RebuildError::Write`] for an
/// error of the writer or of `place`.
pub fn rebuild_index<S, P>(
    old: &mut TreeReader<'_, IndexEntry, BlobRef, S>,
    changes: IndexChanges,
    place: P,
) -> Result<IndexRoot, RebuildError>
where
    S: NodeSource<BlobRef>,
    P: FnMut(u8, &[u8]) -> Result<BlobRef, WriteError>,
{
    Ok(rebuild(old, changes.changes, place)?.into())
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
            vec![file("b", 1), file("a", 2)],
            vec![file("a", 1), file("a", 2)],
            vec![file("a/b", 1), file("a", 2)],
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
        let new_root = rebuild_index(&mut tree, changes, |_, cbor| {
            let sealed = seal_meta_blob(&key, cbor)?;
            let reference = store.put(sealed);
            placed.push(reference);
            Ok(reference)
        })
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
        let new_root = rebuild_index(&mut tree, changes, |_, cbor| {
            Ok(store.put(seal_meta_blob(&key, cbor)?))
        })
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
        let new_root = rebuild_index(&mut tree, changes, |_, cbor| {
            Ok(store.put(seal_meta_blob(&key, cbor)?))
        })
        .expect("rebuilds");
        assert_eq!((new_root.level, new_root.leaf_count), (1, 5000));
        // A damaged node of the old index stops it with the reader's error.
        store.tamper(&root.reference, |bytes| bytes[50] ^= 1);
        let mut tree = reader(&store, root, &keys, 4096);
        let result = rebuild_index(&mut tree, IndexChanges::new(), |_, cbor| {
            Ok(store.put(seal_meta_blob(&key, cbor)?))
        });
        assert_eq!(
            result.map(|_| ()),
            Err(RebuildError::Read(crate::error::ReadError::Format(
                FormatError::Binding
            )))
        );
    }
}

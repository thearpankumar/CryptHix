//! Lookups, listings and walks of the path index (FS-72).

use crate::error::ReadError;
use crypthix_types::format_error::FormatError;

use crate::index::{Children, IndexEntry, Walk, validate_path};
use crate::table::BlobRef;
use crate::tree::{NodeSource, TreeReader};

/// Reads of the path index, a tree of [`IndexEntry`] sorted by the bytes of the path whose
/// nodes are reached by [`BlobRef`]s through the location tree and the pack table (FS-58).
///
/// Everything is answered from nodes this reader has checked (`blob_hash`, seal, level,
/// width, key order, first keys, leaf counts: FS-72). "Not found" is `Ok(None)`, and only
/// after the leaf that would hold the path was read and passed; a dropped entry, a swapped
/// node or a changed count is an error (`Merkle`, `Binding`), never `None` (M-40, T-86).
/// Paths are private (M-39): they are in no error value and in no `Debug` output.
impl<'keys, S: NodeSource<BlobRef>> TreeReader<'keys, IndexEntry, BlobRef, S> {
    /// The entry of `path`, or `None` if the index has none.
    ///
    /// # Errors
    ///
    /// `Path` if `path` breaks FS-71, before anything is read; the error of the first node
    /// that fails a check, or of the source.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn entry(&mut self, path: &[u8]) -> Result<Option<IndexEntry>, ReadError> {
        validate_path(path)?;
        self.get(path)
    }

    /// The direct children of `directory` (`b""` is the root), in order, read lazily.
    ///
    /// Byte order puts other names between a directory and what lies below it (`a`, `a-b`,
    /// `a/b`: `-` sorts before `/`), so the entries of one directory are not one run of the
    /// tree. The listing reads the tree in order, and for a child with entries below it jumps
    /// past all of them (a seek to the key after `child/`) instead of reading them, so work
    /// is the nodes of the children and of one path to each jump, and memory is at most 16
    /// nodes of the tree (each up to 2 MiB, FS-95), whatever the number of entries. Children
    /// come in the order of their entries; a child with no entry of its own
    /// ([`ListedChild::Implied`](crate::index::ListedChild)) comes where its first descendant is.
    ///
    /// # Errors
    ///
    /// `Path` if `directory` is not empty and breaks FS-71, before anything is read. Later
    /// errors come from the iterator, which ends after the first.
    pub fn children(&mut self, directory: &[u8]) -> Result<Children<'_, 'keys, S>, ReadError> {
        let prefix = directory_prefix(directory)?;
        Ok(Children {
            iter: self.iter_from(&prefix),
            prefix,
            last: None,
            done: false,
        })
    }

    /// Every entry below `directory` (`b""` is the whole index), not the directory's own, in
    /// path order, read lazily with memory of at most 16 nodes (one path through the tree; a node
    /// is at most 2 MiB, FS-95).
    ///
    /// # Errors
    ///
    /// As [`children`](Self::children).
    pub fn walk(&mut self, directory: &[u8]) -> Result<Walk<'_, 'keys, S>, ReadError> {
        let prefix = directory_prefix(directory)?;
        Ok(Walk {
            iter: self.iter_from(&prefix),
            prefix,
            done: false,
        })
    }
}

/// What every path below `directory` starts with: the directory and a slash, or nothing for the
/// root.
fn directory_prefix(directory: &[u8]) -> Result<Vec<u8>, FormatError> {
    if directory.is_empty() {
        return Ok(Vec::new());
    }
    validate_path(directory)?;
    Ok([directory, b"/"].concat())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    use crypthix_types::format_error::FormatError;

    use super::*;
    use crate::blob::seal_meta_blob;
    use crate::index::test_support::{build, dir, file, index_key, link, reader, ring};
    use crate::index::{EntryKind, ListedChild};
    use crate::table::test_support::bstr;
    use crate::tree::TreeEntry;
    use crate::tree::test_support::{ChildSpec, Store, inner_cbor};

    const MERKLE: ReadError = ReadError::Format(FormatError::Merkle);
    const BINDING: ReadError = ReadError::Format(FormatError::Binding);
    const PATH: ReadError = ReadError::Format(FormatError::Path);

    fn paths<E>(
        items: impl Iterator<Item = Result<E, ReadError>>,
        name: fn(&E) -> String,
    ) -> Vec<String> {
        items.map(|item| name(&item.expect("reads"))).collect()
    }

    fn walked(entry: &IndexEntry) -> String {
        String::from_utf8(entry.path().as_bytes().to_vec()).expect("text")
    }

    fn listed(child: &ListedChild) -> String {
        let text = String::from_utf8(child.path().as_bytes().to_vec()).expect("text");
        match child {
            ListedChild::Entry(_) => text,
            ListedChild::Implied(_) => format!("{text} (implied)"),
        }
    }

    /// The names where byte order puts other names between a directory and its children.
    fn tricky() -> Vec<IndexEntry> {
        vec![
            dir("a"),
            file("a-b", 1),
            file("a.txt", 2),
            dir("a/b"),
            file("a/b/c", 3),
            file("a/b-x", 4),
            file("a/c", 5),
            file("a0", 6),
            link("b", b"../a"),
            dir("e"),
        ]
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_lookup_finds_every_kind_and_a_miss_is_an_ordinary_result() {
        let keys = ring();
        let store = Store::default();
        let entries = tricky();
        let root = build(&store, &entries, 3);
        let mut tree = reader(&store, root, &keys, 3);
        for entry in &entries {
            assert_eq!(tree.entry(entry.path().as_bytes()), Ok(Some(entry.clone())));
        }
        for missing in ["", "a/", "a/d", "A", "a-", "a/b/", "zz", "a/b/c/d"] {
            let result = tree.entry(missing.as_bytes());
            if missing.is_empty() || missing.ends_with('/') {
                assert_eq!(result, Err(PATH), "{missing:?}");
            } else {
                assert_eq!(result, Ok(None), "{missing:?}");
            }
        }
        let Some(entry) = tree.entry(b"b").expect("reads") else {
            panic!("the link is there")
        };
        assert!(matches!(entry.kind(), EntryKind::Symlink(target) if target.as_bytes() == b"../a"));
    }

    #[test]
    fn a_bad_path_is_refused_before_anything_is_read() {
        let keys = ring();
        let store = Store::default();
        let root = build(&store, &tricky(), 3);
        let mut tree = reader(&store, root, &keys, 3);
        store.fetches.set(0);
        for bad in [
            &b""[..],
            b"/a",
            b"a/",
            b"a//b",
            b"a/./b",
            b"a/../b",
            b"a\0b",
            &[b'a'; 256],
        ] {
            assert_eq!(tree.entry(bad), Err(PATH), "{bad:?}");
        }
        assert_eq!(tree.children(b"a//b").map(|_| ()), Err(PATH));
        assert_eq!(tree.walk(b"/a").map(|_| ()), Err(PATH));
        assert_eq!(store.fetches.get(), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn children_and_walks_are_right_where_other_names_sort_between_a_directory_and_its_children() {
        let keys = ring();
        for fanout in [2, 3, 4096] {
            let store = Store::default();
            let root = build(&store, &tricky(), fanout);
            let mut tree = reader(&store, root, &keys, fanout);
            // The whole index in byte order: "-" and "." sort before "/", "0" after it.
            assert_eq!(
                paths(tree.walk(b"").expect("opens"), walked),
                [
                    "a", "a-b", "a.txt", "a/b", "a/b-x", "a/b/c", "a/c", "a0", "b", "e"
                ],
                "fanout {fanout}"
            );
            assert_eq!(
                paths(tree.children(b"").expect("opens"), listed),
                ["a", "a-b", "a.txt", "a0", "b", "e"],
                "fanout {fanout}"
            );
            assert_eq!(
                paths(tree.children(b"a").expect("opens"), listed),
                ["a/b", "a/b-x", "a/c"]
            );
            assert_eq!(
                paths(tree.walk(b"a").expect("opens"), walked),
                ["a/b", "a/b-x", "a/b/c", "a/c"]
            );
            assert_eq!(
                paths(tree.children(b"a/b").expect("opens"), listed),
                ["a/b/c"]
            );
            assert_eq!(paths(tree.walk(b"a/b").expect("opens"), walked), ["a/b/c"]);
            // A file, a link and a missing path have nothing below them; "a-b" is not below "a".
            for nothing in ["a-b", "b", "e", "zz", "a/c"] {
                assert_eq!(
                    tree.children(nothing.as_bytes()).expect("opens").count(),
                    0,
                    "{nothing}"
                );
                assert_eq!(
                    tree.walk(nothing.as_bytes()).expect("opens").count(),
                    0,
                    "{nothing}"
                );
            }
        }
    }

    #[test]
    fn a_directory_that_has_entries_below_it_and_none_of_its_own_is_shown() {
        let keys = ring();
        let store = Store::default();
        let entries = vec![
            file("x/y/z", 1),
            file("x/y/w", 2),
            file("x-1", 3),
            file("x/k", 4),
        ];
        let root = build(&store, &entries, 3);
        let mut tree = reader(&store, root, &keys, 3);
        assert_eq!(
            paths(tree.children(b"").expect("opens"), listed),
            ["x-1", "x (implied)"]
        );
        assert_eq!(
            paths(tree.children(b"x").expect("opens"), listed),
            ["x/k", "x/y (implied)"]
        );
        assert_eq!(
            paths(tree.children(b"x/y").expect("opens"), listed),
            ["x/y/w", "x/y/z"]
        );
        // A file with entries below it is tolerated: format 0 has no rule against it.
        let store = Store::default();
        let root = build(&store, &[file("f", 1), file("f/g", 2)], 3);
        let mut tree = reader(&store, root, &keys, 3);
        assert_eq!(paths(tree.children(b"").expect("opens"), listed), ["f"]);
        assert_eq!(paths(tree.walk(b"f").expect("opens"), walked), ["f/g"]);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_listing_jumps_past_what_lies_below_a_child_and_reads_a_few_nodes() {
        let keys = ring();
        let store = Store::default();
        let mut entries = vec![dir("d"), dir("e"), file("c", 1)];
        entries.extend((0..300).map(|n| file(&format!("d/f{n:03}"), 1)));
        entries.extend((0..300).map(|n| file(&format!("e/f{n:03}"), 1)));
        let root = build(&store, &entries, 4);
        let nodes = store.len();
        let mut tree = reader(&store, root, &keys, 4);
        store.fetches.set(0);
        assert_eq!(
            paths(tree.children(b"").expect("opens"), listed),
            ["c", "d", "e"]
        );
        assert!(
            store.fetches.get() < nodes / 5,
            "{} fetches of {nodes} nodes",
            store.fetches.get()
        );
        // The first of a million-entry directory costs one path, not the directory.
        store.fetches.set(0);
        assert_eq!(
            tree.walk(b"e")
                .expect("opens")
                .next()
                .map(|e| walked(&e.expect("reads"))),
            Some("e/f000".to_owned())
        );
        assert!(store.fetches.get() <= 8, "{}", store.fetches.get());
    }

    /// A leaf of the given entries, as CBOR.
    fn leaf_cbor(entries: &[IndexEntry]) -> Vec<u8> {
        let mut encoder = crypthix_types::cbor::Encoder::new();
        encoder
            .map(|map| {
                map.entry(-1, |e| {
                    e.uint(0);
                    Ok(())
                })?;
                map.entry(-2, |e| {
                    e.array(|e| {
                        for entry in entries {
                            entry.write(e)?;
                        }
                        Ok(())
                    })
                })
            })
            .expect("encodes");
        encoder
            .finish(&crypthix_types::cbor::Limits::FORMAT_0)
            .expect("one item")
    }

    fn seal(store: &Store, cbor: &[u8]) -> crate::table::BlobRef {
        store.put(seal_meta_blob(&index_key(), cbor).expect("seals"))
    }

    #[test]
    fn a_dropped_entry_is_an_error_and_never_a_miss() {
        let keys = ring();
        let store = Store::default();
        let all = [file("a", 1), file("b", 2), file("c", 3)];
        let left = seal(&store, &leaf_cbor(&all[..1]));
        // The right leaf lacks "c" but its parent still counts 2.
        let right = seal(&store, &leaf_cbor(&all[1..2]));
        let specs: Vec<ChildSpec> = vec![(b"a".to_vec(), left, 1), (b"b".to_vec(), right, 2)];
        let root = crate::tree::TreeRoot::new(seal(&store, &inner_cbor(1, &specs)), 1, 3);
        let mut tree = reader(&store, root, &keys, 4096);
        assert_eq!(tree.entry(b"b"), Err(MERKLE));
        assert_eq!(tree.entry(b"c"), Err(MERKLE), "the miss is not trusted");
        assert_eq!(tree.entry(b"zz"), Err(MERKLE));
        assert_eq!(tree.walk(b"").expect("opens").last(), Some(Err(MERKLE)));
        // The same entry dropped from the only leaf, with the root count of the full tree.
        let one = crate::tree::TreeRoot::new(seal(&store, &leaf_cbor(&all[..2])), 0, 3);
        let mut tree = reader(&store, one, &keys, 4096);
        assert_eq!(tree.entry(b"c"), Err(MERKLE));
        assert_eq!(tree.children(b"").expect("opens").last(), Some(Err(MERKLE)));
    }

    #[test]
    fn a_path_pointed_at_another_object_is_a_binding_error() {
        let keys = ring();
        let store = Store::default();
        let honest = [file("a", 1), file("b", 2)];
        let root = build(&store, &honest, 4096);
        // The backend swaps the leaf for another sealed leaf where "b" names another object.
        let forged = seal(&store, &leaf_cbor(&[file("a", 1), file("b", 9)]));
        let forged_bytes = store.take(&forged);
        store.tamper(&root.reference, |bytes| *bytes = forged_bytes);
        let mut tree = reader(&store, root, &keys, 4096);
        assert_eq!(tree.entry(b"b"), Err(BINDING));
        assert_eq!(tree.walk(b"").expect("opens").next(), Some(Err(BINDING)));
    }

    #[test]
    fn a_bad_path_where_it_is_only_the_first_key_of_a_child_is_a_path_error() {
        let keys = ring();
        let store = Store::default();
        let leaf = seal(&store, &leaf_cbor(&[file("a", 1)]));
        for bad in [&b"a//b"[..], b"", b"/a", b"a/..", b"a\0"] {
            let specs: Vec<ChildSpec> = vec![(bad.to_vec(), leaf, 1)];
            let root = crate::tree::TreeRoot::new(seal(&store, &inner_cbor(1, &specs)), 1, 1);
            let mut tree = reader(&store, root, &keys, 4096);
            assert_eq!(tree.entry(b"a"), Err(PATH), "{bad:?}");
            assert_eq!(
                tree.walk(b"").expect("opens").next(),
                Some(Err(PATH)),
                "{bad:?}"
            );
        }
        // The same node is fine with a valid first key that matches its child.
        let specs: Vec<ChildSpec> = vec![(b"a".to_vec(), leaf, 1)];
        let root = crate::tree::TreeRoot::new(seal(&store, &inner_cbor(1, &specs)), 1, 1);
        assert!(
            reader(&store, root, &keys, 4096)
                .entry(b"a")
                .expect("reads")
                .is_some()
        );
    }

    #[test]
    fn a_path_in_a_leaf_is_checked_where_it_is_read() {
        let keys = ring();
        let store = Store::default();
        // A leaf whose entry has a path with an empty component, written by hand.
        let cbor = crate::table::test_support::map(&[
            (-1, crate::table::test_support::uint(0)),
            (
                -2,
                crate::table::test_support::array(&[crate::table::test_support::map(&[
                    (-1, bstr(b"a//b")),
                    (-2, crate::table::test_support::uint(2)),
                ])]),
            ),
        ]);
        let root = crate::tree::TreeRoot::new(seal(&store, &cbor), 0, 1);
        let mut tree = reader(&store, root, &keys, 4096);
        assert_eq!(tree.entry(b"a"), Err(PATH));
    }

    #[test]
    fn errors_and_debug_output_carry_no_path() {
        let keys = ring();
        let store = Store::default();
        let root = build(
            &store,
            &[file("SECRET-dir/SECRET-file", 1), dir("SECRET-dir")],
            4096,
        );
        store.tamper(&root.reference, |bytes| bytes[60] ^= 1);
        let mut tree = reader(&store, root, &keys, 4096);
        let error = tree.entry(b"SECRET-dir/SECRET-file").expect_err("tampered");
        let mut shown = format!("{error:?} {error}");
        let listing = tree.children(b"SECRET-dir").expect("opens").next();
        write!(shown, "{listing:?}").expect("writes");
        assert!(!shown.contains("SECRET"), "{shown}");
        let bad = tree.entry(b"SECRET//x").expect_err("bad path");
        assert!(!format!("{bad:?} {bad}").contains("SECRET"));
    }

    mod model {
        use proptest::collection::btree_set;
        use proptest::prelude::*;

        use super::*;

        const NAMES: [&str; 8] = ["a", "b", "a-b", "a.b", "a0", "-", "0", "b-"];

        /// A set of paths in which some parents have no entry of their own (implied directories).
        fn index() -> impl Strategy<Value = BTreeMap<Vec<u8>, IndexEntry>> {
            btree_set(proptest::collection::vec(0..NAMES.len(), 1..4), 0..40).prop_map(|set| {
                let mut out: BTreeMap<Vec<u8>, IndexEntry> = BTreeMap::new();
                let mut n = 0u8;
                for components in set {
                    let names: Vec<&str> = components.iter().map(|i| NAMES[*i]).collect();
                    for end in 1..=names.len() {
                        let text = names[..end].join("/");
                        n = n.wrapping_add(1).max(1);
                        if end < names.len() && n.is_multiple_of(4) {
                            continue;
                        }
                        let entry = if end == names.len() && !n.is_multiple_of(3) {
                            file(&text, n)
                        } else {
                            dir(&text)
                        };
                        out.entry(text.into_bytes()).or_insert(entry);
                    }
                }
                out
            })
        }

        proptest! {
            #[test]
            #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
            fn lookups_listings_and_walks_match_a_sorted_map(
                model in index(),
                fanout in 2usize..6,
                probes in proptest::collection::vec(proptest::collection::vec(0..NAMES.len(), 1..4), 0..20),
            ) {
                let keys = ring();
                let store = Store::default();
                let entries: Vec<IndexEntry> = model.values().cloned().collect();
                let root = build(&store, &entries, fanout);
                let mut tree = reader(&store, root, &keys, fanout);
                // Lookups, present and not.
                for probe in probes {
                    let text = probe.iter().map(|i| NAMES[*i]).collect::<Vec<_>>().join("/");
                    prop_assert_eq!(
                        tree.entry(text.as_bytes()).expect("reads"),
                        model.get(text.as_bytes()).cloned()
                    );
                }
                // Every directory in the model, and the root.
                let mut directories: BTreeSet<Vec<u8>> = BTreeSet::from([Vec::new()]);
                for key in model.keys() {
                    for (at, byte) in key.iter().enumerate() {
                        if *byte == b'/' {
                            directories.insert(key[..at].to_vec());
                        }
                    }
                    directories.insert(key.clone());
                }
                for directory in directories {
                    let prefix: Vec<u8> = if directory.is_empty() {
                        Vec::new()
                    } else {
                        [directory.clone(), b"/".to_vec()].concat()
                    };
                    let below: Vec<&IndexEntry> = model
                        .iter()
                        .filter(|(key, _)| key.starts_with(&prefix) && key.len() > prefix.len())
                        .map(|(_, entry)| entry)
                        .collect();
                    let walked_paths: Vec<Vec<u8>> = tree
                        .walk(&directory)
                        .expect("opens")
                        .map(|e| e.expect("reads").path().as_bytes().to_vec())
                        .collect();
                    let want: Vec<Vec<u8>> = below.iter().map(|e| e.path().as_bytes().to_vec()).collect();
                    prop_assert_eq!(&walked_paths, &want);
                    let children: Vec<Vec<u8>> = tree
                        .children(&directory)
                        .expect("opens")
                        .map(|c| c.expect("reads").path().as_bytes().to_vec())
                        .collect();
                    // A child with no entry of its own comes where its first descendant is.
                    let mut direct: Vec<Vec<u8>> = Vec::new();
                    for key in &want {
                        let rest = &key[prefix.len()..];
                        let child = match rest.iter().position(|byte| *byte == b'/') {
                            Some(at) => key[..prefix.len() + at].to_vec(),
                            None => key.clone(),
                        };
                        if !direct.contains(&child) {
                            direct.push(child);
                        }
                    }
                    prop_assert_eq!(children, direct);
                }
            }
        }
    }
}

//! What a writer may put in an index: parents, files with entries below them, removal.
//!
//! FS-96: an index a writer makes holds a directory entry for every proper ancestor of every
//! entry, so a file never has entries below it, and a directory entry is removed only when
//! nothing remains below it (a directory with contents goes with all of its entries in one
//! change, and a rename is the removal of the old paths and the entries of the new ones, with
//! the same file entries, in one change). Readers do not check these rules.

use std::collections::HashSet;

use crypthix_types::format_error::FormatError;

use crate::error::{ReadError, WriteError};
use crate::index::window::Window;
use crate::index::{EntryKind, IndexEntry};
use crate::table::BlobRef;
use crate::tree::change_feed::ChangeFeed;
use crate::tree::{NodeSource, RebuildError, TreeReader};

/// The proper ancestors of `path`, shortest first: `a/b/c` has `a` and `a/b`.
fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'/')
        .map(|(at, _)| &path[..at])
}

/// Checks the entries of a whole index, in path order, as a builder takes them: every ancestor
/// of an entry must be a directory entry that came before it. Returns `Path` for the first
/// entry that breaks it.
#[derive(Default)]
pub(crate) struct BuildCheck {
    directories: HashSet<Vec<u8>>,
}

impl BuildCheck {
    pub(crate) fn check(&mut self, entry: &IndexEntry) -> Result<(), FormatError> {
        let path = entry.path().as_bytes();
        if let Some(parent) = ancestors(path).last()
            && !self.directories.contains(parent)
        {
            return Err(FormatError::Path);
        }
        if matches!(entry.kind(), EntryKind::Directory) {
            self.directories.insert(path.to_vec());
        }
        Ok(())
    }
}

/// Whether `path` is a directory once the changes are applied to `old`.
fn is_directory<S: NodeSource<BlobRef>>(
    old: &mut TreeReader<'_, IndexEntry, BlobRef, S>,
    changes: &dyn ChangeFeed<IndexEntry>,
    path: &[u8],
) -> Result<bool, ReadError> {
    let entry = match changes.change_at(path)? {
        Some(change) => change,
        None => old.get(path)?,
    };
    Ok(entry.is_some_and(|entry| matches!(entry.kind(), EntryKind::Directory)))
}

/// Whether any entry below `directory` is left once the changes are applied to `old`. The base
/// entries are read through `window`, so a run of directories in path order costs a batch for
/// each 64 entries it passes.
fn survivors_below<S: NodeSource<BlobRef>>(
    old: &mut TreeReader<'_, IndexEntry, BlobRef, S>,
    changes: &dyn ChangeFeed<IndexEntry>,
    window: &mut Window,
    directory: &[u8],
) -> Result<bool, ReadError> {
    let mut prefix = directory.to_vec();
    prefix.push(b'/');
    if changes.put_below(&prefix)? {
        return Ok(true);
    }
    let mut from = prefix.clone();
    loop {
        let found = window.first_from(&from, &mut |start, max| {
            old.iter_from(start).take(max).collect()
        })?;
        let Some(entry) = found else {
            return Ok(false);
        };
        let key = entry.path().as_bytes();
        if !key.starts_with(&prefix) {
            return Ok(false);
        }
        // An entry below that is changed is either counted above (put) or gone (removed); one
        // that a change names and leaves as the base has it (a moved range that shows it as it
        // was) is still there.
        match changes.change_at(key)? {
            None => return Ok(true),
            Some(Some(now)) if now == *entry => return Ok(true),
            Some(_) => {}
        }
        from = key.to_vec();
        from.push(0);
    }
}

/// Checks that applying the changes to `old` leaves every changed path with a directory for each
/// ancestor, and nothing below a path that is gone or is not a directory. The changes are read
/// as a stream, in path order, so the ancestors the last path had are known to be directories
/// for the next one and nothing the size of the changes is held.
pub(crate) fn check_changes<S: NodeSource<BlobRef>>(
    old: &mut TreeReader<'_, IndexEntry, BlobRef, S>,
    changes: &dyn ChangeFeed<IndexEntry>,
) -> Result<(), RebuildError> {
    let mut known: Vec<Vec<u8>> = Vec::new();
    let mut window = Window::default();
    for item in changes.stream() {
        let (path, change) = item?;
        let leaves_directory =
            matches!(&change, Some(entry) if matches!(entry.kind(), EntryKind::Directory));
        if change.is_some() {
            let mut depth = 0;
            for ancestor in ancestors(&path) {
                if known.get(depth).is_none_or(|checked| checked != ancestor) {
                    known.truncate(depth);
                    if !is_directory(old, changes, ancestor)? {
                        return Err(WriteError::Format(FormatError::Path).into());
                    }
                    known.push(ancestor.to_vec());
                }
                depth += 1;
            }
            known.truncate(depth);
        }
        if !leaves_directory && survivors_below(old, changes, &mut window, &path)? {
            return Err(WriteError::Format(FormatError::Path).into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::seal_meta_blob;
    use crate::error::WriteError;
    use crate::index::test_support::{build, dir, file, index_key, link, path, reader, ring};
    use crate::index::{IndexChanges, build_index, rebuild_index};
    use crate::tree::test_support::Store;

    fn built(entries: &[IndexEntry]) -> (Store, crate::tree::TreeRoot<BlobRef>) {
        let store = Store::default();
        let root = build(&store, entries, 4096);
        (store, root)
    }

    fn apply(
        old: &[IndexEntry],
        edit: impl FnOnce(&mut IndexChanges),
    ) -> Result<(), crate::tree::RebuildError> {
        let (store, root) = built(old);
        let keys = ring();
        let mut tree = reader(&store, root, &keys, 4096);
        let mut changes = IndexChanges::new();
        edit(&mut changes);
        let key = index_key();
        rebuild_index(
            &mut tree,
            changes,
            |_level: u8, cbor: &[u8]| Ok(store.put(seal_meta_blob(&key, cbor)?)),
            key.split_key(),
        )
        .map(|_| ())
    }

    fn refused(result: Result<(), crate::tree::RebuildError>) {
        assert_eq!(
            result,
            Err(crate::tree::RebuildError::Write(WriteError::Format(
                FormatError::Path
            )))
        );
    }

    /// A feed whose only answer is that the key it is asked about is dirty and holds what the
    /// base holds (a folder's entry that a moved range shows as it was).
    struct Unchanged(IndexEntry);

    impl crate::tree::change_feed::ChangeFeed<IndexEntry> for Unchanged {
        fn stream(&self) -> crate::tree::change_feed::Stream<'_, IndexEntry> {
            Box::new(std::iter::empty())
        }

        fn change_at(&self, key: &[u8]) -> Result<Option<Option<IndexEntry>>, ReadError> {
            Ok((key == self.0.path().as_bytes()).then(|| Some(self.0.clone())))
        }

        fn put_below(&self, _prefix: &[u8]) -> Result<bool, ReadError> {
            Ok(false)
        }

        fn exact(&self) -> bool {
            false
        }
    }

    /// An entry below the directory that the feed names but leaves as the base has it survives:
    /// it is neither put (`put_below` does not see it) nor gone, so a removal of its directory
    /// must be refused.
    #[test]
    fn an_entry_named_by_a_change_that_leaves_it_as_it_was_survives() {
        let below = file("d/x", 1);
        let (store, root) = built(&[dir("d"), below.clone()]);
        let keys = ring();
        let mut tree = reader(&store, root, &keys, 4096);
        let feed = Unchanged(below);
        let mut window = Window::default();
        assert!(survivors_below(&mut tree, &feed, &mut window, b"d").expect("reads"));
    }

    #[test]
    fn a_built_index_needs_every_parent_as_a_directory_before_its_children() {
        let ok = vec![
            dir("a"),
            dir("a/b"),
            file("a/b/c", 1),
            file("a-x", 2),
            file("z", 3),
        ];
        let mut sorted = ok.clone();
        sorted.sort_by(|x, y| crate::tree::TreeEntry::key(x).cmp(&crate::tree::TreeEntry::key(y)));
        assert!(build_index(sorted, &index_key()).is_ok());
        for bad in [
            vec![file("a/b", 1)],
            vec![dir("a"), file("a/b/c", 1)],
            vec![file("a", 1), file("a/b", 2)],
            vec![link("a", b"t"), file("a/b", 2)],
        ] {
            assert_eq!(
                build_index(bad, &index_key()).map(|_| ()),
                Err(WriteError::Format(FormatError::Path))
            );
        }
        assert!(build_index(Vec::new(), &index_key()).is_ok());
    }

    #[test]
    fn a_new_path_needs_its_parents_in_the_index_or_the_same_change() {
        refused(apply(&[], |c| c.put(file("a/b", 1))));
        refused(apply(&[dir("a")], |c| c.put(file("a/b/c", 1))));
        assert!(apply(&[dir("a")], |c| c.put(file("a/b", 1))).is_ok());
        assert!(
            apply(&[], |c| {
                c.put(dir("a"));
                c.put(dir("a/b"));
                c.put(file("a/b/c", 1));
            })
            .is_ok()
        );
        // A parent removed in the same change does not count.
        refused(apply(&[dir("a")], |c| {
            c.remove(&path("a"));
            c.put(file("a/b", 1));
        }));
    }

    #[test]
    fn a_file_or_link_has_no_entries_below_it() {
        refused(apply(&[file("f", 1)], |c| c.put(file("f/g", 2))));
        refused(apply(&[link("l", b"t")], |c| c.put(file("l/g", 2))));
        // A directory becoming a file while entries stay below it.
        refused(apply(&[dir("d"), file("d/x", 1)], |c| c.put(file("d", 2))));
        // A file becoming a directory is fine; so is a directory with nothing below becoming a file.
        assert!(apply(&[file("f", 1)], |c| c.put(dir("f"))).is_ok());
        assert!(apply(&[dir("d")], |c| c.put(file("d", 2))).is_ok());
        // Replacing the file and adding below it in one change.
        assert!(
            apply(&[file("f", 1)], |c| {
                c.put(dir("f"));
                c.put(file("f/g", 2));
            })
            .is_ok()
        );
        refused(apply(&[], |c| {
            c.put(file("f", 1));
            c.put(file("f/g", 2));
        }));
    }

    /// The directories a path was found to have are not taken for the next path's: a path after
    /// one with another parent at the same depth has that parent checked too.
    #[test]
    fn the_parents_of_each_path_are_checked_and_not_those_of_the_path_before() {
        let old = [dir("a"), file("z", 1)];
        assert!(apply(&old, |c| c.put(file("a/x", 2))).is_ok());
        // `b` does not exist, `z` is a file: each is refused after a path with a good parent.
        refused(apply(&old, |c| {
            c.put(file("a/x", 2));
            c.put(file("b/y", 3));
        }));
        refused(apply(&old, |c| {
            c.put(file("a/x", 2));
            c.put(file("z/y", 3));
        }));
        // Two parents of one path at depths 0 and 1, the second missing, after a path that has
        // the first.
        refused(apply(&old, |c| {
            c.put(file("a/x", 2));
            c.put(file("a/m/n", 3));
        }));
        assert!(
            apply(&old, |c| {
                c.put(dir("b"));
                c.put(file("a/x", 2));
                c.put(file("b/y", 3));
            })
            .is_ok()
        );
    }

    #[test]
    fn a_directory_is_removed_only_with_everything_below_it() {
        let old = [
            dir("d"),
            dir("d/e"),
            file("d/e/f", 1),
            file("d/g", 2),
            file("z", 3),
        ];
        refused(apply(&old, |c| c.remove(&path("d"))));
        refused(apply(&old, |c| {
            c.remove(&path("d"));
            c.remove(&path("d/g"));
        }));
        assert!(
            apply(&old, |c| {
                for p in ["d", "d/e", "d/e/f", "d/g"] {
                    c.remove(&path(p));
                }
            })
            .is_ok()
        );
        // A file with nothing below it goes alone; a sibling named like a prefix is not below.
        assert!(
            apply(&[dir("a"), file("a-b", 1), file("a/c", 2)], |c| c
                .remove(&path("a-b")))
            .is_ok()
        );
        refused(apply(&[dir("a"), file("a/c", 2)], |c| c.remove(&path("a"))));
    }

    #[test]
    fn a_rename_of_a_directory_is_its_removal_and_the_same_entries_elsewhere() {
        let old = [dir("d"), file("d/f", 1), dir("e")];
        assert!(
            apply(&old, |c| {
                c.remove(&path("d"));
                c.remove(&path("d/f"));
                c.put(dir("e/d"));
                c.put(file("e/d/f", 1));
            })
            .is_ok()
        );
        // Forgetting the new directory's own entry, or a new parent, is refused.
        refused(apply(&old, |c| {
            c.remove(&path("d"));
            c.remove(&path("d/f"));
            c.put(file("e/d/f", 1));
        }));
        refused(apply(&old, |c| {
            c.remove(&path("d"));
            c.remove(&path("d/f"));
            c.put(dir("x/d"));
        }));
    }
}

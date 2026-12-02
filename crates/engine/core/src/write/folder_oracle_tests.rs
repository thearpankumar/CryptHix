//! The final check of a removal or rename of a folder does not trust the overlay: it works the
//! entries out again with a plain function that shares no overlay code (FS-88). An overlay that
//! loses one removal or one move still stops the commit.

use crypthix_testkit::MemoryBackend;
use crypthix_types::format_error::FormatError;

use crate::blob::ObjectClass;
use crate::error::WriteError;
use crate::root::{LastAccepted, OpenedRoot};
use crate::test_vault::{TestVault, committed, path, put_owned, shard_count};
use crate::write::overlay::BREAK;
use crate::write::{Base, Change};

fn world() -> (TestVault, MemoryBackend, OpenedRoot) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let mut changes: Vec<Change<'static>> = (0..12)
        .map(|n| put_owned(&format!("a/f{n:02}"), ObjectClass::Ordinary, vec![n; 40]))
        .collect();
    changes
        .extend((0..3).map(|n| put_owned(&format!("b/g{n}"), ObjectClass::Ordinary, vec![9; 40])));
    let root = vault.open_root(
        &committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        ),
        &LastAccepted::Nothing,
    );
    (vault, backend, root)
}

fn commit_with(
    broken: (bool, bool, bool),
    changes: Vec<Change<'static>>,
) -> (Result<(), WriteError>, usize, usize) {
    let (vault, backend, root) = world();
    let before = shard_count(&backend);
    let roots = backend.files().len();
    BREAK.with(|flag| flag.set(broken));
    let outcome = vault.commit_to(&backend, Base::After(&root), changes);
    BREAK.with(|flag| flag.set((false, false, false)));
    let put_root = backend.files().len() - roots - (shard_count(&backend) - before);
    (
        outcome.map(|_| ()),
        shard_count(&backend) - before,
        put_root,
    )
}

/// The final check refuses with `Binding` and no root is put.
fn refused(broken: (bool, bool, bool), changes: Vec<Change<'static>>) {
    let (outcome, _, roots) = commit_with(broken, changes);
    assert_eq!(outcome, Err(WriteError::Format(FormatError::Binding)));
    assert_eq!(roots, 0, "no root was put");
}

/// An overlay that loses the removal of a folder: the edit and the check that reads the same
/// overlay agree that nothing changed, and only an evaluation of its own sees the folder stay.
#[test]
fn an_overlay_that_loses_a_removal_stops_the_commit() {
    refused((true, false, false), vec![Change::RemoveTree(path("a"))]);
}

/// The same for a move.
#[test]
fn an_overlay_that_loses_a_move_stops_the_commit() {
    refused(
        (false, true, false),
        vec![Change::Rename {
            from: path("a"),
            to: path("c"),
        }],
    );
}

/// A removal of a folder inside other changes, a single removal beside it.
#[test]
fn an_overlay_that_loses_a_removal_among_other_changes_stops_the_commit() {
    refused(
        (true, false, false),
        vec![
            Change::Remove(path("b/g1")),
            Change::RemoveTree(path("a")),
            put_owned("a/new", ObjectClass::Ordinary, vec![1; 40]),
        ],
    );
}

/// With the overlay whole, the same changes commit: the evaluation agrees with it.
#[test]
fn the_same_changes_commit_with_the_overlay_whole() {
    for changes in [
        vec![Change::RemoveTree(path("a"))],
        vec![Change::Rename {
            from: path("a"),
            to: path("c"),
        }],
        vec![
            Change::Remove(path("b/g1")),
            Change::RemoveTree(path("a")),
            put_owned("a/new", ObjectClass::Ordinary, vec![1; 40]),
        ],
        vec![
            Change::Rename {
                from: path("a"),
                to: path("c/d"),
            },
            Change::Rename {
                from: path("c/d"),
                to: path("a"),
            },
            Change::Remove(path("a/f01")),
        ],
    ] {
        let (outcome, _, _) = commit_with((false, false, false), changes);
        assert_eq!(outcome, Ok(()));
    }
}

/// An overlay that loses an entry put beside a folder change: the places the removals and moves
/// start from do not cover it, the commit's own record of what it put does.
#[test]
fn an_overlay_that_loses_a_put_beside_a_folder_change_stops_the_commit() {
    refused(
        (false, false, true),
        vec![
            Change::RemoveTree(path("b")),
            put_owned("c/new", ObjectClass::Ordinary, vec![2; 40]),
        ],
    );
}

/// The feed of changes the final check reads is checked on every key it names and every key it
/// is asked about, so a change the overlay invents, or a removal it makes of an unrelated key,
/// is refused even where no removal or move of a folder starts.
#[test]
fn the_feed_is_checked_on_every_key_it_names_or_is_asked_about() {
    use std::collections::BTreeMap;

    use crate::index::IndexEntry;
    use crate::read::IndexChangeset;
    use crate::write::folder_oracle::{Oracle, OracleChangeset, Step};

    let mut oracle = Oracle::default();
    oracle.record(Step::RemoveTree(b"a".to_vec()));
    let invented = IndexEntry::directory(path("z"));
    // The overlay names a key that no change put.
    let lies: BTreeMap<Vec<u8>, Option<IndexEntry>> =
        BTreeMap::from([(b"z".to_vec(), Some(invented))]);
    let checked = OracleChangeset {
        inner: &lies,
        oracle: &oracle,
    };
    let feed = checked.feed(None);
    assert!(feed.stream().any(|item| item.is_err()));
    assert!(feed.change_at(b"z").is_err());
    // It says nothing about a key the changes remove.
    let silent: BTreeMap<Vec<u8>, Option<IndexEntry>> = BTreeMap::new();
    let checked = OracleChangeset {
        inner: &silent,
        oracle: &oracle,
    };
    // Nothing to compare for "a/x" with no base: the base had no entry and none is expected.
    assert!(checked.feed(None).change_at(b"a/x").is_ok());
    // A change that is the right one passes.
    let removal: BTreeMap<Vec<u8>, Option<IndexEntry>> = BTreeMap::from([(b"a/x".to_vec(), None)]);
    let checked = OracleChangeset {
        inner: &removal,
        oracle: &oracle,
    };
    assert!(checked.feed(None).stream().all(|item| item.is_ok()));
}

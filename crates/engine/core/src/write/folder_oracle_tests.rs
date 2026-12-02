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
    broken: (bool, bool),
    changes: Vec<Change<'static>>,
) -> (Result<(), WriteError>, usize, usize) {
    let (vault, backend, root) = world();
    let before = shard_count(&backend);
    let roots = backend.files().len();
    BREAK.with(|flag| flag.set(broken));
    let outcome = vault.commit_to(&backend, Base::After(&root), changes);
    BREAK.with(|flag| flag.set((false, false)));
    let put_root = backend.files().len() - roots - (shard_count(&backend) - before);
    (
        outcome.map(|_| ()),
        shard_count(&backend) - before,
        put_root,
    )
}

/// The final check refuses with `Binding` and no root is put.
fn refused(broken: (bool, bool), changes: Vec<Change<'static>>) {
    let (outcome, _, roots) = commit_with(broken, changes);
    assert_eq!(outcome, Err(WriteError::Format(FormatError::Binding)));
    assert_eq!(roots, 0, "no root was put");
}

/// An overlay that loses the removal of a folder: the edit and the check that reads the same
/// overlay agree that nothing changed, and only an evaluation of its own sees the folder stay.
#[test]
fn an_overlay_that_loses_a_removal_stops_the_commit() {
    refused((true, false), vec![Change::RemoveTree(path("a"))]);
}

/// The same for a move.
#[test]
fn an_overlay_that_loses_a_move_stops_the_commit() {
    refused(
        (false, true),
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
        (true, false),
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
        let (outcome, _, _) = commit_with((false, false), changes);
        assert_eq!(outcome, Ok(()));
    }
}

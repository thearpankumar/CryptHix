//! The final check against a commit whose edit of the index goes wrong while it applies a
//! removal or a rename of a folder (the seam of `tree::fault`): one seeded fault at a time, in
//! each kind of change, must stop the commit before the root is put, by the check alone
//! (FS-88). The changes of a folder are read as a stream of changes, so a fault here is a change
//! lost, replaced or added in the stream, an old root returned, a node stored that no link
//! reaches, or an old entry altered, swapped or invented in a new leaf.

use crypthix_testkit::MemoryBackend;
use crypthix_types::format_error::FormatError;
use crypthix_types::store_key::StoreKey;

use crate::blob::{MetaKind, ObjectClass};
use crate::error::WriteError;
use crate::index::SymlinkTarget;
use crate::root::{LastAccepted, OpenedRoot};
use crate::test_vault::{TestVault, committed, path, put_owned};
use crate::tree::NodeLimits;
use crate::tree::fault::{self, Fault};
use crate::write::{Base, Change};

const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

fn link(text: &str) -> Change<'static> {
    Change::PutSymlink {
        path: path(text),
        target: SymlinkTarget::try_new(b"t").expect("a target"),
    }
}

/// Files before and after the folder `d` in key order, and the folder: 50 links, a subfolder of
/// ten and a file with data.
fn history(vault: &TestVault) -> (MemoryBackend, OpenedRoot) {
    let backend = MemoryBackend::new();
    let mut changes: Vec<Change<'static>> = Vec::new();
    for i in 0..10u8 {
        changes.push(put_owned(
            &format!("a{i:03}"),
            ObjectClass::Ordinary,
            vec![i; 16],
        ));
        changes.push(put_owned(
            &format!("f{i:03}"),
            ObjectClass::Ordinary,
            vec![i; 16],
        ));
    }
    changes.extend((0..50).map(|i| link(&format!("d/s{i:03}"))));
    changes.extend((0..10).map(|i| link(&format!("d/sub/g{i}"))));
    changes.push(put_owned("d/data", ObjectClass::Ordinary, vec![7; 40]));
    let file = committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("the history commits"),
    );
    (backend, vault.open_root(&file, &LastAccepted::Nothing))
}

fn roots_stored(backend: &MemoryBackend) -> usize {
    backend
        .files()
        .keys()
        .filter(|key| matches!(key, StoreKey::Root(_)))
        .count()
}

/// The kinds of change of a folder, each as the list a commit is given, and whether it puts any
/// entry (a removal only puts none: a fault that adds or replaces a put has nothing to work on).
fn lists() -> Vec<(&'static str, Vec<Change<'static>>, bool)> {
    vec![
        ("remove", vec![Change::RemoveTree(path("d"))], false),
        (
            "rename",
            vec![Change::Rename {
                from: path("d"),
                to: path("e"),
            }],
            true,
        ),
        (
            "rename, then a removal inside and a put",
            vec![
                Change::Rename {
                    from: path("d"),
                    to: path("e"),
                },
                Change::RemoveTree(path("e/sub")),
                link("e/new"),
            ],
            true,
        ),
        (
            "a removal inside, then there and back",
            vec![
                Change::RemoveTree(path("d/sub")),
                Change::Rename {
                    from: path("d"),
                    to: path("e"),
                },
                Change::Rename {
                    from: path("e"),
                    to: path("d"),
                },
            ],
            false,
        ),
    ]
}

/// Each fault, one at a time, in each kind of change of a folder: the commit fails with a format
/// error and no root is put, unless the fault had nothing to work on, and then the commit is
/// the honest one and succeeds.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_fault_in_the_edit_of_a_folder_change_stops_the_commit_in_every_kind_of_change() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        let before = roots_stored(&backend);
        let mut stopped = 0;
        for (what, list, puts) in lists() {
            for fault_kind in [
                Fault::Lose,
                Fault::Replace,
                Fault::Add,
                Fault::OldRoot,
                Fault::PhantomNode,
                Fault::AlterKept,
                Fault::SwapKept,
                Fault::InventKept,
            ] {
                fault::disarm();
                fault::arm(MetaKind::Index, fault_kind);
                let backend = backend.clone();
                let changes: Vec<Change<'static>> = list.iter().map(duplicate).collect();
                let result = vault.commit_to(&backend, Base::After(&root), changes);
                let fired = !fault::is_armed(MetaKind::Index, fault_kind);
                fault::disarm();
                let works = match fault_kind {
                    Fault::Replace | Fault::Add => puts,
                    _ => true,
                };
                if works {
                    assert!(fired, "{what}, {fault_kind:?}: the fault never fired");
                    assert!(
                        matches!(result, Err(WriteError::Format(_))),
                        "{what}, {fault_kind:?}: {:?}",
                        result.map(|_| ())
                    );
                    assert_eq!(
                        roots_stored(&backend),
                        before,
                        "{what}, {fault_kind:?}: a root was put"
                    );
                    stopped += 1;
                } else {
                    assert!(
                        result.is_ok(),
                        "{what}, {fault_kind:?}: nothing to tamper with, so an honest commit: {:?}",
                        result.map(|_| ())
                    );
                }
            }
        }
        assert!(stopped >= 24, "{stopped} faults stopped");
    });
}

/// The check, and not the edit, is what stops a lost removal: an edit that loses the first change
/// of the stream leaves an entry of the removed folder in the new tree, which the lookup of that
/// change finds (`Binding`); the count would also be wrong (`Merkle`), and a root that still
/// holds the folder is never put.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_lost_removal_leaves_an_entry_of_the_removed_folder_and_is_binding() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        fault::disarm();
        fault::arm(MetaKind::Index, Fault::Lose);
        let backend = backend.clone();
        let result = vault.commit_to(
            &backend,
            Base::After(&root),
            vec![Change::RemoveTree(path("d"))],
        );
        fault::disarm();
        assert!(
            matches!(result, Err(WriteError::Format(FormatError::Binding))),
            "{:?}",
            result.map(|_| ())
        );
    });
}

/// `Change` holds a source that cannot be cloned: the lists here hold none, so they are rebuilt.
fn duplicate(change: &Change<'static>) -> Change<'static> {
    match change {
        Change::RemoveTree(p) => Change::RemoveTree(p.clone()),
        Change::Rename { from, to } => Change::Rename {
            from: from.clone(),
            to: to.clone(),
        },
        Change::PutSymlink { path, target } => Change::PutSymlink {
            path: path.clone(),
            target: target.clone(),
        },
        _ => unreachable!("the lists of this test hold only these changes"),
    }
}

/// What the commit holds for a folder it removes or moves is counted, not argued: the lists it
/// hands to its final check hold no entry of the folder (before, one removal for each of its 63
/// entries, and a put for each too for a rename), and the commit still has the result of the
/// change.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_commit_holds_no_entry_of_a_folder_it_removes_or_moves() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        for (what, change, left) in [
            ("a removal", Change::RemoveTree(path("d")), 0),
            (
                "a rename",
                Change::Rename {
                    from: path("d"),
                    to: path("e"),
                },
                63,
            ),
        ] {
            fault::disarm();
            let backend = backend.clone();
            let file = committed(
                vault
                    .commit_to(&backend, Base::After(&root), vec![change])
                    .expect("commits"),
            );
            let [held, ..] = fault::last_handover();
            assert_eq!(held, 0, "{what}: index entries held for the final check");
            let now = vault.open_root(&file, &LastAccepted::Nothing);
            let kept = vault
                .paths(&backend, &now)
                .iter()
                .filter(|p| p.starts_with('d') || p.starts_with('e'))
                .count();
            assert_eq!(kept, left, "{what}");
        }
    });
}

/// A rename whose new name makes a path of a moved entry longer than a path may be is refused
/// with `Path` before any root is put (FS-71), and one that makes it exactly as long as one may
/// be is not.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_rename_that_makes_a_path_too_long_is_refused_and_one_that_fits_is_not() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        // d/<255>/<255>/.../x of 4,000 bytes: 15 folders of 255 bytes and a name.
        let mut long = String::from("d");
        for _ in 0..15 {
            long.push('/');
            long.push_str(&"a".repeat(255));
        }
        long.push_str("/x");
        let room = 4096 - long.len();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, vec![link(&long)])
                .expect("commits"),
        );
        let base = vault.open_root(&file, &LastAccepted::Nothing);
        let before = roots_stored(&backend);
        let rename = |to: String| Change::Rename {
            from: path("d"),
            to: path(&to),
        };
        // `d` becomes `n` (1 byte), `room` more bytes and the path is exactly 4,096; one more
        // byte is past it.
        let fits = "n".repeat(1 + room);
        let backend2 = backend.clone();
        let result = vault.commit_to(&backend2, Base::After(&base), vec![rename(fits.clone())]);
        assert!(result.is_ok(), "{room}: {:?}", result.map(|_| ()));
        let backend3 = backend.clone();
        let result = vault.commit_to(
            &backend3,
            Base::After(&base),
            vec![rename(format!("{fits}n"))],
        );
        assert!(
            matches!(result, Err(WriteError::Format(FormatError::Path))),
            "{:?}",
            result.map(|_| ())
        );
        assert_eq!(roots_stored(&backend3), before, "a root was put");
        // Refused as the change is applied, so nothing was stored for a put before it either:
        // a refusal found later, when the result is read, would come after the data pack of the
        // put was written.
        let shards = crate::test_vault::shard_count(&backend);
        let backend4 = backend.clone();
        let result = vault.commit_to(
            &backend4,
            Base::After(&base),
            vec![
                put_owned("fresh", ObjectClass::Ordinary, vec![5; 3000]),
                rename(format!("{fits}n")),
            ],
        );
        assert!(
            matches!(result, Err(WriteError::Format(FormatError::Path))),
            "{:?}",
            result.map(|_| ())
        );
        assert_eq!(
            crate::test_vault::shard_count(&backend4),
            shards,
            "a shard was stored for a change that was refused"
        );
    });
}

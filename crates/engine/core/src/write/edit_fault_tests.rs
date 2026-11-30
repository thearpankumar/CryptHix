//! The final check against a commit whose tree edit goes wrong (the seam of `tree::fault`): each
//! fault, in each of the four trees, must stop the commit before the root is put, by the check
//! alone; and an edit that gives up after it stored nodes must still commit, with the check as
//! strict as before.

use std::collections::BTreeSet;

use crypthix_testkit::MemoryBackend;
use crypthix_types::store_key::StoreKey;

use crate::blob::{MetaKind, ObjectClass};
use crate::error::WriteError;
use crate::read::{TreeRoots, VaultReader};
use crate::root::{LastAccepted, OpenedRoot};
use crate::test_vault::{TestVault, committed, path, put_owned};
use crate::tree::NodeLimits;
use crate::tree::fault::{self, Fault};
use crate::write::cost_tests::all_nodes;
use crate::write::{Base, Change};
use crypthix_types::backend::ReadMode;

const SMALL: NodeLimits = NodeLimits {
    fanout: 6,
    max_bytes: 1 << 21,
    min_items: 3,
    target_shift: 2,
};

const TREES: [MetaKind; 4] = [
    MetaKind::Index,
    MetaKind::KeyTable,
    MetaKind::Location,
    MetaKind::PackTable,
];

fn name(i: usize) -> String {
    format!("f{i:03}")
}

/// A vault of 60 files built by six commits (so the pack table has inner nodes), its backend and
/// the last root.
fn history(vault: &TestVault) -> (MemoryBackend, OpenedRoot) {
    let backend = MemoryBackend::new();
    let mut root: Option<OpenedRoot> = None;
    for round in 0..6 {
        let changes: Vec<Change<'static>> = (round * 10..round * 10 + 10)
            .map(|i| {
                put_owned(
                    &name(i),
                    ObjectClass::Ordinary,
                    vec![u8::try_from(i).expect("small"); 16],
                )
            })
            .collect();
        let base = root.as_ref().map_or(Base::Empty, Base::After);
        let file = committed(vault.commit_to(&backend, base, changes).expect("commits"));
        root = Some(vault.open_root(&file, &LastAccepted::Nothing));
    }
    (backend, root.expect("a root"))
}

/// Adds three files, replaces one and removes three.
fn changes() -> Vec<Change<'static>> {
    let mut changes: Vec<Change<'static>> = (60..63)
        .map(|i| {
            put_owned(
                &name(i),
                ObjectClass::Ordinary,
                vec![u8::try_from(i).expect("small"); 16],
            )
        })
        .collect();
    changes.push(put_owned(&name(5), ObjectClass::Ordinary, vec![99; 16]));
    changes.extend((20..23).map(|i| Change::Remove(path(&name(i)))));
    changes
}

fn paths(vault: &TestVault, backend: &MemoryBackend, root: &OpenedRoot) -> BTreeSet<String> {
    vault.paths(backend, root).into_iter().collect()
}

fn expected() -> BTreeSet<String> {
    (0..63)
        .filter(|i| !(20..23).contains(i))
        .map(name)
        .collect()
}

fn roots_stored(backend: &MemoryBackend) -> usize {
    backend
        .files()
        .keys()
        .filter(|key| matches!(key, StoreKey::Root(_)))
        .count()
}

#[test]
fn an_honest_commit_of_the_same_changes_passes() {
    NodeLimits::writing_with(SMALL, || {
        fault::disarm();
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        let file = committed(
            vault
                .commit_to(&backend, Base::After(&root), changes())
                .expect("commits"),
        );
        let now = vault.open_root(&file, &LastAccepted::Nothing);
        assert_eq!(paths(&vault, &backend, &now), expected());
    });
}

/// Each fault in each tree: the commit fails, and no root is put.
#[test]
fn an_edit_that_loses_replaces_adds_or_keeps_the_old_root_stops_the_commit_in_every_tree() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        let before = roots_stored(&backend);
        for kind in TREES {
            for fault_kind in [
                Fault::Lose,
                Fault::Replace,
                Fault::Add,
                Fault::OldRoot,
                Fault::PhantomNode,
            ] {
                fault::disarm();
                fault::arm(kind, fault_kind);
                let backend = backend.clone();
                let result = vault.commit_to(&backend, Base::After(&root), changes());
                fault::disarm();
                assert!(
                    matches!(result, Err(WriteError::Format(_))),
                    "{kind:?} {fault_kind:?}: {result:?}"
                );
                assert_eq!(
                    roots_stored(&backend),
                    before,
                    "{kind:?} {fault_kind:?}: a root was put"
                );
            }
        }
    });
}

/// An edit that stores nodes and then meets a node it may not keep falls back to a rebuild: the
/// commit still succeeds, through the real final check, for each tree.
#[test]
fn a_commit_succeeds_when_the_edit_falls_back_after_it_stored_nodes() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        for kind in TREES {
            fault::disarm();
            fault::arm(kind, Fault::RefuseKeep);
            let backend = backend.clone();
            let result = vault.commit_to(&backend, Base::After(&root), changes());
            assert!(
                !fault::is_armed(kind, Fault::RefuseKeep),
                "{kind:?}: the edit never met a node to refuse"
            );
            fault::disarm();
            let file = committed(result.unwrap_or_else(|error| panic!("{kind:?}: {error:?}")));
            let now = vault.open_root(&file, &LastAccepted::Nothing);
            assert_eq!(paths(&vault, &backend, &now), expected(), "{kind:?}");
            // The nodes of the abandoned attempt got no location entry: the new entries of the
            // kind are exactly the new nodes of the tree.
            if let Some(at) = [MetaKind::Index, MetaKind::KeyTable]
                .iter()
                .position(|k| *k == kind)
            {
                let (before, after) = (
                    all_nodes(&vault, &backend, &root),
                    all_nodes(&vault, &backend, &now),
                );
                let entries = |root: &OpenedRoot| {
                    let reader = VaultReader::open(
                        &backend,
                        &vault.ring,
                        TreeRoots::from(root),
                        ReadMode::Uncached,
                        None,
                    )
                    .expect("opens");
                    let located: Vec<_> = reader.location_tree().expect("opens").iter().collect();
                    located
                        .into_iter()
                        .filter(|e| e.as_ref().expect("reads").loc_key.as_bytes()[0] == kind.code())
                        .count()
                };
                assert_eq!(
                    entries(&now) - entries(&root),
                    after[at].difference(&before[at]).count(),
                    "{kind:?}: an entry for a node no tree has"
                );
            }
        }
    });
}

/// After a fall back the check is as strict as ever: a node stored for the tree that no link
/// reaches, and an edit that loses a change, still stop the commit.
#[test]
fn after_a_fall_back_a_lost_node_and_a_lost_change_are_still_caught() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        for kind in TREES {
            for second in [Fault::PhantomNode, Fault::Lose] {
                fault::disarm();
                fault::arm(kind, Fault::RefuseKeep);
                fault::arm(kind, second);
                let backend = backend.clone();
                let result = vault.commit_to(&backend, Base::After(&root), changes());
                fault::disarm();
                assert!(result.is_err(), "{kind:?} {second:?}: {result:?}");
            }
        }
    });
}

/// A pack record that does not follow the table in sequence is a writer error, not `Binding`
/// (which means tampering), and nothing is put.
#[test]
fn a_pack_record_that_does_not_follow_the_table_is_a_writer_error_and_stops_the_commit() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        let before = roots_stored(&backend);
        fault::disarm();
        fault::arm(MetaKind::PackTable, Fault::StaleSeq);
        let backend = backend.clone();
        let result = vault.commit_to(&backend, Base::After(&root), changes());
        fault::disarm();
        assert!(matches!(result, Err(WriteError::PackTable)), "{result:?}");
        assert_eq!(roots_stored(&backend), before);
    });
}

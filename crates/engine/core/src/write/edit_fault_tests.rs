//! The final check against a commit whose tree edit goes wrong (the seam of `tree::fault`): each
//! fault, in each of the four trees, must stop the commit before the root is put, by the check
//! alone; and an edit that gives up after it stored nodes must still commit, with the check as
//! strict as before.

use std::collections::BTreeSet;

use crypthix_testkit::{FaultBackend, MemoryBackend};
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
use crypthix_types::backend::{Backend, BackendError, ReadMode};
use crypthix_types::format_error::FormatError;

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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

/// The lists the commit hands to its final check are the commit's own: one index change for each
/// path it applied (a directory and three files), one key-table entry for each new object, a new
/// location entry for each blob stored (at least a data blob, a manifest and a node of each of
/// the index and the key table for each file) and a pack record for each pack it wrote but the
/// pack table's own. The commit's result is not looked at: the lists are recorded before the
/// check, so a commit that hands over too little is seen here and not only by failing elsewhere.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_commit_hands_its_final_check_the_changes_it_made() {
    NodeLimits::writing_with(SMALL, || {
        fault::disarm();
        let vault = TestVault::new();
        let counting = FaultBackend::new(MemoryBackend::new(), crypthix_testkit::Fault::None);
        let changes: Vec<Change<'static>> = (0..3)
            .map(|i| put_owned(&format!("d/f{i}"), ObjectClass::Ordinary, vec![i; 16]))
            .collect();
        let result = vault.commit_to(&counting, Base::Empty, changes);
        let shards = counting
            .log()
            .iter()
            .filter(|op| {
                op.kind == crypthix_testkit::OpKind::Put
                    && matches!(op.key, Some(StoreKey::Shard(_)))
            })
            .count();
        let [index, key_table, locations, records] = fault::last_handover();
        assert_eq!(index, 4, "index changes");
        assert_eq!(key_table, 3, "key-table changes");
        assert!(locations >= 3 * 2 + 2, "{locations} new location entries");
        // The pack table lists every pack but the one of its own nodes (FS-58), here one.
        assert_eq!(records + 1, shards, "pack records against shards stored");
        assert!(result.is_ok(), "{result:?}");
    });
}

/// The final check reads through a cache of nodes of its own, which starts empty and holds what the
/// check verified from the medium, never the commit's: after a commit on a base both hold nodes,
/// and they are two caches (FS-88).
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_final_check_keeps_the_nodes_it_verified_in_a_cache_of_its_own() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                (0..20)
                    .map(|i| put_owned(&format!("d/f{i}"), ObjectClass::Ordinary, vec![1; 16]))
                    .collect(),
            )
            .expect("commits"),
    );
    let root = vault.open_root(&first, &LastAccepted::Nothing);
    let second = vault.commit_to(
        &backend,
        Base::After(&root),
        vec![put_owned("d/new", ObjectClass::Ordinary, vec![2; 16])],
    );
    assert!(second.is_ok(), "{second:?}");
    let [final_nodes, commit_nodes] = fault::last_final_check_caches();
    assert!(
        final_nodes > 0,
        "the check kept nothing it verified: {final_nodes}"
    );
    assert!(
        commit_nodes > 0,
        "the commit's lookups kept nothing: {commit_nodes}"
    );
    // And they are let go of when the check begins: it never reads them, and they are not held
    // through it.
    assert_eq!(
        fault::last_commit_caches_after_clear(),
        (0, 0),
        "the commit's own caches were kept through the final check"
    );
}

/// Each fault in each tree: the commit fails, and no root is put.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

/// An entry that no change names and that the edit alters in place (the first entry of an old
/// leaf it re-cuts) keeps every count and every lookup of the changes right: only a check of
/// each entry of a new leaf against the changes and the base tree stops it (FS-88). Three ways:
/// the entry is replaced by another, takes the value of its neighbour, or is dropped for an
/// entry under a key next to its own (the count, the first key and the range of the leaf hold).
/// Each stops the commit with `Binding`, which only that check raises here: a break of it lets
/// every one of them commit.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn an_entry_no_change_names_that_the_edit_alters_stops_the_commit_in_every_tree() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        let before = roots_stored(&backend);
        for fault_of in [Fault::AlterKept, Fault::SwapKept, Fault::InventKept] {
            for kind in TREES {
                // The pack table's keys are consecutive numbers, so no entry can be put under a
                // key between two of its neighbours: a key past the last is a record the commit
                // adds, which the lookups of its changes and the count already stop (the other
                // faults of this test and `an_edit_that_loses_replaces_adds...`).
                if kind == MetaKind::PackTable && fault_of == Fault::InventKept {
                    continue;
                }
                fault::disarm();
                fault::arm(kind, fault_of);
                let backend = backend.clone();
                let result = vault.commit_to(&backend, Base::After(&root), changes());
                let fired = !fault::is_armed(kind, fault_of);
                fault::disarm();
                assert!(
                    fired,
                    "{kind:?} {fault_of:?}: the edit carried no old entry over"
                );
                assert!(
                    matches!(result, Err(WriteError::Format(FormatError::Binding))),
                    "{kind:?} {fault_of:?}: {:?}",
                    result.map(|_| ())
                );
                assert_eq!(
                    roots_stored(&backend),
                    before,
                    "{kind:?} {fault_of:?}: a root was put"
                );
            }
        }
    });
}

/// An edit that stores nodes and then meets a node it may not keep falls back to a rebuild: the
/// commit still succeeds, through the real final check, for each tree.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

/// A commit whose edits fall back to a rebuild after they stored nodes, crashed after every
/// operation: a restart finds the old root whole or the new one whole, never the nodes of the
/// abandoned attempt named by anything, and the commit then runs again. (The vault of `history`
/// has no node of another epoch, so the fall back is made by the seam.)
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_commit_that_falls_back_after_storing_nodes_crashed_at_every_step() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        let base_files = backend.files();
        let old_seq = root.accepted().root_seq();
        // The limits and seams are per thread and the crash points run on several threads, so
        // each run sets them for itself.
        let workload = |backend: &dyn Backend| {
            NodeLimits::writing_with(SMALL, || {
                fault::disarm();
                for kind in TREES {
                    fault::arm(kind, Fault::RefuseKeep);
                }
                let result = vault.commit_to(backend, Base::After(&root), changes());
                fault::disarm();
                match result {
                    Ok(_) => Ok(()),
                    Err(WriteError::Backend(error)) => Err(error),
                    Err(_) => Err(BackendError::InvalidResponse),
                }
            })
        };
        let total = crypthix_testkit::for_each_crash_point_reads_vary(
            || MemoryBackend::from_files(base_files.clone()),
            workload,
            |point, survivor| {
                NodeLimits::writing_with(SMALL, || -> Result<(), String> {
                    let current = vault
                        .current(survivor)
                        .ok_or_else(|| format!("{point:?}: no root"))?;
                    let new = current.accepted().root_seq() != old_seq;
                    let reader = VaultReader::open(
                        survivor,
                        &vault.ring,
                        TreeRoots::from(&current),
                        ReadMode::Uncached,
                        None,
                    )
                    .map_err(|error| format!("{point:?}: {error:?}"))?;
                    reader
                        .verify_trees()
                        .map_err(|error| format!("{point:?}: a tree does not read: {error:?}"))?;
                    let wanted = if new {
                        expected()
                    } else {
                        (0..60).map(name).collect()
                    };
                    if paths(&vault, survivor, &current) != wanted {
                        return Err(format!("{point:?}: the files are not those of the root"));
                    }
                    fault::disarm();
                    match vault.commit_to(survivor, Base::After(&current), changes()) {
                        Ok(_) => Ok(()),
                        other => Err(format!("{point:?}: again: {other:?}")),
                    }
                })
            },
        )
        .expect("every crash point is safe");
        assert!(total > 5, "{total} operations");
    });
}

/// After a fall back the check is as strict as ever: a node stored for the tree that no link
/// reaches, and an edit that loses a change, still stop the commit.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
        assert!(
            matches!(result, Err(WriteError::PackTable(FormatError::Merkle))),
            "{result:?}"
        );
        assert_eq!(roots_stored(&backend), before);
    });
}

/// The packs a commit keeps for its reads are bounded by `WriterLimits::pack_cache_bytes`, for
/// each of its three caches: a commit that streams a large folder reads far more packs than it
/// holds, and what it holds is a bound and not the folder.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_packs_a_commit_keeps_are_bounded_by_the_limit() {
    NodeLimits::writing_with(SMALL, || {
        let vault = TestVault::new();
        let (backend, root) = history(&vault);
        let run = |limit: usize| {
            let mut vault = TestVault::new();
            vault.limits.pack_cache_bytes = limit;
            let backend = backend.clone();
            let file = vault.commit_to(&backend, Base::After(&root), changes());
            assert!(file.is_ok(), "{file:?}");
            fault::last_pack_caches()
        };
        let unbounded = run(64 << 20);
        assert!(
            unbounded.iter().all(|held| *held > 0),
            "every cache holds packs: {unbounded:?}"
        );
        let most = unbounded.into_iter().max().expect("three");
        for limit in [most / 2, most / 4, 300_000] {
            let held = run(limit);
            assert!(
                held.iter().all(|held| *held <= limit),
                "limit {limit}: {held:?}"
            );
        }
        // A cache of nothing is valid: every read fetches again, and the commit works.
        assert_eq!(run(0), [0, 0, 0]);
    });
}

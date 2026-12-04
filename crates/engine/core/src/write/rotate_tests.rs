//! The final check of a rotation stops, by itself, each fault a seam puts into what the
//! rotation writes: no root is put and the base root stays current.

use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, ListEntry};
use crypthix_types::store_key::StorePrefix;

use crate::blob::ObjectClass;
use crate::error::WriteError;
use crate::root::{LastAccepted, OpenedRoot};
use crate::table::CandidateEntry;
use crate::test_vault::{TestVault, committed, noise, path, put_owned};
use crate::write::Base;
use crate::write::rotate_faults::{Tamper, with};

fn roots(backend: &MemoryBackend) -> usize {
    let mut count = 0;
    backend
        .list(StorePrefix::Roots, &mut |entry| {
            count += usize::from(matches!(entry, ListEntry::File { .. }));
            std::ops::ControlFlow::Continue(())
        })
        .expect("lists");
    count
}

/// A vault with files, a link and a candidate list, ready to rotate to epoch 3.
fn vault_with_candidates() -> (TestVault, MemoryBackend, OpenedRoot) {
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let backend = MemoryBackend::new();
    let changes = vec![
        put_owned("a", ObjectClass::Ordinary, noise(2_000, 1)),
        put_owned("b", ObjectClass::Ordinary, noise(700_000, 2)),
        crate::write::Change::MakeDirectory(path("d")),
    ];
    let candidates = [CandidateEntry {
        shard_id: crypthix_types::id::ShardId::try_from_bytes([7; 32]).expect("non-zero"),
        marked_at_seq: 1,
        marked_at_time: 5,
    }];
    let file = committed(
        vault
            .commit_marked(&backend, Base::Empty, changes, &candidates)
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (vault, backend, root)
}

fn refused(fault: Tamper) -> Result<(), WriteError> {
    let (vault, backend, base) = vault_with_candidates();
    let before = roots(&backend);
    let outcome = with(fault, || vault.rotate_to(&backend, &base, 3, 6));
    assert_eq!(roots(&backend), before, "{fault:?}: a root was put");
    outcome.map(|_| ())
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn an_unfaulted_rotation_reseals_the_candidate_list_too() {
    let (mut vault, backend, base) = vault_with_candidates();
    let file = committed(vault.rotate_to(&backend, &base, 3, 6).expect("rotates"));
    vault.switch_to(3, 6);
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    let list = root.gc_candidates().expect("the list is carried");
    assert_eq!(list.count, 1);
    assert_eq!(
        list.reference.epoch.map(crypthix_types::id::Epoch::get),
        Some(3)
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn each_fault_of_a_wrap_a_loss_or_an_old_node_is_found_by_the_final_check_alone() {
    for fault in [
        Tamper::OldDekWrap,
        Tamper::OldPackWrap,
        Tamper::LosePackRecord,
        Tamper::LoseLocation,
        Tamper::OldIndexRoot,
        Tamper::Lose("IndexEntry"),
        Tamper::Lose("KeyEntry"),
        Tamper::Lose("CandidateEntry"),
    ] {
        let found = refused(fault);
        assert!(found.is_err(), "{fault:?} went through");
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_wrap_that_holds_another_key_is_a_binding_error() {
    for fault in [Tamper::WrongDek, Tamper::WrongPackKey] {
        assert_eq!(
            refused(fault),
            Err(WriteError::from(crate::error::ReadError::Format(
                crypthix_types::format_error::FormatError::Binding
            ))),
            "{fault:?}"
        );
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_reasons_are_the_right_ones() {
    use crate::error::ReadError;
    use crypthix_types::format_error::FormatError::{Binding, MissingKey};
    let read = |e| Err(WriteError::from(ReadError::Format(e)));
    for (fault, wanted) in [
        (Tamper::OldDekWrap, read(Binding)),
        (Tamper::OldPackWrap, read(Binding)),
        (Tamper::OldIndexRoot, read(Binding)),
        (Tamper::Lose("IndexEntry"), read(Binding)),
        (Tamper::Lose("KeyEntry"), read(Binding)),
        (Tamper::Lose("CandidateEntry"), read(Binding)),
        (Tamper::LoseLocation, read(MissingKey)),
        (Tamper::LosePackRecord, read(Binding)),
        (Tamper::NewRecordOldEpoch, read(Binding)),
        (
            Tamper::PhantomNode,
            read(crypthix_types::format_error::FormatError::Merkle),
        ),
    ] {
        assert_eq!(refused(fault), wanted, "{fault:?}");
    }
}

/// A rotation that lists a new pack under the ID of an old one is refused by the table's writer,
/// as a commit is (FS-58: `pack_id` once), before the final check could meet it.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_new_pack_that_repeats_an_old_pack_id_is_refused_by_the_writer() {
    use crypthix_types::format_error::FormatError::Binding;
    assert_eq!(
        refused(Tamper::RepeatedPackId),
        Err(WriteError::PackTable(Binding))
    );
}

/// The check of a rotation tells a failed read of the base table from damage: an error of the
/// walk is that error, and only a table that ran out is `Binding`.
#[test]
fn the_check_of_the_old_table_tells_a_failed_read_from_damage() {
    use crate::error::ReadError;
    use crate::write::rotate_check::next_old;
    use crypthix_types::format_error::FormatError::Binding;
    let mut failing = std::iter::once(Err::<u8, _>(ReadError::NotFound));
    assert_eq!(next_old(&mut failing), Err(ReadError::NotFound));
    let mut empty = std::iter::empty::<Result<u8, ReadError>>();
    assert_eq!(next_old(&mut empty), Err(ReadError::Format(Binding)));
    let mut one = std::iter::once(Ok::<u8, ReadError>(7));
    assert_eq!(next_old(&mut one), Ok(7));
}

mod size_split {
    use super::*;
    use crate::blob::MetaKind;
    use crate::index::{IndexEntry, SymlinkTarget};
    use crate::read::{TreeRoots, VaultReader};
    use crate::table::IndirectSource;
    use crate::tree::{NodeLimits, TreeReader};
    use crate::write::Change;
    use crypthix_types::backend::ReadMode;

    /// A commit and a rotation of 80 links with long targets under nodes of at most 1,500 bytes
    /// and 6 entries and no natural cuts, so every node boundary is a size or count cut. The
    /// rotated index is read with a reader that holds those same bounds: a node over them is an
    /// error.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_rotated_tree_is_cut_by_size_and_no_node_passes_the_bound() {
        let limits = NodeLimits::sized(6, 1_500);
        let mut vault = TestVault::new();
        vault.learn_epoch(3, 6);
        let backend = MemoryBackend::new();
        let changes: Vec<Change<'_>> = (0..80)
            .map(|n| Change::PutSymlink {
                path: path(&format!("link{n:03}")),
                target: SymlinkTarget::try_new(&[b'x'; 420]).expect("target"),
            })
            .collect();
        let (base_level, level, count) = NodeLimits::writing_with(limits, || {
            let file = committed(
                vault
                    .commit_to(&backend, Base::Empty, changes)
                    .expect("commits"),
            );
            let base = vault.open_root(&file, &LastAccepted::Nothing);
            let rotated = committed(vault.rotate_to(&backend, &base, 3, 6).expect("rotates"));
            vault.switch_to(3, 6);
            let root = vault.open_root(&rotated, &LastAccepted::Nothing);
            (
                base.index().level,
                root.index().level,
                root.index().leaf_count,
            )
        });
        assert_eq!(count, 80);
        assert!(
            level >= 2,
            "80 entries of 3 or 4 per node make three levels: {level}"
        );
        assert_eq!(
            level, base_level,
            "the same content under no natural cuts has the same depth"
        );
        // Read under the very bounds of the writer.
        let root = vault.current(&backend).expect("current root");
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let mut locations = reader.location_tree().expect("tree");
        let source = IndirectSource::new(
            reader.packs(),
            MetaKind::Index,
            &mut locations,
            reader.pack_table(),
        );
        let mut tree = TreeReader::<IndexEntry, _, _>::with_limits(
            (*root.index()).into(),
            &vault.ring,
            source,
            limits,
        )
        .expect("reader");
        let read = tree
            .iter()
            .collect::<Result<Vec<_>, _>>()
            .expect("every node is within the bound");
        assert_eq!(read.len(), 80);
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_synthetic_vault_rotates_and_its_trees_read_under_the_new_epoch_alone() {
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let backend = MemoryBackend::new();
    let file = committed(vault.synthetic_to(&backend, 3_000, 100).expect("builds"));
    let base = vault.open_root(&file, &LastAccepted::Nothing);
    assert_eq!(base.key_table().count, 3_000);
    assert_eq!(base.index().leaf_count, 3_000);
    let rotated = committed(vault.rotate_to(&backend, &base, 3, 6).expect("rotates"));
    let root = vault.open_root_as(&rotated, 3, 6);
    assert_eq!(root.key_table().count, 3_000);
    assert_eq!(root.index().leaf_count, 3_000);
    assert!(
        root.pack_table().count > base.pack_table().count,
        "every old pack is listed again, and the packs of the new nodes"
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_rotation_reports_what_it_wrote() {
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let backend = MemoryBackend::new();
    let file = committed(vault.synthetic_to(&backend, 3_000, 100).expect("builds"));
    let base = vault.open_root(&file, &LastAccepted::Nothing);
    let (_, stats) = vault
        .rotate_stats(&backend, &base, 3, 6, &[], &[], 1_700_000_100)
        .expect("rotates");
    assert_eq!(stats.dek_wraps, 3_000);
    assert_eq!(stats.pack_key_wraps, base.pack_table().count);
    assert!(stats.nodes > 40, "{stats:?}");
    assert!(stats.node_bytes > 3_000 * 100, "{stats:?}");
    assert!(stats.shard_bytes >= stats.node_bytes, "{stats:?}");
}

/// FS-90: a writer that re-seals tree nodes for a rotation drops the unknown keys of the entries
/// it moves (the safe-to-copy rule of FS-20 is for signed structures only). The base index holds
/// entries with an unknown key 7 (as a reader keeps one it does not know); after the rotation no
/// entry has one, the entries are otherwise the same, and a rotation that kept them is stopped by
/// the final check.
mod unknown_keys {
    use super::*;
    use crate::blob::MetaKind;
    use crate::index::IndexEntry;
    use crate::read::{TreeRoots, VaultReader};
    use crate::table::IndirectSource;
    use crate::tree::TreeReader;
    use crypthix_types::backend::ReadMode;

    fn index_entries(
        vault: &TestVault,
        backend: &MemoryBackend,
        root: &OpenedRoot,
    ) -> Vec<IndexEntry> {
        let reader = VaultReader::open(
            backend,
            &vault.ring,
            TreeRoots::from(root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let mut locations = reader.location_tree().expect("tree");
        let source = IndirectSource::new(
            reader.packs(),
            MetaKind::Index,
            &mut locations,
            reader.pack_table(),
        );
        let mut tree =
            TreeReader::<IndexEntry, _, _>::new((*root.index()).into(), &vault.ring, source)
                .expect("reader");
        tree.iter().collect::<Result<Vec<_>, _>>().expect("reads")
    }

    fn base() -> (TestVault, MemoryBackend, OpenedRoot) {
        let mut vault = TestVault::new();
        vault.learn_epoch(3, 6);
        let backend = MemoryBackend::new();
        let file = with(Tamper::UnknownKeys, || {
            committed(vault.synthetic_to(&backend, 50, 10).expect("builds"))
        });
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        (vault, backend, root)
    }

    fn has_unknown(entry: &IndexEntry) -> bool {
        *entry != entry.clone().without_unknown()
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_rotation_drops_the_unknown_keys_of_the_entries_it_moves() {
        let (mut vault, backend, base) = base();
        let before = index_entries(&vault, &backend, &base);
        assert_eq!(before.len(), 50);
        assert_eq!(
            before.iter().filter(|e| has_unknown(e)).count(),
            8,
            "every seventh entry holds an unknown key"
        );
        let file = committed(vault.rotate_to(&backend, &base, 3, 6).expect("rotates"));
        vault.switch_to(3, 6);
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let after = index_entries(&vault, &backend, &root);
        assert!(
            after.iter().all(|e| !has_unknown(e)),
            "no unknown key is kept"
        );
        let stripped: Vec<IndexEntry> = before
            .into_iter()
            .map(IndexEntry::without_unknown)
            .collect();
        assert_eq!(after, stripped, "nothing else changed");
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_rotation_that_keeps_them_is_stopped_by_the_final_check() {
        let (vault, backend, base) = base();
        let before = roots(&backend);
        let outcome = with(Tamper::KeepUnknownKeys, || {
            vault.rotate_to(&backend, &base, 3, 6)
        });
        assert_eq!(
            outcome.map(|_| ()),
            Err(WriteError::from(crate::error::ReadError::Format(
                crypthix_types::format_error::FormatError::Binding
            )))
        );
        assert_eq!(roots(&backend), before, "no root was put");
    }
}

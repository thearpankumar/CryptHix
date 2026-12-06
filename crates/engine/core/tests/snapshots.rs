//! The snapshot tree of a root (E11, format spec 14.1, v0.53): written by a commit, carried by
//! every other commit and by a rotation, read back through the real tree code, and walked.

mod vault;

use std::collections::BTreeSet;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::{ReadError, WriteError};
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::root::{LastAccepted, MAX_SNAPSHOTS, OpenedRoot};
use crypthix_core::table::SnapshotEntry;
use crypthix_core::write::Base;
use crypthix_crypto::hash::Hash32;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ShardId, SnapshotSeq};
use crypthix_types::registry::{Features, SnapshotOrigin};
use crypthix_types::store_key::StoreKey;
use vault::{TestVault, committed, noise, put_owned, shard_count};

const SNAP: Features = Features::new(0, 1 << Features::RO_COMPAT_SNAPSHOTS, 0);

fn entry(n: u64) -> SnapshotEntry {
    let byte = u8::try_from(n % 250).expect("small") + 1;
    SnapshotEntry {
        seq: SnapshotSeq::try_new(n).expect("non-zero"),
        record_hash: Hash32::try_from_bytes([byte; 32]).expect("non-zero"),
        created_at: 1_700_000_000 + n,
        origin: SnapshotOrigin::from_code(n % 3).expect("a code"),
    }
}

fn list(count: u64) -> Vec<SnapshotEntry> {
    (1..=count).map(entry).collect()
}

fn first(vault: &TestVault, backend: &MemoryBackend, snapshots: &[SnapshotEntry]) -> OpenedRoot {
    let changes = vec![put_owned("a/one", ObjectClass::Ordinary, noise(3_000, 1))];
    let file = committed(
        vault
            .commit_snapshots(backend, Base::Empty, changes, SNAP, Some(snapshots))
            .expect("commits"),
    );
    vault.open_root(&file, &LastAccepted::Nothing)
}

fn read(vault: &TestVault, backend: &MemoryBackend, root: &OpenedRoot) -> Vec<SnapshotEntry> {
    let reader = VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    reader.snapshot_entries(root.snapshot_set()).expect("reads")
}

#[test]
fn a_snapshot_tree_is_written_and_read_back_whole() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    // 300 entries: more than one leaf, so the tree has two levels.
    let root = first(&vault, &backend, &list(300));
    let tree = root.snapshot_set().expect("the root names a tree");
    assert_eq!((tree.count, tree.level >= 1), (300, true));
    assert_eq!(read(&vault, &backend, &root), list(300));
}

#[test]
fn a_commit_that_does_not_change_the_set_carries_it() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let root = first(&vault, &backend, &list(5));
    let changes = vec![put_owned("b/two", ObjectClass::Ordinary, noise(2_000, 2))];
    let file = committed(
        vault
            .commit_snapshots(&backend, Base::After(&root), changes, SNAP, None)
            .expect("commits"),
    );
    let next = vault.open_root(&file, &LastAccepted::Nothing);
    assert_eq!(next.snapshot_set(), root.snapshot_set());
    assert_eq!(read(&vault, &backend, &next), list(5));
}

#[test]
fn a_new_list_replaces_the_set_and_an_empty_list_drops_it() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let root = first(&vault, &backend, &list(5));
    let file = committed(
        vault
            .commit_snapshots(
                &backend,
                Base::After(&root),
                vec![],
                SNAP,
                Some(&list(7)[2..]),
            )
            .expect("commits"),
    );
    let next = vault.open_root(&file, &LastAccepted::Nothing);
    assert_eq!(read(&vault, &backend, &next), list(7)[2..].to_vec());
    let file = committed(
        vault
            .commit_snapshots(&backend, Base::After(&next), vec![], SNAP, Some(&[]))
            .expect("commits"),
    );
    let none = vault.open_root(&file, &LastAccepted::Nothing);
    assert!(none.snapshot_set().is_none());
}

#[test]
fn a_rotation_writes_the_set_again_under_the_new_epoch() {
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let backend = MemoryBackend::new();
    let root = first(&vault, &backend, &list(300));
    let old_ref = root.snapshot_set().expect("set").reference;
    let file = committed(
        vault
            .rotate_logged(&backend, &root, 3, 6, SNAP, None)
            .expect("rotates"),
    );
    vault.switch_to(3, 6);
    let next = vault.open_root(&file, &LastAccepted::Nothing);
    let set = next.snapshot_set().expect("the set survives a rotation");
    assert_eq!(set.count, 300);
    assert_ne!(set.reference.blob_id, old_ref.blob_id, "a new node");
    assert_eq!(
        set.reference.epoch.map(crypthix_types::id::Epoch::get),
        Some(3),
        "sealed under the new epoch"
    );
    assert_eq!(read(&vault, &backend, &next), list(300));
}

#[test]
fn a_list_over_the_bound_or_out_of_order_or_without_the_bit_stores_nothing() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let put = |snapshots: &[SnapshotEntry], features| {
        let changes = vec![put_owned("a", ObjectClass::Ordinary, noise(100, 1))];
        vault.commit_snapshots(&backend, Base::Empty, changes, features, Some(snapshots))
    };
    let too_many = list(MAX_SNAPSHOTS as u64 + 1);
    assert!(matches!(
        put(&too_many, SNAP),
        Err(WriteError::Format(FormatError::Limit))
    ));
    let mut shuffled = list(3);
    shuffled.swap(0, 2);
    assert!(matches!(
        put(&shuffled, SNAP),
        Err(WriteError::Format(FormatError::Schema))
    ));
    let twice = vec![entry(2), entry(2)];
    assert!(matches!(
        put(&twice, SNAP),
        Err(WriteError::Format(FormatError::Schema))
    ));
    assert!(matches!(
        put(&list(1), Features::EMPTY),
        Err(WriteError::Format(FormatError::Feature))
    ));
    assert_eq!(shard_count(&backend), 0, "nothing was stored");
    // The bound itself is accepted.
    let root = first(&vault, &backend, &list(MAX_SNAPSHOTS as u64));
    assert_eq!(
        root.snapshot_set().expect("set").count,
        MAX_SNAPSHOTS as u64
    );
}

fn walk(vault: &TestVault, backend: &dyn Backend, root: &OpenedRoot) -> BTreeSet<ShardId> {
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    referenced_shards(backend, &vault.ring, root, &signers, WalkLimits::DEFAULT).expect("walks")
}

#[test]
fn the_walk_of_a_root_with_snapshots_reaches_the_tree_nodes() {
    // The same two commits twice, the second with a set of 300 snapshots (a tree of several
    // nodes) in one store and with none in the other: the walk of the first reaches more shards
    // and every one of them is a shard of its store.
    let counts = |snapshots: Option<&[SnapshotEntry]>| {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let plain = first(&vault, &backend, &[]);
        let file = committed(
            vault
                .commit_snapshots(&backend, Base::After(&plain), vec![], SNAP, snapshots)
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let walked = walk(&vault, &backend, &root);
        let stored: BTreeSet<ShardId> = backend
            .files()
            .keys()
            .filter_map(|key| match key {
                StoreKey::Shard(id) => Some(*id),
                _ => None,
            })
            .collect();
        assert!(walked.is_subset(&stored));
        walked.len()
    };
    let with = list(300);
    assert!(counts(Some(&with)) > counts(None));
}

#[test]
fn a_set_whose_count_is_not_its_entries_is_refused_on_read() {
    // The count the root names is bound to the tree it names: one too many or too few, zero or
    // over the bound, is refused before or after the walk and never read as the list it claims.
    for size in [1_u64, 300] {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let root = first(&vault, &backend, &list(size));
        let tree = root.snapshot_set().expect("tree").clone();
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let with = |count: u64| {
            let mut changed = tree.clone();
            changed.count = count;
            reader.snapshot_entries(Some(&changed))
        };
        assert_eq!(with(size).expect("the real count reads").len() as u64, size);
        for wrong in [size + 1, size - 1, size * 2] {
            if wrong != 0 {
                assert!(
                    matches!(with(wrong), Err(ReadError::Format(FormatError::Merkle))),
                    "size {size} read as {wrong}"
                );
            }
        }
        // The root commits to the node's level as well (14.1): a level that is not the node's is
        // refused with the tree's own error, and a count that is also wrong still is.
        for level in [tree.level + 1, tree.level.wrapping_add(2)] {
            let mut changed = tree.clone();
            changed.level = level;
            let got = reader.snapshot_entries(Some(&changed));
            assert!(
                matches!(got, Err(ReadError::Format(FormatError::Merkle))),
                "size {size} read at level {level}: {got:?}"
            );
        }
        assert!(
            matches!(with(0), Err(e) if e.to_string().contains("zero") || format!("{e:?}").contains("ZeroValue")),
            "a zero count"
        );
        let over = u64::try_from(MAX_SNAPSHOTS).expect("fits") + 1;
        assert!(
            matches!(with(over), Err(e) if format!("{e:?}").contains("Limit")),
            "over the bound"
        );
    }
}

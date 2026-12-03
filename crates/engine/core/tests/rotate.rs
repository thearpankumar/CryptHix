//! KEK rotation (FS-90, E7): one commit re-seals every tree, DEK wrap and pack-key wrap under
//! the new epoch, and nothing of the new root needs the old one.

mod vault;

use std::collections::BTreeSet;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::WriteError;
use crypthix_core::index::EntryKind;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{EpochState, LastAccepted, OpenedRoot};
use crypthix_core::table::{EpochKeyring, EpochKeys};
use crypthix_core::write::{Base, Change, CommitOutcome};
use crypthix_crypto::key::KdfKey;
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, ListEntry, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::Epoch;
use crypthix_types::store_key::{StoreKey, StorePrefix};
use vault::{TestVault, committed, noise, path, put_owned};

fn epoch(n: u32) -> Epoch {
    Epoch::try_new(n).expect("non-zero")
}

/// A vault of a few files (one of several chunks), a directory and a link, on epoch 2, and the
/// ring learned epoch 3.
fn populated() -> (TestVault, MemoryBackend, OpenedRoot) {
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let backend = MemoryBackend::new();
    let changes = vec![
        put_owned("a/one.txt", ObjectClass::Ordinary, noise(3_000, 1)),
        put_owned("a/big.bin", ObjectClass::Ordinary, noise(900_000, 2)),
        put_owned("secret.env", ObjectClass::Secret, noise(500, 3)),
        Change::MakeDirectory(path("empty")),
    ];
    let file = committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (vault, backend, root)
}

fn shards(backend: &MemoryBackend) -> BTreeSet<Vec<u8>> {
    let mut found = BTreeSet::new();
    backend
        .list(StorePrefix::Shards, &mut |entry| {
            if let ListEntry::File { key, .. } = entry {
                found.insert(format!("{key:?}").into_bytes());
            }
            std::ops::ControlFlow::Continue(())
        })
        .expect("lists");
    found
}

/// A ring that holds epoch 3 only.
fn ring_of_three(vault: &TestVault) -> EpochKeyring {
    let mut ring = EpochKeyring::new(vault.vault_id);
    let kek = KdfKey::from_bytes([6; 32]).expect("non-zero");
    ring.insert(EpochKeys::derive(&kek, vault.vault_id, epoch(3)).expect("derives"))
        .expect("inserts");
    ring
}

#[test]
fn after_a_rotation_the_new_root_opens_with_the_new_epoch_alone() {
    let (mut vault, backend, base) = populated();
    let before = shards(&backend);
    let file = committed(vault.rotate_to(&backend, &base, 3, 6).expect("rotates"));
    vault.switch_to(3, 6);
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    // The root names epoch 3 as the only active one and keeps 2 as verified: nothing of the
    // current root uses it.
    let states: Vec<_> = root
        .epochs()
        .iter()
        .map(|e| (e.epoch.get(), e.state))
        .collect();
    assert_eq!(states, [(2, EpochState::Verified), (3, EpochState::Active)]);
    // Data packs are not touched: every shard of before is still there.
    assert!(before.is_subset(&shards(&backend)));
    // A reader that holds epoch 3 only reads every tree and every file.
    let ring = ring_of_three(&vault);
    let reader = VaultReader::open(
        &backend,
        &ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("the pack table opens");
    let counts = reader
        .verify_trees()
        .expect("every node is sealed under epoch 3");
    assert!(counts.key_table >= 3);
    for table_record in reader.pack_records() {
        let table_record = table_record.expect("reads");
        assert_eq!(table_record.wrap_epoch, epoch(3), "every pack key");
    }
    let mut vault3 = TestVault::new();
    vault3.ring = ring_of_three(&vault);
    vault3.switch_to(3, 6);
    for (name, seed, len) in [("a/one.txt", 1, 3_000), ("a/big.bin", 2, 900_000)] {
        let read = vault3
            .read_file(&backend, &root, name, ReadMode::Uncached, None)
            .expect("reads under epoch 3 alone");
        assert_eq!(read, noise(len, seed), "{name}");
    }
    let secret = vault3
        .read_file(&backend, &root, "secret.env", ReadMode::Uncached, None)
        .expect("reads");
    assert_eq!(secret, noise(500, 3));
    let kinds: Vec<bool> = reader
        .below(b"")
        .expect("lists")
        .iter()
        .map(|e| matches!(e.kind(), EntryKind::File(_)))
        .collect();
    assert_eq!(kinds.iter().filter(|f| **f).count(), 3);
}

#[test]
fn the_old_root_still_reads_under_the_old_epoch() {
    let (mut vault, backend, base) = populated();
    let old_bytes = vault
        .read_file(&backend, &base, "a/one.txt", ReadMode::Uncached, None)
        .expect("reads");
    committed(vault.rotate_to(&backend, &base, 3, 6).expect("rotates"));
    vault.switch_to(3, 6);
    // The base root's trees are still in the store, readable by a ring that holds epoch 2.
    let again = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&base),
        ReadMode::Uncached,
        None,
    )
    .expect("opens")
    .verify_trees();
    assert!(again.is_ok());
    assert_eq!(old_bytes, noise(3_000, 1));
}

#[test]
fn a_rotation_needs_the_next_epoch_and_its_keys() {
    let (vault, backend, base) = populated();
    let before = shards(&backend);
    // Epoch 4 is not the one after 2.
    assert_eq!(
        vault.rotate_to(&backend, &base, 4, 6).map(|_| ()),
        Err(WriteError::Format(FormatError::Binding))
    );
    // Epoch 2 again.
    assert_eq!(
        vault.rotate_to(&backend, &base, 2, 5).map(|_| ()),
        Err(WriteError::Format(FormatError::Binding))
    );
    // Epoch 3 whose keys the ring does not hold.
    let (fresh, backend2, base2) = {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put_owned("x", ObjectClass::Ordinary, noise(100, 1))],
                )
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        (vault, backend, root)
    };
    assert_eq!(
        fresh.rotate_to(&backend2, &base2, 3, 6).map(|_| ()),
        Err(WriteError::Format(FormatError::MissingKey))
    );
    assert_eq!(
        before,
        shards(&backend),
        "nothing was stored by a refused rotation"
    );
}

#[test]
fn a_second_rotation_on_the_same_base_loses_the_race() {
    let (vault, backend, base) = populated();
    committed(vault.rotate_to(&backend, &base, 3, 6).expect("first"));
    let second = vault.rotate_to(&backend, &base, 3, 6).expect("runs");
    assert!(matches!(second, CommitOutcome::LostRace), "{second:?}");
}

#[test]
fn a_commit_never_mixes_epochs_in_one_root() {
    let (mut vault, backend, base) = populated();
    let file = committed(vault.rotate_to(&backend, &base, 3, 6).expect("rotates"));
    // The writer that still holds epoch 2 builds on the new root.
    let rotated = vault.open_root_as(&file, 3, 6);
    let stale = vault.commit_to(
        &backend,
        Base::After(&rotated),
        vec![put_owned("late", ObjectClass::Ordinary, noise(10, 9))],
    );
    assert_eq!(stale.map(|_| ()), Err(WriteError::EpochMismatch));
    // The writer that holds epoch 3 builds on the old root.
    vault.switch_to(3, 6);
    let early = vault.commit_to(
        &backend,
        Base::After(&base),
        vec![put_owned("early", ObjectClass::Ordinary, noise(10, 9))],
    );
    assert_eq!(early.map(|_| ()), Err(WriteError::EpochMismatch));
    // Epoch 3 on the new root works, and its root has one active epoch.
    let next = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&rotated),
                vec![put_owned("fine", ObjectClass::Ordinary, noise(10, 9))],
            )
            .expect("commits"),
    );
    let root = vault.open_root(&next, &LastAccepted::Nothing);
    assert_eq!(
        root.epochs()
            .iter()
            .filter(|e| e.state == EpochState::Active)
            .count(),
        1
    );
}

#[test]
fn a_store_key_of_the_rotation_is_the_next_root() {
    let (vault, backend, base) = populated();
    let file = committed(vault.rotate_to(&backend, &base, 3, 6).expect("rotates"));
    let key = StoreKey::Root(base.root_seq().checked_next().expect("next"));
    let stored = backend
        .get(
            &key,
            crypthix_types::backend::ByteRange::prefix(1 << 20),
            ReadMode::Uncached,
        )
        .expect("the root is stored");
    assert_eq!(stored, file);
}

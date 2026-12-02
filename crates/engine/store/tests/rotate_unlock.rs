//! A vault rotated until an epoch is retired, then unlocked again (FS-47, FS-90, E7): the real
//! key files of `crypthix-keys`, the real rotations of `crypthix-core`, and an `unlock` that
//! gets the retired list of the root. E7 marks the epoch retired and leaves its key file, so the
//! file is in the store when the vault is opened again: the vault must open, without that KEK,
//! and read every file.

#[path = "../../core/tests/vault/mod.rs"]
mod vault;

use crypthix_core::blob::ObjectClass;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{
    ActiveEpoch, EpochState, LastAccepted, OpenedRoot, RotationPolicy, oldest_live_epoch,
    retired_epochs,
};
use crypthix_core::table::{EpochKeyring, EpochKeys};
use crypthix_core::write::Base;
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::recovery::{self, RecoveryMeta};
use crypthix_crypto::root_secret::RootSecret;
use crypthix_crypto::sign::SigningKey;
use crypthix_keys::{
    Credential, NewEpoch, UnlockHints, Unlocked, new_epoch, seal_epoch_file, seal_keyring_file,
    seal_vault_sign_file, unlock,
};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, PutMode, ReadMode};
use crypthix_types::id::{Epoch, KeyringGen, ShareSetId, ShareSetVersion};
use crypthix_types::store_key::StoreKey;
use std::num::NonZeroU8;
use vault::{TestVault, committed, noise, put_owned};

const T1: u64 = 1_700_100_000;
const DAY: u64 = 86_400;

fn epoch(n: u32) -> Epoch {
    Epoch::try_new(n).expect("non-zero")
}

fn put(backend: &MemoryBackend, key: &StoreKey, bytes: &[u8]) {
    let _created = backend.put(key, bytes, PutMode::IfAbsent).expect("puts");
}

/// A vault that has had epoch 2 as its first epoch, with real key files for it, and the
/// recovery text that opens it.
struct World {
    vault: TestVault,
    backend: MemoryBackend,
    sheet: String,
    root_commit: crypthix_crypto::hash::Hash32,
    generation: KeyringGen,
}

fn world() -> World {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let root = RootSecret::random().expect("root");
    let root_key = root.root_key(&vault.vault_id).expect("key");
    let generation = KeyringGen::try_new(1).expect("gen");
    let keyring_key = SealKey::random().expect("key");
    put(
        &backend,
        &StoreKey::VaultSigningKey,
        &seal_vault_sign_file(
            &root_key,
            &vault.vault_id,
            &SigningKey::random().expect("key"),
        )
        .expect("seals"),
    );
    put(
        &backend,
        &StoreKey::Keyring(generation),
        &seal_keyring_file(&root_key, &vault.vault_id, generation, &keyring_key).expect("seals"),
    );
    put(
        &backend,
        &StoreKey::Epoch(vault.epoch),
        &seal_epoch_file(
            &keyring_key,
            &vault.vault_id,
            vault.epoch,
            generation,
            T1 - DAY,
            &vault.kek,
        )
        .expect("seals"),
    );
    let meta = RecoveryMeta {
        share_set_id: ShareSetId::try_from_bytes([9; 16]).expect("id"),
        version: ShareSetVersion::try_new(1).expect("version"),
        x: NonZeroU8::new(2).expect("2"),
        t: NonZeroU8::MIN,
        n: NonZeroU8::new(2).expect("2"),
    };
    let sheet = recovery::encode(&root, &meta, &vault.vault_id).expect("sheet");
    let sheet = String::from_utf8(sheet.as_slice().to_vec()).expect("text");
    let root_commit = root.root_commit(&vault.vault_id).expect("commit");
    World {
        vault,
        backend,
        sheet,
        root_commit,
        generation,
    }
}

impl World {
    fn unlock(&self, hints: &UnlockHints<'_>) -> Result<Unlocked, crypthix_keys::KeysError> {
        unlock(
            &self.backend,
            &self.vault.vault_id,
            &self.root_commit,
            &Credential::Recovery(&self.sheet),
            hints,
        )
    }

    /// The next epoch's key file (real), learned by the writer's ring, and a rotation to it.
    fn rotate(
        &mut self,
        base: &OpenedRoot,
        replaced_at: &[(Epoch, u64)],
        now: u64,
    ) -> (OpenedRoot, NewEpoch) {
        let unlocked = self.unlock(&UnlockHints::default()).expect("unlocks");
        let active = base
            .epochs()
            .iter()
            .find(|e| e.state == EpochState::Active)
            .expect("active");
        let made = new_epoch(&self.backend, &unlocked, active.epoch, self.generation, now)
            .expect("the next epoch's file");
        self.vault
            .ring
            .insert(EpochKeys::derive(&made.kek, self.vault.vault_id, made.epoch).expect("derives"))
            .expect("inserts");
        let keyed = || ActiveEpoch::from_verified(made.epoch, made.file_hash, &made.kek);
        let (outcome, _) = self
            .vault
            .rotate_keyed(&self.backend, base, &keyed(), replaced_at, &[], now)
            .expect("rotates");
        let file = committed(outcome);
        (self.vault.open_root_keyed(&file, &keyed()), made)
    }
}

#[test]
fn a_vault_unlocks_and_reads_after_an_epoch_was_retired_and_its_file_is_still_there() {
    let mut world = world();
    let grace = RotationPolicy::default().grace_secs;
    let first = committed(
        world
            .vault
            .commit_to(
                &world.backend,
                Base::Empty,
                vec![put_owned(
                    "a/file.bin",
                    ObjectClass::Ordinary,
                    noise(40_000, 7),
                )],
            )
            .expect("commits"),
    );
    let root2 = world.vault.open_root(&first, &LastAccepted::Nothing);
    // 2 -> 3 -> 4 -> 5; epoch 2 is replaced when epoch 3 is made, and retired by the rotation
    // that happens after its grace period.
    let (root3, e3) = world.rotate(&root2, &[], T1);
    let (root4, _e4) = world.rotate(&root3, &[(epoch(2), e3.created_at)], T1 + DAY);
    let at = [(epoch(2), T1), (epoch(3), T1 + DAY)];
    let (root5, e5) = world.rotate(&root4, &at, T1 + grace);
    let states: Vec<_> = root5
        .epochs()
        .iter()
        .map(|e| (e.epoch.get(), e.state))
        .collect();
    assert_eq!(
        states,
        [
            (2, EpochState::Retired),
            (3, EpochState::Grace),
            (4, EpochState::Verified),
            (5, EpochState::Active)
        ]
    );
    // E7 deleted no key file: all four are in the store.
    for n in 2..=5 {
        assert!(
            world
                .backend
                .files()
                .contains_key(&StoreKey::Epoch(epoch(n))),
            "epoch {n}'s file"
        );
    }
    // The vault opens with the root's retired list, never recovering epoch 2's KEK.
    let retired = retired_epochs(root5.epochs());
    let hints = UnlockHints {
        opened_slots: &[],
        retired_epochs: &retired,
        oldest_live_epoch: oldest_live_epoch(root5.epochs()),
    };
    let unlocked = world
        .unlock(&hints)
        .expect("unlocks with a retired epoch's file in the store");
    let held: Vec<u32> = unlocked.keys.epochs().map(Epoch::get).collect();
    assert_eq!(held, [3, 4, 5], "no KEK of the retired epoch");
    unlocked
        .check_root(epoch(5), &e5.file_hash, root5.keyring_gen())
        .expect("the store matches the verified root");
    // Every tree and the file read through the keys that unlock returned.
    let mut ring = EpochKeyring::new(world.vault.vault_id);
    for e in unlocked.keys.epochs() {
        let kek: KdfKey = unlocked.keys.epoch_kek(e).expect("held");
        ring.insert(EpochKeys::derive(&kek, world.vault.vault_id, e).expect("derives"))
            .expect("inserts");
    }
    let reader = VaultReader::open(
        &world.backend,
        &ring,
        TreeRoots::from(&root5),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    reader.verify_trees().expect("every node reads");
    let mut reading = TestVault::new();
    reading.ring = ring;
    let bytes = reading
        .read_file(
            &world.backend,
            &root5,
            "a/file.bin",
            ReadMode::Uncached,
            None,
        )
        .expect("reads");
    assert_eq!(bytes, noise(40_000, 7));
    // Without the hints the store's files all open, as before (the caller chose no skipping).
    let all = world.unlock(&UnlockHints::default()).expect("unlocks");
    assert_eq!(all.keys.epochs().count(), 4);
}

use crypthix_crypto::argon2id::KdfParams;
use crypthix_testkit::{Fault, FaultBackend, MemoryBackend, for_each_crash_point_shaped};
use crypthix_types::backend::BackendError;

use super::*;

/// Parameters below the floor so a vault is made and opened in milliseconds. The checks that
/// the floor and ceiling hold are `slot_file`'s own tests and the ignored tests of `tests/`.
const FAST: fn(u32, u32, u8) -> Result<KdfParams, FormatError> =
    |m, t, p| Ok(KdfParams::new_for_tests(m, t, p));

fn fast_params() -> KdfParams {
    KdfParams::new_for_tests(64, 1, 1)
}

fn passphrase(text: &str) -> Passphrase {
    Passphrase::new_normalized(text.to_owned()).expect("buffer")
}

fn params(passphrase: &Passphrase, epoch: u32, generation: u32) -> CreateParams<'_> {
    CreateParams {
        passphrase,
        kdf: fast_params(),
        created_at: 1_700_000_000,
        epoch: Epoch::try_new(epoch).expect("epoch"),
        keyring_gen: KeyringGen::try_new(generation).expect("gen"),
        share_set_version: ShareSetVersion::try_new(1).expect("version"),
    }
}

fn sheet(vault: &NewVault) -> String {
    String::from_utf8(vault.recovery_sheet.as_slice().to_vec()).expect("utf8")
}

fn open(
    backend: &dyn Backend,
    vault: &NewVault,
    credential: &Credential<'_>,
) -> Result<Unlocked, KeysError> {
    unlock_with(
        backend,
        &vault.unlocked.vault_id,
        &vault.root_commit,
        credential,
        &UnlockHints::default(),
        FAST,
    )
}

fn made(backend: &dyn Backend) -> (NewVault, Passphrase) {
    let pass = passphrase("correct horse battery staple");
    let vault = create_vault(backend, &params(&pass, 1, 1)).expect("creates");
    (vault, pass)
}

fn format(error: FormatError) -> Result<(), KeysError> {
    Err(KeysError::Format(error))
}

#[test]
fn a_vault_opens_with_its_passphrase_and_its_sheet_and_not_otherwise() {
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    assert_eq!(
        backend.files().len(),
        5,
        "signing key, log key, slot, keyring, epoch"
    );
    let by_pass = open(&backend, &vault, &Credential::Passphrase(&pass)).expect("passphrase");
    let text = sheet(&vault);
    assert_eq!(text.split(' ').count(), 47);
    let by_sheet = open(&backend, &vault, &Credential::Recovery(&text)).expect("sheet");
    let id = vault.unlocked.vault_id;
    for opened in [&by_pass, &by_sheet] {
        assert_eq!(
            opened.master.verifying_key(),
            vault.unlocked.master.verifying_key()
        );
        assert_eq!(opened.active_epoch, vault.unlocked.active_epoch);
        assert_eq!(opened.keyring_gen, vault.unlocked.keyring_gen);
        assert_eq!(opened.epoch_file_hashes, vault.unlocked.epoch_file_hashes);
        assert_eq!(
            opened.root.root_commit(&id).expect("commit"),
            vault.root_commit
        );
    }
    assert_eq!(by_sheet.opened_slot, None, "the sheet opens no slot");
    assert_eq!(
        by_pass.opened_slot,
        Some((vault.slot_id, fast_params())),
        "the slot a passphrase opened is reported for the device state"
    );

    let wrong = passphrase("correct horse battery stapl");
    assert_eq!(
        open(&backend, &vault, &Credential::Passphrase(&wrong)).map(|_| ()),
        format(FormatError::Decrypt)
    );
    let other_backend = MemoryBackend::new();
    let (other, _) = made(&other_backend);
    assert_eq!(
        open(&backend, &vault, &Credential::Recovery(&sheet(&other))).map(|_| ()),
        format(FormatError::Checksum),
        "another vault's sheet"
    );
    assert_eq!(
        unlock_with(
            &backend,
            &id,
            &other.root_commit,
            &Credential::Passphrase(&pass),
            &UnlockHints::default(),
            FAST
        )
        .map(|_| ()),
        format(FormatError::RootCommit),
        "a secret that does not match the config's commitment"
    );
    assert_eq!(
        open(
            &MemoryBackend::new(),
            &vault,
            &Credential::Passphrase(&pass)
        )
        .map(|_| ()),
        format(FormatError::MissingKey),
        "no slot"
    );
}

#[test]
fn a_second_create_in_one_store_is_refused_and_changes_nothing() {
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    let before = backend.files();
    let second = create_vault(&backend, &params(&pass, 1, 1)).map(|_| ());
    assert_eq!(second, Err(KeysError::AlreadyExists));
    assert_eq!(backend.files(), before, "IfAbsent never replaces a file");
    assert!(open(&backend, &vault, &Credential::Passphrase(&pass)).is_ok());
}

/// A store with one file of `files` taken out or put under another name.
fn damaged(
    backend: &MemoryBackend,
    change: impl FnOnce(&mut BTreeMap<StoreKey, Vec<u8>>),
) -> MemoryBackend {
    let mut files = backend.files();
    change(&mut files);
    MemoryBackend::from_files(files)
}

fn key_of(files: &BTreeMap<StoreKey, Vec<u8>>, wanted: fn(&StoreKey) -> bool) -> StoreKey {
    *files
        .keys()
        .find(|key| wanted(key))
        .expect("a file of the kind")
}

#[test]
fn a_file_under_another_name_is_a_name_mismatch() {
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    let id = |n: u8| SlotId::try_from_bytes([n; 16]).expect("id");
    let slot_moved = damaged(&backend, |files| {
        let slot = key_of(files, |key| matches!(key, StoreKey::Slot(_)));
        let bytes = files.remove(&slot).expect("slot");
        files.insert(StoreKey::Slot(id(9)), bytes);
    });
    assert_eq!(
        open(&slot_moved, &vault, &Credential::Passphrase(&pass)).map(|_| ()),
        format(FormatError::NameMismatch),
        "a slot whose name is not its slot_id, before any KDF runs"
    );
    let keyring_moved = damaged(&backend, |files| {
        let keyring = key_of(files, |key| matches!(key, StoreKey::Keyring(_)));
        let bytes = files.remove(&keyring).expect("keyring");
        files.insert(
            StoreKey::Keyring(KeyringGen::try_new(2).expect("gen")),
            bytes,
        );
    });
    assert_eq!(
        open(
            &keyring_moved,
            &vault,
            &Credential::Recovery(&sheet(&vault))
        )
        .map(|_| ()),
        format(FormatError::NameMismatch)
    );
    let epoch_moved = damaged(&backend, |files| {
        let epoch = key_of(files, |key| matches!(key, StoreKey::Epoch(_)));
        let bytes = files.remove(&epoch).expect("epoch");
        files.insert(StoreKey::Epoch(Epoch::try_new(2).expect("epoch")), bytes);
    });
    assert_eq!(
        open(&epoch_moved, &vault, &Credential::Recovery(&sheet(&vault))).map(|_| ()),
        format(FormatError::NameMismatch)
    );
}

#[test]
fn a_missing_key_file_is_missing_never_a_stand_in() {
    let backend = MemoryBackend::new();
    let (vault, _) = made(&backend);
    let credential = Credential::Recovery(&sheet(&vault));
    let without = |wanted: fn(&StoreKey) -> bool| {
        damaged(&backend, |files| {
            let key = key_of(files, wanted);
            files.remove(&key);
        })
    };
    assert_eq!(
        open(
            &without(|key| matches!(key, StoreKey::Keyring(_))),
            &vault,
            &credential
        )
        .map(|_| ()),
        format(FormatError::MissingKey),
        "an epoch whose keyring is gone"
    );
    assert_eq!(
        open(
            &without(|key| matches!(key, StoreKey::Epoch(_))),
            &vault,
            &credential
        )
        .map(|_| ()),
        format(FormatError::MissingKey),
        "no epoch at all"
    );
    assert_eq!(
        open(
            &without(|key| matches!(key, StoreKey::VaultSigningKey)),
            &vault,
            &credential
        )
        .map(|_| ()),
        Err(KeysError::Backend(BackendError::NotFound)),
        "no signing key: the backend's own answer"
    );
}

#[test]
fn another_vaults_signing_key_does_not_open() {
    let backend = MemoryBackend::new();
    let (vault, _) = made(&backend);
    let other_backend = MemoryBackend::new();
    let (_, _) = made(&other_backend);
    let foreign = other_backend
        .file(&StoreKey::VaultSigningKey)
        .expect("signing key");
    let swapped = damaged(&backend, |files| {
        files.insert(StoreKey::VaultSigningKey, foreign);
    });
    assert_eq!(
        open(&swapped, &vault, &Credential::Recovery(&sheet(&vault))).map(|_| ()),
        format(FormatError::Decrypt),
        "a signing key whose master_pk is another vault's"
    );
}

#[test]
fn more_key_files_than_the_bounds_are_refused_before_any_work() {
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    let junk = b"not a key file";
    let put = |files: &mut BTreeMap<StoreKey, Vec<u8>>, key: StoreKey| {
        files.insert(key, junk.to_vec());
    };
    let slot = |n: usize| {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
        StoreKey::Slot(SlotId::try_from_bytes(id).expect("id"))
    };
    // At the bound the junk slots are tried and fail, each on its own check; one more is `Limit`.
    let with_slots = |count: usize| {
        damaged(&backend, |files| {
            for n in 0..count {
                put(files, slot(n));
            }
        })
    };
    let at = open(
        &with_slots(MAX_SLOT_FILES - 1),
        &vault,
        &Credential::Passphrase(&pass),
    );
    assert!(
        at.is_ok(),
        "the real slot is among {MAX_SLOT_FILES}: {at:?}"
    );
    assert_eq!(
        open(
            &with_slots(MAX_SLOT_FILES),
            &vault,
            &Credential::Passphrase(&pass)
        )
        .map(|_| ()),
        format(FormatError::Limit),
        "{} slot files",
        MAX_SLOT_FILES + 1
    );
    let with_keyrings = |count: usize| {
        damaged(&backend, |files| {
            for n in 2..2 + u32::try_from(count).expect("small") {
                put(
                    files,
                    StoreKey::Keyring(KeyringGen::try_new(n).expect("gen")),
                );
            }
        })
    };
    let credential = Credential::Recovery(&sheet(&vault));
    assert_ne!(
        open(&with_keyrings(MAX_KEYRING_FILES - 1), &vault, &credential).map(|_| ()),
        format(FormatError::Limit)
    );
    assert_eq!(
        open(&with_keyrings(MAX_KEYRING_FILES), &vault, &credential).map(|_| ()),
        format(FormatError::Limit)
    );
    let with_epochs = |count: usize| {
        damaged(&backend, |files| {
            for n in 2..2 + u32::try_from(count).expect("small") {
                put(files, StoreKey::Epoch(Epoch::try_new(n).expect("epoch")));
            }
        })
    };
    assert_ne!(
        open(&with_epochs(MAX_EPOCH_FILES - 1), &vault, &credential).map(|_| ()),
        format(FormatError::Limit)
    );
    assert_eq!(
        open(&with_epochs(MAX_EPOCH_FILES), &vault, &credential).map(|_| ()),
        format(FormatError::Limit)
    );
}

#[test]
fn a_slot_that_asks_for_more_than_the_device_saw_is_not_run() {
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    let credential = Credential::Passphrase(&pass);
    let run = |before: KdfParams| {
        unlock_with(
            &backend,
            &vault.unlocked.vault_id,
            &vault.root_commit,
            &credential,
            &UnlockHints {
                opened_slots: &[(vault.slot_id, before)],
                retired_epochs: &[],
                oldest_live_epoch: None,
            },
            FAST,
        )
        .map(|_| ())
    };
    assert_eq!(run(fast_params()), Ok(()), "the same parameters");
    for lower in [
        KdfParams::new_for_tests(32, 1, 1),
        KdfParams::new_for_tests(64, 0, 1),
    ] {
        assert_eq!(
            run(lower),
            Err(KeysError::KdfRaised(vault.slot_id)),
            "{lower:?}"
        );
    }
    let other = SlotId::try_from_bytes([5; 16]).expect("id");
    let unrelated = unlock_with(
        &backend,
        &vault.unlocked.vault_id,
        &vault.root_commit,
        &credential,
        &UnlockHints {
            opened_slots: &[(other, KdfParams::new_for_tests(8, 1, 1))],
            retired_epochs: &[],
            oldest_live_epoch: None,
        },
        FAST,
    );
    assert!(unrelated.is_ok(), "a record of another slot says nothing");
}

#[test]
fn the_store_is_checked_against_the_verified_root() {
    let backend = MemoryBackend::new();
    let (vault, _) = made(&backend);
    let mut unlocked =
        open(&backend, &vault, &Credential::Recovery(&sheet(&vault))).expect("opens");
    let epoch = |n: u32| Epoch::try_new(n).expect("epoch");
    let generation = |n: u32| KeyringGen::try_new(n).expect("gen");
    let hash = unlocked.epoch_file_hashes[&epoch(1)];
    assert_eq!(unlocked.check_root(epoch(1), &hash, generation(1)), Ok(()));
    assert_eq!(
        unlocked.check_root(epoch(2), &hash, generation(1)),
        Err(FormatError::MissingKey),
        "the root's epoch is not in the store"
    );
    let other = crypthix_crypto::hash::hash(HashLabel::File, b"another file");
    assert_eq!(
        unlocked.check_root(epoch(1), &other, generation(1)),
        Err(FormatError::Binding),
        "an epoch file that is not the one the root commits to"
    );
    assert_eq!(
        unlocked.check_root(epoch(1), &hash, generation(2)),
        Err(FormatError::Rollback),
        "a store that hides the newest keyring"
    );
    // A store that shows a newer epoch than the root is a rotation under way.
    unlocked.epoch_file_hashes.insert(epoch(2), other);
    unlocked.active_epoch = epoch(2);
    assert_eq!(unlocked.check_root(epoch(1), &hash, generation(1)), Ok(()));
    // One that hides the epoch the root already names is a rollback.
    unlocked.active_epoch = epoch(1);
    assert_eq!(
        unlocked.check_root(epoch(2), &other, generation(1)),
        Err(FormatError::Rollback)
    );
}

#[test]
fn rotation_gives_a_vault_that_opens_with_the_new_root_and_not_the_old() {
    let old_backend = MemoryBackend::new();
    let old_pass = passphrase("the old passphrase is long");
    let old = create_vault(&old_backend, &params(&old_pass, 1, 1)).expect("creates");
    let new_backend = MemoryBackend::new();
    let new_pass = passphrase("a brand new passphrase");
    let rotated =
        rotate_root(&new_backend, &old.unlocked, &params(&new_pass, 9, 9)).expect("rotates");
    assert_ne!(
        old.unlocked.vault_id, rotated.unlocked.vault_id,
        "FS-39 step 2"
    );
    assert_ne!(
        old.unlocked.master.verifying_key(),
        rotated.unlocked.master.verifying_key()
    );
    assert_eq!(
        rotated.unlocked.active_epoch,
        Epoch::try_new(2).expect("epoch")
    );
    assert_eq!(
        rotated.unlocked.keyring_gen,
        KeyringGen::try_new(2).expect("gen")
    );
    assert_ne!(old.root_commit, rotated.root_commit);
    assert_ne!(old.share_set_id, rotated.share_set_id);
    assert!(open(&new_backend, &rotated, &Credential::Passphrase(&new_pass)).is_ok());
    assert!(
        open(
            &new_backend,
            &rotated,
            &Credential::Recovery(&sheet(&rotated))
        )
        .is_ok()
    );
    // The old sheet and passphrase open nothing of the new vault, and the other way round.
    assert_eq!(
        open(&new_backend, &rotated, &Credential::Recovery(&sheet(&old))).map(|_| ()),
        format(FormatError::Checksum)
    );
    assert_eq!(
        open(&new_backend, &rotated, &Credential::Passphrase(&old_pass)).map(|_| ()),
        format(FormatError::Decrypt)
    );
    assert_eq!(
        unlock_with(
            &old_backend,
            &old.unlocked.vault_id,
            &old.root_commit,
            &Credential::Passphrase(&new_pass),
            &UnlockHints::default(),
            FAST
        )
        .map(|_| ()),
        format(FormatError::Decrypt)
    );
    assert!(open(&old_backend, &old, &Credential::Recovery(&sheet(&old))).is_ok());
    // No KEK of the new epoch is the old one (FS-33).
    let kek = |vault: &NewVault, n: u32| {
        vault
            .unlocked
            .keys
            .epoch_kek(Epoch::try_new(n).expect("epoch"))
            .expect("held")
            .to_bytes()
    };
    assert_ne!(kek(&old, 1), kek(&rotated, 2));
}

#[test]
fn a_counter_that_would_overflow_stops_a_rotation() {
    let backend = MemoryBackend::new();
    let pass = passphrase("a passphrase");
    let last = create_vault(&backend, &params(&pass, u32::MAX, 1)).expect("creates");
    assert_eq!(
        rotate_root(&MemoryBackend::new(), &last.unlocked, &params(&pass, 1, 1)).map(|_| ()),
        format(FormatError::Limit),
        "epoch"
    );
    let last = create_vault(&MemoryBackend::new(), &params(&pass, 1, u32::MAX)).expect("creates");
    assert_eq!(
        rotate_root(&MemoryBackend::new(), &last.unlocked, &params(&pass, 1, 1)).map(|_| ()),
        format(FormatError::Limit),
        "keyring generation"
    );
}

/// The key files are the four of `create_vault`, in the order that puts the slot last.
#[test]
fn a_create_cut_short_at_any_step_leaves_no_vault_and_never_a_wrong_key() {
    let pass = passphrase("a passphrase for the crash test");
    let steps = for_each_crash_point_shaped(
        MemoryBackend::new,
        |backend| {
            create_vault(backend, &params(&pass, 1, 1))
                .map(|_| ())
                .map_err(|error| match error {
                    KeysError::Backend(backend) => backend,
                    other => panic!("only the backend fails here: {other:?}"),
                })
        },
        |point, survivor| {
            let files = survivor.files();
            let kinds: Vec<&str> = files
                .keys()
                .map(|key| match key {
                    StoreKey::VaultSigningKey => "sign",
                    StoreKey::LogKey => "log",
                    StoreKey::Keyring(_) => "keyring",
                    StoreKey::Epoch(_) => "epoch",
                    StoreKey::Slot(_) => "slot",
                    _ => "other",
                })
                .collect();
            let order = ["sign", "log", "keyring", "epoch", "slot"];
            let expected: Vec<&str> = order.iter().copied().take(files.len()).collect();
            let mut sorted = kinds.clone();
            sorted.sort_by_key(|kind| order.iter().position(|o| o == kind));
            if sorted != expected || files.len() != usize::try_from(point.after).expect("count") {
                return Err(format!("files after the crash: {kinds:?}"));
            }
            let has_slot = files.keys().any(|key| matches!(key, StoreKey::Slot(_)));
            if has_slot && files.len() != 5 {
                return Err("a slot without every key file".to_owned());
            }
            // An unlock of what is left is a clear error, never keys: with no slot there is
            // nothing to open with, and with all five files the unknown vault does not match.
            let any_id = VaultId::try_from_bytes([3; 16]).expect("id");
            let none = crypthix_crypto::hash::hash(HashLabel::File, b"no such config");
            match unlock_with(
                survivor,
                &any_id,
                &none,
                &Credential::Passphrase(&pass),
                &UnlockHints::default(),
                FAST,
            ) {
                Ok(_) => Err("a partial store unlocked".to_owned()),
                Err(_) => Ok(()),
            }
        },
    )
    .expect("every crash point is clean");
    assert_eq!(steps, 5, "five puts");
}

#[test]
fn a_failing_or_lost_put_is_the_backends_error_and_leaves_an_unusable_prefix() {
    let pass = passphrase("a passphrase for the fault test");
    for at in 0..5 {
        let backend = FaultBackend::new(
            MemoryBackend::new(),
            Fault::ErrorAt(at, BackendError::Unavailable),
        );
        let result = create_vault(&backend, &params(&pass, 1, 1)).map(|_| ());
        assert_eq!(
            result,
            Err(KeysError::Backend(BackendError::Unavailable)),
            "put {at}"
        );
        assert!(backend.applied(), "the fault was reached");
        let kept = backend.into_inner().files();
        assert_eq!(
            kept.len(),
            usize::try_from(at).expect("count"),
            "the puts before it stay"
        );
        assert!(
            !kept.keys().any(|key| matches!(key, StoreKey::Slot(_))),
            "no slot without all keys"
        );
    }
}

#[test]
fn a_failing_store_is_the_backends_error_when_unlocking() {
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    for at in 0..5 {
        let faulty = FaultBackend::new(
            backend_clone(&backend),
            Fault::ErrorAt(at, BackendError::Unavailable),
        );
        let result = open(&faulty, &vault, &Credential::Passphrase(&pass)).map(|_| ());
        assert_eq!(
            result,
            Err(KeysError::Backend(BackendError::Unavailable)),
            "operation {at}"
        );
        assert!(faulty.applied());
    }
}

fn backend_clone(backend: &MemoryBackend) -> MemoryBackend {
    MemoryBackend::from_files(backend.files())
}

/// Unlocks with hints, returning the epochs whose KEK the result holds.
fn unlocked_epochs(
    backend: &dyn Backend,
    vault: &NewVault,
    retired: &[Epoch],
    oldest_live_epoch: Option<Epoch>,
) -> Result<Vec<u32>, KeysError> {
    let credential = Credential::Recovery(&sheet(vault));
    let unlocked = unlock_with(
        backend,
        &vault.unlocked.vault_id,
        &vault.root_commit,
        &credential,
        &UnlockHints {
            opened_slots: &[],
            retired_epochs: retired,
            oldest_live_epoch,
        },
        FAST,
    )?;
    Ok(unlocked.epoch_file_hashes.keys().map(|e| e.get()).collect())
}

/// E7 marks an epoch retired in the root and leaves its key file for E8, so the file is there
/// when the vault is opened again: the file is skipped, never opened, and the vault unlocks.
#[test]
fn a_key_file_of_a_retired_epoch_is_skipped_unread_and_the_vault_unlocks() {
    let backend = MemoryBackend::new();
    let (vault, _) = made(&backend);
    let one = Epoch::try_new(1).expect("epoch");
    let two = Epoch::try_new(2).expect("epoch");
    let three = Epoch::try_new(3).expect("epoch");
    let second = crate::new_epoch(
        &backend,
        &vault.unlocked,
        one,
        vault.unlocked.keyring_gen,
        10,
    )
    .expect("epoch 2");
    assert_eq!(second.epoch, two);
    crate::new_epoch(
        &backend,
        &vault.unlocked,
        two,
        vault.unlocked.keyring_gen,
        20,
    )
    .expect("epoch 3");
    assert_eq!(
        unlocked_epochs(&backend, &vault, &[], None),
        Ok(vec![1, 2, 3])
    );
    assert_eq!(
        unlocked_epochs(&backend, &vault, &[one], None),
        Ok(vec![2, 3]),
        "a retired epoch's KEK is never recovered"
    );
    // Even a damaged file of a retired epoch is not read, so it cannot stop an unlock.
    let damaged = {
        let mut file = backend
            .files()
            .into_iter()
            .find(|(key, _)| *key == StoreKey::Epoch(one))
            .expect("epoch 1 file")
            .1;
        file[40] ^= 1;
        file
    };
    let replaced = MemoryBackend::from_files(
        backend
            .files()
            .into_iter()
            .map(|(key, bytes)| {
                let bytes = if key == StoreKey::Epoch(one) {
                    damaged.clone()
                } else {
                    bytes
                };
                (key, bytes)
            })
            .collect(),
    );
    assert!(unlocked_epochs(&replaced, &vault, &[], None).is_err());
    assert_eq!(
        unlocked_epochs(&replaced, &vault, &[one], None),
        Ok(vec![2, 3])
    );
    // The oldest live epoch of the root does the same for every file below it.
    assert_eq!(
        unlocked_epochs(&backend, &vault, &[], Some(three)),
        Ok(vec![3])
    );
    assert_eq!(
        unlocked_epochs(&backend, &vault, &[], Some(two)),
        Ok(vec![2, 3])
    );
    // Skipping everything leaves no key: nothing to open the root with.
    assert_eq!(
        unlocked_epochs(&backend, &vault, &[one, two, three], None),
        Err(KeysError::Format(FormatError::MissingKey))
    );
}

/// A vault that rotates every day adds an epoch key file a day and E7 deletes none (E8 does), so
/// the count of files must not lock the vault out: files below the oldest live epoch are not
/// counted (FS-90, security finding on `MAX_EPOCH_FILES`).
#[test]
fn retired_epoch_files_do_not_count_against_the_epoch_file_limit() {
    let backend = MemoryBackend::new();
    let (vault, _) = made(&backend);
    let live = Epoch::try_new(2_000).expect("epoch");
    let below = Epoch::try_new(1_999).expect("epoch");
    crate::new_epoch(
        &backend,
        &vault.unlocked,
        below,
        vault.unlocked.keyring_gen,
        5,
    )
    .expect("epoch 2000");
    let junk = u32::try_from(MAX_EPOCH_FILES).expect("small") + 100;
    for n in 2..=junk {
        let key = StoreKey::Epoch(Epoch::try_new(n).expect("epoch"));
        let _created = backend.put(&key, b"x", PutMode::IfAbsent).expect("put");
    }
    assert_eq!(
        unlocked_epochs(&backend, &vault, &[], None),
        Err(KeysError::Format(FormatError::Limit)),
        "without the floor the listing is over the bound"
    );
    assert_eq!(
        unlocked_epochs(&backend, &vault, &[], Some(live)),
        Ok(vec![2_000])
    );
}

#[test]
fn a_new_vault_holds_a_log_key_that_an_unlock_returns() {
    // Format spec 15: the log key is random, wrapped under K_logkey in keys/log-key.chx.
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    assert!(
        backend.file(&StoreKey::LogKey).is_some(),
        "the file is written"
    );
    let made_key = vault
        .unlocked
        .log_key
        .as_ref()
        .expect("the new vault has a log key");
    let opened = open(&backend, &vault, &Credential::Passphrase(&pass)).expect("unlocks");
    let opened_key = opened.log_key.as_ref().expect("unlock returns the log key");
    let aad = crypthix_crypto::aad::Aad::new(crypthix_crypto::label::AadLabel::LogDetails);
    let sealed = crypthix_crypto::cx_aead::seal(
        made_key,
        &aad,
        b"entry",
        crypthix_crypto::cx_aead::NonceKind::Hedged,
    )
    .expect("seals");
    let plain = crypthix_crypto::cx_aead::open(opened_key, &aad, &sealed).expect("opens");
    assert_eq!(plain.as_slice(), b"entry");
    // The recovery sheet opens the same key.
    let by_sheet = open(&backend, &vault, &Credential::Recovery(&sheet(&vault))).expect("unlocks");
    assert!(by_sheet.log_key.is_some());
}

#[test]
fn a_store_without_a_log_key_file_unlocks_with_none_and_a_damaged_one_does_not_unlock() {
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    let file = backend.file(&StoreKey::LogKey).expect("written");
    let _ = backend.delete(&StoreKey::LogKey).expect("deletes");
    let opened = open(&backend, &vault, &Credential::Passphrase(&pass)).expect("unlocks");
    assert!(opened.log_key.is_none(), "no stand-in key is made (FS-30)");
    let mut bad = file;
    let last = bad.len() - 1;
    bad[last] ^= 1;
    let _ = backend
        .put(
            &StoreKey::LogKey,
            &bad,
            crypthix_types::backend::PutMode::IfAbsent,
        )
        .expect("puts");
    assert!(open(&backend, &vault, &Credential::Passphrase(&pass)).is_err());
}

#[test]
fn a_root_rotation_makes_a_new_log_key() {
    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    let new_backend = MemoryBackend::new();
    let rotated =
        rotate_root(&new_backend, &vault.unlocked, &params(&pass, 1, 1)).expect("rotates");
    assert_ne!(
        backend.file(&StoreKey::LogKey),
        new_backend.file(&StoreKey::LogKey)
    );
    assert!(rotated.unlocked.log_key.is_some());
}

/// M-154: a store that also holds a TPM slot still opens with the passphrase and the recovery
/// text, and a wrong passphrase is `Decrypt`, whatever order the slot files come in.
#[cfg(feature = "tpm")]
#[test]
fn a_tpm_slot_in_the_store_touches_no_other_way_in() {
    use crate::tpm::fake::FakeTpm;
    use crate::tpm::{
        PcrSelection, RecoveryProof, SingleFactorConsent, TpmSlotParams, seal_tpm_slot,
    };

    let backend = MemoryBackend::new();
    let (vault, pass) = made(&backend);
    let id = vault.unlocked.vault_id;
    let root_key = vault.unlocked.root.root_key(&id).expect("root key");
    let proof = RecoveryProof::confirm(&sheet(&vault), &id, &vault.unlocked.root).expect("proof");
    let pcrs = PcrSelection::new(&[4, 7]).expect("pcrs");
    let mut tpm = FakeTpm::new();
    // The TPM slot file must sort after the passphrase slot's, where the old loop kept its error
    // instead of the passphrase slot's: slot IDs are random, so draw until it does.
    let mut tpm_slot = None;
    for _ in 0..64 {
        let (slot_id, file) = seal_tpm_slot(
            &mut tpm,
            &TpmSlotParams {
                vault_id: &id,
                share_set_id: ShareSetId::try_from_bytes([3; 16]).expect("id"),
                share_set_version: ShareSetVersion::try_new(1).expect("version"),
                x: NonZeroU8::new(1).expect("x"),
                share_count: 2,
                secret: &vault.unlocked.root,
                root_key: &root_key,
                pcrs: &pcrs,
                pin: None,
                proof: &proof,
                consent: Some(SingleFactorConsent::user_agreed_the_tpm_alone_opens_the_vault()),
            },
        )
        .expect("enrols");
        if StoreKey::Slot(slot_id) > StoreKey::Slot(vault.slot_id) {
            tpm_slot = Some((slot_id, file));
            break;
        }
    }
    let (slot_id, file) = tpm_slot.expect("a slot id that sorts last, within 64 draws");
    let _put = backend
        .put(&StoreKey::Slot(slot_id), &file, PutMode::IfAbsent)
        .expect("put");
    let by_pass = open(&backend, &vault, &Credential::Passphrase(&pass)).expect("passphrase");
    assert_eq!(by_pass.opened_slot, Some((vault.slot_id, fast_params())));
    assert!(open(&backend, &vault, &Credential::Recovery(&sheet(&vault))).is_ok());
    let wrong = passphrase("correct horse battery stapl");
    assert_eq!(
        open(&backend, &vault, &Credential::Passphrase(&wrong)).map(|_| ()),
        format(FormatError::Decrypt),
        "the TPM slot's file is not the error of a wrong passphrase"
    );
    // Only a TPM slot in the store: no passphrase slot to try.
    let only_tpm = damaged(&backend, |files| {
        files.remove(&StoreKey::Slot(vault.slot_id));
    });
    assert_eq!(
        open(&only_tpm, &vault, &Credential::Passphrase(&pass)).map(|_| ()),
        format(FormatError::MissingKey)
    );
}

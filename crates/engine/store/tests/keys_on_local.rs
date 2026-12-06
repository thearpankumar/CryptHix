//! Key-file I/O through `crypthix-keys` on the local backend (FS-87, FS-92, FS-39): a vault
//! made and unlocked on real files, and a vault made on a file system that crashes at every
//! step. Each Argon2id run costs its 256 MiB floor, so these run with `--ignored`.
#![cfg(target_os = "linux")]

mod common;

use std::ops::ControlFlow;

use common::scratch;
use common::sim_fs::{IMAGES, SimFs};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::{CreateParams, Credential, UnlockHints, create_vault, unlock};
use crypthix_store::{LocalBackend, VaultDir};
use crypthix_types::backend::{Backend, ListEntry};
use crypthix_types::id::{Epoch, KeyringGen, ShareSetVersion};
use crypthix_types::store_key::{StoreKey, StorePrefix};

fn passphrase() -> Passphrase {
    Passphrase::new_normalized("correct horse battery staple".to_owned()).expect("buffer")
}

fn params(passphrase: &Passphrase) -> CreateParams<'_> {
    CreateParams {
        passphrase,
        kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
        created_at: 1_700_000_000,
        epoch: Epoch::try_new(1).expect("epoch"),
        keyring_gen: KeyringGen::try_new(1).expect("gen"),
        share_set_version: ShareSetVersion::try_new(1).expect("version"),
    }
}

fn keys_of(backend: &dyn Backend) -> Vec<StoreKey> {
    let mut found = Vec::new();
    backend
        .list(StorePrefix::Keys, &mut |entry| {
            if let ListEntry::File { key, .. } = entry {
                found.push(key);
            }
            ControlFlow::Continue(())
        })
        .expect("lists");
    found
}

#[test]
#[ignore = "slow: Argon2id at its 256 MiB floor, twice"]
fn a_vault_made_on_real_files_unlocks_from_the_listing_of_its_keys() {
    let dir = VaultDir::create(&scratch("keys-real").join("v")).expect("creates");
    let lock = dir.lock_writer().expect("locks");
    let backend = dir.writer_backend(&lock).expect("backend");
    let pass = passphrase();
    let made = create_vault(&backend, &params(&pass)).expect("creates the key files");
    let keys = keys_of(&backend);
    assert_eq!(
        keys.len(),
        5,
        "signing key, log key, slot, keyring and epoch file"
    );
    // The files are private and whole, written once.
    for key in &keys {
        let path = dir.path().join("store").join(key.to_string());
        let permissions = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).expect("exists").permissions(),
        );
        assert_eq!(permissions & 0o777, 0o600, "{key}");
    }
    let id = made.unlocked.vault_id;
    let opened = unlock(
        &backend,
        &id,
        &made.root_commit,
        &Credential::Passphrase(&pass),
        &UnlockHints::default(),
    )
    .expect("unlocks over the real listing");
    assert_eq!(opened.keyring_gen, made.unlocked.keyring_gen);
    assert_eq!(opened.active_epoch, made.unlocked.active_epoch);
    // A second create into the same store (it fails or adds files) replaces nothing: every file
    // is as it was.
    let before: Vec<Vec<u8>> = keys
        .iter()
        .map(|key| std::fs::read(dir.path().join("store").join(key.to_string())).expect("reads"))
        .collect();
    let _second = create_vault(&backend, &params(&pass));
    for (key, bytes) in keys.iter().zip(&before) {
        let now = std::fs::read(dir.path().join("store").join(key.to_string())).expect("reads");
        assert_eq!(&now, bytes, "{key} was never replaced");
    }
}

#[test]
#[ignore = "slow: Argon2id at its 256 MiB floor for every crash point"]
fn a_vault_made_by_a_crashing_machine_has_a_slot_only_after_every_other_key_file() {
    // The slot is written last, so a store cut short has no slot and `unlock` has nothing to
    // open (FS-87): at every crash point and in every image of what was lost, a visible slot
    // implies the signing key, log key, keyring and epoch file are visible too.
    let pass = passphrase();
    let dry = LocalBackend::new(SimFs::with_layout());
    let _ = create_vault(&dry, &params(&pass)).expect("creates");
    let total = dry.fs().ops();
    for crash in 0..=total {
        let fs = SimFs::with_layout();
        fs.crash_after(crash);
        let backend = LocalBackend::new(fs);
        let outcome = create_vault(&backend, &params(&pass));
        for image in IMAGES {
            let restarted = LocalBackend::new(backend.fs().image(image));
            let keys = keys_of(&restarted);
            let has = |want: fn(&StoreKey) -> bool| keys.iter().any(want);
            if has(|key| matches!(key, StoreKey::Slot(_))) {
                assert!(
                    has(|key| matches!(key, StoreKey::VaultSigningKey))
                        && has(|key| matches!(key, StoreKey::LogKey))
                        && has(|key| matches!(key, StoreKey::Keyring(_)))
                        && has(|key| matches!(key, StoreKey::Epoch(_))),
                    "crash {crash}, {image:?}: a slot without the files it opens"
                );
            }
            if outcome.is_ok() {
                assert_eq!(
                    keys.len(),
                    5,
                    "crash {crash}: a finished create loses nothing"
                );
            }
        }
    }
}

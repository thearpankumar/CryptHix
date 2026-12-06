//! The sleep wipe against a real vault: once the held vault is given up, no key of it keeps an
//! arena alive, so the release before a sleep leaves nothing mapped (M-11, T-30).
//!
//! This file holds one test, so no other test of the process holds keys while it counts them.
#![cfg(target_os = "linux")]

use std::time::Duration;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::secure_mem;
use crypthix_keys::Credential;
use crypthix_store::{RealFs, VaultDir};
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;

const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

#[test]
fn a_vault_given_up_leaves_no_key_arena_that_a_sleep_would_have_to_keep() {
    use std::os::unix::fs::DirBuilderExt;
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("wipe-real-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("folder");
    let staging = root.join("staging");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .expect("staging");
    let dir = VaultDir::create(&staging).unwrap_or_else(|e| panic!("{e:?}"));
    let backend = dir.backend();
    let made = init_into(
        &backend,
        &RealFs::new(staging.clone()),
        &InitParams {
            passphrase: &pass(),
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: 1_700_000_000,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let id = made.vault_id;
    drop((made.sheet, dir, backend));
    let path = root.join(hex(id.as_bytes()));
    std::fs::rename(&staging, &path).expect("renames");

    let held = HeldVault::open(
        &path,
        &id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let while_open = secure_mem::release_key_arenas();
    assert!(
        while_open.kept >= 1,
        "an open vault holds keys, so a release keeps their arena: {while_open:?}"
    );
    drop(held);
    let after = secure_mem::release_key_arenas();
    assert_eq!(
        after.kept, 0,
        "a vault given up leaves no live key: a sleep would find nothing to keep ({after:?})"
    );
    assert_eq!(
        secure_mem::status().key_slots_total,
        0,
        "no key slot is mapped any more"
    );
}

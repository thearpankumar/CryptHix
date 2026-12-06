//! The key holder's side of the response playbook: a freeze pins a snapshot and is logged in
//! the same commit, an emergency rotation rotates the KEK, one pin for each batch (A8, M-30).
#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::session::hex;
use crypthix_vault::snapshot::Response;

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("response-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("folder");
    dir
}

fn make(name: &str) -> (PathBuf, VaultId) {
    use std::os::unix::fs::DirBuilderExt;
    let root = folder(name);
    let staging = root.join("staging");
    fs::DirBuilder::new()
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
            now: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    drop((dir, backend));
    let id = root.join(hex(made.vault_id.as_bytes()));
    fs::rename(&staging, &id).expect("renames");
    (id, made.vault_id)
}

fn held(path: &Path, id: &VaultId) -> HeldVault {
    HeldVault::open(
        path,
        id,
        &Credential::Passphrase(&pass()),
        Duration::from_secs(1),
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

fn what(operation: u8, n: u8) -> Response {
    Response {
        operation,
        program: [n; 32],
        path: [9; 32],
        tree: Vec::new(),
    }
}

fn texts(vault: &HeldVault) -> Vec<String> {
    let (lines, _) = vault.log(100).expect("log");
    lines.into_iter().map(|l| l.text).collect()
}

#[test]
fn a_batch_of_freezes_pins_one_snapshot_and_logs_all() {
    let (path, id) = make("batch");
    let mut vault = held(&path, &id);
    let list = [
        what(crypthix_log::OP_RESPONSE_FREEZE_TREE, 1),
        what(crypthix_log::OP_RESPONSE_FREEZE_TREE, 2),
        what(crypthix_log::OP_RESPONSE_FREEZE_VAULT, 3),
    ];
    let done = vault.apply_responses(NOW + 5, &list).expect("applies");
    assert_eq!(
        done.iter().filter(|r| r.pinned.is_some()).count(),
        1,
        "one pin"
    );
    assert!(
        done.iter().all(|r| !r.pin_refused),
        "a bound is not a refusal"
    );
    let pins: Vec<_> = vault
        .snapshot_list()
        .expect("list")
        .into_iter()
        .filter(|s| format!("{:?}", s.origin).contains("Pin"))
        .collect();
    assert_eq!(pins.len(), 1);
    let text = texts(&vault);
    assert_eq!(
        text.iter()
            .filter(|t| t.contains("freezes of the tree"))
            .count(),
        2,
        "{text:?}"
    );
    assert_eq!(
        text.iter()
            .filter(|t| t.contains("freezes of the vault"))
            .count(),
        1
    );
}

#[test]
fn an_emergency_response_rotates_the_kek_and_logs_the_rotation() {
    let (path, id) = make("rotate");
    let mut vault = held(&path, &id);
    let before = vault.summary().epoch;
    let done = vault
        .apply_responses(NOW + 5, &[what(crypthix_log::OP_RESPONSE_ROTATE, 1)])
        .expect("applies");
    assert_eq!(done.len(), 1);
    assert_eq!(vault.summary().epoch, before + 1);
    let text = texts(&vault);
    assert!(text.iter().any(|t| t.starts_with("Rotate")), "{text:?}");
    assert!(
        text.iter().any(|t| t.contains("emergency rotations")),
        "{text:?}"
    );
}

#[test]
fn a_response_that_claims_nothing_the_vault_did_is_not_written() {
    // Revocation is not applied by the key holder, so no entry may say it was.
    let (path, id) = make("revoke");
    let mut vault = held(&path, &id);
    let done = vault
        .apply_responses(NOW + 5, &[what(crypthix_log::OP_RESPONSE_REVOKE, 1)])
        .expect("applies");
    assert_eq!(done.len(), 0);
    assert!(!texts(&vault).iter().any(|t| t.contains("withdrawn")));
}

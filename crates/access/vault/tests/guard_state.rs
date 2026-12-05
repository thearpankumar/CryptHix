//! The guard's state in a vault: the learning start is written once, at the first unlock, and
//! an exception is a protected change that writes the new list and its approval in one commit.
#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_log::Presence;
use crypthix_store::{RealFs, VaultDir};
use crypthix_types::id::VaultId;
use crypthix_vault::held::HeldVault;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::lock::Approver;
use crypthix_vault::session::hex;

const NOW: u64 = 1_700_000_000;
const PASS: &str = "violet kettle sparrow mosaic lantern";

fn pass() -> Passphrase {
    Passphrase::new_normalized(PASS.to_owned()).expect("passphrase")
}

fn folder(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("gstate-{name}-{}", std::process::id()));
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

fn who() -> Approver {
    Approver {
        presence: Presence::Passphrase,
        uid: 1000,
        program: [7; 32],
    }
}

#[test]
fn learning_begins_once_and_a_reopened_vault_gives_the_same_start() {
    let (path, id) = make("begin");
    let mut vault = held(&path, &id);
    assert_eq!(vault.latest_guard_state().expect("reads"), None);
    let first = vault.begin_learning(NOW + 5).expect("begins");
    assert_eq!(first.learning_started, NOW + 5);
    let seq = vault.summary().root_seq;
    let again = vault.begin_learning(NOW + 99).expect("again");
    assert_eq!(again, first, "the start does not move");
    assert_eq!(vault.summary().root_seq, seq, "no second commit");
    drop(vault);
    let vault = held(&path, &id);
    assert_eq!(vault.latest_guard_state().expect("reads"), Some(first));
}

#[test]
fn an_exception_needs_presence_and_is_logged_with_its_approval() {
    let (path, id) = make("except");
    let mut vault = held(&path, &id);
    vault.begin_learning(NOW).expect("begins");
    let none = Approver {
        presence: Presence::None,
        ..who()
    };
    assert!(vault.add_exception(NOW + 1, [9; 32], &none).is_err());
    assert_eq!(
        vault
            .latest_guard_state()
            .expect("r")
            .expect("s")
            .exceptions
            .len(),
        0
    );
    let before = vault.summary().root_seq;
    let state = vault.add_exception(NOW + 2, [9; 32], &who()).expect("adds");
    assert_eq!(state.exceptions, vec![[9; 32]]);
    assert_eq!(vault.summary().root_seq, before + 1, "one commit");
    vault.add_exception(NOW + 3, [3; 32], &who()).expect("adds");
    let state = vault.latest_guard_state().expect("r").expect("s");
    assert_eq!(state.exceptions, vec![[3; 32], [9; 32]], "sorted");
    assert_eq!(state.learning_started, NOW, "the start is kept");
    let again = vault
        .add_exception(NOW + 4, [3; 32], &who())
        .expect("again");
    assert_eq!(again, state, "a repeat changes nothing");
    let (lines, _) = vault.log(usize::MAX).expect("log");
    let text: String = lines
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("guard-exception"),
        "the approval is logged: {text}"
    );
}

#[test]
fn removing_an_exception_needs_no_presence() {
    let (path, id) = make("remove");
    let mut vault = held(&path, &id);
    vault.begin_learning(NOW).expect("begins");
    vault.add_exception(NOW + 1, [3; 32], &who()).expect("adds");
    let state = vault.remove_exception(NOW + 2, [3; 32]).expect("removes");
    assert_eq!(state.exceptions, Vec::<[u8; 32]>::new());
    assert_eq!(vault.latest_guard_state().expect("r").expect("s"), state);
}

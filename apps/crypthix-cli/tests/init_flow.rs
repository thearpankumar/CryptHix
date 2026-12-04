//! `init` and the opening of what it made, on the simulated disk of the store tests.
#![cfg(target_os = "linux")]

#[path = "../../../crates/engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use crypthix_cli::init::{InitParams, init_into};
use crypthix_cli::session::{Trust, open_vault};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, StateRead, read_state};
use sim_fs::SimFs;

const NOW: u64 = 1_700_000_000;

fn floor() -> KdfParams {
    KdfParams::new(262_144, 3, 1).expect("floor")
}

fn pass(text: &str) -> Passphrase {
    Passphrase::new_normalized(text.to_owned()).expect("passphrase")
}

#[test]
fn a_new_vault_opens_with_its_passphrase_and_with_its_recovery_sheet() {
    let backend = LocalBackend::new(SimFs::with_layout());
    let secret = pass("violet kettle sparrow mosaic lantern");
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: floor(),
            now: NOW,
        },
    )
    .expect("init");
    let opened = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &Credential::Passphrase(&secret),
        &Trust::Strict,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(opened.root.root_seq().get(), 1);
    let text = std::str::from_utf8(made.sheet.as_slice())
        .expect("words")
        .to_owned();
    assert_eq!(text.split(' ').count(), 47);
    let by_sheet = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &Credential::Recovery(&text),
        &Trust::Strict,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(by_sheet.root.root_seq().get(), 1);
    let wrong = pass("a different passphrase entirely");
    let refused = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &Credential::Passphrase(&wrong),
        &Trust::Strict,
    );
    assert!(
        refused.is_err(),
        "a wrong passphrase must not open the vault"
    );
    match read_state(backend.fs(), &opened.ctx.state_key, true).expect("state") {
        StateRead::Known(state) => assert_eq!(state.last_root_seq.get(), 1),
        _ => panic!("no state"),
    }
}

#[test]
fn a_slot_that_asks_for_more_than_the_device_recorded_is_refused() {
    let backend = LocalBackend::new(SimFs::with_layout());
    let secret = pass("violet kettle sparrow mosaic lantern");
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: floor(),
            now: NOW,
        },
    )
    .expect("init");
    let credential = Credential::Passphrase(&secret);
    let opened = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &credential,
        &Trust::Strict,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    // The device recorded less than the slot asks for (a slot a backend made dearer).
    let StateRead::Known(mut state) =
        read_state(backend.fs(), &opened.ctx.state_key, true).expect("state")
    else {
        panic!("no state")
    };
    state.slot_params[0].m_cost /= 2;
    crypthix_store::retrust_state(backend.fs(), &opened.ctx.state_key, &state).expect("writes");
    let error = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &credential,
        &Trust::Strict,
    )
    .err()
    .expect("refused");
    assert!(error.to_string().contains("KdfRaised"), "{error}");
    assert_eq!(error.exit_code(), 3);
}

#[test]
fn a_dearer_slot_is_refused_before_its_derivation_runs() {
    let backend = LocalBackend::new(SimFs::with_layout());
    let secret = pass("violet kettle sparrow mosaic lantern");
    // The slot asks for twice the memory of the floor.
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: KdfParams::new(524_288, 3, 1).expect("params"),
            now: NOW,
        },
    )
    .expect("init");
    let opened = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &Credential::Passphrase(&secret),
        &Trust::Strict,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let StateRead::Known(mut state) =
        read_state(backend.fs(), &opened.ctx.state_key, true).expect("state")
    else {
        panic!("no state")
    };
    assert_eq!(state.slot_params[0].m_cost, 524_288, "the record");
    state.slot_params[0].m_cost = 262_144;
    crypthix_store::retrust_state(backend.fs(), &opened.ctx.state_key, &state).expect("writes");
    // A WRONG passphrase: a derivation would end in a failed unwrap, so the refusal can only
    // come from a check made before the derivation ran (M-10, FS-41).
    let wrong = pass("a different passphrase entirely");
    let error = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &Credential::Passphrase(&wrong),
        &Trust::Strict,
    )
    .err()
    .expect("refused");
    assert!(error.to_string().contains("KdfRaised"), "{error}");
    assert!(error.to_string().contains("was not run"), "{error}");
    assert_eq!(error.exit_code(), 3);
    // With the record at the slot's own parameters the same wrong passphrase is a plain failure.
    state.slot_params[0].m_cost = 524_288;
    crypthix_store::retrust_state(backend.fs(), &opened.ctx.state_key, &state).expect("writes");
    let error = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &Credential::Passphrase(&wrong),
        &Trust::Strict,
    )
    .err()
    .expect("refused");
    assert!(!error.to_string().contains("KdfRaised"), "{error}");
}

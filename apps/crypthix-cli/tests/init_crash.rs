//! `init` crashed after every step of the file model, in the three disk images (M-44, FS-81,
//! FS-87): the enrolment (the device key file) lands last, so a device that is enrolled always
//! opens its vault, and a vault that opens at all is whole, with its root and its state.
#![cfg(target_os = "linux")]

#[path = "../../../crates/engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use crypthix_cli::init::{InitParams, init_into};
use crypthix_cli::session::{DEVICE_KEY_PATH, Trust, open_vault};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, StateRead, read_state};
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use sim_fs::{IMAGES, Image, SimFs};

fn pass() -> Passphrase {
    Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned())
        .expect("passphrase")
}

fn params(secret: &Passphrase) -> InitParams<'_> {
    InitParams {
        passphrase: secret,
        kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
        now: 1_700_000_000,
    }
}

#[test]
fn a_crash_at_any_step_of_init_leaves_nothing_half_enrolled() {
    let secret = pass();
    let dry = LocalBackend::new(SimFs::with_layout());
    init_into(&dry, dry.fs(), &params(&secret)).expect("init");
    let total = dry.fs().ops();
    assert!(total > 30, "{total} steps");
    for_each_case(total + 3, |crash| {
        let backend = LocalBackend::new(SimFs::with_layout());
        backend.fs().crash_after(crash);
        let result = init_into(&backend, backend.fs(), &params(&secret));
        // Images that hold the same disk open the same way: each disk is opened once (an
        // open derives Argon2id), and every image is still judged by the rules for it.
        let mut seen: Vec<(Disk, Outcome)> = Vec::new();
        for image in IMAGES {
            let restarted = LocalBackend::new(backend.fs().image(image));
            let disk = restarted.fs().disk();
            let outcome = if let Some((_, outcome)) = seen.iter().find(|(d, _)| *d == disk) {
                outcome.clone()
            } else {
                let outcome = outcome_of(&restarted, &secret);
                seen.push((disk, outcome.clone()));
                outcome
            };
            let Some(opened) = outcome.opened else {
                if outcome.enrolled || result.is_ok() {
                    return Err(format!("crash {crash} {image:?}: enrolled with no config"));
                }
                continue;
            };
            match opened {
                Ok(Err(why)) => return Err(format!("crash {crash} {image:?}: {why}")),
                Err(error) if outcome.enrolled || (result.is_ok() && image == Image::Lost) => {
                    return Err(format!(
                        "crash {crash}/{total} {image:?}: enrolled but does not open: {error}"
                    ));
                }
                // Whole at root 1, or not enrolled and not opened: both are allowed.
                Ok(Ok(())) | Err(_) => {}
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

type Disk = (
    std::collections::BTreeMap<String, Vec<u8>>,
    std::collections::BTreeSet<String>,
);

/// What a restarted machine finds: whether the device is enrolled, and, when the store names a
/// vault, whether it opens (`Err`), and if it does, why it is not whole at root 1 (`Ok(Err)`).
#[derive(Clone)]
struct Outcome {
    enrolled: bool,
    opened: Option<Result<Result<(), String>, String>>,
}

fn outcome_of(restarted: &LocalBackend<SimFs>, secret: &Passphrase) -> Outcome {
    let enrolled = restarted.fs().content(DEVICE_KEY_PATH).is_some();
    let opened = vault_id_of(restarted).map(|id| {
        open_vault(
            restarted,
            restarted.fs(),
            &id,
            &Credential::Passphrase(secret),
            &Trust::Strict,
        )
        .map(|o| {
            let state =
                read_state(restarted.fs(), &o.ctx.state_key, true).map_err(|e| format!("{e:?}"))?;
            let StateRead::Known(state) = state else {
                return Err("no state".to_owned());
            };
            if o.root.root_seq().get() != 1 || state.last_root_seq.get() != 1 {
                return Err("not at root 1".to_owned());
            }
            Ok(())
        })
        .map_err(|error| error.to_string())
    });
    Outcome { enrolled, opened }
}

/// The vault id named by the config file in the store, if there is one: the body's key -1 is
/// the byte `0x20` and a 16-byte string head `0x50`, then the ID, and the config check settles
/// which candidate is right.
fn vault_id_of(backend: &LocalBackend<SimFs>) -> Option<VaultId> {
    let file = backend.fs().content("store/configs/1.chx")?;
    file.windows(18).find_map(|w| {
        if w[..2] != [0x20, 0x50] {
            return None;
        }
        let id = VaultId::try_from_bytes(w[2..].try_into().ok()?).ok()?;
        crypthix_core::trust::ConfigFile::open(&file, &id, None)
            .ok()
            .map(|_| id)
    })
}

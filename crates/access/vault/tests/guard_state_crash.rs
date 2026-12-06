//! A crash at every step of the commit that writes the guard's state, with the approval of an
//! exception beside it, leaves both entries or neither, and the state in force is the old one or
//! the new one and never a mix (A16, FS-87, FS-88). It is the commit `begin_learning` and
//! `add_exception` make, with no file in it.
#![cfg(target_os = "linux")]

#[path = "../../../engine/store/tests/common/sim_fs.rs"]
mod sim_fs;

use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_log::{Draft, GuardState, KIND_APPROVAL, KIND_GUARD_ALERT};
use crypthix_store::LocalBackend;
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use crypthix_vault::flow;
use crypthix_vault::init::{InitParams, init_into};
use crypthix_vault::log::{latest_guard_state, verify_log};
use crypthix_vault::session::{Opened, Trust, open_vault};
use sim_fs::{IMAGES, Image, SimFs};

const NOW: u64 = 1_700_000_000;

fn secret() -> Passphrase {
    Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).expect("p")
}

fn open(backend: &LocalBackend<SimFs>, id: &VaultId, sheet: &str) -> Result<Opened, String> {
    open_vault(
        backend,
        backend.fs(),
        id,
        &Credential::Recovery(sheet),
        &Trust::Strict,
    )
    .map_err(|e| e.to_string())
}

fn entries(backend: &LocalBackend<SimFs>, opened: &Opened) -> Result<u64, String> {
    verify_log(backend, opened, &mut |_| {})
        .map(|report| report.entries)
        .map_err(|e| e.to_string())
}

fn commit(
    backend: &LocalBackend<SimFs>,
    opened: &Opened,
    lock: &crypthix_store::WriterLock,
    drafts: Vec<Draft>,
) -> Result<(), String> {
    flow::commit_with_entries(
        opened,
        lock,
        backend,
        backend.fs(),
        Vec::<Change<'static>>::new(),
        NOW + 1,
        drafts,
    )
    .map(|_| ())
    .map_err(|e| e.to_string())
}

fn approval() -> Draft {
    Draft {
        kind: KIND_APPROVAL,
        details: crypthix_log::AdminRecord {
            action: crypthix_log::ProtectedAction::GuardException,
            answer: None,
            presence: crypthix_log::Presence::Passphrase,
            approver_uid: 1000,
            approver_program: [7; 32],
            subject_program: Some([9; 32]),
            subject_path: None,
            operation: None,
            policy: None,
            previous_policy: None,
            taint: None,
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        }
        .encode()
        .expect("approval"),
    }
}

#[test]
fn a_crash_at_every_step_of_a_state_change_leaves_the_old_state_or_the_whole_new_one() {
    let backend = LocalBackend::new(SimFs::with_layout());
    let pass = secret();
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &pass,
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .expect("init");
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
    let scratch = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("gsc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = crypthix_store::VaultDir::create(&scratch.join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    let base = backend.fs().image(Image::Lost);
    let first = GuardState {
        learning_started: NOW,
        exceptions: Vec::new(),
    };
    let second = GuardState {
        learning_started: NOW,
        exceptions: vec![[9; 32]],
    };
    // The first state is written once, the way the first unlock does it.
    let started = {
        let backend = LocalBackend::new(base.image(Image::Lost));
        let opened = open(&backend, &made.vault_id, &sheet).expect("opens");
        commit(
            &backend,
            &opened,
            &lock,
            vec![Draft {
                kind: KIND_GUARD_ALERT,
                details: first.encode().expect("state"),
            }],
        )
        .expect("the first state");
        backend
    };
    let after_first = started.fs().image(Image::Lost);
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let opened = open(&backend, &made.vault_id, &sheet).unwrap_or_else(|e| panic!("{e}"));
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let result = commit(
            &backend,
            &opened,
            &lock,
            vec![
                Draft {
                    kind: KIND_GUARD_ALERT,
                    details: second.encode().expect("state"),
                },
                approval(),
            ],
        );
        (backend, result.is_ok(), before)
    };
    let (dry, ok, before) = run(after_first.image(Image::Lost), None);
    assert!(ok, "the dry run");
    let total = dry.fs().ops() - before;
    assert!(total > 5, "{total} steps");
    let opened = open(&started, &made.vault_id, &sheet).expect("opens");
    let old_entries = entries(&started, &opened).expect("entries");
    for_each_case(total + 3, |crash| {
        let (crashed, finished, _) = run(after_first.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let count = entries(&restarted, &opened)?;
            let state = latest_guard_state(&restarted, &opened)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: log: {e}"))?;
            let whole = count == old_entries + 2 && state.as_ref() == Some(&second);
            let old = count == old_entries && state.as_ref() == Some(&first);
            if !(whole || old && !finished) {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: {count} entries (was {old_entries}), state {state:?}"
                ));
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

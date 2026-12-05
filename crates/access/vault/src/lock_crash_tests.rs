//! A crash at every step of a delete request, a raised tick counter and the timer step that
//! applies the delete leaves a root that opens with a lock state that agrees with the snapshot
//! list: a snapshot is never gone while its pending delete still stands, and a pending change
//! is never half there (E17, M-32).
#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

use crate::error::VaultError;
use crate::flow::{self, Extras};
use crate::init::{InitParams, init_into};
use crate::lock::{Approver, Presence, request_delete, timer_step};
use crate::session::{Opened, Trust, open_vault};
use crate::snapshot::tests::sim_fs::{IMAGES, Image, SimFs};
use crate::snapshot::{create, list};
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_log::{Draft, KIND_SNAPSHOT, snapshot_tick_details};
use crypthix_snapshot::{DEFAULT_DELAY_SECS, TICK_SECS};
use crypthix_store::{LocalBackend, VaultDir, WriterLock};
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use crypthix_types::registry::SnapshotOrigin;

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

/// Two snapshots, a request to delete the first, the tick counter raised by the whole delay (as
/// a long-running key holder would have counted it) and the timer step that applies the delete.
fn story(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &LocalBackend<SimFs>,
) -> Result<(), VaultError> {
    let fs = backend.fs();
    let who = Approver {
        presence: Presence::Passphrase,
        uid: 1000,
        program: [0; 32],
    };
    create(opened, lock, backend, fs, NOW + 1, SnapshotOrigin::Hand)?;
    create(opened, lock, backend, fs, NOW + 2, SnapshotOrigin::Hand)?;
    request_delete(opened, lock, backend, fs, NOW + 10, 1, &who)?;
    let mut raised = opened.root.snapshot_lock().clone();
    raised.ticks += DEFAULT_DELAY_SECS / TICK_SECS;
    let draft = Draft {
        kind: KIND_SNAPSHOT,
        details: snapshot_tick_details(raised.ticks).map_err(|e| VaultError::failed("log", &e))?,
    };
    let landed = flow::commit_extras(
        opened,
        lock,
        backend,
        fs,
        Vec::<Change<'static>>::new(),
        NOW + 20,
        vec![draft],
        Extras::Lock(&raised),
    )?;
    flow::advance(opened, landed);
    timer_step(
        opened,
        lock,
        backend,
        fs,
        NOW + 10 + DEFAULT_DELAY_SECS,
        false,
    )?;
    Ok(())
}

#[test]
fn a_crash_at_every_step_of_a_delete_request_and_its_apply_leaves_a_lock_that_agrees_with_the_list()
{
    let secret = secret();
    let backend = LocalBackend::new(SimFs::with_layout());
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
            now: NOW,
        },
    )
    .expect("init");
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).expect("words");
    let scratch = std::env::temp_dir().join(format!("slc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("scratch");
    let dir = VaultDir::create(&scratch.join("v")).expect("dir");
    let lock = dir.lock_writer().expect("lock");
    let base = backend.fs().image(Image::Lost);
    let run = |fs: SimFs, crash: Option<u64>| {
        let backend = LocalBackend::new(fs);
        let mut opened = open(&backend, &made.vault_id, &sheet).unwrap_or_else(|e| panic!("{e}"));
        let before = backend.fs().ops();
        if let Some(c) = crash {
            backend.fs().crash_after(c);
        }
        let result = story(&mut opened, &lock, &backend);
        (backend, result.map_err(|e| e.to_string()), before)
    };
    let (dry, finished, before) = run(base.image(Image::Lost), None);
    assert_eq!(finished, Ok(()), "the dry run");
    let total = dry.fs().ops() - before;
    assert!(total > 20, "{total} steps");
    // The dry run ends with the delete applied: snapshot 1 gone, nothing pending.
    let done = open(&dry, &made.vault_id, &sheet).expect("opens");
    assert_eq!(
        list(&dry, &done)
            .expect("lists")
            .iter()
            .map(|s| s.seq)
            .collect::<Vec<_>>(),
        vec![2]
    );
    assert_eq!(done.root.snapshot_lock().pending, vec![]);
    for_each_case(total + 3, |crash| {
        let (crashed, ..) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            let seqs: Vec<u64> = list(&restarted, &opened)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: list: {e}"))?
                .iter()
                .map(|s| s.seq)
                .collect();
            let state = opened.root.snapshot_lock();
            let pending_one = state
                .pending
                .iter()
                .any(|c| c.target.is_some_and(|t| t.get() == 1));
            // A snapshot that is gone has no pending delete left, and a delete that stands
            // names a snapshot that is still there.
            if pending_one && !seqs.contains(&1) {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: snapshot 1 is gone with its delete pending"
                ));
            }
            if state.pending.len() > 1 || state.ticks > DEFAULT_DELAY_SECS / TICK_SECS {
                return Err(format!(
                    "crash {crash}/{total} {image:?}: a lock of no story"
                ));
            }
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

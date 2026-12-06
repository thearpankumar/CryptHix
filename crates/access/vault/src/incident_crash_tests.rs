//! A crash at every step of an incident's two commits leaves a root whose holds and log agree:
//! the entry that opens an incident and the holds on its snapshots land together or not at all,
//! and so do the entry that closes it and the release of its holds (A15, E17, FS-87).
#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

use super::*;
use crate::init::{InitParams, init_into};
use crate::session::{Trust, open_vault};
use crate::snapshot::tests::sim_fs::{IMAGES, Image, SimFs};
use crate::snapshot::{Response, create, respond};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, VaultDir};
use crypthix_testkit::for_each_case;
use crypthix_types::id::VaultId;
use crypthix_types::registry::SnapshotOrigin;

const NOW: u64 = 1_700_000_000;
const OFFENDER: [u8; 32] = [0xee; 32];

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

/// A clean snapshot, a freeze an hour later that pins one, the incident that the freeze opens
/// (its entry and the holds on both snapshots) and its close.
fn story(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &LocalBackend<SimFs>,
) -> Result<(), VaultError> {
    let fs = backend.fs();
    create(opened, lock, backend, fs, NOW + 1, SnapshotOrigin::Timer)?;
    let freeze = Response {
        operation: OP_RESPONSE_FREEZE_TREE,
        program: OFFENDER,
        path: [1; 32],
        tree: Vec::new(),
    };
    respond(opened, lock, backend, fs, NOW + 3_600, &freeze, true)?;
    let mut index = Index::default();
    let ids = open_due(&mut index, opened, lock, backend, fs, NOW + 3_700)?;
    let id = *ids
        .first()
        .ok_or_else(|| VaultError::Failed("none opened".to_owned()))?;
    close(
        opened,
        &mut index,
        lock,
        backend,
        fs,
        id,
        NOW + 3_800,
        Presence::Passphrase,
    )?;
    Ok(())
}

/// What a restart finds must agree: an open incident holds its snapshots, a closed one holds
/// none, and no hold names an incident that is not open.
fn agrees(backend: &LocalBackend<SimFs>, opened: &Opened) -> Result<(), String> {
    let mut index = Index::default();
    index
        .refresh(backend, opened, NOW + 10_000)
        .map_err(|e| format!("the log does not read: {e}"))?;
    let holds = &opened.root.snapshot_lock().holds;
    let mut open = 0;
    for info in index.incidents.values() {
        let mine = hold_reference(info.id);
        let held: Vec<u64> = holds
            .iter()
            .filter(|h| h.reference == mine)
            .map(|h| h.seq.get())
            .collect();
        if info.closed.is_some() {
            if !held.is_empty() {
                return Err(format!(
                    "incident {} is closed and still holds {held:?}",
                    info.id
                ));
            }
        } else {
            open += 1;
            let wanted: Vec<u64> = [info.open.clean, info.open.pinned]
                .into_iter()
                .flatten()
                .collect();
            if held != wanted {
                return Err(format!(
                    "incident {} is open and holds {held:?} for {wanted:?}",
                    info.id
                ));
            }
        }
    }
    let open_refs: Vec<[u8; 32]> = index
        .incidents
        .values()
        .filter(|i| i.closed.is_none())
        .map(|i| hold_reference(i.id))
        .collect();
    if let Some(orphan) = holds.iter().find(|h| !open_refs.contains(&h.reference)) {
        return Err(format!(
            "a hold on snapshot {} names no open incident ({open} open)",
            orphan.seq.get()
        ));
    }
    Ok(())
}

#[test]
fn a_crash_at_every_step_of_an_incident_open_and_close_leaves_holds_that_agree_with_the_log() {
    let secret = Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned())
        .expect("passphrase");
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
    let scratch = std::env::temp_dir().join(format!("icr-{}", std::process::id()));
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
    let done = open(&dry, &made.vault_id, &sheet).expect("opens");
    assert_eq!(
        done.root.snapshot_lock().holds.len(),
        0,
        "closed in the dry run"
    );
    agrees(&dry, &done).expect("the dry run agrees");
    for_each_case(total + 3, |crash| {
        let (crashed, ..) = run(base.image(Image::Lost), Some(crash));
        for image in IMAGES {
            let restarted = LocalBackend::new(crashed.fs().image(image));
            let opened = open(&restarted, &made.vault_id, &sheet)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: does not open: {e}"))?;
            agrees(&restarted, &opened)
                .map_err(|e| format!("crash {crash}/{total} {image:?}: {e}"))?;
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

//! A crash at every step of the lock's commits leaves a root that opens with a lock state that
//! agrees with the snapshot list: a snapshot is never gone while its pending change still
//! stands, and a pending change is never half there (E17, M-32). Two stories: a delete request,
//! a raised tick counter and the step that applies the delete; and an unpin, a retention
//! shortening, a cancel, the timer's own tick commit, the step that applies both waiting
//! changes and a retention raised at once.
#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

use crate::error::VaultError;
use crate::flow::{self, Extras};
use crate::init::{InitParams, init_into};
use crate::lock::{
    Approver, Presence, cancel, request_delete, request_unpin, set_retention, timer_step,
};
use crate::session::{Opened, Trust, open_vault};
use crate::snapshot::tests::sim_fs::{IMAGES, Image, SimFs};
use crate::snapshot::{create, list};
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_log::{Draft, KIND_SNAPSHOT, snapshot_tick_details};
use crypthix_snapshot::{DEFAULT_DELAY_SECS, Policy, TICK_SECS};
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

/// What a restart's root and snapshot numbers must agree on: the error names the fault.
type Agrees = dyn Fn(&Opened, &[u64]) -> Result<(), String> + Sync;

/// Runs `story` on a fresh vault with no crash and then with a crash after every file step, on
/// every image of the file system a restart may find. `ends` checks the root of the dry run and
/// `agrees` the root and the snapshot numbers a restart finds, each with the lock it holds.
fn crash_story(
    story: fn(&mut Opened, &WriterLock, &LocalBackend<SimFs>) -> Result<(), VaultError>,
    ends: &(dyn Fn(&LocalBackend<SimFs>, &Opened) + Sync),
    agrees: &Agrees,
) {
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
    let scratch = std::env::temp_dir().join(format!("slc-{}-{:p}", std::process::id(), &story));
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
    ends(&dry, &open(&dry, &made.vault_id, &sheet).expect("opens"));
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
            agrees(&opened, &seqs).map_err(|e| format!("crash {crash}/{total} {image:?}: {e}"))?;
        }
        Ok::<(), String>(())
    })
    .unwrap_or_else(|message| panic!("{message}"));
}

#[test]
fn a_crash_at_every_step_of_a_delete_request_and_its_apply_leaves_a_lock_that_agrees_with_the_list()
{
    crash_story(
        story,
        &|dry, done| {
            // The dry run ends with the delete applied: snapshot 1 gone, nothing pending.
            assert_eq!(
                list(dry, done)
                    .expect("lists")
                    .iter()
                    .map(|s| s.seq)
                    .collect::<Vec<_>>(),
                vec![2]
            );
            assert_eq!(done.root.snapshot_lock().pending, vec![]);
        },
        &|opened, seqs| {
            let state = opened.root.snapshot_lock();
            let pending_one = state
                .pending
                .iter()
                .any(|c| c.target.is_some_and(|t| t.get() == 1));
            // A snapshot that is gone has no pending delete left, and a delete that stands
            // names a snapshot that is still there.
            if pending_one && !seqs.contains(&1) {
                return Err("snapshot 1 is gone with its delete pending".to_owned());
            }
            if state.pending.len() > 1 || state.ticks > DEFAULT_DELAY_SECS / TICK_SECS {
                return Err("a lock of no story".to_owned());
            }
            Ok(())
        },
    );
}

fn windows(w: [u64; 3]) -> crypthix_types::snapshot_lock::Windows {
    crypthix_types::snapshot_lock::Windows {
        hourly_hours: w[0],
        daily_days: w[1],
        weekly_weeks: w[2],
    }
}

const SHORTER: [u64; 3] = [24, 7, 2];
const LONGER: [u64; 3] = [100, 60, 20];

/// A pin and a snapshot by hand; a request to remove the pin, one to shorten retention and one
/// to delete the other snapshot that is cancelled; a real tick step (the timer's own commit,
/// with the counter raised by one); the counter raised by the whole delay and the step that
/// applies both waiting changes; and a retention raised at once.
fn lock_story(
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
    create(opened, lock, backend, fs, NOW + 1, SnapshotOrigin::Pin)?;
    create(opened, lock, backend, fs, NOW + 2, SnapshotOrigin::Hand)?;
    request_unpin(opened, lock, backend, fs, NOW + 10, 1, &who)?;
    let shorter = Policy::new(SHORTER[0], SHORTER[1], SHORTER[2]).expect("windows");
    set_retention(opened, lock, backend, fs, NOW + 11, shorter, Some(&who))?;
    let asked = request_delete(opened, lock, backend, fs, NOW + 12, 2, &who)?;
    cancel(opened, lock, backend, fs, NOW + 13, asked.id)?;
    // The timer's own tick commit, after a whole hour of the key holder's clock.
    timer_step(opened, lock, backend, fs, NOW + 14 + TICK_SECS, true)?;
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
        NOW + 20 + TICK_SECS,
        vec![draft],
        Extras::Lock(&raised),
    )?;
    flow::advance(opened, landed);
    timer_step(
        opened,
        lock,
        backend,
        fs,
        NOW + 20 + DEFAULT_DELAY_SECS + TICK_SECS,
        false,
    )?;
    let longer = Policy::new(LONGER[0], LONGER[1], LONGER[2]).expect("windows");
    set_retention(
        opened,
        lock,
        backend,
        fs,
        NOW + 30 + DEFAULT_DELAY_SECS + TICK_SECS,
        longer,
        None,
    )?;
    Ok(())
}

#[test]
fn a_crash_at_every_step_of_an_unpin_a_retention_change_a_cancel_a_tick_and_their_apply_leaves_a_lock_that_agrees_with_the_list()
 {
    crash_story(
        lock_story,
        &|dry, done| {
            // The pin is gone, the snapshot by hand stays, nothing waits and retention is the
            // raised one.
            assert_eq!(
                list(dry, done)
                    .expect("lists")
                    .iter()
                    .map(|s| s.seq)
                    .collect::<Vec<_>>(),
                vec![2]
            );
            let state = done.root.snapshot_lock();
            assert_eq!(state.pending, vec![]);
            assert_eq!(state.retention, Some(windows(LONGER)));
            assert!(state.ticks > DEFAULT_DELAY_SECS / TICK_SECS);
        },
        &|opened, seqs| {
            let state = opened.root.snapshot_lock();
            for change in &state.pending {
                // A change that stands names a snapshot that is still there.
                if let Some(target) = change.target
                    && !seqs.contains(&target.get())
                {
                    return Err(format!(
                        "snapshot {target:?} is gone with its change pending"
                    ));
                }
            }
            let shorter_pending = state
                .pending
                .iter()
                .any(|c| c.windows == Some(windows(SHORTER)));
            // The shorter windows are in force exactly when their change is done: applied in
            // the commit that takes it out of the lock, never both and never neither.
            if shorter_pending && state.retention == Some(windows(SHORTER)) {
                return Err("the shortened retention is in force and still pending".to_owned());
            }
            if state.retention == Some(windows(SHORTER)) && seqs.contains(&1) {
                // Applied together with the unpin (the same step): the pin is gone too.
                return Err("retention applied and the pin of the same step still there".to_owned());
            }
            if state.pending.len() > 3 {
                return Err("a lock of no story".to_owned());
            }
            Ok(())
        },
    );
}

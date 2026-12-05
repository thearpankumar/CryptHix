//! The snapshot lock of an open vault (E17, M-32): requests, the delay on two counters, cancel,
//! holds, pins and retention, each through real commits of a vault on a simulated disk.
#![allow(clippy::unwrap_used, clippy::too_many_lines, reason = "tests")]

use std::collections::BTreeMap;

use crate::snapshot::tests::sim_fs::SimFs;
use crypthix_core::table::SnapshotEntry;
use crypthix_core::write::Change;
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_keys::Credential;
use crypthix_snapshot::{DEFAULT_DELAY_SECS, Reason, TICK_SECS};
use crypthix_store::{LocalBackend, VaultDir, WriterLock};
use crypthix_types::id::SnapshotSeq;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_types::snapshot_lock::{PendingKind, SnapshotHold, SnapshotLock};

use super::*;
use crate::flow::{self, Extras};
use crate::init::{InitParams, init_into};
use crate::session::{Trust, open_vault};
use crate::snapshot::{create, list, read_set};

const NOW: u64 = 1_700_000_000;

struct Rig {
    backend: LocalBackend<SimFs>,
    _dir: VaultDir,
    lock: WriterLock,
}

fn rig(name: &str) -> (Rig, Opened) {
    let secret =
        Passphrase::new_normalized("violet kettle sparrow mosaic lantern".to_owned()).unwrap();
    let backend = LocalBackend::new(SimFs::with_layout());
    let made = init_into(
        &backend,
        backend.fs(),
        &InitParams {
            passphrase: &secret,
            kdf: KdfParams::new(262_144, 3, 1).unwrap(),
            now: NOW,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let sheet = String::from_utf8(made.sheet.as_slice().to_vec()).unwrap();
    let scratch = std::env::temp_dir().join(format!("lock-unit-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    let dir = VaultDir::create(&scratch.join("v")).unwrap();
    let lock = dir.lock_writer().unwrap();
    let opened = open_vault(
        &backend,
        backend.fs(),
        &made.vault_id,
        &Credential::Recovery(&sheet),
        &Trust::Strict,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    (
        Rig {
            backend,
            _dir: dir,
            lock,
        },
        opened,
    )
}

fn snap(rig: &Rig, opened: &mut Opened, now: u64) -> crate::snapshot::SnapshotInfo {
    snap_as(rig, opened, now, SnapshotOrigin::Timer)
}

fn snap_as(
    rig: &Rig,
    opened: &mut Opened,
    now: u64,
    origin: SnapshotOrigin,
) -> crate::snapshot::SnapshotInfo {
    create(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        now,
        origin,
    )
    .unwrap_or_else(|e| panic!("{e}"))
}

const WHO: Approver = Approver {
    presence: Presence::Passphrase,
    uid: 1000,
    program: [7; 32],
};
const D: u64 = DEFAULT_DELAY_SECS;
const NEEDED: u64 = D / TICK_SECS;

fn lock_of(opened: &Opened) -> SnapshotLock {
    opened.root.snapshot_lock().clone()
}

fn listed(rig: &Rig, opened: &Opened) -> Vec<u64> {
    list(&rig.backend, opened)
        .unwrap()
        .iter()
        .map(|s| s.seq)
        .collect()
}

fn ask_delete(
    rig: &Rig,
    opened: &mut Opened,
    now: u64,
    seq: u64,
) -> Result<PendingInfo, VaultError> {
    request_delete(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        now,
        seq,
        &WHO,
    )
}

fn ask_unpin(
    rig: &Rig,
    opened: &mut Opened,
    now: u64,
    seq: u64,
) -> Result<PendingInfo, VaultError> {
    request_unpin(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        now,
        seq,
        &WHO,
    )
}

fn step(rig: &Rig, opened: &mut Opened, now: u64, tick: bool) -> Step {
    timer_step(opened, &rig.lock, &rig.backend, rig.backend.fs(), now, tick)
        .unwrap_or_else(|e| panic!("{e}"))
}

fn states(rig: &Rig, opened: &Opened, now: u64) -> BTreeMap<u64, Status> {
    pending(opened, &rig.backend, now)
        .unwrap()
        .into_iter()
        .map(|p| (p.id, p.status))
        .collect()
}

/// Commits `lock` as the root's lock state, the way only a producer of holds (A15) will.
fn set_lock(rig: &Rig, opened: &mut Opened, lock: &SnapshotLock) {
    let entries: Vec<SnapshotEntry> = read_set(&rig.backend, opened).unwrap();
    let draft = crypthix_log::Draft {
        kind: crypthix_log::KIND_SNAPSHOT,
        details: crypthix_log::snapshot_cancel_details(1).unwrap(),
    };
    let landed = flow::commit_extras(
        opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        Vec::<Change<'static>>::new(),
        NOW + 5,
        vec![draft],
        Extras::SnapshotsLock(&entries, lock),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    flow::advance(opened, landed);
}

fn hold(seq: u64) -> SnapshotHold {
    SnapshotHold {
        seq: SnapshotSeq::try_new(seq).unwrap(),
        reference: [5; 32],
    }
}

#[test]
fn a_delete_waits_for_both_counters_and_is_then_applied() {
    let (rig, mut opened) = rig("delete-delay");
    let first = snap(&rig, &mut opened, NOW + 10);
    let _second = snap(&rig, &mut opened, NOW + 20);
    let t0 = NOW + 100;
    let asked = ask_delete(&rig, &mut opened, t0, first.seq).unwrap();
    assert_eq!(asked.delay_secs, D);
    assert_eq!(listed(&rig, &opened), vec![1, 2], "nothing is deleted yet");
    assert_eq!(lock_of(&opened).pending.len(), 1);
    // 167 ticks over 167 hours: still waiting, one tick short.
    for hour in 1..NEEDED {
        let step = step(&rig, &mut opened, t0 + hour * TICK_SECS, true);
        assert!(step.ticked && step.applied.is_empty());
    }
    assert_eq!(listed(&rig, &opened), vec![1, 2]);
    assert_eq!(lock_of(&opened).ticks, NEEDED - 1);
    let done = step(&rig, &mut opened, t0 + D, true);
    assert_eq!(done.applied, vec![asked.id]);
    assert_eq!(listed(&rig, &opened), vec![2]);
    assert_eq!(lock_of(&opened).pending, vec![]);
}

#[test]
fn moving_the_clock_forward_never_shortens_the_delay() {
    let (rig, mut opened) = rig("clock-forward");
    let first = snap(&rig, &mut opened, NOW + 10);
    let t0 = NOW + 100;
    let asked = ask_delete(&rig, &mut opened, t0, first.seq).unwrap();
    // The clock jumps a year, with no tick: nothing happens, and the reason is the counter.
    let none = step(&rig, &mut opened, t0 + 365 * 86_400, false);
    assert_eq!(none, Step::default());
    assert_eq!(
        states(&rig, &opened, t0 + 365 * 86_400)[&asked.id],
        Status::Waiting(Reason::CounterBehind {
            ticks_missing: NEEDED
        })
    );
    // One tick with the clock far ahead counts one hour, not a year.
    let one = step(&rig, &mut opened, t0 + 365 * 86_400, true);
    assert!(one.ticked && one.applied.is_empty());
    assert_eq!(listed(&rig, &opened), vec![1]);
}

#[test]
fn a_clock_set_back_keeps_a_ready_counter_pending_and_says_why() {
    let (rig, mut opened) = rig("clock-back");
    let first = snap(&rig, &mut opened, NOW + 10);
    let t0 = NOW + 100;
    let asked = ask_delete(&rig, &mut opened, t0, first.seq).unwrap();
    let mut set = lock_of(&opened);
    set.ticks += NEEDED; // the counter says seven days
    set_lock(&rig, &mut opened, &set);
    let back = t0 + 86_400; // the wall clock says one
    assert_eq!(step(&rig, &mut opened, back, false), Step::default());
    assert_eq!(
        states(&rig, &opened, back)[&asked.id],
        Status::Waiting(Reason::ClockSetBack)
    );
    assert_eq!(listed(&rig, &opened), vec![1]);
}

#[test]
fn a_request_needs_presence_a_real_target_and_no_duplicate() {
    let (rig, mut opened) = rig("refusals");
    let first = snap(&rig, &mut opened, NOW + 10);
    let none = Approver {
        presence: Presence::None,
        ..WHO
    };
    let refused = request_delete(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 50,
        first.seq,
        &none,
    );
    assert!(
        matches!(refused, Err(VaultError::Refused(_))),
        "{refused:?}"
    );
    assert_eq!(lock_of(&opened).pending, vec![]);
    assert!(matches!(
        ask_delete(&rig, &mut opened, NOW + 50, 99),
        Err(VaultError::Refused(_))
    ));
    ask_delete(&rig, &mut opened, NOW + 60, first.seq).unwrap();
    assert!(matches!(
        ask_delete(&rig, &mut opened, NOW + 70, first.seq),
        Err(VaultError::Refused(_))
    ));
}

#[test]
fn a_cancel_is_at_once_without_presence_and_the_snapshot_stays() {
    let (rig, mut opened) = rig("cancel");
    let first = snap(&rig, &mut opened, NOW + 10);
    let asked = ask_delete(&rig, &mut opened, NOW + 50, first.seq).unwrap();
    cancel(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 60,
        asked.id,
    )
    .unwrap();
    assert_eq!(lock_of(&opened).pending, vec![]);
    assert_eq!(listed(&rig, &opened), vec![1]);
    let again = cancel(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 70,
        asked.id,
    );
    assert!(matches!(again, Err(VaultError::Refused(_))));
    // The number is not given again.
    let next = ask_delete(&rig, &mut opened, NOW + 80, first.seq).unwrap();
    assert!(next.id > asked.id);
}

#[test]
fn a_held_snapshot_cannot_be_deleted_pruned_or_applied() {
    let (rig, mut opened) = rig("held");
    let old = snap(&rig, &mut opened, NOW + 10);
    let other = snap(&rig, &mut opened, NOW + 20);
    let third = snap(&rig, &mut opened, NOW + 30);
    // A request made before the hold: its delay ends while the hold is on, so it stays.
    let asked = ask_delete(&rig, &mut opened, NOW + 100, other.seq).unwrap();
    let mut set = lock_of(&opened);
    set.holds.push(hold(other.seq));
    set.holds.push(hold(third.seq));
    set_lock(&rig, &mut opened, &set);
    // A request for a snapshot that is held and has no change pending is refused for the hold.
    let Err(VaultError::Refused(why)) = ask_delete(&rig, &mut opened, NOW + 110, third.seq) else {
        panic!("a held snapshot must be refused");
    };
    assert!(why.contains("held by an open incident"), "{why}");
    let mut now = NOW + 100;
    let mut held_status = None;
    for _ in 0..=NEEDED {
        now += TICK_SECS;
        let done = step(&rig, &mut opened, now, true);
        assert!(done.applied.is_empty(), "a held snapshot is never deleted");
        held_status = Some(states(&rig, &opened, now)[&asked.id]);
    }
    assert_eq!(held_status, Some(Status::Held));
    assert!(listed(&rig, &opened).contains(&other.seq));
    // Retention far in the future prunes the unheld timer snapshot and never the held one.
    let _ = crate::snapshot::hourly(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 400 * 86_400,
        NOW + 400 * 86_400,
    )
    .unwrap();
    let left = listed(&rig, &opened);
    assert!(
        left.contains(&other.seq) && !left.contains(&old.seq),
        "{left:?}"
    );
}

#[test]
fn a_pin_leaves_only_through_unpin_and_unpin_takes_only_pins() {
    let (rig, mut opened) = rig("pins");
    let timer = snap(&rig, &mut opened, NOW + 10);
    let pin = snap_as(&rig, &mut opened, NOW + 20, SnapshotOrigin::Pin);
    assert!(matches!(
        ask_delete(&rig, &mut opened, NOW + 30, pin.seq),
        Err(VaultError::Refused(_))
    ));
    assert!(matches!(
        ask_unpin(&rig, &mut opened, NOW + 30, timer.seq),
        Err(VaultError::Refused(_))
    ));
    let asked = ask_unpin(&rig, &mut opened, NOW + 40, pin.seq).unwrap();
    assert_eq!(asked.kind, PendingKind::Unpin);
    let mut now = NOW + 40;
    for _ in 0..NEEDED {
        now += TICK_SECS;
        let _ = step(&rig, &mut opened, now, true);
    }
    assert_eq!(listed(&rig, &opened), vec![timer.seq]);
}

#[test]
fn a_shortened_retention_waits_and_a_lengthened_one_is_at_once() {
    let (rig, mut opened) = rig("retention");
    let act = |opened: &mut Opened, now, policy, who: Option<&Approver>| {
        set_retention(
            opened,
            &rig.lock,
            &rig.backend,
            rig.backend.fs(),
            now,
            policy,
            who,
        )
    };
    assert_eq!(effective_policy(&opened), Policy::DEFAULT);
    // Longer, more buckets: at once, no presence, logged.
    let longer = Policy::new(72, 30, 12).unwrap();
    assert_eq!(
        act(&mut opened, NOW + 10, longer, None).unwrap(),
        RetentionOutcome::Applied
    );
    assert_eq!(effective_policy(&opened), longer);
    assert_eq!(
        act(&mut opened, NOW + 20, longer, None).unwrap(),
        RetentionOutcome::Unchanged
    );
    // Shorter: refused without presence, pending with it, in force only after the delay.
    let shorter = Policy::new(1, 0, 0).unwrap();
    assert!(matches!(
        act(&mut opened, NOW + 30, shorter, None),
        Err(VaultError::Refused(_))
    ));
    let RetentionOutcome::Pending(info) = act(&mut opened, NOW + 40, shorter, Some(&WHO)).unwrap()
    else {
        panic!("a shortening must wait");
    };
    assert_eq!(effective_policy(&opened), longer);
    // A second retention change while one waits is refused: cancel it first.
    assert!(matches!(
        act(
            &mut opened,
            NOW + 50,
            Policy::new(2, 0, 0).unwrap(),
            Some(&WHO)
        ),
        Err(VaultError::Refused(_))
    ));
    let mut now = NOW + 40;
    for _ in 0..NEEDED {
        now += TICK_SECS;
        let _ = step(&rig, &mut opened, now, true);
    }
    assert_eq!(effective_policy(&opened), shorter);
    assert_eq!(lock_of(&opened).pending, vec![]);
    assert_eq!(info.kind, PendingKind::Retention);
}

#[test]
fn a_mixed_change_is_a_shortening_and_a_pending_retention_can_be_cancelled() {
    let (rig, mut opened) = rig("mixed");
    let mixed = Policy::new(100, 29, 12).unwrap();
    let RetentionOutcome::Pending(info) = set_retention(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 10,
        mixed,
        Some(&WHO),
    )
    .unwrap() else {
        panic!("a mix must wait");
    };
    cancel(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 20,
        info.id,
    )
    .unwrap();
    assert_eq!(lock_of(&opened).pending, vec![]);
    assert_eq!(effective_policy(&opened), Policy::DEFAULT);
}

#[test]
fn the_list_holds_sixty_four_and_refuses_the_next() {
    let (rig, mut opened) = rig("cap");
    let mut seqs = Vec::new();
    for n in 0..65_u64 {
        seqs.push(snap_as(&rig, &mut opened, NOW + 10 + n, SnapshotOrigin::Hand).seq);
    }
    for (n, seq) in seqs.iter().take(64).enumerate() {
        ask_delete(&rig, &mut opened, NOW + 100 + n as u64, *seq).unwrap();
    }
    let over = ask_delete(&rig, &mut opened, NOW + 200, seqs[64]);
    assert!(matches!(over, Err(VaultError::Refused(_))), "{over:?}");
}

#[test]
fn a_tick_is_one_and_only_with_the_flag_and_a_wall_clock_alone_applies_nothing() {
    let (rig, mut opened) = rig("ticks");
    let first = snap(&rig, &mut opened, NOW + 10);
    ask_delete(&rig, &mut opened, NOW + 20, first.seq).unwrap();
    assert_eq!(
        step(&rig, &mut opened, NOW + 40 * D, false),
        Step::default()
    );
    assert_eq!(lock_of(&opened).ticks, 0);
    assert!(step(&rig, &mut opened, NOW + 40 * D, true).ticked);
    assert_eq!(lock_of(&opened).ticks, 1);
}

#[test]
fn the_wall_clock_must_also_have_passed_the_delay() {
    let (rig, mut opened) = rig("wall-early");
    let first = snap(&rig, &mut opened, NOW + 10);
    let t0 = NOW + 100;
    let asked = ask_delete(&rig, &mut opened, t0, first.seq).unwrap();
    // The counter passed the delay but the wall clock is only a day on: a set-back (the gap is
    // above the skew), pending.
    let mut set = lock_of(&opened);
    set.ticks += NEEDED;
    set_lock(&rig, &mut opened, &set);
    assert_eq!(
        step(&rig, &mut opened, t0 + 86_400, false).applied,
        Vec::<u64>::new()
    );
    assert!(matches!(
        states(&rig, &opened, t0 + 86_400)[&asked.id],
        Status::Waiting(_)
    ));
    // Both past the delay: applied by the next step even without a tick of its own.
    assert_eq!(
        step(&rig, &mut opened, t0 + D, false).applied,
        vec![asked.id]
    );
}

#[test]
fn a_tick_is_committed_only_while_a_change_is_pending() {
    let (rig, mut opened) = rig("tick-idle");
    let first = snap(&rig, &mut opened, NOW + 10);
    let root_before = opened.root.root_seq();
    // Nothing is pending: the tick is not committed (the counter is read only for a pending
    // change), so no root and no log entry is spent on it.
    assert_eq!(step(&rig, &mut opened, NOW + 3_700, true), Step::default());
    assert_eq!(opened.root.root_seq(), root_before);
    assert_eq!(lock_of(&opened).ticks, 0);
    // With a change pending, the tick counts.
    ask_delete(&rig, &mut opened, NOW + 3_800, first.seq).unwrap();
    assert!(step(&rig, &mut opened, NOW + 7_400, true).ticked);
    assert_eq!(lock_of(&opened).ticks, 1);
}

#[test]
fn a_tightening_cancels_the_pending_shortening_so_it_cannot_overwrite_it_later() {
    let (rig, mut opened) = rig("tighten-cancels");
    let act = |opened: &mut Opened, now, policy, who: Option<&Approver>| {
        set_retention(
            opened,
            &rig.lock,
            &rig.backend,
            rig.backend.fs(),
            now,
            policy,
            who,
        )
        .unwrap()
    };
    let shorter = Policy::new(24, 7, 2).unwrap();
    assert!(matches!(
        act(&mut opened, NOW + 10, shorter, Some(&WHO)),
        RetentionOutcome::Pending(_)
    ));
    assert_eq!(lock_of(&opened).pending.len(), 1);
    // The owner then keeps more than ever: the old request is no longer what they want.
    let longer = Policy::new(100, 60, 20).unwrap();
    assert_eq!(
        act(&mut opened, NOW + 20, longer, None),
        RetentionOutcome::Applied
    );
    assert_eq!(lock_of(&opened).pending, vec![], "the shortening is gone");
    assert_eq!(effective_policy(&opened), longer);
    // Its delay passing later changes nothing.
    let mut now = NOW + 20;
    for _ in 0..=NEEDED {
        now += TICK_SECS;
        let _ = step(&rig, &mut opened, now, true);
    }
    assert_eq!(effective_policy(&opened), longer);
}

#[test]
fn a_retention_window_past_the_most_is_refused_even_when_built_field_by_field() {
    let (rig, mut opened) = rig("retention-max");
    let huge = Policy {
        hourly_hours: u64::MAX,
        daily_days: 30,
        weekly_weeks: 12,
    };
    let refused = set_retention(
        &mut opened,
        &rig.lock,
        &rig.backend,
        rig.backend.fs(),
        NOW + 10,
        huge,
        None,
    );
    assert!(matches!(refused, Err(VaultError::Usage(_))), "{refused:?}");
    assert_eq!(effective_policy(&opened), Policy::DEFAULT);
}

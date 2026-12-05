//! The snapshot lock of an open vault (E17, M-32): deleting a snapshot, removing a pin and
//! shortening retention are protected, delayed changes that wait in the signed root.
//!
//! A request needs presence (checked by the caller's gate, whose proof the [`Approver`] names)
//! and is a signed approval of the protected log quota; it takes effect only when
//! [`timer_step`] finds that both the tick counter and the wall clock passed the delay
//! (`crypthix_snapshot::expiry`). A cancel and a retention change that keeps more are
//! tightenings: no presence, no delay, logged in the ordinary quota. A held snapshot (the
//! incident workflow's, A15) cannot be deleted, and retention never prunes it.

use crypthix_core::table::SnapshotEntry;
use crypthix_core::write::Change;
pub use crypthix_log::Presence;
use crypthix_log::{
    AdminRecord, Draft, KIND_APPROVAL, KIND_GUARD_ALERT, KIND_SNAPSHOT, ProtectedAction,
    snapshot_apply_details, snapshot_cancel_details, snapshot_retention_details,
    snapshot_tick_details,
};
use crypthix_snapshot::{DEFAULT_DELAY_SECS, Expiry, expiry};
pub use crypthix_snapshot::{
    Policy, Reason, RetentionChange, RetentionClock, classify_retention, tick_due,
};
use crypthix_store::{Fs, WriterLock};
use crypthix_types::backend::Backend;
use crypthix_types::id::SnapshotSeq;
use crypthix_types::snapshot_lock::{
    MAX_PENDING, PendingChange, PendingKind, SnapshotLock, Windows,
};

use crate::error::VaultError;
use crate::flow::{self, Extras};
use crate::session::Opened;
use crate::snapshot::{need_snapshots, read_set};

/// Who approved a protected request, as the presence gate proved it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Approver {
    /// How presence was shown: never [`Presence::None`] for a protected request.
    pub presence: Presence,
    /// The approving user's ID.
    pub uid: u32,
    /// The hash of the approving program's executable.
    pub program: [u8; 32],
}

/// Where a pending change stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// Not yet: the reason.
    Waiting(Reason),
    /// Both clocks passed the delay and nothing stops it.
    Ready,
    /// Its delay is over, but the snapshot is held: it stays pending.
    Held,
}

/// A pending change as a list shows it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PendingInfo {
    /// Its number.
    pub id: u64,
    /// What it does.
    pub kind: PendingKind,
    /// The snapshot it names.
    pub target: Option<u64>,
    /// The new retention windows, for a retention change.
    pub policy: Option<Policy>,
    /// When it was requested, Unix seconds.
    pub requested_at: u64,
    /// The recorded delay in seconds.
    pub delay_secs: u64,
    /// Where it stands.
    pub status: Status,
}

/// What a retention change did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RetentionOutcome {
    /// The windows are the ones in force.
    Unchanged,
    /// It keeps more, so it took effect at once.
    Applied,
    /// It keeps less: it waits for its delay.
    Pending(PendingInfo),
}

/// What one timer step did.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Step {
    /// Whether a tick was committed.
    pub ticked: bool,
    /// Pending changes that took effect.
    pub applied: Vec<u64>,
}

/// The retention windows in force: the root's, or the default.
#[must_use]
pub fn effective_policy(opened: &Opened) -> Policy {
    opened
        .root
        .snapshot_lock()
        .retention
        .map_or(Policy::DEFAULT, Policy::from_windows)
}

fn held(lock: &SnapshotLock, seq: SnapshotSeq) -> bool {
    lock.holds.iter().any(|hold| hold.seq == seq)
}

fn info_of(change: &PendingChange, lock: &SnapshotLock, now: u64) -> PendingInfo {
    let status = match expiry(change, now, lock.ticks) {
        Expiry::Pending(reason) => Status::Waiting(reason),
        Expiry::Ready if change.target.is_some_and(|seq| held(lock, seq)) => Status::Held,
        Expiry::Ready => Status::Ready,
    };
    PendingInfo {
        id: change.id,
        kind: change.kind,
        target: change.target.map(SnapshotSeq::get),
        policy: change.windows.map(Policy::from_windows),
        requested_at: change.requested_at,
        delay_secs: change.delay_secs,
        status,
    }
}

/// The pending changes of the root with where each stands at `now`.
///
/// # Errors
///
/// [`VaultError`]: a vault made before snapshots has none.
pub fn pending(
    opened: &Opened,
    _backend: &dyn Backend,
    now: u64,
) -> Result<Vec<PendingInfo>, VaultError> {
    need_snapshots(&opened.ctx)?;
    let lock = opened.root.snapshot_lock();
    Ok(lock
        .pending
        .iter()
        .map(|change| info_of(change, lock, now))
        .collect())
}

impl std::fmt::Display for PendingInfo {
    /// One line: the number, what it does, the delay, where it stands.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match (self.kind, self.target, self.policy) {
            (PendingKind::DeleteSnapshot, Some(seq), _) => format!("delete snapshot {seq}"),
            (PendingKind::Unpin, Some(seq), _) => format!("unpin snapshot {seq}"),
            (_, _, Some(p)) => format!(
                "keep {} hours, {} days, {} weeks",
                p.hourly_hours, p.daily_days, p.weekly_weeks
            ),
            _ => "change".to_owned(),
        };
        let state = match self.status {
            Status::Ready => "ready: it happens at the next hourly step".to_owned(),
            Status::Held => "ready, but the snapshot is held by an open incident".to_owned(),
            Status::Waiting(reason) => format!("waiting: {reason}"),
        };
        write!(
            f,
            "{}: {what}, asked at {} with a delay of {} hours; {state}",
            self.id,
            self.requested_at,
            self.delay_secs / 3600
        )
    }
}

fn refused(text: &str) -> VaultError {
    VaultError::Refused(text.to_owned())
}

fn need_presence(who: &Approver) -> Result<(), VaultError> {
    if who.presence == Presence::None {
        return Err(refused(
            "this change is a protected action and needs user presence",
        ));
    }
    Ok(())
}

fn presence_code(presence: Presence) -> u8 {
    presence.code()
}

fn approval(
    action: ProtectedAction,
    who: &Approver,
    snapshot_seq: Option<u64>,
    pending_id: u64,
    windows: Option<[u64; 3]>,
) -> Result<Draft, VaultError> {
    let record = AdminRecord {
        action,
        answer: None,
        presence: who.presence,
        approver_uid: who.uid,
        approver_program: who.program,
        subject_program: None,
        subject_path: None,
        operation: None,
        policy: None,
        previous_policy: None,
        taint: None,
        snapshot_seq,
        pending_id: Some(pending_id),
        windows,
    };
    Ok(Draft {
        kind: KIND_APPROVAL,
        details: record
            .encode()
            .map_err(|e| VaultError::failed("log details", &e))?,
    })
}

/// One commit of a new lock state (and the set, when given) with its log entries.
#[expect(clippy::too_many_arguments, reason = "the parts of one commit")]
fn commit_lock(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    drafts: Vec<Draft>,
    entries: Option<&[SnapshotEntry]>,
    new_lock: &SnapshotLock,
) -> Result<(), VaultError> {
    let what = match entries {
        Some(list) => Extras::SnapshotsLock(list, new_lock),
        None => Extras::Lock(new_lock),
    };
    let landed = flow::commit_extras(
        opened,
        lock,
        backend,
        fs,
        Vec::<Change<'static>>::new(),
        now,
        drafts,
        what,
    )?;
    flow::advance(opened, landed);
    Ok(())
}

/// The id the next pending change takes, and the lock with it pushed.
fn push_pending(
    lock: &mut SnapshotLock,
    kind: PendingKind,
    target: Option<SnapshotSeq>,
    windows: Option<Windows>,
    now: u64,
    who: &Approver,
) -> Result<PendingChange, VaultError> {
    if lock.pending.len() >= MAX_PENDING {
        return Err(refused(
            "the vault holds the most pending changes it may (64); cancel one first",
        ));
    }
    let id = lock.next_id.max(1);
    lock.next_id = id
        .checked_add(1)
        .ok_or_else(|| VaultError::Failed("pending change numbers are used up".to_owned()))?;
    let change = PendingChange {
        id,
        kind,
        target,
        windows,
        requested_at: now,
        requested_ticks: lock.ticks,
        delay_secs: DEFAULT_DELAY_SECS,
        presence: presence_code(who.presence),
    };
    lock.pending.push(change);
    Ok(change)
}

#[expect(clippy::too_many_arguments, reason = "the parts of one commit")]
fn request_snapshot_change(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    seq: u64,
    who: &Approver,
    kind: PendingKind,
) -> Result<PendingInfo, VaultError> {
    need_snapshots(&opened.ctx)?;
    need_presence(who)?;
    let seq = SnapshotSeq::try_new(seq).map_err(|_| refused("no such snapshot"))?;
    let entries = read_set(backend, opened)?;
    let Some(entry) = entries.iter().find(|entry| entry.seq == seq) else {
        return Err(refused("no such snapshot"));
    };
    let mut new_lock = opened.root.snapshot_lock().clone();
    if held(&new_lock, seq) {
        return Err(refused(
            "this snapshot is held by an open incident and cannot be deleted",
        ));
    }
    match (kind, entry.origin.is_pinned()) {
        (PendingKind::DeleteSnapshot, true) => {
            return Err(refused(
                "a pinned snapshot is removed with unpin, not delete",
            ));
        }
        (PendingKind::Unpin, false) => return Err(refused("this snapshot is not pinned")),
        _ => {}
    }
    if new_lock
        .pending
        .iter()
        .any(|change| change.kind == kind && change.target == Some(seq))
    {
        return Err(refused("this change is already pending"));
    }
    let change = push_pending(&mut new_lock, kind, Some(seq), None, now, who)?;
    let action = match kind {
        PendingKind::Unpin => ProtectedAction::UnpinSnapshot,
        _ => ProtectedAction::DeleteSnapshot,
    };
    let drafts = vec![approval(action, who, Some(seq.get()), change.id, None)?];
    commit_lock(opened, lock, backend, fs, now, drafts, None, &new_lock)?;
    Ok(info_of(&change, &new_lock, now))
}

/// Requests the deletion of a snapshot (never a pin: that is [`request_unpin`]).
///
/// # Errors
///
/// [`VaultError::Refused`] without presence, for a held, unknown or pinned snapshot, a
/// duplicate or a full list.
pub fn request_delete(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    seq: u64,
    who: &Approver,
) -> Result<PendingInfo, VaultError> {
    request_snapshot_change(
        opened,
        lock,
        backend,
        fs,
        now,
        seq,
        who,
        PendingKind::DeleteSnapshot,
    )
}

/// Requests the removal of a pinned snapshot, which frees its place among the 64 pins.
///
/// # Errors
///
/// As [`request_delete`], and a snapshot that is not a pin.
pub fn request_unpin(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    seq: u64,
    who: &Approver,
) -> Result<PendingInfo, VaultError> {
    request_snapshot_change(opened, lock, backend, fs, now, seq, who, PendingKind::Unpin)
}

/// Changes the retention windows. One that keeps at least as much everywhere takes effect at
/// once with no presence; one that keeps less needs `who` and waits.
///
/// # Errors
///
/// [`VaultError::Refused`] for a shortening without presence, a second pending retention change
/// or a full list.
pub fn set_retention(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    policy: Policy,
    who: Option<&Approver>,
) -> Result<RetentionOutcome, VaultError> {
    need_snapshots(&opened.ctx)?;
    // A policy built field by field is checked again: the windows have a most (T-49).
    let policy = Policy::new(policy.hourly_hours, policy.daily_days, policy.weekly_weeks)
        .map_err(|error| VaultError::Usage(error.to_string()))?;
    let windows = policy.to_windows();
    let mut new_lock = opened.root.snapshot_lock().clone();
    match classify_retention(effective_policy(opened), policy) {
        RetentionChange::Unchanged => Ok(RetentionOutcome::Unchanged),
        RetentionChange::Tightening => {
            new_lock.retention = Some(windows);
            let details = snapshot_retention_details([
                windows.hourly_hours,
                windows.daily_days,
                windows.weekly_weeks,
            ])
            .map_err(|e| VaultError::failed("log details", &e))?;
            let mut drafts = vec![Draft {
                kind: KIND_SNAPSHOT,
                details,
            }];
            // A shortening that waits was asked against the windows in force then. The owner
            // now keeps more, so it must not take effect later and overwrite this: it is
            // cancelled in the same commit, each with its own log entry.
            let dropped: Vec<u64> = new_lock
                .pending
                .iter()
                .filter(|change| change.kind == PendingKind::Retention)
                .map(|change| change.id)
                .collect();
            new_lock
                .pending
                .retain(|change| change.kind != PendingKind::Retention);
            for id in dropped {
                drafts.push(Draft {
                    kind: KIND_SNAPSHOT,
                    details: snapshot_cancel_details(id)
                        .map_err(|e| VaultError::failed("log details", &e))?,
                });
            }
            commit_lock(opened, lock, backend, fs, now, drafts, None, &new_lock)?;
            Ok(RetentionOutcome::Applied)
        }
        RetentionChange::Loosening => {
            let who = who.ok_or_else(|| {
                refused("shortening retention is a protected action and needs user presence")
            })?;
            need_presence(who)?;
            if new_lock
                .pending
                .iter()
                .any(|change| change.kind == PendingKind::Retention)
            {
                return Err(refused(
                    "a retention change is already pending; cancel it first",
                ));
            }
            let change = push_pending(
                &mut new_lock,
                PendingKind::Retention,
                None,
                Some(windows),
                now,
                who,
            )?;
            let drafts = vec![approval(
                ProtectedAction::ShortenRetention,
                who,
                None,
                change.id,
                Some([
                    windows.hourly_hours,
                    windows.daily_days,
                    windows.weekly_weeks,
                ]),
            )?];
            commit_lock(opened, lock, backend, fs, now, drafts, None, &new_lock)?;
            Ok(RetentionOutcome::Pending(info_of(&change, &new_lock, now)))
        }
    }
}

/// Cancels a pending change at once: tightening, so no presence; it is logged.
///
/// # Errors
///
/// [`VaultError::Refused`] for a number that is not pending.
pub fn cancel(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    id: u64,
) -> Result<(), VaultError> {
    need_snapshots(&opened.ctx)?;
    let mut new_lock = opened.root.snapshot_lock().clone();
    let before = new_lock.pending.len();
    new_lock.pending.retain(|change| change.id != id);
    if new_lock.pending.len() == before {
        return Err(refused("no pending change has this number"));
    }
    let details = snapshot_cancel_details(id).map_err(|e| VaultError::failed("log details", &e))?;
    let drafts = vec![Draft {
        kind: KIND_SNAPSHOT,
        details,
    }];
    commit_lock(opened, lock, backend, fs, now, drafts, None, &new_lock)
}

/// The timer's step: commits a tick when `tick` is set and a change is pending, then applies every pending change that
/// is ready, in one commit. Nothing is committed when there is no tick and nothing is ready.
///
/// # Errors
///
/// [`VaultError`].
pub fn timer_step(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    tick: bool,
) -> Result<Step, VaultError> {
    if need_snapshots(&opened.ctx).is_err() {
        return Ok(Step::default());
    }
    let mut new_lock = opened.root.snapshot_lock().clone();
    // A tick is counted only while a change is pending: the counter is read only against the
    // `requested_ticks` of a pending change, so an idle vault spends no root and no log entry
    // on it (the packs of a lone commit are the cost, R-5).
    let tick = tick && !new_lock.pending.is_empty();
    if tick {
        new_lock.ticks = new_lock
            .ticks
            .checked_add(1)
            .ok_or_else(|| VaultError::Failed("the tick counter is used up".to_owned()))?;
    }
    let ready: Vec<PendingChange> = new_lock
        .pending
        .iter()
        .filter(|change| {
            expiry(change, now, new_lock.ticks) == Expiry::Ready
                && !change.target.is_some_and(|seq| held(&new_lock, seq))
        })
        .copied()
        .collect();
    if !tick && ready.is_empty() {
        return Ok(Step::default());
    }
    let mut entries = read_set(backend, opened)?;
    let mut drafts = Vec::new();
    if tick {
        drafts.push(Draft {
            kind: KIND_SNAPSHOT,
            details: snapshot_tick_details(new_lock.ticks)
                .map_err(|e| VaultError::failed("log details", &e))?,
        });
    }
    let mut changed_set = false;
    for change in &ready {
        match (change.kind, change.target, change.windows) {
            (PendingKind::Retention, _, Some(windows)) => new_lock.retention = Some(windows),
            (_, Some(seq), _) => {
                let before = entries.len();
                entries.retain(|entry| entry.seq != seq);
                changed_set |= entries.len() != before;
            }
            _ => {}
        }
        drafts.push(Draft {
            kind: KIND_SNAPSHOT,
            details: snapshot_apply_details(
                change.id,
                change.kind.code(),
                change.target.map_or(0, SnapshotSeq::get),
            )
            .map_err(|e| VaultError::failed("log details", &e))?,
        });
    }
    new_lock
        .pending
        .retain(|change| !ready.iter().any(|done| done.id == change.id));
    let list = changed_set.then_some(entries.as_slice());
    commit_lock(opened, lock, backend, fs, now, drafts, list, &new_lock)?;
    Ok(Step {
        ticked: tick,
        applied: ready.iter().map(|change| change.id).collect(),
    })
}

/// Guard signal S8 (M-42): a change of a backend's own retention or lifecycle settings, as an
/// entry of kind 8 (`GuardAlert`) with the action 12 and no presence. `backend` is the hash of
/// the backend's name, never the name; `uid` the user who made or saw the change. It is an
/// entry of the ordinary quota, so a flood of signals cannot take the room of an approval.
///
/// # Errors
///
/// [`VaultError`] if the details do not encode.
pub fn backend_retention_draft(uid: u32, backend: [u8; 32]) -> Result<Draft, VaultError> {
    let record = AdminRecord {
        action: ProtectedAction::BackendRetention,
        answer: None,
        presence: Presence::None,
        approver_uid: uid,
        approver_program: [0; 32],
        subject_program: None,
        subject_path: Some(backend),
        operation: None,
        policy: None,
        previous_policy: None,
        taint: None,
        snapshot_seq: None,
        pending_id: None,
        windows: None,
    };
    Ok(Draft {
        kind: KIND_GUARD_ALERT,
        details: record
            .encode()
            .map_err(|e| VaultError::failed("log details", &e))?,
    })
}

impl crate::held::HeldVault {
    /// Logs guard signal S8, see [`backend_retention_draft`], in one commit that changes
    /// nothing else. The backends item (E19) calls it when a backend's settings change; nothing
    /// in the daemon does yet, since there is no remote backend. Returns the new root's number.
    ///
    /// # Errors
    ///
    /// As [`HeldVault::append_log`](crate::held::HeldVault::append_log).
    pub fn log_backend_retention_change(
        &mut self,
        now: u64,
        uid: u32,
        backend: [u8; 32],
    ) -> Result<u64, VaultError> {
        self.append_log(vec![backend_retention_draft(uid, backend)?], now)
    }

    /// The pending changes and where each stands at `now`.
    ///
    /// # Errors
    ///
    /// [`VaultError`].
    pub fn lock_pending(&self, now: u64) -> Result<Vec<PendingInfo>, VaultError> {
        self.check_current()?;
        pending(&self.opened, &self.backend, now)
    }

    /// The retention windows in force.
    ///
    /// # Errors
    ///
    /// [`VaultError`].
    pub fn lock_policy(&self) -> Result<Policy, VaultError> {
        self.check_current()?;
        Ok(effective_policy(&self.opened))
    }

    /// Requests the deletion of a snapshot, see [`request_delete`].
    ///
    /// # Errors
    ///
    /// As [`request_delete`].
    pub fn lock_request_delete(
        &mut self,
        now: u64,
        seq: u64,
        who: &Approver,
    ) -> Result<PendingInfo, VaultError> {
        self.check_current()?;
        let result = request_delete(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            seq,
            who,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// Requests the removal of a pin, see [`request_unpin`].
    ///
    /// # Errors
    ///
    /// As [`request_unpin`].
    pub fn lock_request_unpin(
        &mut self,
        now: u64,
        seq: u64,
        who: &Approver,
    ) -> Result<PendingInfo, VaultError> {
        self.check_current()?;
        let result = request_unpin(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            seq,
            who,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// Changes the retention windows, see [`set_retention`].
    ///
    /// # Errors
    ///
    /// As [`set_retention`].
    pub fn lock_set_retention(
        &mut self,
        now: u64,
        policy: Policy,
        who: Option<&Approver>,
    ) -> Result<RetentionOutcome, VaultError> {
        self.check_current()?;
        let result = set_retention(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            policy,
            who,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// Cancels a pending change, see [`cancel`].
    ///
    /// # Errors
    ///
    /// As [`cancel`].
    pub fn lock_cancel(&mut self, now: u64, id: u64) -> Result<(), VaultError> {
        self.check_current()?;
        let result = cancel(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            id,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// The timer's step, see [`timer_step`].
    ///
    /// # Errors
    ///
    /// As [`timer_step`].
    pub fn lock_timer_step(&mut self, now: u64, tick: bool) -> Result<Step, VaultError> {
        self.check_current()?;
        let result = timer_step(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            tick,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }
}

#[cfg(test)]
#[path = "lock_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "lock_crash_tests.rs"]
mod crash_tests;

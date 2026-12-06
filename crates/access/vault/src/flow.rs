//! The order of a write: lock, commit, root, device state (FS-87, FS-81, M-44).
//!
//! The functions here take the proof that the writer lock is held (`&WriterLock`) and are the
//! only place the CLI and the daemon turn a landed root into an updated device state. The commit puts the
//! root with a no-replace link (the compare-and-swap); only after that put is accepted and the
//! root read back through every check does the device state move, by temp file, fsync, rename
//! and folder fsync. A crash between the root and the state leaves the state one root behind,
//! which the next open accepts as the direct successor.

use crypthix_core::error::WriteError;
use crypthix_core::root::{LastAccepted, MAX_EPOCHS, OpenedRoot, RootInputs, RotationPolicy};
use crypthix_core::table::{CandidateEntry, EpochKeys, SnapshotEntry};
use crypthix_core::write::{
    Base, Change, CommitLog, CommitOutcome, CommitParams, RootExtras, RotateParams, RotateStats,
    Writer, WriterLimits,
};
use crypthix_keys::new_epoch;
use crypthix_log::{Appended, Tail};
use crypthix_store::{DeviceState, Fs, WriterLock, write_state};
use crypthix_types::backend::Backend;
use crypthix_types::format_error::FormatError;
use crypthix_types::snapshot_lock::SnapshotLock;

use crate::epoch::CheckedEpoch;
use crate::error::VaultError;
use crate::log::{CertLookup, VaultLog, commit_failure};
use crate::session::{Opened, epoch_keyring, state_after, verify_with};

/// What a landed commit left.
pub struct Landed {
    /// Where the genome log goes on from, for a vault that has one.
    pub log_tail: Option<Tail>,
    /// The new root, opened.
    pub root: OpenedRoot,
    /// The device state now stored.
    pub state: DeviceState,
    /// The active epoch of the new root.
    pub epoch: CheckedEpoch,
}

/// Makes `opened` the vault that a landed commit left.
pub(crate) fn advance(opened: &mut Opened, landed: Landed) {
    opened.root = landed.root;
    opened.state = Some(landed.state);
    opened.log_tail = landed.log_tail;
}

fn finish(
    opened: &Opened,
    _lock: &WriterLock,
    fs: &dyn Fs,
    outcome: CommitOutcome,
    epoch: CheckedEpoch,
    appended: Option<Appended>,
) -> Result<Landed, VaultError> {
    let sealed = match outcome {
        CommitOutcome::Committed(sealed) => sealed,
        CommitOutcome::LostRace => {
            return Err(VaultError::Failed(
                "another writer committed a root first; nothing was changed, run the command again"
                    .to_owned(),
            ));
        }
        other => {
            return Err(VaultError::Failed(format!(
                "commit outcome not handled: {other:?}"
            )));
        }
    };
    let ctx = &opened.ctx;
    let seq = opened.root.root_seq().get() + 1;
    let seq = crypthix_types::id::RootSeq::try_new(seq)
        .map_err(|error| VaultError::failed("root sequence", &error))?;
    // The root that landed is read through every check as a reader would, against the root
    // this write was built on, before the device state moves to it.
    let root = verify_with(
        sealed.bytes(),
        seq,
        &epoch,
        &ctx.config,
        &ctx.set,
        &ctx.certificates,
        &LastAccepted::Root(opened.root.accepted()),
    )
    .map_err(|error| {
        VaultError::Behind(format!(
            "the root landed but did not verify as the root that was written ({error}); the vault \
             must be opened again"
        ))
    })?;
    // The root that landed commits to the head that was appended, and does not go behind what
    // this device saw (FS-85).
    let log_tail = match (appended, root.log_head()) {
        (Some(done), Some(head)) if head == done.head => Some(done.tail),
        (None, None) => None,
        _ => {
            return Err(VaultError::Behind(
                "the root landed but does not commit to the log head that was appended; the vault \
                 must be opened again"
                    .to_owned(),
            ));
        }
    };
    root.check_log_head(opened.state.as_ref().and_then(|state| state.last_log))
        .map_err(|error| {
            VaultError::Behind(format!(
                "the root landed but its log head is refused ({error}); the vault must be opened \
                 again"
            ))
        })?;
    let state = state_after(
        &root,
        &ctx.config,
        opened.state.as_ref(),
        opened.opened_slot.as_ref(),
    );
    write_state(fs, &ctx.state_key, &state).map_err(|error| {
        VaultError::Behind(format!(
            "the root landed but the device state could not be updated ({error:?}); opening the \
             vault again catches the state up"
        ))
    })?;
    Ok(Landed {
        log_tail,
        root,
        state,
        epoch,
    })
}

/// One commit of `changes` on top of the opened root.
///
/// # Errors
///
/// The commit's own error, `LostRace` as a failure, and a failed state update.
pub fn commit<'c>(
    opened: &Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    changes: impl IntoIterator<Item = Change<'c>>,
    now: u64,
) -> Result<Landed, VaultError> {
    commit_with_entries(opened, lock, backend, fs, changes, now, Vec::new())
}

/// As [`commit`], with `extra` log entries appended in the same commit: they land with the root
/// that commits to them or not at all. With no `changes` and some `extra`, the commit writes
/// only those entries.
///
/// # Errors
///
/// As [`commit`].
pub fn commit_with_entries<'c>(
    opened: &Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    changes: impl IntoIterator<Item = Change<'c>>,
    now: u64,
    extra: Vec<crypthix_log::Draft>,
) -> Result<Landed, VaultError> {
    commit_extras(opened, lock, backend, fs, changes, now, extra, Extras::None)
}

/// What else a commit writes into its root besides trees and log entries.
#[derive(Clone, Copy)]
pub(crate) enum Extras<'a> {
    /// Nothing: the base root's snapshot tree and candidate list are carried over.
    None,
    /// The whole snapshot list the new root names (E11): a create adds one entry, a prune
    /// leaves some out.
    Snapshots(&'a [SnapshotEntry]),
    /// The whole candidate list the new root names (the marking commit of garbage collection).
    Candidates(&'a [CandidateEntry]),
    /// The snapshot list and the lock state the new root names (E17).
    SnapshotsLock(&'a [SnapshotEntry], &'a SnapshotLock),
    /// The lock state the new root names, the snapshot list carried over (E17).
    Lock(&'a SnapshotLock),
}

#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one commit, which the callers above name"
)]
pub(crate) fn commit_extras<'c>(
    opened: &Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    changes: impl IntoIterator<Item = Change<'c>>,
    now: u64,
    extra: Vec<crypthix_log::Draft>,
    what: Extras<'_>,
) -> Result<Landed, VaultError> {
    let ctx = &opened.ctx;
    let active = ctx.epoch.active();
    let lookup = CertLookup::of(ctx);
    let log = opened
        .log_tail
        .map(|tail| {
            VaultLog::new(backend, ctx, &lookup, tail, now).map(|log| log.with_extra(extra))
        })
        .transpose()?;
    let params = CommitParams {
        inputs: RootInputs {
            config: ctx.config.verified(),
            device_set: &ctx.set,
            certificates: &ctx.certificates,
            active_epoch: &active,
        },
        signer: &ctx.signer,
        device_id: ctx.device_id,
        other_signers: &[],
        extras: {
            let mut extras = RootExtras::of(&opened.root);
            if let Extras::SnapshotsLock(_, lock) | Extras::Lock(lock) = what {
                extras.snapshot_lock = lock.clone();
            }
            extras
        },
        min_format_version: 0,
        features: ctx.config.verified().facts().features,
        now,
        log: log.as_ref().map(|log| log as &dyn CommitLog),
    };
    let writer = Writer::new(backend, &ctx.ring, &ctx.gear, WriterLimits::DEFAULT);
    let base = Base::After(&opened.root);
    let outcome = match what {
        Extras::None | Extras::Lock(_) => writer.commit(base, changes, &params),
        Extras::Snapshots(list) => writer.commit_with_snapshots(base, changes, &params, list),
        Extras::Candidates(list) => writer.commit_with_candidates(base, changes, &params, list),
        Extras::SnapshotsLock(list, _) => {
            writer.commit_with_snapshots(base, changes, &params, list)
        }
    }
    .map_err(|error| match error {
        WriteError::Format(FormatError::Path) => VaultError::Refused(format!("commit: {error:?}")),
        _ => commit_failure("commit", &error, log.as_ref()),
    })?;
    let epoch = CheckedEpoch::from_unlocked(&ctx.unlocked, ctx.epoch.epoch())?;
    finish(
        opened,
        lock,
        fs,
        outcome,
        epoch,
        log.as_ref().and_then(VaultLog::appended),
    )
}

/// One KEK rotation (E7) on top of the opened root. A root rotation, which is a copy into a new
/// vault with every blob sealed again, is E8's and is not offered.
///
/// # Errors
///
/// As [`commit`], and the errors of making the next epoch's key file.
pub fn rotate(
    opened: &Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
) -> Result<(Landed, RotateStats), VaultError> {
    let ctx = &opened.ctx;
    // Neither the CLI nor the daemon retires an epoch (that needs the walk of the retained roots of
    // E8, DEK rotation and epoch retirement),
    // so every epoch of the list stays live and a list of MAX_EPOCHS refuses one more. Say so
    // before a key file is made for nothing.
    if opened.root.epochs().len() >= MAX_EPOCHS {
        return Err(VaultError::Failed(format!(
            "the vault lists {MAX_EPOCHS} epochs and nothing retires one yet, so it cannot \
             rotate again; retiring an epoch comes with E8's walk of the retained roots"
        )));
    }
    let made = new_epoch(
        backend,
        &ctx.unlocked,
        ctx.epoch.epoch(),
        opened.root.keyring_gen(),
        now,
    )
    .map_err(|error| VaultError::failed("new epoch", &error))?;
    let created_at = made.created_at;
    let next = CheckedEpoch::from_new(made);
    let mut ring = epoch_keyring(&ctx.unlocked, &opened.root)?;
    ring.insert(
        EpochKeys::derive(next.kek(), ctx.vault_id, next.epoch())
            .map_err(|error| VaultError::failed("epoch keys", &error))?,
    )
    .map_err(|error| VaultError::failed("epoch keyring", &error))?;
    let active = next.active();
    let lookup = CertLookup::of(ctx);
    let log = opened
        .log_tail
        .map(|tail| VaultLog::new(backend, ctx, &lookup, tail, now))
        .transpose()?;
    let commit = CommitParams {
        inputs: RootInputs {
            config: ctx.config.verified(),
            device_set: &ctx.set,
            certificates: &ctx.certificates,
            active_epoch: &active,
        },
        signer: &ctx.signer,
        device_id: ctx.device_id,
        other_signers: &[],
        extras: RootExtras::of(&opened.root),
        min_format_version: 0,
        features: ctx.config.verified().facts().features,
        now,
        log: log.as_ref().map(|log| log as &dyn CommitLog),
    };
    // Nothing is retired here: a retained root may still list an epoch live and
    // only E8 will walk the retained roots, so every epoch is listed as needed.
    let needed: Vec<_> = opened
        .root
        .epochs()
        .iter()
        .map(|entry| entry.epoch)
        .collect();
    let params = RotateParams {
        commit: &commit,
        replaced_at: &[(ctx.epoch.epoch(), created_at)],
        needed: &needed,
        policy: RotationPolicy::default(),
    };
    let (outcome, stats) = Writer::new(backend, &ring, &ctx.gear, WriterLimits::DEFAULT)
        .rotate_with_stats(&opened.root, &params)
        .map_err(|error| commit_failure("rotation", &error, log.as_ref()))?;
    let appended = log.as_ref().and_then(VaultLog::appended);
    Ok((finish(opened, lock, fs, outcome, next, appended)?, stats))
}

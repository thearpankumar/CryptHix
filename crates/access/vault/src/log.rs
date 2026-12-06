//! The genome log of an open vault: the adapter that the commit path appends through and the
//! whole-chain check behind `crypthix log --verify` (format spec 15, FS-84, FS-85).

use std::cell::Cell;
use std::fmt::Write;
use std::ops::ControlFlow;

use crypthix_core::root::{DeviceSetEntry, DeviceStatus, VerifiedCertificate, VerifiedDeviceSet};
use crypthix_core::write::{CommitFacts, CommitLog};
use crypthix_crypto::hash::Hash32;
use crypthix_log::{
    Appended, CertifiedSigner, Draft, EntrySigner, Log, LogError, LogKeys, SignerLookup, Stamp,
    Tail,
};
use crypthix_types::backend::Backend;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, LogHead, RootSeq, VaultId};

use crate::error::VaultError;
use crate::session::{Ctx, Opened, hex};

/// Who may sign entries: the certificates of the devices of the verified set, each newest and
/// with `sign-log` (FS-76). A device the set lists as revoked signs nothing from the root that
/// revoked it on, and what it signed before still verifies.
pub struct CertLookup<'a> {
    vault_id: VaultId,
    certificates: &'a [VerifiedCertificate],
    set: &'a VerifiedDeviceSet,
}

impl<'a> CertLookup<'a> {
    /// The lookup of a vault's verified certificates and device set.
    #[must_use]
    pub const fn new(
        vault_id: VaultId,
        certificates: &'a [VerifiedCertificate],
        set: &'a VerifiedDeviceSet,
    ) -> Self {
        Self {
            vault_id,
            certificates,
            set,
        }
    }

    /// The lookup of an open vault.
    #[must_use]
    pub fn of(ctx: &'a Ctx) -> Self {
        Self::new(ctx.vault_id, &ctx.certificates, &ctx.set)
    }
}

impl CertLookup<'_> {
    fn entry_of(&self, device: &DeviceId) -> Option<&DeviceSetEntry> {
        self.set
            .facts()
            .devices
            .iter()
            .find(|entry| entry.device_id == *device)
    }
}

impl SignerLookup for CertLookup<'_> {
    fn signer(&self, signer: &KeyId) -> Result<CertifiedSigner, FormatError> {
        // Key IDs are compared in constant time (FS-15).
        let wanted =
            Hash32::try_from_bytes(*signer.as_bytes()).map_err(|_| FormatError::CertChain)?;
        let certificate = self
            .certificates
            .iter()
            .find(|certificate| {
                Hash32::try_from_bytes(*certificate.key().key_id().as_bytes())
                    .is_ok_and(|id| id == wanted)
            })
            .ok_or(FormatError::CertChain)?;
        let certified = certificate.log_signer(&self.vault_id)?;
        // A revoked device is still a signer of what it signed before its revocation
        // (`revoked_at`); a device the set does not list is no signer at all.
        self.entry_of(&certified.device_id)
            .map(|_| certified)
            .ok_or(FormatError::CertChain)
    }

    fn revoked_at(&self, device: &DeviceId) -> Option<RootSeq> {
        let entry = self.entry_of(device)?;
        match entry.status {
            DeviceStatus::Active => None,
            // A revocation that names no root (the format does not require one) refuses every
            // entry, the safer reading.
            _ => Some(entry.revoked_at.unwrap_or(RootSeq::FIRST)),
        }
    }
}

/// What a commit appends to the log: the [`CommitLog`] of one commit, over the tail the vault was
/// opened with. It keeps what it appended, so the caller moves its tail only when the root that
/// commits to it has landed, and the log's own error, which the writer can only call `Log`.
pub struct VaultLog<'a> {
    log: Log<'a>,
    signer: EntrySigner<'a>,
    tail: Tail,
    time: u64,
    appended: Cell<Option<Appended>>,
    refusal: Cell<Option<LogError>>,
    extra: Vec<Draft>,
}

impl<'a> VaultLog<'a> {
    /// The log of `ctx`'s vault, to append at time `time` after `tail`.
    ///
    /// # Errors
    ///
    /// `Failed` (`MissingKey`) if the vault holds no log key: a vault with a log (config bit 0)
    /// whose store hides `keys/log-key.chx` is refused, never given another key (FS-30).
    pub fn new(
        backend: &'a dyn Backend,
        ctx: &'a Ctx,
        lookup: &'a CertLookup<'a>,
        tail: Tail,
        time: u64,
    ) -> Result<Self, VaultError> {
        let key = ctx.unlocked.log_key.as_ref().ok_or_else(|| {
            VaultError::Failed(
                "MissingKey: the store shows no log key for a vault with a log".to_owned(),
            )
        })?;
        Ok(Self::from_parts(
            Log::new(
                backend,
                LogKeys {
                    vault_id: ctx.vault_id,
                    key,
                },
                lookup,
            ),
            EntrySigner {
                key: &ctx.signer,
                device_id: ctx.device_id,
            },
            tail,
            time,
        ))
    }

    /// A log made of its parts, for `init`, which has no opened vault yet.
    #[must_use]
    pub const fn from_parts(log: Log<'a>, signer: EntrySigner<'a>, tail: Tail, time: u64) -> Self {
        Self {
            log,
            signer,
            tail,
            time,
            appended: Cell::new(None),
            refusal: Cell::new(None),
            extra: Vec::new(),
        }
    }

    /// Entries this commit appends after its own: approvals, policy changes and denial
    /// summaries (A3, A4, A14). A commit that changes nothing else writes only these.
    #[must_use]
    pub fn with_extra(mut self, extra: Vec<Draft>) -> Self {
        self.extra = extra;
        self
    }

    /// What the commit appended, if it got as far.
    #[must_use]
    pub fn appended(&self) -> Option<Appended> {
        self.appended.get()
    }

    /// Why the log refused the commit's entries, if it did.
    #[must_use]
    pub fn refusal(&self) -> Option<LogError> {
        self.refusal.get()
    }
}

impl CommitLog for VaultLog<'_> {
    fn append(&self, facts: &CommitFacts<'_>) -> Result<LogHead, crypthix_core::error::WriteError> {
        use crypthix_core::error::WriteError;
        let refuse = |error: LogError| {
            self.refusal.set(Some(error));
            WriteError::Log
        };
        let mut drafts = if self.extra.is_empty()
            || !facts.objects.is_empty()
            || facts.changes > 0
            || facts.rotation.is_some()
        {
            drafts_of(facts).map_err(|error| refuse(LogError::from_format(error)))?
        } else {
            Vec::new()
        };
        drafts.extend(self.extra.iter().cloned());
        let stamp = Stamp {
            time: self.time,
            root_seq: facts.root_seq,
        };
        let done = self
            .log
            .append(&self.signer, &self.tail, stamp, &drafts)
            .map_err(refuse)?;
        self.appended.set(Some(done));
        Ok(done.head)
    }
}

/// The error of a failed commit: the log's own reason if the log refused the entries, else the
/// writer's.
pub fn commit_failure(
    context: &str,
    error: &crypthix_core::error::WriteError,
    log: Option<&VaultLog<'_>>,
) -> VaultError {
    match log.and_then(VaultLog::refusal) {
        Some(refusal) => VaultError::Failed(format!("{context}: genome log: {refusal}")),
        None => VaultError::failed(context, error),
    }
}

/// The entries of a commit: a Put for each version it made, and, when it gave more changes than
/// it made versions (removals, renames and folders), a Commit that counts the others; else the
/// Rotate of a rotation, else a Commit that counts the changes (FS-84: objects, never paths).
/// No Delete is written: a removal of a folder covers an unbounded number of objects, which a
/// commit does not list, so only their count is logged (R-43).
fn drafts_of(facts: &CommitFacts<'_>) -> Result<Vec<Draft>, FormatError> {
    use crypthix_log::{
        KIND_COMMIT, KIND_PUT, KIND_ROTATE, commit_details, put_details, rotate_details,
    };
    if !facts.objects.is_empty() {
        let mut drafts = facts
            .objects
            .iter()
            .map(|object| {
                Ok(Draft {
                    kind: KIND_PUT,
                    details: put_details(&object.object_id, object.object_version)?,
                })
            })
            .collect::<Result<Vec<Draft>, FormatError>>()?;
        let made = u64::try_from(facts.objects.len()).unwrap_or(u64::MAX);
        let others = facts.changes.saturating_sub(made);
        if others > 0 {
            drafts.push(Draft {
                kind: KIND_COMMIT,
                details: commit_details(others)?,
            });
        }
        return Ok(drafts);
    }
    let draft = match facts.rotation {
        Some(rotation) => Draft {
            kind: KIND_ROTATE,
            details: rotate_details(rotation.from.get(), rotation.to.get())?,
        },
        None => Draft {
            kind: KIND_COMMIT,
            details: commit_details(facts.changes)?,
        },
    };
    Ok(vec![draft])
}

/// One entry, as a list shows it: never a path or content.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogLine {
    /// The sequence number.
    pub seq: u64,
    /// Unix seconds, from the signer's clock.
    pub time: u64,
    /// The root the entry belongs to.
    pub root_seq: u64,
    /// The signer, the first 8 bytes of the device ID in hex.
    pub device: String,
    /// The kind and what its details say.
    pub text: String,
}

impl std::fmt::Display for LogLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} root {} {} {} {}",
            self.seq, self.root_seq, self.time, self.device, self.text
        )
    }
}

/// What a whole-chain check found.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogReport {
    /// Entries checked.
    pub entries: u64,
    /// Segments read.
    pub segments: u64,
    /// The head's sequence number.
    pub head_seq: u64,
    /// The head's hash, the first 8 bytes in hex.
    pub head_hash: String,
    /// The root that commits to the head.
    pub root_seq: u64,
    /// Bytes of ordinary entries.
    pub ordinary_bytes: u64,
    /// Bytes of approvals and policy changes.
    pub protected_bytes: u64,
}

impl LogReport {
    /// A one-line summary.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut text = String::new();
        let _ = write!(
            text,
            "genome log ok: {} entries in {} segments, head {} ({}), committed by root {}, \
             {} bytes of ordinary entries and {} of approvals and policy changes",
            self.entries,
            self.segments,
            self.head_seq,
            self.head_hash,
            self.root_seq,
            self.ordinary_bytes,
            self.protected_bytes,
        );
        text
    }
}

/// Walks the whole chain as [`verify_log`] checks it and calls `visit` with each entry, newest
/// first.
pub(crate) fn walk_chain(
    backend: &dyn Backend,
    opened: &Opened,
    visit: &mut dyn FnMut(&crypthix_log::Entry),
) -> Result<(crypthix_log::ChainReport, LogHead), VaultError> {
    walk_chain_until(backend, opened, &mut |entry| {
        visit(entry);
        ControlFlow::Continue(())
    })
}

/// As [`walk_chain`], but the walk stops when `visit` breaks: the entries from the head to the
/// one it broke at are verified and linked to the signed head, and nothing below is read.
pub(crate) fn walk_chain_until(
    backend: &dyn Backend,
    opened: &Opened,
    visit: &mut dyn FnMut(&crypthix_log::Entry) -> ControlFlow<()>,
) -> Result<(crypthix_log::ChainReport, LogHead), VaultError> {
    if opened.log_tail.is_none() {
        return Err(VaultError::Failed(
            "this vault has no genome log: it was made before the log existed (config feature \
             bit 0 is not set)"
                .to_owned(),
        ));
    }
    let head = opened.root.log_head().ok_or_else(|| {
        VaultError::Damage("Schema: the root sets the log bit and names no head".to_owned())
    })?;
    let key = opened.ctx.unlocked.log_key.as_ref().ok_or_else(|| {
        VaultError::Failed(
            "MissingKey: the store shows no log key for a vault with a log".to_owned(),
        )
    })?;
    let lookup = CertLookup::of(&opened.ctx);
    let log = Log::new(
        backend,
        LogKeys {
            vault_id: opened.ctx.vault_id,
            key,
        },
        &lookup,
    );
    let seen = opened.state.as_ref().and_then(|state| state.last_log);
    let report = log
        .verify_chain_until(head, seen, visit)
        .map_err(|error| VaultError::Damage(format!("genome log: {error}")))?;
    Ok((report, head))
}

/// Checks the whole chain of the opened vault's log (every entry's signature against a certified
/// signer, its sealed body, its link to the entry before and its bytes used), that the root
/// commits to the head, and that the head this device saw (`last_log`) is on the chain, and
/// calls `visit` with each entry, newest first. Memory does not grow with the log: one segment
/// is held at a time.
///
/// # Errors
///
/// [`VaultError::Damage`] naming the newest entry that fails, or `Failed` for a vault with no
/// log.
pub fn verify_log(
    backend: &dyn Backend,
    opened: &Opened,
    visit: &mut dyn FnMut(&LogLine),
) -> Result<LogReport, VaultError> {
    let (report, head) = walk_chain(backend, opened, &mut |entry| {
        visit(&LogLine {
            seq: entry.seq.get(),
            time: entry.time,
            root_seq: entry.root_seq.get(),
            device: hex(&entry.device_id.as_bytes()[..8]),
            text: crypthix_log::describe(entry.kind, &entry.details),
        });
    })?;
    Ok(LogReport {
        entries: report.entries,
        segments: report.segments,
        head_seq: head.seq.get(),
        head_hash: hex(&head.hash.as_bytes()[..8]),
        root_seq: opened.root.root_seq().get(),
        ordinary_bytes: report.used.ordinary,
        protected_bytes: report.used.protected,
    })
}

/// The hash of the policy text the log names as current: the newest policy change in the chain,
/// which the whole walk has checked. `None` when the log holds no policy change (M-7).
///
/// # Errors
///
/// As [`verify_log`]; and `Damage` when the newest policy change does not decode or names no
/// policy: an older one is never taken in its place, so the policy file is not used.
pub fn latest_policy(
    backend: &dyn Backend,
    opened: &Opened,
) -> Result<Option<[u8; 32]>, VaultError> {
    // `None`: no policy change seen yet; `Some(None)`: the newest one names no policy.
    let mut newest: Option<Option<[u8; 32]>> = None;
    walk_chain(backend, opened, &mut |entry| {
        if newest.is_none() && entry.kind == crypthix_log::KIND_POLICY_CHANGE {
            newest = Some(
                crypthix_log::AdminRecord::decode(&entry.details)
                    .ok()
                    .and_then(|record| record.policy),
            );
        }
    })?;
    match newest {
        None => Ok(None),
        Some(Some(hash)) => Ok(Some(hash)),
        Some(None) => Err(VaultError::Damage(
            "the newest policy change in the log names no policy".to_owned(),
        )),
    }
}

/// The tainted projects the log names (M-24): the set of the newest taint or review record, an
/// approval-kind entry whose action is one of the two, after a check of the whole chain. `None`
/// when the log holds neither. An entry of another kind is never read, whatever it holds, and a
/// record that does not decode is skipped for the next older one, which only ever leaves more
/// projects tainted than the user cleared.
///
/// # Errors
///
/// As [`verify_log`].
pub fn latest_taint(
    backend: &dyn Backend,
    opened: &Opened,
) -> Result<Option<crypthix_log::TaintSet>, VaultError> {
    use crypthix_log::ProtectedAction;
    let mut newest: Option<crypthix_log::TaintSet> = None;
    walk_chain(backend, opened, &mut |entry| {
        if newest.is_some() || entry.kind != crypthix_log::KIND_APPROVAL {
            return;
        }
        if let Ok(record) = crypthix_log::AdminRecord::decode(&entry.details)
            && matches!(
                record.action,
                ProtectedAction::AgentTaint | ProtectedAction::AgentReview
            )
        {
            newest = record.taint;
        }
    })?;
    Ok(newest)
}

/// The hash of the accepted `guard.toml` the log names (A8): the text hash of the newest approval
/// whose action is a guard settings change, after a check of the whole chain. `None`: no change
/// was ever made, so the safe defaults hold; `Some(None)`: the newest change went back to the
/// defaults. A policy change (kind 15) or another protected action is never read for it.
///
/// # Errors
///
/// As [`verify_log`].
pub fn latest_guard_settings(
    backend: &dyn Backend,
    opened: &Opened,
) -> Result<Option<Option<[u8; 32]>>, VaultError> {
    latest_settings_hash(
        backend,
        opened,
        crypthix_log::ProtectedAction::GuardSettings,
    )
}

/// The hash the newest approval of the notice destinations names (M4, M-163), as
/// [`latest_guard_settings`] reads the guard's: `None` is a log that never named a list, and no
/// other action is ever read for it. A change that removes the last destination names the hash
/// of an empty list, never no hash, so `Some(None)` is not written by the daemon.
///
/// # Errors
///
/// As [`verify_log`].
pub fn latest_notify_settings(
    backend: &dyn Backend,
    opened: &Opened,
) -> Result<Option<Option<[u8; 32]>>, VaultError> {
    latest_settings_hash(backend, opened, crypthix_log::ProtectedAction::NotifyConfig)
}

#[expect(
    clippy::option_option,
    reason = "the same three answers as the public readers: never named, named none, a hash"
)]
fn latest_settings_hash(
    backend: &dyn Backend,
    opened: &Opened,
    action: crypthix_log::ProtectedAction,
) -> Result<Option<Option<[u8; 32]>>, VaultError> {
    let mut newest: Option<Option<[u8; 32]>> = None;
    // The walk stops at the newest match: the entries from the head to it are checked and linked
    // to the signed head, and no older segment is read (a request that anyone admitted can repeat
    // must not cost a walk of the whole log).
    walk_chain_until(backend, opened, &mut |entry| {
        if entry.kind != crypthix_log::KIND_APPROVAL {
            return ControlFlow::Continue(());
        }
        match crypthix_log::AdminRecord::decode(&entry.details) {
            Ok(record) if record.action == action => {
                newest = Some(record.policy);
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        }
    })?;
    Ok(newest)
}

/// The newest set of canaries the log names (kind 8, subtype 2), if any.
///
/// # Errors
///
/// As [`verify_log`].
pub fn latest_canaries(
    backend: &dyn Backend,
    opened: &Opened,
) -> Result<Option<crypthix_log::CanarySet>, VaultError> {
    let mut newest: Option<crypthix_log::CanarySet> = None;
    walk_chain(backend, opened, &mut |entry| {
        if newest.is_none()
            && entry.kind == crypthix_log::KIND_GUARD_ALERT
            && let Ok(set) = crypthix_log::CanarySet::decode(&entry.details)
        {
            newest = Some(set);
        }
    })?;
    Ok(newest)
}

/// The newest guard state the log names (kind 8, subtype 3), if any.
///
/// # Errors
///
/// As [`verify_log`].
pub fn latest_guard_state(
    backend: &dyn Backend,
    opened: &Opened,
) -> Result<Option<crypthix_log::GuardState>, VaultError> {
    let mut newest: Option<crypthix_log::GuardState> = None;
    walk_chain(backend, opened, &mut |entry| {
        if newest.is_none()
            && entry.kind == crypthix_log::KIND_GUARD_ALERT
            && let Ok(state) = crypthix_log::GuardState::decode(&entry.details)
        {
            newest = Some(state);
        }
    })?;
    Ok(newest)
}

#[cfg(test)]
mod tests {
    use crypthix_core::write::{CommitFacts, MadeObject, Rotation};
    use crypthix_log::{KIND_COMMIT, KIND_PUT, KIND_ROTATE};
    use crypthix_types::id::{Epoch, ObjectId, RootSeq};

    use super::drafts_of;

    fn made(n: u8) -> MadeObject {
        MadeObject {
            object_id: ObjectId::try_from_bytes([n; 16]).expect("id"),
            object_version: 1,
        }
    }

    fn facts(objects: &[MadeObject], changes: u64, rotation: Option<Rotation>) -> CommitFacts<'_> {
        CommitFacts {
            root_seq: RootSeq::FIRST,
            objects,
            changes,
            rotation,
        }
    }

    #[test]
    fn puts_are_logged_one_each_and_the_other_changes_of_the_commit_are_counted() {
        let objects = [made(1), made(2)];
        let kinds = |drafts: Vec<crypthix_log::Draft>| -> Vec<u64> {
            drafts.iter().map(|draft| draft.kind).collect()
        };
        // Only puts: one Put each, nothing else.
        assert_eq!(
            kinds(drafts_of(&facts(&objects, 2, None)).expect("drafts")),
            vec![KIND_PUT, KIND_PUT]
        );
        // Two puts and three removals or renames: the removals are not lost from the timeline.
        let mixed = drafts_of(&facts(&objects, 5, None)).expect("drafts");
        assert_eq!(kinds(mixed.clone()), vec![KIND_PUT, KIND_PUT, KIND_COMMIT]);
        assert_eq!(
            crypthix_log::describe(KIND_COMMIT, &mixed[2].details),
            "Commit of 3 changes"
        );
        // No object at all: one Commit with the count, or the Rotate of a rotation.
        assert_eq!(
            kinds(drafts_of(&facts(&[], 4, None)).expect("drafts")),
            vec![KIND_COMMIT]
        );
        let rotation = Rotation {
            from: Epoch::try_new(1).expect("epoch"),
            to: Epoch::try_new(2).expect("epoch"),
        };
        assert_eq!(
            kinds(drafts_of(&facts(&[], 0, Some(rotation))).expect("drafts")),
            vec![KIND_ROTATE]
        );
    }
}

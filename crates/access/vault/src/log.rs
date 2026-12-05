//! The genome log of an open vault: the adapter that the commit path appends through and the
//! whole-chain check behind `crypthix log --verify` (format spec 15, FS-84, FS-85).

use std::cell::Cell;
use std::fmt::Write;

use crypthix_core::root::{DeviceStatus, VerifiedCertificate, VerifiedDeviceSet};
use crypthix_core::write::{CommitFacts, CommitLog};
use crypthix_crypto::hash::Hash32;
use crypthix_log::{
    Appended, CertifiedSigner, Draft, EntrySigner, Log, LogError, LogKeys, SignerLookup, Stamp,
    Tail,
};
use crypthix_types::backend::Backend;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{KeyId, LogHead, VaultId};

use crate::error::VaultError;
use crate::session::{Ctx, Opened, hex};

/// Who may sign entries: the certificates of the devices of the verified set, each newest and
/// with `sign-log` (FS-76), and a device that the set lists as active.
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
        match self
            .set
            .facts()
            .devices
            .iter()
            .find(|entry| entry.device_id == certified.device_id)
            .map(|entry| entry.status)
        {
            Some(DeviceStatus::Active) => Ok(CertifiedSigner {
                key: certified.key,
                device_id: certified.device_id,
            }),
            Some(_) => Err(FormatError::Revoked),
            None => Err(FormatError::CertChain),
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
        }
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
        let drafts = drafts_of(facts).map_err(|error| refuse(LogError::from_format(error)))?;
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

/// The entries of a commit: a Put for each version it made, else the Rotate of a rotation, else
/// a Commit that says how many changes it made (FS-84: objects, never paths).
fn drafts_of(facts: &CommitFacts<'_>) -> Result<Vec<Draft>, FormatError> {
    use crypthix_log::{
        KIND_COMMIT, KIND_PUT, KIND_ROTATE, commit_details, put_details, rotate_details,
    };
    if !facts.objects.is_empty() {
        return facts
            .objects
            .iter()
            .map(|object| {
                Ok(Draft {
                    kind: KIND_PUT,
                    details: put_details(&object.object_id, object.object_version)?,
                })
            })
            .collect();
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
        .verify_chain(head, seen, &mut |entry| {
            visit(&LogLine {
                seq: entry.seq.get(),
                time: entry.time,
                root_seq: entry.root_seq.get(),
                device: hex(&entry.device_id.as_bytes()[..8]),
                text: crypthix_log::describe(entry.kind, &entry.details),
            });
        })
        .map_err(|error| VaultError::Damage(format!("genome log: {error}")))?;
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

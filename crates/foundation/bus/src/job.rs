//! A queue job: the fields of the envelope of format spec section 16.

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, JobSeq, SenderId, VaultId};

/// What a job asks for (`job_kind`, section 16).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum JobKind {
    /// 1: a KEK rotation.
    Rotate,
    /// 2: re-wrapping keys.
    Rewrap,
    /// 3: a scrub.
    Scrub,
    /// 4: a repair.
    Repair,
    /// 5: the mark step of garbage collection.
    GcMark,
    /// 6: the sweep step of garbage collection.
    GcSweep,
    /// 7: compaction.
    Compact,
    /// 8: an alert.
    Alert,
}

impl JobKind {
    /// The code in the envelope.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            JobKind::Rotate => 1,
            JobKind::Rewrap => 2,
            JobKind::Scrub => 3,
            JobKind::Repair => 4,
            JobKind::GcMark => 5,
            JobKind::GcSweep => 6,
            JobKind::Compact => 7,
            JobKind::Alert => 8,
        }
    }

    /// The kind of a code.
    ///
    /// # Errors
    ///
    /// [`FormatError::Schema`] for a code outside 1 to 8 (an out-of-range enum value, FS-10).
    pub const fn try_from_code(code: u64) -> Result<Self, FormatError> {
        Ok(match code {
            1 => JobKind::Rotate,
            2 => JobKind::Rewrap,
            3 => JobKind::Scrub,
            4 => JobKind::Repair,
            5 => JobKind::GcMark,
            6 => JobKind::GcSweep,
            7 => JobKind::Compact,
            8 => JobKind::Alert,
            _ => return Err(FormatError::Schema),
        })
    }
}

/// A verified job. Its payload is a deterministic CBOR map that the queue checks for form only;
/// the kind of job gives its meaning. The file holds the payload in clear (it is authenticated,
/// not encrypted), so a payload carries IDs and counts, never keys or plaintext.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Job {
    /// The daemon component (or device) that made the job.
    pub sender: SenderId,
    /// The sender's sequence number.
    pub seq: JobSeq,
    /// Seconds since the Unix epoch when the job was made.
    pub issued_at: u64,
    /// Seconds since the Unix epoch from which the job is expired.
    pub expires_at: u64,
    /// The vault the job is for.
    pub vault: VaultId,
    /// The component the job is for.
    pub recipient: SenderId,
    /// The key epoch the job acts on.
    pub epoch: Epoch,
    /// What the job asks for.
    pub kind: JobKind,
    /// The deterministic CBOR map of the kind-specific payload.
    pub payload: Vec<u8>,
}

impl Job {
    /// A job from its parts: the lifetime is `(issued_at, expires_at)` and the audience
    /// `(vault, recipient)`.
    #[must_use]
    pub fn new(
        (sender, seq): (SenderId, JobSeq),
        (issued_at, expires_at): (u64, u64),
        (vault, recipient): (VaultId, SenderId),
        (epoch, kind): (Epoch, JobKind),
        payload: Vec<u8>,
    ) -> Self {
        Self {
            sender,
            seq,
            issued_at,
            expires_at,
            vault,
            recipient,
            epoch,
            kind,
            payload,
        }
    }
}

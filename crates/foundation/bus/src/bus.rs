//! The `Bus` trait: how jobs and events travel between daemon components.
//!
//! The trait fits every transport of the backlog without a change. The embedded queue
//! ([`EmbeddedQueue`](crate::EmbeddedQueue)) is the only implementation today. A RabbitMQ
//! adapter (M2) maps `publish` to a publisher confirm, `receive` to `basic_get` and a delivery
//! tag to an [`AckToken`], and signed events (M3) fill the `sig` field of the envelope behind
//! the same calls: callers hand over a [`Publish`] and get back verified [`Delivery`]s, and
//! never see how a job was authenticated.

use std::error::Error;
use std::fmt;
use std::io;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, JobSeq, SenderId};

use crate::job::{Job, JobKind};

/// What to publish. The bus adds the sequence number, the times, the audience's vault and the
/// authentication.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Publish {
    /// The component that publishes.
    pub sender: SenderId,
    /// The component the job is for.
    pub recipient: SenderId,
    /// What the job asks for.
    pub kind: JobKind,
    /// The key epoch the job acts on.
    pub epoch: Epoch,
    /// Seconds from now until the job is expired; at least 1.
    pub ttl_secs: u64,
    /// The deterministic CBOR map of the payload (IDs and counts, never keys or plaintext).
    pub payload: Vec<u8>,
}

impl Publish {
    /// A request to publish.
    #[must_use]
    pub fn new(
        (sender, recipient): (SenderId, SenderId),
        (kind, epoch): (JobKind, Epoch),
        ttl_secs: u64,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            sender,
            recipient,
            kind,
            epoch,
            ttl_secs,
            payload,
        }
    }
}

/// The name of a job: its sender and the sender's sequence number.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct JobId {
    /// The sender.
    pub sender: SenderId,
    /// The sequence number.
    pub seq: JobSeq,
}

/// What a receiver hands back to acknowledge a delivery.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AckToken {
    id: JobId,
}

impl AckToken {
    /// A token for a job. Adapters of other transports build theirs from the delivery tag.
    #[must_use]
    pub const fn new(id: JobId) -> Self {
        Self { id }
    }

    /// The job the token is for.
    #[must_use]
    pub const fn id(&self) -> JobId {
        self.id
    }
}

/// A job that passed every check of FS-86, ready to act on.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Delivery {
    /// The job.
    pub job: Job,
    /// Hand this to [`Bus::acknowledge`] once the job's effect is done.
    pub token: AckToken,
    /// Whether the job was handed out before and not acknowledged: after a restart, or after
    /// [`Bus::release`]. Its effect may already have happened, so acting on it must be
    /// idempotent: a destructive job re-reads the signed root and checks its precondition
    /// (FS-86).
    pub redelivered: bool,
}

impl Delivery {
    /// A delivery, for an implementation of [`Bus`].
    #[must_use]
    pub const fn new(job: Job, token: AckToken, redelivered: bool) -> Self {
        Self {
            job,
            token,
            redelivered,
        }
    }
}

/// A job that failed a check and was removed from the queue.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refusal {
    /// The sender and sequence number in the job's file name. Nothing in the file was trusted.
    pub id: JobId,
    /// The error of section 19, as FS-86 names it: `Signature`, `Audience`, `Expired`, `Replay`
    /// or a format error of the file.
    pub error: FormatError,
}

/// The result of [`Bus::receive`].
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct Received {
    /// Jobs to act on, in order for each sender.
    pub deliveries: Vec<Delivery>,
    /// Jobs refused and removed, so one cannot block the queue.
    pub refused: Vec<Refusal>,
}

impl Refusal {
    /// A refusal, for an implementation of [`Bus`].
    #[must_use]
    pub const fn new(id: JobId, error: FormatError) -> Self {
        Self { id, error }
    }
}

impl Received {
    /// A result, for an implementation of [`Bus`].
    #[must_use]
    pub const fn new(deliveries: Vec<Delivery>, refused: Vec<Refusal>) -> Self {
        Self {
            deliveries,
            refused,
        }
    }
}

/// What a full queue ran out of.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FullKind {
    /// The limit on queued and unacknowledged jobs.
    Jobs,
    /// The limit on the bytes of those jobs.
    Bytes,
    /// The limit on senders the queue remembers.
    Senders,
}

/// Why a bus call failed.
#[non_exhaustive]
#[derive(Debug)]
pub enum BusError {
    /// A format error of section 19.
    Format(FormatError),
    /// An I/O error.
    Io(io::Error),
    /// The queue is full; nothing was published.
    Full(FullKind),
    /// An earlier I/O error left the queue's state uncertain (a failed fsync is never retried):
    /// open it again.
    Failed,
    /// Another process holds the queue.
    Locked,
    /// An acknowledgement that would leave an earlier delivery of the same sender behind it
    /// unacknowledged, which a restart would then lose. Acknowledge in order.
    OutOfOrder,
    /// A token for a job that is not out for delivery.
    UnknownDelivery,
    /// A protected action was asked for without the user's presence (A14).
    PresenceRequired,
}

/// What the caller of a protected action holds: the daemon's record that the user showed
/// presence for this action. The queue cannot check a passphrase or ask polkit (it sits below
/// both), so the caller says whether presence was shown and every caller must say it.
pub trait PresenceWitness {
    /// Whether presence was shown for this action.
    fn shown(&self) -> bool;
}

impl fmt::Display for BusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BusError::Format(error) => write!(f, "queue: {error}"),
            BusError::Io(_) => f.write_str("queue: I/O error"),
            BusError::Full(kind) => write!(f, "queue is full: {kind:?}"),
            BusError::Failed => f.write_str("queue stopped after an I/O error; open it again"),
            BusError::Locked => f.write_str("queue is held by another process"),
            BusError::OutOfOrder => f.write_str("acknowledgement out of order"),
            BusError::UnknownDelivery => f.write_str("no such delivery"),
            BusError::PresenceRequired => f.write_str("queue: user presence is required"),
        }
    }
}

impl Error for BusError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            BusError::Format(error) => Some(error),
            BusError::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for BusError {
    fn from(error: io::Error) -> Self {
        BusError::Io(error)
    }
}

impl From<FormatError> for BusError {
    fn from(error: FormatError) -> Self {
        BusError::Format(error)
    }
}

/// A transport for jobs and events. Object-safe and synchronous, like
/// [`Backend`](crypthix_types::backend::Backend).
///
/// Delivery is at-least-once: a job is out of the queue only once acknowledged, so a job whose
/// receiver died is delivered again (`redelivered`). Within one run a job is never handed to
/// two receivers, and a job acknowledged, expired or replayed is never handed out.
pub trait Bus: Send + Sync {
    /// Publishes jobs durably: they are all stored, or an error says so (some may be stored).
    /// Returns the name of each job, in order.
    ///
    /// # Errors
    ///
    /// [`BusError::Full`] before anything is stored, or another [`BusError`].
    fn publish(&self, batch: &[Publish]) -> Result<Vec<JobId>, BusError>;

    /// Takes up to `max` jobs, checking each (FS-86). The taking is durable before it returns.
    /// Jobs that fail a check are removed and listed in [`Received::refused`].
    ///
    /// # Errors
    ///
    /// A [`BusError`]. A job that cannot be read ends the batch without stopping the queue: the
    /// jobs before it are returned, or its error if there are none, and the next call tries it
    /// again. An error of a rename, a removal or a sync stops the queue ([`BusError::Failed`]
    /// afterwards, an I/O error being this call's); the jobs it had already taken are handed out
    /// again, marked `redelivered`, when the queue is opened again.
    fn receive(&self, max: usize) -> Result<Received, BusError>;

    /// Acknowledges deliveries: the jobs are done and leave the queue.
    ///
    /// # Errors
    ///
    /// [`BusError::UnknownDelivery`], [`BusError::OutOfOrder`] or another [`BusError`]; nothing
    /// is acknowledged on the first two.
    fn acknowledge(&self, tokens: &[AckToken]) -> Result<(), BusError>;

    /// Gives deliveries back: they are handed out again, marked redelivered. A receiver that
    /// cannot act on a job now calls this instead of dropping the delivery.
    ///
    /// # Errors
    ///
    /// [`BusError::UnknownDelivery`].
    fn release(&self, tokens: &[AckToken]) -> Result<(), BusError>;
}

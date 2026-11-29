//! Faults that [`FaultBackend`](crate::FaultBackend) injects.

use crypthix_types::backend::BackendError;

/// A fault, placed by the index of a backend operation (the first operation is 0).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Fault {
    /// No fault.
    #[default]
    None,
    /// The process dies after `n` operations: the first `n` complete, and every later one
    /// fails with [`BackendError::Unavailable`] without touching the store. `CrashAfter(0)`
    /// crashes before the first operation.
    CrashAfter(u64),
    /// Operation `n` fails with the error and has no effect; later operations succeed.
    ErrorAt(u64, BackendError),
    /// Operation `n` takes effect, but its reply is lost: the caller sees
    /// [`BackendError::Unavailable`]. Models a timeout after a successful write.
    LostReplyAt(u64),
    /// If operation `n` is an uncached read, one bit of its result is flipped: corruption on
    /// the way to the disk that the read-back check must catch (FS-88, M-45).
    CorruptUncachedReadAt(u64),
    /// Read number `n` (the first call of `get` is 0, counting reads only, so a lie keeps its
    /// place when a commit gets more or fewer writes) tells a [`ReadLie`] instead of the truth:
    /// a store that returns the wrong answer, for the read-back and the reader to catch.
    ReadLieAt(u64, ReadLie),
}

/// What a read gets wrong: the answers of a backend that is not trusted, whole operations as
/// the [`Backend`](crypthix_types::backend::Backend) contract has them.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReadLie {
    /// One bit in the middle of the file is flipped.
    Flip,
    /// Only the first half arrives (a short read).
    Short,
    /// Nothing arrives (an empty file).
    Empty,
    /// The file is reported missing.
    Missing,
    /// The read fails with [`BackendError::Unavailable`].
    Fail,
    /// The bytes of another stored shard are served (a stale or misplaced file).
    Stale,
    /// The answer of the read before is served again (a reordered or replayed answer).
    Replay,
}

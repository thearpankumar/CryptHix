//! Why a log operation failed, and at which entry.

use std::error::Error;
use std::fmt;

use crypthix_types::backend::BackendError;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::LogSeq;

/// What went wrong.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cause {
    /// A format rule (FS-93 names the error of each check).
    Format(FormatError),
    /// The backend failed or refused an operation.
    Backend(BackendError),
    /// Protected memory or randomness was not had, so nothing was checked or sealed.
    Resource(&'static str),
}

/// A failed append or verification. `seq` names the entry the failure belongs to, when there is
/// one: on a walk from the head, the newest entry that fails, since nothing below an entry that
/// does not verify can be trusted.
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LogError {
    /// The entry, if the failure is one entry's.
    pub seq: Option<LogSeq>,
    /// The cause.
    pub cause: Cause,
}

impl LogError {
    pub(crate) const fn new(seq: Option<LogSeq>, cause: Cause) -> Self {
        Self { seq, cause }
    }

    /// A failure that belongs to no entry yet: the input of an append that no entry was made of.
    pub const fn from_format(error: FormatError) -> Self {
        Self::new(None, Cause::Format(error))
    }

    /// The error a reader would give, when the cause is a format error.
    #[must_use]
    pub const fn format(&self) -> Option<FormatError> {
        match self.cause {
            Cause::Format(error) => Some(error),
            _ => None,
        }
    }
}

impl From<FormatError> for Cause {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

impl From<BackendError> for Cause {
    fn from(error: BackendError) -> Self {
        Self::Backend(error)
    }
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(seq) = self.seq {
            write!(f, "entry {seq}: ")?;
        }
        match self.cause {
            Cause::Format(error) => write!(f, "{error:?}: {error}"),
            Cause::Backend(error) => write!(f, "the store failed: {error}"),
            Cause::Resource(what) => write!(f, "no {what}"),
        }
    }
}

impl Error for LogError {}

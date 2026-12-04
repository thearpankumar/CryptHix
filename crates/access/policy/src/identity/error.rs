//! Why a caller could not be identified.

use std::error::Error;
use std::fmt;
use std::io;

/// A caller that could not be given an identity. Every variant means the request is refused:
/// resolution fails closed (M-2).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IdentityError {
    /// No process has this PID (or `/proc` is not mounted).
    NoSuchProcess,
    /// The process exited while it was being resolved, or before.
    Exited,
    /// The start time read at the end differs from the one read first: a PID was reused.
    StartTimeChanged,
    /// The process called `exec` while it was being resolved, or its binary changed under the
    /// hash.
    Changed,
    /// The kernel refused a read (the daemon lacks the right to look at this process).
    Denied,
    /// A `/proc` file did not have the shape the kernel documents.
    Malformed,
    /// A `/proc` file or a chain is longer than the bound.
    Limit,
    /// Any other failed read.
    Io(io::ErrorKind),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IdentityError::NoSuchProcess => "no such process",
            IdentityError::Exited => "the process exited",
            IdentityError::StartTimeChanged => "the process start time changed",
            IdentityError::Changed => "the process changed its program",
            IdentityError::Denied => "the process cannot be inspected",
            IdentityError::Malformed => "a /proc file is malformed",
            IdentityError::Limit => "a /proc file is over its limit",
            IdentityError::Io(_) => "a /proc read failed",
        })
    }
}

impl Error for IdentityError {}

impl From<io::Error> for IdentityError {
    fn from(error: io::Error) -> Self {
        match error.raw_os_error() {
            Some(3) => IdentityError::Exited,
            Some(1 | 13) => IdentityError::Denied,
            _ => IdentityError::Io(error.kind()),
        }
    }
}

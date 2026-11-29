//! Why a call into libzstd failed.

use std::error::Error;
use std::fmt;

use crate::secure_mem::MemError;

/// A libzstd call failed.
///
/// Running out of protected memory is its own variant, never one of the codes, so a caller cannot
/// mistake it for a verdict on the data (R-26).
#[non_exhaustive]
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ZstdFailure {
    /// No protected memory could be had for libzstd's working memory: its allocation callback
    /// returned null, which libzstd reports as `ZSTD_error_memory_allocation`.
    Memory(MemError),
    /// libzstd returned an error, as the `size_t` it uses for one (the negated `ZSTD_ErrorCode`).
    /// `zstd_safe::get_error_name` names it.
    Code(usize),
    /// The linked libzstd is not the version FS-53 pins, in `ZSTD_versionNumber` form.
    Version(u32),
    /// A position handed in lies past the end of its buffer.
    Position,
}

impl fmt::Display for ZstdFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZstdFailure::Memory(error) => write!(f, "libzstd could not get memory: {error}"),
            ZstdFailure::Code(_) => f.write_str("libzstd returned an error"),
            ZstdFailure::Version(linked) => {
                write!(f, "libzstd {linked} is linked, not the pinned 10507")
            }
            ZstdFailure::Position => f.write_str("a buffer position is past the end"),
        }
    }
}

impl Error for ZstdFailure {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_name_no_data() {
        assert_eq!(
            ZstdFailure::Memory(MemError::MapFailed).to_string(),
            "libzstd could not get memory: the kernel refused to map protected memory"
        );
        assert_eq!(
            ZstdFailure::Version(10_508).to_string(),
            "libzstd 10508 is linked, not the pinned 10507"
        );
    }
}

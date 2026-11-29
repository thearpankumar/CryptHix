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
    /// returned null, which libzstd reports as `ZSTD_error_memory_allocation`. The error is the
    /// cause the callback recorded for that refusal ([`MemError::TooLarge`] for a size that cannot
    /// be mapped, else [`MemError::MapFailed`]).
    Memory(MemError),
    /// libzstd returned an error, as the `size_t` it uses for one (the negated `ZSTD_ErrorCode`).
    /// `zstd_safe::get_error_name` names it.
    Code(usize),
    /// The linked libzstd is not the version FS-53 pins, in `ZSTD_versionNumber` form.
    Version(u32),
    /// A position handed in lies past the end of its buffer.
    Position,
    /// The context was made before a `fork` without `exec` and this is the child: its memory is
    /// not there (see [`secure_mem`](crate::secure_mem#fork)). Nothing was called into libzstd.
    Forked,
}

impl fmt::Display for ZstdFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ZstdFailure::Memory(error) => write!(f, "libzstd could not get memory: {error}"),
            ZstdFailure::Code(_) => f.write_str("libzstd returned an error"),
            ZstdFailure::Version(linked) => {
                write!(
                    f,
                    "libzstd {linked} is linked, not the pinned {}",
                    zstd_sys::ZSTD_VERSION_NUMBER
                )
            }
            ZstdFailure::Position => f.write_str("a buffer position is past the end"),
            ZstdFailure::Forked => {
                f.write_str("a zstd context made before fork cannot be used in the child")
            }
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
        assert_eq!(
            ZstdFailure::Forked.to_string(),
            "a zstd context made before fork cannot be used in the child"
        );
    }
}

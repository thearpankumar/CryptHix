//! A zstd failure.

use std::error::Error;
use std::fmt;

use crypthix_crypto::secure_mem::ZstdFailure;

use crate::error::{ReadError, WriteError};
use crate::limits::ZSTD_VERSION;

/// zstd failed for a reason of its own, not because of the input's format.
#[non_exhaustive]
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CompressError {
    /// zstd could not make a context. Not returned since zstd's memory comes from protected
    /// memory: a context that cannot be allocated is the `Memory` kind of
    /// [`WriteError`] and [`ReadError`], never this.
    Context,
    /// zstd returned an error; its name from `ZSTD_getErrorName`.
    Zstd(&'static str),
    /// The linked libzstd is not the version FS-53 pins
    /// ([`ZSTD_VERSION`](crate::limits::ZSTD_VERSION)); this is the `ZSTD_versionNumber` it
    /// reports. A build fault, not a property of any input.
    Version(u32),
}

impl CompressError {
    /// The error zstd's `code` names.
    pub(crate) fn from_code(code: usize) -> Self {
        CompressError::Zstd(zstd_safe::get_error_name(code))
    }

    /// What a failed call into libzstd that was not a lack of memory means: its error name, or the
    /// version that is linked. `Memory` is never this: it is the `Memory` kind of the callers'
    /// errors (see the `From` impls below).
    pub(crate) fn from_failure(failure: ZstdFailure) -> Self {
        match failure {
            ZstdFailure::Code(code) => Self::from_code(code),
            ZstdFailure::Version(linked) => CompressError::Version(linked),
            ZstdFailure::Position => CompressError::Zstd("a buffer position past its end"),
            // Callers map it to their `Memory` kind first; if one did not, this is still the
            // truth about it and not a verdict on the data.
            ZstdFailure::Memory(_) | _ => CompressError::Context,
        }
    }

    /// Checks that the `linked` libzstd version is the one FS-53 pins.
    pub(crate) fn check_version(linked: u32) -> Result<(), Self> {
        if linked == ZSTD_VERSION {
            Ok(())
        } else {
            Err(CompressError::Version(linked))
        }
    }
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompressError::Context => f.write_str("zstd could not allocate a context"),
            CompressError::Zstd(name) => write!(f, "zstd failed: {name}"),
            CompressError::Version(linked) => write!(
                f,
                "libzstd {linked} is linked, but FS-53 pins {ZSTD_VERSION}"
            ),
        }
    }
}

impl Error for CompressError {}

/// Running out of protected memory is the `Memory` kind, never a zstd error (R-26).
impl From<ZstdFailure> for WriteError {
    fn from(failure: ZstdFailure) -> Self {
        match failure {
            ZstdFailure::Memory(error) => WriteError::Memory(error),
            other => WriteError::Zstd(CompressError::from_failure(other)),
        }
    }
}

/// As for [`WriteError`]: running out of protected memory is `Memory`, not a verdict on the frame.
impl From<ZstdFailure> for ReadError {
    fn from(failure: ZstdFailure) -> Self {
        match failure {
            ZstdFailure::Memory(error) => ReadError::Memory(error),
            other => ReadError::Zstd(CompressError::from_failure(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn zstd_codes_are_named() {
        // ZSTD_error_dstSize_tooSmall, as a negated size_t.
        let code = 0usize.wrapping_sub(70);
        let error = CompressError::from_code(code);
        assert_eq!(
            error,
            CompressError::Zstd("Destination buffer is too small")
        );
        assert_eq!(
            error.to_string(),
            "zstd failed: Destination buffer is too small"
        );
    }

    #[test]
    fn a_lack_of_memory_is_the_memory_kind_and_nothing_else_is() {
        use crypthix_crypto::secure_mem::MemError;
        let memory = ZstdFailure::Memory(MemError::MapFailed);
        assert_eq!(
            WriteError::from(memory),
            WriteError::Memory(MemError::MapFailed)
        );
        assert_eq!(
            ReadError::from(memory),
            ReadError::Memory(MemError::MapFailed)
        );
        let code = 0usize.wrapping_sub(70);
        assert_eq!(
            WriteError::from(ZstdFailure::Code(code)),
            WriteError::Zstd(CompressError::from_code(code))
        );
        assert_eq!(
            ReadError::from(ZstdFailure::Version(10_508)),
            ReadError::Zstd(CompressError::Version(10_508))
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn the_allocation_code_is_the_one_zstd_names() {
        let code = 0usize.wrapping_sub(64);
        assert_eq!(
            CompressError::from_code(code),
            CompressError::Zstd("Allocation error : not enough memory")
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "calls into libzstd")]
    fn the_pinned_zstd_is_linked() {
        assert_eq!(zstd_safe::version_number(), ZSTD_VERSION);
        assert_eq!(
            CompressError::check_version(zstd_safe::version_number()),
            Ok(())
        );
    }

    #[test]
    fn any_other_version_is_refused() {
        for linked in [0, 10_506, 10_508, 20_000] {
            assert_eq!(
                CompressError::check_version(linked),
                Err(CompressError::Version(linked))
            );
        }
        assert_eq!(
            CompressError::Version(10_508).to_string(),
            "libzstd 10508 is linked, but FS-53 pins 10507"
        );
    }
}

//! Why a blob, pack header, shard or manifest did not open.

use std::error::Error;
use std::fmt;

use crypthix_crypto::cx_aead::OpenError;
use crypthix_crypto::key::KeyError;
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::backend::BackendError;
use crypthix_types::format_error::FormatError;

use crate::compress::CompressError;

/// A blob, pack header, shard or manifest did not open: it breaks a format rule, there was no
/// protected memory for its plaintext, zstd itself failed, or a key could not be derived.
///
/// Data that is not what its reference says is always [`ReadError::Format`], with the first
/// failing check of FS-93: for a blob `Decompress`, `Decrypt`, `Truncated` (too short to be a
/// seal), `ZeroValue` (an all-zero nonce), `Padding`, `Limit` or `Binding`; for a pack header
/// `Layout`, `Padding` or `Binding`; for a shard `ShardHash`, `NameMismatch` or `Layout`; for a
/// manifest `Signature`, `Binding`, `Rollback`, `ChunkList` or `Merkle`. A frame that does not
/// decode is such a check, `FormatError::Decompress`; [`ReadError::Zstd`] is zstd failing for a
/// reason of its own. The kinds other than `Format` depend only on the reader's own resources,
/// so they never look like tampering.
///
/// The failure of a [`KeyError`], as from [`ChunkKeys::derive`](crate::blob::ChunkKeys::derive),
/// converts with `?`: its `Format` and `Memory` kinds to the same kinds here, anything else to
/// [`ReadError::Key`].
#[non_exhaustive]
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ReadError {
    /// The data breaks a format rule (section 19).
    Format(FormatError),
    /// No protected memory for the plaintext (O1).
    Memory(MemError),
    /// zstd itself failed: it could not reset a decompression context, or is not the libzstd
    /// version FS-53 pins ([`CompressError::Version`]). Running out of protected memory for its
    /// context or buffers is [`Memory`](ReadError::Memory), never this. Not a format error: it depends on the reader, not on the
    /// frame. Named like [`WriteError::Zstd`](crate::error::WriteError::Zstd).
    Zstd(CompressError),
    /// A key could not be derived for a reason neither `Format` nor `Memory` names.
    Key(KeyError),
    /// The source has no such shard or blob: the backend does not hold it (or cannot say). Not
    /// a format error, since nothing was read that could be tampered with.
    NotFound,
    /// The backend failed for a reason other than a missing file: unavailable, refused, or an
    /// answer that broke its contract. Not a statement about the data.
    Backend(BackendError),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ReadError::Format(_) => "the data did not open",
            ReadError::Memory(_) => "no protected memory for the plaintext",
            ReadError::Zstd(_) => "zstd failed",
            ReadError::Key(_) => "a key could not be derived",
            ReadError::NotFound => "the source does not hold the shard or blob",
            ReadError::Backend(_) => "the backend failed",
        })
    }
}

impl Error for ReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ReadError::Format(error) => Some(error),
            ReadError::Memory(error) => Some(error),
            ReadError::Zstd(error) => Some(error),
            ReadError::Key(error) => Some(error),
            ReadError::NotFound => None,
            ReadError::Backend(error) => Some(error),
        }
    }
}

impl From<FormatError> for ReadError {
    fn from(error: FormatError) -> Self {
        ReadError::Format(error)
    }
}

/// A missing file is [`ReadError::NotFound`], apart from every other backend failure.
impl From<BackendError> for ReadError {
    fn from(error: BackendError) -> Self {
        match error {
            BackendError::NotFound => ReadError::NotFound,
            other => ReadError::Backend(other),
        }
    }
}

impl From<MemError> for ReadError {
    fn from(error: MemError) -> Self {
        ReadError::Memory(error)
    }
}

impl From<OpenError> for ReadError {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::Format(error) => ReadError::Format(error),
            OpenError::Memory(error) => ReadError::Memory(error),
            // A kind added later is still a failed open; the opaque `Decrypt` reveals nothing.
            _ => ReadError::Format(FormatError::Decrypt),
        }
    }
}

impl From<KeyError> for ReadError {
    fn from(error: KeyError) -> Self {
        match error {
            KeyError::Format(error) => ReadError::Format(error),
            KeyError::Memory(error) => ReadError::Memory(error),
            KeyError::Backend(error) => ReadError::Backend(error),
            other => ReadError::Key(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::random::RandomError;

    use super::*;

    #[test]
    fn a_missing_file_is_apart_from_other_backend_failures() {
        assert_eq!(ReadError::from(BackendError::NotFound), ReadError::NotFound);
        assert_eq!(
            ReadError::from(BackendError::Unavailable),
            ReadError::Backend(BackendError::Unavailable)
        );
        let error = ReadError::Backend(BackendError::RateLimited);
        assert_eq!(error.to_string(), "the backend failed");
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(BackendError::RateLimited.to_string())
        );
    }

    #[test]
    fn display_names_the_kind_and_source_is_the_cause() {
        let cases: [(ReadError, &dyn Error); 4] = [
            (FormatError::Binding.into(), &FormatError::Binding),
            (MemError::MapFailed.into(), &MemError::MapFailed),
            (
                ReadError::Zstd(CompressError::Zstd("x")),
                &CompressError::Zstd("x"),
            ),
            (
                ReadError::Key(KeyError::Random(RandomError)),
                &KeyError::Random(RandomError),
            ),
        ];
        let mut messages = Vec::new();
        for (error, cause) in cases {
            let source = error.source().expect("every variant wraps its cause");
            assert_eq!(source.to_string(), cause.to_string());
            messages.push(error.to_string());
        }
        assert_eq!(ReadError::NotFound.source().map(ToString::to_string), None);
        messages.push(ReadError::NotFound.to_string());
        messages.sort();
        messages.dedup();
        assert_eq!(messages.len(), 5, "two kinds share a message");
    }

    #[test]
    fn a_key_error_keeps_its_kind() {
        assert_eq!(
            ReadError::from(KeyError::Format(FormatError::ZeroValue)),
            ReadError::Format(FormatError::ZeroValue)
        );
        assert_eq!(
            ReadError::from(KeyError::Memory(MemError::MapFailed)),
            ReadError::Memory(MemError::MapFailed)
        );
        assert_eq!(
            ReadError::from(KeyError::Random(RandomError)),
            ReadError::Key(KeyError::Random(RandomError))
        );
    }

    #[test]
    fn an_open_error_keeps_its_kind() {
        assert_eq!(
            ReadError::from(OpenError::Format(FormatError::Decrypt)),
            ReadError::Format(FormatError::Decrypt)
        );
        assert_eq!(
            ReadError::from(OpenError::Memory(MemError::MapFailed)),
            ReadError::Memory(MemError::MapFailed)
        );
    }
}

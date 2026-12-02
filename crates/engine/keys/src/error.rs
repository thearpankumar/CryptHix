//! The error of a key-file operation.

use std::error::Error;
use std::fmt;

use crypthix_crypto::cx_aead::SealError;
use crypthix_crypto::key::KeyError;
use crypthix_crypto::random::RandomError;
use crypthix_crypto::root_secret::ShareSealError;
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::backend::BackendError;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::SlotId;

/// Why a key file or key could not be made or read. A format error says which check a file
/// failed; a lack of protected memory, of randomness or a failing backend are reported apart,
/// so none of them looks like tampering (FS-28).
#[non_exhaustive]
#[must_use]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum KeysError {
    /// A file or wrap failed a check (FS-93).
    Format(FormatError),
    /// No protected memory (O1).
    Memory(MemError),
    /// The kernel gave no randomness (FS-01).
    Random(RandomError),
    /// The backend failed.
    Backend(BackendError),
    /// A file that is written once already exists under its name (FS-87).
    AlreadyExists,
    /// A passphrase slot asks for more Argon2id work than the device saw when it last opened it
    /// (FS-41); it is not run until the user confirms.
    KdfRaised(SlotId),
    /// The device has too little memory for the Argon2id working memory the parameters ask for
    /// (they are within the ceilings, so this is not the file's fault).
    ArgonMemory,
}

impl fmt::Display for KeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeysError::Format(_) => "a key file failed a check",
            KeysError::Memory(_) => "no protected memory for a key",
            KeysError::Random(_) => "no randomness for a key",
            KeysError::Backend(_) => "the backend failed",
            KeysError::ArgonMemory => "not enough memory for Argon2id",
            KeysError::KdfRaised(_) => "a slot asks for more Argon2id work than before",
            KeysError::AlreadyExists => "a key file already exists",
        })
    }
}

impl Error for KeysError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            KeysError::Format(error) => Some(error),
            KeysError::Memory(error) => Some(error),
            KeysError::Random(error) => Some(error),
            KeysError::Backend(error) => Some(error),
            KeysError::ArgonMemory | KeysError::AlreadyExists | KeysError::KdfRaised(_) => None,
        }
    }
}

impl From<FormatError> for KeysError {
    fn from(error: FormatError) -> Self {
        KeysError::Format(error)
    }
}

impl From<MemError> for KeysError {
    fn from(error: MemError) -> Self {
        KeysError::Memory(error)
    }
}

impl From<RandomError> for KeysError {
    fn from(error: RandomError) -> Self {
        KeysError::Random(error)
    }
}

impl From<BackendError> for KeysError {
    fn from(error: BackendError) -> Self {
        KeysError::Backend(error)
    }
}

impl From<KeyError> for KeysError {
    fn from(error: KeyError) -> Self {
        match error {
            KeyError::Random(random) => KeysError::Random(random),
            KeyError::Memory(memory) => KeysError::Memory(memory),
            KeyError::Format(format) => KeysError::Format(format),
            KeyError::Backend(backend) => KeysError::Backend(backend),
            _ => KeysError::Format(FormatError::Schema),
        }
    }
}

impl From<SealError> for KeysError {
    fn from(error: SealError) -> Self {
        match error {
            SealError::Random => KeysError::Random(RandomError),
            // A writer's own label or length is wrong: a bug, never input.
            _ => KeysError::Format(FormatError::Schema),
        }
    }
}

impl From<ShareSealError> for KeysError {
    fn from(error: ShareSealError) -> Self {
        match error {
            ShareSealError::Memory(memory) => KeysError::Memory(memory),
            ShareSealError::Seal(seal) => seal.into(),
            _ => KeysError::Format(FormatError::Schema),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failing store keeps its own kind through every conversion: it is never `Decrypt`
    /// (tampering) or `MissingKey` (FS-28, FS-30).
    #[test]
    fn a_backend_failure_stays_a_backend_failure() {
        let failed = BackendError::Unavailable;
        assert_eq!(
            KeysError::from(KeyError::Backend(failed)),
            KeysError::Backend(failed)
        );
        assert_eq!(KeysError::from(failed), KeysError::Backend(failed));
        assert_ne!(
            KeysError::from(KeyError::Backend(failed)),
            KeysError::Format(FormatError::Decrypt)
        );
        assert_eq!(
            KeysError::from(KeyError::Format(FormatError::MissingKey)),
            KeysError::Format(FormatError::MissingKey)
        );
    }
}

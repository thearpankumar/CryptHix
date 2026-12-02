//! [`KeyProvider`]: how engine crates reach epoch KEKs, DEKs and pack keys (backlog rule 5).

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DekId, Epoch, ObjectId, PackId};

use crate::key::{KdfKey, KeyError};

/// The error of a lookup that missed: [`FormatError::MissingKey`] (FS-30).
pub const MISSING_KEY: KeyError = KeyError::Format(FormatError::MissingKey);

/// An object's DEK with the salt of the keys derived from it (FS-38).
#[derive(Debug)]
pub struct ProvidedDek {
    /// The DEK, in protected memory.
    pub key: KdfKey,
    /// `dek_salt`.
    pub salt: [u8; 32],
}

/// The keys the engine crates use, found by ID.
///
/// A lookup returns the key, or [`MISSING_KEY`] when the provider holds none, never a default,
/// zero or derived stand-in (FS-30, backlog rule 5). Other errors are of a different kind and
/// never stand for a missing key: a wrap that does not open is `Decrypt`, and a lack of protected
/// memory is [`KeyError::Memory`] (FS-28). A key that is returned is a fresh copy in its own slot
/// of protected memory, wiped when the caller drops it, so a provider may keep its own copies in
/// a bounded cache.
pub trait KeyProvider {
    /// The KEK of `epoch`.
    ///
    /// # Errors
    ///
    /// [`MISSING_KEY`] if the provider holds no KEK of that epoch, or another [`KeyError`] if the
    /// copy cannot be made.
    fn epoch_kek(&self, epoch: Epoch) -> Result<KdfKey, KeyError>;

    /// The DEK `dek_id` of object `object_id`, with its salt.
    ///
    /// # Errors
    ///
    /// [`MISSING_KEY`] if no DEK is listed for that object and ID, or it is wrapped under an
    /// epoch the provider holds no KEK of; `Decrypt` if its wrap does not open; or another
    /// [`KeyError`].
    fn dek(&self, object_id: &ObjectId, dek_id: &DekId) -> Result<ProvidedDek, KeyError>;

    /// The key of pack `pack_id`.
    ///
    /// # Errors
    ///
    /// [`MISSING_KEY`] if the pack is not listed; `Decrypt` if its wrap does not open; or
    /// another [`KeyError`].
    fn pack_key(&self, pack_id: &PackId) -> Result<KdfKey, KeyError>;
}

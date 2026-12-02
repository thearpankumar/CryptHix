//! The DEK wrap and the pack-key wrap of section 9.7, under `K_dekwrap_e` and `K_pkwrap_e`
//! (FS-34, FS-35, FS-50): the one copy of their keys and AADs, used by the key table and pack
//! table of `crypthix-core` and by the key hierarchy.

use std::fmt;

use crypthix_types::id::{DekId, Epoch, ObjectId, PackId, VaultId};

use crate::aad::Aad;
use crate::cx_aead::{self, SealError};
use crate::kdf::{self, KdfContext};
use crate::key::{KdfKey, KeyError, SealKey};
use crate::label::{AadLabel, SealKeyLabel};
use crate::secure_mem::MemError;

/// The two wrapping keys of one epoch of one vault, made from the epoch's KEK.
///
/// A wrap opens only for the vault, object, DEK, salt or pack and epoch it was made for: all of
/// them are in its AAD (FS-50).
pub struct WrapKeys {
    vault_id: VaultId,
    epoch: Epoch,
    dek_wrap: SealKey,
    pack_key_wrap: SealKey,
}

impl WrapKeys {
    /// `K_dekwrap_e` and `K_pkwrap_e` from `kek`, each `KDF(KEK_e, -, label, vault_id ‖
    /// u32be(e))` (FS-38).
    ///
    /// # Errors
    ///
    /// [`MemError`] if protected memory cannot be allocated for a key.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after `kek` was made.
    pub fn derive(kek: &KdfKey, vault_id: VaultId, epoch: Epoch) -> Result<Self, MemError> {
        let context = KdfContext::new()
            .field(vault_id.as_bytes())
            .u32be(epoch.get());
        Ok(Self {
            vault_id,
            epoch,
            dek_wrap: kdf::kdf(kek, None, SealKeyLabel::DekWrap, &context)?,
            pack_key_wrap: kdf::kdf(kek, None, SealKeyLabel::PackKeyWrap, &context)?,
        })
    }

    /// The epoch these keys wrap under.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Wraps a DEK: 104 bytes (FS-34).
    ///
    /// # Errors
    ///
    /// [`SealError::Random`] if the kernel gives no randomness; [`SealError::TooLong`] if the
    /// wrap is not 104 bytes, which no seal of a 32-byte key gives.
    pub fn wrap_dek(
        &self,
        object_id: &ObjectId,
        dek_id: &DekId,
        dek_salt: &[u8; 32],
        dek: &KdfKey,
    ) -> Result<[u8; 104], SealError> {
        let wrap = cx_aead::seal_key(
            &self.dek_wrap,
            &self.dek_aad(object_id, dek_id, dek_salt),
            dek,
        )?;
        wrap.try_into().map_err(|_| SealError::TooLong) // never: a sealed key is 104 bytes
    }

    /// Opens the DEK wrap of an object.
    ///
    /// # Errors
    ///
    /// `Decrypt` for any wrap that does not open for this object, DEK ID, salt and epoch,
    /// `ZeroValue` for a key of zeros, [`KeyError::Memory`] without protected memory.
    pub fn unwrap_dek(
        &self,
        object_id: &ObjectId,
        dek_id: &DekId,
        dek_salt: &[u8; 32],
        wrap: &[u8; 104],
    ) -> Result<KdfKey, KeyError> {
        cx_aead::open_key(
            &self.dek_wrap,
            &self.dek_aad(object_id, dek_id, dek_salt),
            wrap,
        )
    }

    /// Wraps a pack key: 104 bytes (FS-35).
    ///
    /// # Errors
    ///
    /// As [`wrap_dek`](Self::wrap_dek).
    pub fn wrap_pack_key(
        &self,
        pack_id: &PackId,
        pack_key: &KdfKey,
    ) -> Result<[u8; 104], SealError> {
        let wrap = cx_aead::seal_key(&self.pack_key_wrap, &self.pack_aad(pack_id), pack_key)?;
        wrap.try_into().map_err(|_| SealError::TooLong) // never: a sealed key is 104 bytes
    }

    /// Opens a pack-key wrap.
    ///
    /// # Errors
    ///
    /// As [`unwrap_dek`](Self::unwrap_dek).
    pub fn unwrap_pack_key(&self, pack_id: &PackId, wrap: &[u8; 104]) -> Result<KdfKey, KeyError> {
        cx_aead::open_key(&self.pack_key_wrap, &self.pack_aad(pack_id), wrap)
    }

    /// `aad/dek-wrap ‖ fmt ‖ suite ‖ vault_id ‖ object_id ‖ dek_id ‖ dek_salt ‖ u32be(epoch)`.
    fn dek_aad(&self, object_id: &ObjectId, dek_id: &DekId, dek_salt: &[u8; 32]) -> Aad {
        Aad::new(AadLabel::DekWrap)
            .field(self.vault_id.as_bytes())
            .field(object_id.as_bytes())
            .field(dek_id.as_bytes())
            .field(dek_salt)
            .u32be(self.epoch.get())
    }

    /// `aad/pack-key-wrap ‖ fmt ‖ suite ‖ vault_id ‖ pack_id ‖ u32be(epoch)`.
    fn pack_aad(&self, pack_id: &PackId) -> Aad {
        Aad::new(AadLabel::PackKeyWrap)
            .field(self.vault_id.as_bytes())
            .field(pack_id.as_bytes())
            .u32be(self.epoch.get())
    }
}

/// Prints the vault and epoch, never a key.
impl fmt::Debug for WrapKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrapKeys")
            .field("vault_id", &self.vault_id)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

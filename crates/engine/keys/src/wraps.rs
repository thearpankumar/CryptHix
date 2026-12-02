//! The DEK wrap and the pack-key wrap of section 9.7, under `K_dekwrap_e` and `K_pkwrap_e`, for a
//! caller that holds an epoch's KEK. The keys and AADs are those of `crypthix-crypto`'s
//! [`WrapKeys`], the one copy that `crypthix-core`'s key table uses too.

use crypthix_crypto::key::{KdfKey, KeyError};
use crypthix_crypto::key_wrap::WrapKeys;
use crypthix_types::id::{DekId, Epoch, ObjectId, PackId, VaultId};

use crate::KeysError;

/// Wraps a DEK under `kek` of `epoch` for the key table: 104 bytes (FS-34, FS-50).
///
/// # Errors
///
/// [`KeysError`] if no protected memory or randomness is had.
pub fn wrap_dek(
    kek: &KdfKey,
    vault_id: &VaultId,
    epoch: Epoch,
    object_id: &ObjectId,
    dek_id: &DekId,
    dek_salt: &[u8; 32],
    dek: &KdfKey,
) -> Result<[u8; 104], KeysError> {
    let keys = WrapKeys::derive(kek, *vault_id, epoch)?;
    Ok(keys.wrap_dek(object_id, dek_id, dek_salt, dek)?)
}

/// Opens a DEK wrap: it opens only for the object, DEK ID, salt and epoch it was made for
/// (FS-50).
///
/// # Errors
///
/// `Decrypt` for any other input, `ZeroValue` for a key of zeros, memory errors.
pub fn unwrap_dek(
    kek: &KdfKey,
    vault_id: &VaultId,
    epoch: Epoch,
    object_id: &ObjectId,
    dek_id: &DekId,
    dek_salt: &[u8; 32],
    wrap: &[u8; 104],
) -> Result<KdfKey, KeyError> {
    WrapKeys::derive(kek, *vault_id, epoch)?.unwrap_dek(object_id, dek_id, dek_salt, wrap)
}

/// Wraps a pack key under `kek` of `epoch` for its pack-table record.
///
/// # Errors
///
/// [`KeysError`] if no protected memory or randomness is had.
pub fn wrap_pack_key(
    kek: &KdfKey,
    vault_id: &VaultId,
    epoch: Epoch,
    pack_id: &PackId,
    pack_key: &KdfKey,
) -> Result<[u8; 104], KeysError> {
    let keys = WrapKeys::derive(kek, *vault_id, epoch)?;
    Ok(keys.wrap_pack_key(pack_id, pack_key)?)
}

/// Opens a pack-key wrap for its pack and epoch.
///
/// # Errors
///
/// `Decrypt` for any other input, `ZeroValue` for a key of zeros, memory errors.
pub fn unwrap_pack_key(
    kek: &KdfKey,
    vault_id: &VaultId,
    epoch: Epoch,
    pack_id: &PackId,
    wrap: &[u8; 104],
) -> Result<KdfKey, KeyError> {
    WrapKeys::derive(kek, *vault_id, epoch)?.unwrap_pack_key(pack_id, wrap)
}

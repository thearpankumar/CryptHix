//! The DEK wrap and the pack-key wrap of section 9.7, under `K_dekwrap_e` and `K_pkwrap_e`.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, KeyError, SealKey};
use crypthix_crypto::label::{AadLabel, SealKeyLabel};
use crypthix_types::id::{DekId, Epoch, ObjectId, PackId, VaultId};

use crate::KeysError;

/// `K = KDF(KEK_e, -, label, vault_id ‖ u32be(e))` for the DEK-wrap or pack-key-wrap label.
fn wrapping_key(
    kek: &KdfKey,
    label: SealKeyLabel,
    vault_id: &VaultId,
    epoch: Epoch,
) -> Result<SealKey, KeyError> {
    let context = KdfContext::new()
        .field(vault_id.as_bytes())
        .u32be(epoch.get());
    Ok(kdf::kdf(kek, None, label, &context)?)
}

fn dek_aad(
    vault_id: &VaultId,
    object_id: &ObjectId,
    dek_id: &DekId,
    dek_salt: &[u8; 32],
    epoch: Epoch,
) -> Aad {
    Aad::new(AadLabel::DekWrap)
        .field(vault_id.as_bytes())
        .field(object_id.as_bytes())
        .field(dek_id.as_bytes())
        .field(dek_salt)
        .u32be(epoch.get())
}

fn pack_aad(vault_id: &VaultId, pack_id: &PackId, epoch: Epoch) -> Aad {
    Aad::new(AadLabel::PackKeyWrap)
        .field(vault_id.as_bytes())
        .field(pack_id.as_bytes())
        .u32be(epoch.get())
}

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
    let key = wrapping_key(kek, SealKeyLabel::DekWrap, vault_id, epoch)?;
    let wrap = cx_aead::seal_key(
        &key,
        &dek_aad(vault_id, object_id, dek_id, dek_salt, epoch),
        dek,
    )?;
    wrap.try_into()
        .map_err(|_| KeysError::Format(crypthix_types::format_error::FormatError::Layout))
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
    let key = wrapping_key(kek, SealKeyLabel::DekWrap, vault_id, epoch)?;
    cx_aead::open_key(
        &key,
        &dek_aad(vault_id, object_id, dek_id, dek_salt, epoch),
        wrap,
    )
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
    let key = wrapping_key(kek, SealKeyLabel::PackKeyWrap, vault_id, epoch)?;
    let wrap = cx_aead::seal_key(&key, &pack_aad(vault_id, pack_id, epoch), pack_key)?;
    wrap.try_into()
        .map_err(|_| KeysError::Format(crypthix_types::format_error::FormatError::Layout))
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
    let key = wrapping_key(kek, SealKeyLabel::PackKeyWrap, vault_id, epoch)?;
    cx_aead::open_key(&key, &pack_aad(vault_id, pack_id, epoch), wrap)
}

//! The device key file `device/device-key.chx` (section 9.6, FS-37) and the config's seal key
//! `K_cfg` (FS-38).
//!
//! The device key file is device-local: it never reaches a [`Backend`](crypthix_types::backend)
//! and has no [`StoreKey`](crypthix_types::store_key::StoreKey), so these functions make and
//! read its bytes and the caller (the local storage item) puts them in `device/`.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::{AadLabel, SealKeyLabel};
use crypthix_crypto::secure_mem::MemError;
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, VaultId};
use crypthix_types::registry::FileType;

use crate::KeysError;
use crate::frame::{document, frame, only_known, unframe};

/// Protector kind 1: the key is wrapped under `K_devwrap` from the root (section 9.6).
pub const PROTECTOR_ROOT: u8 = 1;

/// `K_cfg = KDF(RK, -, kdf/config-seal, vault_id)`, the key that seals the config's
/// `chunker_seed` (FS-38).
///
/// # Errors
///
/// [`MemError`] if no protected memory is free for the key.
pub fn config_seal_key(root_key: &KdfKey, vault_id: &VaultId) -> Result<SealKey, MemError> {
    let context = KdfContext::new().field(vault_id.as_bytes());
    kdf::kdf(root_key, None, SealKeyLabel::ConfigSeal, &context)
}

/// `K_devwrap = KDF(RK, -, kdf/device-key-wrap, vault_id ‖ device_id)` (FS-38).
fn wrapping_key(
    root_key: &KdfKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
) -> Result<SealKey, MemError> {
    let context = KdfContext::new()
        .field(vault_id.as_bytes())
        .field(device_id.as_bytes());
    kdf::kdf(root_key, None, SealKeyLabel::DeviceKeyWrap, &context)
}

fn aad(vault_id: &VaultId, device_id: &DeviceId, kind: u8) -> Aad {
    Aad::new(AadLabel::DeviceKey)
        .field(vault_id.as_bytes())
        .field(device_id.as_bytes())
        .u8(kind)
}

/// The file `{-1 device_id, -2 sig_pk, -3 [{-1 1, -2 wrap[104]}]}` holding the Ed25519 seed of
/// `device` under `K_devwrap` (protector 1).
///
/// # Errors
///
/// [`KeysError`] if no protected memory or randomness is had.
pub fn seal_device_key_file(
    root_key: &KdfKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
    device: &SigningKey,
) -> Result<Vec<u8>, KeysError> {
    let key = wrapping_key(root_key, vault_id, device_id)?;
    let wrap = cx_aead::seal_key(&key, &aad(vault_id, device_id, PROTECTOR_ROOT), device)?;
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(device_id.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.bytes(device.verifying_key().as_bytes());
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.array(|protectors| {
                protectors.map(|protector| {
                    protector.entry(-1, |e| {
                        e.uint(u64::from(PROTECTOR_ROOT));
                        Ok(())
                    })?;
                    protector.entry(-2, |e| {
                        e.bytes(&wrap);
                        Ok(())
                    })
                })
            })
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    Ok(frame(FileType::DeviceKey, &body)?)
}

/// Opens a device key file under the root: the device ID and its signing key.
///
/// # Errors
///
/// The preamble and CBOR errors, `WeakKey` for an `sig_pk` that is not a good key, `MissingKey`
/// if no protector of kind 1 is listed (kinds 2 and 3 are Phase 3), `Decrypt` for a wrap that
/// does not open (another root, vault, device or kind, a changed byte), and `Binding` if the
/// seed does not give `sig_pk`.
pub fn open_device_key_file(
    file: &[u8],
    root_key: &KdfKey,
    vault_id: &VaultId,
) -> Result<(DeviceId, SigningKey), KeysError> {
    let document = document(unframe(file, FileType::DeviceKey)?)?;
    let mut map = document.root().map()?;
    let device_id = DeviceId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
    let sig_pk = VerifyingKey::from_bytes(&map.required(-2)?.bytes_exact()?)?;
    let mut wrap: Option<[u8; 104]> = None;
    for protector in map.required(-3)?.array()? {
        let mut protector = protector?.map()?;
        let kind = protector.required(-1)?.uint()?;
        if kind != u64::from(PROTECTOR_ROOT) {
            // Kinds 2 and 3 (a TPM, `crate::tpm`) have a map of their own: not this opener's.
            continue;
        }
        let bytes: [u8; 104] = protector.required(-2)?.bytes_exact()?;
        // No AAD covers a key beside -1 and -2, so one is refused (the rule of the key files).
        only_known(&protector.finish()?, &[])?;
        if wrap.replace(bytes).is_some() {
            return Err(FormatError::Schema.into());
        }
    }
    // Key 1 (`kem_pk`, Phase 4) is the only key no AAD covers that may ride along.
    only_known(&map.finish()?, &[1])?;
    let wrap = wrap.ok_or(FormatError::MissingKey)?;
    let key = wrapping_key(root_key, vault_id, &device_id)?;
    let device =
        cx_aead::open_key::<SigningKey>(&key, &aad(vault_id, &device_id, PROTECTOR_ROOT), &wrap)?;
    if device.verifying_key() != sig_pk {
        return Err(FormatError::Binding.into());
    }
    Ok((device_id, device))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault() -> VaultId {
        VaultId::try_from_bytes([7; 16]).expect("id")
    }

    fn device_id() -> DeviceId {
        DeviceId::try_from_bytes([8; 16]).expect("id")
    }

    #[test]
    fn a_device_key_round_trips_under_the_root_and_nothing_else() {
        let root = KdfKey::random().expect("key");
        let device = SigningKey::random().expect("key");
        let file = seal_device_key_file(&root, &vault(), &device_id(), &device).expect("seals");
        let (id, opened) = open_device_key_file(&file, &root, &vault()).expect("opens");
        assert_eq!(id, device_id());
        assert_eq!(opened.verifying_key(), device.verifying_key());
        let decrypt = Err(KeysError::Format(FormatError::Decrypt));
        let other = KdfKey::random().expect("key");
        assert_eq!(
            open_device_key_file(&file, &other, &vault()).map(|_| ()),
            decrypt
        );
        let other_vault = VaultId::try_from_bytes([6; 16]).expect("id");
        assert_eq!(
            open_device_key_file(&file, &root, &other_vault).map(|_| ()),
            decrypt
        );
        // The same wrap under another device ID in the clear field.
        let mut moved = file.clone();
        let at = 20
            + file[20..]
                .windows(16)
                .position(|w| w == [8; 16])
                .expect("id");
        moved[at] = 9;
        assert_eq!(
            open_device_key_file(&moved, &root, &vault()).map(|_| ()),
            decrypt
        );
    }

    #[test]
    fn a_swapped_public_key_a_missing_protector_and_extra_keys_are_refused() {
        let root = KdfKey::random().expect("key");
        let device = SigningKey::random().expect("key");
        let file = seal_device_key_file(&root, &vault(), &device_id(), &device).expect("seals");
        let other = SigningKey::random().expect("key").verifying_key();
        let mut swapped = file.clone();
        let at = 20
            + file[20..]
                .windows(32)
                .position(|w| w == device.verifying_key().as_bytes())
                .expect("pk");
        swapped[at..at + 32].copy_from_slice(other.as_bytes());
        assert_eq!(
            open_device_key_file(&swapped, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::Binding)),
            "the seed does not give the stated key"
        );
        let mut other_kind = file.clone();
        let kind_at = file.len() - 104 - 4;
        assert_eq!(other_kind[kind_at], 1, "the protector kind");
        other_kind[kind_at] = 2;
        assert_eq!(
            open_device_key_file(&other_kind, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::MissingKey))
        );
        let extra = crate::frame::with_extra_entry(&file, FileType::DeviceKey, 5);
        assert_eq!(
            open_device_key_file(&extra, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::Schema))
        );
        let in_protector = crate::frame::with_protector_entry(&file, 7);
        assert_eq!(
            open_device_key_file(&in_protector, &root, &vault()).map(|_| ()),
            Err(KeysError::Format(FormatError::Schema)),
            "a key in a protector's map that no AAD covers"
        );
        let kem = crate::frame::with_extra_entry(&file, FileType::DeviceKey, 1);
        assert!(
            open_device_key_file(&kem, &root, &vault()).is_ok(),
            "kem_pk, reserved P4"
        );
    }

    #[test]
    fn the_config_key_is_bound_to_the_root_and_the_vault() {
        let root = KdfKey::random().expect("key");
        let one = config_seal_key(&root, &vault()).expect("key");
        let again = config_seal_key(&root, &vault()).expect("key");
        let other =
            config_seal_key(&root, &VaultId::try_from_bytes([6; 16]).expect("id")).expect("key");
        assert_eq!(one.to_bytes(), again.to_bytes(), "derived, so stable");
        assert_ne!(one.to_bytes(), other.to_bytes());
    }
}

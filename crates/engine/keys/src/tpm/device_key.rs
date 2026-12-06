//! The device key file with a TPM protector (format spec 9.6, protector kinds 2 and 3, M-14,
//! M-19): the Ed25519 seed sealed under `K`, which the TPM holds under the signed PCR policy
//! (kind 2) and a PIN with the dictionary-attack lockout (kind 3).
//!
//! The protector is `{-1: kind, -2: wrap[104], -3: tpm}`; the wrap's AAD is the device key's AAD
//! with `H(hash/aad-part, tpm map)` after the kind, so the map is covered as a slot's is.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::AadLabel;
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, VaultId};
use crypthix_types::registry::FileType;

use crate::KeysError;
use crate::frame::{document, frame, only_known, unframe};
use crate::tpm::object::{enrol_object, resign_object, unseal_object};
use crate::tpm::{PcrSelection, Pin, TpmBlob, TpmDevice, TpmError};

/// Protector kind 2: TPM 2.0 sealed, salted session (format spec 9.6).
pub const PROTECTOR_TPM: u8 = 2;
/// Protector kind 3: TPM 2.0 sealed with a PIN and dictionary-attack lockout (M-19).
pub const PROTECTOR_TPM_PIN: u8 = 3;

fn aad(vault_id: &VaultId, device_id: &DeviceId, kind: u8, tpm_map: &[u8]) -> Aad {
    Aad::new(AadLabel::DeviceKey)
        .field(vault_id.as_bytes())
        .field(device_id.as_bytes())
        .u8(kind)
        .hashed_part(tpm_map)
}

fn write_file(
    vault_id: &VaultId,
    device_id: &DeviceId,
    device: &SigningKey,
    key: &SealKey,
    blob: &TpmBlob,
) -> Result<Vec<u8>, TpmError> {
    let kind = if blob.pin {
        PROTECTOR_TPM_PIN
    } else {
        PROTECTOR_TPM
    };
    let mut map = Encoder::new();
    blob.write(&mut map)?;
    let tpm_map = map.finish(&Limits::FORMAT_0)?;
    let wrap = cx_aead::seal_key(key, &aad(vault_id, device_id, kind, &tpm_map), device)
        .map_err(KeysError::from)?;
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
                        e.uint(u64::from(kind));
                        Ok(())
                    })?;
                    protector.entry(-2, |e| {
                        e.bytes(&wrap);
                        Ok(())
                    })?;
                    protector.entry(-3, |e| blob.write(e))
                })
            })
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    Ok(frame(FileType::DeviceKey, &body)?)
}

/// The file with one TPM protector: kind 3 if `pin` is given, else kind 2. The policy reference
/// is the device ID, so a signature for one device is no good for another.
///
/// # Errors
///
/// [`TpmError`].
pub fn seal_device_key_file_tpm(
    tpm: &mut impl TpmDevice,
    root_key: &KdfKey,
    vault_id: &VaultId,
    device_id: &DeviceId,
    device: &SigningKey,
    pcrs: &PcrSelection,
    pin: Option<&Pin>,
) -> Result<Vec<u8>, TpmError> {
    let (key, blob) = enrol_object(tpm, root_key, vault_id, device_id.as_bytes(), pcrs, pin)?;
    let file = write_file(vault_id, device_id, device, &key, &blob)?;
    // A protector that does not open on the boot it was made in is no protector (T-51).
    let (_, opened) = open_device_key_file_tpm(tpm, &file, vault_id, pin)?;
    if opened.verifying_key() != device.verifying_key() {
        return Err(FormatError::Binding.into());
    }
    Ok(file)
}

/// Opens a device key file through its TPM protector.
///
/// # Errors
///
/// [`TpmError`]; `MissingKey` if the file has no TPM protector, `Schema` for two.
pub fn open_device_key_file_tpm(
    tpm: &mut impl TpmDevice,
    file: &[u8],
    vault_id: &VaultId,
    pin: Option<&Pin>,
) -> Result<(DeviceId, SigningKey), TpmError> {
    let opened = open_inner(tpm, file, vault_id, pin)?;
    Ok((opened.device_id, opened.device))
}

struct Opened {
    device_id: DeviceId,
    device: SigningKey,
    key: SealKey,
    blob: TpmBlob,
}

/// The clear fields of a device key file with a TPM protector, checked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TpmProtectorInfo {
    /// `device_id`.
    pub device_id: DeviceId,
    /// The device's public key, which the opened seed must give.
    pub public_key: VerifyingKey,
    /// 2 (TPM) or 3 (TPM and PIN).
    pub kind: u8,
    /// The `tpm` map.
    pub blob: TpmBlob,
    wrap: [u8; 104],
    tpm_map: Vec<u8>,
}

/// Reads the clear fields of a device key file and its one TPM protector.
///
/// # Errors
///
/// In the order of FS-93: the preamble and CBOR errors, `Schema`, `MissingKey` for a file with no
/// TPM protector, `Schema` for two, `Binding` for a kind that disagrees with the map's PIN flag or a `policyRef` that is not the
/// `device_id`.
pub fn parse_tpm_protector(file: &[u8]) -> Result<TpmProtectorInfo, KeysError> {
    let document = document(unframe(file, FileType::DeviceKey)?)?;
    let mut map = document.root().map()?;
    let device_id = DeviceId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
    let public_key = VerifyingKey::from_bytes(&map.required(-2)?.bytes_exact()?)?;
    let mut found: Option<(u8, [u8; 104], TpmBlob, Vec<u8>)> = None;
    for protector in map.required(-3)?.array()? {
        let mut protector = protector?.map()?;
        let kind = protector.required(-1)?.uint()?;
        if kind != u64::from(PROTECTOR_TPM) && kind != u64::from(PROTECTOR_TPM_PIN) {
            continue;
        }
        let wrap: [u8; 104] = protector.required(-2)?.bytes_exact()?;
        let item = protector.required(-3)?;
        let blob = TpmBlob::read(&item)?;
        // No AAD covers a key beside these three, so one is refused (the rule of the key files).
        only_known(&protector.finish()?, &[])?;
        let kind = u8::try_from(kind).map_err(|_| FormatError::Schema)?;
        if found
            .replace((kind, wrap, blob, item.raw().as_bytes().to_vec()))
            .is_some()
        {
            return Err(FormatError::Schema.into());
        }
    }
    // Key 1 (`kem_pk`, Phase 4) is the only key no AAD covers that may ride along.
    only_known(&map.finish()?, &[1])?;
    let (kind, wrap, blob, tpm_map) = found.ok_or(FormatError::MissingKey)?;
    // The kind says whether a PIN is part of the policy: it cannot differ from the map's.
    if (kind == PROTECTOR_TPM_PIN) != blob.pin {
        return Err(FormatError::Binding.into());
    }
    // The policy reference is the device ID (9.6): a signature for one device is no good for
    // another.
    if blob.policy_ref != *device_id.as_bytes() {
        return Err(FormatError::Binding.into());
    }
    Ok(TpmProtectorInfo {
        device_id,
        public_key,
        kind,
        blob,
        wrap,
        tpm_map,
    })
}

fn open_inner(
    tpm: &mut impl TpmDevice,
    file: &[u8],
    vault_id: &VaultId,
    pin: Option<&Pin>,
) -> Result<Opened, TpmError> {
    let TpmProtectorInfo {
        device_id,
        public_key,
        kind,
        blob,
        wrap,
        tpm_map,
    } = parse_tpm_protector(file)?;
    let key = unseal_object(tpm, &blob, pin)?;
    let device =
        cx_aead::open_key::<SigningKey>(&key, &aad(vault_id, &device_id, kind, &tpm_map), &wrap)
            .map_err(KeysError::from)?;
    if device.verifying_key() != public_key {
        return Err(FormatError::Binding.into());
    }
    Ok(Opened {
        device_id,
        device,
        key,
        blob,
    })
}

/// Signs the policies for the boot states in `next` and writes the file again with them and the
/// current boot state (T-29): the same as [`reseal_tpm_slot`](crate::tpm::reseal_tpm_slot).
///
/// # Errors
///
/// As [`open_device_key_file_tpm`], `Binding` for another root key than the one the signer was
/// derived from, and `Limit` when the current boot state and the new states in `next` are more
/// than [`MAX_SIGNED_POLICIES`](crate::tpm::MAX_SIGNED_POLICIES). The file is opened once on this
/// boot before it is returned.
pub fn reseal_device_key_file_tpm(
    tpm: &mut impl TpmDevice,
    file: &[u8],
    vault_id: &VaultId,
    root_key: &KdfKey,
    pin: Option<&Pin>,
    next: &[Vec<[u8; 32]>],
) -> Result<Vec<u8>, TpmError> {
    let mut opened = open_inner(tpm, file, vault_id, pin)?;
    resign_object(tpm, &mut opened.blob, root_key, vault_id, next)?;
    let file = write_file(
        vault_id,
        &opened.device_id,
        &opened.device,
        &opened.key,
        &opened.blob,
    )?;
    // As at enrolment, a file that does not open on this boot is never returned (T-51).
    open_inner(tpm, &file, vault_id, pin)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KeysError;
    use crate::device_key_file::open_device_key_file;
    use crate::tpm::fake::{FakeTpm, MAX_TRIES};
    use crypthix_types::format_error::FormatError;

    fn ids() -> (VaultId, DeviceId) {
        (
            VaultId::try_from_bytes([7; 16]).expect("id"),
            DeviceId::try_from_bytes([8; 16]).expect("id"),
        )
    }

    fn pcrs() -> PcrSelection {
        PcrSelection::new(&[4, 7]).expect("pcrs")
    }

    #[test]
    fn a_kind_2_protector_holds_the_device_key_under_the_tpm_and_the_root_opener_ignores_it() {
        let (vault, device_id) = ids();
        let root = KdfKey::random().expect("key");
        let device = SigningKey::random().expect("key");
        let mut tpm = FakeTpm::new();
        let file =
            seal_device_key_file_tpm(&mut tpm, &root, &vault, &device_id, &device, &pcrs(), None)
                .expect("seals");
        let (id, opened) = open_device_key_file_tpm(&mut tpm, &file, &vault, None).expect("opens");
        assert_eq!(id, device_id);
        assert_eq!(opened.verifying_key(), device.verifying_key());
        assert_eq!(
            open_device_key_file(&file, &root, &vault).map(|_| ()),
            Err(KeysError::Format(FormatError::MissingKey)),
            "no protector of kind 1: missing, not an unknown critical key"
        );
    }

    #[test]
    fn a_kind_3_protector_needs_the_pin_and_the_tpm_locks_out_guessing() {
        let (vault, device_id) = ids();
        let root = KdfKey::random().expect("key");
        let device = SigningKey::random().expect("key");
        let mut tpm = FakeTpm::new();
        let right = Pin::new("271828".to_owned(), &vault).expect("pin");
        let wrong = Pin::new("314159".to_owned(), &vault).expect("pin");
        let file = seal_device_key_file_tpm(
            &mut tpm,
            &root,
            &vault,
            &device_id,
            &device,
            &pcrs(),
            Some(&right),
        )
        .expect("seals");
        assert!(open_device_key_file_tpm(&mut tpm, &file, &vault, Some(&right)).is_ok());
        assert_eq!(
            open_device_key_file_tpm(&mut tpm, &file, &vault, None).map(|_| ()),
            Err(TpmError::PinMismatch)
        );
        for _ in 0..MAX_TRIES {
            assert_eq!(
                open_device_key_file_tpm(&mut tpm, &file, &vault, Some(&wrong)).map(|_| ()),
                Err(TpmError::PinWrong)
            );
        }
        assert_eq!(
            open_device_key_file_tpm(&mut tpm, &file, &vault, Some(&right)).map(|_| ()),
            Err(TpmError::LockedOut)
        );
    }

    #[test]
    fn another_boot_state_a_cleared_tpm_and_another_vault_do_not_open_it() {
        let (vault, device_id) = ids();
        let root = KdfKey::random().expect("key");
        let device = SigningKey::random().expect("key");
        let mut tpm = FakeTpm::new();
        let file =
            seal_device_key_file_tpm(&mut tpm, &root, &vault, &device_id, &device, &pcrs(), None)
                .expect("seals");
        let mut cleared = tpm.cleared();
        assert!(matches!(
            open_device_key_file_tpm(&mut cleared, &file, &vault, None).map(|_| ()),
            Err(TpmError::Device(_))
        ));
        tpm.extend(7);
        assert_eq!(
            open_device_key_file_tpm(&mut tpm, &file, &vault, None).map(|_| ()),
            Err(TpmError::NoSignedPolicy)
        );
        let mut again = FakeTpm::new();
        let other = VaultId::try_from_bytes([6; 16]).expect("id");
        let file = seal_device_key_file_tpm(
            &mut again,
            &root,
            &vault,
            &device_id,
            &device,
            &pcrs(),
            None,
        )
        .expect("seals");
        assert_eq!(
            open_device_key_file_tpm(&mut again, &file, &other, None).map(|_| ()),
            Err(TpmError::Keys(KeysError::Format(FormatError::Decrypt)))
        );
    }

    #[test]
    fn a_reseal_signs_the_next_boot_state_and_keeps_the_key() {
        let (vault, device_id) = ids();
        let root = KdfKey::random().expect("key");
        let device = SigningKey::random().expect("key");
        let mut tpm = FakeTpm::new();
        let file =
            seal_device_key_file_tpm(&mut tpm, &root, &vault, &device_id, &device, &pcrs(), None)
                .expect("seals");
        let mut after = FakeTpm::new();
        after.extend(4);
        let next = vec![vec![after.pcrs[&4], after.pcrs[&7]]];
        let again = reseal_device_key_file_tpm(&mut tpm, &file, &vault, &root, None, &next)
            .expect("reseals");
        assert_ne!(again, file);
        tpm.extend(4);
        let (_, opened) =
            open_device_key_file_tpm(&mut tpm, &again, &vault, None).expect("new boot");
        assert_eq!(opened.verifying_key(), device.verifying_key());
        let other_root = KdfKey::random().expect("key");
        assert_eq!(
            reseal_device_key_file_tpm(&mut tpm, &again, &vault, &other_root, None, &next)
                .map(|_| ()),
            Err(TpmError::Keys(KeysError::Format(FormatError::Binding))),
            "only the vault's root key signs for the device"
        );
    }

    #[test]
    fn a_reseal_keeps_up_to_eight_states_and_refuses_more() {
        let (vault, device_id) = ids();
        let root = KdfKey::random().expect("key");
        let device = SigningKey::random().expect("key");
        let mut tpm = FakeTpm::new();
        let file =
            seal_device_key_file_tpm(&mut tpm, &root, &vault, &device_id, &device, &pcrs(), None)
                .expect("seals");
        let states =
            |n: u8| -> Vec<Vec<[u8; 32]>> { (1..=n).map(|i| vec![[i; 32], [i; 32]]).collect() };
        let seven = reseal_device_key_file_tpm(&mut tpm, &file, &vault, &root, None, &states(7))
            .expect("8 states, the most");
        assert_eq!(
            parse_tpm_protector(&seven)
                .expect("parses")
                .blob
                .signed
                .len(),
            8
        );
        assert_eq!(
            reseal_device_key_file_tpm(&mut tpm, &file, &vault, &root, None, &states(8))
                .map(|_| ()),
            Err(TpmError::Keys(KeysError::Format(FormatError::Limit)))
        );
        let six = reseal_device_key_file_tpm(&mut tpm, &file, &vault, &root, None, &states(6))
            .expect("7 states");
        assert_eq!(
            parse_tpm_protector(&six).expect("parses").blob.signed.len(),
            7
        );
    }

    #[test]
    fn a_protector_with_another_reference_or_an_extra_key_is_refused() {
        let (vault, device_id) = ids();
        let root = KdfKey::random().expect("key");
        let device = SigningKey::random().expect("key");
        let mut tpm = FakeTpm::new();
        let file =
            seal_device_key_file_tpm(&mut tpm, &root, &vault, &device_id, &device, &pcrs(), None)
                .expect("seals");
        let info = parse_tpm_protector(&file).expect("parses");
        assert_eq!(info.blob.policy_ref, *device_id.as_bytes());
        // A reference that is another ID (every other check passes).
        let mut moved = info.blob.clone();
        moved.policy_ref = [0x55; 16];
        let key = SealKey::random().expect("key");
        let forged = write_file(&vault, &device_id, &device, &key, &moved).expect("writes");
        assert_eq!(
            parse_tpm_protector(&forged).map(|_| ()),
            Err(KeysError::Format(FormatError::Binding))
        );
        // A key beside -1, -2 and -3 that no AAD covers.
        let extra = with_protector_entry(&file, 7);
        assert_eq!(
            parse_tpm_protector(&extra).map(|_| ()),
            Err(KeysError::Format(FormatError::Schema))
        );
    }

    /// `file` with `key: h'aa'` added to its first protector's map.
    fn with_protector_entry(file: &[u8], key: i32) -> Vec<u8> {
        use crypthix_types::cbor::Document;
        let body = crate::frame::unframe(file, FileType::DeviceKey).expect("a key file");
        let document = Document::parse(body, &Limits::FORMAT_0).expect("document");
        let map = document.root().map().expect("map");
        let mut encoder = Encoder::new();
        encoder
            .map(|out| {
                for (existing, value) in map.iter() {
                    if existing == -3 {
                        out.entry(-3, |e| {
                            e.array(|list| {
                                for protector in value.array().expect("array") {
                                    let protector = protector.expect("item").map().expect("map");
                                    list.map(|inner| {
                                        for (k, v) in protector.iter() {
                                            inner.raw_entry(k, v.raw());
                                        }
                                        inner.entry(key, |e| {
                                            e.bytes(&[0xaa]);
                                            Ok(())
                                        })
                                    })?;
                                }
                                Ok(())
                            })
                        })?;
                    } else {
                        out.raw_entry(existing, value.raw());
                    }
                }
                Ok(())
            })
            .expect("encodes");
        let body = encoder.finish(&Limits::FORMAT_0).expect("body");
        frame(FileType::DeviceKey, &body).expect("frames")
    }
}

//! The device certificate `store/devices/<device_id>.chx` (section 13.2, FS-75, FS-76).

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::{HashLabel, SigLabel};
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::cbor::{Document, Encoder, Limits, MapWriter};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{CertSeq, DeviceId, VaultId};
use crypthix_types::registry::{FileType, NestedType};

use crate::error::{ReadError, WriteError};
use crate::root::VerifiedCertificate;
use crate::trust::envelope::{self, Envelope};

/// What a new device certificate says.
#[derive(Clone, Copy, Debug)]
pub struct CertificateParams {
    /// The vault.
    pub vault_id: VaultId,
    /// The device.
    pub device_id: DeviceId,
    /// What the device may do (the bit registry of 13.2).
    pub capabilities: u64,
    /// Start of validity, Unix seconds.
    pub valid_from: u64,
    /// End of validity; 0 is no expiry in Phase 1.
    pub valid_until: u64,
    /// `cert_seq`: 1 for the first, +1 on each reissue for this device.
    pub cert_seq: CertSeq,
}

/// Adds the fields -1 to -7 to `map`: the body of the proof of possession, and the part of the
/// certificate it covers (FS-75).
pub(super) fn write_fields(
    map: &mut MapWriter,
    params: &CertificateParams,
    sig_pk: &VerifyingKey,
) -> Result<(), FormatError> {
    let uint = |value: u64| {
        move |e: &mut Encoder| {
            e.uint(value);
            Ok(())
        }
    };
    let bytes = |value: Vec<u8>| {
        move |e: &mut Encoder| {
            e.bytes(&value);
            Ok(())
        }
    };
    map.entry(-1, bytes(params.vault_id.as_bytes().to_vec()))?;
    map.entry(-2, bytes(params.device_id.as_bytes().to_vec()))?;
    map.entry(-3, bytes(sig_pk.as_bytes().to_vec()))?;
    map.entry(-4, uint(params.capabilities))?;
    map.entry(-5, uint(params.valid_from))?;
    map.entry(-6, uint(params.valid_until))?;
    map.entry(-7, uint(params.cert_seq.get()))
}

pub(super) fn pop_body(
    params: &CertificateParams,
    sig_pk: &VerifyingKey,
) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| write_fields(map, params, sig_pk))?;
    encoder.finish(&Limits::FORMAT_0)
}

/// Writes the certificate of `device`'s public key, signed by `master`, with the device's proof
/// of possession (`sig/device-pop`, nested type 0x22) over exactly the fields -1 to -7, and reads
/// it back through [`VerifiedCertificate::open`].
///
/// # Errors
///
/// [`WriteError`]: memory, and `Format` for whatever a reader would refuse of the result (a
/// `device_id` of zeros, say).
pub fn seal_certificate(
    master: &SigningKey,
    device: &SigningKey,
    params: &CertificateParams,
) -> Result<Vec<u8>, WriteError> {
    let sig_pk = device.verifying_key();
    let pop = pop_body(params, &sig_pk)?;
    let pop_signature = device.sign(
        SigLabel::DevicePop,
        &envelope::nested(NestedType::DeviceProofOfPossession),
        &pop,
    )?;
    let pop_signer = sig_pk.key_id();
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        write_fields(map, params, &sig_pk)?;
        map.entry(-8, |e| envelope::put(e, &pop_signer, &pop, &pop_signature))
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    let file = envelope::file(
        FileType::DeviceCertificate,
        master,
        SigLabel::DeviceCert,
        &body,
    )?;
    VerifiedCertificate::open(&file, &master.verifying_key(), &params.vault_id)?;
    Ok(file)
}

impl VerifiedCertificate {
    /// Reads and checks a device certificate (FS-75, FS-76).
    ///
    /// In order: the preamble and envelope; the master key's signature over the raw body
    /// (`CertChain` for another signer, `Signature`); the body, whose `vault_id` must be this
    /// vault's (`CertChain`); `sig_pk`, which must be a good key (`WeakKey`, FS-14); then the
    /// proof of possession: its signer must be `sig_pk`, its body exactly the canonical map of
    /// the fields -1 to -7 (`Binding`) and its signature valid (`Signature`). Whether the
    /// certificate holds the capability for an action, is the newest of its device and is the
    /// one the device set names is checked where it is used (FS-76, FS-77).
    ///
    /// # Errors
    ///
    /// As above, plus `Schema`, `ZeroValue` and `NonCanonical` for the CBOR, and
    /// [`ReadError::Memory`] if no buffer for a signature input is free.
    pub fn open(
        file: &[u8],
        master_pk: &VerifyingKey,
        vault_id: &VaultId,
    ) -> Result<Self, ReadError> {
        let (preamble, document) = envelope::open_file(file, FileType::DeviceCertificate)?;
        let outer = Envelope::read(document.root())?;
        outer.verify(master_pk, SigLabel::DeviceCert, &preamble.context())?;
        let body = Document::parse(outer.body, &Limits::FORMAT_0)?;
        let mut map = body.root().map()?;
        let cert_vault = VaultId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let device_id = DeviceId::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
        if cert_vault != *vault_id {
            return Err(FormatError::CertChain.into());
        }
        let sig_pk = VerifyingKey::from_bytes(&map.required(-3)?.bytes_exact()?)?;
        let capabilities = map.required(-4)?.uint()?;
        let valid_from = map.required(-5)?.uint()?;
        let valid_until = map.required(-6)?.uint()?;
        let cert_seq = CertSeq::try_new(map.required(-7)?.uint()?)?;
        let pop = Envelope::read(map.required(-8)?)?;
        // Keys 1 and 2 (`kem_pk`, `intermediate`, Phase 4) and other unknown non-critical keys
        // are ignored.
        map.finish()?;
        let params = CertificateParams {
            vault_id: cert_vault,
            device_id,
            capabilities,
            valid_from,
            valid_until,
            cert_seq,
        };
        if pop.body != pop_body(&params, &sig_pk)?.as_slice() {
            return Err(FormatError::Binding.into());
        }
        pop.verify(
            &sig_pk,
            SigLabel::DevicePop,
            &envelope::nested(NestedType::DeviceProofOfPossession),
        )?;
        let cert_hash: Hash32 = hash::hash(HashLabel::File, file);
        Ok(Self::new(
            sig_pk,
            cert_vault,
            device_id,
            cert_hash,
            capabilities,
            cert_seq,
        ))
    }
}

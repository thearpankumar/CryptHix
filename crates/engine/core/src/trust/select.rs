//! Choosing the certificates a root is checked against (FS-76, FS-77).

use crypthix_crypto::sign::VerifyingKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{CertSeq, DeviceId, VaultId};

use crate::error::ReadError;
use crate::root::{VerifiedCertificate, VerifiedDeviceSet};

/// Opens every certificate file in `files` and keeps, for each device the verified `device_set`
/// lists, its certificate: the one with the newest `cert_seq`, which must be the one whose hash
/// the set names (FS-76, FS-77). The result holds at most one certificate for each key, which
/// [`RootInputs`](crate::root::RootInputs) needs.
///
/// A file that does not open is that file's error. Otherwise `CertChain` for two certificates of
/// one device with the same `cert_seq` (neither is newer), for a device of the set with no
/// certificate or whose newest certificate is not the one the set names (a stale certificate is
/// named, or a newer one is not), and for two devices that certify one key. A certificate of a
/// device the set does not list is dropped: that device cannot sign.
///
/// # Errors
///
/// As above, and [`ReadError::Memory`] if no buffer for a signature input is free.
pub fn select_certificates(
    files: &[&[u8]],
    master_pk: &VerifyingKey,
    vault_id: &VaultId,
    device_set: &VerifiedDeviceSet,
) -> Result<Vec<VerifiedCertificate>, ReadError> {
    let mut newest: Vec<VerifiedCertificate> = Vec::new();
    let mut tied: Vec<DeviceId> = Vec::new();
    for file in files {
        let certificate = VerifiedCertificate::open(file, master_pk, vault_id)?;
        let device = *certificate.device_id();
        match newest.iter().position(|held| *held.device_id() == device) {
            None => newest.push(certificate),
            Some(at) => {
                let held: CertSeq = newest[at].cert_seq();
                if certificate.cert_seq() > held {
                    newest[at] = certificate;
                    tied.retain(|id| *id != device);
                } else if certificate.cert_seq() == held && newest[at] != certificate {
                    tied.push(device);
                }
            }
        }
    }
    if !tied.is_empty() {
        return Err(FormatError::CertChain.into());
    }
    let mut chosen = Vec::new();
    for entry in &device_set.facts().devices {
        let certificate = newest
            .iter()
            .find(|held| *held.device_id() == entry.device_id)
            .ok_or(FormatError::CertChain)?;
        if *certificate.cert_hash() != entry.cert_hash {
            return Err(FormatError::CertChain.into());
        }
        if chosen
            .iter()
            .any(|other: &VerifiedCertificate| other.key() == certificate.key())
        {
            return Err(FormatError::CertChain.into());
        }
        chosen.push(*certificate);
    }
    Ok(chosen)
}

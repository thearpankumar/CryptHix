//! The device set `store/devices/set-<device_set_seq>.chx` (section 13.3, FS-77).

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::{HashLabel, SigLabel};
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceSetSeq, RootSeq, VaultId};
use crypthix_types::registry::FileType;

use crate::error::{ReadError, WriteError};
use crate::root::{DeviceSetEntry, DeviceSetFacts, DeviceStatus, VerifiedDeviceSet};
use crate::trust::envelope::{self, Envelope};

/// What a new device set says.
#[derive(Clone, Debug)]
pub struct DeviceSetParams {
    /// The vault.
    pub vault_id: VaultId,
    /// `device_set_seq`: 1 for the first set.
    pub seq: DeviceSetSeq,
    /// The devices, each with the root sequence at which it was revoked if it was.
    pub devices: Vec<(DeviceSetEntry, Option<RootSeq>)>,
}

/// Writes a device set signed by `master`, sorted by `device_id`, and reads it back through
/// [`VerifiedDeviceSet::open`].
///
/// # Errors
///
/// `Schema` for a revocation sequence on an active device or two entries for one device,
/// whatever a reader would refuse of the result, memory errors.
pub fn seal_device_set(
    master: &SigningKey,
    params: &DeviceSetParams,
) -> Result<Vec<u8>, WriteError> {
    let mut devices = params.devices.clone();
    devices.sort_by_key(|(entry, _)| *entry.device_id.as_bytes());
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(params.vault_id.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(params.seq.get());
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.array(|array| {
                for (entry, revoked_at) in &devices {
                    array.map(|item| {
                        item.entry(-1, |e| {
                            e.bytes(entry.device_id.as_bytes());
                            Ok(())
                        })?;
                        item.entry(-2, |e| {
                            e.bytes(entry.cert_hash.as_bytes());
                            Ok(())
                        })?;
                        item.entry(-3, |e| {
                            e.uint(match entry.status {
                                DeviceStatus::Active => 1,
                                _ => 2,
                            });
                            Ok(())
                        })?;
                        if let Some(seq) = revoked_at {
                            item.entry(-4, |e| {
                                e.uint(seq.get());
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    let file = envelope::file(FileType::DeviceSet, master, SigLabel::DeviceSet, &body)?;
    VerifiedDeviceSet::open(&file, &master.verifying_key(), &params.vault_id)?;
    Ok(file)
}

impl VerifiedDeviceSet {
    /// Reads and checks a device set (FS-77): the preamble and envelope, the master key's
    /// signature over the raw body (`CertChain` for another signer, `Signature`), then the body:
    /// `vault_id` must be this vault's (`CertChain`), the devices strictly ascending by
    /// `device_id` (`Schema`, which also refuses two entries for one device), each status 1 or 2
    /// (`Schema`), a revocation sequence only on a revoked device and never 0 (`Schema`,
    /// `ZeroValue`). A revoked device without a sequence is accepted: the format does not
    /// require it.
    ///
    /// # Errors
    ///
    /// As above, plus the errors of the preamble and CBOR and [`ReadError::Memory`] if no buffer
    /// for a signature input is free.
    pub fn open(
        file: &[u8],
        master_pk: &VerifyingKey,
        vault_id: &VaultId,
    ) -> Result<Self, ReadError> {
        let (preamble, document) = envelope::open_file(file, FileType::DeviceSet)?;
        let outer = Envelope::read(document.root())?;
        outer.verify(master_pk, SigLabel::DeviceSet, &preamble.context())?;
        let body = Document::parse(outer.body, &Limits::FORMAT_0)?;
        let mut map = body.root().map()?;
        let set_vault = VaultId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let seq = DeviceSetSeq::try_new(map.required(-2)?.uint()?)?;
        let mut devices: Vec<DeviceSetEntry> = Vec::new();
        for item in map.required(-3)?.array()? {
            let mut entry = item?.map()?;
            let device_id =
                crypthix_types::id::DeviceId::try_from_bytes(entry.required(-1)?.bytes_exact()?)?;
            let cert_hash = Hash32::try_from_bytes(entry.required(-2)?.bytes_exact()?)?;
            let status = match entry.required(-3)?.uint()? {
                1 => DeviceStatus::Active,
                2 => DeviceStatus::Revoked,
                _ => return Err(FormatError::Schema.into()),
            };
            let revoked_at = match (entry.optional(-4)?, status) {
                (None, _) => None,
                (Some(at), DeviceStatus::Revoked) => Some(RootSeq::try_new(at.uint()?)?),
                (Some(_), _) => return Err(FormatError::Schema.into()),
            };
            entry.finish()?;
            if devices
                .last()
                .is_some_and(|last| last.device_id.as_bytes() >= device_id.as_bytes())
            {
                return Err(FormatError::Schema.into());
            }
            devices.push(DeviceSetEntry {
                device_id,
                cert_hash,
                status,
                revoked_at,
            });
        }
        map.finish()?;
        if set_vault != *vault_id {
            return Err(FormatError::CertChain.into());
        }
        Ok(Self::new(DeviceSetFacts {
            vault_id: set_vault,
            seq,
            hash: hash::hash(HashLabel::File, file),
            devices,
        }))
    }
}

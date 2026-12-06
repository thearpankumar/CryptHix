//! The snapshot record: a file of type `0x0C` holding a signed envelope (format spec 5.1, 14.1,
//! FS-13). The signature is checked before the body is decoded.

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::{HashLabel, SigLabel};
use crypthix_crypto::sign::{Signature, SigningKey, VerifyingKey};
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, SnapshotSeq, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{FileType, SnapshotOrigin};

/// The most bytes a record file may have: the body is a few hundred bytes, so a file longer
/// than this is refused before anything is decoded (`Limit`, FS-11).
pub const RECORD_FILE_LIMIT: usize = 4096;

/// A snapshot: the root it names and who made it when.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SnapshotRecord {
    /// The vault.
    pub vault_id: VaultId,
    /// The snapshot's number, from 1, never reused.
    pub seq: SnapshotSeq,
    /// The root the snapshot names: its sequence number.
    pub root_seq: u64,
    /// `H(hash/root-chain, root file)`: the root file the snapshot names must have this hash.
    pub root_hash: Hash32,
    /// Unix seconds, from the signer's clock (retention uses it, AS-8).
    pub created_at: u64,
    /// The device that signed it.
    pub device_id: DeviceId,
    /// Who made it: the timer, a freeze or a restore (a pin, never pruned) or a user (v0.53).
    pub origin: SnapshotOrigin,
}

/// The key that may sign a record, as the access layer found it from the verified certificates
/// (FS-76), with the device its certificate names.
pub struct CertifiedKey {
    /// The public key.
    pub key: VerifyingKey,
    /// The device.
    pub device_id: DeviceId,
}

/// `H(hash/file, record file)`: what the root's snapshot tree stores for a record.
#[must_use]
pub fn record_hash(file: &[u8]) -> Hash32 {
    hash::hash(HashLabel::File, file)
}

/// The record file: the preamble and the signed envelope `[body, signer, sig]`, the signature
/// made under `sig/snapshot` with the preamble's first 16 bytes as context.
///
/// # Errors
///
/// `Limit` for a file over [`RECORD_FILE_LIMIT`] (cannot happen for a valid record) and
/// `Schema` for a signer that is not the record's device.
pub fn seal_record(record: &SnapshotRecord, signer: &SigningKey) -> Result<Vec<u8>, FormatError> {
    let mut body = Encoder::new();
    body.map(|map| {
        map.entry(-1, |e| {
            e.bytes(record.vault_id.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(record.seq.get());
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.uint(record.root_seq);
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.bytes(record.root_hash.as_bytes());
            Ok(())
        })?;
        map.entry(-5, |e| {
            e.uint(record.created_at);
            Ok(())
        })?;
        map.entry(-6, |e| {
            e.bytes(record.device_id.as_bytes());
            Ok(())
        })?;
        map.entry(-7, |e| {
            e.uint(record.origin.code());
            Ok(())
        })
    })?;
    let body = body.finish(&Limits::FORMAT_0)?;
    let envelope = |context: &[u8; 16]| -> Result<Vec<u8>, FormatError> {
        let signature = signer
            .sign(SigLabel::Snapshot, context, &body)
            .map_err(|_| FormatError::Limit)?;
        let mut out = Encoder::new();
        out.array(|e| {
            e.bytes(&body);
            e.bytes(signer.verifying_key().key_id().as_bytes());
            e.bytes(signature.as_bytes());
            Ok(())
        })?;
        out.finish(&Limits::FORMAT_0)
    };
    // The preamble holds the body length and the signature covers the preamble, so the length
    // of the envelope is found first with a throwaway context (a signature has a fixed size).
    let length = envelope(&[0; 16])?.len();
    let preamble = Preamble::new(
        FileType::SnapshotRoot,
        u32::try_from(length).map_err(|_| FormatError::Limit)?,
    )?;
    let mut file = preamble.to_bytes().to_vec();
    file.extend_from_slice(&envelope(&preamble.context())?);
    if file.len() > RECORD_FILE_LIMIT {
        return Err(FormatError::Limit);
    }
    Ok(file)
}

/// What the snapshot tree says of a record file: the number in its name and the entry's fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The number in the file's name.
    pub name: SnapshotSeq,
    /// `H(hash/file, file)` the entry holds.
    pub record_hash: Hash32,
    /// The entry's time.
    pub created_at: u64,
    /// The entry's origin.
    pub origin: SnapshotOrigin,
}

impl SnapshotRecord {
    /// Opens a record file in the order of FS-93: the size (`Limit`), the preamble, the
    /// envelope's three items (`Schema`), the signer asked from `certified` by its key ID
    /// (`CertChain`), the signature on the raw body (`Signature`), and only then the body: its
    /// CBOR and keys (`NonCanonical`, `Schema`, `ZeroValue`, `UnknownCritical`), then that it is
    /// this vault's and the certified device's (`Binding`).
    ///
    /// # Errors
    ///
    /// As above; `NameMismatch` for a file of another type.
    pub fn open(
        file: &[u8],
        vault_id: &VaultId,
        certified: impl FnOnce(&KeyId) -> Result<CertifiedKey, FormatError>,
    ) -> Result<Self, FormatError> {
        if file.len() > RECORD_FILE_LIMIT {
            return Err(FormatError::Limit);
        }
        let (preamble, body) = Preamble::parse(file)?;
        if preamble.file_type() != FileType::SnapshotRoot {
            return Err(FormatError::NameMismatch);
        }
        let document = Document::parse(body, &Limits::FORMAT_0)?;
        let mut parts = document.root().array()?;
        let (Some(inner), Some(signer), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(FormatError::Schema);
        };
        let inner = inner?.bytes()?;
        let signer = KeyId::try_from_bytes(signer?.bytes_exact::<32>()?)?;
        let signature = Signature::from_bytes(signature?.bytes_exact::<64>()?);
        let key = certified(&signer)?;
        key.key
            .verify(SigLabel::Snapshot, &preamble.context(), inner, &signature)
            .map_err(|_| FormatError::Signature)?;
        let record = Self::decode(inner)?;
        if record.vault_id != *vault_id || record.device_id != key.device_id {
            return Err(FormatError::Binding);
        }
        Ok(record)
    }

    /// Opens a record file that a snapshot tree lists under the name `name` with this
    /// `record_hash`, `created_at` and `origin` (format spec 14.1): the file's hash first
    /// (`Binding`, before anything is decoded), then [`Self::open`], then that the number in the
    /// name is the record's (`NameMismatch`, FS-92), then that its time and origin are the
    /// entry's (`Binding`).
    ///
    /// # Errors
    ///
    /// As above.
    pub fn open_listed(
        file: &[u8],
        listed: &Listed,
        vault_id: &VaultId,
        certified: impl FnOnce(&KeyId) -> Result<CertifiedKey, FormatError>,
    ) -> Result<Self, FormatError> {
        if record_hash(file) != listed.record_hash {
            return Err(FormatError::Binding);
        }
        let record = Self::open(file, vault_id, certified)?;
        if record.seq != listed.name {
            return Err(FormatError::NameMismatch);
        }
        if record.created_at != listed.created_at || record.origin != listed.origin {
            return Err(FormatError::Binding);
        }
        Ok(record)
    }

    fn decode(body: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(body, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        let vault_id = VaultId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let seq = SnapshotSeq::try_new(map.required(-2)?.uint()?)?;
        let root_seq = map.required(-3)?.uint()?;
        if root_seq == 0 {
            return Err(FormatError::ZeroValue);
        }
        let root_hash = Hash32::try_from_bytes(map.required(-4)?.bytes_exact()?)?;
        let created_at = map.required(-5)?.uint()?;
        let device_id = DeviceId::try_from_bytes(map.required(-6)?.bytes_exact()?)?;
        let origin = SnapshotOrigin::from_code(map.required(-7)?.uint()?)?;
        map.finish()?;
        Ok(Self {
            vault_id,
            seq,
            root_seq,
            root_hash,
            created_at,
            device_id,
            origin,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(seq: u64) -> SnapshotRecord {
        SnapshotRecord {
            vault_id: VaultId::try_from_bytes([1; 16]).expect("non-zero"),
            seq: SnapshotSeq::try_new(seq).expect("non-zero"),
            root_seq: 9,
            root_hash: Hash32::try_from_bytes([7; 32]).expect("non-zero"),
            created_at: 1_700_000_000,
            device_id: DeviceId::try_from_bytes([2; 16]).expect("non-zero"),
            origin: SnapshotOrigin::Timer,
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_seed(&[5; 32]).expect("key")
    }

    fn certified(signer: &SigningKey) -> impl Fn(&KeyId) -> Result<CertifiedKey, FormatError> {
        let wanted = signer.verifying_key().key_id();
        let key = signer.verifying_key();
        move |id: &KeyId| {
            if id == &wanted {
                Ok(CertifiedKey {
                    key,
                    device_id: DeviceId::try_from_bytes([2; 16]).expect("non-zero"),
                })
            } else {
                Err(FormatError::CertChain)
            }
        }
    }

    fn open(file: &[u8]) -> Result<SnapshotRecord, FormatError> {
        let vault = VaultId::try_from_bytes([1; 16]).expect("non-zero");
        SnapshotRecord::open(file, &vault, certified(&key()))
    }

    #[test]
    fn a_sealed_record_opens_to_what_was_sealed() {
        let mut pinned = record(3);
        pinned.origin = SnapshotOrigin::Pin;
        let mut hand = record(4);
        hand.origin = SnapshotOrigin::Hand;
        for want in [record(1), pinned, hand] {
            let file = seal_record(&want, &key()).expect("seals");
            assert_eq!(open(&file), Ok(want));
        }
    }

    #[test]
    fn the_signature_is_checked_before_the_body_is_decoded() {
        let file = seal_record(&record(1), &key()).expect("seals");
        // The envelope after the 20-byte preamble: array head, a one-byte-length byte string
        // head (0x58, length), the body, the signer's 34 bytes and the signature's 66.
        assert_eq!((file[20], file[21]), (0x83, 0x58));
        let body = 23..23 + usize::from(file[22]);
        let signer = body.end..body.end + 34;
        let signature = signer.end..file.len();
        assert_eq!(signature.len(), 66);
        let flip = |at: usize| {
            let mut bad = file.clone();
            bad[at] ^= 1;
            open(&bad)
        };
        for at in body.clone() {
            // A body that no longer decodes would be `Schema` or `NonCanonical`: the
            // signature fails first, whatever the bit.
            assert_eq!(flip(at), Err(FormatError::Signature), "body byte {at}");
        }
        for at in signature.start + 2..signature.end {
            assert_eq!(flip(at), Err(FormatError::Signature), "signature byte {at}");
        }
        for at in signer.start + 2..signer.end {
            assert_eq!(flip(at), Err(FormatError::CertChain), "signer byte {at}");
        }
    }

    #[test]
    fn a_record_of_another_vault_device_type_or_size_is_refused() {
        let file = seal_record(&record(1), &key()).expect("seals");
        let other = VaultId::try_from_bytes([9; 16]).expect("non-zero");
        assert_eq!(
            SnapshotRecord::open(&file, &other, certified(&key())),
            Err(FormatError::Binding)
        );
        let wrong_device = |_: &KeyId| {
            Ok(CertifiedKey {
                key: key().verifying_key(),
                device_id: DeviceId::try_from_bytes([3; 16]).expect("non-zero"),
            })
        };
        let vault = VaultId::try_from_bytes([1; 16]).expect("non-zero");
        assert_eq!(
            SnapshotRecord::open(&file, &vault, wrong_device),
            Err(FormatError::Binding)
        );
        // Another signer's key is no certified key: the lookup refuses it.
        let stranger = SigningKey::from_seed(&[6; 32]).expect("key");
        let signed = seal_record(&record(1), &stranger).expect("seals");
        assert_eq!(open(&signed), Err(FormatError::CertChain));
        let mut typed = file.clone();
        typed[12] = FileType::LogSegment.code();
        assert_eq!(open(&typed), Err(FormatError::NameMismatch));
        let mut long = file.clone();
        long.resize(RECORD_FILE_LIMIT + 1, 0);
        assert_eq!(open(&long), Err(FormatError::Limit));
        assert_eq!(open(&file[..file.len() - 1]), Err(FormatError::Truncated));
    }

    #[test]
    fn a_signature_made_for_another_label_or_file_is_not_valid_here() {
        // The same body signed under the manifest label, put in a record file.
        let good = seal_record(&record(1), &key()).expect("seals");
        let body = &good[23..23 + usize::from(good[22])];
        let (preamble, _) = Preamble::parse(&good).expect("preamble");
        let wrong = key()
            .sign(SigLabel::Manifest, &preamble.context(), body)
            .expect("signs");
        let mut file = good.clone();
        let at = file.len() - 64;
        file[at..].copy_from_slice(wrong.as_bytes());
        assert_eq!(open(&file), Err(FormatError::Signature));
    }
}

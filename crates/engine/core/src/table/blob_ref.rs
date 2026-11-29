//! A reference to a meta blob (FS-58, `ref` of section 10.5).

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::HashLabel;
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch};

/// `{-1 blob_id, -2 blob_hash, ? -3 epoch}`: the blob, `H(hash/blob, sealed blob)` and the epoch
/// whose key seals it (absent for manifests, which `K_man` seals).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BlobRef {
    /// The blob's random ID.
    pub blob_id: BlobId,
    /// `H(hash/blob, sealed blob)`, checked before the blob is decrypted.
    pub blob_hash: Hash32,
    /// The epoch of the KEK-derived key that seals the blob, if it is a tree node.
    pub epoch: Option<Epoch>,
}

impl BlobRef {
    /// A reference.
    #[must_use]
    pub const fn new(blob_id: BlobId, blob_hash: Hash32, epoch: Option<Epoch>) -> Self {
        Self {
            blob_id,
            blob_hash,
            epoch,
        }
    }

    /// The reference to `sealed`, a blob sealed under epoch `epoch`.
    #[must_use]
    pub fn to_sealed(blob_id: BlobId, sealed: &[u8], epoch: Option<Epoch>) -> Self {
        Self::new(blob_id, hash::hash(HashLabel::Blob, sealed), epoch)
    }

    /// Whether `sealed` is the blob this reference names: `H(hash/blob, sealed)` in constant
    /// time (FS-15).
    #[must_use]
    pub fn matches(&self, sealed: &[u8]) -> bool {
        hash::hash(HashLabel::Blob, sealed) == self.blob_hash
    }

    /// Writes the map.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.bytes(self.blob_id.as_bytes());
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.bytes(self.blob_hash.as_bytes());
                Ok(())
            })?;
            if let Some(epoch) = self.epoch {
                map.entry(-3, |e| {
                    e.uint(u64::from(epoch.get()));
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    /// Reads the map. Unknown non-critical keys are ignored, an unknown critical key is
    /// `UnknownCritical` (FS-20).
    ///
    /// # Errors
    ///
    /// `Schema` for a missing key, wrong type or size, or an epoch over 32 bits; `ZeroValue` for
    /// an all-zero ID or hash or an epoch of 0 (FS-03, FS-04); `UnknownCritical`.
    pub fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let blob_id = BlobId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let blob_hash = Hash32::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
        let epoch = map.optional(-3)?.map(read_epoch).transpose()?;
        map.finish()?;
        Ok(Self {
            blob_id,
            blob_hash,
            epoch,
        })
    }

    /// The reference in a document of its own.
    ///
    /// # Errors
    ///
    /// Any error of [`Document::parse`] or [`BlobRef::read`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::read(Document::parse(bytes, &Limits::FORMAT_0)?.root())
    }
}

/// An `uint .size 4` epoch (FS-04: 0 is `ZeroValue`).
pub(crate) fn read_epoch(item: Decoder<'_>) -> Result<Epoch, FormatError> {
    let value = u32::try_from(item.uint()?).map_err(|_| FormatError::Schema)?;
    Epoch::try_new(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::test_support::{blob_ref, bstr, hash, map, uint, with, without};

    fn entries() -> Vec<(i64, Vec<u8>)> {
        vec![(-1, bstr(&[1; 32])), (-2, bstr(&[1; 32])), (-3, uint(2))]
    }

    fn decode(entries: &[(i64, Vec<u8>)]) -> Result<BlobRef, FormatError> {
        BlobRef::decode(&map(entries))
    }

    #[test]
    fn a_reference_round_trips_with_and_without_an_epoch() {
        for reference in [
            blob_ref(1),
            BlobRef::new(blob_ref(2).blob_id, hash(3), None),
        ] {
            let mut encoder = Encoder::new();
            reference.write(&mut encoder).expect("writes");
            let bytes = encoder.finish(&Limits::FORMAT_0).expect("one item");
            assert_eq!(BlobRef::decode(&bytes), Ok(reference));
        }
        assert_eq!(decode(&entries()), Ok(blob_ref(1)));
        assert_eq!(decode(&without(&entries(), -3)).map(|r| r.epoch), Ok(None));
    }

    #[test]
    fn sizes_ranges_and_zero_values_are_checked() {
        let schema = Err(FormatError::Schema);
        let zero = Err(FormatError::ZeroValue);
        assert_eq!(decode(&without(&entries(), -1)), schema);
        assert_eq!(decode(&without(&entries(), -2)), schema);
        assert_eq!(decode(&with(&entries(), -1, bstr(&[1; 31]))), schema);
        assert_eq!(decode(&with(&entries(), -2, bstr(&[1; 33]))), schema);
        assert_eq!(decode(&with(&entries(), -2, uint(1))), schema);
        assert_eq!(decode(&with(&entries(), -3, bstr(&[2]))), schema);
        assert_eq!(decode(&with(&entries(), -3, uint(1 << 32))), schema);
        assert_eq!(
            decode(&with(&entries(), -3, uint(u64::from(u32::MAX))))
                .map(|r| r.epoch.map(Epoch::get)),
            Ok(Some(u32::MAX))
        );
        assert_eq!(decode(&with(&entries(), -3, uint(0))), zero);
        assert_eq!(decode(&with(&entries(), -1, bstr(&[0; 32]))), zero);
        assert_eq!(decode(&with(&entries(), -2, bstr(&[0; 32]))), zero);
    }

    #[test]
    fn unknown_keys_follow_fs_20() {
        assert_eq!(
            decode(&with(&entries(), -4, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        assert_eq!(decode(&with(&entries(), 1, uint(1))), Ok(blob_ref(1)));
        assert_eq!(decode(&with(&entries(), 4096, bstr(b"x"))), Ok(blob_ref(1)));
        // GREASE keys of both signs are ignored, not critical (FS-22).
        assert_eq!(decode(&with(&entries(), 0x0a0a, uint(1))), Ok(blob_ref(1)));
        assert_eq!(decode(&with(&entries(), -0x0a0a, uint(1))), Ok(blob_ref(1)));
    }

    #[test]
    fn the_hash_is_checked_in_constant_time_over_the_sealed_bytes() {
        let sealed = [5u8; 100];
        let reference = BlobRef::to_sealed(blob_ref(1).blob_id, &sealed, None);
        assert!(reference.matches(&sealed));
        let mut other = sealed;
        other[99] ^= 1;
        assert!(!reference.matches(&other));
        assert!(!reference.matches(&sealed[..99]));
    }

    #[test]
    fn a_non_map_or_non_canonical_item_is_refused() {
        assert_eq!(BlobRef::decode(&[0x80]), Err(FormatError::Schema));
        // {-1: ..} with the key written in two bytes: not the shortest form.
        assert_eq!(
            BlobRef::decode(&[0xa1, 0x38, 0x00, 0x00]),
            Err(FormatError::NonCanonical)
        );
        assert_eq!(BlobRef::decode(&[]), Err(FormatError::Truncated));
    }
}

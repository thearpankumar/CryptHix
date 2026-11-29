//! A reference to a manifest (FS-58, `manifest-ref` of section 10.5).

use crypthix_crypto::hash::Hash32;
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId};

/// `{-1 blob_id, -2 blob_hash, -3 dek_id}`: a manifest blob, its hash and the DEK that seals it.
/// A path-index leaf holds one (FS-73).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ManifestRef {
    /// The manifest blob's ID.
    pub blob_id: BlobId,
    /// `H(hash/blob, sealed manifest)`.
    pub blob_hash: Hash32,
    /// The DEK the manifest is sealed under, found in the key table with the object ID.
    pub dek_id: DekId,
}

impl ManifestRef {
    /// A reference.
    #[must_use]
    pub const fn new(blob_id: BlobId, blob_hash: Hash32, dek_id: DekId) -> Self {
        Self {
            blob_id,
            blob_hash,
            dek_id,
        }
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
            map.entry(-3, |e| {
                e.bytes(self.dek_id.as_bytes());
                Ok(())
            })
        })
    }

    /// Reads the map; unknown non-critical keys are ignored (FS-20).
    ///
    /// # Errors
    ///
    /// `Schema` for a missing key, wrong type or size; `ZeroValue` for an all-zero ID or hash;
    /// `UnknownCritical`.
    pub fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let blob_id = BlobId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let blob_hash = Hash32::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
        let dek_id = DekId::try_from_bytes(map.required(-3)?.bytes_exact()?)?;
        map.finish()?;
        Ok(Self {
            blob_id,
            blob_hash,
            dek_id,
        })
    }

    /// The reference in a document of its own.
    ///
    /// # Errors
    ///
    /// Any error of [`Document::parse`] or [`ManifestRef::read`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::read(Document::parse(bytes, &Limits::FORMAT_0)?.root())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::test_support::{bstr, map, uint, with, without};

    fn entries() -> Vec<(i64, Vec<u8>)> {
        vec![
            (-1, bstr(&[1; 32])),
            (-2, bstr(&[2; 32])),
            (-3, bstr(&[3; 16])),
        ]
    }

    fn decode(entries: &[(i64, Vec<u8>)]) -> Result<ManifestRef, FormatError> {
        ManifestRef::decode(&map(entries))
    }

    fn expected() -> ManifestRef {
        ManifestRef::new(
            BlobId::try_from_bytes([1; 32]).expect("non-zero"),
            Hash32::try_from_bytes([2; 32]).expect("non-zero"),
            DekId::try_from_bytes([3; 16]).expect("non-zero"),
        )
    }

    #[test]
    fn a_manifest_ref_round_trips() {
        assert_eq!(decode(&entries()), Ok(expected()));
        let mut encoder = Encoder::new();
        expected().write(&mut encoder).expect("writes");
        assert_eq!(encoder.finish(&Limits::FORMAT_0), Ok(map(&entries())));
    }

    #[test]
    fn sizes_and_zero_values_are_checked() {
        let schema = Err(FormatError::Schema);
        for key in [-1, -2, -3] {
            assert_eq!(decode(&without(&entries(), key)), schema, "missing {key}");
            assert_eq!(
                decode(&with(&entries(), key, uint(1))),
                schema,
                "type {key}"
            );
            assert_eq!(
                decode(&with(&entries(), key, bstr(&[1; 15]))),
                schema,
                "short {key}"
            );
            assert_eq!(
                decode(&with(&entries(), key, bstr(&[1; 33]))),
                schema,
                "long {key}"
            );
            let zeros = if key == -3 { 16 } else { 32 };
            assert_eq!(
                decode(&with(&entries(), key, bstr(&vec![0; zeros]))),
                Err(FormatError::ZeroValue),
                "zero {key}"
            );
        }
    }

    #[test]
    fn unknown_keys_follow_fs_20() {
        assert_eq!(
            decode(&with(&entries(), -4, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        assert_eq!(decode(&with(&entries(), 7, uint(1))), Ok(expected()));
        assert_eq!(decode(&with(&entries(), 0x1a1a, uint(1))), Ok(expected()));
    }
}

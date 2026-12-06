//! A leaf of the location tree (format spec 10.5).

use std::borrow::Cow;

use crypthix_types::cbor::{Decoder, Encoder};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::PackId;

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::pack::LocKey;
use crate::table::LocatedRef;
use crate::tree::{NodeSource, TreeEntry, TreeReader};

/// `{-1 loc_key, -2 pack_id}`: which pack holds a blob. The tree is sorted by `loc_key`, which is
/// `0x01 ‖ object_id ‖ blob_id` (49 bytes) for a data blob and `kind ‖ blob_id` (33 bytes) for a
/// meta blob of kind 0x02 to 0x06 or 0x08 (a garbage-collection candidate node, v0.25).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LocationEntry {
    /// The blob's location key.
    pub loc_key: LocKey,
    /// The pack that holds it, found in the pack table.
    pub pack_id: PackId,
}

impl LocationEntry {
    /// Writes the map.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn write_map(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.bytes(self.loc_key.as_bytes());
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.bytes(self.pack_id.as_bytes());
                Ok(())
            })
        })
    }

    /// Reads the map; unknown non-critical keys are ignored (FS-20).
    ///
    /// # Errors
    ///
    /// `Schema` for a missing key, a wrong type or size or a `loc_key` of another shape;
    /// `ZeroValue` for an all-zero ID inside it or the pack ID (FS-03); `UnknownCritical`.
    pub fn read_map(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let loc_key = LocKey::from_bytes(map.required(-1)?.bytes()?)?;
        let pack_id = PackId::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
        map.finish()?;
        Ok(Self { loc_key, pack_id })
    }
}

impl TreeEntry for LocationEntry {
    const KIND: MetaKind = MetaKind::Location;

    #[cfg(test)]
    fn alter_kept(entries: &mut [Self]) {
        crate::tree::fault::alter_kept(entries);
    }

    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.loc_key.as_bytes())
    }

    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        self.write_map(encoder)
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        Self::read_map(item)
    }
}

/// Lookups in a location tree, a tree of [`LocationEntry`] sorted by `loc_key` whose nodes are
/// reached by [`LocatedRef`]s.
impl<S: NodeSource<LocatedRef>> TreeReader<'_, LocationEntry, LocatedRef, S> {
    /// The pack that holds the blob `loc_key`.
    ///
    /// # Errors
    ///
    /// `MissingKey` if the tree has no such blob, and the errors of the tree reader.
    pub fn pack_of(&mut self, loc_key: &LocKey) -> Result<PackId, ReadError> {
        let entry = self.get(loc_key.as_bytes())?;
        Ok(entry.ok_or(FormatError::MissingKey)?.pack_id)
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::cbor::{Document, Limits};

    use super::*;
    use crate::table::test_support::{bstr, map, uint, with, without};

    fn meta_key() -> Vec<u8> {
        [&[2u8][..], &[7; 32]].concat()
    }

    fn entries() -> Vec<(i64, Vec<u8>)> {
        vec![(-1, bstr(&meta_key())), (-2, bstr(&[5; 16]))]
    }

    fn decode(entries: &[(i64, Vec<u8>)]) -> Result<LocationEntry, FormatError> {
        let bytes = map(entries);
        LocationEntry::read_map(Document::parse(&bytes, &Limits::FORMAT_0)?.root())
    }

    #[test]
    fn data_and_meta_keys_round_trip() {
        let data = [&[1u8][..], &[3; 16], &[7; 32]].concat();
        for key in [meta_key(), data] {
            let bytes = with(&entries(), -1, bstr(&key));
            let entry = decode(&bytes).expect("valid");
            assert_eq!(entry.loc_key.as_bytes(), key.as_slice());
            let mut encoder = Encoder::new();
            entry.write_map(&mut encoder).expect("writes");
            assert_eq!(encoder.finish(&Limits::FORMAT_0), Ok(map(&bytes)));
        }
    }

    #[test]
    fn the_key_shape_ids_and_zero_values_are_checked() {
        let schema = Err(FormatError::Schema);
        assert_eq!(decode(&without(&entries(), -1)), schema);
        assert_eq!(decode(&without(&entries(), -2)), schema);
        assert_eq!(decode(&with(&entries(), -1, bstr(&[2; 32]))), schema);
        assert!(
            decode(&with(&entries(), -1, bstr(&[8; 33]))).is_ok(),
            "kind 8, a candidate node, is located since v0.25"
        );
        assert!(
            decode(&with(&entries(), -1, bstr(&[7; 33]))).is_ok(),
            "kind 7, a snapshot node, is located since v0.53"
        );
        for kind in [0x09u8, 0x00, 0x01] {
            assert_eq!(
                decode(&with(&entries(), -1, bstr(&[kind; 33]))),
                schema,
                "kind {kind:#x} is not located"
            );
        }
        assert_eq!(decode(&with(&entries(), -1, uint(1))), schema);
        assert_eq!(decode(&with(&entries(), -2, bstr(&[5; 17]))), schema);
        assert_eq!(
            decode(&with(
                &entries(),
                -1,
                bstr(&[&[2u8][..], &[0; 32]].concat())
            )),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(
            decode(&with(&entries(), -2, bstr(&[0; 16]))),
            Err(FormatError::ZeroValue)
        );
    }

    #[test]
    fn unknown_keys_follow_fs_20() {
        assert_eq!(
            decode(&with(&entries(), -3, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        assert!(decode(&with(&entries(), 3, uint(1))).is_ok());
    }
}

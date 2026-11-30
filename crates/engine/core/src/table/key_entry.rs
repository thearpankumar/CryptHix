//! A leaf of the key table (format spec 10.5, 9.7).

use std::borrow::Cow;

use crypthix_types::cbor::{Decoder, Encoder};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DekId, Epoch, ObjectId};

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::table::blob_ref::read_epoch;
use crate::table::{BlobRef, Dek, EpochKeyring};
use crate::tree::{NodeSource, TreeEntry, TreeReader};

/// `{-1 object_id, -2 dek_id, -3 dek_salt, -4 wrap_epoch, -5 wrap}`: one object DEK, wrapped
/// under an epoch's `K_dekwrap_e` with the AAD of section 9.7, which binds the wrap to its
/// object, DEK ID, salt and epoch (FS-50). The table is sorted by `object_id ‖ dek_id`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeyEntry {
    /// The object the DEK belongs to.
    pub object_id: ObjectId,
    /// The DEK's ID.
    pub dek_id: DekId,
    /// The salt of the keys derived from the DEK (FS-38).
    pub dek_salt: [u8; 32],
    /// The epoch whose key wraps the DEK.
    pub wrap_epoch: Epoch,
    /// The 104-byte wrap (section 9.7).
    pub wrap: [u8; 104],
}

impl KeyEntry {
    /// The sort key of the table: `object_id ‖ dek_id`.
    #[must_use]
    pub fn key_of(object_id: &ObjectId, dek_id: &DekId) -> Vec<u8> {
        [&object_id.as_bytes()[..], &dek_id.as_bytes()[..]].concat()
    }

    /// Writes the map.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn write_map(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.bytes(self.object_id.as_bytes());
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.bytes(self.dek_id.as_bytes());
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.bytes(&self.dek_salt);
                Ok(())
            })?;
            map.entry(-4, |e| {
                e.uint(u64::from(self.wrap_epoch.get()));
                Ok(())
            })?;
            map.entry(-5, |e| {
                e.bytes(&self.wrap);
                Ok(())
            })
        })
    }

    /// Reads the map; unknown non-critical keys are ignored (FS-20).
    ///
    /// # Errors
    ///
    /// `Schema` for a missing key, wrong type or size; `ZeroValue` for an all-zero ID or salt
    /// or an epoch of 0 (FS-03, FS-04); `UnknownCritical`.
    pub fn read_map(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let object_id = ObjectId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let dek_id = DekId::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
        let dek_salt: [u8; 32] = map.required(-3)?.bytes_exact()?;
        if dek_salt == [0; 32] {
            return Err(FormatError::ZeroValue);
        }
        let wrap_epoch = read_epoch(map.required(-4)?)?;
        let wrap = map.required(-5)?.bytes_exact()?;
        map.finish()?;
        Ok(Self {
            object_id,
            dek_id,
            dek_salt,
            wrap_epoch,
            wrap,
        })
    }
}

impl TreeEntry for KeyEntry {
    const KIND: MetaKind = MetaKind::KeyTable;

    #[cfg(test)]
    fn alter_kept(entries: &mut [Self]) {
        crate::tree::fault::alter_kept(entries);
    }

    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Owned(Self::key_of(&self.object_id, &self.dek_id))
    }

    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        self.write_map(encoder)
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        Self::read_map(item)
    }
}

/// Lookups in a key table, a tree of [`KeyEntry`] sorted by `object_id ‖ dek_id` whose nodes are
/// reached by [`BlobRef`]s through the location tree and the pack table. Write one with
/// [`write_sealed_tree`](crate::tree::write_sealed_tree) over entries made by
/// [`EpochKeys::wrap_dek`](crate::table::EpochKeys::wrap_dek).
impl<S: NodeSource<BlobRef>> TreeReader<'_, KeyEntry, BlobRef, S> {
    /// The DEK of `object_id` with ID `dek_id`.
    ///
    /// # Errors
    ///
    /// `MissingKey` if the table has no such entry, or its wrap is under an epoch `keys` does
    /// not hold; never a stand-in key (FS-30). `Decrypt` if the wrap does not open for this
    /// object, DEK ID, salt and epoch (FS-50). The errors of the tree reader.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn dek(
        &mut self,
        keys: &EpochKeyring,
        object_id: &ObjectId,
        dek_id: &DekId,
    ) -> Result<Dek, ReadError> {
        let entry = self
            .get(&KeyEntry::key_of(object_id, dek_id))?
            .ok_or(FormatError::MissingKey)?;
        let key = keys.get(entry.wrap_epoch)?.unwrap_dek(&entry)?;
        Ok(Dek {
            key,
            salt: entry.dek_salt,
        })
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::cbor::{Document, Limits};

    use super::*;
    use crate::table::test_support::{bstr, map, uint, with, without};

    fn entries() -> Vec<(i64, Vec<u8>)> {
        vec![
            (-1, bstr(&[1; 16])),
            (-2, bstr(&[2; 16])),
            (-3, bstr(&[3; 32])),
            (-4, uint(2)),
            (-5, bstr(&[4; 104])),
        ]
    }

    fn decode(entries: &[(i64, Vec<u8>)]) -> Result<KeyEntry, FormatError> {
        let bytes = map(entries);
        KeyEntry::read_map(Document::parse(&bytes, &Limits::FORMAT_0)?.root())
    }

    #[test]
    fn an_entry_round_trips_and_sorts_by_object_then_dek() {
        let entry = decode(&entries()).expect("valid");
        assert_eq!(entry.wrap_epoch.get(), 2);
        let mut encoder = Encoder::new();
        entry.write_map(&mut encoder).expect("writes");
        assert_eq!(encoder.finish(&Limits::FORMAT_0), Ok(map(&entries())));
        assert_eq!(
            KeyEntry::key_of(&entry.object_id, &entry.dek_id),
            [vec![1u8; 16], vec![2u8; 16]].concat()
        );
    }

    #[test]
    fn sizes_and_zero_values_are_checked() {
        let schema = Err(FormatError::Schema);
        let zero = Err(FormatError::ZeroValue);
        for key in [-1, -2, -3, -4, -5] {
            assert_eq!(decode(&without(&entries(), key)), schema, "missing {key}");
        }
        assert_eq!(decode(&with(&entries(), -1, bstr(&[1; 15]))), schema);
        assert_eq!(decode(&with(&entries(), -3, bstr(&[3; 31]))), schema);
        assert_eq!(decode(&with(&entries(), -5, bstr(&[4; 103]))), schema);
        assert_eq!(decode(&with(&entries(), -5, bstr(&[4; 105]))), schema);
        assert_eq!(decode(&with(&entries(), -4, uint(1 << 32))), schema);
        assert_eq!(decode(&with(&entries(), -4, uint(0))), zero);
        assert_eq!(decode(&with(&entries(), -1, bstr(&[0; 16]))), zero);
        assert_eq!(decode(&with(&entries(), -2, bstr(&[0; 16]))), zero);
        assert_eq!(decode(&with(&entries(), -3, bstr(&[0; 32]))), zero);
    }

    #[test]
    fn unknown_keys_follow_fs_20() {
        assert_eq!(
            decode(&with(&entries(), -6, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        assert!(decode(&with(&entries(), 5, uint(1))).is_ok());
        assert!(decode(&with(&entries(), 0x4a4a, uint(1))).is_ok());
    }
}

//! A reference that carries its own location (FS-58, `located-ref` of section 10.5).

use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::pack::{MIN_BLOB_LEN, MIN_HEADER_LEN};
use crate::table::{BlobRef, PackRecord};

/// `{-1 ref, -2 pack-record, -3 offset, -4 length}`: a meta blob, the pack record of the pack
/// that holds it, and where. The location tree and the pack table are reached this way, so
/// neither depends on itself (FS-58).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LocatedRef {
    /// The blob.
    pub reference: BlobRef,
    /// The pack record, which must equal the pack table's record for this pack (FS-58).
    pub record: PackRecord,
    /// Where the sealed blob starts in the pack.
    pub offset: u64,
    /// The length of the sealed blob.
    pub length: u64,
}

impl LocatedRef {
    /// A located reference.
    #[must_use]
    pub const fn new(reference: BlobRef, record: PackRecord, offset: u64, length: u64) -> Self {
        Self {
            reference,
            record,
            offset,
            length,
        }
    }

    /// Writes the map.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| self.reference.write(e))?;
            map.entry(-2, |e| self.record.write(e))?;
            map.entry(-3, |e| {
                e.uint(self.offset);
                Ok(())
            })?;
            map.entry(-4, |e| {
                e.uint(self.length);
                Ok(())
            })
        })
    }

    /// Reads the map. The blob must fit the body of a pack of the record's size class: at least
    /// 72 bytes, ending before the smallest header and the trailer.
    ///
    /// # Errors
    ///
    /// The errors of [`BlobRef::read`] and [`PackRecord::read`]; `Schema` for a missing key or
    /// wrong type; `Layout` for a length under 72 bytes, an offset and length that overflow or
    /// leave the pack body; `UnknownCritical`.
    pub fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let reference = BlobRef::read(map.required(-1)?)?;
        let record = PackRecord::read(map.required(-2)?)?;
        let offset = map.required(-3)?.uint()?;
        let length = map.required(-4)?.uint()?;
        map.finish()?;
        // In u64 arithmetic with overflow checks, as FS-60 does for a pack's entries.
        let body_end = (1u64 << record.size_class) - 4 - MIN_HEADER_LEN;
        let end = offset.checked_add(length).ok_or(FormatError::Layout)?;
        if length < MIN_BLOB_LEN || end > body_end {
            return Err(FormatError::Layout);
        }
        Ok(Self {
            reference,
            record,
            offset,
            length,
        })
    }

    /// The reference in a document of its own.
    ///
    /// # Errors
    ///
    /// Any error of [`Document::parse`] or [`LocatedRef::read`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::read(Document::parse(bytes, &Limits::FORMAT_0)?.root())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::test_support::{blob_ref, bstr, located, map, record, uint, with, without};

    fn entries(offset: u64, length: u64) -> Vec<(i64, Vec<u8>)> {
        let item = |encode: &dyn Fn(&mut Encoder) -> Result<(), FormatError>| {
            let mut encoder = Encoder::new();
            encode(&mut encoder).expect("writes");
            encoder.finish(&Limits::FORMAT_0).expect("one item")
        };
        vec![
            (-1, item(&|e| blob_ref(3).write(e))),
            (-2, item(&|e| record(3, 3).write(e))),
            (-3, uint(offset)),
            (-4, uint(length)),
        ]
    }

    fn decode(entries: &[(i64, Vec<u8>)]) -> Result<LocatedRef, FormatError> {
        LocatedRef::decode(&map(entries))
    }

    /// The most a pack of class 18 holds: 2^18 less the trailer and the smallest header.
    const BODY: u64 = (1 << 18) - 4 - 4096;

    #[test]
    fn a_located_ref_round_trips() {
        let original = located(3);
        let mut encoder = Encoder::new();
        original.write(&mut encoder).expect("writes");
        let bytes = encoder.finish(&Limits::FORMAT_0).expect("one item");
        assert_eq!(LocatedRef::decode(&bytes), Ok(original));
        assert_eq!(bytes, map(&entries(0, 200)));
    }

    #[test]
    fn the_blob_must_lie_in_the_pack_body_at_its_exact_edges() {
        let layout = Err(FormatError::Layout);
        assert_eq!(decode(&entries(0, 71)), layout);
        assert!(decode(&entries(0, 72)).is_ok());
        assert!(decode(&entries(0, BODY)).is_ok());
        assert_eq!(decode(&entries(0, BODY + 1)), layout);
        assert!(decode(&entries(BODY - 72, 72)).is_ok());
        assert_eq!(decode(&entries(BODY - 71, 72)), layout);
        assert_eq!(decode(&entries(u64::MAX, 72)), layout);
        assert_eq!(decode(&entries(1, u64::MAX)), layout);
        assert_eq!(decode(&entries(0, 0)), layout);
        assert_eq!(MIN_BLOB_LEN, 72);
        assert_eq!(MIN_HEADER_LEN, 4096);
    }

    #[test]
    fn missing_keys_wrong_types_and_inner_errors_pass_through() {
        let schema = Err(FormatError::Schema);
        for key in [-1, -2, -3, -4] {
            assert_eq!(
                decode(&without(&entries(0, 200), key)),
                schema,
                "missing {key}"
            );
            assert_eq!(
                decode(&with(&entries(0, 200), key, bstr(b"x"))),
                schema,
                "type {key}"
            );
        }
        let bad_ref = map(&[(-1, bstr(&[1; 32]))]);
        assert_eq!(decode(&with(&entries(0, 200), -1, bad_ref)), schema);
        let zero_ref = map(&[(-1, bstr(&[0; 32])), (-2, bstr(&[1; 32]))]);
        assert_eq!(
            decode(&with(&entries(0, 200), -1, zero_ref)),
            Err(FormatError::ZeroValue)
        );
        let mut bad_record = crate::table::test_support::record_entries();
        bad_record.retain(|e| e.0 != -7);
        assert_eq!(
            decode(&with(&entries(0, 200), -2, map(&bad_record))),
            schema
        );
    }

    #[test]
    fn unknown_keys_follow_fs_20() {
        assert_eq!(
            decode(&with(&entries(0, 200), -5, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        assert!(decode(&with(&entries(0, 200), 9, uint(1))).is_ok());
        assert!(decode(&with(&entries(0, 200), 0x3a3a, uint(1))).is_ok());
    }
}

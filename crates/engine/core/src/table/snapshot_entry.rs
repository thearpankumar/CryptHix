//! The leaf entry of the snapshot tree (kind 0x07, format spec 10.5 and 14.1, v0.53).

use std::borrow::Cow;

use crypthix_crypto::hash::Hash32;
use crypthix_types::cbor::{Decoder, Encoder};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::SnapshotSeq;
use crypthix_types::registry::SnapshotOrigin;

use crate::blob::MetaKind;
use crate::tree::TreeEntry;

/// `[snapshot_seq, record_hash, created_at, origin]`: one live snapshot. The tree is sorted by
/// the 8 big-endian bytes of the sequence number, so a number appears once and a reader needs
/// no other order rule.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SnapshotEntry {
    /// The snapshot's number, from 1 and never reused.
    pub seq: SnapshotSeq,
    /// `H(hash/file, snapshot record file)`: the record is read only if it has this hash.
    pub record_hash: Hash32,
    /// Unix seconds the record states; retention decides by it, so the record must say the same
    /// (`Binding`, checked by whoever opens the record).
    pub created_at: u64,
    /// Who made it (0 timer, 1 pin, 2 hand); retention decides by it, so the record must say the
    /// same (`Binding`).
    pub origin: SnapshotOrigin,
}

impl SnapshotEntry {
    /// The sort key of a snapshot number.
    #[must_use]
    pub fn key_of(seq: SnapshotSeq) -> [u8; 8] {
        seq.get().to_be_bytes()
    }
}

impl TreeEntry for SnapshotEntry {
    const KIND: MetaKind = MetaKind::Snapshot;

    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Owned(Self::key_of(self.seq).to_vec())
    }

    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.array(|items| {
            items.uint(self.seq.get());
            items.bytes(self.record_hash.as_bytes());
            items.uint(self.created_at);
            items.uint(self.origin.code());
            Ok(())
        })
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut fields = item.array()?;
        let (Some(seq), Some(hash), Some(time), Some(origin), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(FormatError::Schema);
        };
        let seq = SnapshotSeq::try_new(seq?.uint()?)?;
        let record_hash = Hash32::try_from_bytes(hash?.bytes_exact()?)?;
        let created_at = time?.uint()?;
        let origin = SnapshotOrigin::from_code(origin?.uint()?)?;
        Ok(Self {
            seq,
            record_hash,
            created_at,
            origin,
        })
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::cbor::{Document, Limits};

    use super::*;
    use crate::table::test_support::{array, bstr, uint};

    fn entry() -> SnapshotEntry {
        SnapshotEntry {
            seq: SnapshotSeq::try_new(7).expect("non-zero"),
            record_hash: Hash32::try_from_bytes([9; 32]).expect("non-zero"),
            created_at: 1_700_000_000,
            origin: SnapshotOrigin::Pin,
        }
    }

    fn read(items: &[Vec<u8>]) -> Result<SnapshotEntry, FormatError> {
        SnapshotEntry::read(Document::parse(&array(items), &Limits::FORMAT_0)?.root())
    }

    #[test]
    fn an_entry_is_the_array_of_four_and_reads_back() {
        let wanted = array(&[uint(7), bstr(&[9; 32]), uint(1_700_000_000), uint(1)]);
        let mut encoder = Encoder::new();
        entry().write(&mut encoder).expect("writes");
        assert_eq!(encoder.finish(&Limits::FORMAT_0), Ok(wanted));
        assert_eq!(
            read(&[uint(7), bstr(&[9; 32]), uint(1_700_000_000), uint(1)]),
            Ok(entry())
        );
        assert_eq!(entry().key().as_ref(), &7u64.to_be_bytes()[..]);
    }

    #[test]
    fn every_field_is_checked_in_item_order() {
        let ok = |seq: u64, pin: u64| read(&[uint(seq), bstr(&[9; 32]), uint(5), uint(pin)]);
        assert!(ok(1, 0).is_ok());
        assert!(ok(1, 2).is_ok());
        assert!(ok(u64::MAX, 1).is_ok());
        assert_eq!(ok(0, 0), Err(FormatError::ZeroValue));
        assert_eq!(ok(1, 3), Err(FormatError::Schema));
        let schema = Err(FormatError::Schema);
        assert_eq!(read(&[uint(1), bstr(&[9; 31]), uint(5), uint(0)]), schema);
        assert_eq!(
            read(&[uint(1), bstr(&[0; 32]), uint(5), uint(0)]),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(read(&[uint(1), bstr(&[9; 32]), uint(5)]), schema);
        assert_eq!(
            read(&[uint(1), bstr(&[9; 32]), uint(5), uint(0), uint(0)]),
            schema
        );
        assert_eq!(
            read(&[bstr(&[1]), bstr(&[9; 32]), uint(5), uint(0)]),
            schema
        );
    }
}

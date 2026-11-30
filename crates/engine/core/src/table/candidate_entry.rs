//! A leaf of the garbage-collection candidate tree (format spec 14.1, FS-91, FS-95).

use std::borrow::Cow;

use crypthix_types::cbor::{Decoder, Encoder};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::ShardId;

use crate::blob::MetaKind;
use crate::tree::TreeEntry;

/// `[shard_id, marked_at_seq, marked_at_time]`: a shard that no retained root referenced when it
/// was marked, and the root sequence and Unix time of the marking. The tree is sorted by the
/// bytes of `shard_id`, strictly; its nodes are meta blobs of kind 0x08.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CandidateEntry {
    /// The shard.
    pub shard_id: ShardId,
    /// The `root_seq` of the commit that marked it, from 1.
    pub marked_at_seq: u64,
    /// The time it was marked, in Unix seconds.
    pub marked_at_time: u64,
}

impl TreeEntry for CandidateEntry {
    const KIND: MetaKind = MetaKind::GcCandidate;

    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.shard_id.as_bytes())
    }

    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.array(|items| {
            items.bytes(self.shard_id.as_bytes());
            items.uint(self.marked_at_seq);
            items.uint(self.marked_at_time);
            Ok(())
        })
    }

    /// Reads the three items in order; the first that breaks a rule decides: the shard ID's
    /// size (`Schema`) then that it is not all zero (`ZeroValue`), the sequence's type then that
    /// it is not 0 (`ZeroValue`, FS-04), the time's type. Any other count of items is `Schema`.
    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut fields = item.array()?;
        let (Some(shard_id), Some(seq), Some(time), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(FormatError::Schema);
        };
        let shard_id = ShardId::try_from_bytes(shard_id?.bytes_exact()?)?;
        let marked_at_seq = seq?.uint()?;
        if marked_at_seq == 0 {
            return Err(FormatError::ZeroValue);
        }
        let marked_at_time = time?.uint()?;
        Ok(Self {
            shard_id,
            marked_at_seq,
            marked_at_time,
        })
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::cbor::{Document, Limits};

    use super::*;
    use crate::table::test_support::{array, bstr, uint};

    fn entry() -> CandidateEntry {
        CandidateEntry {
            shard_id: ShardId::try_from_bytes([9; 32]).expect("non-zero"),
            marked_at_seq: 7,
            marked_at_time: 1_700_000_000,
        }
    }

    fn bytes_of(items: &[Vec<u8>]) -> Vec<u8> {
        array(items)
    }

    fn read(bytes: &[u8]) -> Result<CandidateEntry, FormatError> {
        CandidateEntry::read(Document::parse(bytes, &Limits::FORMAT_0)?.root())
    }

    #[test]
    fn an_entry_is_the_array_of_three_and_reads_back() {
        let wanted = bytes_of(&[bstr(&[9; 32]), uint(7), uint(1_700_000_000)]);
        let mut encoder = Encoder::new();
        entry().write(&mut encoder).expect("writes");
        assert_eq!(encoder.finish(&Limits::FORMAT_0), Ok(wanted.clone()));
        assert_eq!(read(&wanted), Ok(entry()));
        assert_eq!(entry().key().as_ref(), &[9u8; 32][..]);
    }

    #[test]
    fn the_ranges_of_every_field_are_checked_in_item_order() {
        let ok = |seq: u64, time: u64| read(&bytes_of(&[bstr(&[9; 32]), uint(seq), uint(time)]));
        // The edges: seq from 1 to 2^64 - 1, time from 0 to 2^64 - 1.
        assert!(ok(1, 0).is_ok());
        assert!(ok(u64::MAX, u64::MAX).is_ok());
        assert_eq!(ok(0, 5), Err(FormatError::ZeroValue));
        let schema = Err(FormatError::Schema);
        let with = |items: &[Vec<u8>]| read(&bytes_of(items));
        assert_eq!(with(&[bstr(&[9; 31]), uint(1), uint(1)]), schema);
        assert_eq!(with(&[bstr(&[9; 33]), uint(1), uint(1)]), schema);
        assert_eq!(
            with(&[bstr(&[0; 32]), uint(1), uint(1)]),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(with(&[uint(1), uint(1), uint(1)]), schema);
        assert_eq!(with(&[bstr(&[9; 32]), bstr(&[1]), uint(1)]), schema);
        assert_eq!(with(&[bstr(&[9; 32]), uint(1), bstr(&[1])]), schema);
        // Two or four items, or a map or a bare byte string, are not an entry.
        assert_eq!(with(&[bstr(&[9; 32]), uint(1)]), schema);
        assert_eq!(with(&[bstr(&[9; 32]), uint(1), uint(1), uint(1)]), schema);
        assert_eq!(read(&bstr(&[9; 32])), schema);
        // The first failing item decides: a zero shard before a bad sequence.
        assert_eq!(
            with(&[bstr(&[0; 32]), bstr(&[1]), uint(1)]),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(with(&[bstr(&[9; 31]), uint(0), uint(1)]), schema);
    }
}

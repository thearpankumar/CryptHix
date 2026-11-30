//! A reference that carries its own location (FS-58, `located-ref` of section 10.5).

use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crypthix_types::id::{Epoch, PackId};

use crate::pack::{MAX_SIZE_CLASS, MIN_BLOB_LEN, MIN_HEADER_LEN};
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
        let fields = Fields::read(item)?;
        let record = fields.record.ok_or(FormatError::Schema)?;
        Self::checked(fields.reference, record, fields.offset, fields.length)
    }

    /// Checks the blob against the body of the pack of `record`, in u64 arithmetic with
    /// overflow checks, as FS-60 does for a pack's entries.
    fn checked(
        reference: BlobRef,
        record: PackRecord,
        offset: u64,
        length: u64,
    ) -> Result<Self, FormatError> {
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

    /// Reads a child reference of a node of the location tree or the pack table: a full
    /// located ref, or the short form `{-1 ref, -3 offset, -4 length}` of a blob in the pack the
    /// holding node was read from, which `parent` (that node's own, resolved reference) names.
    /// The result always carries a record: a short reference is resolved here and never passed
    /// on.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read); a short form with no `parent` is `Schema` (the record is
    /// missing); a short form whose blob does not end at or before its parent's offset
    /// (a child lies before its parent) is `Layout`.
    pub fn read_child(item: Decoder<'_>, parent: Option<&Self>) -> Result<Self, FormatError> {
        let fields = Fields::read(item)?;
        if let Some(record) = fields.record {
            return Self::checked(fields.reference, record, fields.offset, fields.length);
        }
        let parent = parent.ok_or(FormatError::Schema)?;
        // A child lies strictly before its parent in the pack (as a git OFS_DELTA base does):
        // the writer puts children first, and a reference to the parent's own place or to
        // anything after it has no honest meaning.
        let end = fields
            .offset
            .checked_add(fields.length)
            .ok_or(FormatError::Layout)?;
        if end > parent.offset {
            return Err(FormatError::Layout);
        }
        Self::checked(
            fields.reference,
            parent.record.clone(),
            fields.offset,
            fields.length,
        )
    }

    /// Writes this resolved reference as a child of a node that lies in the pack
    /// `parent_pack`: the short form if the blob lies in that pack too, else the full form.
    ///
    /// This is the one rule for a node that moves (compaction, an edit of part 7d2, a re-seal).
    /// A reader gives children back resolved, always with a record; whoever writes the node
    /// again, into a pack of its own choosing, writes each child through this function with that
    /// pack. A child whose old parent shared its pack and whose new parent does not comes out
    /// full, with the record of the pack it stays in, and a child that moves with its parent
    /// stays short. The record of a full form must be the pack table's (FS-58), so a rewrap of
    /// pack keys (FS-90) changes the full forms and never the short ones.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn write_child(
        &self,
        encoder: &mut Encoder,
        parent_pack: &PackId,
    ) -> Result<(), FormatError> {
        if self.record.pack_id == *parent_pack {
            self.write_short(encoder)
        } else {
            self.write(encoder)
        }
    }

    /// Writes the short form of this reference: the blob and where it lies, without the pack
    /// record. It has a meaning only inside a node held by the same pack.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn write_short(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        write_short(&self.reference, self.offset, self.length, encoder)
    }

    /// The bytes the cut rule of FS-95 counts for this reference as a child, whichever form
    /// is written.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn cut_len(&self) -> Result<usize, FormatError> {
        // Placement decides the widths of these five numbers, so the rule counts them at their
        // widest: the cut never depends on where the pack was filled, and the form written
        // (short or full) is never longer.
        let widest = Self {
            reference: self.reference,
            record: PackRecord {
                pack_seq: u64::MAX,
                size_class: MAX_SIZE_CLASS,
                wrap_epoch: Epoch::try_new(u32::MAX)?,
                ..self.record.clone()
            },
            offset: u64::from(u32::MAX),
            length: u64::from(u32::MAX),
        };
        let mut encoder = Encoder::new();
        widest.write(&mut encoder)?;
        Ok(encoder.finish(&Limits::FORMAT_0)?.len())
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

/// The short form `{-1 ref, -3 offset, -4 length}` of a reference to a blob in the pack of the
/// node that holds it.
///
/// # Errors
///
/// [`FormatError::Limit`] if it nests deeper than format 0 allows.
pub(crate) fn write_short(
    reference: &BlobRef,
    offset: u64,
    length: u64,
    encoder: &mut Encoder,
) -> Result<(), FormatError> {
    encoder.map(|map| {
        map.entry(-1, |e| reference.write(e))?;
        map.entry(-3, |e| {
            e.uint(offset);
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.uint(length);
            Ok(())
        })
    })
}

/// The fields of a located ref, in either form, before the layout is checked.
struct Fields {
    reference: BlobRef,
    record: Option<PackRecord>,
    offset: u64,
    length: u64,
}

impl Fields {
    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let reference = BlobRef::read(map.required(-1)?)?;
        let record = map.optional(-2)?.map(PackRecord::read).transpose()?;
        let offset = map.required(-3)?.uint()?;
        let length = map.required(-4)?.uint()?;
        map.finish()?;
        Ok(Self {
            reference,
            record,
            offset,
            length,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::test_support::{
        blob_ref, bstr, epoch, located, map, record, uint, with, without,
    };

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

    fn short_entries(offset: u64, length: u64) -> Vec<(i64, Vec<u8>)> {
        without(&entries(offset, length), -2)
    }

    /// A parent in pack 5 at offset 1,000.
    fn parent() -> LocatedRef {
        LocatedRef::new(blob_ref(9), record(5, 5), 1_000, 300)
    }

    fn child(
        entries: &[(i64, Vec<u8>)],
        parent: Option<&LocatedRef>,
    ) -> Result<LocatedRef, FormatError> {
        let bytes = map(entries);
        LocatedRef::read_child(Document::parse(&bytes, &Limits::FORMAT_0)?.root(), parent)
    }

    #[test]
    fn both_forms_round_trip_and_a_short_one_resolves_to_a_full_one() {
        let parent = parent();
        let full = child(&entries(0, 200), Some(&parent)).expect("full child");
        assert_eq!(
            full.record,
            record(3, 3),
            "a full child keeps its own record"
        );
        let short = child(&short_entries(0, 200), Some(&parent)).expect("short child");
        assert_eq!(
            short.record, parent.record,
            "resolved with the parent's record"
        );
        assert_eq!((short.offset, short.length), (0, 200));
        assert_eq!(short.reference, blob_ref(3));
        let mut encoder = Encoder::new();
        short.write_short(&mut encoder).expect("writes");
        let bytes = encoder.finish(&Limits::FORMAT_0).expect("one item");
        assert_eq!(bytes, map(&short_entries(0, 200)));
        // The reader of a root or any place with no parent refuses it: the record is missing.
        assert_eq!(LocatedRef::decode(&bytes), Err(FormatError::Schema));
        assert_eq!(
            child(&short_entries(0, 200), None),
            Err(FormatError::Schema)
        );
        // A full one needs no parent.
        assert!(child(&entries(0, 200), None).is_ok());
    }

    #[test]
    fn a_short_child_must_lie_before_its_parent_to_the_byte() {
        let parent = parent();
        let layout = Err(FormatError::Layout);
        // Ends exactly at the parent's offset: fine. One byte later, at the parent's own
        // offset, after it, or overlapping it: Layout.
        assert!(child(&short_entries(1_000 - 200, 200), Some(&parent)).is_ok());
        assert_eq!(
            child(&short_entries(1_000 - 199, 200), Some(&parent)),
            layout
        );
        assert_eq!(
            child(&short_entries(1_000, 300), Some(&parent)),
            layout,
            "the parent's own place"
        );
        assert_eq!(
            child(&short_entries(1_300, 200), Some(&parent)),
            layout,
            "after the parent"
        );
        assert_eq!(child(&short_entries(u64::MAX, 72), Some(&parent)), layout);
        assert_eq!(child(&short_entries(1, u64::MAX), Some(&parent)), layout);
        assert_eq!(child(&short_entries(0, 71), Some(&parent)), layout);
        assert!(child(&short_entries(0, 72), Some(&parent)).is_ok());
    }

    #[test]
    fn a_short_child_has_the_same_key_rules_as_a_full_one() {
        let parent = parent();
        let schema = Err(FormatError::Schema);
        for key in [-1, -3, -4] {
            assert_eq!(
                child(&without(&short_entries(0, 200), key), Some(&parent)),
                schema
            );
            assert_eq!(
                child(
                    &with(&short_entries(0, 200), key, bstr(b"x")),
                    Some(&parent)
                ),
                schema
            );
        }
        assert_eq!(
            child(&with(&short_entries(0, 200), -5, uint(1)), Some(&parent)),
            Err(FormatError::UnknownCritical)
        );
        assert!(child(&with(&short_entries(0, 200), 9, uint(1)), Some(&parent)).is_ok());
        // A record that is present but wrong is the record's error, not a short form.
        assert_eq!(
            child(&with(&entries(0, 200), -2, bstr(b"x")), Some(&parent)),
            schema
        );
    }

    #[test]
    fn a_child_moves_with_its_parent_short_and_without_it_full() {
        let parent = parent();
        let short = child(&short_entries(0, 200), Some(&parent)).expect("short child");
        let write = |reference: &LocatedRef, pack: &PackId| {
            let mut encoder = Encoder::new();
            reference.write_child(&mut encoder, pack).expect("writes");
            encoder.finish(&Limits::FORMAT_0).expect("one item")
        };
        // The new parent lies in the pack the child is in: still short.
        let stays = write(&short, &parent.record.pack_id);
        assert_eq!(stays, map(&short_entries(0, 200)));
        // The new parent lies in another pack: the full form, with the child's own record.
        let other = record(6, 6).pack_id;
        let moved = write(&short, &other);
        let read = child(
            &{
                let mut entries = entries(0, 200);
                entries = with(&entries, -2, {
                    let mut e = Encoder::new();
                    parent.record.write(&mut e).expect("writes");
                    e.finish(&Limits::FORMAT_0).expect("one item")
                });
                entries
            },
            None,
        )
        .expect("a full child");
        assert_eq!(moved, {
            let mut e = Encoder::new();
            read.write(&mut e).expect("writes");
            e.finish(&Limits::FORMAT_0).expect("one item")
        });
        // Read under the new parent, it is what it was.
        let reread = LocatedRef::read_child(
            Document::parse(&moved, &Limits::FORMAT_0)
                .expect("parses")
                .root(),
            Some(&LocatedRef::new(blob_ref(9), record(6, 6), 5_000, 300)),
        )
        .expect("reads");
        assert_eq!(reread, short);
    }

    #[test]
    fn the_cut_length_is_the_widest_full_form_whatever_the_place() {
        let widest = LocatedRef::new(
            blob_ref(3),
            PackRecord {
                pack_seq: u64::MAX,
                size_class: 24,
                wrap_epoch: epoch(u32::MAX),
                ..record(3, 1)
            },
            u64::from(u32::MAX),
            u64::from(u32::MAX),
        );
        let mut encoder = Encoder::new();
        widest.write(&mut encoder).expect("writes");
        let widest_len = encoder.finish(&Limits::FORMAT_0).expect("one item").len();
        for reference in [
            located(3),
            LocatedRef::new(blob_ref(3), record(3, 70_000), 70_000, 5_000_000),
        ] {
            assert_eq!(reference.cut_len(), Ok(widest_len), "{reference:?}");
            let mut encoder = Encoder::new();
            reference.write(&mut encoder).expect("writes");
            assert!(encoder.finish(&Limits::FORMAT_0).expect("one item").len() <= widest_len);
        }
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

//! A log segment: a file of type `0x0B` holding the envelopes of one or more entries (format
//! spec 15). Segments are immutable and named by their last entry (FS-92, FS-87).

use crypthix_types::cbor::{Document, Encoder, Limits, RawItem};
use crypthix_types::format_error::FormatError;
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

use crate::entry::MAX_ENTRY_LEN;

/// The most entries in one segment, decided from the array head before anything is read.
pub const MAX_SEGMENT_ENTRIES: usize = 4096;

/// The file of `envelopes`: the preamble and a CBOR array of the signed envelopes.
///
/// # Errors
///
/// `Schema` for no entry, `Limit` for more than [`MAX_SEGMENT_ENTRIES`] or a file over the cap of
/// the type.
pub(crate) fn frame_segment(envelopes: &[Vec<u8>]) -> Result<Vec<u8>, FormatError> {
    if envelopes.is_empty() {
        return Err(FormatError::Schema);
    }
    if envelopes.len() > MAX_SEGMENT_ENTRIES
        || envelopes
            .iter()
            .any(|envelope| envelope.len() > MAX_ENTRY_LEN)
    {
        return Err(FormatError::Limit);
    }
    let mut encoder = Encoder::new();
    encoder.array(|e| {
        for envelope in envelopes {
            let document = Document::parse(envelope, &Limits::FORMAT_0)?;
            e.raw(document.root().raw());
        }
        Ok(())
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    let body_len = u32::try_from(body.len()).map_err(|_| FormatError::Limit)?;
    let mut file = Preamble::new(FileType::LogSegment, body_len)?
        .to_bytes()
        .to_vec();
    file.extend_from_slice(&body);
    Ok(file)
}

/// The envelopes of a segment file, as items of its document.
///
/// The checks run in the order of FS-93: the preamble (FS-07), the CBOR document (its encoding
/// and limits), the count (`Limit`, from the array head), then each item's length (`Limit`).
///
/// # Errors
///
/// As above, `NameMismatch` for a file of another type, `Schema` for an empty array or items
/// that are not envelopes.
pub(crate) fn parse_segment(file: &[u8]) -> Result<Vec<RawItem<'_>>, FormatError> {
    let (preamble, body) = Preamble::parse(file)?;
    if preamble.file_type() != FileType::LogSegment {
        return Err(FormatError::NameMismatch);
    }
    let document = Document::parse(body, &Limits::FORMAT_0)?;
    let items = document.root().array()?;
    if items.len() > MAX_SEGMENT_ENTRIES {
        return Err(FormatError::Limit);
    }
    if items.len() == 0 {
        return Err(FormatError::Schema);
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item?.raw();
        if raw.as_bytes().len() > MAX_ENTRY_LEN {
            return Err(FormatError::Limit);
        }
        out.push(raw);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(n: u8) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(|e| {
            e.bytes(&[n; 3]);
            Ok(())
        })
        .expect("encodes");
        e.finish(&Limits::FORMAT_0).expect("bytes")
    }

    fn file_of(count: usize) -> Vec<u8> {
        let items: Vec<Vec<u8>> = (0..count)
            .map(|n| item(u8::try_from(n % 250).expect("small")))
            .collect();
        frame_segment(&items).expect("frames")
    }

    #[test]
    fn a_segment_round_trips_its_items_in_order() {
        let items = vec![item(1), item(2), item(3)];
        let file = frame_segment(&items).expect("frames");
        let (preamble, _) = Preamble::parse(&file).expect("a preamble");
        assert_eq!(preamble.file_type(), FileType::LogSegment);
        let parsed = parse_segment(&file).expect("parses");
        let bytes: Vec<&[u8]> = parsed.iter().map(RawItem::as_bytes).collect();
        assert_eq!(bytes, items.iter().map(Vec::as_slice).collect::<Vec<_>>());
    }

    #[test]
    fn the_entry_count_is_bounded_at_its_value_and_one_above() {
        // FS-11 style: tested at exactly the limit and one above (T-39).
        assert_eq!(
            parse_segment(&file_of(MAX_SEGMENT_ENTRIES)).map(|v| v.len()),
            Ok(MAX_SEGMENT_ENTRIES)
        );
        let items: Vec<Vec<u8>> = (0..=MAX_SEGMENT_ENTRIES).map(|_| item(1)).collect();
        assert_eq!(frame_segment(&items), Err(FormatError::Limit));
        // A reader refuses one above too: write the file by hand.
        let mut e = Encoder::new();
        e.array(|e| {
            for _ in 0..=MAX_SEGMENT_ENTRIES {
                e.uint(0);
            }
            Ok(())
        })
        .expect("encodes");
        let body = e.finish(&Limits::FORMAT_0).expect("body");
        let mut file = Preamble::new(
            FileType::LogSegment,
            u32::try_from(body.len()).expect("len"),
        )
        .expect("preamble")
        .to_bytes()
        .to_vec();
        file.extend_from_slice(&body);
        assert_eq!(
            parse_segment(&file).map(|v| v.len()),
            Err(FormatError::Limit)
        );
    }

    #[test]
    fn a_huge_declared_count_with_no_items_is_limit_before_anything_is_allocated() {
        // An array head that declares 2^20 + 1 items in a body of a few bytes.
        let body = [0x9a, 0x00, 0x10, 0x00, 0x01];
        let mut file = Preamble::new(FileType::LogSegment, 5)
            .expect("preamble")
            .to_bytes()
            .to_vec();
        file.extend_from_slice(&body);
        assert_eq!(
            parse_segment(&file).map(|v| v.len()),
            Err(FormatError::Limit)
        );
        let body = [0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        let mut file = Preamble::new(FileType::LogSegment, 9)
            .expect("preamble")
            .to_bytes()
            .to_vec();
        file.extend_from_slice(&body);
        assert_eq!(
            parse_segment(&file).map(|v| v.len()),
            Err(FormatError::Limit)
        );
    }

    #[test]
    fn an_empty_segment_a_wrong_type_and_the_preamble_errors_are_refused_in_order() {
        assert_eq!(frame_segment(&[]), Err(FormatError::Schema));
        let mut empty = Preamble::new(FileType::LogSegment, 1)
            .expect("preamble")
            .to_bytes()
            .to_vec();
        empty.push(0x80);
        assert_eq!(
            parse_segment(&empty).map(|v| v.len()),
            Err(FormatError::Schema)
        );
        let mut other = file_of(1);
        other[12] = 0x08; // the file type byte: a shard
        assert_eq!(
            parse_segment(&other).map(|v| v.len()),
            Err(FormatError::NameMismatch)
        );
        let mut trailing = file_of(1);
        trailing.push(0);
        assert!(parse_segment(&trailing).is_err(), "bytes after body_len");
        let truncated = &file_of(2)[..30];
        assert_eq!(
            parse_segment(truncated).map(|v| v.len()),
            Err(FormatError::Truncated)
        );
        assert_eq!(
            parse_segment(b"not a file").map(|v| v.len()),
            Err(FormatError::Magic)
        );
    }

    #[test]
    fn an_item_over_the_entry_cap_is_limit() {
        let mut e = Encoder::new();
        e.array(|e| {
            e.bytes(&vec![0; MAX_ENTRY_LEN]);
            Ok(())
        })
        .expect("encodes");
        let big = e.finish(&Limits::FORMAT_0).expect("bytes");
        assert!(big.len() > MAX_ENTRY_LEN);
        assert_eq!(frame_segment(&[big]), Err(FormatError::Limit));
    }

    #[test]
    fn an_entry_of_exactly_the_cap_is_framed_and_parsed_and_one_more_byte_is_limit() {
        let item = |len: usize| {
            // A byte string holds `len - 3` bytes behind a 3-byte head.
            let mut e = Encoder::new();
            e.bytes(&vec![0; len - 3]);
            e.finish(&Limits::FORMAT_0).expect("bytes")
        };
        let exact = item(MAX_ENTRY_LEN);
        assert_eq!(exact.len(), MAX_ENTRY_LEN);
        let file = frame_segment(&[exact]).expect("exactly the cap frames");
        assert_eq!(parse_segment(&file).map(|items| items.len()), Ok(1));
        assert_eq!(
            frame_segment(&[item(MAX_ENTRY_LEN + 1)]),
            Err(FormatError::Limit)
        );
    }
}

//! The structures of the storage tables on hostile bytes (FS-58, section 10.5).

use std::fmt::Debug;

use crypthix_core::table::{
    BlobRef, CandidateEntry, KeyEntry, LocatedRef, LocationEntry, ManifestRef, PackRecord,
};
use crypthix_core::tree::TreeEntry;
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::oracle::{OracleLimits, accepts};

/// Reads `data` as one of seven structures, chosen by its first byte (`ref`, `manifest-ref`,
/// `pack-record`, `located-ref`, a key-table leaf, a location-tree leaf, a candidate entry), and
/// checks the result.
///
/// # Panics
///
/// If a structure that reads is not a document the minicbor oracle accepts, does not write and
/// read back as itself, or any failure is not a [`FormatError`]; or a reader panics.
pub fn table_structure(data: &[u8]) {
    let Some((selector, body)) = data.split_first() else {
        return;
    };
    let item = |read: fn(Decoder<'_>) -> Result<(), FormatError>| {
        Document::parse(body, &Limits::FORMAT_0).and_then(|document| read(document.root()))
    };
    let outcome: Result<(), FormatError> =
        match selector % 7 {
            0 => BlobRef::decode(body).map(|value| again(&value, BlobRef::write, BlobRef::read)),
            1 => ManifestRef::decode(body)
                .map(|value| again(&value, ManifestRef::write, ManifestRef::read)),
            2 => PackRecord::decode(body)
                .map(|value| again(&value, PackRecord::write, PackRecord::read)),
            3 => LocatedRef::decode(body)
                .map(|value| again(&value, LocatedRef::write, LocatedRef::read)),
            4 => item(|root| {
                let value = KeyEntry::read_map(root)?;
                again(&value, KeyEntry::write_map, KeyEntry::read_map);
                Ok(())
            }),
            5 => item(|root| {
                let value = LocationEntry::read_map(root)?;
                again(&value, LocationEntry::write_map, LocationEntry::read_map);
                Ok(())
            }),
            _ => item(|root| {
                let value = CandidateEntry::read(root)?;
                again(&value, CandidateEntry::write, CandidateEntry::read);
                Ok(())
            }),
        };
    if outcome.is_ok() {
        assert!(
            accepts(body, &OracleLimits::FS_11),
            "a structure read from a document the oracle refuses: {body:?}"
        );
    }
}

/// Writes `value` and reads it back: it must be the same value, in a document the oracle takes.
fn again<T: PartialEq + Debug>(
    value: &T,
    write: impl FnOnce(&T, &mut Encoder) -> Result<(), FormatError>,
    read: impl FnOnce(Decoder<'_>) -> Result<T, FormatError>,
) {
    let mut encoder = Encoder::new();
    write(value, &mut encoder).expect("a value that was read can be written");
    let bytes = encoder
        .finish(&Limits::FORMAT_0)
        .expect("one item within the limits");
    assert!(
        accepts(&bytes, &OracleLimits::FS_11),
        "written bytes refused"
    );
    let document = Document::parse(&bytes, &Limits::FORMAT_0).expect("written bytes parse");
    assert_eq!(
        read(document.root()).as_ref(),
        Ok(value),
        "a value does not survive a write"
    );
}

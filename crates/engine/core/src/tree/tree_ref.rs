//! How a node refers to a child node.

use crypthix_types::cbor::{Decoder, Encoder, Limits};
use crypthix_types::format_error::FormatError;

use crate::table::{BlobRef, LocatedRef};

/// A reference to a tree node: a [`BlobRef`] (the key table and the path index, found through
/// the location tree and the pack table) or a [`LocatedRef`] (the location tree and the pack
/// table, which carry their own location, FS-58).
pub trait TreeRef: Sized + Clone {
    /// Writes the reference as one CBOR item.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests too deep.
    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError>;

    /// Reads one reference.
    ///
    /// # Errors
    ///
    /// The [`FormatError`] of the first rule it breaks.
    fn read(item: Decoder<'_>) -> Result<Self, FormatError>;

    /// Reads a reference that is the child of a node read through `parent`, its own resolved
    /// reference (`None` where there is none to resolve against). The result never depends on
    /// anything but the bytes and the parent. A located ref may be short here, naming a blob in
    /// the pack of the parent (FS-58); every other place that reads a reference uses
    /// [`read`](Self::read), which refuses the short form.
    ///
    /// # Errors
    ///
    /// The [`FormatError`] of the first rule it breaks.
    fn read_child(item: Decoder<'_>, parent: Option<&Self>) -> Result<Self, FormatError> {
        let _ = parent;
        Self::read(item)
    }

    /// The bytes the cut rule of FS-95 counts for this reference inside a child, in whatever
    /// form it will be written: the bytes it takes, or for a located ref the widest full form,
    /// so no cut depends on where a pack was filled.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests too deep.
    fn cut_len(&self) -> Result<usize, FormatError>;

    /// The blob the reference names: its ID, hash and epoch.
    fn blob(&self) -> &BlobRef;

    /// Where the reference says its node lies, if it says (a located ref: pack record, offset and
    /// length), which a cache of verified nodes compares again on every hit.
    fn locator(&self) -> Option<crate::tree::node_cache::Locator> {
        None
    }
}

impl TreeRef for BlobRef {
    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        BlobRef::write(self, encoder)
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        BlobRef::read(item)
    }

    fn cut_len(&self) -> Result<usize, FormatError> {
        let mut encoder = Encoder::new();
        BlobRef::write(self, &mut encoder)?;
        Ok(encoder.finish(&Limits::FORMAT_0)?.len())
    }

    fn blob(&self) -> &BlobRef {
        self
    }
}

impl TreeRef for LocatedRef {
    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        LocatedRef::write(self, encoder)
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        LocatedRef::read(item)
    }

    fn read_child(item: Decoder<'_>, parent: Option<&Self>) -> Result<Self, FormatError> {
        LocatedRef::read_child(item, parent)
    }

    fn cut_len(&self) -> Result<usize, FormatError> {
        LocatedRef::cut_len(self)
    }

    fn locator(&self) -> Option<crate::tree::node_cache::Locator> {
        Some(crate::tree::node_cache::Locator {
            record: self.record.clone(),
            offset: self.offset,
            length: self.length,
        })
    }

    fn blob(&self) -> &BlobRef {
        &self.reference
    }
}

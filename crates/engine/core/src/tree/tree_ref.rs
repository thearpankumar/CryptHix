//! How a node refers to a child node.

use crypthix_types::cbor::{Decoder, Encoder};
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

    /// The blob the reference names: its ID, hash and epoch.
    fn blob(&self) -> &BlobRef;
}

impl TreeRef for BlobRef {
    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        BlobRef::write(self, encoder)
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        BlobRef::read(item)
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

    fn blob(&self) -> &BlobRef {
        &self.reference
    }
}

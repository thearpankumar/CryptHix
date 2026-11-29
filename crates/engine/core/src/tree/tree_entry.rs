//! What a leaf of a tree holds.

use std::borrow::Cow;

use crypthix_types::cbor::{Decoder, Encoder};
use crypthix_types::format_error::FormatError;

use crate::blob::MetaKind;

/// A leaf entry: it has a sort key and a CBOR form, and its tree is sealed as one kind of meta
/// blob. The key table, location tree, pack table and path index implement it.
pub trait TreeEntry: Sized {
    /// The kind of meta blob the tree's nodes are.
    const KIND: MetaKind;

    /// The sort key: nodes are ordered bytewise by it, strictly. An entry that holds its key as
    /// bytes lends it, so a lookup does not allocate once per comparison.
    fn key(&self) -> Cow<'_, [u8]>;

    /// Writes the entry as one CBOR item.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests too deep.
    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError>;

    /// Reads one entry, with every size and range check of its CDDL.
    ///
    /// # Errors
    ///
    /// The [`FormatError`] of the first rule it breaks.
    fn read(item: Decoder<'_>) -> Result<Self, FormatError>;
}

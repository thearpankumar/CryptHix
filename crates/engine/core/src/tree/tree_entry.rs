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

    /// Checks a key that a node holds as the first key of a child, which the child's own first
    /// entry repeats. A tree whose keys have rules of their own (the path index: FS-71) applies
    /// them here, so a path is checked wherever it is read, also where it is only a child's
    /// first key. The default accepts any bytes.
    ///
    /// # Errors
    ///
    /// The [`FormatError`] of the rule the key breaks.
    fn check_child_key(key: &[u8]) -> Result<(), FormatError> {
        let _ = key;
        Ok(())
    }

    /// Test seam: lets an armed fault change an entry of a new leaf an edit writes
    /// (`tree::fault`). Nothing in a production build.
    #[cfg(test)]
    fn alter_kept(entries: &mut [Self]) {
        let _ = entries;
    }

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

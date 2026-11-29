//! The location tree: which pack holds a blob (format spec 10.5).

use crypthix_types::format_error::FormatError;
use crypthix_types::id::PackId;

use crate::error::ReadError;
use crate::pack::LocKey;
use crate::table::{LocatedRef, LocationEntry};
use crate::tree::{NodeSource, TreeReader};

/// Lookups in a location tree, a tree of [`LocationEntry`] sorted by `loc_key` whose nodes are
/// reached by [`LocatedRef`]s.
impl<S: NodeSource<LocatedRef>> TreeReader<'_, LocationEntry, LocatedRef, S> {
    /// The pack that holds the blob `loc_key`.
    ///
    /// # Errors
    ///
    /// `MissingKey` if the tree has no such blob, and the errors of the tree reader.
    pub fn pack_of(&mut self, loc_key: &LocKey) -> Result<PackId, ReadError> {
        let entry = self.get(loc_key.as_bytes())?;
        Ok(entry.ok_or(FormatError::MissingKey)?.pack_id)
    }
}

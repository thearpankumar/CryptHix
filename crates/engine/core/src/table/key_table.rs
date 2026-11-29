//! The key table: object DEKs (format spec 10.5, 9.7).

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DekId, ObjectId};

use crate::error::ReadError;
use crate::table::{BlobRef, Dek, EpochKeyring, KeyEntry};
use crate::tree::{NodeSource, TreeReader};

/// Lookups in a key table, a tree of [`KeyEntry`] sorted by `object_id ‖ dek_id` whose nodes are
/// reached by [`BlobRef`]s through the location tree and the pack table. Write one with
/// [`write_sealed_tree`](crate::tree::write_sealed_tree) over entries made by
/// [`EpochKeys::wrap_dek`](crate::table::EpochKeys::wrap_dek).
impl<S: NodeSource<BlobRef>> TreeReader<'_, KeyEntry, BlobRef, S> {
    /// The DEK of `object_id` with ID `dek_id`.
    ///
    /// # Errors
    ///
    /// `MissingKey` if the table has no such entry, or its wrap is under an epoch `keys` does
    /// not hold; never a stand-in key (FS-30). `Decrypt` if the wrap does not open for this
    /// object, DEK ID, salt and epoch (FS-50). The errors of the tree reader.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn dek(
        &mut self,
        keys: &EpochKeyring,
        object_id: &ObjectId,
        dek_id: &DekId,
    ) -> Result<Dek, ReadError> {
        let entry = self
            .get(&KeyEntry::key_of(object_id, dek_id))?
            .ok_or(FormatError::MissingKey)?;
        let key = keys.get(entry.wrap_epoch)?.unwrap_dek(&entry)?;
        Ok(Dek {
            key,
            salt: entry.dek_salt,
        })
    }
}

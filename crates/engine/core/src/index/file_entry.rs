//! What a file entry holds (FS-73).

use crypthix_types::format_error::FormatError;
use crypthix_types::id::ObjectId;

use crate::blob::ObjectClass;
use crate::table::ManifestRef;

/// The fields of a leaf entry of kind 1 (file): the object, its current version, the reference
/// to that version's manifest and the object's class. The signed vault root commits to all of
/// them through the index tree (M-40).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileEntry {
    /// The object the path names.
    pub object_id: ObjectId,
    /// The current version, from 1 (FS-04).
    pub object_version: u64,
    /// The manifest of that version, with the DEK that seals it.
    pub manifest_ref: ManifestRef,
    /// The object's class, which the manifest repeats.
    pub class: ObjectClass,
}

impl FileEntry {
    /// A file entry.
    ///
    /// # Errors
    ///
    /// [`FormatError::ZeroValue`] if `object_version` is 0 (FS-04): a writer refuses what a
    /// reader rejects.
    pub fn new(
        object_id: ObjectId,
        object_version: u64,
        manifest_ref: ManifestRef,
        class: ObjectClass,
    ) -> Result<Self, FormatError> {
        if object_version == 0 {
            return Err(FormatError::ZeroValue);
        }
        Ok(Self {
            object_id,
            object_version,
            manifest_ref,
            class,
        })
    }
}

//! What a file entry holds (FS-73).

use crypthix_crypto::hash::Hash32;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, ObjectId};

use crate::blob::ObjectClass;
use crate::manifest::Manifest;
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

    /// Checks the entry against the manifest it names, once opened (FS-65, FS-73). The manifest
    /// was opened with `blob_id` from the blob `manifest_ref` names, and `blob_hash` is the
    /// hash of the sealed blob it was read from.
    ///
    /// # Errors
    ///
    /// [`FormatError::Binding`] if the manifest's `object_id`, `dek_id`, `object_version` or
    /// `class` differ from the entry's, or the blob it was read from is not the one
    /// `manifest_ref` names (`blob_id`, then `blob_hash` in constant time, FS-15).
    pub fn check_manifest(
        &self,
        manifest: &Manifest,
        blob_id: &BlobId,
        blob_hash: &Hash32,
    ) -> Result<(), FormatError> {
        // IDs and counters are public values the AAD already bound, not tags (FS-15 covers the
        // hash, which `Hash32` compares in constant time).
        let agrees = manifest.object_id == self.object_id
            && manifest.dek_id == self.manifest_ref.dek_id
            && manifest.object_version == self.object_version
            && manifest.class == self.class
            && *blob_id == self.manifest_ref.blob_id
            && *blob_hash == self.manifest_ref.blob_hash;
        if agrees {
            Ok(())
        } else {
            Err(FormatError::Binding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::test_support::file_of;
    use crypthix_types::id::{DekId, DeviceId, VaultId};

    fn manifest_of(file: &FileEntry) -> Manifest {
        Manifest {
            vault_id: VaultId::try_from_bytes([1; 16]).expect("non-zero"),
            object_id: file.object_id,
            object_version: file.object_version,
            prev_manifest_hash: None,
            class: file.class,
            dek_id: file.manifest_ref.dek_id,
            plaintext_len: 0,
            plaintext_mac: Hash32::try_from_bytes([9; 32]).expect("non-zero"),
            chunks: Vec::new(),
            author_device_id: DeviceId::try_from_bytes([7; 16]).expect("non-zero"),
            created_at: 1,
            fs_attrs: None,
        }
    }

    #[test]
    fn an_entry_agrees_with_its_manifest_only_when_every_field_does() {
        let file = file_of(5);
        let manifest = manifest_of(&file);
        let (id, hash) = (file.manifest_ref.blob_id, file.manifest_ref.blob_hash);
        assert_eq!(file.check_manifest(&manifest, &id, &hash), Ok(()));
        let mut cases: Vec<(&str, Manifest, BlobId, Hash32)> = Vec::new();
        let mut other = manifest.clone();
        other.object_id = ObjectId::try_from_bytes([6; 16]).expect("non-zero");
        cases.push(("object_id", other, id, hash));
        let mut other = manifest.clone();
        other.dek_id = DekId::try_from_bytes([6; 16]).expect("non-zero");
        cases.push(("dek_id", other, id, hash));
        for version in [file.object_version + 1, file.object_version - 1] {
            let mut other = manifest.clone();
            other.object_version = version;
            cases.push(("object_version", other, id, hash));
        }
        let mut other = manifest.clone();
        other.class = ObjectClass::Secret;
        cases.push(("class", other, id, hash));
        cases.push((
            "blob_id",
            manifest.clone(),
            BlobId::try_from_bytes([6; 32]).expect("non-zero"),
            hash,
        ));
        cases.push((
            "blob_hash",
            manifest.clone(),
            id,
            Hash32::try_from_bytes([6; 32]).expect("non-zero"),
        ));
        for (field, manifest, id, hash) in cases {
            assert_eq!(
                file.check_manifest(&manifest, &id, &hash),
                Err(FormatError::Binding),
                "{field}"
            );
        }
    }
}

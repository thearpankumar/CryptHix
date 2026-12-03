//! Reading many new files back in the order the store wants: lookups in key order, then
//! manifests and chunks in pack order (FS-88).
//!
//! The final check of a commit reads every new file whole. Opening each file alone looks its
//! DEK entry up in the key table and its blobs in the location tree by keys that are spread
//! over the whole of both trees (the object IDs and blob IDs are random), so with many files
//! nearly every lookup needed a leaf in another pack than the one before, and a cache of a few
//! packs fetched, hashed and opened a pack of up to 4 MiB again for almost every one. A key
//! table entry (a wrapped DEK) and a location entry (a pack ID) are not secret, so a group of
//! files does its lookups sorted by key, each leaf read once, then opens the manifests in the
//! order of their packs and reads the chunks in the order the commit wrote them. Every check of
//! [`VaultReader::open_file`] still runs for each file, on bytes read from the medium: the key
//! entry is unwrapped, the manifest's hash, signature, binding and chunk lengths are checked,
//! each chunk's pack is read and checked through the pack reader, its length and hash are
//! compared with the signed list, the chunk is opened under every check of FS-56 and the
//! plaintext MAC is compared at the end. The lookups only say which pack to read.

use std::collections::BTreeMap;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::PackId;

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::index::FileEntry;
use crate::manifest::{Manifest, ManifestSigner};
use crate::pack::LocKey;
use crate::read::{MANIFEST_LOC_KIND, ObjectRead, VaultReader};
use crate::table::{IndirectSource, KeyEntry};
use crate::tree::TreeReader;

/// The files of one group: their lookups, manifests and chunk locations are held together.
pub(crate) const GROUP_FILES: usize = 16_384;

/// The chunks that the manifests of one group may list in all. A file whose manifest would take
/// the group past it is read alone, as [`VaultReader::open_file`] reads it (a manifest lists at
/// most 212,313 chunks, so one file always fits a group of its own).
pub(crate) const GROUP_CHUNKS: usize = 262_144;

impl<'a> VaultReader<'a> {
    /// Reads every file of `files` whole, `finish` included, and fails with the first error.
    ///
    /// # Errors
    ///
    /// The first failed check of any file, as [`open_file`](Self::open_file),
    /// [`ObjectRead::next_chunk`] and [`ObjectRead::finish`] give it.
    pub(crate) fn read_back_files(
        &'a self,
        files: &[FileEntry],
        signers: &[ManifestSigner<'_>],
    ) -> Result<(), ReadError> {
        for group in files.chunks(GROUP_FILES) {
            self.read_back_group(group, signers)?;
        }
        Ok(())
    }

    fn read_back_group(
        &'a self,
        group: &[FileEntry],
        signers: &[ManifestSigner<'_>],
    ) -> Result<(), ReadError> {
        let entries = self.key_entries(group)?;
        let manifest_packs = self.manifest_packs(group)?;
        let manifests = self.open_manifests(group, signers, &entries, &manifest_packs)?;
        let chunk_packs = self.chunk_packs(&manifests)?;
        // In the order the commit made the files: the order of their data packs.
        for ((file, entry), manifest) in group.iter().zip(&entries).zip(manifests) {
            let mut read = match manifest {
                Some(manifest) => {
                    let packs = manifest
                        .chunks
                        .iter()
                        .map(|chunk| {
                            let key = LocKey::data(&manifest.object_id, &chunk.blob_id);
                            chunk_packs
                                .get(key.as_bytes())
                                .copied()
                                .ok_or(FormatError::MissingKey)
                        })
                        .collect::<Result<Vec<PackId>, FormatError>>()?;
                    ObjectRead::resume(self, file, entry, manifest, packs)?
                }
                None => self.open_file(file, signers)?,
            };
            while read.next_chunk()?.is_some() {}
            let _complete = read.finish()?;
        }
        Ok(())
    }

    /// The key-table entry of each file's object, found in key order.
    fn key_entries(&self, group: &[FileEntry]) -> Result<Vec<KeyEntry>, ReadError> {
        let keys: Vec<Vec<u8>> = group
            .iter()
            .map(|file| KeyEntry::key_of(&file.object_id, &file.manifest_ref.dek_id))
            .collect();
        let mut order: Vec<usize> = (0..group.len()).collect();
        order.sort_by(|a, b| keys[*a].cmp(&keys[*b]));
        let mut locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::KeyTable,
            &mut locations,
            &self.table,
        );
        let mut tree =
            TreeReader::<KeyEntry, _, _>::new(self.roots.key_table.clone(), self.ring, source)?
                .with_nodes(self.node_cache());
        let mut leaf = None;
        let mut found: Vec<Option<KeyEntry>> = vec![None; group.len()];
        for index in order {
            // A closure: the method path does not fit the lifetime `lookup` hands the entry in.
            #[allow(clippy::redundant_closure_for_method_calls, reason = "see above")]
            let entry = tree.lookup(&keys[index], &mut leaf, |entry| entry.copied())?;
            found[index] = Some(entry.ok_or(FormatError::MissingKey)?);
        }
        found
            .into_iter()
            .map(|entry| entry.ok_or_else(|| FormatError::MissingKey.into()))
            .collect()
    }

    /// The pack of each file's manifest, found in key order of the location tree.
    fn manifest_packs(&self, group: &[FileEntry]) -> Result<Vec<PackId>, ReadError> {
        let keys = group
            .iter()
            .map(|file| LocKey::meta(MANIFEST_LOC_KIND, &file.manifest_ref.blob_id))
            .collect::<Result<Vec<LocKey>, FormatError>>()?;
        let mut order: Vec<usize> = (0..group.len()).collect();
        order.sort_by(|a, b| keys[*a].as_bytes().cmp(keys[*b].as_bytes()));
        let mut locations = self.location_tree()?;
        let mut leaf = None;
        let mut found: Vec<Option<PackId>> = vec![None; group.len()];
        for index in order {
            let pack = locations.lookup(keys[index].as_bytes(), &mut leaf, |entry| {
                entry.map(|entry| entry.pack_id)
            })?;
            found[index] = Some(pack.ok_or(FormatError::MissingKey)?);
        }
        found
            .into_iter()
            .map(|pack| pack.ok_or_else(|| FormatError::MissingKey.into()))
            .collect()
    }

    /// Opens the manifests in the order of their packs. A file whose manifest would take the
    /// group past [`GROUP_CHUNKS`] chunks is left `None` and read alone later.
    fn open_manifests(
        &self,
        group: &[FileEntry],
        signers: &[ManifestSigner<'_>],
        entries: &[KeyEntry],
        packs: &[PackId],
    ) -> Result<Vec<Option<Manifest>>, ReadError> {
        let mut order: Vec<(u64, usize)> = Vec::with_capacity(group.len());
        for (index, pack) in packs.iter().enumerate() {
            let record = self.table.record(pack).ok_or(FormatError::MissingKey)?;
            order.push((record.pack_seq, index));
        }
        order.sort_unstable();
        let mut manifests: Vec<Option<Manifest>> = group.iter().map(|_| None).collect();
        let mut chunks = 0usize;
        for (_, index) in order {
            let manifest = ObjectRead::open_manifest_found(
                self,
                &group[index],
                signers,
                &entries[index],
                &packs[index],
            )?;
            chunks = chunks.saturating_add(manifest.chunks.len());
            if chunks <= GROUP_CHUNKS {
                manifests[index] = Some(manifest);
            }
        }
        Ok(manifests)
    }

    /// The pack of every chunk the held manifests list, found in key order.
    fn chunk_packs(
        &self,
        manifests: &[Option<Manifest>],
    ) -> Result<BTreeMap<Vec<u8>, PackId>, ReadError> {
        let mut keys: Vec<Vec<u8>> = manifests
            .iter()
            .flatten()
            .flat_map(|manifest| {
                manifest.chunks.iter().map(|chunk| {
                    LocKey::data(&manifest.object_id, &chunk.blob_id)
                        .as_bytes()
                        .to_vec()
                })
            })
            .collect();
        keys.sort_unstable();
        keys.dedup();
        let mut locations = self.location_tree()?;
        let mut leaf = None;
        let mut found = BTreeMap::new();
        for key in keys {
            let pack =
                locations.lookup(&key, &mut leaf, |entry| entry.map(|entry| entry.pack_id))?;
            found.insert(key, pack.ok_or(FormatError::MissingKey)?);
        }
        Ok(found)
    }
}

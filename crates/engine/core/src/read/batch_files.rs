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

/// The bounds of a group; tests give small ones, since the real ones take 16,384 files or
/// 262,144 chunks to reach.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct GroupLimits {
    pub(crate) files: usize,
    pub(crate) chunks: usize,
}

impl Default for GroupLimits {
    fn default() -> Self {
        Self {
            files: GROUP_FILES,
            chunks: GROUP_CHUNKS,
        }
    }
}

/// What a batched read-back did, for tests.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) struct BackStats {
    /// Groups of files read.
    pub(crate) groups: usize,
    /// Files read alone because their manifest took a group past its chunk bound.
    pub(crate) files_alone: usize,
}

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
        self.read_back_files_with(files, signers, GroupLimits::default())
            .map(|_stats| ())
    }

    /// [`read_back_files`](Self::read_back_files) with the bounds of a group given.
    pub(crate) fn read_back_files_with(
        &'a self,
        files: &[FileEntry],
        signers: &[ManifestSigner<'_>],
        limits: GroupLimits,
    ) -> Result<BackStats, ReadError> {
        let mut stats = BackStats::default();
        for group in files.chunks(limits.files.max(1)) {
            stats.groups += 1;
            stats.files_alone += self.read_back_group(group, signers, limits.chunks)?;
        }
        Ok(stats)
    }

    /// Reads one group and says how many of its files were read alone.
    fn read_back_group(
        &'a self,
        group: &[FileEntry],
        signers: &[ManifestSigner<'_>],
        max_chunks: usize,
    ) -> Result<usize, ReadError> {
        let entries = self.key_entries(group)?;
        let manifest_packs = self.manifest_packs(group)?;
        let manifests =
            self.open_manifests(group, signers, &entries, &manifest_packs, max_chunks)?;
        let chunk_packs = self.chunk_packs(&manifests)?;
        let mut alone = 0usize;
        // In the order the commit made the files: the order of their data packs.
        for ((file, entry), manifest) in group.iter().zip(&entries).zip(manifests) {
            let mut read = if let Some(manifest) = manifest {
                let packs = manifest
                    .chunks
                    .iter()
                    .map(|chunk| {
                        chunk_packs
                            .pack_of(&LocKey::data(&manifest.object_id, &chunk.blob_id))
                            .ok_or(FormatError::MissingKey)
                    })
                    .collect::<Result<Vec<PackId>, FormatError>>()?;
                ObjectRead::resume(self, file, entry, manifest, packs)?
            } else {
                alone += 1;
                self.open_file(file, signers)?
            };
            while read.next_chunk()?.is_some() {}
            let _complete = read.finish()?;
        }
        Ok(alone)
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
    /// group past the bound on chunks is left `None` and read alone later.
    fn open_manifests(
        &self,
        group: &[FileEntry],
        signers: &[ManifestSigner<'_>],
        entries: &[KeyEntry],
        packs: &[PackId],
        max_chunks: usize,
    ) -> Result<Vec<Option<Manifest>>, ReadError> {
        let mut order: Vec<(u64, usize)> = Vec::with_capacity(group.len());
        for (index, pack) in packs.iter().enumerate() {
            let record = self
                .table
                .record(pack, &self.packs())?
                .ok_or(FormatError::MissingKey)?;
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
            if chunks <= max_chunks {
                manifests[index] = Some(manifest);
            }
        }
        Ok(manifests)
    }

    /// The pack of every chunk the held manifests list, found in key order.
    fn chunk_packs(&self, manifests: &[Option<Manifest>]) -> Result<ChunkPacks, ReadError> {
        let mut keys: Vec<[u8; DATA_KEY_LEN]> = Vec::new();
        for manifest in manifests.iter().flatten() {
            for chunk in &manifest.chunks {
                let key = LocKey::data(&manifest.object_id, &chunk.blob_id);
                keys.push(
                    <[u8; DATA_KEY_LEN]>::try_from(key.as_bytes())
                        .map_err(|_| FormatError::Layout)?,
                );
            }
        }
        keys.sort_unstable();
        keys.dedup();
        let mut locations = self.location_tree()?;
        let mut leaf = None;
        let mut packs = Vec::with_capacity(keys.len());
        for key in &keys {
            let pack =
                locations.lookup(key, &mut leaf, |entry| entry.map(|entry| entry.pack_id))?;
            packs.push(pack.ok_or(FormatError::MissingKey)?);
        }
        Ok(ChunkPacks { keys, packs })
    }
}

/// The length of a data blob's location key: kind byte, object ID and blob ID.
const DATA_KEY_LEN: usize = 49;

/// The pack of each chunk of a group, in two vectors (65 bytes a chunk: no key is allocated on
/// its own), found by binary search.
struct ChunkPacks {
    keys: Vec<[u8; DATA_KEY_LEN]>,
    packs: Vec<PackId>,
}

impl ChunkPacks {
    fn pack_of(&self, key: &LocKey) -> Option<PackId> {
        let index = self
            .keys
            .binary_search_by(|held| held.as_slice().cmp(key.as_bytes()))
            .ok()?;
        self.packs.get(index).copied()
    }
}

#[cfg(test)]
mod tests {
    //! The limits of a group at their value and one past, the fallback of a file that takes a
    //! group past its chunks, and that every file is checked whichever way it is read.

    use crypthix_testkit::MemoryBackend;
    use crypthix_types::backend::ReadMode;
    use crypthix_types::format_error::FormatError;
    use crypthix_types::store_key::StoreKey;

    use super::*;
    use crate::blob::ObjectClass;
    use crate::index::EntryKind;
    use crate::manifest::ManifestChunk;
    use crate::pack::PackKind;
    use crate::read::TreeRoots;
    use crate::root::LastAccepted;
    use crate::test_vault::{TestVault, committed, noise, put_owned};
    use crate::write::Base;

    const FILES: usize = 6;

    /// A vault of six files, three of one chunk and three of several.
    fn vault_of_files() -> (TestVault, MemoryBackend, crate::root::OpenedRoot) {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes = (0..FILES)
            .map(|i| {
                let len = if i % 2 == 0 { 64 } else { 900_000 };
                put_owned(
                    &format!("f{i}"),
                    ObjectClass::Ordinary,
                    noise(len, i as u64),
                )
            })
            .collect();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        (vault, backend, root)
    }

    /// Reads the six files back under `limits` from `backend`.
    fn read_back(
        vault: &TestVault,
        backend: &MemoryBackend,
        root: &crate::root::OpenedRoot,
        limits: GroupLimits,
    ) -> Result<BackStats, ReadError> {
        let reader = VaultReader::open(
            backend,
            &vault.ring,
            TreeRoots::from(root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let files: Vec<FileEntry> = (0..FILES)
            .map(|i| {
                let entry = reader
                    .entry(format!("f{i}").as_bytes())
                    .expect("reads")
                    .expect("there");
                let EntryKind::File(file) = *entry.kind() else {
                    panic!("a file")
                };
                file
            })
            .collect();
        let verifying = vault.signer.verifying_key();
        let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
        reader.read_back_files_with(&files, &signers, limits)
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_group_of_exactly_the_limit_is_one_group_and_one_more_file_is_two() {
        let (vault, backend, root) = vault_of_files();
        let big = usize::MAX;
        for (files, groups) in [
            (FILES + 1, 1),
            (FILES, 1),
            (FILES - 1, 2),
            (1, FILES),
            (0, FILES),
        ] {
            let stats = read_back(&vault, &backend, &root, GroupLimits { files, chunks: big })
                .expect("reads");
            assert_eq!(stats.groups, groups, "groups of {files} files");
            assert_eq!(stats.files_alone, 0, "nothing past the chunk bound");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_manifest_that_takes_a_group_past_its_chunks_is_read_alone() {
        let (vault, backend, root) = vault_of_files();
        let files = FILES;
        let all = read_back(
            &vault,
            &backend,
            &root,
            GroupLimits {
                files,
                chunks: usize::MAX,
            },
        )
        .expect("reads");
        assert_eq!(all.files_alone, 0);
        // No chunk fits: every file is read alone, and still read.
        let none =
            read_back(&vault, &backend, &root, GroupLimits { files, chunks: 0 }).expect("reads");
        assert_eq!(none.files_alone, FILES);
        // The bound at the chunks the first manifests take and one fewer: the one that crosses it
        // is alone, the others are not.
        let manifest_chunks: Vec<usize> = (0..FILES)
            .map(|i| {
                vault
                    .manifest_of(&backend, &root, &format!("f{i}"))
                    .chunks
                    .len()
            })
            .collect();
        let total: usize = manifest_chunks.iter().sum();
        assert!(total > FILES, "some file has several chunks");
        let exact = read_back(
            &vault,
            &backend,
            &root,
            GroupLimits {
                files,
                chunks: total,
            },
        )
        .expect("reads");
        assert_eq!(
            exact.files_alone, 0,
            "a group of exactly the chunk bound fits"
        );
        let one_over = read_back(
            &vault,
            &backend,
            &root,
            GroupLimits {
                files,
                chunks: total - 1,
            },
        )
        .expect("reads");
        assert!(
            one_over.files_alone >= 1,
            "one chunk past the bound: a file is read alone"
        );
    }

    /// A file taken out of the group is read by `open_file` and so checked as every other is:
    /// a data pack changed on the medium is the error under every limit.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn every_file_is_checked_whether_it_is_in_a_group_or_read_alone() {
        let (vault, backend, root) = vault_of_files();
        let shards: Vec<StoreKey> = vault
            .pack_records(&backend, &root)
            .iter()
            .filter(|record| record.pack_kind == PackKind::Data)
            .flat_map(|record| record.shard_ids.iter().map(|id| StoreKey::Shard(*id)))
            .collect();
        assert_ne!(shards.len(), 0, "data packs");
        for key in &shards {
            let mut stored = backend.files();
            let file = stored.get_mut(key).expect("stored");
            let middle = file.len() / 2;
            file[middle] ^= 1;
            let damaged = MemoryBackend::from_files(stored);
            for limits in [
                GroupLimits::default(),
                GroupLimits {
                    files: 2,
                    chunks: 0,
                },
                GroupLimits {
                    files: 3,
                    chunks: 3,
                },
                GroupLimits {
                    files: FILES,
                    chunks: 0,
                },
            ] {
                let result = read_back(&vault, &damaged, &root, limits);
                assert!(
                    matches!(result, Err(ReadError::Format(FormatError::ShardHash))),
                    "{limits:?}: {result:?}"
                );
            }
        }
    }

    /// What one group holds at the chunk bound: the manifests' chunk lists, the sorted keys and
    /// the packs, each a fixed size a chunk, so the bound of 262,144 chunks is a figure that a
    /// size of a type changes (the backlog and the threat model state it).
    #[test]
    fn a_group_at_its_chunk_bound_holds_what_the_text_says() {
        let per_chunk = std::mem::size_of::<ManifestChunk>()
            + std::mem::size_of::<[u8; DATA_KEY_LEN]>()
            + std::mem::size_of::<PackId>();
        assert!(per_chunk <= 150, "{per_chunk} bytes a chunk");
        let bytes = per_chunk * GROUP_CHUNKS;
        assert!(bytes <= 40 << 20, "{} MiB at the bound", bytes >> 20);
    }
}

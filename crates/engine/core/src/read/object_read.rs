//! Reading one object version: manifest first, then its chunks, then the whole-object check.

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::mac::Mac;
use crypthix_types::format_error::FormatError;

use crate::blob::{BlobContext, ChunkEntry, ChunkKeys, MetaKind, ObjectOpener, OpenedChunk};
use crate::compress::Decompressor;
use crate::error::ReadError;
use crate::index::FileEntry;
use crate::manifest::{Manifest, ManifestChunk, ManifestKeys, ManifestSigner, open_manifest};
use crate::pack::LocKey;
use crate::read::{MANIFEST_LOC_KIND, VaultReader, check_chunk_lengths};
use crate::table::{
    BackendShards, BlobRef, IndirectSource, LocatedRef, LocatedSource, LocationEntry,
};
use crate::tree::TreeReader;
use crypthix_crypto::label::HashLabel;
use crypthix_types::id::BlobId;

type Locations<'a> =
    TreeReader<'a, LocationEntry, LocatedRef, LocatedSource<'a, 'a, BackendShards<'a>>>;

/// One chunk's plaintext, in protected memory.
///
/// The chunk is authentic: its commitment, tag, padding, frame and keyed blob ID passed
/// (FS-56) and it is the chunk the signed manifest lists at this place. The object it belongs to
/// is **not complete and not trusted as a whole** until [`ObjectRead::finish`] returns
/// [`ReadComplete`]: a read that ends early, or whose `plaintext_mac` fails (FS-69), returns an
/// error there, and whatever a caller did with earlier chunks must be discarded.
#[must_use]
pub struct ChunkPlaintext(OpenedChunk);

impl ChunkPlaintext {
    /// The chunk's bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The chunk's length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the chunk is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for ChunkPlaintext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkPlaintext")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

/// What a finished read proves: every chunk of the version was read in order, each authentic,
/// and the plaintext of all of them has the manifest's `plaintext_mac` (FS-69).
#[non_exhaustive]
#[must_use]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ReadComplete {
    /// The bytes of the object.
    pub plaintext_len: u64,
    /// The chunks of the object.
    pub chunks: u64,
}

/// A read of one object version, chunk by chunk. At most one chunk of plaintext is held by the
/// reader at a time, whatever the size of the file.
///
/// Every failure is an error and the reader then stays failed: it never yields a short, partial
/// or stale chunk as if it were complete. Dropping it, after an error or before the end, wipes
/// the decompressor's memory.
#[must_use]
pub struct ObjectRead<'a> {
    reader: &'a VaultReader<'a>,
    locations: Locations<'a>,
    keys: ChunkKeys,
    manifest: Manifest,
    decompressor: Decompressor,
    mac: Mac,
    next: usize,
    failed: bool,
}

impl<'a> ObjectRead<'a> {
    pub(crate) fn open(
        reader: &'a VaultReader<'a>,
        file: &FileEntry,
        signers: &[ManifestSigner<'_>],
    ) -> Result<Self, ReadError> {
        let dek = reader.dek(&file.object_id, &file.manifest_ref.dek_id)?;
        let context = BlobContext::new(
            *reader.ring.vault_id(),
            file.object_id,
            file.manifest_ref.dek_id,
        );
        let manifest_keys = ManifestKeys::derive(&dek.key, &dek.salt, context)?;
        let mut locations = reader.location_tree()?;
        let loc_key = LocKey::meta(MANIFEST_LOC_KIND, &file.manifest_ref.blob_id)?;
        let sealed = IndirectSource::new(
            reader.packs(),
            MetaKind::Index,
            &mut locations,
            &reader.table,
        )
        .read(&loc_key)?;
        // The hash is checked before the blob is decrypted (FS-58).
        let reference = BlobRef::new(file.manifest_ref.blob_id, file.manifest_ref.blob_hash, None);
        if !reference.matches(&sealed) {
            return Err(FormatError::Binding.into());
        }
        let manifest = open_with_any(
            &manifest_keys,
            signers,
            file.object_version,
            &file.manifest_ref.blob_id,
            &sealed,
        )?;
        file.check_manifest(
            &manifest,
            &file.manifest_ref.blob_id,
            &file.manifest_ref.blob_hash,
        )?;
        // The whole chunk list is checked before any chunk is fetched (FS-93).
        for chunk in &manifest.chunks {
            check_chunk_lengths(chunk)?;
        }
        let keys = ChunkKeys::derive(&dek.key, &dek.salt, context)?;
        Ok(Self {
            reader,
            locations,
            keys,
            mac: manifest_keys.plaintext_mac(),
            manifest,
            decompressor: Decompressor::new(),
            next: 0,
            failed: false,
        })
    }

    /// The verified manifest.
    #[must_use]
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The next chunk, or `None` after the last. The chunk is authentic but the object is not
    /// complete until [`finish`](Self::finish) passes.
    ///
    /// # Errors
    ///
    /// The first failed check of the chunk: its location, its pack, its length and hash against
    /// the manifest, then the checks of FS-56. A later call returns the same kind of failure.
    pub fn next_chunk(&mut self) -> Result<Option<ChunkPlaintext>, ReadError> {
        if self.failed {
            return Err(FormatError::ChunkList.into());
        }
        let Some(chunk) = self.manifest.chunks.get(self.next).copied() else {
            return Ok(None);
        };
        match self.read_chunk(&chunk) {
            Ok(opened) => {
                self.mac.update(opened.as_slice());
                self.next += 1;
                Ok(Some(ChunkPlaintext(opened)))
            }
            Err(error) => {
                self.failed = true;
                self.decompressor.wipe();
                Err(error)
            }
        }
    }

    fn read_chunk(&mut self, chunk: &ManifestChunk) -> Result<OpenedChunk, ReadError> {
        let loc_key = LocKey::data(&self.manifest.object_id, &chunk.blob_id);
        let sealed = IndirectSource::new(
            self.reader.packs(),
            MetaKind::Index,
            &mut self.locations,
            &self.reader.table,
        )
        .read_of_len(&loc_key, chunk.ct_len)?;
        // The blob the pack gave must be the one the signed list names, by length and hash.
        if u64::try_from(sealed.len()) != Ok(chunk.ct_len)
            || hash::hash(HashLabel::Blob, &sealed) != chunk.ct_hash
        {
            return Err(FormatError::Binding.into());
        }
        let count = self.manifest.chunks.len() as u64;
        let opener = ObjectOpener::new(&self.keys, self.manifest.class, count);
        opener.open(
            &mut self.decompressor,
            &ChunkEntry::new(chunk.blob_id, chunk.plain_len),
            &sealed,
        )
    }

    /// Ends the read: every chunk must have been read and the MAC of their plaintext must be the
    /// manifest's `plaintext_mac` (FS-69). Only then is the object complete.
    ///
    /// # Errors
    ///
    /// `ChunkList` if chunks are left or the reader failed, `Signature` if the MAC differs (the
    /// plaintext does not belong to the version the manifest signs).
    pub fn finish(mut self) -> Result<ReadComplete, ReadError> {
        self.decompressor.wipe();
        if self.failed || self.next != self.manifest.chunks.len() {
            return Err(FormatError::ChunkList.into());
        }
        let computed: Hash32 = self.mac.finalize();
        // Hash32 compares in constant time (FS-15).
        if computed != self.manifest.plaintext_mac {
            return Err(FormatError::Signature.into());
        }
        Ok(ReadComplete {
            plaintext_len: self.manifest.plaintext_len,
            chunks: self.next as u64,
        })
    }
}

impl Drop for ObjectRead<'_> {
    fn drop(&mut self) {
        // Said twice on purpose: the decompressor frees its context (wiped on free) when the
        // field drops after this, so a test cannot tell this call from its absence (removing it
        // passes every test); `tests/wipe.rs` pins the result, that nothing of a read stays in
        // zstd's memory when a reader is dropped early, whichever of the two does it.
        self.decompressor.wipe();
    }
}

/// Opens the manifest under the signer whose key the envelope names: a signer that is not the
/// author is `Binding`, so the next one is tried; none left is `Binding`.
fn open_with_any(
    keys: &ManifestKeys,
    signers: &[ManifestSigner<'_>],
    object_version: u64,
    blob_id: &BlobId,
    sealed: &[u8],
) -> Result<Manifest, ReadError> {
    let mut last = ReadError::Format(FormatError::Binding);
    for signer in signers {
        match open_manifest(keys, signer, object_version, blob_id, sealed) {
            Ok(manifest) => return Ok(manifest),
            Err(error @ ReadError::Format(FormatError::Binding)) => last = error,
            Err(other) => return Err(other),
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    //! Inputs the public API cannot build: a store written by a real commit, then one field of the
    //! manifest or of the index entry the reader holds made wrong, so each check is reached with
    //! every check before it passing.

    use crypthix_testkit::MemoryBackend;
    use crypthix_types::backend::ReadMode;

    use super::*;
    use crate::blob::ObjectClass;
    use crate::index::EntryKind;
    use crate::root::LastAccepted;
    use crate::test_vault::{TestVault, committed, noise, put_owned};
    use crate::write::Base;

    /// Runs `body` on the reader of a file of about a dozen chunks and its index entry.
    fn with_file(body: impl FnOnce(ObjectRead<'_>, FileEntry, &VaultReader<'_>)) {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let root = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put_owned("f", ObjectClass::Ordinary, noise(3 << 20, 1))],
                )
                .expect("commits"),
        );
        let opened = vault.open_root(&root, &LastAccepted::Nothing);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            crate::read::TreeRoots::from(&opened),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let entry = reader.entry(b"f").expect("reads").expect("there");
        let EntryKind::File(file) = *entry.kind() else {
            panic!("a file")
        };
        let verifying = vault.signer.verifying_key();
        let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
        let read = reader.open_file(&file, &signers).expect("opens");
        assert!(read.manifest.chunks.len() > 3, "several chunks");
        body(read, file, &reader);
    }

    fn open_with(file: &FileEntry, reader: &VaultReader<'_>) -> Result<(), ReadError> {
        let vault = TestVault::new();
        let verifying = vault.signer.verifying_key();
        let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
        reader.open_file(file, &signers).map(|_| ())
    }

    #[test]
    fn finish_before_the_last_chunk_is_a_chunk_list_error() {
        with_file(|mut read, _, _| {
            let _first = read.next_chunk().expect("reads").expect("a chunk");
            let error = read.finish();
            assert_eq!(error, Err(ReadError::Format(FormatError::ChunkList)));
        });
    }

    #[test]
    fn a_mac_that_is_not_the_manifests_fails_the_finish_with_signature() {
        with_file(|mut read, _, _| {
            read.manifest.plaintext_mac = hash::hash(HashLabel::Blob, b"another plaintext");
            while read.next_chunk().expect("reads").is_some() {}
            assert_eq!(
                read.finish(),
                Err(ReadError::Format(FormatError::Signature))
            );
        });
    }

    #[test]
    fn a_whole_read_finishes_with_its_counts() {
        with_file(|mut read, _, _| {
            let mut total = 0u64;
            while let Some(chunk) = read.next_chunk().expect("reads") {
                total += chunk.len() as u64;
            }
            let chunks = read.manifest.chunks.len() as u64;
            assert_eq!(
                read.finish(),
                Ok(ReadComplete {
                    plaintext_len: total,
                    chunks
                })
            );
        });
    }

    #[test]
    fn a_chunk_whose_hash_is_not_the_manifests_is_binding_and_the_reader_stays_failed() {
        with_file(|mut read, _, _| {
            read.manifest.chunks[1].ct_hash = hash::hash(HashLabel::Blob, b"not the blob");
            assert!(read.next_chunk().expect("the first is right").is_some());
            let error = read.next_chunk().map(|_| ());
            assert_eq!(error, Err(ReadError::Format(FormatError::Binding)));
            // The next call is not another try at the chunk: the reader is failed.
            let again = read.next_chunk().map(|_| ());
            assert_eq!(again, Err(ReadError::Format(FormatError::ChunkList)));
            assert_eq!(
                read.finish(),
                Err(ReadError::Format(FormatError::ChunkList))
            );
        });
    }

    #[test]
    fn a_signed_length_that_is_not_the_blobs_is_binding() {
        with_file(|mut read, _, _| {
            read.manifest.chunks[0].ct_len += 1;
            let error = read.next_chunk().map(|_| ());
            assert_eq!(error, Err(ReadError::Format(FormatError::Binding)));
        });
    }

    #[test]
    fn a_manifest_hash_that_is_not_the_index_entry_is_binding_before_anything_is_decrypted() {
        with_file(|_, mut file, reader| {
            file.manifest_ref.blob_hash = hash::hash(HashLabel::Blob, b"another manifest");
            // A wrong version too: were the hash not checked first, the AAD would make the open
            // fail with `Decrypt`.
            file.object_version += 1;
            assert_eq!(
                open_with(&file, reader),
                Err(ReadError::Format(FormatError::Binding))
            );
        });
    }

    #[test]
    fn a_manifest_that_is_not_the_index_entry_is_binding() {
        // A class that the signed manifest does not have: everything before the binding passes.
        with_file(|_, mut file, reader| {
            file.class = ObjectClass::Secret;
            assert_eq!(
                open_with(&file, reader),
                Err(ReadError::Format(FormatError::Binding))
            );
        });
    }
}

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
        // The whole chunk list is checked before any chunk is fetched (F-013, FS-93).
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

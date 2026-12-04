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
use crate::read::read_ahead::{self, Ended, Inputs, ParallelStop};
use crate::read::{MANIFEST_LOC_KIND, VaultReader, check_chunk_lengths};
use crate::table::{
    BackendShards, BlobRef, Dek, IndirectSource, KeyEntry, LocatedRef, LocatedSource, LocationEntry,
};
use crate::tree::TreeReader;
use crypthix_crypto::label::HashLabel;
use crypthix_types::id::{BlobId, PackId};

pub(super) type Locations<'a> =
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
    /// The most chunks that were fetched and not yet handed over at one time: 1 for a read one
    /// chunk at a time, at most the window of [`ObjectRead::read_ahead`] for a read ahead.
    pub peak_in_flight: usize,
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
    /// The pack of each chunk, found beforehand in key order by a batch (the final check of a
    /// commit); `None` looks each chunk up in the location tree as it is read.
    chunk_packs: Option<Vec<PackId>>,
}

impl<'a> ObjectRead<'a> {
    pub(crate) fn open(
        reader: &'a VaultReader<'a>,
        file: &FileEntry,
        signers: &[ManifestSigner<'_>],
    ) -> Result<Self, ReadError> {
        let dek = reader.dek(&file.object_id, &file.manifest_ref.dek_id)?;
        let mut locations = reader.location_tree()?;
        let loc_key = LocKey::meta(MANIFEST_LOC_KIND, &file.manifest_ref.blob_id)?;
        let sealed = IndirectSource::new(
            reader.packs(),
            MetaKind::Index,
            &mut locations,
            &reader.table,
        )
        .read(&loc_key)?;
        let manifest = check_manifest(reader, file, signers, &dek, &sealed)?;
        Self::start(reader, file, &dek, manifest, locations, None)
    }

    /// Opens the manifest of `file` from a DEK entry and a pack that a batch found beforehand:
    /// every check of [`open`](Self::open), after the lookups. Returns the verified manifest only.
    pub(crate) fn open_manifest_found(
        reader: &VaultReader<'_>,
        file: &FileEntry,
        signers: &[ManifestSigner<'_>],
        entry: &KeyEntry,
        manifest_pack: &PackId,
    ) -> Result<Manifest, ReadError> {
        let dek = unwrap_entry(reader, entry)?;
        let loc_key = LocKey::meta(MANIFEST_LOC_KIND, &file.manifest_ref.blob_id)?;
        let packs = reader.packs();
        let record = reader
            .table
            .record(manifest_pack, &packs)?
            .ok_or(FormatError::MissingKey)?;
        let sealed = packs.blob(&record, &loc_key, None)?;
        check_manifest(reader, file, signers, &dek, &sealed)
    }

    /// Resumes a read whose manifest [`open_manifest_found`](Self::open_manifest_found) opened
    /// and whose chunks a batch located: `chunk_packs` holds the pack of each chunk, in order.
    pub(crate) fn resume(
        reader: &'a VaultReader<'a>,
        file: &FileEntry,
        entry: &KeyEntry,
        manifest: Manifest,
        chunk_packs: Vec<PackId>,
    ) -> Result<Self, ReadError> {
        if chunk_packs.len() != manifest.chunks.len() {
            return Err(FormatError::ChunkList.into());
        }
        let dek = unwrap_entry(reader, entry)?;
        let locations = reader.location_tree()?;
        Self::start(reader, file, &dek, manifest, locations, Some(chunk_packs))
    }

    fn start(
        reader: &'a VaultReader<'a>,
        file: &FileEntry,
        dek: &Dek,
        manifest: Manifest,
        locations: Locations<'a>,
        chunk_packs: Option<Vec<PackId>>,
    ) -> Result<Self, ReadError> {
        let context = BlobContext::new(
            *reader.ring.vault_id(),
            file.object_id,
            file.manifest_ref.dek_id,
        );
        let manifest_keys = ManifestKeys::derive(&dek.key, &dek.salt, context)?;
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
            chunk_packs,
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

    /// Chunk number `index`, authentic as [`next_chunk`](Self::next_chunk) makes it, without
    /// reading the chunks before it. It is not a step of the sequential read: the whole-object
    /// check ([`finish`](Self::finish)) is not fed by it, so a caller that reads by range has
    /// each chunk's checks (its seal, its keyed blob ID and its place in the signed chunk list,
    /// FS-56, FS-67) and no check of the whole object.
    ///
    /// # Errors
    ///
    /// `ChunkList` for an `index` past the last chunk, else the first failed check of the chunk.
    pub fn chunk_at(&mut self, index: usize) -> Result<ChunkPlaintext, ReadError> {
        if self.failed {
            return Err(FormatError::ChunkList.into());
        }
        let chunk = self
            .manifest
            .chunks
            .get(index)
            .copied()
            .ok_or(FormatError::ChunkList)?;
        let resume = self.next;
        self.next = index;
        let read = self.read_chunk(&chunk);
        self.next = resume;
        read.map(ChunkPlaintext).inspect_err(|_| {
            self.failed = true;
            self.decompressor.wipe();
        })
    }

    fn read_chunk(&mut self, chunk: &ManifestChunk) -> Result<OpenedChunk, ReadError> {
        let sealed = self.fetch_sealed(self.next, chunk)?;
        let count = self.manifest.chunks.len() as u64;
        let opener = ObjectOpener::new(&self.keys, self.manifest.class, count);
        opener.open(
            &mut self.decompressor,
            &ChunkEntry::new(chunk.blob_id, chunk.plain_len),
            &sealed,
        )
    }

    /// The sealed bytes of chunk number `index`: its pack through the location tree and the pack
    /// reader (every check of the pack and of its header entry), and the blob's length and hash
    /// against the signed list. Nothing is decrypted.
    fn fetch_sealed(&mut self, index: usize, chunk: &ManifestChunk) -> Result<Vec<u8>, ReadError> {
        fetch_sealed_from(
            self.reader,
            &mut self.locations,
            self.chunk_packs.as_deref(),
            &self.manifest.object_id,
            index,
            chunk,
        )
    }

    /// Reads every chunk that is left, in order, opening them on `threads` threads while this
    /// one fetches the next packs, and hands each chunk's plaintext to `sink` in order. At most
    /// `window` chunks are in flight at once (fetched and waiting, being opened, or opened and
    /// waiting for their turn), so the memory is `window` chunks of at most 1 MiB of plaintext
    /// and of sealed bytes, whatever the size of the file. Then [`finish`](Self::finish).
    ///
    /// Every chunk passes every check of [`next_chunk`](Self::next_chunk) before `sink` sees any
    /// byte of it; they are checked by the thread that opens them and handed over in order, and
    /// the plaintext MAC is fed in order from what the sink was given. The first failure, in
    /// chunk order, is the error: no later chunk is handed over, queued work is dropped and the
    /// threads end before this returns. A `sink` that fails stops the read the same way, with
    /// its own error. `threads` of 0 or 1 reads on this thread alone.
    ///
    /// # Errors
    ///
    /// [`ParallelStop::Read`] with the first failed check, or [`ParallelStop::Sink`] with the
    /// sink's error.
    pub fn read_ahead<E>(
        mut self,
        threads: usize,
        window: usize,
        mut sink: impl FnMut(&[u8]) -> Result<(), E> + Send,
    ) -> Result<ReadComplete, ParallelStop<E>>
    where
        E: Send,
    {
        let total = self.manifest.chunks.len();
        let (threads, window) = (threads.max(1), window.max(1));
        if self.failed || self.next != 0 {
            return Err(ParallelStop::Read(FormatError::ChunkList.into()));
        }
        if self.chunk_packs.is_none() {
            self.chunk_packs = self.locate_all();
        }
        if threads == 1 {
            return self.read_serially(sink);
        }
        let mut peak = 0usize;
        let inputs = Inputs {
            reader: self.reader,
            locations: &mut self.locations,
            chunk_packs: self.chunk_packs.as_deref(),
            keys: &self.keys,
            manifest: &self.manifest,
            mac: &mut self.mac,
        };
        match read_ahead::run(inputs, threads, window, &mut peak, &|| {}, &mut sink) {
            Ok(()) => {
                self.next = total;
                let complete = self.finish().map_err(ParallelStop::Read)?;
                Ok(ReadComplete {
                    peak_in_flight: peak.max(1),
                    ..complete
                })
            }
            // The system refused a thread before anything was fetched: read on this one.
            Err(Ended::NoThreads) => self.read_serially(sink),
            Err(Ended::Stop(stop)) => {
                self.failed = true;
                self.decompressor.wipe();
                Err(stop)
            }
        }
    }

    /// The pack of every chunk, found in key order: the location keys of one object share their
    /// first 17 bytes, so its chunks lie together in the location tree and a run of lookups in
    /// key order reads each leaf once, where the chunks one at a time (their blob IDs are
    /// random) went back to the leaves again and again: 0.55 ms a chunk, which for a file of
    /// 1 GiB was the whole time of a read ahead. A location is not secret and only says which
    /// pack to read; every check of the pack and of the blob still runs for each chunk. `None`
    /// if any lookup fails or finds nothing: the chunks then look themselves up one at a time,
    /// so the first failure, in chunk order, is the same as ever.
    fn locate_all(&mut self) -> Option<Vec<PackId>> {
        let mut keys: Vec<(LocKey, usize)> = Vec::with_capacity(self.manifest.chunks.len());
        for (index, chunk) in self.manifest.chunks.iter().enumerate() {
            keys.push((
                LocKey::data(&self.manifest.object_id, &chunk.blob_id),
                index,
            ));
        }
        keys.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut packs: Vec<Option<PackId>> = vec![None; keys.len()];
        let mut leaf = None;
        for (key, index) in &keys {
            let pack = self
                .locations
                .lookup(key.as_bytes(), &mut leaf, |entry| {
                    entry.map(|entry| entry.pack_id)
                })
                .ok()??;
            packs[*index] = Some(pack);
        }
        packs.into_iter().collect()
    }

    /// Reads the chunks that are left on this thread, to `sink`, then finishes.
    fn read_serially<E>(
        mut self,
        mut sink: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<ReadComplete, ParallelStop<E>> {
        while let Some(chunk) = self.next_chunk().map_err(ParallelStop::Read)? {
            sink(chunk.as_slice()).map_err(ParallelStop::Sink)?;
        }
        self.finish().map_err(ParallelStop::Read)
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
            peak_in_flight: 1,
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

/// The sealed bytes of chunk number `index` of an object: its pack through the location tree (or
/// the pack a batch found) and the pack reader, every check of the pack and of its header entry,
/// then the blob's length and hash against the signed list. Nothing is decrypted.
fn fetch_sealed_from<'a>(
    reader: &VaultReader<'a>,
    locations: &mut Locations<'a>,
    chunk_packs: Option<&[PackId]>,
    object_id: &crypthix_types::id::ObjectId,
    index: usize,
    chunk: &ManifestChunk,
) -> Result<Vec<u8>, ReadError> {
    let sealed = fetch_blob_from(reader, locations, chunk_packs, object_id, index, chunk)?;
    check_sealed(chunk, &sealed)?;
    Ok(sealed)
}

/// The blob of chunk number `index` as its pack gives it, with the pack's own checks and the
/// length against the signed list, and no more: [`check_sealed`] is the hash.
fn fetch_blob_from<'a>(
    reader: &VaultReader<'a>,
    locations: &mut Locations<'a>,
    chunk_packs: Option<&[PackId]>,
    object_id: &crypthix_types::id::ObjectId,
    index: usize,
    chunk: &ManifestChunk,
) -> Result<Vec<u8>, ReadError> {
    let loc_key = LocKey::data(object_id, &chunk.blob_id);
    let sealed = if let Some(packs) = chunk_packs {
        // The pack was found by the batch; the pack is still read and checked here.
        let pack_id = packs.get(index).ok_or(FormatError::ChunkList)?;
        let packs = reader.packs();
        let record = reader
            .table
            .record(pack_id, &packs)?
            .ok_or(FormatError::MissingKey)?;
        packs.blob_of_len(&record, &loc_key, chunk.ct_len)?
    } else {
        IndirectSource::new(reader.packs(), MetaKind::Index, locations, &reader.table)
            .read_of_len(&loc_key, chunk.ct_len)?
    };
    Ok(sealed)
}

/// The blob the pack gave must be the one the signed list names, by length and hash.
pub(super) fn check_sealed(chunk: &ManifestChunk, sealed: &[u8]) -> Result<(), ReadError> {
    if u64::try_from(sealed.len()) != Ok(chunk.ct_len)
        || hash::hash(HashLabel::Blob, sealed) != chunk.ct_hash
    {
        return Err(FormatError::Binding.into());
    }
    Ok(())
}

/// The DEK a key-table entry wraps, opened under the epoch the entry names.
fn unwrap_entry(reader: &VaultReader<'_>, entry: &KeyEntry) -> Result<Dek, ReadError> {
    let key = reader.ring.get(entry.wrap_epoch)?.unwrap_dek(entry)?;
    Ok(Dek {
        key,
        salt: entry.dek_salt,
    })
}

/// The checks on a sealed manifest that every way of opening a file shares: its hash before it
/// is decrypted (FS-58), the signature and binding, the index entry, and every chunk length of
/// the list before any chunk is fetched (FS-93).
fn check_manifest(
    reader: &VaultReader<'_>,
    file: &FileEntry,
    signers: &[ManifestSigner<'_>],
    dek: &Dek,
    sealed: &[u8],
) -> Result<Manifest, ReadError> {
    let context = BlobContext::new(
        *reader.ring.vault_id(),
        file.object_id,
        file.manifest_ref.dek_id,
    );
    let manifest_keys = ManifestKeys::derive(&dek.key, &dek.salt, context)?;
    // The hash is checked before the blob is decrypted (FS-58).
    let reference = BlobRef::new(file.manifest_ref.blob_id, file.manifest_ref.blob_hash, None);
    if !reference.matches(sealed) {
        return Err(FormatError::Binding.into());
    }
    let manifest = open_with_any(
        &manifest_keys,
        signers,
        file.object_version,
        &file.manifest_ref.blob_id,
        sealed,
    )?;
    file.check_manifest(
        &manifest,
        &file.manifest_ref.blob_id,
        &file.manifest_ref.blob_hash,
    )?;
    for chunk in &manifest.chunks {
        check_chunk_lengths(chunk)?;
    }
    Ok(manifest)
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn finish_before_the_last_chunk_is_a_chunk_list_error() {
        with_file(|mut read, _, _| {
            let _first = read.next_chunk().expect("reads").expect("a chunk");
            let error = read.finish();
            assert_eq!(error, Err(ReadError::Format(FormatError::ChunkList)));
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
                    chunks,
                    peak_in_flight: 1,
                })
            );
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

    /// The checks of `next_chunk` hold for a read ahead too: a hash or a length that is not the
    /// manifest's is `Binding`, whichever worker meets it, and no byte of that chunk is handed on.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_read_ahead_refuses_a_chunk_whose_hash_or_length_is_not_the_manifests() {
        for change in 0..2 {
            with_file(|mut read, _, _| {
                if change == 0 {
                    read.manifest.chunks[2].ct_hash = hash::hash(HashLabel::Blob, b"not the blob");
                } else {
                    read.manifest.chunks[2].ct_len += 1;
                }
                let mut handed = 0usize;
                let result = read.read_ahead(4, 8, |_| {
                    handed += 1;
                    Ok::<(), ()>(())
                });
                assert!(
                    matches!(
                        result,
                        Err(ParallelStop::Read(ReadError::Format(FormatError::Binding)))
                    ),
                    "{result:?}"
                );
                assert!(handed <= 2, "{handed} chunks handed on before chunk 2");
            });
        }
    }

    /// The chunks of one pack are opened on every thread, not on the one that fetched the pack:
    /// the opening workers wait for each other at the first chunk each takes, so a read that
    /// gives the whole pack to one thread cannot pass them.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_chunks_of_one_pack_are_opened_on_several_threads() {
        use std::collections::HashSet;
        use std::sync::{Condvar, Mutex};
        use std::time::Duration;
        with_file(|read, _, _| {
            let packs: HashSet<_> = (0..read.manifest.chunks.len())
                .map(|index| {
                    let key = LocKey::data(
                        &read.manifest.object_id,
                        &read.manifest.chunks[index].blob_id,
                    );
                    let mut locations = read.reader.location_tree().expect("tree");
                    locations.pack_of(&key).expect("located")
                })
                .collect();
            assert_eq!(packs.len(), 1, "the file lies in one data pack");
            let seen = (Mutex::new(HashSet::new()), Condvar::new());
            let opening = || {
                let (set, wake) = &seen;
                let mut set = set.lock().expect("lock");
                set.insert(std::thread::current().id());
                wake.notify_all();
                // Wait for a second thread to take a chunk, or give up after a while.
                let _ = wake.wait_timeout_while(set, Duration::from_secs(10), |set| set.len() < 2);
            };
            let mut read = read;
            let inputs = Inputs {
                reader: read.reader,
                locations: &mut read.locations,
                chunk_packs: None,
                keys: &read.keys,
                manifest: &read.manifest,
                mac: &mut read.mac,
            };
            let mut peak = 0;
            let result =
                read_ahead::run(inputs, 4, 8, &mut peak, &opening, &mut |_| Ok::<(), ()>(()));
            assert!(result.is_ok(), "reads");
            let workers = seen.0.lock().expect("lock").len();
            assert!(
                workers >= 2,
                "{workers} thread opened the chunks of one pack"
            );
        });
    }

    /// The first failure in chunk order is the error, whichever thread meets it first: a chunk
    /// that fails its hash before a chunk whose location is missing is the one reported, as in a
    /// serial read.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_first_failure_in_chunk_order_is_the_error_even_if_a_later_chunk_cannot_be_found() {
        for (threads, window) in [(2, 16), (4, 16), (8, 64)] {
            with_file(|mut read, _, _| {
                assert!(read.manifest.chunks.len() > 10, "several chunks");
                read.manifest.chunks[3].ct_hash = hash::hash(HashLabel::Blob, b"not the blob");
                read.manifest.chunks[10].blob_id = BlobId::try_from_bytes([0xee; 32]).expect("id");
                let result = read.read_ahead(threads, window, |_| Ok::<(), ()>(()));
                assert!(
                    matches!(
                        result,
                        Err(ParallelStop::Read(ReadError::Format(FormatError::Binding)))
                    ),
                    "{threads} threads: {result:?}"
                );
            });
        }
    }

    /// A system that refuses threads is no panic: with none at all the read goes on this
    /// thread, and with some it is the same.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_system_that_refuses_threads_still_reads_the_file() {
        for allowed in [0, 1, 2, 3, 4, 5, 6] {
            with_file(|read, _, _| {
                let expect: u64 = read.manifest.plaintext_len;
                crate::spawn::allow_only(allowed);
                let mut got = 0u64;
                let result = read.read_ahead(4, 8, |bytes| {
                    got += bytes.len() as u64;
                    Ok::<(), ()>(())
                });
                crate::spawn::allow_all();
                let complete = result.expect("reads");
                assert_eq!((complete.plaintext_len, got), (expect, expect), "{allowed}");
            });
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_signed_length_that_is_not_the_blobs_is_binding() {
        with_file(|mut read, _, _| {
            read.manifest.chunks[0].ct_len += 1;
            let error = read.next_chunk().map(|_| ());
            assert_eq!(error, Err(ReadError::Format(FormatError::Binding)));
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

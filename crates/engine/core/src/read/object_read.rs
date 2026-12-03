//! Reading one object version: manifest first, then its chunks, then the whole-object check.

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::mac::Mac;
use crypthix_types::format_error::FormatError;

use crate::blob::{
    BlobContext, ChunkEntry, ChunkKeys, MetaKind, ObjectClass, ObjectOpener, OpenedChunk,
};
use crate::compress::Decompressor;
use crate::error::ReadError;
use crate::index::FileEntry;
use crate::manifest::{Manifest, ManifestChunk, ManifestKeys, ManifestSigner, open_manifest};
use crate::pack::LocKey;
use crate::read::{MANIFEST_LOC_KIND, VaultReader, check_chunk_lengths};
use crate::table::{
    BackendShards, BlobRef, Dek, IndirectSource, KeyEntry, LocatedRef, LocatedSource,
    LocationEntry, PackCache,
};
use crate::tree::TreeReader;
use crypthix_crypto::label::HashLabel;
use crypthix_types::id::BlobId;
use crypthix_types::id::PackId;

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
    /// The most chunks that were fetched and not yet handed over at one time: 1 for a read one
    /// chunk at a time, at most the window of [`ObjectRead::read_ahead`] for a read ahead.
    pub peak_in_flight: usize,
}

/// Why [`ObjectRead::read_ahead`] stopped before the end.
#[non_exhaustive]
#[derive(Debug)]
pub enum ParallelStop<E> {
    /// A check of the read failed: the first failure in chunk order.
    Read(ReadError),
    /// The sink the caller gave failed.
    Sink(E),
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
        let record = reader
            .table
            .record(manifest_pack)
            .ok_or(FormatError::MissingKey)?;
        let sealed = reader.packs().blob(record, &loc_key, None)?;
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
        if threads == 1 {
            while let Some(chunk) = self.next_chunk().map_err(ParallelStop::Read)? {
                sink(chunk.as_slice()).map_err(ParallelStop::Sink)?;
            }
            return self.finish().map_err(ParallelStop::Read);
        }
        let mut peak = 0usize;
        let outcome = self.run_ahead(threads, window, total, &mut peak, &mut sink);
        match outcome {
            Ok(()) => {
                self.next = total;
                let complete = self.finish().map_err(ParallelStop::Read)?;
                Ok(ReadComplete {
                    peak_in_flight: peak.max(1),
                    ..complete
                })
            }
            Err(stop) => {
                self.failed = true;
                self.decompressor.wipe();
                Err(stop)
            }
        }
    }

    /// The pipeline of [`read_ahead`](Self::read_ahead): this thread fetches the packs and finds
    /// each chunk's sealed bytes (the pack cache and the location tree are not shared),
    /// `threads` workers check each blob's length and hash and open it, and one more thread puts
    /// the opened chunks in order, feeds the plaintext MAC and hands them to the sink. The
    /// fetching waits for a credit that the last thread gives back for each chunk it has handed
    /// over, so at most `window` chunks are in flight.
    fn run_ahead<E: Send>(
        &mut self,
        threads: usize,
        window: usize,
        total: usize,
        peak: &mut usize,
        sink: &mut (dyn FnMut(&[u8]) -> Result<(), E> + Send),
    ) -> Result<(), ParallelStop<E>> {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::mpsc;

        let stop = AtomicBool::new(false);
        let handed = AtomicUsize::new(0);
        let (done_tx, done_rx) = mpsc::channel::<Done>();
        let (credit_tx, credit_rx) = mpsc::channel::<()>();
        let (reader, locations, packs) = (
            self.reader,
            &mut self.locations,
            self.chunk_packs.as_deref(),
        );
        let mac = &mut self.mac;
        let shared = Shared {
            backend: reader.backend,
            mode: reader.mode,
            ring: reader.ring,
            table: &reader.table,
            keys: &self.keys,
            class: self.manifest.class,
            object_id: &self.manifest.object_id,
            chunks: &self.manifest.chunks,
            // A pack over its share is read and not kept: slower, never more memory.
            cache_bytes: PACK_AHEAD_BYTES / threads,
        };
        let (object_id, chunks) = (shared.object_id, shared.chunks);
        let mut fetch_error = None;
        let handing = std::thread::scope(|scope| {
            let mut queues = Vec::with_capacity(threads);
            for _ in 0..threads {
                let (queue_tx, queue) = mpsc::sync_channel::<Job>(window);
                queues.push(queue_tx);
                let (done, stop, shared) = (done_tx.clone(), &stop, &shared);
                scope.spawn(move || open_worker(&queue, &done, stop, shared));
            }
            drop(done_tx);
            let (handed, stop_flag) = (&handed, &stop);
            let deliverer = scope.spawn(move || {
                let outcome = hand_over_in_order(&done_rx, total, mac, sink, &credit_tx, handed);
                // However it ended, the fetching and the workers are told to stop.
                stop_flag.store(true, Ordering::Relaxed);
                outcome
            });
            let (mut sent, mut credits) = (0usize, window);
            while sent < total {
                if credits == 0 {
                    // The credit of a chunk handed over; none comes if the hand-over ended.
                    if credit_rx.recv().is_err() {
                        break;
                    }
                    credits += 1;
                }
                while credit_rx.try_recv().is_ok() {
                    credits += 1;
                }
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                match locate_chunk(reader, locations, packs, object_id, sent, &chunks[sent]) {
                    Ok((pack_id, pack_seq)) => {
                        // The chunks of one pack go to one worker, which keeps the pack.
                        let worker = usize::try_from(pack_seq % threads as u64).unwrap_or(0);
                        if queues[worker].send((sent, pack_id)).is_err() {
                            break;
                        }
                        sent += 1;
                        credits -= 1;
                        *peak = (*peak).max(sent - handed.load(Ordering::Relaxed));
                    }
                    Err(error) => {
                        fetch_error = Some(error);
                        stop.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
            // No more jobs: the workers end, then the hand-over sees the results end.
            drop(queues);
            deliverer.join()
        });
        match handing {
            Ok(Ok(())) => Ok(()),
            // A failure the hand-over met (a chunk that failed a check, a sink that failed) comes
            // before any failure of the fetching, which is for a later chunk.
            Ok(Err(Some(stop))) => Err(stop),
            Ok(Err(None)) | Err(_) => Err(ParallelStop::Read(
                fetch_error.unwrap_or_else(|| FormatError::ChunkList.into()),
            )),
        }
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

/// How many bytes of verified packs the workers of a read ahead keep in all, shared equally
/// (two packs of 4 MiB each at 8 threads).
const PACK_AHEAD_BYTES: usize = 64 * 1024 * 1024;

/// The pack that holds chunk number `index` (from the batch or the location tree) and its
/// sequence number in the pack table; nothing is read from the pack.
fn locate_chunk<'a>(
    reader: &VaultReader<'a>,
    locations: &mut Locations<'a>,
    chunk_packs: Option<&[PackId]>,
    object_id: &crypthix_types::id::ObjectId,
    index: usize,
    chunk: &ManifestChunk,
) -> Result<(PackId, u64), ReadError> {
    let pack_id = if let Some(packs) = chunk_packs {
        *packs.get(index).ok_or(FormatError::ChunkList)?
    } else {
        locations.pack_of(&LocKey::data(object_id, &chunk.blob_id))?
    };
    let record = reader
        .table
        .record(&pack_id)
        .ok_or(FormatError::MissingKey)?;
    Ok((pack_id, record.pack_seq))
}

/// A chunk to open: its number and the pack that holds it.
type Job = (usize, PackId);
type Done = (usize, Result<OpenedChunk, ReadError>);

/// What every worker of a read ahead shares: the trees' readers and the keys, all read only.
struct Shared<'s> {
    backend: &'s dyn crypthix_types::backend::Backend,
    mode: crypthix_types::backend::ReadMode,
    ring: &'s crate::table::EpochKeyring,
    table: &'s crate::table::PackTable,
    keys: &'s ChunkKeys,
    class: ObjectClass,
    object_id: &'s crypthix_types::id::ObjectId,
    chunks: &'s [ManifestChunk],
    /// The bytes of verified packs each worker keeps.
    cache_bytes: usize,
}

/// One thread of [`ObjectRead::read_ahead`]: fetches the packs of the chunks it is given (every
/// check of the pack reader, on a cache of its own, so a pack is fetched and hashed once by the
/// worker that owns it), checks each blob's length and hash and opens it, until its queue ends.
/// The chunks of one pack all go to one worker.
fn open_worker(
    queue: &std::sync::mpsc::Receiver<Job>,
    done: &std::sync::mpsc::Sender<Done>,
    stop: &std::sync::atomic::AtomicBool,
    shared: &Shared<'_>,
) {
    let mut decompressor = Decompressor::new();
    let cache = PackCache::new(shared.cache_bytes);
    let packs = crate::table::PackReader::with_cache(
        shared.ring,
        BackendShards::new(shared.backend, shared.mode),
        &cache,
    );
    let count = shared.chunks.len() as u64;
    while let Ok((index, pack_id)) = queue.recv() {
        if stop.load(std::sync::atomic::Ordering::Relaxed) {
            continue;
        }
        let chunk = &shared.chunks[index];
        let result = shared
            .table
            .record(&pack_id)
            .ok_or_else(|| ReadError::from(FormatError::MissingKey))
            .and_then(|record| {
                let loc_key = LocKey::data(shared.object_id, &chunk.blob_id);
                let sealed = packs.blob_of_len(record, &loc_key, chunk.ct_len)?;
                check_sealed(chunk, &sealed)?;
                ObjectOpener::new(shared.keys, shared.class, count).open(
                    &mut decompressor,
                    &ChunkEntry::new(chunk.blob_id, chunk.plain_len),
                    &sealed,
                )
            });
        if done.send((index, result)).is_err() {
            break;
        }
    }
    decompressor.wipe();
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
        let record = reader
            .table
            .record(pack_id)
            .ok_or(FormatError::MissingKey)?;
        reader.packs().blob_of_len(record, &loc_key, chunk.ct_len)?
    } else {
        IndirectSource::new(reader.packs(), MetaKind::Index, locations, &reader.table)
            .read_of_len(&loc_key, chunk.ct_len)?
    };
    Ok(sealed)
}

/// The blob the pack gave must be the one the signed list names, by length and hash.
fn check_sealed(chunk: &ManifestChunk, sealed: &[u8]) -> Result<(), ReadError> {
    if u64::try_from(sealed.len()) != Ok(chunk.ct_len)
        || hash::hash(HashLabel::Blob, sealed) != chunk.ct_hash
    {
        return Err(FormatError::Binding.into());
    }
    Ok(())
}

/// The last thread of [`ObjectRead::read_ahead`]: takes the opened chunks as they come, puts them
/// in order, feeds the plaintext MAC and hands each to the sink, then gives its credit back.
/// `Err(None)` means the results ended before the last chunk (the fetching failed or stopped).
fn hand_over_in_order<E>(
    done: &std::sync::mpsc::Receiver<Done>,
    total: usize,
    mac: &mut Mac,
    sink: &mut (dyn FnMut(&[u8]) -> Result<(), E> + Send),
    credits: &std::sync::mpsc::Sender<()>,
    handed: &std::sync::atomic::AtomicUsize,
) -> Result<(), Option<ParallelStop<E>>> {
    let mut pending = std::collections::BTreeMap::new();
    let mut next = 0usize;
    while next < total {
        let Ok((index, opened)) = done.recv() else {
            return Err(None);
        };
        pending.insert(index, opened);
        while let Some(opened) = pending.remove(&next) {
            let chunk = opened.map_err(|error| Some(ParallelStop::Read(error)))?;
            mac.update(chunk.as_slice());
            sink(chunk.as_slice()).map_err(|error| Some(ParallelStop::Sink(error)))?;
            next += 1;
            handed.store(next, std::sync::atomic::Ordering::Relaxed);
            // The fetching may already have ended; nothing is lost then.
            let _ = credits.send(());
        }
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
                    chunks,
                    peak_in_flight: 1,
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

    /// The checks of `next_chunk` hold for a read ahead too: a hash or a length that is not the
    /// manifest's is `Binding`, whichever worker meets it, and no byte of that chunk is handed on.
    #[test]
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

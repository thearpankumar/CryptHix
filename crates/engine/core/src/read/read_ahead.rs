//! The pipeline of [`ObjectRead::read_ahead`](super::ObjectRead::read_ahead): chunks fetched,
//! opened and handed over on several threads, every check kept.
//!
//! Three kinds of thread, joined by channels. The caller's thread finds each chunk's pack and
//! gives the chunk to the fetch worker that owns that pack (by the pack's sequence number), which
//! keeps verified packs in a cache of its own, so a pack is fetched and hashed once, and passes
//! the chunk's sealed bytes, checked against the signed length and hash, to a shared queue. The
//! open workers take from that queue whichever chunk comes next, so the opening (the AEAD, the
//! decompression) is spread by chunk and not by pack: the chunks of one pack are opened on every
//! thread. One more thread puts the opened chunks in order, feeds the plaintext MAC and hands
//! them to the sink, and gives a credit back for each; the caller waits for a credit before it
//! finds the next chunk, so at most `window` chunks are in flight.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use crypthix_crypto::mac::Mac;
use crypthix_types::backend::{Backend, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ObjectId, PackId};

use crate::blob::{ChunkEntry, ChunkKeys, ObjectClass, ObjectOpener, OpenedChunk};
use crate::compress::Decompressor;
use crate::error::ReadError;
use crate::manifest::{Manifest, ManifestChunk};
use crate::pack::LocKey;
use crate::read::VaultReader;
use crate::read::object_read::{Locations, check_sealed};
use crate::spawn;
use crate::table::{BackendShards, EpochKeyring, PackCache, PackReader, PackTable};

/// Why [`ObjectRead::read_ahead`](super::ObjectRead::read_ahead) stopped before the end.
#[non_exhaustive]
#[derive(Debug)]
pub enum ParallelStop<E> {
    /// A check of the read failed: the first failure in chunk order.
    Read(ReadError),
    /// The sink the caller gave failed.
    Sink(E),
}

/// Why [`run`] ended without the whole object.
pub(super) enum Ended<E> {
    /// The read stopped, with the error to give.
    Stop(ParallelStop<E>),
    /// The system refused a thread before any chunk was fetched: nothing was handed to the sink
    /// and the caller reads on its own thread.
    NoThreads,
}

/// What `run` reads from: the parts of an `ObjectRead` the threads need.
pub(super) struct Inputs<'r, 'a> {
    pub(super) reader: &'r VaultReader<'a>,
    pub(super) locations: &'r mut Locations<'a>,
    /// The pack of each chunk, if a batch found them.
    pub(super) chunk_packs: Option<&'r [PackId]>,
    pub(super) keys: &'r ChunkKeys,
    pub(super) manifest: &'r Manifest,
    pub(super) mac: &'r mut Mac,
}

/// How many bytes of verified packs the fetch workers of a read ahead keep in all, shared equally
/// (two packs of 4 MiB each at four workers).
const PACK_AHEAD_BYTES: usize = 64 * 1024 * 1024;

/// A chunk to fetch: its number and the pack that holds it.
type Job = (usize, PackId);
/// A chunk's sealed bytes, checked against the signed length and hash, waiting to be opened.
type Sealed = (usize, Vec<u8>);
/// A chunk opened, or the first check it failed.
type Done = (usize, Result<OpenedChunk, ReadError>);

/// What every worker shares: the readers' parts and the keys, all read only.
struct Shared<'s> {
    backend: &'s dyn Backend,
    mode: ReadMode,
    ring: &'s EpochKeyring,
    table: &'s PackTable,
    keys: &'s ChunkKeys,
    class: ObjectClass,
    object_id: &'s ObjectId,
    chunks: &'s [ManifestChunk],
    /// The bytes of verified packs each fetch worker keeps.
    cache_bytes: usize,
    /// Called by an open worker after it takes a chunk and before it opens it (a test's view of
    /// which threads work).
    opening: &'s (dyn Fn() + Sync),
}

/// Reads every chunk of the object, in order, to `sink`. `threads` is the number of open workers;
/// half as many (at least one) fetch. `peak` takes the most chunks in flight.
pub(super) fn run<E: Send>(
    inputs: Inputs<'_, '_>,
    threads: usize,
    window: usize,
    peak: &mut usize,
    opening: &(dyn Fn() + Sync),
    sink: &mut (dyn FnMut(&[u8]) -> Result<(), E> + Send),
) -> Result<(), Ended<E>> {
    let Inputs {
        reader,
        locations,
        chunk_packs,
        keys,
        manifest,
        mac,
    } = inputs;
    let total = manifest.chunks.len();
    let fetchers = threads.div_ceil(2);
    let stop = AtomicBool::new(false);
    let handed = AtomicUsize::new(0);
    let (done_tx, done_rx) = mpsc::channel::<Done>();
    let (credit_tx, credit_rx) = mpsc::channel::<()>();
    let (open_tx, open_rx) = mpsc::channel::<Sealed>();
    let open_queue = Mutex::new(open_rx);
    let shared = Shared {
        backend: reader.backend,
        mode: reader.mode,
        ring: reader.ring,
        table: &reader.table,
        keys,
        class: manifest.class,
        object_id: &manifest.object_id,
        chunks: &manifest.chunks,
        // A pack over its share is read and not kept: slower, never more memory.
        cache_bytes: PACK_AHEAD_BYTES / fetchers,
        opening,
    };
    let outcome = thread::scope(|scope| {
        let mut queues = Vec::with_capacity(fetchers);
        let mut started = true;
        for _ in 0..fetchers {
            let (queue_tx, queue) = mpsc::channel::<Job>();
            let (open, done, shared, stop) = (open_tx.clone(), done_tx.clone(), &shared, &stop);
            started &= spawn::scoped(scope, move || {
                fetch_worker(&queue, &open, &done, stop, shared);
            })
            .is_ok();
            if !started {
                break;
            }
            queues.push(queue_tx);
        }
        drop(open_tx);
        for _ in 0..threads {
            if !started {
                break;
            }
            let (queue, done, shared, stop) = (&open_queue, done_tx.clone(), &shared, &stop);
            started &=
                spawn::scoped(scope, move || open_worker(queue, &done, stop, shared)).is_ok();
        }
        let (handed_ref, stop_flag) = (&handed, &stop);
        let deliverer = if started {
            let credit_tx = credit_tx;
            spawn::scoped(scope, move || {
                let outcome =
                    hand_over_in_order(&done_rx, total, mac, sink, &credit_tx, handed_ref);
                // However it ended, the fetching and the workers are told to stop.
                stop_flag.store(true, Ordering::Relaxed);
                outcome
            })
            .ok()
        } else {
            None
        };
        let Some(deliverer) = deliverer else {
            // Nothing was fetched or handed over: the workers see their queues end.
            stop.store(true, Ordering::Relaxed);
            return Err(Ended::NoThreads);
        };
        feed(
            Feeding {
                reader,
                locations,
                chunk_packs,
                manifest,
                queues: &queues,
                window,
                stop: &stop,
                handed: &handed,
                credits: &credit_rx,
                errors: &done_tx,
            },
            peak,
        );
        // No more jobs: the workers end, then the hand-over sees the results end.
        drop(queues);
        drop(done_tx);
        Ok(deliverer.join())
    })?;
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(Some(stop))) => Err(Ended::Stop(stop)),
        Ok(Err(None)) | Err(_) => Err(Ended::Stop(ParallelStop::Read(
            FormatError::ChunkList.into(),
        ))),
    }
}

/// What the caller's thread feeds the fetch workers from.
struct Feeding<'r, 'a> {
    reader: &'r VaultReader<'a>,
    locations: &'r mut Locations<'a>,
    chunk_packs: Option<&'r [PackId]>,
    manifest: &'r Manifest,
    queues: &'r [Sender<Job>],
    window: usize,
    stop: &'r AtomicBool,
    handed: &'r AtomicUsize,
    credits: &'r Receiver<()>,
    /// Where a failure to find a chunk goes, as that chunk's result.
    errors: &'r Sender<Done>,
}

/// Finds each chunk's pack and gives the chunk to the fetch worker that keeps the pack, while
/// fewer than `window` chunks are in flight.
fn feed(feeding: Feeding<'_, '_>, peak: &mut usize) {
    let Feeding {
        reader,
        locations,
        chunk_packs,
        manifest,
        queues,
        window,
        stop,
        handed,
        credits: credit_rx,
        errors,
    } = feeding;
    let total = manifest.chunks.len();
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
        match locate_chunk(
            reader,
            locations,
            chunk_packs,
            &manifest.object_id,
            sent,
            &manifest.chunks[sent],
        ) {
            Ok((pack_id, pack_seq)) => {
                // The chunks of one pack go to the worker that keeps the pack.
                let worker = usize::try_from(pack_seq % queues.len() as u64).unwrap_or(0);
                if queues[worker].send((sent, pack_id)).is_err() {
                    break;
                }
                sent += 1;
                credits -= 1;
                *peak = (*peak).max(sent - handed.load(Ordering::Relaxed));
            }
            Err(error) => {
                // The failure is this chunk's result, ordered with the others: a chunk before
                // it that fails a check is the first failure, as in a serial read.
                let _ = errors.send((sent, Err(error)));
                break;
            }
        }
    }
}

/// The pack that holds chunk number `index` (from the batch or the location tree) and its
/// sequence number in the pack table; nothing is read from the pack.
fn locate_chunk<'a>(
    reader: &VaultReader<'a>,
    locations: &mut Locations<'a>,
    chunk_packs: Option<&[PackId]>,
    object_id: &ObjectId,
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
        .record(&pack_id, &reader.packs())?
        .ok_or(FormatError::MissingKey)?;
    Ok((pack_id, record.pack_seq))
}

/// A fetch worker: fetches the packs of the chunks it is given (every check of the pack reader,
/// on a cache of its own), takes each chunk's sealed bytes out, checks their length and hash
/// against the signed list and passes them on to be opened, until its queue ends.
fn fetch_worker(
    queue: &Receiver<Job>,
    open: &Sender<Sealed>,
    done: &Sender<Done>,
    stop: &AtomicBool,
    shared: &Shared<'_>,
) {
    let cache = PackCache::new(shared.cache_bytes);
    let packs = PackReader::with_cache(
        shared.ring,
        BackendShards::new(shared.backend, shared.mode),
        &cache,
    );
    while let Ok((index, pack_id)) = queue.recv() {
        if stop.load(Ordering::Relaxed) {
            continue;
        }
        let chunk = &shared.chunks[index];
        let fetched = shared
            .table
            .record(&pack_id, &packs)
            .and_then(|record| record.ok_or_else(|| ReadError::from(FormatError::MissingKey)))
            .and_then(|record| {
                let loc_key = LocKey::data(shared.object_id, &chunk.blob_id);
                let sealed = packs.blob_of_len(&record, &loc_key, chunk.ct_len)?;
                check_sealed(chunk, &sealed)?;
                Ok(sealed)
            });
        let gone = match fetched {
            Ok(sealed) => open.send((index, sealed)).is_err(),
            Err(error) => done.send((index, Err(error))).is_err(),
        };
        if gone {
            break;
        }
    }
}

/// An open worker: takes whichever chunk is next from the shared queue and opens it (the AEAD,
/// the padding, the decompression, the keyed blob ID), until the queue ends.
fn open_worker(
    queue: &Mutex<Receiver<Sealed>>,
    done: &Sender<Done>,
    stop: &AtomicBool,
    shared: &Shared<'_>,
) {
    let mut decompressor = Decompressor::new();
    let count = shared.chunks.len() as u64;
    loop {
        // The lock is held while waiting: the others wait for the lock, and the next chunk goes
        // to whoever gets it. A poisoned lock means another worker panicked: end.
        let next = {
            let Ok(queue) = queue.lock() else { break };
            queue.recv()
        };
        let Ok((index, sealed)) = next else { break };
        if stop.load(Ordering::Relaxed) {
            continue;
        }
        (shared.opening)();
        let chunk = &shared.chunks[index];
        let result = ObjectOpener::new(shared.keys, shared.class, count).open(
            &mut decompressor,
            &ChunkEntry::new(chunk.blob_id, chunk.plain_len),
            &sealed,
        );
        if done.send((index, result)).is_err() {
            break;
        }
    }
    decompressor.wipe();
}

/// The last thread: takes the opened chunks as they come, puts them in order, feeds the
/// plaintext MAC and hands each to the sink, then gives its credit back. `Err(None)` means the
/// results ended before the last chunk (the threads stopped or ended early).
fn hand_over_in_order<E>(
    done: &Receiver<Done>,
    total: usize,
    mac: &mut Mac,
    sink: &mut (dyn FnMut(&[u8]) -> Result<(), E> + Send),
    credits: &Sender<()>,
    handed: &AtomicUsize,
) -> Result<(), Option<ParallelStop<E>>> {
    let mut pending = BTreeMap::new();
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
            handed.store(next, Ordering::Relaxed);
            // The fetching may already have ended; nothing is lost then.
            let _ = credits.send(());
        }
    }
    Ok(())
}

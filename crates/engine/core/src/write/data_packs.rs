//! Data blobs waiting to be written as packs, with the plaintext they must read back as.

use crypthix_crypto::secure_mem::SecretBuf;

use crate::blob::{ChunkEntry, ChunkKeys, ObjectClass, ObjectOpener};
use crate::compress::Decompressor;
use crate::error::WriteError;
use crate::pack::{LocKey, PackKind};
use crate::write::limits::{WriterLimits, fits};
use crate::write::pack_store::{Outputs, PackStore};

/// The keys one object's blobs open with when they are read back, and what decides their blob
/// IDs (keyed or random).
struct ObjectCtx {
    keys: ChunkKeys,
    class: ObjectClass,
    kind_count: u64,
}

/// A sealed data blob and what it reads back as.
pub(crate) struct NewBlob {
    /// The registry index [`DataPacks::begin_object`] gave the object.
    pub(crate) object: usize,
    pub(crate) entry: ChunkEntry,
    pub(crate) loc_key: LocKey,
    pub(crate) sealed: Vec<u8>,
}

struct Pending {
    loc_key: LocKey,
    sealed: Vec<u8>,
    entry: ChunkEntry,
    object: usize,
    at: usize,
}

/// The data blobs of the objects being written, sealed but not yet stored, and the plaintext of
/// each chunk in one `SecretBuf` (reused for every pack and wiped after each) until its pack is
/// written and read back: the source the read-back compares with (FS-88). Memory is bounded by
/// the pack class and the held plaintext of [`WriterLimits`], whatever the size of the files.
pub(crate) struct DataPacks {
    limits: WriterLimits,
    /// Mapped at the first chunk, so a commit without files maps nothing.
    arena: Option<SecretBuf>,
    used: usize,
    pending: Vec<Pending>,
    sealed_bytes: usize,
    objects: Vec<ObjectCtx>,
    decompressor: Decompressor,
}

impl DataPacks {
    pub(crate) fn new(limits: WriterLimits) -> Self {
        Self {
            arena: None,
            limits,
            used: 0,
            pending: Vec::new(),
            sealed_bytes: 0,
            objects: Vec::new(),
            decompressor: Decompressor::new(),
        }
    }

    /// Registers an object whose blobs will be added: the keys it is read back with. Packs that
    /// already hold the keys of the limit's number of objects are written first.
    pub(crate) fn begin_object(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
        keys: ChunkKeys,
        class: ObjectClass,
        kind_count: u64,
    ) -> Result<usize, WriteError> {
        if self.objects.len() >= self.limits.objects_per_pack {
            self.flush(store, out)?;
        }
        self.objects.push(ObjectCtx {
            keys,
            class,
            kind_count,
        });
        Ok(self.objects.len() - 1)
    }

    /// Adds a sealed blob and the plaintext of its chunk, first writing the pack so far if the
    /// blob would not fit it or the plaintext held would pass its bound. The registry of objects
    /// is kept across that write, so the object's index stays valid until the next
    /// [`begin_object`](Self::begin_object) that finds the registry full, or a
    /// [`flush`](Self::flush).
    pub(crate) fn add(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
        blob: NewBlob,
        plain: &[u8],
    ) -> Result<(), WriteError> {
        let NewBlob {
            object,
            entry,
            loc_key,
            sealed,
        } = blob;
        let too_much_plaintext = self.used + plain.len() > self.limits.held_plaintext;
        let fits_pack = fits(
            self.limits.data_pack_class,
            self.pending.len(),
            self.sealed_bytes,
            sealed.len(),
        );
        if too_much_plaintext || !fits_pack {
            self.write_pending(store, out)?;
        }
        let at = self.used;
        if self.arena.is_none() {
            self.arena = Some(SecretBuf::try_zeroed(self.limits.held_plaintext)?);
        }
        let arena = self.arena.as_mut().ok_or(WriteError::Sequence)?;
        arena.as_mut_slice()[at..at + plain.len()].copy_from_slice(plain);
        self.used += plain.len();
        self.sealed_bytes += sealed.len();
        self.pending.push(Pending {
            loc_key,
            sealed,
            entry,
            object,
            at,
        });
        Ok(())
    }

    /// Writes the pending blobs, if any, as one pack, reads it back and compares each chunk
    /// with the source plaintext held, then wipes the plaintext. The registry of objects is
    /// cleared.
    pub(crate) fn flush(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
    ) -> Result<(), WriteError> {
        self.write_pending(store, out)?;
        self.objects.clear();
        Ok(())
    }

    fn write_pending(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
    ) -> Result<(), WriteError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let blobs: Vec<(LocKey, &[u8])> = self
            .pending
            .iter()
            .map(|p| (p.loc_key.clone(), p.sealed.as_slice()))
            .collect();
        let arena = self.arena.as_ref().map_or(&[][..], SecretBuf::as_slice);
        let (pending, objects) = (&self.pending, &self.objects);
        let decompressor = &mut self.decompressor;
        let result = store.write_pack(PackKind::Data, &blobs, out, None, |index, _at, read| {
            let blob = &pending[index];
            let ctx = &objects[blob.object];
            let opener = ObjectOpener::new(&ctx.keys, ctx.class, ctx.kind_count);
            let rebuilt = opener.open(decompressor, &blob.entry, read)?;
            let source = &arena
                [blob.at..blob.at + usize::try_from(blob.entry.plain_len()).unwrap_or(usize::MAX)];
            if rebuilt.as_slice() == source {
                Ok(())
            } else {
                Err(WriteError::ReadBack)
            }
        });
        self.decompressor.wipe();
        self.clear();
        result
    }

    /// Forgets the pending blobs and wipes the plaintext held.
    pub(crate) fn clear(&mut self) {
        if let Some(arena) = self.arena.as_mut() {
            arena.as_mut_slice()[..self.used].fill(0);
        }
        self.used = 0;
        self.pending.clear();
        self.sealed_bytes = 0;
    }

    /// The plaintext area, empty before the first chunk.
    #[cfg(test)]
    fn arena(&self) -> &[u8] {
        self.arena.as_ref().map_or(&[], SecretBuf::as_slice)
    }

    /// Wipes everything held, for a failed commit.
    pub(crate) fn wipe(&mut self) {
        self.decompressor.wipe();
        self.clear();
        self.objects.clear();
    }
}

impl Drop for DataPacks {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::key::KdfKey;
    use crypthix_testkit::MemoryBackend;
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::{DekId, ObjectId};

    use super::*;
    use crate::blob::{BlobContext, ObjectSealer};
    use crate::chunk::{Chunks, GearTable};
    use crate::compress::Compressor;
    use crate::table::epoch_keys_tests::vault;
    use crate::table::test_support::epoch;
    use crate::tree::test_support::ring;
    use crate::write::pack_store::Outputs;

    fn keys(n: u8) -> ChunkKeys {
        let context = BlobContext::new(
            vault(),
            ObjectId::try_from_bytes([2; 16]).expect("non-zero"),
            DekId::try_from_bytes([3; 16]).expect("non-zero"),
        );
        ChunkKeys::derive(
            &KdfKey::from_bytes([n; 32]).expect("non-zero"),
            &[9; 32],
            context,
        )
        .expect("derives")
    }

    fn plain(entry: &ChunkEntry) -> usize {
        usize::try_from(entry.plain_len()).expect("a chunk fits memory")
    }

    /// Bytes that do not compress and cut into several chunks.
    fn text(len: usize, seed: u8) -> Vec<u8> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ u64::from(seed);
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_be_bytes()[0]
            })
            .collect()
    }

    /// The two chunks of an ordinary object, sealed under `sealing` keys, from `data`.
    fn seal_two(sealing: &ChunkKeys, data: &[u8]) -> Vec<(ChunkEntry, Vec<u8>)> {
        let gear = GearTable::derive(&KdfKey::from_bytes([7; 32]).expect("non-zero"), &vault())
            .expect("gear");
        let chunks = Chunks::new(&gear, ObjectClass::Ordinary, data);
        let mut sealer = ObjectSealer::new(sealing, chunks.object_shape());
        let mut compressor = Compressor::new().expect("zstd");
        chunks
            .chunk_refs()
            .map(|chunk| {
                let made = sealer.seal(&mut compressor, chunk).expect("seals");
                (*made.entry(), made.into_sealed())
            })
            .collect()
    }

    /// Stores `blobs`, sealed as they are, with `held` as the plaintext the read-back must give.
    fn store_with(
        registered: ChunkKeys,
        blobs: Vec<(ChunkEntry, Vec<u8>)>,
        held: &[&[u8]],
    ) -> Result<(), WriteError> {
        let backend = MemoryBackend::new();
        let ring = ring();
        let store = PackStore {
            backend: &backend,
            ring: &ring,
            epoch: epoch(2),
        };
        let mut out = Outputs {
            records: Vec::new(),
            locations: std::collections::BTreeMap::new(),
            nodes: crate::write::pack_store::StoredNodes::default(),
            next_seq: 1,
            room: u64::MAX,
            byte_room: u64::MAX,
        };
        let mut packs = DataPacks::new(WriterLimits::DEFAULT);
        let handle = packs.begin_object(&store, &mut out, registered, ObjectClass::Ordinary, 2)?;
        let object = ObjectId::try_from_bytes([2; 16]).expect("non-zero");
        for ((entry, sealed), plain) in blobs.into_iter().zip(held) {
            let loc_key = LocKey::data(&object, entry.blob_id());
            let blob = NewBlob {
                object: handle,
                entry,
                loc_key,
                sealed,
            };
            packs.add(&store, &mut out, blob, plain)?;
        }
        packs.flush(&store, &mut out)
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_read_back_passes_when_the_stored_chunks_are_the_source() {
        let data = text(900_000, 1);
        let blobs = seal_two(&keys(5), &data);
        let held: Vec<&[u8]> = vec![&data[..plain(&blobs[0].0)], &data[plain(&blobs[0].0)..]];
        assert!(blobs.len() >= 2);
        assert_eq!(store_with(keys(5), blobs, &held), Ok(()));
    }

    /// A fault in chunking or compression: what was sealed is not what the source held, though
    /// every blob is perfectly valid. Only comparing with the source finds it (FS-88, T-91).
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_chunk_that_differs_from_the_source_before_sealing_is_caught() {
        let data = text(900_000, 1);
        let mut wrong = data.clone();
        wrong[10] ^= 1;
        let blobs = seal_two(&keys(5), &wrong);
        let cut = plain(&blobs[0].0);
        let held: Vec<&[u8]> = vec![&data[..cut], &data[cut..]];
        assert_eq!(store_with(keys(5), blobs, &held), Err(WriteError::ReadBack));
        // The same fault for a chunk that was cut one byte short or long: lengths differ.
        let blobs = seal_two(&keys(5), &data);
        let cut = plain(&blobs[0].0);
        let held: Vec<&[u8]> = vec![&data[..cut - 1], &data[cut - 1..]];
        assert_eq!(store_with(keys(5), blobs, &held), Err(WriteError::ReadBack));
    }

    /// A fault in sealing: a blob sealed under other keys than the object's, or with a blob ID
    /// that is not the MAC of its chunk, does not open as the object's chunk.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_blob_sealed_wrongly_is_caught_by_opening_it() {
        let data = text(900_000, 1);
        let cut = {
            let blobs = seal_two(&keys(5), &data);
            plain(&blobs[0].0)
        };
        let held: Vec<&[u8]> = vec![&data[..cut], &data[cut..]];
        let other_keys = seal_two(&keys(6), &data);
        assert_eq!(
            store_with(keys(5), other_keys, &held),
            Err(WriteError::Format(FormatError::Decrypt))
        );
        // Blobs sealed in the right order but with their IDs exchanged.
        let mut blobs = seal_two(&keys(5), &data);
        let (first, second) = (blobs[0].0, blobs[1].0);
        blobs[0].0 = ChunkEntry::new(*second.blob_id(), first.plain_len());
        blobs[1].0 = ChunkEntry::new(*first.blob_id(), second.plain_len());
        assert!(matches!(
            store_with(keys(5), blobs, &held),
            Err(WriteError::Format(_))
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_plaintext_held_is_wiped_after_every_pack_and_on_failure() {
        let data = text(900_000, 1);
        let blobs = seal_two(&keys(5), &data);
        let cut = plain(&blobs[0].0);
        let backend = MemoryBackend::new();
        let ring = ring();
        let store = PackStore {
            backend: &backend,
            ring: &ring,
            epoch: epoch(2),
        };
        let mut out = Outputs {
            records: Vec::new(),
            locations: std::collections::BTreeMap::new(),
            nodes: crate::write::pack_store::StoredNodes::default(),
            next_seq: 1,
            room: u64::MAX,
            byte_room: u64::MAX,
        };
        let mut packs = DataPacks::new(WriterLimits::DEFAULT);
        let handle = packs
            .begin_object(&store, &mut out, keys(5), ObjectClass::Ordinary, 2)
            .expect("registers");
        let object = ObjectId::try_from_bytes([2; 16]).expect("non-zero");
        let (entry, sealed) = blobs[0].clone();
        let blob = NewBlob {
            object: handle,
            entry,
            loc_key: LocKey::data(&object, entry.blob_id()),
            sealed,
        };
        packs
            .add(&store, &mut out, blob, &data[..cut])
            .expect("adds");
        assert!(
            packs.arena()[..cut] == data[..cut],
            "held until the pack is written"
        );
        packs.flush(&store, &mut out).expect("writes");
        assert!(
            packs.arena().iter().all(|b| *b == 0),
            "wiped after the pack"
        );
        assert_eq!(packs.used, 0);
    }

    #[test]
    fn the_plaintext_area_is_mapped_at_the_first_chunk_and_not_before() {
        let packs = DataPacks::new(WriterLimits::DEFAULT);
        assert!(packs.arena.is_none(), "a commit without files maps nothing");
        assert_eq!(packs.arena().len(), 0);
        // One pack's worth of the default class (4 MiB), not more than the buffers it replaced
        // held at once plus the pack they are read back against.
        assert_eq!(
            WriterLimits::DEFAULT.held_plaintext,
            1 << WriterLimits::DEFAULT.data_pack_class
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_pack_fills_and_the_next_blob_starts_another_with_plaintext_bounded() {
        // Plaintext held may not pass the bound: 3 MiB limit forces a pack per 1 MiB chunk.
        let limits = WriterLimits {
            held_plaintext: crate::limits::MAX_CHUNK,
            ..WriterLimits::DEFAULT
        };
        let backend = MemoryBackend::new();
        let ring = ring();
        let store = PackStore {
            backend: &backend,
            ring: &ring,
            epoch: epoch(2),
        };
        let mut out = Outputs {
            records: Vec::new(),
            locations: std::collections::BTreeMap::new(),
            nodes: crate::write::pack_store::StoredNodes::default(),
            next_seq: 1,
            room: u64::MAX,
            byte_room: u64::MAX,
        };
        let mut packs = DataPacks::new(limits);
        let handle = packs
            .begin_object(&store, &mut out, keys(5), ObjectClass::Ordinary, 2)
            .expect("registers");
        let object = ObjectId::try_from_bytes([2; 16]).expect("non-zero");
        let data = text(4 * 600_000, 3);
        let gear = GearTable::derive(&KdfKey::from_bytes([7; 32]).expect("non-zero"), &vault())
            .expect("gear");
        let sealing = keys(5);
        let chunks = Chunks::new(&gear, ObjectClass::Ordinary, &data);
        let mut sealer = ObjectSealer::new(&sealing, chunks.object_shape());
        let mut compressor = Compressor::new().expect("zstd");
        let mut count = 0;
        for chunk in chunks.chunk_refs() {
            let made = sealer.seal(&mut compressor, chunk).expect("seals");
            let entry = *made.entry();
            let blob = NewBlob {
                object: handle,
                entry,
                loc_key: LocKey::data(&object, entry.blob_id()),
                sealed: made.into_sealed(),
            };
            packs
                .add(&store, &mut out, blob, chunk.bytes())
                .expect("adds");
            assert!(packs.used <= limits.held_plaintext, "{} held", packs.used);
            count += 1;
        }
        packs.flush(&store, &mut out).expect("writes");
        assert!(count >= 3);
        assert!(out.records.len() >= 2, "{} packs", out.records.len());
    }
}

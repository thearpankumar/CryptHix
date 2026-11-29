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
    arena: SecretBuf,
    used: usize,
    pending: Vec<Pending>,
    sealed_bytes: usize,
    objects: Vec<ObjectCtx>,
    decompressor: Decompressor,
}

impl DataPacks {
    pub(crate) fn new(limits: WriterLimits) -> Result<Self, WriteError> {
        Ok(Self {
            arena: SecretBuf::try_zeroed(limits.held_plaintext)?,
            limits,
            used: 0,
            pending: Vec::new(),
            sealed_bytes: 0,
            objects: Vec::new(),
            decompressor: Decompressor::new(),
        })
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
        let too_much_plaintext = self.used + plain.len() > self.arena.as_slice().len();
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
        self.arena.as_mut_slice()[at..at + plain.len()].copy_from_slice(plain);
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
        let blobs: Vec<(LocKey, Vec<u8>)> = self
            .pending
            .iter()
            .map(|p| (p.loc_key.clone(), p.sealed.clone()))
            .collect();
        let (pending, objects, arena) = (&self.pending, &self.objects, self.arena.as_slice());
        let decompressor = &mut self.decompressor;
        let result = store.write_pack(PackKind::Data, &blobs, out, |index, read| {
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
        self.arena.as_mut_slice()[..self.used].fill(0);
        self.used = 0;
        self.pending.clear();
        self.sealed_bytes = 0;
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

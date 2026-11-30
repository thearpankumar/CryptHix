//! Writing one pack as a shard and reading it back (FS-87, FS-88).

use std::collections::BTreeMap;

use crypthix_crypto::hash;
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::random;
use crypthix_types::backend::{Backend, PutMode, ReadMode};
use crypthix_types::id::{BlobId, Epoch, PackId};
use crypthix_types::store_key::StoreKey;

use crate::error::WriteError;
use crate::pack::{LocKey, PackEntry, PackKeys, PackKind, build_pack};
use crate::shard::build_shard;
use crate::table::{BackendShards, EpochKeyring, LocationEntry, PackCache, PackReader, PackRecord};

/// What a commit has stored so far: the pack records, the location of every blob, and the next
/// pack sequence number.
pub(crate) struct Outputs {
    pub(crate) records: Vec<PackRecord>,
    pub(crate) locations: BTreeMap<Vec<u8>, Option<LocationEntry>>,
    /// The tree nodes this commit stored, by kind code and blob ID: what its final check reads.
    pub(crate) nodes: std::collections::HashSet<(u8, BlobId)>,
    pub(crate) next_seq: u64,
}

/// A new random pack ID (FS-58: unique in the pack table, and known before the pack is built,
/// which is what lets a location entry name a pack that is still being filled).
pub(crate) fn new_pack_id() -> Result<PackId, WriteError> {
    Ok(PackId::try_from_bytes(random::bytes::<16>()?)?)
}

/// Where packs go: the backend, the keys of the active epoch that wrap pack keys.
pub(crate) struct PackStore<'w> {
    pub(crate) backend: &'w dyn Backend,
    pub(crate) ring: &'w EpochKeyring,
    pub(crate) epoch: Epoch,
}

impl PackStore<'_> {
    /// Builds a pack of `blobs` with a new random key, puts its shard, reads the shard back
    /// bypassing every cache and through the real read code (`PackReader`: the pack-key wrap,
    /// shard hash, pack hash, header and every entry), checks that each blob read is the one
    /// written, and calls `verify` on each, with the offset the pack's header gives it, so the caller can open it (FS-88). On success the
    /// pack's record and locations are added to `out`. The pack gets `pack_id` if given (a meta
    /// pack is opened, and its blobs located, before it is built) and a new random one otherwise.
    ///
    /// A put that answers [`AlreadyExists`](crypthix_types::backend::PutOutcome::AlreadyExists)
    /// is treated as a created one: the read-back is the check the backend contract asks for.
    ///
    /// # Errors
    ///
    /// The backend's, `ReadBack` if a blob read differs from the written one, the read code's
    /// own error for a shard that fails its checks, and whatever `verify` returns. On an error
    /// the shard may be in the store, unreferenced.
    pub(crate) fn write_pack(
        &self,
        kind: PackKind,
        blobs: &[(LocKey, &[u8])],
        out: &mut Outputs,
        pack_id: Option<PackId>,
        mut verify: impl FnMut(usize, u64, &[u8]) -> Result<(), WriteError>,
    ) -> Result<(), WriteError> {
        let pack_key = KdfKey::random()?;
        let pack_id = match pack_id {
            Some(id) => id,
            None => new_pack_id()?,
        };
        let keys = PackKeys::derive(&pack_key, *self.ring.vault_id(), pack_id)?;
        let pack = build_pack(&keys, kind, blobs)?;
        let shard = build_shard(&keys, &pack)?;
        let epoch_keys = self.ring.get(self.epoch)?;
        let record = PackRecord {
            pack_id,
            pack_seq: out.next_seq,
            size_class: pack.size_class(),
            k: 1,
            m: 0,
            shard_ids: vec![*shard.shard_id()],
            pack_hash: hash::hash(HashLabel::Pack, pack.bytes()),
            wrap_epoch: self.epoch,
            wrap: epoch_keys.wrap_pack_key(&pack_id, &pack_key)?,
            pack_kind: kind,
        };
        // Created or AlreadyExists: either way the file is read back below, which is what the
        // contract of `put` asks of a caller that gets AlreadyExists.
        let _outcome = self.backend.put(
            &StoreKey::Shard(*shard.shard_id()),
            shard.bytes(),
            PutMode::IfAbsent,
        )?;
        self.read_back(&record, pack.entries(), blobs, &mut verify)?;
        out.next_seq += 1;
        for (loc_key, _) in blobs {
            out.locations.insert(
                loc_key.as_bytes().to_vec(),
                Some(LocationEntry {
                    loc_key: loc_key.clone(),
                    pack_id,
                }),
            );
        }
        out.records.push(record);
        Ok(())
    }

    /// Reads the pack `record` back uncached and compares each blob with what was written.
    /// The cache is local to this pack and filled by this one uncached read, so a pack of many
    /// blobs is fetched once and nothing from an earlier read can answer it.
    pub(crate) fn read_back(
        &self,
        record: &PackRecord,
        entries: &[PackEntry],
        blobs: &[(LocKey, &[u8])],
        verify: &mut impl FnMut(usize, u64, &[u8]) -> Result<(), WriteError>,
    ) -> Result<(), WriteError> {
        let local = PackCache::new(1usize << crate::limits::MAX_SIZE_CLASS << 1);
        let shards = BackendShards::new(self.backend, ReadMode::Uncached);
        let reader = PackReader::with_cache(self.ring, shards, &local);
        for (index, ((loc_key, written), entry)) in blobs.iter().zip(entries).enumerate() {
            let read = reader.blob(record, loc_key, Some((entry.offset(), entry.length())))?;
            if read.as_slice() != *written {
                return Err(WriteError::ReadBack);
            }
            verify(index, entry.offset(), &read)?;
        }
        Ok(())
    }
}

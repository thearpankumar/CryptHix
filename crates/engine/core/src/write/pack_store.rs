//! Writing one pack as a shard and reading it back (FS-87, FS-88).

use std::collections::BTreeMap;

use crypthix_crypto::key::KdfKey;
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
    /// The tree nodes this commit stored for its trees, by kind code and blob ID: what its final
    /// check reads.
    pub(crate) nodes: StoredNodes,
    pub(crate) next_seq: u64,
    /// How many more packs the commit's pack table has room to list, used up by each pack stored:
    /// a pack that would pass it is refused before it is stored (`PackTableFull`).
    pub(crate) room: u64,
    /// How many more bytes of records the pack table has room for, each counted as encoded: a
    /// pack whose record would pass it is refused before it is stored (`PackTableFull`), so the
    /// table a commit writes is one a reader with the same limit accepts (FS-87).
    pub(crate) byte_room: u64,
}

/// The tree nodes a commit stored, in the order it stored them, and the ones an edit gave up.
///
/// An edit that meets a node it may not keep stops and the tree is built whole again; the nodes
/// it stored first belong to no tree. They are recorded exactly: the nodes stored since the
/// placer was made (a mark of the log), which are the attempt's and nothing else, since one edit
/// runs at a time and the rebuild starts after the mark is used. The final check compares the
/// nodes stored for the new trees with the nodes it reaches, so a node lost by the rebuild is
/// still stored, not abandoned, and is found.
#[derive(Default)]
pub(crate) struct StoredNodes {
    /// Bytes of the sealed nodes stored, and of the shard files written for them (for the
    /// statistics of a rotation).
    pub(crate) node_bytes: u64,
    pub(crate) shard_bytes: u64,
    set: std::collections::HashSet<(u8, BlobId)>,
    log: Vec<(u8, BlobId)>,
    abandoned: std::collections::HashSet<(u8, BlobId)>,
}

impl StoredNodes {
    pub(crate) fn insert(&mut self, node: (u8, BlobId)) {
        self.log.push(node);
        self.set.insert(node);
    }

    /// Where the log is now.
    pub(crate) fn mark(&self) -> usize {
        self.log.len()
    }

    /// Everything stored since `mark` belongs to an edit that gave up.
    pub(crate) fn abandon_since(&mut self, mark: usize) {
        for node in self.log.split_off(mark) {
            self.set.remove(&node);
            self.abandoned.insert(node);
        }
    }

    /// The nodes stored for the commit's trees.
    pub(crate) const fn stored(&self) -> &std::collections::HashSet<(u8, BlobId)> {
        &self.set
    }

    /// The nodes of edits that gave up.
    pub(crate) const fn abandoned(&self) -> &std::collections::HashSet<(u8, BlobId)> {
        &self.abandoned
    }
}

impl Outputs {
    /// Takes the location entries of the nodes that edits gave up out of the list, so the
    /// location tree names no blob that no tree names (each is a blob in a pack, unreferenced,
    /// until garbage collection). Entries a pack's write adds later are not used again.
    pub(crate) fn forget_abandoned_locations(&mut self) -> Result<(), WriteError> {
        for (kind, blob_id) in self.nodes.abandoned() {
            let loc_key = LocKey::meta(*kind, blob_id)?;
            self.locations.remove(loc_key.as_bytes());
        }
        Ok(())
    }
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
        if out.room == 0 {
            return Err(WriteError::PackTableFull);
        }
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
            pack_hash: *shard.pack_hash(),
            wrap_epoch: self.epoch,
            wrap: epoch_keys.wrap_pack_key(&pack_id, &pack_key)?,
            pack_kind: kind,
        };
        // The reader's rule on the table's bytes, applied to this record before its pack is stored.
        let weight = u64::try_from(record.encoded_len()?).map_err(|_| WriteError::PackTableFull)?;
        if weight > out.byte_room {
            return Err(WriteError::PackTableFull);
        }
        // Created or AlreadyExists: either way the file is read back below, which is what the
        // contract of `put` asks of a caller that gets AlreadyExists.
        out.nodes.shard_bytes += shard.bytes().len() as u64;
        let _outcome = self.backend.put(
            &StoreKey::Shard(*shard.shard_id()),
            shard.bytes(),
            PutMode::IfAbsent,
        )?;
        self.read_back(&record, pack.entries(), blobs, &mut verify)?;
        out.next_seq += 1;
        out.byte_room -= weight;
        out.room -= 1;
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
            // The pack was hashed whole against its record before this blob came out of it, so
            // these bytes equal what `build_pack` laid at this offset, and a test cannot tell this
            // comparison from its absence unless `build_pack` placed a blob under another entry;
            // that is what the vectors of TV-11 (`PackBuild`: blob `i` is its own length of the
            // byte `i + 1`) and the tests of `build_pack` pin. Kept as the second line against it.
            if read.as_slice() != *written {
                return Err(WriteError::ReadBack);
            }
            verify(index, entry.offset(), &read)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crypthix_testkit::MemoryBackend;
    use crypthix_types::backend::Backend;

    use crypthix_types::id::{BlobId, PackId};

    use super::{Outputs, StoredNodes};
    use crate::pack::LocKey;
    use crate::table::LocationEntry;

    fn id(n: u8) -> BlobId {
        BlobId::try_from_bytes([n; 32]).expect("non-zero")
    }

    #[test]
    fn nodes_stored_since_a_mark_are_abandoned_exactly_and_the_rest_stay() {
        let mut nodes = StoredNodes::default();
        nodes.insert((3, id(1)));
        let mark = nodes.mark();
        nodes.insert((3, id(2)));
        nodes.insert((4, id(3)));
        nodes.abandon_since(mark);
        // What came after the attempt is stored again.
        nodes.insert((3, id(4)));
        assert_eq!(
            nodes.stored(),
            &std::collections::HashSet::from([(3, id(1)), (3, id(4))])
        );
        assert_eq!(
            nodes.abandoned(),
            &std::collections::HashSet::from([(3, id(2)), (4, id(3))])
        );
    }

    #[test]
    fn the_location_entries_of_abandoned_nodes_are_forgotten_and_others_stay() {
        let mut out = Outputs {
            records: Vec::new(),
            locations: BTreeMap::new(),
            nodes: StoredNodes::default(),
            next_seq: 1,
            room: u64::MAX,
            byte_room: u64::MAX,
        };
        let pack_id = PackId::try_from_bytes([9; 16]).expect("non-zero");
        for n in [1u8, 2] {
            let loc_key = LocKey::meta(3, &id(n)).expect("key");
            out.locations.insert(
                loc_key.as_bytes().to_vec(),
                Some(LocationEntry { loc_key, pack_id }),
            );
        }
        let mark = out.nodes.mark();
        out.nodes.insert((3, id(2)));
        out.nodes.abandon_since(mark);
        out.forget_abandoned_locations().expect("forgets");
        let kept: Vec<Vec<u8>> = out.locations.keys().cloned().collect();
        assert_eq!(
            kept,
            vec![LocKey::meta(3, &id(1)).expect("key").as_bytes().to_vec()]
        );
    }

    /// A pack is hashed as often as the checks need and no more: its pack hash once, when the
    /// shard is built (the header names it and the record holds it, FS-62), the shard ID once,
    /// and then the read-back, which is a read like any other and hashes the file and the pack
    /// again from what the medium gave (FS-88, FS-63, FS-64): four passes over the bytes of a
    /// pack, where a record that hashed the pack again was a fifth.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn writing_a_pack_hashes_its_bytes_four_times() {
        use crate::table::test_support::pack_id;
        use crate::tree::test_support::ring;

        let ring = ring();
        let backend = MemoryBackend::new();
        let store = super::PackStore {
            backend: &backend as &dyn Backend,
            ring: &ring,
            epoch: crate::table::test_support::epoch(2),
        };
        let mut out = Outputs {
            records: Vec::new(),
            locations: BTreeMap::new(),
            nodes: StoredNodes::default(),
            next_seq: 1,
            room: u64::MAX,
            byte_room: u64::MAX,
        };
        let blob = vec![9_u8; 300];
        let loc_key = LocKey::meta(3, &id(1)).expect("key");
        let before = crypthix_crypto::hash::hashed_bytes();
        store
            .write_pack(
                crate::pack::PackKind::Meta,
                &[(loc_key, &blob)],
                &mut out,
                Some(pack_id(7)),
                |_, _, _| Ok(()),
            )
            .expect("writes and reads back");
        let hashed = crypthix_crypto::hash::hashed_bytes() - before;
        let pack_len = 1_u64 << out.records[0].size_class;
        assert!(
            hashed <= 4 * pack_len + 16 * 1024,
            "{hashed} bytes hashed for a pack of {pack_len}: more than four passes"
        );
        assert!(hashed >= 4 * pack_len, "{hashed}: the read-back hashes too");
    }
}

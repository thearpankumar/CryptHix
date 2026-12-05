//! The complete verified walk of a root that garbage collection relies on (FS-91).

use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::sync::Mutex;

use crypthix_crypto::hash;
use crypthix_crypto::label::HashLabel;
use crypthix_types::backend::{Backend, BackendError, ByteRange, Capabilities, DeleteOutcome};
use crypthix_types::backend::{ListEntry, ObjectMeta, PutMode, PutOutcome, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::ShardId;
use crypthix_types::registry::Features;
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::index::{EntryKind, FileEntry, IndexEntry};
use crate::manifest::ManifestSigner;
use crate::pack::LocKey;
use crate::read::{TreeRoots, VaultReader};
use crate::root::OpenedRoot;
use crate::table::{
    BlobRef, CandidateEntry, EpochKeyring, IndirectSource, KeyEntry, PackCache, PackRecord,
};
use crate::tree::{TreeReader, TreeRoot};

/// Bounds of a walk.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WalkLimits {
    /// Bytes of verified packs kept while one root is walked.
    pub pack_cache_bytes: usize,
    /// The most entries the candidate tree of the root may hold.
    pub candidate_entries: u64,
}

impl WalkLimits {
    /// 64 MiB of packs and 2^24 candidate entries.
    pub const DEFAULT: Self = Self {
        pack_cache_bytes: 64 << 20,
        candidate_entries: 1 << 24,
    };
}

/// A backend that notes every shard read through it.
struct ShardLog<'a> {
    inner: &'a dyn Backend,
    read: Mutex<BTreeSet<ShardId>>,
}

impl Backend for ShardLog<'_> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        if let (StoreKey::Shard(id), Ok(mut set)) = (key, self.read.lock()) {
            set.insert(*id);
        }
        self.inner.get(key, range, read)
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.inner.stat(key)
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        self.inner.put(key, bytes, mode)
    }

    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        self.inner.list(prefix, visit)
    }

    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.inner.delete(key)
    }
}

/// The shards of every pack that `root` references: a walk of every node of every tree (the
/// path index, the key table, the location tree, the pack table and the candidate tree), every
/// file's manifest opened and verified, and every chunk the manifest lists found through the
/// location tree and compared with its pack's header entry (offset, length and hash), so a
/// pack is named only if a blob that the root reaches lies in it. Which shards those are is
/// what the backend was asked for during the walk, which reads each pack through the real
/// read code and checks every shard against its name (FS-63, FS-64).
///
/// Any error means the walk did not finish and nothing may be concluded from it. A root with a
/// feature this code does not know (snapshots, erasure coding) and a pack table that lists a
/// shard layout other than k = 1, m = 0 are `Feature`: the walk fails closed rather than
/// guess which shards of such a pack matter (FS-91, FS-21).
///
/// # Errors
///
/// The first failed check, or anything the walk cannot read.
pub fn referenced_shards(
    backend: &dyn Backend,
    ring: &EpochKeyring,
    root: &OpenedRoot,
    signers: &[ManifestSigner<'_>],
    limits: WalkLimits,
) -> Result<BTreeSet<ShardId>, ReadError> {
    check_features(root.verified().features())?;
    let log = ShardLog {
        inner: backend,
        read: Mutex::new(BTreeSet::new()),
    };
    let cache = PackCache::new(limits.pack_cache_bytes);
    let reader = VaultReader::open(
        &log,
        ring,
        TreeRoots::from(root),
        ReadMode::Cached,
        Some(&cache),
    )?;
    check_layouts(reader.table.iter(reader.packs()))?;
    count_locations(&reader)?;
    count_keys(&reader)?;
    walk_candidates(&reader, root.gc_candidates(), limits.candidate_entries)?;
    // The snapshot tree's own nodes are shards this root needs; the roots the snapshots name
    // are walked by whoever retains them (the sweep gives each its own walk, FS-91).
    reader.snapshot_entries(root.snapshot_set())?;
    walk_files(&reader, signers)?;
    let read = log
        .read
        .lock()
        .map_err(|_| ReadError::Backend(BackendError::Unavailable))?;
    Ok(read.clone())
}

/// A root with the erasure-coding bit or another feature bit this walk does not know
/// references packs it cannot find, so the walk fails closed (FS-91, FS-21).
fn check_features(features: Features) -> Result<(), FormatError> {
    features.check_write(Features::KNOWN)
}

/// A pack with k above 1 or any parity is not walked: which of its shards a blob needs is the
/// erasure coding item's to say, so the walk fails closed (FS-91).
fn check_layouts(
    records: impl Iterator<Item = Result<PackRecord, ReadError>>,
) -> Result<(), ReadError> {
    for record in records {
        let record = record?;
        if record.k != 1 || record.m != 0 {
            return Err(FormatError::Feature.into());
        }
    }
    Ok(())
}

fn count_locations(reader: &VaultReader<'_>) -> Result<(), ReadError> {
    let mut locations = reader.location_tree()?;
    let mut count = 0u64;
    for entry in locations.iter() {
        entry?;
        count += 1;
    }
    if count != reader.roots.location.count {
        return Err(FormatError::Merkle.into());
    }
    Ok(())
}

fn count_keys(reader: &VaultReader<'_>) -> Result<(), ReadError> {
    let mut locations = reader.location_tree()?;
    let source = IndirectSource::new(
        reader.packs(),
        MetaKind::KeyTable,
        &mut locations,
        &reader.table,
    );
    let mut keys =
        TreeReader::<KeyEntry, _, _>::new(reader.roots.key_table.clone(), reader.ring, source)?;
    let mut count = 0u64;
    for entry in keys.iter() {
        entry?;
        count += 1;
    }
    if count != reader.roots.key_table.count {
        return Err(FormatError::Merkle.into());
    }
    Ok(())
}

fn walk_candidates(
    reader: &VaultReader<'_>,
    root: Option<&TreeRoot<BlobRef>>,
    max_entries: u64,
) -> Result<(), ReadError> {
    let Some(root) = root.filter(|tree| tree.count > 0) else {
        return Ok(());
    };
    if root.count > max_entries {
        return Err(FormatError::Limit.into());
    }
    let mut locations = reader.location_tree()?;
    let source = IndirectSource::new(
        reader.packs(),
        MetaKind::GcCandidate,
        &mut locations,
        &reader.table,
    );
    let mut tree = TreeReader::<CandidateEntry, _, _>::new(root.clone(), reader.ring, source)?;
    let mut count = 0u64;
    for entry in tree.iter() {
        entry?;
        count += 1;
    }
    if count != root.count {
        return Err(FormatError::Merkle.into());
    }
    Ok(())
}

fn walk_files(reader: &VaultReader<'_>, signers: &[ManifestSigner<'_>]) -> Result<(), ReadError> {
    let mut locations = reader.location_tree()?;
    let source = IndirectSource::new(
        reader.packs(),
        MetaKind::Index,
        &mut locations,
        &reader.table,
    );
    let mut index =
        TreeReader::<IndexEntry, _, _>::new(reader.roots.index.into(), reader.ring, source)?;
    // Each file is walked as the iterator yields it, with its own location reader, so memory
    // is one entry and the path of nodes to it and never a list of every file of the vault.
    let mut count = 0u64;
    for entry in index.iter() {
        let entry = entry?;
        count += 1;
        if let EntryKind::File(file) = entry.kind() {
            walk_file(reader, file, signers)?;
        }
    }
    if count != reader.roots.index.leaf_count {
        return Err(FormatError::Merkle.into());
    }
    Ok(())
}

fn walk_file(
    reader: &VaultReader<'_>,
    file: &FileEntry,
    signers: &[ManifestSigner<'_>],
) -> Result<(), ReadError> {
    let read = reader.open_file(file, signers)?;
    let manifest = read.manifest();
    let mut locations = reader.location_tree()?;
    let mut source = IndirectSource::new(
        reader.packs(),
        MetaKind::Index,
        &mut locations,
        &reader.table,
    );
    for chunk in &manifest.chunks {
        let loc_key = LocKey::data(&manifest.object_id, &chunk.blob_id);
        let sealed = source.read_of_len(&loc_key, chunk.ct_len)?;
        if u64::try_from(sealed.len()) != Ok(chunk.ct_len)
            || hash::hash(HashLabel::Blob, &sealed) != chunk.ct_hash
        {
            return Err(FormatError::Binding.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::hash::Hash32;
    use crypthix_types::id::{Epoch, PackId};

    use super::*;
    use crate::pack::PackKind;

    fn record(k: u8, m: u8) -> PackRecord {
        PackRecord {
            pack_id: PackId::try_from_bytes([1; 16]).expect("non-zero"),
            pack_seq: 1,
            size_class: 18,
            k,
            m,
            shard_ids: (0..k + m)
                .map(|n| ShardId::try_from_bytes([n + 1; 32]).expect("non-zero"))
                .collect(),
            pack_hash: Hash32::try_from_bytes([2; 32]).expect("non-zero"),
            wrap_epoch: Epoch::try_new(1).expect("non-zero"),
            wrap: [3; 104],
            pack_kind: PackKind::Data,
        }
    }

    #[test]
    fn the_walk_refuses_a_pack_with_more_than_one_data_shard_or_any_parity() {
        let ok = |records: [PackRecord; 2]| records.into_iter().map(Ok);
        assert_eq!(check_layouts(ok([record(1, 0), record(1, 0)])), Ok(()));
        for (k, m) in [(2, 0), (1, 1), (2, 1), (255, 0)] {
            assert_eq!(
                check_layouts(ok([record(1, 0), record(k, m)])),
                Err(ReadError::Format(FormatError::Feature)),
                "k {k}, m {m}"
            );
        }
    }

    #[test]
    fn the_walk_refuses_a_root_with_the_snapshot_bit_or_an_unknown_incompatible_bit() {
        // The walk does not yet keep the packs a snapshot needs: refusing is the only safe
        // answer, since the sweep would otherwise delete what a snapshot needs.
        let snapshots = Features::new(0, 1 << Features::RO_COMPAT_SNAPSHOTS, 0);
        assert_eq!(check_features(snapshots), Err(FormatError::Feature));
        let erasure = Features::new(0, 1 << Features::RO_COMPAT_ERASURE, 0);
        assert_eq!(check_features(erasure), Err(FormatError::Feature));
        let multi = Features::new(0, 0, 1 << Features::INCOMPAT_MULTI_WRITER);
        assert_eq!(check_features(multi), Err(FormatError::Feature));
        assert_eq!(check_features(Features::EMPTY), Ok(()));
    }

    #[test]
    fn the_walk_accepts_the_log_bit_since_a_log_segment_names_no_shard() {
        // Segments live under `log/`, and the sweep deletes shards only (FS-91).
        let log = Features::new(0, 1 << Features::RO_COMPAT_LOG, 0);
        assert_eq!(check_features(log), Ok(()));
    }
}

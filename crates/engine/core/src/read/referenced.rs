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
use crate::table::{BlobRef, CandidateEntry, EpochKeyring, IndirectSource, KeyEntry, PackCache};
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
    root.verified().features().check_write(Features::EMPTY)?;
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
    if reader
        .table
        .iter()
        .any(|record| record.k != 1 || record.m != 0)
    {
        return Err(FormatError::Feature.into());
    }
    count_locations(&reader)?;
    count_keys(&reader)?;
    walk_candidates(&reader, root.gc_candidates(), limits.candidate_entries)?;
    walk_files(&reader, signers)?;
    let read = log
        .read
        .lock()
        .map_err(|_| ReadError::Backend(BackendError::Unavailable))?;
    Ok(read.clone())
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
    let mut files = Vec::new();
    let mut count = 0u64;
    for entry in index.iter() {
        let entry = entry?;
        count += 1;
        if let EntryKind::File(file) = entry.kind() {
            files.push(*file);
        }
    }
    if count != reader.roots.index.leaf_count {
        return Err(FormatError::Merkle.into());
    }
    for file in &files {
        walk_file(reader, file, signers)?;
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

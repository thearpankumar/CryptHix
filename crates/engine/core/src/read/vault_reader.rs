//! Reading the trees a root commits to, through a backend (FS-58, FS-72).

use std::collections::BTreeMap;

use crypthix_types::backend::{Backend, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DekId, ObjectId, PackId};

use crate::blob::{MetaKind, SplitKey};
use crate::error::ReadError;
use crate::index::{FileEntry, IndexEntry, IndexRoot};
use crate::manifest::ManifestSigner;
use crate::pack::LocKey;
use crate::read::{CandidateSet, ObjectRead, TreeRoots};
use crate::table::{
    BackendShards, BlobRef, Dek, EpochKeyring, IndirectSource, KeyEntry, LocatedRef, LocatedSource,
    LocationEntry, PackCache, PackLimits, PackReader, PackRecord, PackTable,
};
use crate::tree::change_feed::ChangeFeed;
use crate::tree::{NodePlacer, RebuildError, TreeReader, TreeRoot};
use crate::write::record_has_candidate;
use crate::write::{Absent, Reuse};

/// Reads from the trees of one root: the path index, the key table, the location tree and the
/// pack table, through a backend that is not trusted. Every node, pack and shard is checked as
/// it is read (FS-58, FS-63, FS-64, FS-72), so nothing a backend returns is believed.
///
/// With [`ReadMode::Uncached`] and no cache it is the read-back of FS-88: it asks the backend to
/// bypass its caches and keeps nothing, so a pack it reads is the pack on the medium. A cache
/// can only be given to a reader of [`ReadMode::Cached`]; a read-back is never answered from it.
pub struct VaultReader<'a> {
    pub(crate) backend: &'a dyn Backend,
    pub(crate) ring: &'a EpochKeyring,
    pub(crate) roots: TreeRoots,
    pub(crate) table: PackTable,
    pub(crate) cache: Option<&'a PackCache>,
    pub(crate) nodes: Option<&'a crate::tree::NodeCache>,
    /// The caches a commit's final check reads through, made for it alone and empty when it
    /// starts (FS-88): from [`start_final_check`](Self::start_final_check) on, this reader's
    /// reads of the base trees use `final_cache` and no cache of verified nodes, so nothing an
    /// earlier read of the same commit kept can answer them.
    final_cache: Option<&'a PackCache>,
    final_nodes: Option<&'a crate::tree::NodeCache>,
    final_phase: std::sync::atomic::AtomicBool,
    pub(crate) mode: ReadMode,
}

impl<'a> VaultReader<'a> {
    /// A reader of `roots` over `backend`, which loads the pack table (checked as it is read).
    ///
    /// # Errors
    ///
    /// Any error of reading the pack table: a missing or corrupt shard, a key the ring lacks.
    pub fn open(
        backend: &'a dyn Backend,
        ring: &'a EpochKeyring,
        roots: TreeRoots,
        mode: ReadMode,
        cache: Option<&'a PackCache>,
    ) -> Result<Self, ReadError> {
        Self::open_within(backend, ring, roots, mode, cache, PackLimits::FORMAT_0)
    }

    /// [`open`](Self::open) with the limits on the pack table of `limits`, which a test makes
    /// small; a reader of format 0 uses [`PackLimits::FORMAT_0`].
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open), and `Limit` if the table passes `limits`.
    pub fn open_within(
        backend: &'a dyn Backend,
        ring: &'a EpochKeyring,
        roots: TreeRoots,
        mode: ReadMode,
        cache: Option<&'a PackCache>,
        limits: PackLimits,
    ) -> Result<Self, ReadError> {
        // The cache is for ordinary reads only; the read-back of FS-88 must see the medium.
        let cache = match mode {
            ReadMode::Cached => cache,
            ReadMode::Uncached => None,
        };
        let shards = BackendShards::new(backend, mode);
        let table = PackTable::load_within(roots.pack_table.clone(), ring, shards, limits)?;
        Ok(Self {
            backend,
            ring,
            roots,
            table,
            cache,
            nodes: None,
            final_cache: None,
            final_nodes: None,
            final_phase: std::sync::atomic::AtomicBool::new(false),
            mode,
        })
    }

    /// This reader with a cache of verified nodes: a node it has verified before is answered
    /// without reading the backend again ([`NodeCache`](crate::tree::NodeCache) says what is
    /// checked on every hit and what a hit returns after the store changed). Only a reader of
    /// [`ReadMode::Cached`] takes one, like the pack cache, and `verify_trees` never uses it.
    #[must_use]
    pub fn with_node_cache(mut self, nodes: &'a crate::tree::NodeCache) -> Self {
        if self.mode == ReadMode::Cached {
            self.nodes = Some(nodes);
        }
        self
    }

    /// A reader for a commit's own use with a cache `nodes` made for this commit alone: it starts
    /// empty in the commit, so every node in it was read and verified during the commit.
    pub(crate) fn with_commit_nodes(mut self, nodes: &'a crate::tree::NodeCache) -> Self {
        self.nodes = Some(nodes);
        self
    }

    /// A reader for a commit's own use: [`ReadMode::Uncached`], but with a `cache` made for this
    /// commit alone, so every pack in it was fetched fresh from the backend during the commit
    /// and a reader that checks many blobs of one pack fetches it once.
    pub(crate) fn open_for_commit(
        backend: &'a dyn Backend,
        ring: &'a EpochKeyring,
        roots: TreeRoots,
        cache: &'a PackCache,
    ) -> Result<Self, ReadError> {
        let mut reader = Self::open(backend, ring, roots, ReadMode::Uncached, None)?;
        reader.cache = Some(cache);
        Ok(reader)
    }

    /// Gives this reader the packs' cache for the final check of the commit it is made for.
    pub(crate) const fn with_final_cache(mut self, cache: &'a PackCache) -> Self {
        self.final_cache = Some(cache);
        self
    }

    /// Gives this reader the cache of verified nodes for the final check: made for it, empty when
    /// it starts, so every node in it was read from the medium during the check (a node read
    /// twice in the check is fetched and verified once).
    pub(crate) const fn with_final_nodes(mut self, nodes: &'a crate::tree::NodeCache) -> Self {
        self.final_nodes = Some(nodes);
        self
    }

    /// From now on this reader reads through the cache made for the final check and the nodes
    /// cache made for it: the final check reads the medium, never what an earlier read of the
    /// same commit kept (FS-88).
    pub(crate) fn start_final_check(&self) {
        self.final_phase
            .store(true, std::sync::atomic::Ordering::Release);
    }

    fn in_final_check(&self) -> bool {
        self.final_phase.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The cache that may answer now.
    pub(crate) fn node_cache(&self) -> Option<&'a crate::tree::NodeCache> {
        if self.in_final_check() {
            self.final_nodes
        } else {
            self.nodes
        }
    }

    /// The sealed blob `loc_key`: its pack from the location tree, the record from the pack
    /// table, the blob from the pack, every check on the way. `None` for a blob the location
    /// tree does not hold or whose pack the table does not list (the base cannot give it); every
    /// error, a missing key included, is passed on.
    pub(crate) fn read_blob(
        &self,
        loc_key: &LocKey,
        len: u64,
    ) -> Result<Option<Vec<u8>>, ReadError> {
        let Some(entry) = self.location_tree()?.get(loc_key.as_bytes())? else {
            return Ok(None);
        };
        let packs = self.packs();
        let Some(record) = self.table.record(&entry.pack_id, &packs)? else {
            return Ok(None);
        };
        packs.blob_of_len(&record, loc_key, len).map(Some)
    }

    /// A pack reader that keeps and answers from nothing: for a scrub, which reads the medium.
    pub(crate) fn packs_uncached(&self) -> PackReader<'a, BackendShards<'a>> {
        PackReader::new(
            self.ring,
            BackendShards::new(self.backend, ReadMode::Uncached),
        )
    }

    pub(crate) fn packs(&self) -> PackReader<'a, BackendShards<'a>> {
        let shards = BackendShards::new(self.backend, self.mode);
        // The final check reads through its own cache or none: never the commit's.
        let cache = if self.in_final_check() {
            self.final_cache
        } else {
            self.cache
        };
        match cache {
            Some(cache) => PackReader::with_cache(self.ring, shards, cache),
            None => PackReader::new(self.ring, shards),
        }
    }

    /// The location tree reader, over the pack records inline in its refs.
    pub(crate) fn location_tree<'r>(
        &'r self,
    ) -> Result<
        TreeReader<'r, LocationEntry, LocatedRef, LocatedSource<'r, 'r, BackendShards<'r>>>,
        ReadError,
    >
    where
        'a: 'r,
    {
        let source = LocatedSource::new(self.packs(), MetaKind::Location, Some(&self.table));
        Ok(
            TreeReader::new(self.roots.location.clone(), self.ring, source)?
                .with_nodes(self.node_cache()),
        )
    }

    /// The location tree reader that never uses the cache of verified nodes: for a scrub.
    pub(crate) fn location_tree_uncached<'r>(
        &'r self,
    ) -> Result<
        TreeReader<'r, LocationEntry, LocatedRef, LocatedSource<'r, 'r, BackendShards<'r>>>,
        ReadError,
    >
    where
        'a: 'r,
    {
        let source =
            LocatedSource::new(self.packs_uncached(), MetaKind::Location, Some(&self.table));
        TreeReader::new(self.roots.location.clone(), self.ring, source)
    }

    /// The records of the pack table in `pack_seq` order, each owned; an error ends the walk.
    pub fn pack_records(&self) -> impl Iterator<Item = Result<PackRecord, ReadError>> + '_ {
        self.table.iter(self.packs())
    }

    /// The record of one pack, `None` if the table lists no such pack.
    ///
    /// # Errors
    ///
    /// The errors of reading the table.
    pub fn pack_record(&self, pack_id: &PackId) -> Result<Option<PackRecord>, ReadError> {
        self.table.record(pack_id, &self.packs())
    }

    /// The pack table as read.
    #[must_use]
    pub const fn pack_table(&self) -> &PackTable {
        &self.table
    }

    /// The entry at `path`, or `None` if the index has none (a checked leaf, never confused with
    /// an error).
    ///
    /// # Errors
    ///
    /// The first failed check of the index, location tree and pack table on the way, or of the
    /// backend.
    pub fn entry(&self, path: &[u8]) -> Result<Option<IndexEntry>, ReadError> {
        let mut locations = self.location_tree()?;
        let source =
            IndirectSource::new(self.packs(), MetaKind::Index, &mut locations, &self.table);
        TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?
            .with_nodes(self.node_cache())
            .entry(path)
    }

    /// The DEK of an object.
    ///
    /// # Errors
    ///
    /// `MissingKey` if the key table has none (never a stand-in), and the first failed check.
    pub fn dek(&self, object_id: &ObjectId, dek_id: &DekId) -> Result<Dek, ReadError> {
        let mut locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::KeyTable,
            &mut locations,
            &self.table,
        );
        TreeReader::<KeyEntry, _, _>::new(self.roots.key_table.clone(), self.ring, source)?
            .with_nodes(self.node_cache())
            .dek(self.ring, object_id, dek_id)
    }

    /// Starts reading a file: its DEK, its manifest (signature, binding to the index entry, chain
    /// of every chunk length) and nothing of its content yet.
    ///
    /// # Errors
    ///
    /// The first failed check, in the order of FS-65 and FS-93; no chunk is fetched before every
    /// check of the manifest and its chunk list passed.
    pub fn open_file(
        &'a self,
        file: &FileEntry,
        signers: &[ManifestSigner<'_>],
    ) -> Result<ObjectRead<'a>, ReadError> {
        ObjectRead::open(self, file, signers)
    }

    /// Up to `max` direct children of the directory `dir` (`""` for the root), in name order,
    /// whose names come after `after`. One path of nodes is read for each jump over a child's
    /// own subtree, and the memory is that of one listing page.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn children(
        &self,
        dir: &[u8],
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<crate::index::ListedChild>, ReadError> {
        let mut locations = self.location_tree()?;
        let source =
            IndirectSource::new(self.packs(), MetaKind::Index, &mut locations, &self.table);
        let mut tree =
            TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?
                .with_nodes(self.node_cache());
        let skip = if dir.is_empty() { 0 } else { dir.len() + 1 };
        let mut out = Vec::new();
        for child in tree.children(dir)? {
            let child = child?;
            let name = child.path().as_bytes().get(skip..).unwrap_or_default();
            if after.is_some_and(|after| name <= after) {
                continue;
            }
            if out.len() == max {
                break;
            }
            out.push(child);
        }
        Ok(out)
    }

    /// Every entry below the directory `dir` (`""` for the whole index), in path order.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn below(&self, dir: &[u8]) -> Result<Vec<IndexEntry>, ReadError> {
        let mut locations = self.location_tree()?;
        let source =
            IndirectSource::new(self.packs(), MetaKind::Index, &mut locations, &self.table);
        let mut tree =
            TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?
                .with_nodes(self.node_cache());
        tree.walk(dir)?.collect()
    }

    /// Up to `max` entries of the index from the first path at or above `start`, in path order:
    /// one path of nodes is read, so a caller that streams the index takes it in batches and
    /// holds one batch.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub(crate) fn entries_from(
        &self,
        start: &[u8],
        max: usize,
    ) -> Result<Vec<IndexEntry>, ReadError> {
        let mut locations = self.location_tree()?;
        let source =
            IndirectSource::new(self.packs(), MetaKind::Index, &mut locations, &self.table);
        let mut tree =
            TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?
                .with_nodes(self.node_cache());
        tree.iter_from(start).take(max).collect()
    }

    /// The first entry below `dir`, in path order, that `removed` does not say is gone, and no
    /// more: the walk stops there, so a directory with a million entries costs what its first
    /// surviving entry costs, plus the entries `removed` skips before it.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn first_below(
        &self,
        dir: &[u8],
        mut removed: impl FnMut(&[u8]) -> bool,
    ) -> Result<Option<IndexEntry>, ReadError> {
        let mut locations = self.location_tree()?;
        let source =
            IndirectSource::new(self.packs(), MetaKind::Index, &mut locations, &self.table);
        let mut tree =
            TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?
                .with_nodes(self.node_cache());
        for entry in tree.walk(dir)? {
            let entry = entry?;
            if !removed(entry.path().as_bytes()) {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Reads every node of the path index, the key table and the location tree, which checks
    /// each blob's hash, seal, structure and leaf counts (FS-72, FS-58). The pack table was
    /// read, with the same checks, when the reader was opened. Returns the number of entries
    /// of each tree.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub fn verify_trees(&self) -> Result<TreeCounts, ReadError> {
        // The pack table's records are read from its tree as the scrub needs them, not answered
        // from what an earlier read kept.
        self.table.forget_records();
        let mut locations = self.location_tree_uncached()?;
        let mut located = 0u64;
        for entry in locations.iter() {
            entry?;
            located += 1;
        }
        let mut locations = self.location_tree_uncached()?;
        let source = IndirectSource::new(
            self.packs_uncached(),
            MetaKind::Index,
            &mut locations,
            &self.table,
        );
        let mut index =
            TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?;
        let mut indexed = 0u64;
        for entry in index.iter() {
            entry?;
            indexed += 1;
        }
        let mut locations = self.location_tree_uncached()?;
        let source = IndirectSource::new(
            self.packs_uncached(),
            MetaKind::KeyTable,
            &mut locations,
            &self.table,
        );
        let mut keys =
            TreeReader::<KeyEntry, _, _>::new(self.roots.key_table.clone(), self.ring, source)?;
        let mut keyed = 0u64;
        for entry in keys.iter() {
            entry?;
            keyed += 1;
        }
        let counts = TreeCounts {
            index: indexed,
            key_table: keyed,
            location: located,
        };
        let committed = (
            self.roots.index.leaf_count,
            self.roots.key_table.count,
            self.roots.location.count,
        );
        if (counts.index, counts.key_table, counts.location) != committed {
            return Err(FormatError::Merkle.into());
        }
        Ok(counts)
    }

    /// Edits the path index with `changes`, handing each new node to `place`.
    pub(crate) fn edit_index<P>(
        &self,
        changes: &dyn ChangeFeed<IndexEntry>,
        place: P,
        split: &SplitKey,
        reuse: Reuse<'_>,
    ) -> Result<IndexRoot, RebuildError>
    where
        P: NodePlacer<Ref = BlobRef>,
    {
        let mut locations = self.location_tree()?;
        let source =
            IndirectSource::new(self.packs(), MetaKind::Index, &mut locations, &self.table);
        let mut index =
            TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?
                .with_nodes(self.node_cache());
        match reuse {
            Reuse::Nodes(active) => {
                crate::index::edit_index_feed(&mut index, changes, place, split, active, None)
            }
            Reuse::Avoiding(active, set) => {
                let avoid =
                    |node: &BlobRef| self.node_pack_has_candidate(set, MetaKind::Index, node);
                crate::index::edit_index_feed(
                    &mut index,
                    changes,
                    place,
                    split,
                    active,
                    Some(&avoid),
                )
            }
            Reuse::Nothing => crate::index::rebuild_index_feed(&mut index, changes, place, split),
        }
    }

    /// Edits the key table with `changes`.
    pub(crate) fn edit_key_table<P>(
        &self,
        changes: BTreeMap<Vec<u8>, Option<KeyEntry>>,
        place: P,
        split: &SplitKey,
        reuse: Reuse<'_>,
    ) -> Result<TreeRoot<BlobRef>, RebuildError>
    where
        P: NodePlacer<Ref = BlobRef>,
    {
        let mut locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::KeyTable,
            &mut locations,
            &self.table,
        );
        let mut keys =
            TreeReader::<KeyEntry, _, _>::new(self.roots.key_table.clone(), self.ring, source)?
                .with_nodes(self.node_cache());
        reuse.apply(&mut keys, changes, place, split, |node: &_, set: &_| {
            self.node_pack_has_candidate(set, MetaKind::KeyTable, node)
        })
    }

    /// Edits the pack table: adds `records` (new packs, in `pack_seq` order after every record
    /// of the table) with only the nodes of its right edge written. The nodes go to `place`,
    /// which must not put them in a pack the table lists.
    pub(crate) fn edit_pack_table<P>(
        &self,
        records: Vec<crate::table::PackRecord>,
        place: P,
        split: &SplitKey,
        reuse: Reuse<'_>,
    ) -> Result<TreeRoot<LocatedRef>, RebuildError>
    where
        P: NodePlacer<Ref = LocatedRef>,
    {
        let changes: BTreeMap<Vec<u8>, Option<crate::table::PackRecord>> = records
            .into_iter()
            .map(|record| (record.pack_seq.to_be_bytes().to_vec(), Some(record)))
            .collect();
        let source = LocatedSource::new(self.packs(), MetaKind::PackTable, None);
        let mut table = TreeReader::<crate::table::PackRecord, _, _>::new(
            self.roots.pack_table.clone(),
            self.ring,
            source,
        )?
        .with_nodes(self.node_cache());
        reuse.apply(&mut table, changes, place, split, |node: &_, set: &_| {
            Ok(located_has_candidate(node, set))
        })
    }

    /// Edits the location tree with `changes`.
    pub(crate) fn edit_locations<P>(
        &self,
        changes: BTreeMap<Vec<u8>, Option<LocationEntry>>,
        place: P,
        split: &SplitKey,
        reuse: Reuse<'_>,
    ) -> Result<TreeRoot<LocatedRef>, RebuildError>
    where
        P: NodePlacer<Ref = LocatedRef>,
    {
        let mut locations = self.location_tree()?;
        reuse.apply(
            &mut locations,
            changes,
            place,
            split,
            |node: &_, set: &_| Ok(located_has_candidate(node, set)),
        )
    }

    /// Whether the blob `loc_key` lies in a pack with a candidate shard: its pack from the
    /// location tree, the record from the pack table. A pack the table does not list is treated
    /// as a candidate, since nothing is known about it.
    ///
    /// The lookup has three answers and they stay three: every error (a key the ring lacks, a
    /// failed check, the backend) is passed on and is never "safe"; a blob the tree does not
    /// hold (`Ok(None)`) means what `absent` says (see [`Absent`]); a blob it holds is told by
    /// its pack's record.
    ///
    /// # Errors
    ///
    /// Any error of the lookup, and `Binding` for a blob that the base tree must hold and does
    /// not (or that is not in the commit's own record, for [`Absent::SafeIfStored`]).
    pub(crate) fn blob_pack_has_candidate(
        &self,
        set: &CandidateSet,
        loc_key: &LocKey,
        absent: Absent<'_>,
    ) -> Result<bool, ReadError> {
        let pack_id = match self.location_tree()?.get(loc_key.as_bytes())? {
            Some(entry) => entry.pack_id,
            None => return absent.resolve(loc_key),
        };
        Ok(self
            .table
            .record(&pack_id, &self.packs())?
            .is_none_or(|record| record_has_candidate(set, &record)))
    }

    /// [`blob_pack_has_candidate`](Self::blob_pack_has_candidate) for a tree node of `kind`.
    pub(crate) fn node_pack_has_candidate(
        &self,
        set: &CandidateSet,
        kind: MetaKind,
        node: &BlobRef,
    ) -> Result<bool, ReadError> {
        self.blob_pack_has_candidate(
            set,
            &LocKey::meta(kind.code(), &node.blob_id)?,
            Absent::Error,
        )
    }
}

/// Whether the pack record a located reference carries has a candidate shard (the record is the
/// pack table's, FS-58): the nodes of the pack table's own packs, which the table does not list,
/// are told by their reference alone.
fn located_has_candidate(node: &LocatedRef, set: &CandidateSet) -> bool {
    record_has_candidate(set, &node.record)
}

/// How many entries each tree held when [`VaultReader::verify_trees`] read it.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TreeCounts {
    /// Entries of the path index.
    pub index: u64,
    /// Entries of the key table.
    pub key_table: u64,
    /// Entries of the location tree.
    pub location: u64,
}

#[cfg(test)]
mod tests {
    use crypthix_testkit::{Fault, FaultBackend, MemoryBackend};
    use crypthix_types::backend::ReadMode;
    use crypthix_types::id::ShardId;

    use super::located_has_candidate;
    use crate::blob::ObjectClass;
    use crate::read::{CandidateSet, TreeRoots, VaultReader};
    use crate::root::LastAccepted;
    use crate::table::PackCache;
    use crate::table::test_support::located;
    use crate::test_vault::{TestVault, committed, noise, put};
    use crate::write::Base;

    /// A reader that is told the final check has begun but was given no cache for it never falls
    /// back to the cache of the commit's own reads: it reads the medium (FS-88).
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_final_phase_without_a_cache_of_its_own_reads_the_medium() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let file = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put("a", ObjectClass::Ordinary, &noise(3000, 1))],
                )
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let faulty = FaultBackend::new(backend, Fault::None);
        let cache = PackCache::default();
        let reader = VaultReader::open(
            &faulty,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            Some(&cache),
        )
        .expect("opens");
        reader.entry(b"a").expect("reads");
        let before = faulty.ops();
        reader.entry(b"a").expect("reads");
        assert_eq!(
            faulty.ops(),
            before,
            "the warm pack cache answers before the check"
        );
        reader.start_final_check();
        reader.entry(b"a").expect("reads");
        assert!(
            faulty.ops() > before,
            "the final check was answered by a cache filled before it"
        );
    }

    /// `first_below` stops at the first entry that survives: with nothing removed it looks at one
    /// entry of a directory of 3,000, with the first 2,000 removed it looks at 2,001, and with all
    /// of them removed it has looked at every one and finds none.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_first_entry_below_a_directory_is_found_without_walking_the_rest() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let changes: Vec<_> = (0..3_000)
            .map(|i| put(&format!("d/f{i:04}"), ObjectClass::Ordinary, b"x"))
            .collect();
        let file = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root = vault.open_root(&file, &LastAccepted::Nothing);
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let look = |gone: usize| {
            let mut looked = 0;
            let found = reader
                .first_below(b"d", |path| {
                    looked += 1;
                    let number: usize = std::str::from_utf8(&path[3..])
                        .expect("text")
                        .parse()
                        .expect("number");
                    number < gone
                })
                .expect("reads");
            (found.map(|entry| entry.path().as_bytes().to_vec()), looked)
        };
        assert_eq!(look(0), (Some(b"d/f0000".to_vec()), 1));
        assert_eq!(look(2_000), (Some(b"d/f2000".to_vec()), 2_001));
        assert_eq!(look(3_000), (None, 3_000));
        assert_eq!(
            reader.first_below(b"missing", |_| false).expect("reads"),
            None
        );
        // A directory is its own prefix only: `d-x/f` does not lie below `d`.
        assert_eq!(look(0).1, 1);
    }

    /// The nodes of the location tree and the pack table are told by the record their reference
    /// carries, so the packs of the pack table's own nodes, which the table does not list, are
    /// covered too.
    #[test]
    fn a_located_reference_is_a_candidate_when_a_shard_of_its_record_is_listed() {
        let node = located(4);
        let shard = node.record.shard_ids[0];
        let mut set = CandidateSet::default();
        assert!(!located_has_candidate(&node, &set));
        set.insert_for_test(ShardId::try_from_bytes([9; 32]).expect("non-zero"));
        assert!(!located_has_candidate(&node, &set));
        set.insert_for_test(shard);
        assert!(located_has_candidate(&node, &set));
        assert!(!located_has_candidate(&located(5), &set));
    }
}

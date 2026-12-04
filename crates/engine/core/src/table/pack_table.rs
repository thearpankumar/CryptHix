//! The pack table (format spec 10.5): every pack, in the order it was added.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Mutex;

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::HashLabel;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, PackId};

use crate::blob::{MetaKind, SplitKey};
use crate::error::{ReadError, WriteError};
use crate::table::shard_source::ByRef;
use crate::table::{EpochKeyring, LocatedRef, LocatedSource, PackReader, PackRecord, ShardSource};
use crate::tree::{NodePlacer, NodeSource, TreeReader, TreeRoot, TreeWriter};

/// The most packs one root's pack table may list: 2^20. A reader holds an index of the table (a
/// pack is found by its ID and the tree is sorted by sequence number) and a bounded cache of
/// records, and a writer that builds a table holds its records, so a root that names more is
/// refused with `Limit` before any node is read, and a commit that would name more stops with
/// [`PackTableFull`](crate::error::WriteError::PackTableFull). The count alone does not bound
/// the work, since a record lists `k + m` shard IDs (1 to 255): [`MAX_PACK_TABLE_BYTES`] bounds
/// the bytes of the records too. A table that was read holds 24 bytes a pack (about 25 MiB at the
/// limit, where the whole table took about 270 MB) and 2 MiB of records; a record a writer holds
/// takes about 270 bytes with one shard ID (a measured sum of `size_of` and the heap it owns) and
/// 32 more for each further ID, against 209 to 221 bytes as encoded. At the smallest packs
/// (256 KiB) 2^20 records of one shard are 256 GiB of packs; at the default 4 MiB, 4 TiB.
pub const MAX_PACK_RECORDS: u64 = 1 << 20;

/// What a pack table may hold, checked before each record or inline copy is kept (FS-87).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PackLimits {
    /// Records.
    pub records: u64,
    /// The bytes of all records, each counted as it is encoded ([`PackRecord::encoded_len`]).
    pub bytes: u64,
    /// The bytes of the inline records of the located refs met while reading, one for each
    /// distinct pack, counted the same way.
    pub inline_bytes: u64,
}

impl PackLimits {
    /// The limits of format 0.
    pub const FORMAT_0: Self = Self {
        records: MAX_PACK_RECORDS,
        bytes: MAX_PACK_TABLE_BYTES,
        inline_bytes: MAX_PACK_INLINE_BYTES,
    };
}

/// The most bytes the records of one pack table may take, each counted as it is encoded (its
/// deterministic CBOR without unknown keys, FS-87): 2^28, 256 MiB, of which 2^20 records of one
/// shard (221 bytes at most) use 221 MiB, so the count limit is the one a table of Phase 1 packs
/// reaches first, and which fits 30,000 records of the widest layout (255 shards, 8,860 bytes).
pub const MAX_PACK_TABLE_BYTES: u64 = 1 << 28;

/// The most bytes the inline records of a pack table's located refs may take: 2^28.
pub const MAX_PACK_INLINE_BYTES: u64 = 1 << 28;

/// The most bytes of records a table keeps for lookups by default: 2 MiB, about 7,000 records of
/// one shard.
const RECORD_CACHE_BYTES: usize = 2 << 20;

/// How many records a miss reads: the one asked for and those after it.
const LOOKAHEAD: usize = 8;

/// The pack table (FS-58): every pack, in the order it was added, with every `pack_id` once.
///
/// A table made of records ([`from_records`](Self::from_records)) holds them, which is what a
/// writer has before it writes the tree and what tests compare against. A table that was read
/// ([`load`](Self::load)) holds no record: the tree was read once, node by node, with every
/// check, and what is kept is an index of every `pack_id` with its `pack_seq` (24 bytes a pack,
/// since a pack is found by ID and the tree is sorted by sequence number), the counts and
/// weights, a digest of each inline record met, and a cache of the records asked for, bounded in
/// bytes. A record that is not in the cache is read from the tree again, through the reader the
/// caller gives, with the same checks, so a lookup gives what the whole table gave or an error:
/// never `None` for a pack that is listed. At the limit of 2^20 packs a loaded table holds about
/// 25 MiB of index, where the whole table took 270 MiB.
#[derive(Debug)]
pub struct PackTable {
    repr: Repr,
    /// The number of records.
    count: usize,
    /// The highest `pack_seq`.
    last: Option<u64>,
    /// The bytes of the records, each as encoded.
    weight: u64,
    /// The bytes of the inline records the located refs carried, when the table was read.
    inline_weight: u64,
    /// The epochs the pack keys of the records are wrapped under.
    epochs: BTreeSet<Epoch>,
}

#[derive(Debug)]
enum Repr {
    Whole {
        records: Vec<PackRecord>,
        by_id: HashMap<PackId, usize>,
    },
    Read(Box<ReadTable>),
}

/// What a table that was read holds.
#[derive(Debug)]
struct ReadTable {
    root: TreeRoot<LocatedRef>,
    /// `(pack_id, pack_seq)` sorted by ID.
    index: Vec<(PackId, u64)>,
    cache: Mutex<RecordCache>,
}

/// Records kept for lookups, oldest dropped first, bounded by their bytes.
#[derive(Debug)]
struct RecordCache {
    map: HashMap<u64, PackRecord>,
    order: VecDeque<u64>,
    bytes: usize,
    limit: usize,
}

/// The records of a table that was read, in order, a batch at a time: the walk owns its reader,
/// which an iterator of the tree reader cannot (it borrows it), so it asks for the next batch
/// from the sequence number after the last it gave. A batch is [`WALK_BATCH`] records, so one
/// walk holds that many and one descent of the tree for each batch; it ends after its first
/// error, which it gives after the records that came before it.
struct OwnedWalk<'keys, S: ShardSource> {
    reader: TreeReader<'keys, PackRecord, LocatedRef, LocatedSource<'keys, 'static, S>>,
    next_seq: Option<u64>,
    batch: VecDeque<PackRecord>,
    failure: Option<ReadError>,
}

/// How many records one step of a walk reads from the tree.
const WALK_BATCH: usize = 256;

impl<'keys, S: ShardSource> OwnedWalk<'keys, S> {
    fn new(
        reader: TreeReader<'keys, PackRecord, LocatedRef, LocatedSource<'keys, 'static, S>>,
    ) -> Self {
        Self {
            reader,
            next_seq: Some(0),
            batch: VecDeque::new(),
            failure: None,
        }
    }
}

impl<S: ShardSource> Iterator for OwnedWalk<'_, S> {
    type Item = Result<PackRecord, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.batch.is_empty()
            && self.failure.is_none()
            && let Some(from) = self.next_seq
        {
            self.next_seq = None;
            for item in self.reader.iter_from(&from.to_be_bytes()).take(WALK_BATCH) {
                match item {
                    Ok(record) => {
                        self.next_seq = record.pack_seq.checked_add(1);
                        self.batch.push_back(record);
                    }
                    Err(error) => {
                        self.failure = Some(error);
                        break;
                    }
                }
            }
        }
        match self.batch.pop_front() {
            Some(record) => Some(Ok(record)),
            None => self.failure.take().map(Err),
        }
    }
}

/// What a cached record is counted as: its struct, the shard IDs it owns and the slots of the
/// map and the queue.
fn record_weight(record: &PackRecord) -> usize {
    300 + 32 * record.shard_ids.len()
}

impl RecordCache {
    fn new(limit: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            limit,
        }
    }

    fn get(&self, seq: u64) -> Option<PackRecord> {
        self.map.get(&seq).cloned()
    }

    fn insert(&mut self, seq: u64, record: PackRecord) {
        let weight = record_weight(&record);
        if weight > self.limit || self.map.contains_key(&seq) {
            return;
        }
        while self.bytes + weight > self.limit {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(gone) = self.map.remove(&oldest) {
                self.bytes -= record_weight(&gone);
            }
        }
        self.bytes += weight;
        self.order.push_back(seq);
        self.map.insert(seq, record);
    }
}

/// The cache, locked. A poisoned lock means a thread panicked inside one of the few lines that
/// hold it, which is a bug and is not reached into (style guide, Concurrency).
fn lock(cache: &Mutex<RecordCache>) -> std::sync::MutexGuard<'_, RecordCache> {
    cache
        .lock()
        .expect("the record cache lock is never poisoned")
}

/// `used` plus `len`, if that stays within `limit`; `Limit` if not, before the record is kept.
fn charge_len(used: u64, len: usize, limit: u64) -> Result<u64, FormatError> {
    let len = u64::try_from(len).map_err(|_| FormatError::Limit)?;
    used.checked_add(len)
        .filter(|total| *total <= limit)
        .ok_or(FormatError::Limit)
}

/// `used` plus the encoded length of `record`, if that stays within `limit`.
fn charge(used: u64, record: &PackRecord, limit: u64) -> Result<u64, FormatError> {
    charge_len(used, record.encoded_len()?, limit)
}

/// A digest of an inline record, kept in place of the record: a located ref met again is
/// compared by it. It is held in memory only and never compared with a stored hash, so the label
/// is the one registered for hashing a pack, which separates it from every other use.
fn fingerprint(encoded: &[u8]) -> Hash32 {
    hash::hash(HashLabel::Pack, encoded)
}

impl PackTable {
    /// Reads the table `root` names, its nodes found through the located refs they carry.
    ///
    /// # Errors
    ///
    /// - The errors of [`TreeReader`](crate::tree::TreeReader) and
    ///   [`PackReader`](crate::table::PackReader).
    /// - `Binding` if two records have one `pack_id`, or if the pack record inside a located ref
    ///   differs from another located ref's record for that pack or from the table's own record
    ///   of it (the pack that holds the table's own nodes need not be listed in it: its record
    ///   would have to hold the hash of the pack that holds the record).
    pub fn load<S: ShardSource>(
        root: TreeRoot<LocatedRef>,
        keys: &EpochKeyring,
        shards: S,
    ) -> Result<Self, ReadError> {
        Self::load_within(root, keys, shards, PackLimits::FORMAT_0)
    }

    /// [`load`](Self::load) under `limits`.
    ///
    /// # Errors
    ///
    /// As [`load`](Self::load), and `Limit` if the table passes `limits`.
    pub fn load_within<S: ShardSource>(
        root: TreeRoot<LocatedRef>,
        keys: &EpochKeyring,
        shards: S,
        limits: PackLimits,
    ) -> Result<Self, ReadError> {
        // The root's count is signed and known before any node is read: a table over the limit
        // is refused here, so a hostile root cannot make a reader hold it (T-39).
        if root.count > limits.records {
            return Err(FormatError::Limit.into());
        }
        let mut located = LocatedSource::new(
            PackReader::new(keys, ByRef(&shards)),
            MetaKind::PackTable,
            None,
        );
        // The digest of the inline record of every located ref met on the way, by pack, each
        // counted by its encoded length before it is kept. An ordered map, not a hash map: it
        // grows entry by entry, where a hash map doubles and holds the old and the new table
        // at once (147 MiB against 95 MiB for the 1,284,380 entries the limit allows, measured).
        let mut inline: BTreeMap<PackId, Hash32> = BTreeMap::new();
        let mut inline_bytes = 0_u64;
        let source = |reference: &LocatedRef| {
            let encoded = reference.record.encoded()?;
            let print = fingerprint(&encoded);
            if let Some(seen) = inline.get(&reference.record.pack_id) {
                if *seen != print {
                    return Err(FormatError::Binding.into());
                }
            } else {
                inline_bytes = charge_len(inline_bytes, encoded.len(), limits.inline_bytes)?;
                inline.insert(reference.record.pack_id, print);
            }
            located.sealed(reference)
        };
        let mut reader = TreeReader::<PackRecord, LocatedRef, _>::new(root.clone(), keys, source)?;
        // Each record is counted before its pack is indexed: the count and the bytes, checked
        // arithmetic. The count is signed, so the index never takes more than that.
        let reserve = usize::try_from(root.count).map_err(|_| FormatError::Limit)?;
        let mut index: Vec<(PackId, u64)> = Vec::with_capacity(reserve);
        let mut epochs: BTreeSet<Epoch> = BTreeSet::new();
        let mut bytes = 0_u64;
        for record in reader.iter() {
            let record = record?;
            // Dead for a table whose nodes agree with its root: the leaf counts add up to
            // `root.count` (checked as each node is read, `Merkle` otherwise), which the check
            // above holds to `limits.records`, so no more records than that can be yielded. Kept
            // so that the bound on what is held does not rest on another module's check.
            if index.len() as u64 >= limits.records {
                return Err(FormatError::Limit.into());
            }
            bytes = charge(bytes, &record, limits.bytes)?;
            if index
                .last()
                .is_some_and(|(_, last)| *last >= record.pack_seq)
            {
                return Err(FormatError::Merkle.into());
            }
            epochs.insert(record.wrap_epoch);
            index.push((record.pack_id, record.pack_seq));
        }
        drop(reader);
        index.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        if index.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(FormatError::Binding.into());
        }
        let last = index.iter().map(|(_, seq)| *seq).max();
        let table = Self {
            count: index.len(),
            last,
            weight: bytes,
            inline_weight: inline_bytes,
            epochs,
            repr: Repr::Read(Box::new(ReadTable {
                root,
                index,
                cache: Mutex::new(RecordCache::new(RECORD_CACHE_BYTES)),
            })),
        };
        // A pack that the table lists and a located ref names must have one record. Nodes of a
        // table a writer made lie in packs the table does not list, so this reads nothing then.
        let packs = PackReader::new(keys, shards);
        for (pack_id, print) in &inline {
            if let Some(listed) = table.record(pack_id, &packs)?
                && fingerprint(&listed.encoded()?) != *print
            {
                return Err(FormatError::Binding.into());
            }
        }
        Ok(table)
    }

    /// A table of `records`, which must be in strictly increasing `pack_seq` order with every
    /// `pack_id` once: what a writer holds in memory before it writes the tree, and what the
    /// loaded table is compared with in tests.
    ///
    /// # Errors
    ///
    /// `Merkle` if `pack_seq` does not strictly increase, `Binding` if a `pack_id` repeats.
    pub fn from_records(records: Vec<PackRecord>) -> Result<Self, FormatError> {
        let weight = records
            .iter()
            .try_fold(0_u64, |used, record| charge(used, record, u64::MAX))?;
        let mut by_id: HashMap<PackId, usize> = HashMap::with_capacity(records.len());
        for (index, record) in records.iter().enumerate() {
            if index > 0 && records[index - 1].pack_seq >= record.pack_seq {
                return Err(FormatError::Merkle);
            }
            if by_id.insert(record.pack_id, index).is_some() {
                return Err(FormatError::Binding);
            }
        }
        let epochs = records.iter().map(|record| record.wrap_epoch).collect();
        Ok(Self {
            count: records.len(),
            last: records.last().map(|record| record.pack_seq),
            weight,
            inline_weight: 0,
            epochs,
            repr: Repr::Whole { records, by_id },
        })
    }

    /// Writes `records`, in strictly increasing `pack_seq` order, as a tree whose nodes `place`
    /// stores (see [`TreeWriter`]), cut under `split`, the pack-table key of the epoch: each
    /// node needs its pack before its parent can name it, so the references are located refs.
    /// The records come one at a time and none is kept, so a writer that reads the old table
    /// and rewraps it holds one record, not the table.
    ///
    /// # Errors
    ///
    /// The errors of [`TreeWriter`], of `place` and of `records`.
    pub fn write_records<P, E>(
        records: impl IntoIterator<Item = Result<PackRecord, E>>,
        place: P,
        split: &SplitKey,
    ) -> Result<TreeRoot<LocatedRef>, WriteError>
    where
        P: NodePlacer<Ref = LocatedRef>,
        WriteError: From<E>,
    {
        let mut writer = TreeWriter::new(place, split);
        for record in records {
            writer.push(record?)?;
        }
        writer.finish()
    }

    /// This table with its cache of records bounded by `bytes`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_record_cache(mut self, bytes: usize) -> Self {
        if let Repr::Read(read) = &mut self.repr {
            read.cache = Mutex::new(RecordCache::new(bytes));
        }
        self
    }

    /// The bytes this table holds in memory, as counted: the records and their index of a whole
    /// table, or the index and the cached records of a table that was read.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        match &self.repr {
            Repr::Whole { records, .. } => records.iter().map(record_weight).sum(),
            Repr::Read(read) => {
                read.index.len() * std::mem::size_of::<(PackId, u64)>() + lock(&read.cache).bytes
            }
        }
    }

    /// Drops the cached records of a table that was read, so that the next lookups read the
    /// tree again: a scrub starts from the medium.
    pub fn forget_records(&self) {
        if let Repr::Read(read) = &self.repr {
            let mut cache = lock(&read.cache);
            *cache = RecordCache::new(cache.limit);
        }
    }

    /// The records the cache of a table that was read holds now (0 for a whole table).
    #[cfg(test)]
    pub(crate) fn cached_records(&self) -> usize {
        match &self.repr {
            Repr::Whole { .. } => 0,
            Repr::Read(read) => lock(&read.cache).map.len(),
        }
    }

    /// The record of `pack_id`, owned: `None` if the table lists no such pack.
    ///
    /// `packs` is the reader the caller reads with (its keys, its source and its cache of
    /// packs): a table that was read finds a record it does not hold in the tree through it.
    ///
    /// # Errors
    ///
    /// The errors of reading a node of the table (`NotFound`, `ShardHash`, `Binding` and the
    /// rest of FS-58), for a record that is not held; `Binding` if the tree has no record, or
    /// another, where the index says one is.
    pub fn record<S: ShardSource>(
        &self,
        pack_id: &PackId,
        packs: &PackReader<'_, S>,
    ) -> Result<Option<PackRecord>, ReadError> {
        let ReadTable { root, index, cache } = match &self.repr {
            Repr::Whole { records, by_id } => {
                return Ok(by_id.get(pack_id).map(|at| records[*at].clone()));
            }
            Repr::Read(read) => &**read,
        };
        let Ok(at) = index.binary_search_by(|(id, _)| id.as_bytes().cmp(pack_id.as_bytes())) else {
            return Ok(None);
        };
        let seq = index[at].1;
        // A held record is answered only if it is the pack's: a cache keyed by sequence number
        // must not turn an index that says another pack for it into that pack's record.
        if let Some(held) = lock(cache).get(seq) {
            return if held.pack_id == *pack_id {
                Ok(Some(held))
            } else {
                Err(FormatError::Binding.into())
            };
        }
        let source = LocatedSource::new(packs.by_ref(), MetaKind::PackTable, None);
        let mut tree =
            TreeReader::<PackRecord, LocatedRef, _>::new(root.clone(), packs.keys(), source)?;
        // The record and the few after it: packs written together lie together in the table,
        // so one descent serves the packs of one file. Each is as the tree gave it, checked
        // before it is kept.
        let mut walk = tree.iter_from(&seq.to_be_bytes());
        let record = walk
            .next()
            .transpose()?
            .filter(|record| record.pack_id == *pack_id && record.pack_seq == seq)
            .ok_or(FormatError::Binding)?;
        let mut following = Vec::new();
        for next in walk.take(LOOKAHEAD - 1).map_while(Result::ok) {
            following.push(next);
        }
        let mut cache = lock(cache);
        // Keyed by sequence number and found through the index first, so a record of a pack
        // the index does not hold is never answered.
        for next in following {
            cache.insert(next.pack_seq, next);
        }
        // Last, so that the record asked for is the newest and the one kept.
        cache.insert(seq, record.clone());
        drop(cache);
        Ok(Some(record))
    }

    /// The bytes of the records, each counted as encoded, as the limit counts them.
    #[must_use]
    pub const fn weight(&self) -> u64 {
        self.weight
    }

    /// The bytes of the inline records the located refs of the tree carried, one for each
    /// distinct pack, as the limit counts them.
    #[must_use]
    pub const fn inline_weight(&self) -> u64 {
        self.inline_weight
    }

    /// The records in `pack_seq` order, each owned; an error ends the walk. A table that was
    /// read walks its tree through `packs`, one node at a time.
    pub fn iter<'t, S: ShardSource + 't>(
        &'t self,
        packs: PackReader<'t, S>,
    ) -> Box<dyn Iterator<Item = Result<PackRecord, ReadError>> + 't> {
        match &self.repr {
            Repr::Whole { records, .. } => Box::new(records.iter().cloned().map(Ok)),
            Repr::Read(read) => {
                let root = &read.root;
                let keys = packs.keys();
                let source = LocatedSource::new(packs, MetaKind::PackTable, None);
                match TreeReader::<PackRecord, LocatedRef, _>::new(root.clone(), keys, source) {
                    Ok(reader) => Box::new(OwnedWalk::new(reader)),
                    Err(error) => Box::new(std::iter::once(Err(error))),
                }
            }
        }
    }

    /// The epochs the pack keys of the table's records are wrapped under.
    pub fn wrap_epochs(&self) -> impl Iterator<Item = &Epoch> {
        self.epochs.iter()
    }

    /// The highest `pack_seq` the table lists, the last in its order: `None` for an empty table.
    #[must_use]
    pub const fn last_seq(&self) -> Option<u64> {
        self.last
    }

    /// The number of packs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether the table is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Checks a located ref's inline record against this table's.
    ///
    /// # Errors
    ///
    /// `MissingKey` if the table has no such pack, `Binding` if its record differs, and the
    /// errors of [`record`](Self::record).
    pub fn check_inline<S: ShardSource>(
        &self,
        inline: &PackRecord,
        packs: &PackReader<'_, S>,
    ) -> Result<(), ReadError> {
        match self.record(&inline.pack_id, packs)? {
            Some(listed) if listed == *inline => Ok(()),
            Some(_) => Err(FormatError::Binding.into()),
            None => Err(FormatError::MissingKey.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::{MetaContext, MetaKey, MetaKind};
    use crate::table::epoch_keys_tests::{kek, vault};
    use crate::table::test_support::{Shards, epoch, located, located_tree, pack_id, record};
    use crate::tree::test_support::ring;

    /// A reader that finds no shard: what a table that holds its records never asks.
    fn nothing(ring: &EpochKeyring) -> PackReader<'_, impl ShardSource> {
        PackReader::new(ring, |_: &crypthix_types::id::ShardId| {
            Err(ReadError::NotFound)
        })
    }

    fn pack_table_key() -> MetaKey {
        MetaKey::derive(
            &kek(5),
            MetaContext::new(vault(), MetaKind::PackTable, epoch(2)),
        )
        .expect("derives")
    }

    fn load(records: Vec<PackRecord>, first_pack: u8) -> Result<PackTable, ReadError> {
        let (packs, root) = located_tree(records, &pack_table_key(), first_pack);
        let shards = Shards::new(&packs.iter().collect::<Vec<_>>());
        PackTable::load(root, &ring(), shards.source())
    }

    /// A reader over the nodes of a table of `records`.
    fn nodes_of(
        records: &[PackRecord],
        first_pack: u8,
    ) -> (PackTable, Shards, crate::tree::TreeRoot<LocatedRef>) {
        let (packs, root) = located_tree(records.to_vec(), &pack_table_key(), first_pack);
        let shards = Shards::new(&packs.iter().collect::<Vec<_>>());
        let table = PackTable::load(root.clone(), &ring(), shards.source()).expect("loads");
        (table, shards, root)
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_table_is_read_in_sequence_order_and_found_by_pack_id() {
        let records: Vec<PackRecord> = (1..=6).map(|n| record(n, u64::from(n) * 10)).collect();
        let (table, shards, _) = nodes_of(&records, 100);
        assert_eq!((table.len(), table.is_empty()), (6, false));
        let ring = ring();
        let reader = || PackReader::new(&ring, shards.source());
        let walked: Result<Vec<PackRecord>, ReadError> = table.iter(reader()).collect();
        assert_eq!(walked, Ok(records.clone()));
        assert_eq!(
            table.record(&pack_id(4), &reader()),
            Ok(Some(records[3].clone()))
        );
        assert_eq!(table.record(&pack_id(9), &reader()), Ok(None));
        let (empty, _, _) = nodes_of(&[], 100);
        assert!(empty.is_empty());
        assert_eq!(
            empty.check_inline(&records[0], &reader()),
            Err(ReadError::Format(FormatError::MissingKey))
        );
    }

    #[test]
    fn a_table_made_of_records_checks_order_and_ids_and_writes_a_tree() {
        let records: Vec<PackRecord> = (1..=4).map(|n| record(n, u64::from(n))).collect();
        let table = PackTable::from_records(records.clone()).expect("valid");
        assert_eq!(table.len(), 4);
        let ring = ring();
        assert_eq!(
            table.record(&pack_id(3), &nothing(&ring)),
            Ok(Some(records[2].clone()))
        );
        let merkle = Err(FormatError::Merkle);
        let mut again = records.clone();
        again[3].pack_seq = 3;
        assert_eq!(PackTable::from_records(again).map(|_| ()), merkle);
        let mut backwards = records.clone();
        backwards.reverse();
        assert_eq!(PackTable::from_records(backwards).map(|_| ()), merkle);
        let mut same_id = records.clone();
        same_id[3] = record(1, 4);
        assert_eq!(
            PackTable::from_records(same_id).map(|_| ()),
            Err(FormatError::Binding)
        );
        let mut placed = 0;
        let root = PackTable::write_records(
            records.iter().cloned().map(Ok::<_, WriteError>),
            |_: u8, _: &[u8]| {
                placed += 1;
                Ok(located(u8::try_from(placed).expect("small")))
            },
            pack_table_key().split_key(),
        )
        .expect("writes");
        assert_eq!(table.len(), 4);
        assert_eq!((root.count, root.level, placed), (4, 0, 1));
    }

    /// What the tree gives for a sequence number must be the record of the pack asked for: an
    /// index that says another is `Binding`, never the other pack's record.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_record_that_the_tree_gives_for_another_pack_than_the_index_says_is_binding() {
        let records: Vec<PackRecord> = (1..=6).map(|n| record(n, u64::from(n) * 10)).collect();
        let (mut table, shards, _) = nodes_of(&records, 100);
        let Repr::Read(read) = &mut table.repr else {
            panic!("a loaded table");
        };
        let at = |id: PackId| {
            read.index
                .iter()
                .position(|(listed, _)| *listed == id)
                .expect("listed")
        };
        let (two, three) = (at(pack_id(2)), at(pack_id(3)));
        let (seq_two, seq_three) = (read.index[two].1, read.index[three].1);
        read.index[two].1 = seq_three;
        read.index[three].1 = seq_two;
        let ring = ring();
        let packs = PackReader::new(&ring, shards.source());
        assert_eq!(
            table.record(&pack_id(2), &packs),
            Err(ReadError::Format(FormatError::Binding))
        );
        assert_eq!(
            table.record(&pack_id(3), &packs),
            Err(ReadError::Format(FormatError::Binding))
        );
        assert!(matches!(table.record(&pack_id(4), &packs), Ok(Some(_))));
    }

    /// The same, for a record the cache holds: a lookup of one pack reads the next few records
    /// too and keeps them by sequence number, so an index that then says another pack for a
    /// held sequence number must not be answered with the held record.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_held_record_of_another_pack_than_the_index_says_is_binding() {
        let records: Vec<PackRecord> = (1..=6).map(|n| record(n, u64::from(n) * 10)).collect();
        let (mut table, shards, _) = nodes_of(&records, 100);
        let ring = ring();
        let packs = PackReader::new(&ring, shards.source());
        // Fills the cache with the records after it.
        assert!(matches!(table.record(&pack_id(1), &packs), Ok(Some(_))));
        assert!(table.cached_records() > 2, "the lookahead is held");
        let Repr::Read(read) = &mut table.repr else {
            panic!("a loaded table");
        };
        let at = |id: PackId| {
            read.index
                .iter()
                .position(|(listed, _)| *listed == id)
                .expect("listed")
        };
        let (two, three) = (at(pack_id(2)), at(pack_id(3)));
        let (seq_two, seq_three) = (read.index[two].1, read.index[three].1);
        read.index[two].1 = seq_three;
        read.index[three].1 = seq_two;
        assert_eq!(
            table.record(&pack_id(2), &packs),
            Err(ReadError::Format(FormatError::Binding))
        );
        assert_eq!(
            table.record(&pack_id(3), &packs),
            Err(ReadError::Format(FormatError::Binding))
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_pack_id_may_appear_once() {
        let mut records: Vec<PackRecord> = (1..=3).map(|n| record(n, u64::from(n))).collect();
        records[2] = PackRecord {
            pack_seq: 3,
            ..record(1, 3)
        };
        assert_eq!(
            load(records, 100).map(|_| ()),
            Err(ReadError::Format(FormatError::Binding))
        );
    }

    /// A record of pack `n` in sequence `seq` that lists `ids` shard IDs (k = ids, m = 0).
    fn wide(n: u8, seq: u64, ids: usize) -> PackRecord {
        PackRecord {
            k: u8::try_from(ids).expect("at most 255"),
            shard_ids: (0..ids)
                .map(|i| {
                    crypthix_types::id::ShardId::try_from_bytes(
                        [u8::try_from(i % 250).expect("small") + 1; 32],
                    )
                    .expect("non-zero")
                })
                .collect(),
            ..record(n, seq)
        }
    }

    fn weight_of(records: &[PackRecord]) -> u64 {
        records
            .iter()
            .map(|record| u64::try_from(record.encoded_len().expect("encodes")).expect("fits"))
            .sum()
    }

    /// Loads `records` as a tree whose nodes are packs of their own, under `limits`; the number
    /// of shard fetches comes with the result.
    fn load_within(
        records: Vec<PackRecord>,
        limits: PackLimits,
    ) -> (Result<PackTable, ReadError>, usize, u64) {
        let (packs, root) = located_tree(records, &pack_table_key(), 211);
        let nodes = weight_of(
            &packs
                .iter()
                .map(|pack| pack.record.clone())
                .collect::<Vec<_>>(),
        );
        let shards = Shards::new(&packs.iter().collect::<Vec<_>>());
        let loaded = PackTable::load_within(root, &ring(), shards.source(), limits);
        (loaded, shards.reads.get(), nodes)
    }

    const FREE: PackLimits = PackLimits {
        records: u64::MAX,
        bytes: u64::MAX,
        inline_bytes: u64::MAX,
    };

    /// The bytes of the records are counted as they are encoded, with 255 shard IDs in some of
    /// them, and the limit is exact: the table at the limit loads, one byte under it does not.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_byte_limit_is_exact_for_records_with_255_shard_ids() {
        let records = vec![
            wide(1, 1, 255),
            record(2, 2),
            wide(3, 3, 255),
            wide(4, 4, 24),
            wide(5, 5, 255),
        ];
        let total = weight_of(&records);
        let (loaded, _, _) = load_within(
            records.clone(),
            PackLimits {
                bytes: total,
                ..FREE
            },
        );
        let table = loaded.expect("a table at the limit loads");
        assert_eq!(table.weight(), total);
        assert_eq!(table.len(), 5);
        let (refused, _, _) = load_within(
            records,
            PackLimits {
                bytes: total - 1,
                ..FREE
            },
        );
        assert_eq!(
            refused.map(|_| ()),
            Err(ReadError::Format(FormatError::Limit))
        );
    }

    /// The count limit stays: a root that names more records than the limit is refused before
    /// any node is fetched, and one at the limit loads.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_count_limit_is_exact_and_refuses_before_any_node_is_read() {
        let records: Vec<PackRecord> = (1..=6).map(|n| record(n, u64::from(n))).collect();
        let at = PackLimits { records: 6, ..FREE };
        assert!(load_within(records.clone(), at).0.is_ok());
        let (refused, reads, _) = load_within(records, PackLimits { records: 5, ..FREE });
        assert_eq!(
            refused.map(|_| ()),
            Err(ReadError::Format(FormatError::Limit))
        );
        assert_eq!(reads, 0, "refused from the signed count, before a fetch");
    }

    /// The inline record of each located ref met is counted too, and the limit on them is exact.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_inline_records_are_counted_and_their_limit_is_exact() {
        let records: Vec<PackRecord> = (1..=200).map(|n| record(n, u64::from(n))).collect();
        let (probe, _, nodes) = load_within(records.clone(), FREE);
        let table = probe.expect("loads");
        assert!(nodes > 0 && table.inline_weight() == nodes, "{nodes}");
        let (at, _, _) = load_within(
            records.clone(),
            PackLimits {
                inline_bytes: nodes,
                ..FREE
            },
        );
        assert!(at.is_ok(), "the clones at the limit load");
        let (over, _, _) = load_within(
            records,
            PackLimits {
                inline_bytes: nodes - 1,
                ..FREE
            },
        );
        assert_eq!(over.map(|_| ()), Err(ReadError::Format(FormatError::Limit)));
    }

    /// A located ref whose inline record alone passes the limit is refused before that clone is
    /// kept and before its pack is fetched.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn an_inline_record_past_the_limit_is_refused_before_it_is_kept_or_fetched() {
        let records: Vec<PackRecord> = (1..=3).map(|n| record(n, u64::from(n))).collect();
        let (packs, mut root) = located_tree(records, &pack_table_key(), 100);
        root.reference.record = wide(200, 200, 255);
        let shards = Shards::new(&packs.iter().collect::<Vec<_>>());
        let one_id = u64::try_from(record(1, 1).encoded_len().expect("encodes")).expect("fits");
        let loaded = PackTable::load_within(
            root,
            &ring(),
            shards.source(),
            PackLimits {
                inline_bytes: one_id * 40,
                ..FREE
            },
        );
        assert_eq!(
            loaded.map(|_| ()),
            Err(ReadError::Format(FormatError::Limit))
        );
        assert_eq!(shards.reads.get(), 0, "no fetch for the refused clone");
    }

    /// The widest record of `ids` shard IDs (k and m from 24 on, the widest numbers): the
    /// arithmetic of the figures in FS-87.
    fn widest(ids: u64) -> u64 {
        221 + 34 * (ids - 1) + if ids >= 24 { 3 } else { 0 }
    }

    /// The most nodes a tree of `count` entries has (FS-95 item 5: every level has at most
    /// `(n - 1) / 16 + 1` nodes for `n` items below), summed over its levels.
    fn most_nodes(count: u64) -> u64 {
        let (mut total, mut items) = (0, count);
        while items > 1 {
            items = (items - 1) / 16 + 1;
            total += items;
        }
        total + 1
    }

    /// The limits leave room: the count limit is the one a table of Phase 1 packs (one shard
    /// each) reaches first; the layouts planned for E9 (k + m of 14, 29 and up to 255) fit tens
    /// of thousands to hundreds of thousands of packs; and the inline records of any tree a
    /// writer makes (a located ref per node, one record per pack that holds table nodes, one
    /// shard each in Phase 1) stay far under their limit.
    #[test]
    fn the_limits_leave_room_for_phase_1_tables_and_for_the_layouts_planned_for_e9() {
        assert!(MAX_PACK_RECORDS * widest(1) <= MAX_PACK_TABLE_BYTES);
        assert!(MAX_PACK_TABLE_BYTES / widest(14) >= 400_000);
        assert!(MAX_PACK_TABLE_BYTES / widest(29) >= 200_000);
        assert!(MAX_PACK_TABLE_BYTES / widest(255) >= 30_000);
        assert_eq!(widest(255), 8_860);
        let nodes = most_nodes(MAX_PACK_RECORDS);
        assert!(nodes <= 70_000, "{nodes}");
        assert!(nodes * widest(1) <= MAX_PACK_INLINE_BYTES / 16);
        assert!(nodes * widest(99) <= MAX_PACK_INLINE_BYTES);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_located_ref_must_agree_with_the_table_about_its_own_pack() {
        let (table, shards, _) = nodes_of(
            &(1..=3).map(|n| record(n, u64::from(n))).collect::<Vec<_>>(),
            100,
        );
        let ring = ring();
        let packs = PackReader::new(&ring, shards.source());
        let listed = table
            .record(&pack_id(2), &packs)
            .expect("reads")
            .expect("listed");
        assert_eq!(table.check_inline(&listed, &packs), Ok(()));
        let binding = Err(ReadError::Format(FormatError::Binding));
        let changed = PackRecord {
            size_class: 19,
            ..listed.clone()
        };
        assert_eq!(table.check_inline(&changed, &packs), binding);
        let other_shard = PackRecord {
            k: 1,
            pack_seq: 99,
            ..listed
        };
        assert_eq!(table.check_inline(&other_shard, &packs), binding);
        assert_eq!(
            table.check_inline(&record(7, 7), &packs),
            Err(ReadError::Format(FormatError::MissingKey))
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_node_pack_that_is_listed_with_another_record_is_binding() {
        // The table lists pack 100 (the pack of its own leaf), but not as the leaf's located
        // ref says.
        let records = vec![record(100, 1), record(5, 2)];
        assert_eq!(
            load(records, 100).map(|_| ()),
            Err(ReadError::Format(FormatError::Binding))
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn two_located_refs_may_not_disagree_about_one_pack() {
        // 4,097 records make two leaves and a root; the two leaves are put in packs with one ID
        // but two sequence numbers. Every record has an ID of its own, so that only the
        // disagreement of the two located refs can be what is refused.
        let records: Vec<PackRecord> = (1..=4097u64)
            .map(|seq| {
                let mut id = [9_u8; 16];
                id[..8].copy_from_slice(&seq.to_be_bytes());
                PackRecord {
                    pack_id: PackId::try_from_bytes(id).expect("non-zero"),
                    ..record(1, seq)
                }
            })
            .collect();
        let mut writer_packs = Vec::new();
        let key = pack_table_key();
        let mut count = 0u64;
        let mut tree = crate::tree::TreeWriter::new(
            |_l: u8, cbor: &[u8]| {
                count += 1;
                let sealed = crate::blob::seal_meta_blob(&key, cbor)?;
                let loc_key = crate::pack::LocKey::meta(6, sealed.blob_id()).expect("kind");
                let reference = crate::table::BlobRef::to_sealed(
                    *sealed.blob_id(),
                    sealed.sealed(),
                    Some(epoch(2)),
                );
                let length = sealed.sealed().len() as u64;
                let pack = crate::table::test_support::make_pack(
                    250,
                    count,
                    crate::pack::PackKind::Meta,
                    &[(loc_key, sealed.into_sealed())],
                );
                let located = LocatedRef::new(reference, pack.record.clone(), 0, length);
                writer_packs.push(pack);
                Ok(located)
            },
            key.split_key(),
        );
        for record in records {
            tree.push(record).expect("pushes");
        }
        let root = tree.finish().expect("finishes");
        let shards = Shards::new(&writer_packs.iter().collect::<Vec<_>>());
        assert_eq!(
            PackTable::load(root, &ring(), shards.source()).map(|_| ()),
            Err(ReadError::Format(FormatError::Binding))
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_missing_node_pack_is_not_found() {
        let (packs, root) = located_tree(
            (1..=3).map(|n| record(n, u64::from(n))),
            &pack_table_key(),
            100,
        );
        let shards = Shards::new(&[]);
        let _ = packs;
        assert_eq!(
            PackTable::load(root, &ring(), shards.source()).map(|_| ()),
            Err(ReadError::NotFound)
        );
    }
}

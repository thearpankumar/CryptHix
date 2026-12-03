//! The pack table (format spec 10.5): every pack, in the order it was added.

use std::collections::HashMap;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::PackId;

use crate::blob::{MetaKind, SplitKey};
use crate::error::{ReadError, WriteError};
use crate::table::{EpochKeyring, LocatedRef, LocatedSource, PackReader, PackRecord, ShardSource};
use crate::tree::{NodePlacer, NodeSource, TreeReader, TreeRoot, TreeWriter};

/// The most packs one root's pack table may list: 2^20. The table is held whole in memory by a
/// reader and a writer (a pack is found by its ID and the tree is sorted by sequence number), so
/// a root that names more is refused with `Limit` before any node is read, and a commit that
/// would name more stops with [`PackTableFull`](crate::error::WriteError::PackTableFull). The
/// count alone does not bound the memory, since a record lists `k + m` shard IDs (1 to 255):
/// [`MAX_PACK_TABLE_BYTES`] bounds the bytes of the records too. A record held in memory takes
/// about 270 bytes with one shard ID (a measured sum of `size_of` and the heap it owns, the
/// `by_id` slot included) and 32 more for each further ID, against 209 to 221 bytes as encoded;
/// at the smallest packs (256 KiB) 2^20 records of one shard are 256 GiB of packs and about
/// 290 MB of table, held twice during a commit; at the default 4 MiB, 4 TiB.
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

/// The records of the pack table, read whole and checked: in `pack_seq` order (the tree's key
/// order), with every `pack_id` once (FS-58). The table is read whole because a pack is found
/// by ID, which is not its sort key; its size is the number of packs, each of a size class of at
/// least 256 KiB.
#[derive(Debug)]
pub struct PackTable {
    records: Vec<PackRecord>,
    by_id: HashMap<PackId, usize>,
    /// The bytes of the records, each as encoded.
    weight: u64,
    /// The bytes of the inline records the located refs carried, when the table was read.
    inline_weight: u64,
}

/// `used` plus the encoded length of `record`, if that stays within `limit`; `Limit` if not,
/// before the record is kept.
fn charge(used: u64, record: &PackRecord, limit: u64) -> Result<u64, FormatError> {
    let len = u64::try_from(record.encoded_len()?).map_err(|_| FormatError::Limit)?;
    used.checked_add(len)
        .filter(|total| *total <= limit)
        .ok_or(FormatError::Limit)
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
        let mut located =
            LocatedSource::new(PackReader::new(keys, shards), MetaKind::PackTable, None);
        // The inline record of every located ref met on the way, by pack, each counted by its
        // encoded length before it is kept.
        let mut inline: HashMap<PackId, PackRecord> = HashMap::new();
        let mut inline_bytes = 0_u64;
        let source = |reference: &LocatedRef| {
            if let Some(seen) = inline.get(&reference.record.pack_id) {
                if *seen != reference.record {
                    return Err(FormatError::Binding.into());
                }
            } else {
                inline_bytes = charge(inline_bytes, &reference.record, limits.inline_bytes)?;
                inline.insert(reference.record.pack_id, reference.record.clone());
            }
            located.sealed(reference)
        };
        let mut reader = TreeReader::<PackRecord, LocatedRef, _>::new(root, keys, source)?;
        // Each record is counted before it is kept: the count and the bytes, checked arithmetic.
        let mut records: Vec<PackRecord> = Vec::new();
        let mut bytes = 0_u64;
        for record in reader.iter() {
            let record = record?;
            // Dead for a table whose nodes agree with its root: the leaf counts add up to
            // `root.count` (checked as each node is read, `Merkle` otherwise), which the check
            // above holds to `limits.records`, so no more records than that can be yielded. Kept
            // so that the bound on what is held does not rest on another module's check.
            if records.len() as u64 >= limits.records {
                return Err(FormatError::Limit.into());
            }
            bytes = charge(bytes, &record, limits.bytes)?;
            records.push(record);
        }
        drop(reader);
        let mut table = Self::from_parts(records, bytes)?;
        table.inline_weight = inline_bytes;
        for record in inline.values() {
            if table
                .by_id
                .get(&record.pack_id)
                .is_some_and(|index| table.records[*index] != *record)
            {
                return Err(FormatError::Binding.into());
            }
        }
        Ok(table)
    }

    /// A table of `records`, which must be in strictly increasing `pack_seq` order with every
    /// `pack_id` once: what a writer holds in memory before it writes the tree, and what
    /// [`load`](Self::load) returns.
    ///
    /// # Errors
    ///
    /// `Merkle` if `pack_seq` does not strictly increase, `Binding` if a `pack_id` repeats.
    pub fn from_records(records: Vec<PackRecord>) -> Result<Self, FormatError> {
        let weight = records
            .iter()
            .try_fold(0_u64, |used, record| charge(used, record, u64::MAX))?;
        Self::from_parts(records, weight)
    }

    /// A table of `records` whose weight is already known (`load_within` counted it as it read).
    fn from_parts(records: Vec<PackRecord>, weight: u64) -> Result<Self, FormatError> {
        let mut by_id: HashMap<PackId, usize> = HashMap::with_capacity(records.len());
        for (index, record) in records.iter().enumerate() {
            if index > 0 && records[index - 1].pack_seq >= record.pack_seq {
                return Err(FormatError::Merkle);
            }
            if by_id.insert(record.pack_id, index).is_some() {
                return Err(FormatError::Binding);
            }
        }
        Ok(Self {
            records,
            by_id,
            weight,
            inline_weight: 0,
        })
    }

    /// Writes the table as a tree whose nodes `place` stores (see [`TreeWriter`]), cut under
    /// `split`, the pack-table key of the epoch: each node needs its pack before its parent can
    /// name it, so the references are located refs.
    ///
    /// # Errors
    ///
    /// The errors of [`TreeWriter`] and of `place`.
    pub fn write<P>(&self, place: P, split: &SplitKey) -> Result<TreeRoot<LocatedRef>, WriteError>
    where
        P: NodePlacer<Ref = LocatedRef>,
    {
        let mut writer = TreeWriter::new(place, split);
        for record in &self.records {
            writer.push(record.clone())?;
        }
        writer.finish()
    }

    /// The record of `pack_id`, owned: `None` if the table lists no such pack.
    ///
    /// `packs` is the reader the caller reads with; a table that does not hold its records reads
    /// them through it.
    ///
    /// # Errors
    ///
    /// The errors of reading a node of the table, for a table that reads its records.
    pub fn record<S: ShardSource>(
        &self,
        pack_id: &PackId,
        _packs: &PackReader<'_, S>,
    ) -> Result<Option<PackRecord>, ReadError> {
        Ok(self
            .by_id
            .get(pack_id)
            .map(|index| self.records[*index].clone()))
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

    /// The records in `pack_seq` order, each owned; an error ends the walk.
    pub fn iter<'t, S: ShardSource>(
        &'t self,
        _packs: PackReader<'_, S>,
    ) -> impl Iterator<Item = Result<PackRecord, ReadError>> + 't {
        self.records.iter().cloned().map(Ok)
    }

    /// The highest `pack_seq` the table lists, the last in its order: `None` for an empty table.
    #[must_use]
    pub fn last_seq(&self) -> Option<u64> {
        self.records.last().map(|record| record.pack_seq)
    }

    /// The number of packs.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the table is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.records.is_empty()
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

    #[test]
    fn a_table_is_read_in_sequence_order_and_found_by_pack_id() {
        let records: Vec<PackRecord> = (1..=6).map(|n| record(n, u64::from(n) * 10)).collect();
        let table = load(records.clone(), 100).expect("loads");
        assert_eq!((table.len(), table.is_empty()), (6, false));
        let ring = ring();
        let walked: Result<Vec<PackRecord>, ReadError> = table.iter(nothing(&ring)).collect();
        assert_eq!(walked, Ok(records.clone()));
        assert_eq!(
            table.record(&pack_id(4), &nothing(&ring)),
            Ok(Some(records[3].clone()))
        );
        assert_eq!(table.record(&pack_id(9), &nothing(&ring)), Ok(None));
        let empty = load(Vec::new(), 100).expect("loads");
        assert!(empty.is_empty());
        assert_eq!(
            empty.check_inline(&records[0], &nothing(&ring)),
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
        let root = table
            .write(
                |_: u8, _: &[u8]| {
                    placed += 1;
                    Ok(located(u8::try_from(placed).expect("small")))
                },
                pack_table_key().split_key(),
            )
            .expect("writes");
        assert_eq!((root.count, root.level, placed), (4, 0, 1));
    }

    #[test]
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
    fn a_located_ref_must_agree_with_the_table_about_its_own_pack() {
        let table = load((1..=3).map(|n| record(n, u64::from(n))).collect(), 100).expect("loads");
        let ring = ring();
        let packs = nothing(&ring);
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
    fn two_located_refs_may_not_disagree_about_one_pack() {
        // 4,097 records make two leaves and a root; the two leaves are put in packs with one ID
        // but two sequence numbers.
        let records: Vec<PackRecord> = (1..=4097u64)
            .map(|seq| record(u8::try_from(seq % 200).expect("small") + 1, seq))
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

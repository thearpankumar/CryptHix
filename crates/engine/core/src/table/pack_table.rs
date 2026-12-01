//! The pack table (format spec 10.5): every pack, in the order it was added.

use std::collections::HashMap;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::PackId;

use crate::blob::{MetaKind, SplitKey};
use crate::error::{ReadError, WriteError};
use crate::table::{EpochKeyring, LocatedRef, LocatedSource, PackReader, PackRecord, ShardSource};
use crate::tree::{NodePlacer, NodeSource, TreeReader, TreeRoot, TreeWriter};

/// The most packs one root's pack table may list: 2^20. The table is held whole in memory by a
/// reader and a writer (a pack is found by its ID and the tree is sorted by sequence number), at
/// a measured few hundred bytes a record, so a root that names more is refused with `Limit`
/// before any node is read, and a commit that would name more stops with
/// [`PackTableFull`](crate::error::WriteError::PackTableFull). At the smallest packs (256 KiB)
/// that is 256 GiB of packs and about 290 MB of table (about 270 bytes a record, held twice during a commit); at the default 4 MiB, 4 TiB.
pub const MAX_PACK_RECORDS: u64 = 1 << 20;

/// The records of the pack table, read whole and checked: in `pack_seq` order (the tree's key
/// order), with every `pack_id` once (FS-58). The table is read whole because a pack is found
/// by ID, which is not its sort key; its size is the number of packs, each of a size class of at
/// least 256 KiB.
#[derive(Debug)]
pub struct PackTable {
    records: Vec<PackRecord>,
    by_id: HashMap<PackId, usize>,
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
        // The root's count is signed and known before any node is read: a table over the limit
        // is refused here, so a hostile root cannot make a reader hold it (T-39).
        if root.count > MAX_PACK_RECORDS {
            return Err(FormatError::Limit.into());
        }
        let mut located =
            LocatedSource::new(PackReader::new(keys, shards), MetaKind::PackTable, None);
        // The inline record of every located ref met on the way, by pack.
        let mut inline: HashMap<PackId, PackRecord> = HashMap::new();
        let source = |reference: &LocatedRef| {
            let seen = inline
                .entry(reference.record.pack_id)
                .or_insert_with(|| reference.record.clone());
            if *seen != reference.record {
                return Err(FormatError::Binding.into());
            }
            located.sealed(reference)
        };
        let mut reader = TreeReader::<PackRecord, LocatedRef, _>::new(root, keys, source)?;
        let records = reader
            .iter()
            .collect::<Result<Vec<PackRecord>, ReadError>>()?;
        drop(reader);
        let table = Self::from_records(records)?;
        for record in inline.values() {
            if table
                .record(&record.pack_id)
                .is_some_and(|listed| listed != record)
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
        let mut by_id: HashMap<PackId, usize> = HashMap::with_capacity(records.len());
        for (index, record) in records.iter().enumerate() {
            if index > 0 && records[index - 1].pack_seq >= record.pack_seq {
                return Err(FormatError::Merkle);
            }
            if by_id.insert(record.pack_id, index).is_some() {
                return Err(FormatError::Binding);
            }
        }
        Ok(Self { records, by_id })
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

    /// The record of `pack_id`.
    #[must_use]
    pub fn record(&self, pack_id: &PackId) -> Option<&PackRecord> {
        self.by_id.get(pack_id).map(|index| &self.records[*index])
    }

    /// The records in `pack_seq` order.
    pub fn iter(&self) -> impl Iterator<Item = &PackRecord> {
        self.records.iter()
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
    /// `MissingKey` if the table has no such pack, `Binding` if its record differs.
    pub fn check_inline(&self, inline: &PackRecord) -> Result<(), FormatError> {
        match self.record(&inline.pack_id) {
            Some(listed) if listed == inline => Ok(()),
            Some(_) => Err(FormatError::Binding),
            None => Err(FormatError::MissingKey),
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
        assert_eq!(table.iter().cloned().collect::<Vec<_>>(), records);
        assert_eq!(table.record(&pack_id(4)), Some(&records[3]));
        assert_eq!(table.record(&pack_id(9)), None);
        let empty = load(Vec::new(), 100).expect("loads");
        assert!(empty.is_empty());
        assert_eq!(
            empty.check_inline(&records[0]),
            Err(FormatError::MissingKey)
        );
    }

    #[test]
    fn a_table_made_of_records_checks_order_and_ids_and_writes_a_tree() {
        let records: Vec<PackRecord> = (1..=4).map(|n| record(n, u64::from(n))).collect();
        let table = PackTable::from_records(records.clone()).expect("valid");
        assert_eq!(table.len(), 4);
        assert_eq!(table.record(&pack_id(3)), Some(&records[2]));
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

    #[test]
    fn a_located_ref_must_agree_with_the_table_about_its_own_pack() {
        let table = load((1..=3).map(|n| record(n, u64::from(n))).collect(), 100).expect("loads");
        let listed = table.record(&pack_id(2)).expect("listed").clone();
        assert_eq!(table.check_inline(&listed), Ok(()));
        let changed = PackRecord {
            size_class: 19,
            ..listed.clone()
        };
        assert_eq!(table.check_inline(&changed), Err(FormatError::Binding));
        let other_shard = PackRecord {
            k: 1,
            pack_seq: 99,
            ..listed
        };
        assert_eq!(table.check_inline(&other_shard), Err(FormatError::Binding));
        assert_eq!(
            table.check_inline(&record(7, 7)),
            Err(FormatError::MissingKey)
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

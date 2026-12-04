//! The final check of a commit: what it wrote and what it links to, without reading the vault
//! (FS-88, M-45, T-91; part 7d2).

use std::collections::{BTreeMap, HashSet};

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch};

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::index::IndexEntry;
use crate::read::verify_changes::check_leaf;
use crate::read::{TreeRoots, VaultReader};
use crate::table::{BlobRef, IndirectSource, KeyEntry, LocatedSource, LocationEntry, PackRecord};
use crate::tree::change_feed::{ChangeFeed, MapFeed};
use crate::tree::edit::BaseNodes;
use crate::tree::{TreeEntry, TreeReader, TreeRoot};

/// What the commit meant to put into the path index. It is the commit's own input to the edit
/// (never what the edit returned), and the check makes the feed of changes from it over its own
/// fresh reader of the base tree, so the changes are worked out again from the verified base.
pub(crate) trait IndexChangeset {
    /// The feed of the changes, over `base` (`None` for a first commit).
    fn feed<'a, 'r>(
        &'a self,
        base: Option<&'a VaultReader<'r>>,
    ) -> Box<dyn ChangeFeed<IndexEntry> + 'a>
    where
        'r: 'a;
}

impl IndexChangeset for BTreeMap<Vec<u8>, Option<IndexEntry>> {
    fn feed<'a, 'r>(
        &'a self,
        _base: Option<&'a VaultReader<'r>>,
    ) -> Box<dyn ChangeFeed<IndexEntry> + 'a>
    where
        'r: 'a,
    {
        Box::new(MapFeed(self))
    }
}

/// What a commit stored, as it counted it while writing.
pub(crate) struct Written<'w> {
    /// The tree nodes: kind code and blob ID.
    pub(crate) nodes: &'w HashSet<(u8, BlobId)>,
    /// What the commit meant to put into the path index (`None`: remove), as it gave it to the
    /// tree edit and not as the edit returned it.
    pub(crate) index: &'w dyn IndexChangeset,
    /// The same for the key table.
    pub(crate) key_table: &'w BTreeMap<Vec<u8>, Option<KeyEntry>>,
    /// Every new or changed location entry (`None`: removed).
    pub(crate) locations: &'w BTreeMap<Vec<u8>, Option<LocationEntry>>,
    /// Every new pack record.
    pub(crate) records: &'w [PackRecord],
    /// The active epoch: the only one a kept node may name.
    pub(crate) active: Epoch,
}

impl Written<'_> {
    fn of(&self, kind: MetaKind) -> HashSet<BlobId> {
        self.nodes
            .iter()
            .filter(|(code, _)| *code == kind.code())
            .map(|(_, id)| *id)
            .collect()
    }
}

fn all_reached(new: &HashSet<BlobId>, reached: &HashSet<BlobId>) -> Result<(), ReadError> {
    // A node written that no path from the new root reaches is wrong: the walk and the store
    // must agree (FS-88).
    if new == reached {
        Ok(())
    } else {
        Err(FormatError::Merkle.into())
    }
}

impl VaultReader<'_> {
    /// Checks everything `written` says this commit stored, against the trees of `self` (the new
    /// roots) and the verified `base` reader, reading only what is new: every new node of the
    /// four trees through the real read code, every link from a new node to a kept node against
    /// the base tree (reference, level, first key, count, upper bound, epoch, and for the
    /// location tree the pack record against the new pack table), that every new location entry
    /// and pack record is found by a lookup, and that every removed entry is gone.
    ///
    /// # Errors
    ///
    /// The first failed check.
    pub(crate) fn verify_new(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        self.verify_new_index(base, written)?;
        self.verify_new_key_table(base, written)?;
        self.verify_new_locations(base, written)?;
        self.verify_new_pack_table(base, written)?;
        self.verify_changes(base, written)
    }

    fn verify_new_index(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        self.verify_new_meta::<IndexEntry>(
            base,
            written,
            MetaKind::Index,
            |roots| roots.index.into(),
            &*written.index.feed(base),
        )
    }

    fn verify_new_key_table(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        self.verify_new_meta::<KeyEntry>(
            base,
            written,
            MetaKind::KeyTable,
            |roots| roots.key_table.clone(),
            &MapFeed(written.key_table),
        )
    }

    /// The walk of a tree whose nodes are found through the location tree and the pack table (the
    /// path index and the key table), new and base, with `root_of` picking the tree's root and
    /// `changes` the commit's own changes to it.
    fn verify_new_meta<E>(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
        kind: MetaKind,
        root_of: impl Fn(&TreeRoots) -> TreeRoot<BlobRef>,
        changes: &dyn ChangeFeed<E>,
    ) -> Result<(), ReadError>
    where
        E: TreeEntry + PartialEq,
    {
        let new = written.of(kind);
        let mut new_locations = self.location_tree()?;
        let source = IndirectSource::new(self.packs(), kind, &mut new_locations, &self.table);
        let mut tree = TreeReader::<E, _, _>::new(root_of(&self.roots), self.ring, source)?;
        let unchanged = base.is_some_and(|base| root_of(&base.roots) == root_of(&self.roots));
        let reached = match base {
            Some(base) => {
                let mut base_locations = base.location_tree()?;
                let base_source =
                    IndirectSource::new(base.packs(), kind, &mut base_locations, &base.table);
                let mut base_tree =
                    TreeReader::<E, _, _>::new(root_of(&base.roots), base.ring, base_source)?;
                // A second reader of the base tree answers the lookups of the leaf check.
                let mut look_locations = base.location_tree()?;
                let look_source =
                    IndirectSource::new(base.packs(), kind, &mut look_locations, &base.table);
                let mut looking =
                    TreeReader::<E, _, _>::new(root_of(&base.roots), base.ring, look_source)?;
                let mut looked = None;
                let mut in_base = |key: &[u8], entry: &E| {
                    looking.lookup(key, &mut looked, |found| found == Some(entry))
                };
                let mut finder = BaseNodes::new(&mut base_tree);
                tree.walk_new(
                    &new,
                    written.active,
                    unchanged,
                    &mut |level, child| finder.says(level, child),
                    &mut |entries| check_leaf(entries, changes, &mut in_base),
                )?
            }
            None => tree.walk_new(
                &new,
                written.active,
                false,
                &mut |_, _| Ok(None),
                &mut |entries| check_leaf(entries, changes, &mut |_, _| Ok(false)),
            )?,
        };
        all_reached(&new, &reached)
    }

    fn verify_new_locations(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        let new = written.of(MetaKind::Location);
        let mut tree = self.location_tree()?;
        let unchanged = base.is_some_and(|base| base.roots.location == self.roots.location);
        let reached = match base {
            Some(base) => {
                let mut base_tree = base.location_tree()?;
                let mut looking = base.location_tree()?;
                let mut looked = None;
                let mut in_base = |key: &[u8], entry: &LocationEntry| {
                    looking.lookup(key, &mut looked, |found| found == Some(entry))
                };
                let mut finder = BaseNodes::new(&mut base_tree);
                tree.walk_new(
                    &new,
                    written.active,
                    unchanged,
                    &mut |level, child| {
                        let says = finder.says(level, child)?;
                        if says.is_some() {
                            self.check_kept_record(&child.reference)?;
                        }
                        Ok(says)
                    },
                    &mut |entries| check_leaf(entries, &MapFeed(written.locations), &mut in_base),
                )?
            }
            None => tree.walk_new(
                &new,
                written.active,
                false,
                &mut |_, _| Ok(None),
                &mut |entries| {
                    check_leaf(entries, &MapFeed(written.locations), &mut |_, _| Ok(false))
                },
            )?,
        };
        all_reached(&new, &reached)
    }

    /// A full reference to a kept node carries its pack's record, which must be the new pack
    /// table's (FS-58).
    fn check_kept_record(&self, reference: &crate::table::LocatedRef) -> Result<(), ReadError> {
        if self
            .table
            .record(&reference.record.pack_id, &self.packs())?
            .as_ref()
            == Some(&reference.record)
        {
            Ok(())
        } else {
            Err(FormatError::Binding.into())
        }
    }

    fn verify_new_pack_table(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        let new = written.of(MetaKind::PackTable);
        // The new records, keyed as the tree keys them.
        let changes: BTreeMap<Vec<u8>, Option<PackRecord>> = written
            .records
            .iter()
            .map(|record| (record.pack_seq.to_be_bytes().to_vec(), Some(record.clone())))
            .collect();
        let source = LocatedSource::new(self.packs(), MetaKind::PackTable, None);
        let mut tree =
            TreeReader::<PackRecord, _, _>::new(self.roots.pack_table.clone(), self.ring, source)?;
        let unchanged = base.is_some_and(|base| base.roots.pack_table == self.roots.pack_table);
        let reached = match base {
            Some(base) => {
                let base_source = LocatedSource::new(base.packs(), MetaKind::PackTable, None);
                let mut base_tree = TreeReader::<PackRecord, _, _>::new(
                    base.roots.pack_table.clone(),
                    base.ring,
                    base_source,
                )?;
                let mut finder = BaseNodes::new(&mut base_tree);
                // The base table lists its packs in an index: a record is the base's if the table has it.
                let mut in_base = |_: &[u8], record: &PackRecord| {
                    Ok(base.table.record(&record.pack_id, &base.packs())?.as_ref() == Some(record))
                };
                tree.walk_new(
                    &new,
                    written.active,
                    unchanged,
                    &mut |level, child| finder.says(level, child),
                    &mut |entries| check_leaf(entries, &MapFeed(&changes), &mut in_base),
                )?
            }
            None => tree.walk_new(
                &new,
                written.active,
                false,
                &mut |_, _| Ok(None),
                &mut |entries| check_leaf(entries, &MapFeed(&changes), &mut |_, _| Ok(false)),
            )?,
        };
        all_reached(&new, &reached)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};

    use crypthix_testkit::MemoryBackend;
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::PackId;

    use super::Written;
    use crate::blob::ObjectClass;
    use crate::error::ReadError;
    use crate::read::{TreeRoots, VaultReader};
    use crate::root::LastAccepted;
    use crate::table::{LocationEntry, PackRecord};
    use crate::test_vault::{TestVault, committed, noise, put};
    use crate::write::Base;
    use crypthix_types::backend::ReadMode;

    /// A vault of one commit, its reader, and the location entries and records it wrote.
    fn check(
        change: impl FnOnce(&mut BTreeMap<Vec<u8>, Option<LocationEntry>>, &mut Vec<PackRecord>),
    ) -> Result<(), ReadError> {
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
        let reader = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let mut locations = BTreeMap::new();
        for entry in reader.location_tree().expect("opens").iter() {
            let entry = entry.expect("reads");
            locations.insert(entry.loc_key.as_bytes().to_vec(), Some(entry));
        }
        let mut records: Vec<PackRecord> = reader
            .pack_table()
            .iter(reader.packs())
            .map(|record| record.expect("reads"))
            .collect();
        change(&mut locations, &mut records);
        let nodes = HashSet::new();
        let (index, key_table) = (BTreeMap::new(), BTreeMap::new());
        let written = Written {
            nodes: &nodes,
            index: &index,
            key_table: &key_table,
            locations: &locations,
            records: &records,
            active: vault.epoch,
        };
        // The one lookup of each new location entry and pack record is the final check's own
        // comparison with the changes (there is no second lookup).
        reader
            .verify_location_changes(None, &written)
            .and_then(|()| reader.verify_pack_table_changes(None, &written))
    }

    #[test]
    fn a_new_node_that_no_path_reaches_is_an_error() {
        let id = |n: u8| crypthix_types::id::BlobId::try_from_bytes([n; 32]).expect("non-zero");
        let written = HashSet::from([id(1), id(2)]);
        assert_eq!(super::all_reached(&written, &written.clone()), Ok(()));
        assert_eq!(
            super::all_reached(&written, &HashSet::from([id(1)])),
            Err(ReadError::Format(FormatError::Merkle))
        );
    }

    /// The roots of a second commit are checked against the first as a base, with nothing marked
    /// new: a tree whose root changed is refused, and a tree whose root is the base's is not.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_root_that_is_neither_new_nor_the_base_roots_is_refused_in_every_tree() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let first = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![put("a", ObjectClass::Ordinary, &noise(3000, 1))],
                )
                .expect("commits"),
        );
        let root1 = vault.open_root(&first, &LastAccepted::Nothing);
        let second = committed(
            vault
                .commit_to(
                    &backend,
                    Base::After(&root1),
                    vec![put("b", ObjectClass::Ordinary, &noise(3000, 2))],
                )
                .expect("commits"),
        );
        let root2 = vault.open_root(&second, &LastAccepted::Nothing);
        let open = |root: &crate::root::OpenedRoot| {
            VaultReader::open(
                &backend,
                &vault.ring,
                TreeRoots::from(root),
                ReadMode::Uncached,
                None,
            )
            .expect("opens")
        };
        let (base, next) = (open(&root1), open(&root2));
        let (nodes, locations, records) = (HashSet::new(), BTreeMap::new(), Vec::new());
        let (index, key_table) = (BTreeMap::new(), BTreeMap::new());
        let written = Written {
            nodes: &nodes,
            index: &index,
            key_table: &key_table,
            locations: &locations,
            records: &records,
            active: vault.epoch,
        };
        // Every tree of the second root differs from the first's, and nothing is new.
        let binding = Err(ReadError::Format(FormatError::Binding));
        assert_eq!(next.verify_new_index(Some(&base), &written), binding);
        assert_eq!(next.verify_new_key_table(Some(&base), &written), binding);
        assert_eq!(next.verify_new_locations(Some(&base), &written), binding);
        assert_eq!(next.verify_new_pack_table(Some(&base), &written), binding);
        // The same root as its own base: nothing changed, nothing to read.
        assert_eq!(next.verify_new(Some(&next), &written), Ok(()));
        // With no base every node must be new.
        assert_eq!(next.verify_new_index(None, &written), binding);
    }

    /// Every node of a location tree, by blob ID.
    fn node_ids<S: crate::tree::NodeSource<crate::table::LocatedRef>>(
        tree: &mut crate::tree::TreeReader<'_, LocationEntry, crate::table::LocatedRef, S>,
        reference: &crate::table::LocatedRef,
        level: u8,
        first: Option<&[u8]>,
        count: u64,
        out: &mut HashSet<crypthix_types::id::BlobId>,
    ) {
        let node = tree
            .load(reference, level, first, None, count)
            .expect("loads");
        out.insert(reference.reference.blob_id);
        if let crate::tree::node::Body::Inner(children) = node.body {
            for child in children {
                node_ids(
                    tree,
                    &child.reference,
                    level - 1,
                    Some(&child.first_key),
                    child.count,
                    out,
                );
            }
        }
    }

    /// The reference of the first child of the base's location root.
    fn first_child(base: &VaultReader<'_>) -> crate::table::LocatedRef {
        let mut tree = base.location_tree().expect("opens");
        let root = base.roots.location.clone();
        let node = tree
            .load(&root.reference, root.level, None, None, root.count)
            .expect("loads");
        match node.body {
            crate::tree::node::Body::Inner(children) => children[0].reference.clone(),
            crate::tree::node::Body::Leaf(_) => panic!("a tree of several nodes"),
        }
    }

    /// A kept child of the location tree carries its pack's record, which must be the new pack
    /// table's: a table that has another record for that pack stops the check.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    #[expect(
        clippy::too_many_lines,
        reason = "one commit, its two readers and every wrong record"
    )]
    fn a_kept_located_child_with_another_record_than_the_new_pack_table_is_refused() {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let names: Vec<String> = (0..300).map(|n| format!("d{:02}/f{n:04}", n % 7)).collect();
        let first = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    names
                        .iter()
                        .map(|n| put(n, ObjectClass::Ordinary, n.as_bytes()))
                        .collect(),
                )
                .expect("commits"),
        );
        let root1 = vault.open_root(&first, &LastAccepted::Nothing);
        let second = committed(
            vault
                .commit_to(
                    &backend,
                    Base::After(&root1),
                    vec![put("d03/new", ObjectClass::Ordinary, b"new")],
                )
                .expect("commits"),
        );
        let root2 = vault.open_root(&second, &LastAccepted::Nothing);
        let open = |root: &crate::root::OpenedRoot| {
            VaultReader::open(
                &backend,
                &vault.ring,
                TreeRoots::from(root),
                ReadMode::Uncached,
                None,
            )
            .expect("opens")
        };
        let (base, mut next) = (open(&root1), open(&root2));
        assert!(
            base.roots.location.level >= 1,
            "a location tree of several nodes"
        );
        let ids = |reader: &VaultReader<'_>| {
            let mut tree = reader.location_tree().expect("opens");
            let root = reader.roots.location.clone();
            let mut out = HashSet::new();
            node_ids(
                &mut tree,
                &root.reference,
                root.level,
                None,
                root.count,
                &mut out,
            );
            out
        };
        let new: HashSet<_> = ids(&next).difference(&ids(&base)).copied().collect();
        // Random keys: each of at most 8 new entries lands in a leaf of its own (4 of 16 nodes).
        assert!(new.len() <= 9, "{} new location nodes", new.len());
        assert!(!new.is_empty());
        let nodes: HashSet<(u8, crypthix_types::id::BlobId)> = new
            .iter()
            .map(|id| (crate::blob::MetaKind::Location.code(), *id))
            .collect();
        // The new location entries: every entry of the new tree that the base tree lacks.
        let in_base: HashSet<Vec<u8>> = base
            .location_tree()
            .expect("opens")
            .iter()
            .map(|entry| entry.expect("reads").loc_key.as_bytes().to_vec())
            .collect();
        let locations: BTreeMap<Vec<u8>, Option<LocationEntry>> = next
            .location_tree()
            .expect("opens")
            .iter()
            .map(|entry| entry.expect("reads"))
            .filter(|entry| !in_base.contains(entry.loc_key.as_bytes()))
            .map(|entry| (entry.loc_key.as_bytes().to_vec(), Some(entry)))
            .collect();
        let records = Vec::new();
        let (index, key_table) = (BTreeMap::new(), BTreeMap::new());
        let written = Written {
            nodes: &nodes,
            index: &index,
            key_table: &key_table,
            locations: &locations,
            records: &records,
            active: vault.epoch,
        };
        assert_eq!(next.verify_new_locations(Some(&base), &written), Ok(()));
        // A child the base tree holds, with the record the new table has.
        let kept = first_child(&base);
        assert_eq!(next.check_kept_record(&kept), Ok(()));
        // The new table holds another record for every pack of the base.
        let last = base.table.last_seq().expect("packs");
        let records: Vec<PackRecord> = next
            .table
            .iter(next.packs())
            .map(|record| record.expect("reads"))
            .map(|mut record| {
                if record.pack_seq <= last {
                    record.pack_hash = crate::test_vault::hash(0xee);
                }
                record
            })
            .collect();
        next.table = crate::table::PackTable::from_records(records).expect("a table");
        assert_eq!(
            next.check_kept_record(&kept),
            Err(ReadError::Format(FormatError::Binding))
        );
        assert!(next.verify_new_locations(Some(&base), &written).is_err());
    }

    /// Two commits of 300 files (the second adds one) and a reader of each.
    fn two_commits() -> (
        TestVault,
        MemoryBackend,
        crate::root::OpenedRoot,
        crate::root::OpenedRoot,
    ) {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let names: Vec<String> = (0..300).map(|n| format!("d{:02}/f{n:04}", n % 7)).collect();
        let changes = names
            .iter()
            .map(|n| put(n, ObjectClass::Ordinary, n.as_bytes()))
            .collect();
        let first = committed(
            vault
                .commit_to(&backend, Base::Empty, changes)
                .expect("commits"),
        );
        let root1 = vault.open_root(&first, &LastAccepted::Nothing);
        let more = vec![put("d03/new", ObjectClass::Ordinary, b"new")];
        let second = committed(
            vault
                .commit_to(&backend, Base::After(&root1), more)
                .expect("commits"),
        );
        let root2 = vault.open_root(&second, &LastAccepted::Nothing);
        (vault, backend, root1, root2)
    }

    /// A kept lower node as the root of the new location tree: its record must be the new pack
    /// table's, and a root of another tree or kind is no node of the base tree at all.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_kept_root_is_refused_for_a_wrong_record_tree_or_kind() {
        use crate::tree::TreeRoot;
        let (vault, backend, root1, root2) = two_commits();
        let open = |root: &crate::root::OpenedRoot| {
            VaultReader::open(
                &backend,
                &vault.ring,
                TreeRoots::from(root),
                ReadMode::Uncached,
                None,
            )
            .expect("opens")
        };
        let (base, mut next) = (open(&root1), open(&root2));
        let node = {
            let mut tree = base.location_tree().expect("opens");
            let root = base.roots.location.clone();
            let top = tree
                .load(&root.reference, root.level, None, None, root.count)
                .expect("loads");
            match top.body {
                crate::tree::node::Body::Inner(children) => children[0].clone(),
                crate::tree::node::Body::Leaf(_) => panic!("a tree of several nodes"),
            }
        };
        next.roots.location = TreeRoot::new(
            node.reference.clone(),
            base.roots.location.level - 1,
            node.count,
        );
        let (nodes, locations, records) = (HashSet::new(), BTreeMap::new(), Vec::new());
        let (index, key_table) = (BTreeMap::new(), BTreeMap::new());
        let written = Written {
            nodes: &nodes,
            index: &index,
            key_table: &key_table,
            locations: &locations,
            records: &records,
            active: vault.epoch,
        };
        // The record the new table holds: the kept node is accepted as the root.
        assert_eq!(next.verify_new_locations(Some(&base), &written), Ok(()));
        // Another record for its pack in the new table.
        let wanted = node.reference.record.pack_id;
        let altered: Vec<PackRecord> = next
            .table
            .iter(next.packs())
            .map(|record| record.expect("reads"))
            .map(|mut record| {
                if record.pack_id == wanted {
                    record.pack_hash = crate::test_vault::hash(0xee);
                }
                record
            })
            .collect();
        let table = std::mem::replace(
            &mut next.table,
            crate::table::PackTable::from_records(altered).expect("a table"),
        );
        assert_eq!(
            next.verify_new_locations(Some(&base), &written),
            Err(ReadError::Format(FormatError::Binding)),
            "record"
        );
        next.table = table;
        // A node of the key table as the root of the index (another tree, another kind).
        next.roots.index = next.roots.key_table.clone().into();
        assert!(
            next.verify_new_index(Some(&base), &written).is_err(),
            "tree and kind"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn every_new_location_entry_and_pack_record_is_found_as_written() {
        assert!(check(|_, _| {}).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_location_entry_that_names_another_pack_or_is_missing_or_not_removed_is_refused() {
        let binding = Err(ReadError::Format(FormatError::Binding));
        // Another pack.
        let other = PackId::try_from_bytes([0x77; 16]).expect("non-zero");
        assert_eq!(
            check(|locations, _| {
                let entry = locations
                    .values_mut()
                    .next()
                    .expect("one")
                    .as_mut()
                    .expect("some");
                entry.pack_id = other;
            }),
            binding
        );
        // An entry the tree does not hold (a lost write).
        assert_eq!(
            check(|locations, _| {
                let mut entry = locations
                    .values()
                    .next()
                    .expect("one")
                    .clone()
                    .expect("some");
                entry.loc_key = crate::pack::LocKey::meta(
                    0x03,
                    &crypthix_types::id::BlobId::try_from_bytes([0x66; 32]).expect("non-zero"),
                )
                .expect("key");
                locations.insert(entry.loc_key.as_bytes().to_vec(), Some(entry));
            }),
            binding
        );
        // An entry that was to be removed and is still there.
        assert_eq!(
            check(|locations, _| {
                let key = locations.keys().next().expect("one").clone();
                locations.insert(key, None);
            }),
            binding
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_pack_record_that_is_missing_or_differs_from_the_table_is_refused() {
        let binding = Err(ReadError::Format(FormatError::Binding));
        assert_eq!(
            check(|_, records| {
                records[0].pack_hash = crate::test_vault::hash(0xee);
            }),
            binding
        );
        assert_eq!(
            check(|_, records| {
                records[0].pack_id = PackId::try_from_bytes([0x55; 16]).expect("non-zero");
            }),
            binding
        );
    }
}

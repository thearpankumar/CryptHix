//! The final check of a commit against the changes it was asked to make (FS-88).
//!
//! The walk of [`verify_new`](super::verify_new) shows that the new trees are well formed and
//! that every stored node is reached. It cannot show that a change was not lost: a tree that kept
//! an entry it should have dropped, or dropped one it should have kept, is well formed. This check
//! takes the changes the commit gave to the tree edits, as they went in, and looks each one up in
//! the new tree from the medium, comparing the whole entry; and it works out the count the new
//! root must have from the verified base root's count and the changes, with checked arithmetic.

use crypthix_types::format_error::FormatError;

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::index::IndexEntry;
use crate::read::verify_new::Written;
use crate::read::{TreeRoots, VaultReader};
use crate::table::{BlobRef, IndirectSource, KeyEntry};
use crate::tree::change_feed::{ChangeFeed, MapFeed};
use crate::tree::{NodeSource, TreeEntry, TreeReader, TreeRef, TreeRoot};

/// Whether the base tree holds exactly this entry under this key.
pub(crate) type InBase<'a, E> = dyn FnMut(&[u8], &E) -> Result<bool, ReadError> + 'a;

/// Checks the entries of one new leaf (FS-88): each must equal the commit's own change under its
/// key, if there is one, else the entry under that key in the verified base tree; an entry whose
/// key the changes remove, or that neither holds, is `Binding`. `in_base` says whether the base
/// tree holds exactly the entry under its key (no base: never).
pub(crate) fn check_leaf<E>(
    entries: &[E],
    changes: &dyn ChangeFeed<E>,
    in_base: &mut InBase<'_, E>,
) -> Result<(), ReadError>
where
    E: TreeEntry + PartialEq,
{
    for entry in entries {
        let key = entry.key();
        let holds = match changes.change_at(key.as_ref())? {
            Some(Some(wanted)) => wanted == *entry,
            Some(None) => false,
            None => in_base(key.as_ref(), entry)?,
        };
        if !holds {
            return Err(FormatError::Binding.into());
        }
    }
    Ok(())
}

/// Looks every change up in the new tree and compares the whole entry with what was meant (the
/// removed ones must be gone), and works out the count the new tree must have: the base count,
/// plus one for each key the changes add that the verified base tree does not hold, less one for
/// each key they remove that it does. The base tree decides what is added or removed, never the
/// edit: a replaced entry or a removal of a missing key moves nothing.
fn check_tree<E, R, S>(
    new: &mut TreeReader<'_, E, R, S>,
    was_there: &mut dyn FnMut(&[u8]) -> Result<bool, ReadError>,
    changes: &dyn ChangeFeed<E>,
    base_count: u64,
    new_count: u64,
) -> Result<(), ReadError>
where
    E: TreeEntry + PartialEq,
    R: TreeRef,
    S: NodeSource<R>,
{
    let mut expected = base_count;
    let mut leaf = None;
    for item in changes.stream() {
        let (key, wanted) = item?;
        if !new.lookup(&key, &mut leaf, |found| found == wanted.as_ref())? {
            return Err(FormatError::Binding.into());
        }
        match (wanted.is_some(), was_there(&key)?) {
            (true, false) => expected = expected.checked_add(1).ok_or(FormatError::Merkle)?,
            (false, true) => expected = expected.checked_sub(1).ok_or(FormatError::Merkle)?,
            _ => {}
        }
    }
    if expected == new_count {
        Ok(())
    } else {
        Err(FormatError::Merkle.into())
    }
}

impl VaultReader<'_> {
    /// Checks that every change in `written` is in the new trees exactly as meant, and that each
    /// new root's count is the base root's plus the keys the changes add less the keys they remove.
    /// The cost is the changes' lookups in the new and in the base tree, each a path of nodes.
    ///
    /// An entry the edit changed that no change names is caught by the walk, which compares each
    /// entry of a new leaf with the changes and the base tree (`check_leaf`). What no check of
    /// the commit can catch: the bytes of a kept node, which `verify_trees` (a scrub, and the
    /// tests, which run it after every commit) reads.
    ///
    /// # Errors
    ///
    /// `Binding` for an entry that is not as meant (a change lost, an entry replaced, a removed
    /// entry still there); `Merkle` for a count that is not the one the changes give.
    pub(crate) fn verify_changes(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        self.verify_index_changes(base, written)?;
        self.verify_key_table_changes(base, written)?;
        self.verify_location_changes(base, written)?;
        self.verify_pack_table_changes(base, written)
    }

    fn verify_index_changes(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        self.verify_meta_changes::<IndexEntry>(
            base,
            MetaKind::Index,
            |roots| roots.index.into(),
            &*written.index.feed(base),
        )
    }

    fn verify_key_table_changes(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        self.verify_meta_changes::<KeyEntry>(
            base,
            MetaKind::KeyTable,
            |roots| roots.key_table.clone(),
            &MapFeed(written.key_table),
        )
    }

    /// The trees whose nodes are found through the location tree and the pack table (the path
    /// index and the key table), new and base, with `root_of` picking the tree's root.
    fn verify_meta_changes<E>(
        &self,
        base: Option<&VaultReader<'_>>,
        kind: MetaKind,
        root_of: impl Fn(&TreeRoots) -> TreeRoot<BlobRef>,
        changes: &dyn ChangeFeed<E>,
    ) -> Result<(), ReadError>
    where
        E: TreeEntry + PartialEq,
    {
        let mut new_locations = self.location_tree()?;
        let source = IndirectSource::new(self.packs(), kind, &mut new_locations, &self.table);
        let new_root = root_of(&self.roots);
        let new_count = new_root.count;
        let mut new = TreeReader::<E, _, _>::new(new_root, self.ring, source)?;
        let Some(base) = base else {
            return check_tree(&mut new, &mut |_| Ok(false), changes, 0, new_count);
        };
        let mut base_locations = base.location_tree()?;
        let base_source = IndirectSource::new(base.packs(), kind, &mut base_locations, &base.table);
        let base_root = root_of(&base.roots);
        let base_count = base_root.count;
        let mut old = TreeReader::<E, _, _>::new(base_root, base.ring, base_source)?;
        let mut old_leaf = None;
        check_tree(
            &mut new,
            &mut |key| old.lookup(key, &mut old_leaf, |found| found.is_some()),
            changes,
            base_count,
            new_count,
        )
    }

    pub(crate) fn verify_location_changes(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        let mut new = self.location_tree()?;
        let new_count = self.roots.location.count;
        let Some(base) = base else {
            return check_tree(
                &mut new,
                &mut |_| Ok(false),
                &MapFeed(written.locations),
                0,
                new_count,
            );
        };
        let mut old = base.location_tree()?;
        let mut old_leaf = None;
        check_tree(
            &mut new,
            &mut |key| old.lookup(key, &mut old_leaf, |found| found.is_some()),
            &MapFeed(written.locations),
            base.roots.location.count,
            new_count,
        )
    }

    /// The pack table is read through when a reader opens, with every node checked and the count
    /// compared, and indexed by pack, so its records are looked up by ID: each new record must be in the new table
    /// as written and must not be in the base's, and the count is the base's plus the new records.
    pub(crate) fn verify_pack_table_changes(
        &self,
        base: Option<&VaultReader<'_>>,
        written: &Written<'_>,
    ) -> Result<(), ReadError> {
        let mut expected = base.map_or(0, |base| base.roots.pack_table.count);
        for record in written.records {
            if self.table.record(&record.pack_id, &self.packs())?.as_ref() != Some(record) {
                return Err(FormatError::Binding.into());
            }
            if let Some(base) = base
                && base.table.record(&record.pack_id, &base.packs())?.is_some()
            {
                return Err(FormatError::Binding.into());
            }
            expected = expected.checked_add(1).ok_or(FormatError::Merkle)?;
        }
        if expected == self.roots.pack_table.count {
            Ok(())
        } else {
            Err(FormatError::Merkle.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};

    use crypthix_testkit::MemoryBackend;
    use crypthix_types::backend::ReadMode;
    use crypthix_types::format_error::FormatError;
    use crypthix_types::id::PackId;

    use crate::blob::{MetaKind, ObjectClass};
    use crate::error::ReadError;
    use crate::index::IndexEntry;
    use crate::read::verify_new::Written;
    use crate::read::{TreeRoots, VaultReader};
    use crate::root::LastAccepted;
    use crate::table::{IndirectSource, KeyEntry, LocationEntry, PackRecord};
    use crate::test_vault::{TestVault, committed, noise, path, put};
    use crate::tree::TreeReader;
    use crate::write::{Base, Change};

    /// The changes between two trees, as a commit would hand them to the edits.
    struct Lists {
        index: BTreeMap<Vec<u8>, Option<IndexEntry>>,
        key_table: BTreeMap<Vec<u8>, Option<KeyEntry>>,
        locations: BTreeMap<Vec<u8>, Option<LocationEntry>>,
        records: Vec<PackRecord>,
    }

    fn diff<E: PartialEq + Clone>(
        old: &BTreeMap<Vec<u8>, E>,
        new: &BTreeMap<Vec<u8>, E>,
    ) -> BTreeMap<Vec<u8>, Option<E>> {
        let mut changes = BTreeMap::new();
        for (key, entry) in new {
            if old.get(key) != Some(entry) {
                changes.insert(key.clone(), Some(entry.clone()));
            }
        }
        for key in old.keys().filter(|key| !new.contains_key(*key)) {
            changes.insert(key.clone(), None);
        }
        changes
    }

    fn indexed(reader: &VaultReader<'_>) -> BTreeMap<Vec<u8>, IndexEntry> {
        reader
            .below(b"")
            .expect("walks")
            .into_iter()
            .map(|entry| (entry.path().as_bytes().to_vec(), entry))
            .collect()
    }

    fn keyed(reader: &VaultReader<'_>) -> BTreeMap<Vec<u8>, KeyEntry> {
        let mut locations = reader.location_tree().expect("opens");
        let source = IndirectSource::new(
            reader.packs(),
            MetaKind::KeyTable,
            &mut locations,
            &reader.table,
        );
        TreeReader::<KeyEntry, _, _>::new(reader.roots.key_table.clone(), reader.ring, source)
            .expect("opens")
            .iter()
            .map(|entry| {
                let entry = entry.expect("reads");
                (KeyEntry::key_of(&entry.object_id, &entry.dek_id), entry)
            })
            .collect()
    }

    fn located(reader: &VaultReader<'_>) -> BTreeMap<Vec<u8>, LocationEntry> {
        reader
            .location_tree()
            .expect("opens")
            .iter()
            .map(|entry| {
                let entry = entry.expect("reads");
                (entry.loc_key.as_bytes().to_vec(), entry)
            })
            .collect()
    }

    fn lists(base: Option<&VaultReader<'_>>, new: &VaultReader<'_>) -> Lists {
        let empty =
            |_: Option<&VaultReader<'_>>| (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
        let (index, keys, locs) = base.map_or_else(
            || empty(None),
            |base| (indexed(base), keyed(base), located(base)),
        );
        let last = base.map_or(0, |base| base.table.last_seq().unwrap_or(0));
        Lists {
            index: diff(&index, &indexed(new)),
            key_table: diff(&keys, &keyed(new)),
            locations: diff(&locs, &located(new)),
            records: new
                .table
                .iter(new.packs())
                .map(|record| record.expect("reads"))
                .filter(|record| record.pack_seq > last)
                .collect(),
        }
    }

    /// Two commits (the second adds, replaces and removes), and the check over the second's
    /// changes after `tamper` altered them. With `first` the base is none and the changes are
    /// the first commit's.
    fn check(
        first: bool,
        tamper: impl FnOnce(&mut Lists, &VaultReader<'_>),
    ) -> Result<(), ReadError> {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let one = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![
                        put("a", ObjectClass::Ordinary, &noise(3000, 1)),
                        put("b", ObjectClass::Ordinary, &noise(3000, 2)),
                        put("c", ObjectClass::Ordinary, &noise(3000, 3)),
                    ],
                )
                .expect("commits"),
        );
        let root1 = vault.open_root(&one, &LastAccepted::Nothing);
        let two = committed(
            vault
                .commit_to(
                    &backend,
                    Base::After(&root1),
                    vec![
                        Change::Remove(path("b")),
                        put("d", ObjectClass::Ordinary, &noise(3000, 4)),
                        put("a", ObjectClass::Ordinary, &noise(3000, 5)),
                    ],
                )
                .expect("commits"),
        );
        let root2 = vault.open_root(&two, &LastAccepted::Nothing);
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
        let (old, new) = (open(&root1), open(&root2));
        let base = (!first).then_some(&old);
        let mut changes = lists(base, &new);
        tamper(&mut changes, &old);
        let nodes = HashSet::new();
        new.verify_changes(
            base,
            &Written {
                nodes: &nodes,
                index: &changes.index,
                key_table: &changes.key_table,
                locations: &changes.locations,
                records: &changes.records,
                active: vault.epoch,
            },
        )
    }

    const MERKLE: Result<(), ReadError> = Err(ReadError::Format(FormatError::Merkle));
    const BINDING: Result<(), ReadError> = Err(ReadError::Format(FormatError::Binding));

    /// The first commit of three files, the walk of every new node with its leaf check
    /// (`verify_new`, no base), over the changes of the commit after `tamper` altered them.
    fn check_first_commit_walk(tamper: impl FnOnce(&mut Lists)) -> Result<(), ReadError> {
        let vault = TestVault::new();
        let backend = MemoryBackend::new();
        let one = committed(
            vault
                .commit_to(
                    &backend,
                    Base::Empty,
                    vec![
                        put("a", ObjectClass::Ordinary, &noise(3000, 1)),
                        put("b", ObjectClass::Ordinary, &noise(3000, 2)),
                        put("c", ObjectClass::Ordinary, &noise(3000, 3)),
                    ],
                )
                .expect("commits"),
        );
        let root = vault.open_root(&one, &LastAccepted::Nothing);
        let new = VaultReader::open(
            &backend,
            &vault.ring,
            TreeRoots::from(&root),
            ReadMode::Uncached,
            None,
        )
        .expect("opens");
        let mut changes = lists(None, &new);
        tamper(&mut changes);
        let kinds = [
            MetaKind::Index,
            MetaKind::KeyTable,
            MetaKind::Location,
            MetaKind::PackTable,
        ];
        let nodes: HashSet<(u8, crypthix_types::id::BlobId)> =
            crate::write::cost_tests::all_nodes(&vault, &backend, &root)
                .into_iter()
                .zip(kinds)
                .flat_map(|(ids, kind)| ids.into_iter().map(move |id| (kind.code(), id)))
                .collect();
        new.verify_new(
            None,
            &Written {
                nodes: &nodes,
                index: &changes.index,
                key_table: &changes.key_table,
                locations: &changes.locations,
                records: &changes.records,
                active: vault.epoch,
            },
        )
    }

    /// With no base every entry of a new leaf must be named by a change: the leaf check refuses
    /// one that none names with `Binding`, before the count check could say `Merkle`.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn an_entry_of_a_tree_with_no_base_that_no_change_names_is_binding_in_every_tree() {
        assert_eq!(check_first_commit_walk(|_| {}), Ok(()));
        assert_eq!(
            check_first_commit_walk(|l| {
                l.index.remove(b"b".as_slice());
            }),
            BINDING,
            "index"
        );
        assert_eq!(
            check_first_commit_walk(|l| {
                let key = l.key_table.keys().next().expect("one").clone();
                l.key_table.remove(&key);
            }),
            BINDING,
            "key table"
        );
        assert_eq!(
            check_first_commit_walk(|l| {
                let key = l.locations.keys().next().expect("one").clone();
                l.locations.remove(&key);
            }),
            BINDING,
            "location tree"
        );
    }

    /// `check_leaf` itself: an entry equal to the change under its key, or to the base's when no
    /// change names it, passes; a different value, a removed key and (with no base) an entry that
    /// no change names do not.
    #[test]
    fn a_leaf_entry_must_equal_the_change_or_the_base_entry_and_not_a_removed_key() {
        use super::check_leaf;
        let id = |n: u8| crypthix_types::id::PackId::try_from_bytes([n; 16]).expect("non-zero");
        let entry = |n: u8, pack: u8| LocationEntry {
            loc_key: crate::pack::LocKey::meta(
                0x03,
                &crypthix_types::id::BlobId::try_from_bytes([n; 32]).expect("non-zero"),
            )
            .expect("key"),
            pack_id: id(pack),
        };
        let keyed = |e: &LocationEntry| e.loc_key.as_bytes().to_vec();
        let (one, two) = (entry(1, 1), entry(2, 1));
        let mut changes = BTreeMap::new();
        changes.insert(keyed(&one), Some(one.clone()));
        let never = &mut |_: &[u8], _: &LocationEntry| Ok(false);
        assert_eq!(
            check_leaf(
                std::slice::from_ref(&one),
                &crate::tree::change_feed::MapFeed(&changes),
                never
            ),
            Ok(())
        );
        // The same key with another value.
        assert_eq!(
            check_leaf(
                &[entry(1, 9)],
                &crate::tree::change_feed::MapFeed(&changes),
                never
            ),
            BINDING
        );
        // A removed key still in the leaf.
        changes.insert(keyed(&two), None);
        assert_eq!(
            check_leaf(
                std::slice::from_ref(&two),
                &crate::tree::change_feed::MapFeed(&changes),
                never
            ),
            BINDING
        );
        // No change names it: only the base can vouch for it.
        let third = entry(3, 1);
        assert_eq!(
            check_leaf(
                std::slice::from_ref(&third),
                &crate::tree::change_feed::MapFeed(&changes),
                never
            ),
            BINDING
        );
        let vouches = &mut |_: &[u8], e: &LocationEntry| Ok(*e == third);
        assert_eq!(
            check_leaf(
                std::slice::from_ref(&third),
                &crate::tree::change_feed::MapFeed(&changes),
                vouches
            ),
            Ok(())
        );
        assert_eq!(
            check_leaf(
                &[entry(4, 1)],
                &crate::tree::change_feed::MapFeed(&changes),
                vouches
            ),
            BINDING
        );
        // A failing lookup of the base is the lookup's error.
        let fails = &mut |_: &[u8], _: &LocationEntry| Err(ReadError::NotFound);
        assert_eq!(
            check_leaf(
                &[third],
                &crate::tree::change_feed::MapFeed(&changes),
                fails
            ),
            Err(ReadError::NotFound)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_changes_a_commit_made_pass_with_and_without_a_base() {
        assert_eq!(check(false, |_, _| {}), Ok(()));
        assert_eq!(check(true, |_, _| {}), Ok(()));
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_change_that_is_missing_from_the_list_leaves_a_count_that_does_not_add_up() {
        // An added entry, a replaced one (no count change: found by lookup of its neighbours
        // only, see below), a removal, in each tree: dropping one from the list moves the count
        // the changes give away from the root's.
        assert_eq!(
            check(false, |l, _| {
                l.index.remove(b"d".as_slice());
            }),
            MERKLE
        );
        assert_eq!(
            check(false, |l, _| {
                l.index.remove(b"b".as_slice());
            }),
            MERKLE
        );
        assert_eq!(
            check(false, |l, _| {
                let key = l.key_table.keys().next().expect("one").clone();
                l.key_table.remove(&key);
            }),
            MERKLE
        );
        assert_eq!(
            check(false, |l, _| {
                let key = l.locations.keys().next().expect("one").clone();
                l.locations.remove(&key);
            }),
            MERKLE
        );
        assert_eq!(
            check(false, |l, _| {
                l.records.pop();
            }),
            MERKLE
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn an_entry_that_is_not_as_meant_is_refused_in_every_tree() {
        // The new tree holds another entry under the key (a replaced or repeated entry).
        assert_eq!(
            check(false, |l, _| {
                let entry = l.index[b"a".as_slice()].clone();
                l.index.insert(b"d".to_vec(), entry);
            }),
            BINDING
        );
        assert_eq!(
            check(false, |l, _| {
                let key = l.key_table.keys().next().expect("one").clone();
                let mut entry = l.key_table[&key].expect("some");
                entry.dek_salt = [0x44; 32];
                l.key_table.insert(key, Some(entry));
            }),
            BINDING
        );
        assert_eq!(
            check(false, |l, _| {
                let key = l.locations.keys().next().expect("one").clone();
                let mut entry = l.locations[&key].clone().expect("some");
                entry.pack_id = PackId::try_from_bytes([0x77; 16]).expect("non-zero");
                l.locations.insert(key, Some(entry));
            }),
            BINDING
        );
        assert_eq!(
            check(false, |l, _| {
                l.records[0].pack_hash = crate::test_vault::hash(0xee);
            }),
            BINDING
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_removal_that_is_not_done_and_an_entry_that_is_not_there_are_refused() {
        // Claims that an entry that stays was removed.
        assert_eq!(
            check(false, |l, _| {
                l.index.insert(b"c".to_vec(), None);
            }),
            BINDING
        );
        // Claims that an entry that is not there was added.
        assert_eq!(
            check(false, |l, _| {
                let entry = l.index[b"d".as_slice()].clone();
                l.index.insert(b"zz".to_vec(), entry);
            }),
            BINDING
        );
        assert_eq!(
            check(false, |l, _| {
                let mut record = l.records[0].clone();
                record.pack_id = PackId::try_from_bytes([0x55; 16]).expect("non-zero");
                l.records.push(record);
            }),
            BINDING
        );
    }

    /// A first commit has no base: every entry of the new trees is a change, and each is still
    /// looked up and compared, the count being the number of the changes.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn with_no_base_each_entry_is_still_looked_up_and_counted() {
        // An entry dropped from the list: the count of the new root is more than the changes.
        assert_eq!(
            check(true, |l, _| {
                l.index.remove(b"d".as_slice());
            }),
            MERKLE
        );
        assert_eq!(
            check(true, |l, _| {
                let key = l.key_table.keys().next().expect("one").clone();
                l.key_table.remove(&key);
            }),
            MERKLE
        );
        assert_eq!(
            check(true, |l, _| {
                let key = l.locations.keys().next().expect("one").clone();
                l.locations.remove(&key);
            }),
            MERKLE
        );
        // An entry that is not as meant, and a removal of one that is there.
        assert_eq!(
            check(true, |l, _| {
                let entry = l.index[b"a".as_slice()].clone();
                l.index.insert(b"d".to_vec(), entry);
            }),
            BINDING
        );
        assert_eq!(
            check(true, |l, _| {
                let key = l.key_table.keys().next().expect("one").clone();
                let mut entry = l.key_table[&key].expect("some");
                entry.dek_salt = [0x44; 32];
                l.key_table.insert(key, Some(entry));
            }),
            BINDING
        );
        assert_eq!(
            check(true, |l, _| {
                l.index.insert(b"c".to_vec(), None);
            }),
            BINDING
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_new_record_of_a_pack_the_base_table_lists_is_refused() {
        assert_eq!(
            check(false, |l, base| {
                l.records.push(
                    base.table
                        .iter(base.packs())
                        .next()
                        .expect("a record")
                        .expect("reads"),
                );
            }),
            BINDING
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_new_entry_that_the_list_calls_removed_is_refused() {
        assert_eq!(
            check(false, |l, _| {
                l.index.insert(b"d".to_vec(), None);
            }),
            BINDING
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn changes_that_change_nothing_are_checked_and_leave_the_count_alone() {
        // A removal of a missing key and an entry put as it is: nothing is added or removed.
        assert_eq!(
            check(false, |l, _| {
                l.index.insert(b"missing".to_vec(), None);
                let same = l.index[b"d".as_slice()].clone();
                l.index.insert(b"d".to_vec(), same);
            }),
            Ok(())
        );
    }
}

//! The final check of a rotation: every tree of the new root read from the medium, uncached,
//! node by node and entry by entry against the base root's, so a rotation that lost, changed,
//! added or left under the old epoch any entry, DEK wrap, pack-key wrap or node stops before the
//! root is put (FS-88 applied to FS-90). It trusts neither what the rotation returned nor the
//! seams it wrote through: it reads the base trees again and the new trees from the store.

use std::collections::{HashMap, HashSet};

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch};

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::index::IndexEntry;
use crate::read::VaultReader;
use crate::table::{
    BlobRef, CandidateEntry, IndirectSource, KeyEntry, LocatedSource, LocationEntry, PackRecord,
    SnapshotEntry,
};
use crate::tree::{NodeSource, TreeEntry, TreeReader, TreeRef, TreeRoot};

/// What a rotation says it stored.
pub(crate) struct Resealed<'w> {
    /// The tree nodes it stored: kind code and blob ID.
    pub(crate) nodes: &'w HashSet<(u8, BlobId)>,
    /// The records of the packs it wrote, which the new pack table adds to the old ones.
    pub(crate) records: &'w [PackRecord],
    /// The new epoch.
    pub(crate) active: Epoch,
    /// The candidate tree of the base root and of the new root.
    pub(crate) candidates: Option<(&'w TreeRoot<BlobRef>, &'w TreeRoot<BlobRef>)>,
    /// The snapshot tree of the base root and of the new root.
    pub(crate) snapshots: Option<(&'w TreeRoot<BlobRef>, &'w TreeRoot<BlobRef>)>,
}

impl Resealed<'_> {
    fn of(&self, kind: MetaKind) -> HashSet<BlobId> {
        self.nodes
            .iter()
            .filter(|(code, _)| *code == kind.code())
            .map(|(_, id)| *id)
            .collect()
    }
}

fn binding<T>() -> Result<T, ReadError> {
    Err(FormatError::Binding.into())
}

/// The next entry of the base tree to compare a new one with: an error of reading it is that
/// error (a backend that failed is not damage), and a base tree that has run out is `Binding`.
pub(crate) fn next_old<E>(
    old: &mut impl Iterator<Item = Result<E, ReadError>>,
) -> Result<E, ReadError> {
    old.next().unwrap_or_else(binding)
}

/// Walks the new tree (every node must be one the rotation stored, under the new epoch) and
/// hands each leaf entry to `step` with the old entries to compare it with, then requires that
/// the old entries are all used and that every stored node was reached.
fn walk<E, R, S, I>(
    tree: &mut TreeReader<'_, E, R, S>,
    stored: &HashSet<BlobId>,
    active: Epoch,
    old: &mut I,
    step: &mut dyn FnMut(&E, &mut I) -> Result<(), ReadError>,
) -> Result<(), ReadError>
where
    E: TreeEntry,
    R: TreeRef + PartialEq,
    S: NodeSource<R>,
    I: Iterator<Item = Result<E, ReadError>>,
{
    if tree.root().reference.blob().epoch != Some(active) {
        return binding();
    }
    let reached = tree.walk_new(
        stored,
        active,
        false, // unchanged: no tree of a rotation is the base's
        &mut |_, _| Ok(None),
        &mut |entries| {
            for entry in entries {
                step(entry, old)?;
            }
            Ok(())
        },
    )?;
    if old.next().is_some() {
        return binding();
    }
    if reached != *stored {
        return Err(FormatError::Merkle.into());
    }
    Ok(())
}

/// The next old entry, which `entry` must equal.
fn same<E: PartialEq>(
    entry: &E,
    old: &mut impl Iterator<Item = Result<E, ReadError>>,
) -> Result<(), ReadError> {
    match old.next() {
        Some(Ok(old)) if old == *entry => Ok(()),
        Some(Err(error)) => Err(error),
        _ => binding(),
    }
}

impl VaultReader<'_> {
    /// Checks the new trees of `self` against `old`, the verified reader of the base root.
    ///
    /// # Errors
    ///
    /// The first failed check: `Binding` for an entry that is not the base's entry (resealed),
    /// a wrap under another epoch than `written.active`, a wrap that holds another key, or a
    /// node that names another epoch; `Merkle` for a stored node no walk reaches; the reader's
    /// own errors for a node that fails its checks.
    pub(crate) fn verify_rotation(
        &self,
        old: &VaultReader<'_>,
        written: &Resealed<'_>,
    ) -> Result<(), ReadError> {
        self.verify_resealed_index(old, written)?;
        self.verify_resealed_key_table(old, written)?;
        self.verify_resealed_flat::<CandidateEntry>(
            old,
            written,
            MetaKind::GcCandidate,
            written.candidates,
        )?;
        self.verify_resealed_flat::<SnapshotEntry>(
            old,
            written,
            MetaKind::Snapshot,
            written.snapshots,
        )?;
        self.verify_resealed_locations(old, written)?;
        self.verify_resealed_pack_table(old, written)
    }

    fn verify_resealed_index(
        &self,
        old: &VaultReader<'_>,
        written: &Resealed<'_>,
    ) -> Result<(), ReadError> {
        let mut new_locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::Index,
            &mut new_locations,
            &self.table,
        );
        let mut tree =
            TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?;
        let mut old_locations = old.location_tree()?;
        let old_source =
            IndirectSource::new(old.packs(), MetaKind::Index, &mut old_locations, &old.table);
        let mut old_tree =
            TreeReader::<IndexEntry, _, _>::new(old.roots.index.into(), old.ring, old_source)?;
        let mut entries = old_tree.iter();
        walk(
            &mut tree,
            &written.of(MetaKind::Index),
            written.active,
            &mut entries,
            // The old entry without its unknown keys, which a re-seal drops (FS-90).
            &mut |entry, old| match old.next() {
                Some(Ok(before)) => {
                    if before.without_unknown() == *entry {
                        Ok(())
                    } else {
                        binding()
                    }
                }
                Some(Err(error)) => Err(error),
                None => binding(),
            },
        )
    }

    fn verify_resealed_key_table(
        &self,
        old: &VaultReader<'_>,
        written: &Resealed<'_>,
    ) -> Result<(), ReadError> {
        let mut new_locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::KeyTable,
            &mut new_locations,
            &self.table,
        );
        let mut tree =
            TreeReader::<KeyEntry, _, _>::new(self.roots.key_table.clone(), self.ring, source)?;
        let mut old_locations = old.location_tree()?;
        let old_source = IndirectSource::new(
            old.packs(),
            MetaKind::KeyTable,
            &mut old_locations,
            &old.table,
        );
        let mut old_tree =
            TreeReader::<KeyEntry, _, _>::new(old.roots.key_table.clone(), old.ring, old_source)?;
        let mut entries = old_tree.iter();
        let (ring, active) = (self.ring, written.active);
        walk(
            &mut tree,
            &written.of(MetaKind::KeyTable),
            active,
            &mut entries,
            &mut |new, old| {
                let before = next_old(old)?;
                let same_fields = (new.object_id, new.dek_id, new.dek_salt)
                    == (before.object_id, before.dek_id, before.dek_salt);
                if !same_fields || new.wrap_epoch != active {
                    return binding();
                }
                // The wrap under the new epoch must hold the very key the old wrap held.
                let was = ring.get(before.wrap_epoch)?.unwrap_dek(&before)?;
                let now = ring.get(active)?.unwrap_dek(new)?;
                if was.ct_eq(&now) { Ok(()) } else { binding() }
            },
        )
    }

    /// A tree of one entry type that the rotation wrote again (the candidate tree and the
    /// snapshot tree): every node is one it stored under the new epoch and every entry equals
    /// the base tree's entry in the same place.
    fn verify_resealed_flat<E: TreeEntry + PartialEq>(
        &self,
        old: &VaultReader<'_>,
        written: &Resealed<'_>,
        kind: MetaKind,
        roots: Option<(&TreeRoot<BlobRef>, &TreeRoot<BlobRef>)>,
    ) -> Result<(), ReadError> {
        let Some((before, after)) = roots else {
            return Ok(());
        };
        let mut new_locations = self.location_tree()?;
        let source = IndirectSource::new(self.packs(), kind, &mut new_locations, &self.table);
        let mut tree = TreeReader::<E, _, _>::new(after.clone(), self.ring, source)?;
        let mut old_locations = old.location_tree()?;
        let old_source = IndirectSource::new(old.packs(), kind, &mut old_locations, &old.table);
        let mut old_tree = TreeReader::<E, _, _>::new(before.clone(), old.ring, old_source)?;
        let mut entries = old_tree.iter();
        walk(
            &mut tree,
            &written.of(kind),
            written.active,
            &mut entries,
            &mut |entry, old| same(entry, old),
        )
    }

    /// The new location tree is the old one's entries and one entry for each stored node of the
    /// path index, key table and candidate tree (the nodes that are found by blob ID); the
    /// entries of the other nodes (location, pack table) are not in it. An entry is the rotation's
    /// own if its key is a stored node of one of those kinds, else it is the next old entry. Its
    /// pack is not compared here: the node it names is read through it by the walks above, and a
    /// pack that does not list the blob fails that read (FS-58).
    fn verify_resealed_locations(
        &self,
        old: &VaultReader<'_>,
        written: &Resealed<'_>,
    ) -> Result<(), ReadError> {
        let mut tree = self.location_tree()?;
        let mut old_tree = old.location_tree()?;
        let mut entries = old_tree.iter();
        let found_by_id = [
            MetaKind::Index,
            MetaKind::KeyTable,
            MetaKind::GcCandidate,
            MetaKind::Snapshot,
        ]
        .map(MetaKind::code);
        let expected = written
            .nodes
            .iter()
            .filter(|(code, _)| found_by_id.contains(code))
            .count();
        let mut added = 0_usize;
        walk(
            &mut tree,
            &written.of(MetaKind::Location),
            written.active,
            &mut entries,
            &mut |entry: &LocationEntry, old| {
                let key = entry.loc_key.as_bytes();
                let own = match <[u8; 32]>::try_from(key.get(1..).unwrap_or_default()) {
                    Ok(id) if key.len() == 33 => BlobId::try_from_bytes(id).is_ok_and(|id| {
                        found_by_id.contains(&key[0]) && written.nodes.contains(&(key[0], id))
                    }),
                    _ => false,
                };
                if own {
                    added += 1;
                    return Ok(());
                }
                same(entry, old)
            },
        )?;
        if added == expected { Ok(()) } else { binding() }
    }

    fn verify_resealed_pack_table(
        &self,
        old: &VaultReader<'_>,
        written: &Resealed<'_>,
    ) -> Result<(), ReadError> {
        let source = LocatedSource::new(self.packs(), MetaKind::PackTable, None);
        let mut tree =
            TreeReader::<PackRecord, _, _>::new(self.roots.pack_table.clone(), self.ring, source)?;
        let meant: HashMap<u64, &PackRecord> = written
            .records
            .iter()
            .map(|record| (record.pack_seq, record))
            .collect();
        // The base table was verified when it was loaded and is read again here, node by node.
        let old_packs = old.packs();
        let mut entries = old.table.iter(old_packs);
        let (ring, active) = (self.ring, written.active);
        let mut added = 0_usize;
        walk(
            &mut tree,
            &written.of(MetaKind::PackTable),
            active,
            &mut entries,
            &mut |record: &PackRecord, old| {
                if let Some(wanted) = meant.get(&record.pack_seq) {
                    added += 1;
                    // A pack the rotation wrote is wrapped under the new epoch too: after the
                    // old one is retired a pack key under it could not be opened (FS-90). The
                    // record read back is checked, and that it opens is checked with the old
                    // records' wraps.
                    let under_active = record.wrap_epoch == active && wanted.wrap_epoch == active;
                    return if *wanted == record && under_active {
                        ring.get(active)?
                            .unwrap_pack_key(&record.pack_id, &record.wrap)
                            .map(drop)
                    } else {
                        binding()
                    };
                }
                let Some(Ok(before)) = old.next() else {
                    return binding();
                };
                let expected = PackRecord {
                    wrap: record.wrap,
                    wrap_epoch: record.wrap_epoch,
                    ..before.clone()
                };
                if expected != *record || record.wrap_epoch != active {
                    return binding();
                }
                let was = ring
                    .get(before.wrap_epoch)?
                    .unwrap_pack_key(&before.pack_id, &before.wrap)?;
                let now = ring
                    .get(active)?
                    .unwrap_pack_key(&record.pack_id, &record.wrap)?;
                if was.ct_eq(&now) { Ok(()) } else { binding() }
            },
        )?;
        if added == written.records.len() {
            Ok(())
        } else {
            binding()
        }
    }
}

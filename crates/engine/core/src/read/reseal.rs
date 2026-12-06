//! Reading a tree of the root and writing it again, entry by entry, under another epoch (FS-90).

use crypthix_types::id::Epoch;

use crate::blob::{MetaKind, SplitKey};
use crate::error::WriteError;
use crate::index::{IndexEntry, IndexRoot};
use crate::read::VaultReader;
use crate::table::{
    BlobRef, CandidateEntry, IndirectSource, KeyEntry, LocatedRef, LocationEntry, PackRecord,
    SnapshotEntry,
};
use crate::tree::change_feed::MapFeed;
use crate::tree::{
    NodeLimits, NodePlacer, NodeSource, RebuildError, TreeEntry, TreeReader, TreeRef, TreeRoot,
    TreeWriter,
};

/// Writes the entries of `old`, each mapped by `map`, through a [`TreeWriter`] under `split`.
/// The result is the tree of that content cut under the new key, never the old nodes with their
/// references swapped (FS-90, FS-95 item 6). Memory is one pass of the reader and the writer.
fn reseal<E, R, S, P>(
    old: &mut TreeReader<'_, E, R, S>,
    place: P,
    split: &SplitKey,
    mut map: impl FnMut(E) -> Result<E, WriteError>,
) -> Result<TreeRoot<R>, RebuildError>
where
    E: TreeEntry,
    R: TreeRef,
    S: NodeSource<R>,
    P: NodePlacer<Ref = R>,
{
    let mut writer = TreeWriter::new(place, split);
    for entry in old.iter() {
        let entry = entry?;
        #[cfg(test)]
        if crate::write::rotate_faults::lose(std::any::type_name::<E>()) {
            continue;
        }
        writer.push(map(entry)?)?;
    }
    Ok(writer.finish()?)
}

impl VaultReader<'_> {
    /// The path index again, entry for entry.
    pub(crate) fn reseal_index<P>(
        &self,
        place: P,
        split: &SplitKey,
    ) -> Result<IndexRoot, RebuildError>
    where
        P: NodePlacer<Ref = BlobRef>,
    {
        let mut locations = self.location_tree()?;
        let source =
            IndirectSource::new(self.packs(), MetaKind::Index, &mut locations, &self.table);
        let mut tree =
            TreeReader::<IndexEntry, _, _>::new(self.roots.index.into(), self.ring, source)?;
        #[cfg(test)]
        if crate::write::rotate_faults::active()
            == Some(crate::write::rotate_faults::Tamper::OldIndexRoot)
        {
            return Ok(self.roots.index);
        }
        // FS-90: a re-seal drops the unknown keys of the entries it moves.
        #[cfg(test)]
        let keep = crate::write::rotate_faults::active()
            == Some(crate::write::rotate_faults::Tamper::KeepUnknownKeys);
        #[cfg(not(test))]
        let keep = false;
        Ok(reseal(&mut tree, place, split, |entry| {
            Ok(if keep { entry } else { entry.without_unknown() })
        })?
        .into())
    }

    /// The key table again with every DEK wrapped under `active`: each wrap is opened under the
    /// epoch it names and the same key is wrapped again (FS-34, FS-50).
    pub(crate) fn reseal_key_table<P>(
        &self,
        place: P,
        split: &SplitKey,
        active: Epoch,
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
        let mut tree =
            TreeReader::<KeyEntry, _, _>::new(self.roots.key_table.clone(), self.ring, source)?;
        let ring = self.ring;
        reseal(&mut tree, place, split, |entry| {
            let dek = ring.get(entry.wrap_epoch)?.unwrap_dek(&entry)?;
            #[cfg(test)]
            let dek = if crate::write::rotate_faults::active()
                == Some(crate::write::rotate_faults::Tamper::WrongDek)
            {
                crypthix_crypto::key::KdfKey::random()?
            } else {
                dek
            };
            let wrapped =
                ring.get(active)?
                    .wrap_dek(entry.object_id, entry.dek_id, entry.dek_salt, &dek)?;
            #[cfg(test)]
            let wrapped = crate::write::rotate_faults::key_entry(wrapped, entry);
            Ok(wrapped)
        })
    }

    /// The candidate tree again, entry for entry.
    pub(crate) fn reseal_candidates<P>(
        &self,
        root: TreeRoot<BlobRef>,
        place: P,
        split: &SplitKey,
    ) -> Result<TreeRoot<BlobRef>, RebuildError>
    where
        P: NodePlacer<Ref = BlobRef>,
    {
        let mut locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::GcCandidate,
            &mut locations,
            &self.table,
        );
        let mut tree = TreeReader::<CandidateEntry, _, _>::new(root, self.ring, source)?;
        reseal(&mut tree, place, split, Ok)
    }

    /// The snapshot tree again, entry for entry.
    pub(crate) fn reseal_snapshots<P>(
        &self,
        root: TreeRoot<BlobRef>,
        place: P,
        split: &SplitKey,
    ) -> Result<TreeRoot<BlobRef>, RebuildError>
    where
        P: NodePlacer<Ref = BlobRef>,
    {
        let mut locations = self.location_tree()?;
        let source = IndirectSource::new(
            self.packs(),
            MetaKind::Snapshot,
            &mut locations,
            &self.table,
        );
        let mut tree = TreeReader::<SnapshotEntry, _, _>::new(root, self.ring, source)?;
        reseal(&mut tree, place, split, Ok)
    }

    /// The location tree again: its entries and `added`, the entries of the nodes the rotation
    /// wrote, cut under the new key (every node is new). `added` is borrowed, so the caller
    /// keeps the one copy for the final check.
    pub(crate) fn reseal_locations<P>(
        &self,
        added: &std::collections::BTreeMap<Vec<u8>, Option<LocationEntry>>,
        place: P,
        split: &SplitKey,
    ) -> Result<TreeRoot<LocatedRef>, RebuildError>
    where
        P: NodePlacer<Ref = LocatedRef>,
    {
        #[cfg(test)]
        let lost;
        #[cfg(test)]
        let added = if crate::write::rotate_faults::active()
            == Some(crate::write::rotate_faults::Tamper::LoseLocation)
        {
            let mut copy = added.clone();
            if let Some(first) = copy.keys().next().cloned() {
                copy.remove(&first);
            }
            lost = copy;
            &lost
        } else {
            added
        };
        let mut locations = self.location_tree()?;
        crate::tree::rebuild_feed(
            &mut locations,
            &MapFeed(added),
            place,
            split,
            NodeLimits::for_writing(),
        )
    }

    /// Every record of the pack table with its pack key wrapped under `active`.
    pub(crate) fn rewrapped_records(
        &self,
        active: Epoch,
    ) -> impl Iterator<Item = Result<PackRecord, WriteError>> + '_ {
        #[cfg(test)]
        let skip = usize::from(
            crate::write::rotate_faults::active()
                == Some(crate::write::rotate_faults::Tamper::LosePackRecord),
        );
        #[cfg(not(test))]
        let skip = 0;
        self.table.iter(self.packs()).skip(skip).map(move |record| {
            let record = record?;
            let key = self
                .ring
                .get(record.wrap_epoch)?
                .unwrap_pack_key(&record.pack_id, &record.wrap)?;
            #[cfg(test)]
            let key = if crate::write::rotate_faults::active()
                == Some(crate::write::rotate_faults::Tamper::WrongPackKey)
            {
                crypthix_crypto::key::KdfKey::random()?
            } else {
                key
            };
            let wrap = self
                .ring
                .get(active)?
                .wrap_pack_key(&record.pack_id, &key)?;
            let rewrapped = PackRecord {
                wrap,
                wrap_epoch: active,
                ..record.clone()
            };
            #[cfg(test)]
            let rewrapped = crate::write::rotate_faults::record(rewrapped, &record);
            Ok(rewrapped)
        })
    }
}

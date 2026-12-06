//! KEK rotation: one commit that re-seals everything of the root under a new epoch (FS-90).
//!
//! The rotation reads the five trees of the base root in order and writes each again through
//! the tree writer under the new epoch's keys (so every node is cut by the new `K_split`, FS-95
//! item 6), opens every DEK wrap and pack-key wrap and wraps the same key under the new epoch,
//! and puts one root that names the new epoch as the only active one. It is one commit: until
//! the root is linked the base root is current and complete, and a crash leaves only
//! unreferenced shards. Data packs and manifests are never read or written (W4).

use std::collections::BTreeMap;

use crypthix_types::id::Epoch;

use crate::write::commit::Facts;

use crate::blob::MetaKind;
use crate::error::WriteError;
use crate::read::{TreeRoots, VaultReader};
use crate::root::{EpochEntry, EpochState, OpenedRoot, RotationPolicy, advance_set, rotated_set};
use crate::table::{BlobRef, LocatedRef, PackCache, PackRecord, PackTable};
use crate::tree::TreeRoot;
use crate::write::blob_placer::BlobPlacer;
use crate::write::commit::{check_new_records, next_pack_seq};
use crate::write::located_placer::LocatedPlacer;
use crate::write::meta_packs::MetaPacks;
use crate::write::pack_store::{Outputs, PackStore, StoredNodes};
use crate::write::rotate_check::Resealed;
use crate::write::{CommitOutcome, CommitParams, RootExtras, Writer};

/// The meta pack class a rotation writes: 2 MiB. The memory of a rotation grows with the index
/// of the pack table (24 bytes for each pack, in each of the readers it holds, and the records
/// are read one at a time and streamed into the new table), and with the bookkeeping of the nodes
/// it writes, and with nothing else of the vault; a pack in flight is built, hashed and read
/// back whole, so smaller packs take less, and the check's cache then holds more of them.
const ROTATE_META_PACK_CLASS: u8 = 21;

/// The bytes of verified packs the base reader's cache keeps: three packs of the largest meta
/// class (4 MiB, which the base's own packs may be). With less, the lookups of the location tree
/// (a leaf for each node, at random) read a pack each: measured, a vault of 1,000,000 objects took
/// 29 times as long as one of 100,000 with 12 MiB.
const ROTATE_BASE_CACHE_BYTES: usize = 13 << 20;

/// The bytes the final check's cache keeps: the packs it reads are the rotation's own, 2 MiB.
const ROTATE_CHECK_CACHE_BYTES: usize = 8 << 20;

/// What a rotation takes besides the base root.
pub struct RotateParams<'a> {
    /// The verified inputs, signer and clock of the new root. `inputs.active_epoch` is the new
    /// epoch: the one after the base root's active epoch, with its KEK and key file hash. The
    /// `extras` of the commit are ignored: the new root carries the base root's own.
    pub commit: &'a CommitParams<'a>,
    /// For each replaced epoch, when the epoch that replaced it was created (from that key
    /// file), so a grace period can end.
    pub replaced_at: &'a [(Epoch, u64)],
    /// The epochs a retained root, snapshot or window other than `base` still lists live (the
    /// union of [`live_epochs`](crate::root::live_epochs) of each): none is retired. The new root
    /// replaces `base` as the one a reader opens first; `base` and every older root keep their
    /// own epoch sets, which is where a reader of them gets its list of retired epochs, and the
    /// key files stay until E8 deletes them, so a retirement mark in the new root removes nothing
    /// from a retained root. The caller owns the list and the clock (`CommitParams::now`): a
    /// clock far ahead retires an epoch early in the new root (AS-8).
    pub needed: &'a [Epoch],
    /// The grace period.
    pub policy: RotationPolicy,
}

/// What a rotation wrote, for a caller that logs or measures it.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct RotateStats {
    /// Tree nodes written (all five trees).
    pub nodes: u64,
    /// Bytes of those sealed node blobs (the key wraps are inside the key table's nodes).
    pub node_bytes: u64,
    /// Bytes of the shard files written for them (packs are a size class, with a header).
    pub shard_bytes: u64,
    /// DEK wraps written again (the key table's count).
    pub dek_wraps: u64,
    /// Pack-key wraps written again (the pack table's count).
    pub pack_key_wraps: u64,
}

impl Writer<'_> {
    /// Rotates the epoch KEK of the vault: one commit on top of `base` in which every index,
    /// key-table, location, pack-table and candidate node, every DEK wrap and every pack-key
    /// wrap is sealed under the new epoch, and the new epoch is the only active one.
    ///
    /// The epoch set of the new root is computed first (so a refusal stores nothing): epochs
    /// older than the base's advance by [`advance_set`], the base's active epoch becomes
    /// `Verified` (nothing of the new root uses it, which the final check proves) and the new
    /// one is `Active`. The final check then reads every node of the new trees from the store
    /// and compares each entry with the base tree's: an entry lost, changed, added or left under
    /// another epoch, a wrap that holds another key, or a node that is not new, stops the
    /// rotation before the root is put.
    ///
    /// A rotation that loses the compare-and-swap is [`CommitOutcome::LostRace`]; a commit on
    /// top of the new root with the old epoch is `EpochMismatch`.
    ///
    /// # Errors
    ///
    /// `Format(Binding)` if the new epoch is not the one after the base's highest epoch,
    /// `Format(Limit)` if the live epochs alone would pass the cap, `Format(MissingKey)` for an
    /// epoch the keyring lacks, and the errors of any step of a commit.
    pub fn rotate(
        &self,
        base: &OpenedRoot,
        params: &RotateParams<'_>,
    ) -> Result<CommitOutcome, WriteError> {
        self.rotate_with_stats(base, params)
            .map(|(outcome, _)| outcome)
    }

    /// [`rotate`](Self::rotate), and what it wrote.
    ///
    /// # Errors
    ///
    /// As [`rotate`](Self::rotate).
    pub fn rotate_with_stats(
        &self,
        base: &OpenedRoot,
        params: &RotateParams<'_>,
    ) -> Result<(CommitOutcome, RotateStats), WriteError> {
        let limits = crate::write::WriterLimits {
            meta_pack_class: self.limits.meta_pack_class.min(ROTATE_META_PACK_CLASS),
            ..self.limits
        };
        Writer::new(self.backend, self.ring, self.gear, limits).rotate_checked(base, params)
    }

    fn rotate_checked(
        &self,
        base: &OpenedRoot,
        params: &RotateParams<'_>,
    ) -> Result<(CommitOutcome, RotateStats), WriteError> {
        if !self.limits.is_valid() {
            return Err(crypthix_types::format_error::FormatError::Limit.into());
        }
        let commit = params.commit;
        crate::write::commit::check_log_inputs(commit)?;
        let active = &commit.inputs.active_epoch;
        let epoch = active.epoch();
        // Epoch set first, so a refused rotation stores nothing.
        let advanced = advance_set(
            base.epochs(),
            params.replaced_at,
            params.needed,
            commit.now,
            params.policy,
        );
        let set = rotated_set(
            &advanced,
            EpochEntry {
                epoch,
                file_hash: *active.file_hash(),
                state: EpochState::Active,
            },
        )?;
        // The new epoch's keys must be held before anything is read or written; the old ones
        // are first used by `rewrapped_records`, which fails with `MissingKey` before a store.
        self.ring.get(epoch)?;
        #[cfg(test)]
        let wrap_epoch = crate::write::rotate_faults::pack_wrap_epoch(
            epoch,
            base.epochs().last().map_or(epoch, |last| last.epoch),
        );
        #[cfg(not(test))]
        let wrap_epoch = epoch;
        let store = PackStore {
            backend: self.backend,
            ring: self.ring,
            epoch: wrap_epoch,
        };
        let cache = PackCache::new(self.limits.pack_cache_bytes.min(ROTATE_BASE_CACHE_BYTES));
        let reader =
            VaultReader::open_for_commit(self.backend, self.ring, TreeRoots::from(base), &cache)?;
        #[cfg_attr(not(test), expect(unused_mut, reason = "only a test seam changes it"))]
        let mut written = self.write_new_trees(&reader, base, commit, &store)?;
        #[cfg(test)]
        if crate::write::rotate_faults::active()
            == Some(crate::write::rotate_faults::Tamper::PhantomNode)
        {
            let ghost = crypthix_types::id::BlobId::try_from_bytes([0xdd; 32]).expect("non-zero");
            written.out.nodes.insert((MetaKind::Index.code(), ghost));
        }
        // The final check, from the medium, with caches made for it alone.
        let final_cache =
            PackCache::new(self.limits.pack_cache_bytes.min(ROTATE_CHECK_CACHE_BYTES));
        let fresh = VaultReader::open_for_commit(
            self.backend,
            self.ring,
            written.roots.clone(),
            &final_cache,
        )?;
        // The verified reader of the base root answers for the old trees, through its own cache.
        fresh.verify_rotation(
            &reader,
            &Resealed {
                nodes: written.out.nodes.stored(),
                records: &written.new_records,
                active: epoch,
                candidates: both(
                    base.gc_candidates().filter(|r| r.count > 0),
                    written.candidates.as_ref(),
                ),
                snapshots: both(base.snapshot_set(), written.snapshots.as_ref()),
            },
        )?;
        let mut extras = RootExtras::of(base);
        extras.epochs = set;
        // The snapshot tree is the one just written under the new epoch.
        extras.snapshot_set.clone_from(&written.snapshots);
        let sealed = CommitParams {
            inputs: commit.inputs,
            signer: commit.signer,
            device_id: commit.device_id,
            other_signers: &[],
            extras,
            min_format_version: commit.min_format_version,
            features: commit.features,
            now: commit.now,
            log: commit.log,
        };
        let stats = RotateStats {
            nodes: written.out.nodes.stored().len() as u64,
            node_bytes: written.out.nodes.node_bytes,
            shard_bytes: written.out.nodes.shard_bytes,
            dek_wraps: written.roots.key_table.count,
            pack_key_wraps: base.pack_table().count,
        };
        let facts = Facts::new(&[], 0, Some(rotation_of(base, epoch)?));
        let outcome = self.seal_and_put(
            crate::write::Base::After(base),
            written.roots,
            &sealed,
            (written.candidates, written.snapshots),
            &facts,
        )?;
        Ok((outcome, stats))
    }
}

/// The base root's tree and the new root's, when both exist.
fn both<'a>(
    before: Option<&'a TreeRoot<BlobRef>>,
    after: Option<&'a TreeRoot<BlobRef>>,
) -> Option<(&'a TreeRoot<BlobRef>, &'a TreeRoot<BlobRef>)> {
    Some((before?, after?))
}

/// The rotation that the genome log is told of: from the epoch active in `base` to `to`.
fn rotation_of(base: &OpenedRoot, to: Epoch) -> Result<crate::write::Rotation, WriteError> {
    let from = base
        .epochs()
        .iter()
        .find(|entry| entry.state == EpochState::Active)
        .map(|entry| entry.epoch)
        .ok_or(WriteError::EpochMismatch)?;
    Ok(crate::write::Rotation { from, to })
}

/// What a rotation stored.
struct NewTrees {
    roots: TreeRoots,
    candidates: Option<TreeRoot<BlobRef>>,
    snapshots: Option<TreeRoot<BlobRef>>,
    new_records: Vec<PackRecord>,
    out: Outputs,
}

impl Writer<'_> {
    /// Writes the five trees again under the new epoch, and the packs their nodes lie in.
    #[expect(
        clippy::too_many_lines,
        reason = "one ordered sequence: each tree is written again before the location tree"
    )]
    fn write_new_trees(
        &self,
        reader: &VaultReader<'_>,
        base: &OpenedRoot,
        commit: &CommitParams<'_>,
        store: &PackStore<'_>,
    ) -> Result<NewTrees, WriteError> {
        let epoch = commit.inputs.active_epoch.epoch();
        let verifying = commit.signer.verifying_key();
        let mut out = Outputs {
            records: Vec::new(),
            locations: BTreeMap::new(),
            nodes: StoredNodes::default(),
            next_seq: next_pack_seq(Some(reader)),
            room: self
                .limits
                .pack_records
                .saturating_sub(reader.roots.pack_table.count),
            byte_room: self
                .limits
                .pack_table_bytes
                .saturating_sub(reader.table.weight()),
        };
        if reader.roots.pack_table.count >= self.limits.pack_records
            || reader.table.weight() >= self.limits.pack_table_bytes
        {
            return Err(WriteError::PackTableFull);
        }
        let mut meta = MetaPacks::new(self.limits, self.ring, epoch, verifying, commit.device_id);
        meta.release();
        let keys = self.ring.get(epoch)?;
        // The keys of every epoch the old table's pack keys are wrapped under must be held
        // before anything is stored; the wraps themselves are opened and made again one record
        // at a time when the table is written, so the old table is never held whole.
        for held in reader.table.wrap_epochs() {
            self.ring.get(*held)?;
        }
        // The trees whose nodes are found by blob ID.
        let index_key = keys.meta_key(MetaKind::Index)?;
        let place = BlobPlacer::new(
            store,
            &mut out,
            &mut meta,
            MetaKind::Index,
            index_key,
            epoch,
        );
        let index = reader.reseal_index(place, index_key.split_key())?;
        let key_key = keys.meta_key(MetaKind::KeyTable)?;
        let place = BlobPlacer::new(
            store,
            &mut out,
            &mut meta,
            MetaKind::KeyTable,
            key_key,
            epoch,
        );
        let key_table = reader.reseal_key_table(place, key_key.split_key(), epoch)?;
        let candidates: Option<TreeRoot<crate::table::BlobRef>> =
            match base.gc_candidates().filter(|root| root.count > 0) {
                Some(root) => {
                    let key = keys.meta_key(MetaKind::GcCandidate)?;
                    let place = BlobPlacer::new(
                        store,
                        &mut out,
                        &mut meta,
                        MetaKind::GcCandidate,
                        key,
                        epoch,
                    );
                    Some(reader.reseal_candidates(root.clone(), place, key.split_key())?)
                }
                None => None,
            };
        let snapshots: Option<TreeRoot<crate::table::BlobRef>> = match base.snapshot_set() {
            Some(root) => {
                let key = keys.meta_key(MetaKind::Snapshot)?;
                let place =
                    BlobPlacer::new(store, &mut out, &mut meta, MetaKind::Snapshot, key, epoch);
                Some(reader.reseal_snapshots(root.clone(), place, key.split_key())?)
            }
            None => None,
        };
        // The location tree: its own entries and one for each node written above.
        let new_locations = std::mem::take(&mut out.locations);
        let location_key = keys.meta_key(MetaKind::Location)?;
        let place = LocatedPlacer::new(
            store,
            &mut out,
            &mut meta,
            MetaKind::Location,
            location_key,
            epoch,
        );
        let location = reader.reseal_locations(&new_locations, place, location_key.split_key())?;
        // The map has done its work; the final check finds the entries by the stored nodes.
        drop(new_locations);
        meta.flush(store, &mut out)?;
        let new_records: Vec<PackRecord> = std::mem::take(&mut out.records);
        #[cfg(test)]
        let new_records = crate::write::rotate_faults::repeat_pack_id(new_records, reader);
        // The new packs come after every old one and name packs the table does not list: the
        // table's writer refuses what a reader rejects (FS-58), as a commit's does.
        check_new_records(reader.pack_table(), &new_records, &reader.packs())?;
        let pack_table = self.write_resealed_table(
            reader.table.inline_weight(),
            reader.rewrapped_records(epoch),
            &new_records,
            &mut out,
            commit,
            store,
        )?;
        Ok(NewTrees {
            roots: TreeRoots {
                index,
                key_table,
                location,
                pack_table,
            },
            candidates,
            snapshots,
            new_records,
            out,
        })
    }
}

impl Writer<'_> {
    /// The pack table: every old record rewrapped, then the packs written here, its nodes in
    /// packs of their own (the table lists every pack but its own, FS-58).
    pub(crate) fn write_resealed_table(
        &self,
        inline_weight: u64,
        rewrapped: impl Iterator<Item = Result<PackRecord, WriteError>>,
        new_records: &[PackRecord],
        out: &mut Outputs,
        commit: &CommitParams<'_>,
        store: &PackStore<'_>,
    ) -> Result<TreeRoot<LocatedRef>, WriteError> {
        let epoch = commit.inputs.active_epoch.epoch();
        out.room = u64::MAX;
        out.byte_room = self.limits.pack_inline_bytes.saturating_sub(inline_weight);
        let mut own = MetaPacks::new(
            self.limits,
            self.ring,
            epoch,
            commit.signer.verifying_key(),
            commit.device_id,
        );
        own.release();
        let key = self.ring.get(epoch)?.meta_key(MetaKind::PackTable)?;
        let place = LocatedPlacer::new(store, out, &mut own, MetaKind::PackTable, key, epoch);
        let all = rewrapped.chain(new_records.iter().cloned().map(Ok));
        let root = PackTable::write_records(all, place, key.split_key())?;
        if root.count > self.limits.pack_records {
            return Err(WriteError::PackTableFull);
        }
        Ok(root)
    }
}

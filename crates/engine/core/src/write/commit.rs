//! A commit: the order of FS-87 from the changes to the put of the signed root.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Read;

use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::backend::{Backend, BackendError, ByteRange, PutMode, PutOutcome, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, Epoch, KeyringGen, ObjectId};
use crypthix_types::registry::Features;
use crypthix_types::store_key::StoreKey;

use crate::blob::{MetaKind, ObjectClass};
use crate::chunk::GearTable;
use crate::compress::Compressor;
use crate::error::{ReadError, WriteError};
use crate::index::{
    BuildCheck, EntryKind, FileEntry, IndexChanges, IndexEntry, IndexPath, IndexRoot, SymlinkTarget,
};
use crate::manifest::ManifestSigner;
use crate::pack::LocKey;
use crate::read::{MANIFEST_LOC_KIND, TreeRoots, VaultReader, Written};
use crate::root::{
    DeviceName, EpochEntry, OpenedRoot, Predecessor, RootContent, RootDraft, RootInputs,
    SealedRoot, SupersededShareSet, seal_root,
};
use crate::table::{
    BlobRef, EpochKeyring, KeyEntry, LocatedRef, LocationEntry, PackCache, PackRecord, PackTable,
};
#[cfg(test)]
use crate::tree::fault;
use crate::tree::{RebuildError, TreeRoot, TreeWriter};
use crate::write::blob_placer::BlobPlacer;
use crate::write::data_packs::DataPacks;
use crate::write::edit_hooks;
use crate::write::limits::WriterLimits;
use crate::write::located_placer::LocatedPlacer;
use crate::write::meta_packs::MetaPacks;
use crate::write::object_writer::{Ctx, State, put_object};
use crate::write::pack_store::{Outputs, PackStore};
use crate::write::reuse::{Absent, Gate, Reuse};

impl From<RebuildError> for WriteError {
    fn from(error: RebuildError) -> Self {
        match error {
            RebuildError::Read(error) => error.into(),
            RebuildError::Write(error) => error,
            RebuildError::OtherEpoch => FormatError::Binding.into(),
        }
    }
}

/// What a commit may keep of the base root's trees: nodes that name the active epoch and do not
/// lie in a pack with a candidate shard (FS-91).
fn reuse_of<'c>(ctx: &'c Ctx<'_>, epoch: Epoch) -> Reuse<'c> {
    ctx.gate.nodes(epoch)
}

/// One change to the vault, applied in order. A path's parents are made as directories when
/// they are missing, and a change that would leave an entry without a directory above it, a file
/// with entries below it or a directory removed with entries still below it is refused with
/// `Path` (FS-96), as the change is applied and before any shard is written for it.
#[non_exhaustive]
pub enum Change<'a> {
    /// A file: a new object, or the next version of the file already at the path (of the same
    /// class), read from `source` as a stream. A previous version that is missing, does not
    /// verify or was signed by a device that is not among the signers fails the commit; replacing
    /// it on purpose is a `Remove` and then a `PutFile`. A path put more than once in one commit
    /// is one new version with the content of the last put, which continues what the path held
    /// before the commit (FS-96 rules 7 and 8).
    PutFile {
        /// Where the file goes.
        path: IndexPath,
        /// Ordinary, or secret (cut in fixed steps, never compressed, never reused).
        class: ObjectClass,
        /// The bytes of the file.
        source: Box<dyn Read + 'a>,
    },
    /// A directory entry, for an empty directory or one that is made explicitly.
    MakeDirectory(IndexPath),
    /// A symbolic link; the target is data that nothing follows.
    PutSymlink {
        /// Where the link goes.
        path: IndexPath,
        /// What it points to.
        target: SymlinkTarget,
    },
    /// Removes the entry at the path: a file, a link or a directory with nothing below it.
    Remove(IndexPath),
    /// Removes the entry at the path and everything below it.
    RemoveTree(IndexPath),
    /// Moves an entry, and everything below it, to a path that has no entry; the files keep
    /// their objects, so no data is written.
    Rename {
        /// The old path.
        from: IndexPath,
        /// The new path, which must not exist and not lie below `from`.
        to: IndexPath,
    },
}

/// What a root carries besides the four trees: copied from the base root for the next commit
/// with [`RootExtras::of`], given by the caller for the first.
#[derive(Clone)]
pub struct RootExtras {
    /// The epoch set.
    pub epochs: Vec<EpochEntry>,
    /// The keyring generation.
    pub keyring_gen: KeyringGen,
    /// The garbage-collection candidates (FS-91): carried over from the base root, a commit reads
    /// them to decide what it may reuse and does not change them (marking is the local storage
    /// item's). A list that is not the base root's own is read and checked before any shard is
    /// written (an unreadable one is an error), and the commit then reuses nothing.
    pub gc_candidates: Option<TreeRoot<BlobRef>>,
    /// The device names.
    pub device_names: Vec<DeviceName>,
    /// The superseded share sets.
    pub superseded_share_sets: Vec<SupersededShareSet>,
}

impl RootExtras {
    /// What `root` carries.
    #[must_use]
    pub fn of(root: &OpenedRoot) -> Self {
        Self {
            epochs: root.epochs().to_vec(),
            keyring_gen: root.keyring_gen(),
            gc_candidates: root.gc_candidates().cloned(),
            device_names: root.device_names().to_vec(),
            superseded_share_sets: root.superseded_share_sets().to_vec(),
        }
    }
}

/// The root a commit builds on.
#[derive(Clone, Copy)]
pub enum Base<'a> {
    /// No root: the first commit of a vault (`init`).
    Empty,
    /// The last accepted root, opened.
    After(&'a OpenedRoot),
}

/// Everything a commit takes besides the changes.
pub struct CommitParams<'a> {
    /// The verified config, device set, certificates and active epoch the root is sealed with.
    pub inputs: RootInputs<'a>,
    /// The device's signing key: it signs the manifests and the root.
    pub signer: &'a SigningKey,
    /// The device's ID, which the manifests name as their author.
    pub device_id: DeviceId,
    /// Other certified manifest signers, to read previous versions another device wrote.
    pub other_signers: &'a [ManifestSigner<'a>],
    /// What the root carries besides the trees.
    pub extras: RootExtras,
    /// The root's `min_format_version` and feature bits.
    pub min_format_version: u16,
    /// The feature bits.
    pub features: Features,
    /// Unix seconds for the root's `issued_at` and the manifests' `created_at`.
    pub now: u64,
}

/// What a commit did.
#[non_exhaustive]
#[must_use]
#[derive(Debug)]
pub enum CommitOutcome {
    /// The root is stored under its sequence number.
    Committed(SealedRoot),
    /// Another writer's root holds the sequence number: this commit is a lost race. Nothing was
    /// replaced, the root was not overwritten, and the commit is retried on top of the newer
    /// root.
    LostRace,
}

/// A root file is at most 1 MiB (FS-07); one byte more is asked for, so a longer file is seen.
const ROOT_FILE_LIMIT: u64 = (1 << 20) + 1;

/// Writes commits to a backend.
pub struct Writer<'a> {
    backend: &'a dyn Backend,
    ring: &'a EpochKeyring,
    gear: &'a GearTable,
    limits: WriterLimits,
}

impl<'a> Writer<'a> {
    /// A writer over `backend`. `ring` holds the active epoch's keys (the epoch of the commit's
    /// inputs) and every epoch the base root's trees are sealed under.
    #[must_use]
    pub const fn new(
        backend: &'a dyn Backend,
        ring: &'a EpochKeyring,
        gear: &'a GearTable,
        limits: WriterLimits,
    ) -> Self {
        Self {
            backend,
            ring,
            gear,
            limits,
        }
    }

    /// Makes one commit, in the order of FS-87.
    ///
    /// 1. The changes are applied in order: each file is cut as a stream, its chunks reused or
    ///    sealed and packed, its manifest signed and sealed (and held); data packs are written
    ///    as they fill, each read back from the store at once and compared with the plaintext
    ///    held (FS-88), then the last data pack.
    /// 2. The changed nodes of the path index and of the key table are sealed and, with the
    ///    manifests, held in meta packs that are written as they fill, each read back and opened.
    /// 3. The location tree is built into the pack being filled (a child in the same pack as
    ///    its parent has the short reference) and the pack is written and read back; then the
    ///    pack table, whose nodes go in packs of their own, since it lists every other pack.
    /// 4. The new trees are read from the store as a reader would, every node and every new
    ///    object, whole, with its `plaintext_mac` (FS-69).
    /// 5. Only then is the root sealed and signed and put with
    ///    [`PutMode::IfAbsent`]: a refused put is [`CommitOutcome::LostRace`].
    ///
    /// Any error before step 5 leaves the old root current, and the shards written are
    /// unreferenced.
    ///
    /// # Errors
    ///
    /// Any error of a step; `ReadBack` if the store returns something other than what was
    /// written, the read code's error for a file that fails a check, `Backend` for a failed
    /// operation, `Path` for a change that breaks FS-96 or FS-71, `Limit` for an object whose
    /// manifest would pass one pack.
    pub fn commit<'c>(
        &self,
        base: Base<'_>,
        changes: impl IntoIterator<Item = Change<'c>>,
        params: &CommitParams<'_>,
    ) -> Result<CommitOutcome, WriteError> {
        self.commit_inner(base, changes, params, None)
    }

    /// [`commit`](Self::commit) that also writes a tree of `candidates` (kind 0x08 nodes, FS-95)
    /// and names it in the root, in place of the caller's `extras.gc_candidates`: the way a test
    /// or a generator makes a root that lists garbage-collection candidates. Which shards to mark
    /// and when to sweep them is the local storage item's; nothing here decides that. An empty
    /// list names no tree.
    ///
    /// # Errors
    ///
    /// As [`commit`](Self::commit).
    #[cfg(feature = "vectors")]
    pub fn commit_with_candidates<'c>(
        &self,
        base: Base<'_>,
        changes: impl IntoIterator<Item = Change<'c>>,
        params: &CommitParams<'_>,
        candidates: &[crate::table::CandidateEntry],
    ) -> Result<CommitOutcome, WriteError> {
        self.commit_inner(base, changes, params, Some(candidates))
    }

    fn commit_inner<'c>(
        &self,
        base: Base<'_>,
        changes: impl IntoIterator<Item = Change<'c>>,
        params: &CommitParams<'_>,
        candidates: Option<&[crate::table::CandidateEntry]>,
    ) -> Result<CommitOutcome, WriteError> {
        if !self.limits.is_valid() {
            return Err(FormatError::Limit.into());
        }
        // A list longer than a reader accepts would stop every later commit (FS-91): the marking
        // step writes at most `candidate_entries`, and what does not fit waits for a later mark.
        if candidates.is_some_and(|list| list.len() as u64 > self.limits.candidate_entries) {
            return Err(FormatError::Limit.into());
        }
        let changes = self.bounded(changes)?;
        let epoch = params.inputs.active_epoch.epoch();
        let verifying = params.signer.verifying_key();
        let own = ManifestSigner::from_verified(&verifying, params.device_id);
        let mut signers = vec![own];
        signers.extend_from_slice(params.other_signers);
        let vault_id = *self.ring.vault_id();
        let store = PackStore {
            backend: self.backend,
            ring: self.ring,
            epoch,
        };
        // Reads of the base root bypass the backend's caches, and what they verify is kept for
        // this commit only.
        let commit_cache = PackCache::default();
        let final_cache = PackCache::default();
        let final_nodes = crate::tree::NodeCache::new(self.limits.node_cache_bytes);
        // Empty at the start, so what decides reuse is read and verified in this commit (FS-91).
        let commit_nodes = crate::tree::NodeCache::new(self.limits.node_cache_bytes);
        let base_reader = match base {
            Base::After(root) => Some(
                VaultReader::open_for_commit(
                    self.backend,
                    self.ring,
                    TreeRoots::from(root),
                    &commit_cache,
                )?
                .with_commit_nodes(&commit_nodes)
                .with_final_cache(&final_cache)
                .with_final_nodes(&final_nodes),
            ),
            Base::Empty => None,
        };
        self.refuse_full_table(base_reader.as_ref())?;
        let mut state = self.new_state(base_reader.as_ref(), epoch, verifying, params.device_id)?;
        let gate = self.gate(base, base_reader.as_ref(), params, candidates.is_some())?;
        let ctx = Ctx {
            store,
            vault_id,
            gear: self.gear,
            signer: params.signer,
            device_id: params.device_id,
            signers: &signers,
            created_at: params.now,
            limits: self.limits,
            base: base_reader.as_ref(),
            gate,
        };
        // 1. chunk, compress, pad, seal, pack; data packs written and read back.
        let mut overlay =
            Overlay::new(base_reader.as_ref(), self.limits.max_changes, changes.len());
        let mut written = Vec::new();
        let mut origins = Vec::new();
        for change in changes {
            apply(
                &ctx,
                &mut state,
                &mut overlay,
                &mut written,
                &mut origins,
                change,
            )?;
        }
        state.data.flush(&ctx.store, &mut state.out)?;
        // Every data pack is written and read back: manifests and nodes may be stored from here.
        state.meta.release();
        // 2. seal the changed nodes of the index and the key table, then write the meta packs.
        let index_root = self.write_index(&ctx, &mut state, &overlay, epoch)?;
        // What the key table is asked to hold, kept as it goes in for the final check.
        let key_changes = state.key_entries.clone();
        let key_root = self.write_key_table(&ctx, &mut state, base_reader.as_ref(), epoch)?;
        let candidate_root = self.candidate_root(&ctx, &mut state, candidates, params, epoch)?;
        // 3. the location tree, whose nodes join the pack being filled and which writes it, and
        // the pack table, which needs every pack written so far.
        state.out.forget_abandoned_locations()?;
        let new_locations = state.out.locations.clone();
        let location = self.write_locations(&ctx, &mut state, base_reader.as_ref(), epoch)?;
        let new_records = state.out.records.clone();
        let pack_table = self.write_pack_table(&ctx, &mut state, base_reader.as_ref(), epoch)?;
        let roots = TreeRoots {
            index: index_root,
            key_table: key_root,
            location,
            pack_table,
        };
        // 4. read everything new back through the real read code, uncached.
        let stored = hand_over(
            state.out.nodes.stored(),
            &overlay.changes,
            &key_changes,
            &new_locations,
            &new_records,
            epoch,
        );
        // A table that a reader would refuse is never put in a root (the packs stored stay
        // unreferenced, as after any failed commit).
        if roots.pack_table.count > self.limits.pack_records {
            return Err(WriteError::PackTableFull);
        }
        // The final check reads the medium: no pack or node kept earlier in this commit answers it.
        if let Some(base) = base_reader.as_ref() {
            base.start_final_check();
        }
        self.verify_new_roots(&roots, base_reader.as_ref(), &stored, &written, &signers)?;
        #[cfg(test)]
        fault::note_final_check_caches([final_nodes.len(), commit_nodes.len()]);
        // 5. seal and sign the root, and only then put it.
        self.seal_and_put(base, roots, params, candidate_root)
    }

    /// The commit's changes, at most `max_changes`: what a commit holds grows with them, so the
    /// number is bounded before anything is stored (one more than the limit is enough to know,
    /// however long the iterator is).
    fn bounded<'c>(
        &self,
        changes: impl IntoIterator<Item = Change<'c>>,
    ) -> Result<Vec<Change<'c>>, WriteError> {
        let limit = self.limits.max_changes;
        let changes: Vec<Change<'c>> = changes.into_iter().take(limit.saturating_add(1)).collect();
        if changes.len() > limit {
            return Err(WriteError::TooManyChanges);
        }
        Ok(changes)
    }

    /// A root that already lists as many packs as the limit allows has no room for the commit's
    /// own: refused before anything is stored.
    fn refuse_full_table(&self, base: Option<&VaultReader<'_>>) -> Result<(), WriteError> {
        if base.is_some_and(|reader| {
            reader.roots.pack_table.count >= self.limits.pack_records
                || reader.table.weight() >= self.limits.pack_table_bytes
        }) {
            return Err(WriteError::PackTableFull);
        }
        Ok(())
    }

    /// What a commit builds up as objects are written: nothing yet.
    fn new_state(
        &self,
        base: Option<&VaultReader<'_>>,
        epoch: Epoch,
        verifying: VerifyingKey,
        device_id: DeviceId,
    ) -> Result<State<'_>, WriteError> {
        Ok(State {
            out: Outputs {
                records: Vec::new(),
                locations: BTreeMap::new(),
                nodes: crate::write::pack_store::StoredNodes::default(),
                next_seq: next_pack_seq(base),
                room: self
                    .limits
                    .pack_records
                    .saturating_sub(base.map_or(0, |reader| reader.roots.pack_table.count)),
                byte_room: self
                    .limits
                    .pack_table_bytes
                    .saturating_sub(base.map_or(0, |reader| reader.table.weight())),
            },
            data: DataPacks::new(self.limits),
            meta: MetaPacks::new(self.limits, self.ring, epoch, verifying, device_id),
            key_entries: BTreeMap::new(),
            compressor: Compressor::new()?,
            window: None,
        })
    }

    fn seal_and_put(
        &self,
        base: Base<'_>,
        roots: TreeRoots,
        params: &CommitParams<'_>,
        candidate_root: Option<TreeRoot<BlobRef>>,
    ) -> Result<CommitOutcome, WriteError> {
        let draft = RootDraft {
            min_format_version: params.min_format_version,
            features: params.features,
            issued_at: params.now,
            content: RootContent {
                index: roots.index,
                key_table: roots.key_table,
                location: roots.location,
                pack_table: roots.pack_table,
                epochs: params.extras.epochs.clone(),
                keyring_gen: params.extras.keyring_gen,
                gc_candidates: candidate_root,
                device_names: params.extras.device_names.clone(),
                superseded_share_sets: params.extras.superseded_share_sets.clone(),
            },
        };
        let accepted;
        let previous = match base {
            Base::Empty => Predecessor::First,
            Base::After(root) => {
                accepted = root.accepted();
                Predecessor::After(&accepted)
            }
        };
        let sealed = seal_root(&params.inputs, params.signer, previous, &draft)?;
        self.put_root(sealed)
    }

    fn write_index(
        &self,
        ctx: &Ctx<'_>,
        state: &mut State<'_>,
        overlay: &Overlay<'_>,
        epoch: Epoch,
    ) -> Result<IndexRoot, WriteError> {
        let key = self.ring.get(epoch)?.meta_key(MetaKind::Index)?;
        let State { out, meta, .. } = state;
        let place = BlobPlacer::new(&ctx.store, out, meta, MetaKind::Index, key, epoch);
        if let Some(base) = ctx.base {
            let wanted =
                edit_hooks::faulted(Cow::Borrowed(&overlay.changes), |entry: &IndexEntry| {
                    entry.path().as_bytes().to_vec()
                });
            let mut changes = IndexChanges::new();
            for (path, change) in wanted.iter() {
                match change {
                    Some(entry) => changes.put(entry.clone()),
                    None => changes.remove(&IndexPath::try_new(path)?),
                }
            }
            let root = base.edit_index(changes, place, key.split_key(), reuse_of(ctx, epoch))?;
            let root = edit_hooks::after_edit(MetaKind::Index, &base.roots.index, root, out);
            return Ok(root);
        }
        let mut check = BuildCheck::default();
        let mut writer = TreeWriter::new(place, key.split_key());
        for entry in overlay.changes.values().flatten() {
            check.check(entry)?;
            writer.push(entry.clone())?;
        }
        Ok(writer.finish()?.into())
    }

    fn write_key_table(
        &self,
        ctx: &Ctx<'_>,
        state: &mut State<'_>,
        base: Option<&VaultReader<'_>>,
        epoch: Epoch,
    ) -> Result<TreeRoot<BlobRef>, WriteError> {
        let key = self.ring.get(epoch)?.meta_key(MetaKind::KeyTable)?;
        let changes = edit_hooks::faulted(
            Cow::Owned(std::mem::take(&mut state.key_entries)),
            |entry: &KeyEntry| KeyEntry::key_of(&entry.object_id, &entry.dek_id),
        )
        .into_owned();
        let State { out, meta, .. } = state;
        let place = BlobPlacer::new(&ctx.store, out, meta, MetaKind::KeyTable, key, epoch);
        if let Some(base) = base {
            let root =
                base.edit_key_table(changes, place, key.split_key(), reuse_of(ctx, epoch))?;
            let root = edit_hooks::after_edit(MetaKind::KeyTable, &base.roots.key_table, root, out);
            return Ok(root);
        }
        let mut writer = TreeWriter::new(place, key.split_key());
        for entry in changes.into_values().flatten() {
            writer.push(entry)?;
        }
        writer.finish()
    }

    /// FS-91: what may be reused depends on the candidates of the base root, read here from
    /// verified nodes and within a bound, before anything is written.
    fn gate(
        &self,
        base: Base<'_>,
        reader: Option<&VaultReader<'_>>,
        params: &CommitParams<'_>,
        marking: bool,
    ) -> Result<Gate, WriteError> {
        let base_list = match base {
            Base::After(root) => root.gc_candidates(),
            Base::Empty => None,
        };
        Gate::decide(
            reader,
            base_list,
            params.extras.gc_candidates.as_ref(),
            marking,
            &self.limits,
        )
    }

    /// The candidate tree the new root names: the one a test asked to be written, else the one the
    /// caller's extras carry.
    fn candidate_root(
        &self,
        ctx: &Ctx<'_>,
        state: &mut State<'_>,
        candidates: Option<&[crate::table::CandidateEntry]>,
        params: &CommitParams<'_>,
        epoch: Epoch,
    ) -> Result<Option<TreeRoot<BlobRef>>, WriteError> {
        match candidates {
            Some(entries) => self.write_candidates(ctx, state, entries, epoch),
            None => Ok(params.extras.gc_candidates.clone()),
        }
    }

    /// Writes the candidate tree of `entries` (sorted by shard ID, one entry each); `None` for
    /// no entries, which a root names by leaving the field out.
    fn write_candidates(
        &self,
        ctx: &Ctx<'_>,
        state: &mut State<'_>,
        entries: &[crate::table::CandidateEntry],
        epoch: Epoch,
    ) -> Result<Option<TreeRoot<BlobRef>>, WriteError> {
        if entries.is_empty() {
            return Ok(None);
        }
        let key = self.ring.get(epoch)?.meta_key(MetaKind::GcCandidate)?;
        let State { out, meta, .. } = state;
        let place = BlobPlacer::new(&ctx.store, out, meta, MetaKind::GcCandidate, key, epoch);
        let mut sorted: Vec<_> = entries.to_vec();
        sorted.sort_by_key(|entry| *entry.shard_id.as_bytes());
        let mut writer = TreeWriter::new(place, key.split_key());
        for entry in sorted {
            writer.push(entry)?;
        }
        Ok(Some(writer.finish()?))
    }

    fn write_locations(
        &self,
        ctx: &Ctx<'_>,
        state: &mut State<'_>,
        base: Option<&VaultReader<'_>>,
        epoch: Epoch,
    ) -> Result<TreeRoot<LocatedRef>, WriteError> {
        let changes = edit_hooks::faulted(
            Cow::Owned(std::mem::take(&mut state.out.locations)),
            |entry: &LocationEntry| entry.loc_key.as_bytes().to_vec(),
        )
        .into_owned();
        let key = self.ring.get(epoch)?.meta_key(MetaKind::Location)?;
        let split = key.split_key();
        // The nodes of the location tree join the pack the manifests, index nodes and key-table
        // nodes are in: a location entry names only a pack's ID, which is known before the pack
        // is built (FS-58). The pack is written when the tree's root is placed.
        let State { out, meta, .. } = state;
        let place = LocatedPlacer::new(&ctx.store, out, meta, MetaKind::Location, key, epoch);
        if let Some(base) = base {
            let root = base.edit_locations(changes, place, split, reuse_of(ctx, epoch))?;
            let root = edit_hooks::after_edit(MetaKind::Location, &base.roots.location, root, out);
            // A tree that comes out unchanged never reaches `finish_root`, which writes the pack
            // the manifests and nodes are in: write it here, so nothing is left unwritten.
            meta.flush(&ctx.store, out)?;
            return Ok(root);
        }
        let mut writer = TreeWriter::new(place, split);
        for entry in changes.into_values().flatten() {
            writer.push(entry)?;
        }
        writer.finish()
    }

    fn write_pack_table(
        &self,
        ctx: &Ctx<'_>,
        state: &mut State<'_>,
        base: Option<&VaultReader<'_>>,
        epoch: Epoch,
    ) -> Result<TreeRoot<LocatedRef>, WriteError> {
        let key = self.ring.get(epoch)?.meta_key(MetaKind::PackTable)?;
        // The pack table lists the record of every pack that holds a located blob, so its own
        // nodes cannot lie in one of them (their hash would depend on a table that holds it):
        // they go through a second set of packs, which the table does not list.
        let mut own = MetaPacks::new(
            self.limits,
            self.ring,
            epoch,
            ctx.signer.verifying_key(),
            ctx.device_id,
        );
        own.release();
        let new_records: Vec<PackRecord> = std::mem::take(&mut state.out.records);
        // The pack table's own packs are not listed in it, so they take no record room; each of
        // them is cloned inline by the located refs of its nodes, which a reader counts against
        // its inline limit (FS-87): the inline records of the base's table, all of them taken as
        // kept, and each own pack as it is stored.
        state.out.room = u64::MAX;
        state.out.byte_room = self
            .limits
            .pack_inline_bytes
            .saturating_sub(base.map_or(0, |reader| reader.table.inline_weight()));
        let place = LocatedPlacer::new(
            &ctx.store,
            &mut state.out,
            &mut own,
            MetaKind::PackTable,
            key,
            epoch,
        );
        let Some(base) = base else {
            return PackTable::from_records(new_records)
                .map_err(WriteError::PackTable)?
                .write(place, key.split_key());
        };
        // The new records come after every old one, each pack once (FS-58); the tree takes them
        // at its right edge.
        let new_records = edit_hooks::faulted_records(new_records);
        check_new_records(base.pack_table(), &new_records)?;
        // `reuse_of` is `Reuse::Nothing` when the gate is closed, and then the edit is a rebuild
        // of the old records and the new ones: the whole table written again, as it must be when
        // nothing of the base may be kept (FS-91).
        let root =
            base.edit_pack_table(new_records, place, key.split_key(), reuse_of(ctx, epoch))?;
        Ok(edit_hooks::after_edit(
            MetaKind::PackTable,
            &base.roots.pack_table,
            root,
            &mut state.out,
        ))
    }

    /// The final check, from the medium and uncached: every node the commit wrote, every link
    /// from a new node to a kept one, every new location entry and pack record by a lookup in
    /// the new trees, then each new file whole with its `plaintext_mac` (FS-88, FS-69). Kept
    /// nodes are not read: they are the verified base tree's, and a link to one is checked
    /// against it (what an unread kept node can hide is its own bytes, which no new object
    /// reads through and which a scrub reads: FS-88 is about every NEW blob).
    fn verify_new_roots(
        &self,
        roots: &TreeRoots,
        base: Option<&VaultReader<'_>>,
        stored: &Written<'_>,
        written: &[FileEntry],
        signers: &[ManifestSigner<'_>],
    ) -> Result<(), WriteError> {
        // Every pack is fetched from the backend uncached at its first read here; the cache is
        // made for this check alone, so a pack that holds many nodes is fetched once and nothing
        // from an earlier read or another commit can answer it (FS-88).
        let cache = PackCache::default();
        // Empty at the start of the check: a node it keeps was read from the medium in it.
        let nodes = crate::tree::NodeCache::new(self.limits.node_cache_bytes);
        let reader = VaultReader::open_for_commit(self.backend, self.ring, roots.clone(), &cache)?
            .with_commit_nodes(&nodes);
        reader.verify_new(base, stored)?;
        for file in written {
            let mut read = reader.open_file(file, signers)?;
            while read.next_chunk()?.is_some() {}
            let _complete = read.finish()?;
        }
        Ok(())
    }

    /// Puts the root with `IfAbsent`. A refused put, or a put whose reply was lost while the
    /// file landed, is told apart by reading the file: the same bytes are this commit, other
    /// bytes are a lost race (`PutOutcome::AlreadyExists` does not prove another writer won).
    fn put_root(&self, sealed: SealedRoot) -> Result<CommitOutcome, WriteError> {
        let key = StoreKey::Root(sealed.root_seq());
        let put = self.backend.put(&key, sealed.bytes(), PutMode::IfAbsent);
        let range = ByteRange::prefix(ROOT_FILE_LIMIT);
        if put == Ok(PutOutcome::Created) {
            // The root is the commit point and cannot be replaced; a read that does not give it
            // back is reported, never taken for success.
            let read = self.backend.get(&key, range, ReadMode::Uncached)?;
            return if read == sealed.bytes() {
                Ok(CommitOutcome::Committed(sealed))
            } else {
                Err(WriteError::ReadBack)
            };
        }
        match self.backend.get(&key, range, ReadMode::Uncached) {
            Ok(read) if read == sealed.bytes() => Ok(CommitOutcome::Committed(sealed)),
            Ok(_) => Ok(CommitOutcome::LostRace),
            Err(BackendError::NotFound) => {
                Err(put.err().map_or(WriteError::ReadBack, WriteError::Backend))
            }
            Err(error) => Err(WriteError::Backend(error)),
        }
    }
}

/// The sequence number of the first pack a commit adds: one past the highest of the base table.
fn next_pack_seq(base: Option<&VaultReader<'_>>) -> u64 {
    base.map_or(1, |reader| {
        reader
            .pack_table()
            .iter()
            .map(|record| record.pack_seq)
            .max()
            .map_or(1, |seq| seq + 1)
    })
}

/// The records a commit adds to a pack table that lists `base`: each follows every old record in
/// `pack_seq` and in the order given, and names a pack the table does not list (FS-58).
fn check_new_records(base: &PackTable, new: &[PackRecord]) -> Result<(), WriteError> {
    let mut floor = base.iter().map(|record| record.pack_seq).max().unwrap_or(0);
    let mut seen = std::collections::HashSet::with_capacity(new.len());
    for record in new {
        if record.pack_seq <= floor {
            return Err(WriteError::PackTable(FormatError::Merkle));
        }
        if base.record(&record.pack_id).is_some() || !seen.insert(record.pack_id) {
            return Err(WriteError::PackTable(FormatError::Binding));
        }
        floor = record.pack_seq;
    }
    Ok(())
}

/// What the final check is told the commit meant to write: the lists are the commit's own input
/// to the trees (the changes as they were given to each edit, the location entries and the pack
/// records as the commit made them), never what an edit returned. One function, so a test can
/// see exactly what the check is given.
fn hand_over<'w>(
    nodes: &'w std::collections::HashSet<(u8, crypthix_types::id::BlobId)>,
    index: &'w BTreeMap<Vec<u8>, Option<IndexEntry>>,
    key_table: &'w BTreeMap<Vec<u8>, Option<KeyEntry>>,
    locations: &'w BTreeMap<Vec<u8>, Option<LocationEntry>>,
    records: &'w [PackRecord],
    active: Epoch,
) -> Written<'w> {
    #[cfg(test)]
    fault::note_handover([index.len(), key_table.len(), locations.len(), records.len()]);
    Written {
        nodes,
        index,
        key_table,
        locations,
        records,
        active,
    }
}

/// The index as the changes so far leave it: the base's entries, edited.
struct Overlay<'r> {
    base: Option<&'r VaultReader<'r>>,
    changes: BTreeMap<Vec<u8>, Option<IndexEntry>>,
    /// `WriterLimits::max_changes`, which bounds the changes the commit is given and the folders
    /// it makes for their paths, together. What a removal or rename of a directory expands to is
    /// not counted: a commit holds one index change for each entry it removes and two for each
    /// it moves (a measured figure in the backlog), so that memory grows with the folder.
    limit: usize,
    /// How many changes the commit was given.
    given: usize,
    /// The folders made so far for the paths of the changes (`ensure_parents`).
    made: usize,
}

impl<'r> Overlay<'r> {
    const fn new(base: Option<&'r VaultReader<'r>>, limit: usize, given: usize) -> Self {
        Self {
            base,
            changes: BTreeMap::new(),
            limit,
            given,
            made: 0,
        }
    }

    /// `TooManyChanges` once the changes given and the folders made for them pass the limit.
    fn check_size(&self) -> Result<(), WriteError> {
        if self.given.saturating_add(self.made) > self.limit {
            return Err(WriteError::TooManyChanges);
        }
        Ok(())
    }

    fn get(&self, path: &[u8]) -> Result<Option<IndexEntry>, ReadError> {
        match self.changes.get(path) {
            Some(change) => Ok(change.clone()),
            None => self.base.map_or(Ok(None), |base| base.entry(path)),
        }
    }

    fn put(&mut self, entry: IndexEntry) {
        self.changes
            .insert(entry.path().as_bytes().to_vec(), Some(entry));
    }

    fn remove(&mut self, path: &[u8]) {
        self.changes.insert(path.to_vec(), None);
    }

    /// Makes each missing ancestor of `path` a directory; an ancestor that is a file or a link
    /// is `Path`. Each folder made is counted against the limit before it is kept.
    fn ensure_parents(&mut self, path: &[u8]) -> Result<(), WriteError> {
        for (at, byte) in path.iter().enumerate() {
            if *byte != b'/' {
                continue;
            }
            let ancestor = &path[..at];
            match self.get(ancestor)? {
                None => {
                    self.made = self.made.saturating_add(1);
                    self.check_size()?;
                    self.put(IndexEntry::directory(IndexPath::try_new(ancestor)?));
                }
                Some(entry) if matches!(entry.kind(), EntryKind::Directory) => {}
                Some(_) => return Err(FormatError::Path.into()),
            }
        }
        Ok(())
    }

    /// Whether any entry lies below `dir` as the changes leave them. The walk of the base stops
    /// at the first entry that is still there, so a directory of any size costs the entries the
    /// commit removed in front of it, and no listing is held.
    fn has_below(&self, dir: &[u8]) -> Result<bool, WriteError> {
        let mut prefix = dir.to_vec();
        prefix.push(b'/');
        for (path, change) in self.changes.range(prefix.clone()..) {
            if !path.starts_with(&prefix) {
                break;
            }
            if change.is_some() {
                return Ok(true);
            }
        }
        let Some(base) = self.base else {
            return Ok(false);
        };
        let first = base.first_below(dir, |path| matches!(self.changes.get(path), Some(None)))?;
        Ok(first.is_some())
    }

    /// A file, link or removed entry may not have entries below it (FS-96): `Path`, before
    /// anything is written for the change.
    fn check_nothing_below(&self, path: &[u8]) -> Result<(), WriteError> {
        if self.has_below(path)? {
            return Err(FormatError::Path.into());
        }
        Ok(())
    }

    /// The entries below `dir` as the changes leave them, all of them: a removal or rename of a
    /// directory holds them as it holds its changes.
    fn below(&self, dir: &[u8]) -> Result<Vec<IndexEntry>, WriteError> {
        let mut found: BTreeMap<Vec<u8>, IndexEntry> = BTreeMap::new();
        if let Some(base) = self.base {
            for entry in base.below(dir)? {
                found.insert(entry.path().as_bytes().to_vec(), entry);
            }
        }
        let mut prefix = dir.to_vec();
        prefix.push(b'/');
        for (path, change) in self.changes.range(prefix.clone()..) {
            if !path.starts_with(&prefix) {
                break;
            }
            match change {
                Some(entry) => found.insert(path.clone(), entry.clone()),
                None => found.remove(path),
            };
        }
        Ok(found.into_values().collect())
    }
}

/// An object ID and a version.
type Version = (ObjectId, u64);

fn apply(
    ctx: &Ctx<'_>,
    state: &mut State<'_>,
    overlay: &mut Overlay<'_>,
    written: &mut Vec<FileEntry>,
    origins: &mut Vec<(Version, Option<FileEntry>)>,
    change: Change<'_>,
) -> Result<(), WriteError> {
    match change {
        Change::PutFile {
            path,
            class,
            mut source,
        } => {
            overlay.ensure_parents(path.as_bytes())?;
            overlay.check_nothing_below(path.as_bytes())?;
            let current = match overlay.get(path.as_bytes())?.as_ref().map(IndexEntry::kind) {
                Some(EntryKind::File(file)) => Some(*file),
                _ => None,
            };
            // A version made in this commit is never continued; the put replaces it. It is
            // dropped (its key, and its check at the end; the blobs it stored stay in their
            // packs, unreferenced) and the new version continues what the path held before the
            // commit, if that is a file (FS-96 rule 7), so no put drops the history of a committed
            // version; a class change is refused below (FS-96 rule 8).
            let made_here = current.filter(|file| {
                written.iter().any(|done| {
                    (done.object_id, done.object_version) == (file.object_id, file.object_version)
                })
            });
            let predecessor = match made_here {
                Some(file) => {
                    state.key_entries.remove(&KeyEntry::key_of(
                        &file.object_id,
                        &file.manifest_ref.dek_id,
                    ));
                    written.retain(|done| {
                        (done.object_id, done.object_version)
                            != (file.object_id, file.object_version)
                    });
                    let at = origins
                        .iter()
                        .position(|(key, _)| *key == (file.object_id, file.object_version));
                    at.and_then(|at| origins.remove(at).1)
                }
                None => current,
            };
            // A class change would end the history of a committed object without a check of its
            // manifest, so it is refused: the caller removes the path first (FS-96 rule 8).
            if predecessor.is_some_and(|file| file.class != class) {
                return Err(FormatError::Path.into());
            }
            let (file, key_entry) =
                put_object(ctx, state, predecessor.as_ref(), class, &mut source)?;
            if let Some(entry) = key_entry {
                state.key_entries.insert(
                    KeyEntry::key_of(&entry.object_id, &entry.dek_id),
                    Some(entry),
                );
            }
            written.push(file);
            origins.push(((file.object_id, file.object_version), predecessor));
            overlay.put(IndexEntry::file(path, file));
        }
        Change::MakeDirectory(path) => {
            overlay.ensure_parents(path.as_bytes())?;
            match overlay.get(path.as_bytes())? {
                None => overlay.put(IndexEntry::directory(path)),
                Some(entry) if matches!(entry.kind(), EntryKind::Directory) => {}
                Some(_) => return Err(FormatError::Path.into()),
            }
        }
        Change::PutSymlink { path, target } => {
            overlay.ensure_parents(path.as_bytes())?;
            overlay.check_nothing_below(path.as_bytes())?;
            overlay.put(IndexEntry::symlink(path, target));
        }
        Change::Remove(path) => {
            overlay.check_nothing_below(path.as_bytes())?;
            overlay.remove(path.as_bytes());
        }
        Change::RemoveTree(path) => {
            let below = overlay.below(path.as_bytes())?;
            for entry in below {
                overlay.remove(entry.path().as_bytes());
            }
            overlay.remove(path.as_bytes());
        }
        Change::Rename { from, to } => rename(ctx, &state.out.locations, overlay, &from, &to)?,
    }
    Ok(())
}

fn rename(
    ctx: &Ctx<'_>,
    stored: &BTreeMap<Vec<u8>, Option<LocationEntry>>,
    overlay: &mut Overlay<'_>,
    from: &IndexPath,
    to: &IndexPath,
) -> Result<(), WriteError> {
    let (old, new) = (from.as_bytes(), to.as_bytes());
    let inside = new.len() > old.len() && new.starts_with(old) && new[old.len()] == b'/';
    let Some(head) = overlay.get(old)? else {
        return Err(FormatError::Path.into());
    };
    if inside || new == old || overlay.get(new)?.is_some() {
        return Err(FormatError::Path.into());
    }
    overlay.ensure_parents(new)?;
    let mut moved = vec![head];
    moved.extend(overlay.below(old)?);
    // A renamed file keeps its manifest, which is not written again: if its pack has a candidate
    // shard, the root would reference a pack that sweeping may delete (FS-91), and a manifest is
    // not stored again here, so the commit is refused before any shard is written.
    if let Some(base) = ctx.base {
        for entry in &moved {
            if let EntryKind::File(file) = entry.kind() {
                let loc_key = LocKey::meta(MANIFEST_LOC_KIND, &file.manifest_ref.blob_id)?;
                if ctx
                    .gate
                    .blob_avoided(base, &loc_key, Absent::SafeIfStored(stored))?
                {
                    return Err(WriteError::Candidate);
                }
            }
        }
    }
    for entry in &moved {
        let mut path = new.to_vec();
        path.extend_from_slice(&entry.path().as_bytes()[old.len()..]);
        let path = IndexPath::try_new(&path)?;
        let renamed = match entry.kind() {
            EntryKind::File(file) => IndexEntry::file(path, *file),
            EntryKind::Symlink(target) => IndexEntry::symlink(path, target.clone()),
            _ => IndexEntry::directory(path),
        };
        overlay.put(renamed);
    }
    for entry in &moved {
        overlay.remove(entry.path().as_bytes());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_new_records;
    use crate::error::WriteError;
    use crate::table::PackTable;
    use crate::table::test_support::record;
    use crypthix_types::format_error::FormatError;

    #[test]
    fn records_to_add_must_follow_the_table_in_sequence_and_name_new_packs() {
        let base = PackTable::from_records(vec![record(1, 1), record(2, 2)]).expect("a table");
        assert_eq!(check_new_records(&base, &[]), Ok(()));
        assert_eq!(
            check_new_records(&base, &[record(3, 3), record(4, 4)]),
            Ok(())
        );
        // A sequence number that does not follow every old one.
        assert_eq!(
            check_new_records(&base, &[record(3, 2)]),
            Err(WriteError::PackTable(FormatError::Merkle))
        );
        assert_eq!(
            check_new_records(&base, &[record(3, 1)]),
            Err(WriteError::PackTable(FormatError::Merkle))
        );
        // Records out of order or repeated among themselves.
        assert_eq!(
            check_new_records(&base, &[record(4, 4), record(3, 3)]),
            Err(WriteError::PackTable(FormatError::Merkle))
        );
        assert_eq!(
            check_new_records(&base, &[record(3, 3), record(3, 4)]),
            Err(WriteError::PackTable(FormatError::Binding))
        );
        // A pack the table already lists.
        assert_eq!(
            check_new_records(&base, &[record(2, 3)]),
            Err(WriteError::PackTable(FormatError::Binding))
        );
    }
}

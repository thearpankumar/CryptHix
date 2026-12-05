//! A commit: the order of FS-87 from the changes to the put of the signed root.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Read;

use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_types::backend::{Backend, BackendError, ByteRange, PutMode, PutOutcome, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, Epoch, KeyringGen, LogHead, ObjectId, RootSeq};
use crypthix_types::registry::Features;
use crypthix_types::store_key::StoreKey;

use crate::blob::{MetaKind, ObjectClass};
use crate::chunk::GearTable;
use crate::compress::Compressor;
use crate::error::{ReadError, WriteError};
use crate::index::{
    BuildCheck, EntryKind, FileEntry, IndexEntry, IndexPath, IndexRoot, MAX_PATH_LEN, SymlinkTarget,
};
use crate::manifest::{FsAttrs, ManifestSigner};
use crate::pack::LocKey;
use crate::read::{IndexChangeset, MANIFEST_LOC_KIND, TreeRoots, VaultReader, Written};
use crate::root::{
    DeviceName, EpochEntry, OpenedRoot, Predecessor, RootContent, RootDraft, RootInputs,
    SealedRoot, SupersededShareSet, seal_root,
};
use crate::table::{
    BlobRef, EpochKeyring, KeyEntry, LocatedRef, LocationEntry, PackCache, PackReader, PackRecord,
    PackTable, ShardSource,
};
#[cfg(test)]
use crate::tree::fault;
use crate::tree::{RebuildError, TreeRoot, TreeWriter};
use crate::write::blob_placer::BlobPlacer;
use crate::write::data_packs::DataPacks;
use crate::write::edit_hooks;
use crate::write::folder_oracle::{Oracle, OracleChangeset, Step};
use crate::write::limits::WriterLimits;
use crate::write::located_placer::LocatedPlacer;
use crate::write::log_hook::{CommitFacts, CommitLog, MadeObject, Rotation};
use crate::write::meta_packs::MetaPacks;
use crate::write::object_writer::{Ctx, State, put_object};
use crate::write::overlay::Overlay;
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

/// What the log is told about a commit, besides the root it belongs to.
pub(crate) struct Facts<'a> {
    pub(crate) objects: &'a [MadeObject],
    pub(crate) changes: u64,
    pub(crate) rotation: Option<Rotation>,
}

impl<'a> Facts<'a> {
    pub(crate) const fn new(
        objects: &'a [MadeObject],
        changes: u64,
        rotation: Option<Rotation>,
    ) -> Self {
        Self {
            objects,
            changes,
            rotation,
        }
    }
}

/// The genome log and the feature bit go together (format spec 14.1): a root that sets
/// `ro_compat` bit 0 commits to a head (from the log, or carried over from the base root), and a
/// root without the bit has none. Refused before anything is stored, so nothing is left behind.
pub(crate) fn check_log_inputs(params: &CommitParams<'_>) -> Result<(), WriteError> {
    let bit = params.features.ro_compat() >> Features::RO_COMPAT_LOG & 1 == 1;
    let head = params.log.is_some() || params.extras.log_head.is_some();
    if bit == head {
        Ok(())
    } else {
        Err(FormatError::Schema.into())
    }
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
        /// The mode and modification time to write as `fs_attrs` (format spec 11); `None`
        /// writes none, as the command line does.
        fs_attrs: Option<FsAttrs>,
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
    /// The head of the genome log the root carries when the commit has no [`CommitLog`] to
    /// append to it: copied from the base root, and present exactly when `ro_compat` bit 0 is.
    pub log_head: Option<LogHead>,
    /// The snapshot tree (format spec 14.1, key 3): copied from the base root, so no commit
    /// ever drops a snapshot (FS-21: a writer must not lose what it carries). A commit that
    /// changes the set is [`Writer::commit_with_snapshots`].
    pub snapshot_set: Option<TreeRoot<BlobRef>>,
    /// The snapshot lock state (key 6, E17): pending changes, holds and the tick counter,
    /// copied from the base root; a commit that changes it gives the new state.
    pub snapshot_lock: crypthix_types::snapshot_lock::SnapshotLock,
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
            log_head: root.log_head(),
            snapshot_set: root.snapshot_set().cloned(),
            snapshot_lock: root.snapshot_lock().clone(),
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
    /// The genome log, if the vault has one: appended to after every shard is written and
    /// checked and before the root is put (FS-87), and the root commits to the head it returns.
    pub log: Option<&'a dyn CommitLog>,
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
    pub(crate) backend: &'a dyn Backend,
    pub(crate) ring: &'a EpochKeyring,
    pub(crate) gear: &'a GearTable,
    pub(crate) limits: WriterLimits,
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
        self.commit_inner(base, changes, params, None, None)
    }

    /// The marking commit of garbage collection (FS-91): [`commit`](Self::commit) that also
    /// writes a tree of `candidates` (kind 0x08 nodes, FS-95) and names it in the root, in place
    /// of the caller's `extras.gc_candidates`. Unmarking is the same commit with a shorter
    /// list, and an empty list names no tree, which is how a vault whose root lists more than
    /// `candidate_entries` recovers: a marking commit never reads the base root's list, so the
    /// list it replaces is not read, and it writes every tree whole (nothing is reused, since
    /// the gate is closed whenever the list changes).
    ///
    /// Which shards to mark and when to sweep them is decided by the caller from a complete
    /// verified walk ([`referenced_shards`](crate::read::referenced_shards)), and the sweep
    /// walks again under the lock before it deletes anything; nothing here decides it. A list
    /// longer than `WriterLimits::candidate_entries` is `Limit` before anything is stored, so
    /// the marking step never writes a list a reader refuses: what does not fit waits for a
    /// later mark.
    ///
    /// # Errors
    ///
    /// As [`commit`](Self::commit), and `Limit` for a list longer than the writer's limit.
    pub fn commit_with_candidates<'c>(
        &self,
        base: Base<'_>,
        changes: impl IntoIterator<Item = Change<'c>>,
        params: &CommitParams<'_>,
        candidates: &[crate::table::CandidateEntry],
    ) -> Result<CommitOutcome, WriteError> {
        self.commit_inner(base, changes, params, Some(candidates), None)
    }

    /// The commit of a snapshot change (E11): [`commit`](Self::commit) that also writes the
    /// tree of `snapshots` (kind 0x07 nodes, sorted by sequence number, strictly increasing,
    /// at most [`MAX_SNAPSHOTS`](crate::root::MAX_SNAPSHOTS)) and names it in the root in place
    /// of the base root's. The caller gives the whole list it wants live after the commit: a
    /// create adds one entry, a prune leaves some out, and an empty list names no tree. The new
    /// tree is read back from the store through the real tree code and must hold exactly this
    /// list before the root is put.
    ///
    /// # Errors
    ///
    /// As [`commit`](Self::commit), `Limit` for a list over the bound, `Schema` for one that is
    /// not strictly increasing, and `Feature` when the root's features lack `ro_compat` bit 1.
    pub fn commit_with_snapshots<'c>(
        &self,
        base: Base<'_>,
        changes: impl IntoIterator<Item = Change<'c>>,
        params: &CommitParams<'_>,
        snapshots: &[crate::table::SnapshotEntry],
    ) -> Result<CommitOutcome, WriteError> {
        self.commit_inner(base, changes, params, None, Some(snapshots))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one ordered sequence: the order is the crash safety (FS-87)"
    )]
    fn commit_inner<'c>(
        &self,
        base: Base<'_>,
        changes: impl IntoIterator<Item = Change<'c>>,
        params: &CommitParams<'_>,
        candidates: Option<&[crate::table::CandidateEntry]>,
        snapshots: Option<&[crate::table::SnapshotEntry]>,
    ) -> Result<CommitOutcome, WriteError> {
        if !self.limits.is_valid() {
            return Err(FormatError::Limit.into());
        }
        if let Some(list) = snapshots {
            check_snapshot_list(list, params)?;
        }
        // A list longer than a reader accepts would stop every later commit (FS-91): the marking
        // step writes at most `candidate_entries`, and what does not fit waits for a later mark.
        if candidates.is_some_and(|list| list.len() as u64 > self.limits.candidate_entries) {
            return Err(FormatError::Limit.into());
        }
        let changes = self.bounded(changes)?;
        check_log_inputs(params)?;
        let change_count = changes.len() as u64;
        let epoch = params.inputs.active_epoch.epoch();
        Self::check_epoch(base, epoch)?;
        let verifying = params.signer.verifying_key();
        let mut signers = vec![ManifestSigner::new(&verifying, params.device_id)];
        signers.extend_from_slice(params.other_signers);
        let vault_id = *self.ring.vault_id();
        let store = PackStore {
            backend: self.backend,
            ring: self.ring,
            epoch,
        };
        // Reads of the base root bypass the backend's caches, and what they verify is kept for
        // this commit only.
        let caches = || PackCache::new(self.limits.pack_cache_bytes);
        let (commit_cache, final_cache) = (caches(), caches());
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
        let mut overlay = Overlay::new(self.limits.max_changes, changes.len());
        edit_hooks::prime(&mut overlay);
        let mut made = Made::default();
        for change in changes {
            apply(&ctx, &mut state, &mut overlay, &mut made, change)?;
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
        let snapshot_root = self.snapshot_root(&ctx, &mut state, snapshots, params, epoch)?;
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
        // The index changes are handed to the check through the commit's own record of the
        // changes of folders, which shares no code with the overlay (FS-88).
        let checked = OracleChangeset {
            inner: &overlay,
            oracle: &made.oracle,
        };
        #[cfg(test)]
        fault::note_handover([
            overlay.len(),
            key_changes.len(),
            new_locations.len(),
            new_records.len(),
        ]);
        let stored = hand_over(
            state.out.nodes.stored(),
            &checked,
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
        // The final check reads the medium: nothing kept earlier in this commit answers it.
        let held = start_final_check(base_reader.as_ref(), &overlay, &commit_cache, &commit_nodes);
        self.verify_new_roots(&roots, base_reader.as_ref(), &stored, &made, &signers)?;
        if let Some(list) = snapshots {
            self.verify_snapshot_tree(&roots, snapshot_root.as_ref(), list)?;
        }
        note_caches(&final_nodes, held, &final_cache);
        // 5. seal and sign the root, and only then put it.
        let objects = made.objects();
        let facts = Facts::new(&objects, change_count, None);
        self.seal_and_put(base, roots, params, (candidate_root, snapshot_root), &facts)
    }

    /// A commit never mixes epochs in one root: only a rotation changes the active epoch.
    fn check_epoch(base: Base<'_>, epoch: Epoch) -> Result<(), WriteError> {
        let Base::After(root) = base else {
            return Ok(());
        };
        let active = root
            .epochs()
            .iter()
            .find(|entry| entry.state == crate::root::EpochState::Active);
        if active.map(|entry| entry.epoch) == Some(epoch) {
            Ok(())
        } else {
            Err(WriteError::EpochMismatch)
        }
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

    pub(crate) fn seal_and_put(
        &self,
        base: Base<'_>,
        roots: TreeRoots,
        params: &CommitParams<'_>,
        (candidate_root, snapshot_set): (Option<TreeRoot<BlobRef>>, Option<TreeRoot<BlobRef>>),
        facts: &Facts<'_>,
    ) -> Result<CommitOutcome, WriteError> {
        let log_head = Self::append_to_log(base, params, facts)?;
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
                log_head,
                snapshot_set,
                snapshot_lock: params.extras.snapshot_lock.clone(),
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

    /// The one call of the genome log, after every shard of the commit is stored and checked and
    /// before the root is sealed (FS-87): the head the root commits to. Without a log the root
    /// carries the head of the base root (`extras`), which is none for a vault with no log.
    fn append_to_log(
        base: Base<'_>,
        params: &CommitParams<'_>,
        facts: &Facts<'_>,
    ) -> Result<Option<LogHead>, WriteError> {
        let Some(log) = params.log else {
            return Ok(params.extras.log_head);
        };
        let root_seq = match base {
            Base::Empty => RootSeq::FIRST,
            Base::After(root) => root.root_seq().checked_next().ok_or(FormatError::Limit)?,
        };
        let head = log.append(&CommitFacts {
            root_seq,
            objects: facts.objects,
            changes: facts.changes,
            rotation: facts.rotation,
        })?;
        // A commit always appends: a head that is not beyond the base root's goes backwards or
        // stands still (FS-85).
        if let Base::After(root) = base
            && root.log_head().is_some_and(|before| head.seq <= before.seq)
        {
            return Err(FormatError::Rollback.into());
        }
        Ok(Some(head))
    }

    fn write_index(
        &self,
        ctx: &Ctx<'_>,
        state: &mut State<'_>,
        overlay: &Overlay,
        epoch: Epoch,
    ) -> Result<IndexRoot, WriteError> {
        let key = self.ring.get(epoch)?.meta_key(MetaKind::Index)?;
        let State { out, meta, .. } = state;
        let place = BlobPlacer::new(&ctx.store, out, meta, MetaKind::Index, key, epoch);
        if let Some(base) = ctx.base {
            let feed = overlay.feed(Some(base));
            let wanted = edit_hooks::faulted_feed(&*feed, |entry: &IndexEntry| {
                entry.path().as_bytes().to_vec()
            });
            let root = base.edit_index(&*wanted, place, key.split_key(), reuse_of(ctx, epoch))?;
            let root = edit_hooks::after_edit(MetaKind::Index, &base.roots.index, root, out);
            return Ok(root);
        }
        let mut check = BuildCheck::default();
        let mut writer = TreeWriter::new(place, key.split_key());
        for entry in overlay.explicit() {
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

    /// The snapshot tree the new root names: the one the caller asked for, else the base root's.
    fn snapshot_root(
        &self,
        ctx: &Ctx<'_>,
        state: &mut State<'_>,
        snapshots: Option<&[crate::table::SnapshotEntry]>,
        params: &CommitParams<'_>,
        epoch: Epoch,
    ) -> Result<Option<TreeRoot<BlobRef>>, WriteError> {
        let Some(entries) = snapshots else {
            return Ok(params.extras.snapshot_set.clone());
        };
        if entries.is_empty() {
            return Ok(None);
        }
        let key = self.ring.get(epoch)?.meta_key(MetaKind::Snapshot)?;
        let State { out, meta, .. } = state;
        let place = BlobPlacer::new(&ctx.store, out, meta, MetaKind::Snapshot, key, epoch);
        let mut writer = TreeWriter::new(place, key.split_key());
        for entry in entries {
            writer.push(*entry)?;
        }
        Ok(Some(writer.finish()?))
    }

    /// The final check of a snapshot change: the tree the root will name, read from the store
    /// uncached through the real tree code, holds exactly the list the caller asked for.
    fn verify_snapshot_tree(
        &self,
        roots: &TreeRoots,
        written: Option<&TreeRoot<BlobRef>>,
        wanted: &[crate::table::SnapshotEntry],
    ) -> Result<(), WriteError> {
        let cache = PackCache::new(self.limits.pack_cache_bytes);
        let nodes = crate::tree::NodeCache::new(self.limits.node_cache_bytes);
        let reader = VaultReader::open_for_commit(self.backend, self.ring, roots.clone(), &cache)?
            .with_commit_nodes(&nodes);
        let read = reader.snapshot_entries(written)?;
        if read == wanted {
            Ok(())
        } else {
            Err(FormatError::Binding.into())
        }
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
            // No base: the records must follow each other and name each pack once, as for a
            // table of no packs, which needs no read.
            let empty = PackTable::from_records(Vec::new()).map_err(WriteError::PackTable)?;
            let nothing =
                crate::table::PackReader::new(self.ring, |_: &crypthix_types::id::ShardId| {
                    Err(ReadError::NotFound)
                });
            check_new_records(&empty, &new_records, &nothing)?;
            return PackTable::write_records(
                new_records.into_iter().map(Ok::<_, WriteError>),
                place,
                key.split_key(),
            );
        };
        // The new records come after every old one, each pack once (FS-58); the tree takes them
        // at its right edge.
        let new_records = edit_hooks::faulted_records(new_records);
        check_new_records(base.pack_table(), &new_records, &base.packs())?;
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
        made: &Made,
        signers: &[ManifestSigner<'_>],
    ) -> Result<(), WriteError> {
        #[cfg(test)]
        crate::fault::run_before_final_check();
        // Every pack is fetched from the backend uncached at its first read here; the cache is
        // made for this check alone, so a pack that holds many nodes is fetched once and nothing
        // from an earlier read or another commit can answer it (FS-88).
        let cache = PackCache::new(self.limits.pack_cache_bytes);
        // Empty at the start of the check: a node it keeps was read from the medium in it.
        let nodes = crate::tree::NodeCache::new(self.limits.node_cache_bytes);
        let reader = VaultReader::open_for_commit(self.backend, self.ring, roots.clone(), &cache)?
            .with_commit_nodes(&nodes);
        reader.verify_new(base, stored)?;
        // Every key of the base that a removal or move of a folder starts from, and where it
        // ends, against the plain evaluation of the commit's own changes.
        made.oracle.verify(base, &reader)?;
        reader.read_back_files(&made.entries, signers)?;
        #[cfg(test)]
        fault::note_pack_cache(2, cache.bytes());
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

/// Starts the final check: the base reader reads through the caches made for it, the batch of
/// the base that applying the changes left in the overlay is dropped, and the commit's own caches,
/// which the check never reads, are let go of so they are not held through it (the peak of a
/// folder change is in the check). Returns the nodes and pack bytes they held, for a test.
fn start_final_check(
    base: Option<&VaultReader<'_>>,
    overlay: &Overlay,
    commit_cache: &PackCache,
    commit_nodes: &crate::tree::NodeCache,
) -> (usize, usize) {
    if let Some(base) = base {
        base.start_final_check();
    }
    overlay.clear_window();
    let held = (commit_nodes.len(), commit_cache.bytes());
    commit_cache.clear();
    commit_nodes.clear();
    #[cfg(test)]
    fault::note_commit_caches_after_clear((commit_nodes.len(), commit_cache.bytes()));
    held
}

/// What a test reads of the commit's caches when its final check is done.
fn note_caches(
    final_nodes: &crate::tree::NodeCache,
    commit_held: (usize, usize),
    final_cache: &PackCache,
) {
    #[cfg(test)]
    {
        fault::note_final_check_caches([final_nodes.len(), commit_held.0]);
        fault::note_pack_cache(0, commit_held.1);
        fault::note_pack_cache(1, final_cache.bytes());
    }
    #[cfg(not(test))]
    let _ = (final_nodes, commit_held, final_cache);
}

/// The sequence number of the first pack a commit adds: one past the highest of the base table.
pub(crate) fn next_pack_seq(base: Option<&VaultReader<'_>>) -> u64 {
    base.map_or(1, |reader| {
        reader.pack_table().last_seq().map_or(1, |seq| seq + 1)
    })
}

/// The records a commit adds to a pack table that lists `base`: each follows every old record in
/// `pack_seq` and in the order given, and names a pack the table does not list (FS-58).
pub(crate) fn check_new_records<S: ShardSource>(
    base: &PackTable,
    new: &[PackRecord],
    packs: &PackReader<'_, S>,
) -> Result<(), WriteError> {
    let mut floor = base.last_seq().unwrap_or(0);
    let mut seen = std::collections::HashSet::with_capacity(new.len());
    for record in new {
        if record.pack_seq <= floor {
            return Err(WriteError::PackTable(FormatError::Merkle));
        }
        if base.record(&record.pack_id, packs)?.is_some() || !seen.insert(record.pack_id) {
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
    checked: &'w dyn IndexChangeset,
    key_table: &'w BTreeMap<Vec<u8>, Option<KeyEntry>>,
    locations: &'w BTreeMap<Vec<u8>, Option<LocationEntry>>,
    records: &'w [PackRecord],
    active: Epoch,
) -> Written<'w> {
    Written {
        nodes,
        index: checked,
        key_table,
        locations,
        records,
        active,
    }
}

/// What a snapshot list must be before anything is stored: within the bound, strictly
/// increasing by sequence number, and only in a root whose features have `ro_compat` bit 1.
fn check_snapshot_list(
    list: &[crate::table::SnapshotEntry],
    params: &CommitParams<'_>,
) -> Result<(), WriteError> {
    if list.len() > crate::root::MAX_SNAPSHOTS {
        return Err(FormatError::Limit.into());
    }
    if list.windows(2).any(|pair| pair[0].seq >= pair[1].seq) {
        return Err(FormatError::Schema.into());
    }
    if !list.is_empty() && !params.features.has_snapshots() {
        return Err(FormatError::Feature.into());
    }
    Ok(())
}

/// An object ID and a version.
type Version = (ObjectId, u64);

/// The file entries this commit made, for the whole commit: a version is never dropped from
/// here, whatever later puts and removals do, so no sequence of changes makes one
/// `(object_id, object_version)` twice (FS-68).
#[derive(Default)]
struct Made {
    entries: Vec<FileEntry>,
    versions: BTreeMap<Version, FileEntry>,
    /// Every change as given, for the evaluation the final check makes of changes of folders.
    oracle: Oracle,
}

impl Made {
    /// The versions this commit made, in the order its changes made them: what the genome log is
    /// told (FS-84: objects, never paths).
    fn objects(&self) -> Vec<MadeObject> {
        self.entries
            .iter()
            .map(|file| MadeObject {
                object_id: file.object_id,
                object_version: file.object_version,
            })
            .collect()
    }

    /// Whether `file`, the whole entry, is one this commit made.
    fn entry(&self, file: &FileEntry) -> bool {
        self.versions
            .get(&(file.object_id, file.object_version))
            .is_some_and(|made| made == file)
    }

    /// Whether the version after `predecessor`'s is one this commit already made.
    fn version(&self, predecessor: &FileEntry) -> bool {
        predecessor
            .object_version
            .checked_add(1)
            .is_none_or(|next| self.versions.contains_key(&(predecessor.object_id, next)))
    }

    fn insert(&mut self, file: FileEntry) {
        self.versions
            .insert((file.object_id, file.object_version), file);
        self.entries.push(file);
    }
}

fn apply(
    ctx: &Ctx<'_>,
    state: &mut State<'_>,
    overlay: &mut Overlay,
    made: &mut Made,
    change: Change<'_>,
) -> Result<(), WriteError> {
    let base = ctx.base;
    match change {
        Change::PutFile {
            path,
            class,
            mut source,
            fs_attrs,
        } => {
            overlay.ensure_parents(base, path.as_bytes())?;
            check_nothing_below(overlay, base, path.as_bytes())?;
            let current = match overlay
                .get(base, path.as_bytes())?
                .as_ref()
                .map(IndexEntry::kind)
            {
                Some(EntryKind::File(file)) => Some(*file),
                _ => None,
            };
            // A path whose file this commit made is not put again, and no version is made twice
            // (FS-96 rule 7, FS-68): both are told by the whole entry, so a committed entry that
            // only shares an object and a version with one made here is a committed entry. The
            // refusal comes before anything is sealed. The new version continues what the path
            // held before the commit, if that is a file, so no put drops the history of a
            // committed version; a class change is refused below (FS-96 rule 8).
            if current.is_some_and(|file| made.entry(&file)) {
                return Err(WriteError::AlreadyMade);
            }
            let predecessor = current;
            if predecessor.is_some_and(|file| made.version(&file)) {
                return Err(WriteError::AlreadyMade);
            }
            // A class change would end the history of a committed object without a check of its
            // manifest, so it is refused: the caller removes the path first (FS-96 rule 8).
            if predecessor.is_some_and(|file| file.class != class) {
                return Err(FormatError::Path.into());
            }
            let (file, key_entry) = put_object(
                ctx,
                state,
                predecessor.as_ref(),
                class,
                fs_attrs,
                &mut source,
            )?;
            if let Some(entry) = key_entry {
                state.key_entries.insert(
                    KeyEntry::key_of(&entry.object_id, &entry.dek_id),
                    Some(entry),
                );
            }
            made.insert(file);
            made.oracle
                .record(Step::Put(IndexEntry::file(path.clone(), file)));
            overlay.put(IndexEntry::file(path, file));
        }
        Change::MakeDirectory(path) => {
            overlay.ensure_parents(base, path.as_bytes())?;
            match overlay.get(base, path.as_bytes())? {
                None => overlay.put(IndexEntry::directory(path.clone())),
                Some(entry) if matches!(entry.kind(), EntryKind::Directory) => {}
                Some(_) => return Err(FormatError::Path.into()),
            }
            made.oracle.record(Step::Dir(path.as_bytes().to_vec()));
        }
        Change::PutSymlink { path, target } => {
            overlay.ensure_parents(base, path.as_bytes())?;
            check_nothing_below(overlay, base, path.as_bytes())?;
            made.oracle
                .record(Step::Put(IndexEntry::symlink(path.clone(), target.clone())));
            overlay.put(IndexEntry::symlink(path, target));
        }
        Change::Remove(path) => {
            // The removal first: it reads the base from the path on, and the check below it
            // then finds what it needs in the batch just read. A refusal drops the overlay.
            overlay.remove(base, path.as_bytes())?;
            check_nothing_below(overlay, base, path.as_bytes())?;
            made.oracle.record(Step::Remove(path.as_bytes().to_vec()));
        }
        // One hole in what the base shows, whatever the folder holds.
        Change::RemoveTree(path) => {
            overlay.remove_tree(path.as_bytes());
            made.oracle
                .record(Step::RemoveTree(path.as_bytes().to_vec()));
        }
        Change::Rename { from, to } => {
            rename(ctx, &state.out.locations, overlay, &from, &to)?;
            made.oracle.record(Step::Rename(
                from.as_bytes().to_vec(),
                to.as_bytes().to_vec(),
            ));
        }
    }
    Ok(())
}

/// A file, link or removed entry may not have entries below it (FS-96): `Path`, before anything
/// is written for the change.
fn check_nothing_below(
    overlay: &Overlay,
    base: Option<&VaultReader<'_>>,
    path: &[u8],
) -> Result<(), WriteError> {
    if overlay.has_below(base, path)? {
        return Err(FormatError::Path.into());
    }
    Ok(())
}

fn rename(
    ctx: &Ctx<'_>,
    stored: &BTreeMap<Vec<u8>, Option<LocationEntry>>,
    overlay: &mut Overlay,
    from: &IndexPath,
    to: &IndexPath,
) -> Result<(), WriteError> {
    let base = ctx.base;
    let (old, new) = (from.as_bytes(), to.as_bytes());
    let inside = new.len() > old.len() && new.starts_with(old) && new[old.len()] == b'/';
    let Some(head) = overlay.get(base, old)? else {
        return Err(FormatError::Path.into());
    };
    if inside || new == old || overlay.get(base, new)?.is_some() {
        return Err(FormatError::Path.into());
    }
    overlay.ensure_parents(base, new)?;
    // The entries that move are read one at a time and never held. A renamed file keeps its
    // manifest, which is not written again: if its pack has a candidate shard, the root would
    // reference a pack that sweeping may delete (FS-91), and a manifest is not stored again
    // here, so the commit is refused before any shard is written. Every new path must be a
    // valid path (the longer name may make it too long).
    let mut too_long = false;
    for entry in std::iter::once(Ok(head)).chain(overlay.below(base, old)) {
        let entry = entry?;
        too_long |= new.len() + (entry.path().as_bytes().len() - old.len()) > MAX_PATH_LEN;
        if let (Some(base), EntryKind::File(file)) = (base, entry.kind()) {
            let loc_key = LocKey::meta(MANIFEST_LOC_KIND, &file.manifest_ref.blob_id)?;
            if ctx
                .gate
                .blob_avoided(base, &loc_key, Absent::SafeIfStored(stored))?
            {
                return Err(WriteError::Candidate);
            }
        }
    }
    if too_long {
        return Err(FormatError::Path.into());
    }
    overlay.rename(old, new)
}

#[cfg(test)]
mod tests {
    use super::check_new_records;
    use crate::error::WriteError;
    use crate::table::test_support::record;
    use crate::table::{PackReader, PackTable};
    use crypthix_types::format_error::FormatError;

    #[test]
    fn records_to_add_must_follow_the_table_in_sequence_and_name_new_packs() {
        let ring = crate::tree::test_support::ring();
        let packs = PackReader::new(&ring, |_: &crypthix_types::id::ShardId| {
            Err(crate::error::ReadError::NotFound)
        });
        let base = PackTable::from_records(vec![record(1, 1), record(2, 2)]).expect("a table");
        assert_eq!(check_new_records(&base, &[], &packs), Ok(()));
        assert_eq!(
            check_new_records(&base, &[record(3, 3), record(4, 4)], &packs),
            Ok(())
        );
        // A sequence number that does not follow every old one.
        assert_eq!(
            check_new_records(&base, &[record(3, 2)], &packs),
            Err(WriteError::PackTable(FormatError::Merkle))
        );
        assert_eq!(
            check_new_records(&base, &[record(3, 1)], &packs),
            Err(WriteError::PackTable(FormatError::Merkle))
        );
        // Records out of order or repeated among themselves.
        assert_eq!(
            check_new_records(&base, &[record(4, 4), record(3, 3)], &packs),
            Err(WriteError::PackTable(FormatError::Merkle))
        );
        assert_eq!(
            check_new_records(&base, &[record(3, 3), record(3, 4)], &packs),
            Err(WriteError::PackTable(FormatError::Binding))
        );
        // A pack the table already lists.
        assert_eq!(
            check_new_records(&base, &[record(2, 3)], &packs),
            Err(WriteError::PackTable(FormatError::Binding))
        );
    }
}

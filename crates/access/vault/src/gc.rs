//! Garbage collection of an open vault (FS-91): the root source that walks every root and the
//! roots its snapshots name, the marking commit and the sweep.

use std::collections::BTreeSet;

use crypthix_core::read::{TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::root::OpenedRoot;
use crypthix_core::table::{CandidateEntry, EpochKeyring};
use crypthix_core::write::Change;
use crypthix_store::{
    Candidate, Fs, GcError, GcPolicy, MarkPlan, RootSource, SweepOutcome, VaultDir, WriterLock,
    plan_mark, sweep,
};
use crypthix_types::backend::{Backend, ReadMode};
use crypthix_types::id::{RootSeq, ShardId};

use crate::error::VaultError;
use crate::flow::{self, Extras};
use crate::read::signers_of;
use crate::session::{Opened, read_root};
use crate::snapshot::{record_of, set_of};

const CANDIDATE_READ_LIMIT: u64 = 1 << 24;

/// Answers the collector from the stored roots of one open vault. Every answer comes from a
/// root verified here (FS-79); anything that does not verify is an error, and an error stops
/// the collector before it deletes anything.
pub(crate) struct VaultRootSource<'a> {
    pub(crate) backend: &'a dyn Backend,
    pub(crate) opened: &'a Opened,
}

fn source_error(what: &str, error: &dyn std::fmt::Debug) -> GcError {
    GcError::Source(format!("{what}: {error:?}"))
}

impl VaultRootSource<'_> {
    fn root(&self, seq: RootSeq) -> Result<(OpenedRoot, EpochKeyring), GcError> {
        read_root(self.backend, &self.opened.ctx, seq, None)
            .map_err(|e| source_error("reading a root", &e))
    }
}

impl RootSource for VaultRootSource<'_> {
    fn issued_at(&self, seq: RootSeq) -> Result<u64, GcError> {
        Ok(self.root(seq)?.0.verified().issued_at())
    }

    fn referenced(&self, seq: RootSeq) -> Result<BTreeSet<ShardId>, GcError> {
        let (root, ring) = self.root(seq)?;
        let signers = signers_of(self.opened).map_err(|e| source_error("signers", &e))?;
        referenced_shards(self.backend, &ring, &root, &signers, WalkLimits::DEFAULT)
            .map_err(|e| source_error("walking a root", &e))
    }

    fn candidates(&self, seq: RootSeq) -> Result<Vec<Candidate>, GcError> {
        let (root, ring) = self.root(seq)?;
        let reader = VaultReader::open(
            self.backend,
            &ring,
            TreeRoots::from(&root),
            ReadMode::Cached,
            None,
        )
        .map_err(|e| source_error("opening the trees", &e))?;
        let entries = reader
            .candidate_entries(root.gc_candidates(), CANDIDATE_READ_LIMIT)
            .map_err(|e| source_error("candidate list", &e))?;
        Ok(entries
            .into_iter()
            .map(|e| Candidate {
                shard_id: e.shard_id,
                marked_at_seq: e.marked_at_seq,
                marked_at_time: e.marked_at_time,
            })
            .collect())
    }

    /// The roots that the live snapshots of root `seq` name, each from a record that verified
    /// against the entry listing it (FS-91): a record that does not verify stops the collector.
    fn pinned(&self, seq: RootSeq) -> Result<Vec<RootSeq>, GcError> {
        let (root, ring) = self.root(seq)?;
        let mut roots = Vec::new();
        for entry in
            set_of(self.backend, &ring, &root).map_err(|e| source_error("snapshot set", &e))?
        {
            let record = record_of(self.backend, &self.opened.ctx, &entry)
                .map_err(|e| source_error("snapshot record", &e))?;
            let named = RootSeq::try_new(record.root_seq)
                .map_err(|e| source_error("snapshot record", &e))?;
            if named > seq {
                return Err(GcError::Source(
                    "a snapshot names a root from the future".into(),
                ));
            }
            // The root file at that number must be the one the signed record commits to: the
            // walks read a root by number alone, so another validly signed root at that number
            // (a second history) would keep the wrong shards.
            read_root(
                self.backend,
                &self.opened.ctx,
                named,
                Some(&record.root_hash),
            )
            .map_err(|e| source_error("the root a snapshot names", &e))?;
            roots.push(named);
        }
        Ok(roots)
    }
}

fn gc_error(error: &GcError) -> VaultError {
    VaultError::failed("garbage collection", error)
}

fn entries_of(list: &[Candidate]) -> Vec<CandidateEntry> {
    list.iter()
        .map(|c| CandidateEntry {
            shard_id: c.shard_id,
            marked_at_seq: c.marked_at_seq,
            marked_at_time: c.marked_at_time,
        })
        .collect()
}

/// Marks the shards no kept root or snapshot references, in a commit of the candidate list.
///
/// # Errors
///
/// [`VaultError`]; nothing is marked when a root cannot be walked.
pub fn mark(
    opened: &mut Opened,
    lock: &WriterLock,
    dir: &VaultDir,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    policy: GcPolicy,
) -> Result<MarkPlan, VaultError> {
    let source = VaultRootSource { backend, opened };
    let plan = plan_mark(
        backend,
        &source,
        dir,
        lock,
        policy,
        now,
        opened.root.root_seq(),
    )
    .map_err(|e| gc_error(&e))?;
    commit_candidates(opened, lock, backend, fs, now, &entries_of(&plan.list))?;
    Ok(plan)
}

/// Deletes the due candidates that a complete walk of every root and snapshot that could need
/// them does not find referenced, then commits the list of what is left.
///
/// # Errors
///
/// [`VaultError`]; nothing is deleted when a walk fails.
pub fn sweep_due(
    opened: &mut Opened,
    lock: &WriterLock,
    dir: &VaultDir,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    policy: GcPolicy,
) -> Result<SweepOutcome, VaultError> {
    let source = VaultRootSource { backend, opened };
    let outcome = sweep(
        backend,
        &source,
        dir,
        lock,
        policy,
        now,
        opened.root.root_seq(),
    )
    .map_err(|e| gc_error(&e))?;
    if !outcome.deleted.is_empty() || !outcome.referenced.is_empty() || outcome.missing > 0 {
        commit_candidates(
            opened,
            lock,
            backend,
            fs,
            now,
            &entries_of(&outcome.remaining),
        )?;
    }
    Ok(outcome)
}

fn commit_candidates(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    list: &[CandidateEntry],
) -> Result<(), VaultError> {
    let landed = flow::commit_extras(
        opened,
        lock,
        backend,
        fs,
        Vec::<Change<'static>>::new(),
        now,
        Vec::new(),
        Extras::Candidates(list),
    )?;
    flow::advance(opened, landed);
    Ok(())
}

impl crate::held::HeldVault {
    /// Marks the shards no kept root or snapshot references, in a commit of the candidate list.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; nothing is marked when a root cannot be walked.
    pub fn gc_mark(&mut self, now: u64, policy: GcPolicy) -> Result<MarkPlan, VaultError> {
        self.check_current()?;
        let result = mark(
            &mut self.opened,
            &self.lock,
            &self.dir,
            &self.backend,
            &self.fs,
            now,
            policy,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// Deletes the due candidates that a complete walk of every root and snapshot that could
    /// need them does not find referenced.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; nothing is deleted when a walk fails.
    pub fn gc_sweep(&mut self, now: u64, policy: GcPolicy) -> Result<SweepOutcome, VaultError> {
        self.check_current()?;
        let result = sweep_due(
            &mut self.opened,
            &self.lock,
            &self.dir,
            &self.backend,
            &self.fs,
            now,
            policy,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }
}

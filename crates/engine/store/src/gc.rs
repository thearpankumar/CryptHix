//! Two-phase garbage collection of shards (FS-91, FS-92): the plan of a marking commit and the
//! sweep that deletes, both under the writer lock.
//!
//! This crate cannot read a vault (the layers keep engine crates apart), so what a root
//! references comes in through [`RootSource`]: the caller implements it with the complete
//! verified walk of `crypthix-core`. The rules that make a deletion safe are here and nowhere
//! else: nothing is deleted unless a walk of every root that could need the shard finished
//! without an error, immediately before, with the lock held throughout.

use std::collections::BTreeSet;
use std::fmt;
use std::ops::ControlFlow;

use crypthix_types::backend::{Backend, BackendError, DeleteOutcome, ListEntry};
use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::vault_dir::{VaultDir, WriterLock};

/// One marked shard: `[shard_id, marked_at_seq, marked_at_time]` of the candidate tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Candidate {
    /// The shard.
    pub shard_id: ShardId,
    /// `root_seq` of the commit that marked it.
    pub marked_at_seq: u64,
    /// When it was marked, Unix seconds.
    pub marked_at_time: u64,
}

/// What the collector asks of a vault. Every answer comes from a verified root; an error means
/// the root could not be read or walked, and the collector then deletes nothing.
pub trait RootSource {
    /// `issued_at` of the stored root `seq`.
    ///
    /// # Errors
    ///
    /// [`GcError::Source`] if the root does not verify.
    fn issued_at(&self, seq: RootSeq) -> Result<u64, GcError>;

    /// The shards of every pack that root `seq` references, from a complete verified walk
    /// (every node of every tree, every manifest, every chunk reference compared with its
    /// pack's header).
    ///
    /// # Errors
    ///
    /// [`GcError::Source`] for anything the walk cannot read or finds wrong.
    fn referenced(&self, seq: RootSeq) -> Result<BTreeSet<ShardId>, GcError>;

    /// The candidate list root `seq` names.
    ///
    /// # Errors
    ///
    /// [`GcError::Source`] if the list does not read.
    fn candidates(&self, seq: RootSeq) -> Result<Vec<Candidate>, GcError>;

    /// The roots that the snapshots listed in root `seq` name, from its verified snapshot tree
    /// and the verified snapshot records (E11): each is kept whole while its snapshot is live,
    /// so the collector walks it like a retained root. There is no default, since a source
    /// that forgot snapshots would let the sweep delete what a snapshot needs.
    ///
    /// # Errors
    ///
    /// [`GcError::Source`] if the tree or a record does not verify.
    fn pinned(&self, seq: RootSeq) -> Result<Vec<RootSeq>, GcError>;
}

/// Why garbage collection stopped. Nothing here carries a path or a name.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum GcError {
    /// The source could not answer; the text names the failed check, never a path.
    Source(String),
    /// The backend failed.
    Backend(BackendError),
    /// The roots of the store are not what the caller planned on: a newer root appeared, or a
    /// root name is not canonical.
    Stale,
    /// The writer lock is not the lock of the vault being collected.
    WrongLock,
}

impl fmt::Display for GcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GcError::Source(what) => write!(f, "a root could not be walked: {what}"),
            GcError::Backend(error) => write!(f, "backend: {error}"),
            GcError::Stale => f.write_str("the roots of the store changed"),
            GcError::WrongLock => f.write_str("the writer lock is not this vault's"),
        }
    }
}

impl std::error::Error for GcError {}

impl From<BackendError> for GcError {
    fn from(error: BackendError) -> Self {
        GcError::Backend(error)
    }
}

/// How long roots are kept (FS-91): at least `min_age` seconds and at least the last
/// `min_count`, and at most `max_age` seconds, the newest always.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Retention {
    /// Seconds a root is kept at least (7 days).
    pub min_age: u64,
    /// Roots kept at least, newest first (16).
    pub min_count: usize,
    /// Seconds after which a root is no longer kept (`max_root_age`, 30 days).
    pub max_age: u64,
}

impl Retention {
    /// 7 days, 16 roots and 30 days.
    pub const DEFAULT: Self = Self {
        min_age: 7 * 86_400,
        min_count: 16,
        max_age: 30 * 86_400,
    };
}

/// The settings of a collection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GcPolicy {
    /// Seconds between a mark and the earliest deletion (`gc_grace`, 24 hours).
    pub grace: u64,
    /// Which roots are retained.
    pub retention: Retention,
    /// The most entries a marking commit writes (`WriterLimits::candidate_entries`).
    pub max_candidates: usize,
}

impl GcPolicy {
    /// 24 hours of grace, the default retention and 262,144 candidates.
    pub const DEFAULT: Self = Self {
        grace: 86_400,
        retention: Retention::DEFAULT,
        max_candidates: 262_144,
    };
}

/// The roots to keep: `(root_seq, issued_at)` pairs in any order, `now` in Unix seconds, the
/// result in sequence order. A root is kept if it is the newest, or if it is not older than
/// `max_age` and is either not older than `min_age` or among the newest `min_count` (FS-91).
/// A root dated in the future counts as new: `issued_at` is the writer's clock and decides
/// nothing but how long a root is kept (FS-80).
#[must_use]
pub fn retained_roots(roots: &[(RootSeq, u64)], now: u64, retention: Retention) -> Vec<RootSeq> {
    let mut newest_first: Vec<(RootSeq, u64)> = roots.to_vec();
    newest_first.sort_by_key(|(seq, _)| std::cmp::Reverse(*seq));
    let mut kept: Vec<RootSeq> = newest_first
        .iter()
        .enumerate()
        .filter(|(rank, (_, issued))| {
            let age = now.saturating_sub(*issued);
            *rank == 0
                || (age <= retention.max_age
                    && (age <= retention.min_age || *rank < retention.min_count))
        })
        .map(|(_, (seq, _))| *seq)
        .collect();
    kept.sort();
    kept
}

/// Every root of the store, in sequence order. A root name that is not canonical, or a failed
/// listing, stops the collector: it cannot know which roots exist.
fn list_roots(backend: &dyn Backend) -> Result<Vec<RootSeq>, GcError> {
    let mut roots = Vec::new();
    let mut odd = false;
    backend.list(StorePrefix::Roots, &mut |entry| {
        match entry {
            ListEntry::File {
                key: StoreKey::Root(seq),
                ..
            } => roots.push(seq),
            _ => odd = true,
        }
        ControlFlow::Continue(())
    })?;
    if odd {
        return Err(GcError::Stale);
    }
    roots.sort();
    Ok(roots)
}

/// Every stored shard. Names that are not canonical are not shards and are left alone.
fn list_shards(backend: &dyn Backend) -> Result<BTreeSet<ShardId>, GcError> {
    let mut shards = BTreeSet::new();
    backend.list(StorePrefix::Shards, &mut |entry| {
        if let ListEntry::File {
            key: StoreKey::Shard(id),
            ..
        } = entry
        {
            shards.insert(id);
        }
        ControlFlow::Continue(())
    })?;
    Ok(shards)
}

/// The roots to walk: the retained ones, with the issue time of every root asked of the source.
fn retained(
    source: &dyn RootSource,
    roots: &[RootSeq],
    now: u64,
    retention: Retention,
) -> Result<Vec<RootSeq>, GcError> {
    let mut dated = Vec::with_capacity(roots.len());
    for seq in roots {
        dated.push((*seq, source.issued_at(*seq)?));
    }
    Ok(retained_roots(&dated, now, retention))
}

/// The roots kept by age, and apart from them the roots the snapshots of `current` pin, each
/// list oldest first. They are kept apart because the two are walked differently: a pinned root
/// is walked on its own, while the range of roots from the oldest retained one is walked whole
/// (a root committed since a mark may reuse what a candidate holds), so a snapshot kept for
/// months adds one walk and not one for every root since.
fn kept_roots(
    source: &dyn RootSource,
    roots: &[RootSeq],
    now: u64,
    retention: Retention,
    current: RootSeq,
) -> Result<(Vec<RootSeq>, Vec<RootSeq>), GcError> {
    let retained = retained(source, roots, now, retention)?;
    let mut pinned: BTreeSet<RootSeq> = BTreeSet::new();
    for named in source.pinned(current)? {
        // A snapshot that names a root the store does not hold cannot be kept whole.
        if !roots.contains(&named) {
            return Err(GcError::Source(
                "a snapshot names a root the store does not hold".into(),
            ));
        }
        pinned.insert(named);
    }
    Ok((retained, pinned.into_iter().collect()))
}

fn newest_is(backend: &dyn Backend, current: RootSeq) -> Result<Vec<RootSeq>, GcError> {
    let roots = list_roots(backend)?;
    if roots.last() != Some(&current) {
        return Err(GcError::Stale);
    }
    Ok(roots)
}

/// What a marking commit should write.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MarkPlan {
    /// The whole candidate list of the new root, sorted by shard ID.
    pub list: Vec<Candidate>,
    /// Shards marked now.
    pub newly_marked: usize,
    /// Listed shards that a retained root references and that were taken off the list.
    pub unmarked: usize,
    /// Shards that would be marked but did not fit the list; a later mark takes them.
    pub deferred: usize,
}

/// Plans the marking commit on top of root `current`: every stored shard that no retained root
/// references is a candidate, and a listed shard that one does is taken off the list. Shards
/// already listed come first, so a full list never loses one to a newcomer, and the list never
/// passes `policy.max_candidates`.
///
/// # Errors
///
/// [`GcError`]; when a retained root cannot be walked nothing is marked.
pub fn plan_mark(
    backend: &dyn Backend,
    source: &dyn RootSource,
    vault: &VaultDir,
    lock: &WriterLock,
    policy: GcPolicy,
    now: u64,
    current: RootSeq,
) -> Result<MarkPlan, GcError> {
    plan(
        backend,
        source,
        (vault, lock),
        policy,
        now,
        current,
        ExistingList::Read,
    )
}

/// Plans the marking commit for a vault whose root lists more candidates than a reader accepts
/// (`Limit`, so [`plan_mark`] cannot read the list and every commit that carries it fails): the
/// list is dropped, and every unreferenced shard is marked again from `now`, within the limit.
/// A commit that drops a list never reads it, so this is the recovery (FS-91). The shards of
/// the dropped list stay stored, so dropping only keeps data longer; a later mark lists them
/// again and their grace starts over.
///
/// # Errors
///
/// [`GcError`]; when a retained root cannot be walked nothing is marked.
pub fn plan_mark_dropping_list(
    backend: &dyn Backend,
    source: &dyn RootSource,
    vault: &VaultDir,
    lock: &WriterLock,
    policy: GcPolicy,
    now: u64,
    current: RootSeq,
) -> Result<MarkPlan, GcError> {
    plan(
        backend,
        source,
        (vault, lock),
        policy,
        now,
        current,
        ExistingList::Drop,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExistingList {
    Read,
    Drop,
}

fn plan(
    backend: &dyn Backend,
    source: &dyn RootSource,
    (vault, lock): (&VaultDir, &WriterLock),
    policy: GcPolicy,
    now: u64,
    current: RootSeq,
    existing_list: ExistingList,
) -> Result<MarkPlan, GcError> {
    if !lock.guards(vault) {
        return Err(GcError::WrongLock);
    }
    let roots = newest_is(backend, current)?;
    let mut referenced = BTreeSet::new();
    let (retained, pinned) = kept_roots(source, &roots, now, policy.retention, current)?;
    for seq in retained.into_iter().chain(pinned).collect::<BTreeSet<_>>() {
        referenced.extend(source.referenced(seq)?);
    }
    let existing = match existing_list {
        ExistingList::Read => source.candidates(current)?,
        ExistingList::Drop => Vec::new(),
    };
    let stored = list_shards(backend)?;
    let unmarked = existing
        .iter()
        .filter(|c| referenced.contains(&c.shard_id))
        .count();
    let mut kept: Vec<Candidate> = existing
        .iter()
        .filter(|c| !referenced.contains(&c.shard_id) && stored.contains(&c.shard_id))
        .copied()
        .collect();
    // When the old list is already over the limit the oldest marks stay, since they are the
    // ones closest to their grace; the others wait for a later mark.
    kept.sort_by_key(|c| (c.marked_at_seq, c.shard_id));
    let mut deferred = kept.len().saturating_sub(policy.max_candidates);
    kept.truncate(policy.max_candidates);
    let listed: BTreeSet<ShardId> = existing.iter().map(|c| c.shard_id).collect();
    let marking_seq = current.get().checked_add(1).ok_or(GcError::Stale)?;
    let room = policy.max_candidates - kept.len();
    let mut newly = 0;
    for shard in stored
        .difference(&referenced)
        .filter(|s| !listed.contains(s))
    {
        if newly == room {
            deferred += 1;
            continue;
        }
        kept.push(Candidate {
            shard_id: *shard,
            marked_at_seq: marking_seq,
            marked_at_time: now,
        });
        newly += 1;
    }
    kept.sort_by_key(|c| c.shard_id);
    Ok(MarkPlan {
        list: kept,
        newly_marked: newly,
        unmarked,
        deferred,
    })
}

/// What a sweep did.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SweepOutcome {
    /// Shards deleted.
    pub deleted: Vec<ShardId>,
    /// Due candidates that a walk found referenced: not deleted, and off the list.
    pub referenced: Vec<ShardId>,
    /// Candidates whose grace has not passed.
    pub not_due: usize,
    /// Candidates the backend refused to delete because of a retention lock.
    pub locked: usize,
    /// Candidates already gone.
    pub missing: usize,
    /// The list the next marking commit writes: what is neither deleted, referenced nor gone.
    pub remaining: Vec<Candidate>,
}

/// Deletes the due candidates of root `current` that no root that could need them references.
///
/// A candidate is due once `policy.grace` seconds have passed since it was marked. Before the
/// first deletion, with the lock held from here to the last one, every root that could need a
/// due shard is walked in full: every root from the oldest retained root, or the earliest mark
/// of a due candidate if that is older, to `current`, and each root a live snapshot names, on its
/// own. If any walk fails, nothing is deleted. A due
/// candidate that a walk finds referenced is not deleted and leaves the list. A refusal because
/// of a retention lock is not an error (FS-91).
///
/// The clock: `now` is the caller's own clock and is never raised to a root's signed
/// `issued_at`, which would let a signer with a date in the future make grace pass. A clock
/// that went back is safe (a root dated after `now` counts as new, and grace has not passed). A
/// clock that jumps forward retires roots early and makes grace pass early (T-77); the format
/// has no other proof of time (AS-8), so that is an accepted limit, and the walk of every root
/// since the oldest retained one is what keeps a deletion safe whatever the clock says.
///
/// # Errors
///
/// [`GcError`]; [`GcError::Stale`] if `current` is not the newest root, before or after the
/// walks.
pub fn sweep(
    backend: &dyn Backend,
    source: &dyn RootSource,
    vault: &VaultDir,
    lock: &WriterLock,
    policy: GcPolicy,
    now: u64,
    current: RootSeq,
) -> Result<SweepOutcome, GcError> {
    if !lock.guards(vault) {
        return Err(GcError::WrongLock);
    }
    let roots = newest_is(backend, current)?;
    let all = source.candidates(current)?;
    let (due, waiting): (Vec<Candidate>, Vec<Candidate>) = all.iter().partition(|c| {
        c.marked_at_time
            .checked_add(policy.grace)
            .is_some_and(|due_at| now >= due_at)
    });
    let mut out = SweepOutcome {
        not_due: waiting.len(),
        remaining: all.clone(),
        ..SweepOutcome::default()
    };
    let Some(oldest_mark) = due.iter().map(|c| c.marked_at_seq).min() else {
        return Ok(out);
    };
    // Every root from the oldest one that is retained or marked since: the signed
    // `marked_at_seq` and `issued_at` only ever add roots to this walk, so a signer who lies in
    // either cannot take a root out of it.
    let (retained_now, pinned_now) = kept_roots(source, &roots, now, policy.retention, current)?;
    let from = retained_now
        .first()
        .map_or(oldest_mark, |oldest| oldest.get().min(oldest_mark));
    let mut to_walk: BTreeSet<RootSeq> = retained_now.into_iter().collect();
    to_walk.extend(pinned_now);
    to_walk.extend(roots.iter().filter(|seq| seq.get() >= from));
    to_walk.insert(current);
    let mut referenced = BTreeSet::new();
    for seq in to_walk {
        referenced.extend(source.referenced(seq)?);
    }
    // No root may have appeared while the walks ran: the deletions are for the roots walked.
    newest_is(backend, current)?;
    let mut gone: BTreeSet<ShardId> = BTreeSet::new();
    for candidate in &due {
        let shard = candidate.shard_id;
        if referenced.contains(&shard) {
            out.referenced.push(shard);
            gone.insert(shard);
            continue;
        }
        match backend.delete(&StoreKey::Shard(shard))? {
            DeleteOutcome::Deleted => out.deleted.push(shard),
            DeleteOutcome::NotFound => out.missing += 1,
            DeleteOutcome::Locked => {
                out.locked += 1;
                continue;
            }
            _ => continue,
        }
        gone.insert(shard);
    }
    out.remaining.retain(|c| !gone.contains(&c.shard_id));
    Ok(out)
}

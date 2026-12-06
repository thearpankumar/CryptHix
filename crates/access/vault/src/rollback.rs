//! Ransomware rollback (U3, M-47): the last clean snapshot, the files the offender changed since,
//! and one commit that puts them back, keeps what other identities changed and reports every
//! file where the two collide. The commit carries the Restore entry of the log (FS-87, FS-88).
//!
//! Runs in the key holder, which holds the vault; the presence that makes it a protected change
//! is shown by the caller through the gate of A14 and passed in as [`Presence`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use crypthix_core::index::{EntryKind, IndexEntry};
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::table::PackCache;
use crypthix_core::write::WriterLimits;
use crypthix_guard::path_hash;
use crypthix_log::{
    DenySummary, Draft, KIND_GUARD_ALERT, KIND_RESTORE, MAX_FLAGGED, Presence, RestoreRecord,
    RestoreScope,
};
use crypthix_policy::rules::{NormalPath, Policy};
pub use crypthix_snapshot::{Attribution, Scope};
use crypthix_snapshot::{Decision, Episode, Point, is_anomaly_of, last_clean, needs_review};
use crypthix_store::{Fs, WriterLock};
use crypthix_types::backend::{Backend, ReadMode};
use crypthix_types::registry::SnapshotOrigin;

use crate::error::VaultError;
use crate::log::{walk_chain, walk_chain_until};
use crate::session::Opened;
use crate::snapshot::{
    Op, SnapshotInfo, commit_ops, draft_of, info_of, list, pick, read_set, same_file,
    snapshot_root, verified, write_record,
};

/// The bytes of verified packs one rollback keeps.
const CACHE_BYTES: usize = 64 << 20;

/// The most entries a rollback reads from the clean snapshot's tree and from the current one
/// (2^20 each): both listings are held in memory in the key holder, so a vault with more is
/// refused with this number named, and a folder is restored with `restore <path>` instead.
pub const MAX_ENTRIES: u64 = 1 << 20;

/// What a rollback is asked to do.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RollbackRequest {
    /// The offending identity: the hash of a program or of an agent tree, as the log names it.
    pub offender: [u8; 32],
    /// How far the rollback reaches.
    pub scope: Scope,
    /// Who touched which path since the clean point.
    pub attribution: Attribution,
    /// How the user showed presence; never none for a rollback.
    pub presence: Presence,
    /// The snapshot the user was shown (a dry run) or that the presence was asked for. When it is
    /// set and the log now points at another snapshot (a new anomaly came meanwhile), the
    /// rollback is refused and writes nothing, so presence is never spent on a different plan.
    pub expect_snapshot: Option<u64>,
}

/// What a rollback does to one path.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Action {
    /// The snapshot's file or link is put back.
    Put,
    /// What the offender made is removed.
    Remove,
}

/// One path a rollback changes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PlannedPath {
    /// The path.
    pub path: Vec<u8>,
    /// What is done to it.
    pub action: Action,
    /// Whether the restored file needs review (M-47).
    pub flagged: bool,
}

/// What a rollback would do, from a dry run or as done.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RollbackPlan {
    /// The clean snapshot restored from.
    pub snapshot: SnapshotInfo,
    /// When the guard first logged the offender, Unix seconds.
    pub first_anomaly: u64,
    /// The paths that change, decoys left out.
    pub paths: Vec<PlannedPath>,
    /// Paths both the offender and another identity changed: left as they are.
    pub collisions: Vec<Vec<u8>>,
    /// Decoy files that change; their paths are never listed.
    pub canaries: u64,
    /// Files another identity changed that the rollback keeps.
    pub kept_clean: u64,
    /// Files nobody is known to have changed that the rollback keeps (scope of the affected
    /// files) or puts back (scope of the whole vault).
    pub unattributed: u64,
}

/// What a rollback did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RolledBack {
    /// The plan that was carried out.
    pub plan: RollbackPlan,
    /// The new root, or none when nothing needed to change.
    pub root_seq: Option<u64>,
    /// The pinned snapshot of the tree that a whole-vault rollback replaced.
    pub pinned: Option<u64>,
}

/// What the log tells a rollback: when the offender's incident began, and the decoys.
struct Facts {
    first_anomaly: Option<u64>,
    canaries: BTreeSet<[u8; 32]>,
}

/// Walks the log newest first and stops as soon as the offender's incident is over and the
/// canary set in force is found, so the cost follows the incident and not the length of the log.
fn read_facts(
    backend: &dyn Backend,
    opened: &Opened,
    offender: &[u8; 32],
) -> Result<Facts, VaultError> {
    let mut episode = Episode::default();
    let mut canaries: Option<BTreeSet<[u8; 32]>> = None;
    walk_chain_until(backend, opened, &mut |entry| {
        if entry.kind == KIND_GUARD_ALERT {
            if let Ok(summary) = DenySummary::decode(&entry.details) {
                if is_anomaly_of(offender, &summary.program, &summary.tree, summary.operation) {
                    episode.add(summary.since, summary.until);
                }
            } else if canaries.is_none()
                && let Ok(set) = crypthix_log::CanarySet::decode(&entry.details)
            {
                // Newest first: the first set met is the one in force.
                canaries = Some(set.hashes.into_iter().collect());
            }
        }
        if episode.is_over() && canaries.is_some() {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    })?;
    Ok(Facts {
        first_anomaly: episode.start(),
        canaries: canaries.unwrap_or_default(),
    })
}

/// The clean snapshot, opened.
struct Chosen {
    info: SnapshotInfo,
    root: crypthix_core::root::OpenedRoot,
    ring: crypthix_core::table::EpochKeyring,
    first_anomaly: u64,
    canaries: BTreeSet<[u8; 32]>,
}

fn choose(
    backend: &dyn Backend,
    opened: &Opened,
    offender: &[u8; 32],
) -> Result<Chosen, VaultError> {
    let facts = read_facts(backend, opened, offender)?;
    let first_anomaly = facts.first_anomaly.ok_or_else(|| {
        VaultError::NotFound(
            "NotFound: the log holds no anomaly of that program or tree".to_owned(),
        )
    })?;
    // A snapshot made by hand is one any caller of the API can make a minute at a time, so it is
    // never taken for a clean point (T-181): the timer's snapshots and the pins are.
    let points: Vec<Point> = list(backend, opened)?
        .iter()
        .filter(|s| s.origin != SnapshotOrigin::Hand)
        .map(|s| Point {
            seq: s.seq,
            created_at: s.created_at,
        })
        .collect();
    let clean = last_clean(&points, first_anomaly).ok_or_else(|| {
        VaultError::NotFound(
            "NotFound: no snapshot of the timer or a pin was taken before the first anomaly (list \
             them with `snapshot list`)"
                .to_owned(),
        )
    })?;
    let entries = read_set(backend, opened)?;
    let wanted = pick(&entries, crate::snapshot::At::Seq(clean.seq))?;
    let record = verified(backend, opened, &wanted)?;
    let (root, ring) = snapshot_root(backend, opened, &record)?;
    Ok(Chosen {
        info: info_of(&record),
        root,
        ring,
        first_anomaly,
        canaries: facts.canaries,
    })
}

fn is_file_like(kind: &EntryKind) -> bool {
    matches!(kind, EntryKind::File(_) | EntryKind::Symlink(_))
}

/// The plan and the operations that carry it out.
struct Worked {
    plan: RollbackPlan,
    ops: Vec<Op>,
    flagged: Vec<[u8; 32]>,
}

/// One path that differs between the snapshot's tree and the current one: the path, what the
/// snapshot has there and what the vault has now.
type Difference<'a> = (&'a [u8], Option<&'a EntryKind>, Option<&'a EntryKind>);

/// The paths where two listings in path order differ, found in one pass over both (a path that
/// only one of them has is a difference too).
fn differences<'a>(then: &'a [IndexEntry], is: &'a [IndexEntry]) -> Vec<Difference<'a>> {
    let mut out: Vec<Difference<'a>> = Vec::new();
    let (mut i, mut j) = (0, 0);
    loop {
        match (then.get(i), is.get(j)) {
            (None, None) => break,
            (Some(before), None) => {
                out.push((before.path().as_bytes(), Some(before.kind()), None));
                i += 1;
            }
            (None, Some(now)) => {
                out.push((now.path().as_bytes(), None, Some(now.kind())));
                j += 1;
            }
            (Some(before), Some(now)) => {
                let (left, right) = (before.path().as_bytes(), now.path().as_bytes());
                match left.cmp(right) {
                    Ordering::Less => {
                        out.push((left, Some(before.kind()), None));
                        i += 1;
                    }
                    Ordering::Greater => {
                        out.push((right, None, Some(now.kind())));
                        j += 1;
                    }
                    Ordering::Equal => {
                        if before.kind() != now.kind() {
                            out.push((left, Some(before.kind()), Some(now.kind())));
                        }
                        i += 1;
                        j += 1;
                    }
                }
            }
        }
    }
    out
}

/// Refuses a tree with more entries than a rollback reads (see [`MAX_ENTRIES`]).
fn check_size(what: &str, entries: u64) -> Result<(), VaultError> {
    if entries > MAX_ENTRIES {
        return Err(VaultError::Refused(format!(
            "{what} holds {entries} entries and a rollback reads at most {MAX_ENTRIES} of each \
             tree; restore a folder with `restore <path> --at <snapshot>` instead"
        )));
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one pass that decides every changed path"
)]
fn work(
    backend: &dyn Backend,
    opened: &Opened,
    old: &VaultReader<'_>,
    chosen: &Chosen,
    request: &RollbackRequest,
) -> Result<Worked, VaultError> {
    check_size("the clean snapshot", chosen.root.index().leaf_count)?;
    check_size("the vault", opened.root.index().leaf_count)?;
    let cache = PackCache::new(CACHE_BYTES);
    let current = VaultReader::open(
        backend,
        &opened.ctx.ring,
        TreeRoots::from(&opened.root),
        ReadMode::Cached,
        Some(&cache),
    )
    .map_err(|e| VaultError::damage("opening the trees", &e))?;
    let read = |e: crypthix_core::error::ReadError| VaultError::damage("index", &e);
    let then: Vec<IndexEntry> = old.below(b"").map_err(read)?;
    let is: Vec<IndexEntry> = current.below(b"").map_err(read)?;
    let signers = crate::read::signers_of(opened)?;
    let steering = Policy::default();
    let mut plan = RollbackPlan {
        snapshot: chosen.info,
        first_anomaly: chosen.first_anomaly,
        paths: Vec::new(),
        collisions: Vec::new(),
        canaries: 0,
        kept_clean: 0,
        unattributed: 0,
    };
    let mut removals: Vec<Vec<u8>> = Vec::new();
    let mut puts: Vec<Op> = Vec::new();
    let mut flagged: Vec<[u8; 32]> = Vec::new();
    for (path, before, now) in differences(&then, &is) {
        // Only files and links are judged: a folder follows the files below it, and a folder
        // made or removed with nothing in it is not work to undo.
        let judged = before.is_some_and(is_file_like) || now.is_some_and(is_file_like);
        if !judged {
            continue;
        }
        let hash = path_hash(path);
        let decoy = chosen.canaries.contains(&hash);
        let decision = request.attribution.decide(request.scope, &hash);
        match decision {
            Decision::KeepClean => {
                plan.kept_clean += 1;
                continue;
            }
            Decision::KeepUnattributed => {
                plan.unattributed += 1;
                continue;
            }
            Decision::RestoreUnattributed => plan.unattributed += 1,
            Decision::Collision => {
                if decoy {
                    plan.canaries += 1;
                } else {
                    plan.collisions.push(path.to_vec());
                }
                continue;
            }
            Decision::Restore => {}
        }
        // A file the offender replaced with a folder holding other things is left, reported:
        // taking the folder away would take what is in it.
        if matches!(now, Some(EntryKind::Directory)) {
            if decoy {
                plan.canaries += 1;
            } else {
                plan.collisions.push(path.to_vec());
            }
            continue;
        }
        let (action, flag) = match (before, now) {
            (None, _) => {
                removals.push(path.to_vec());
                (Action::Remove, false)
            }
            (Some(EntryKind::File(file)), now) => {
                if let Some(EntryKind::File(is_file)) = now
                    && same_file(old, &current, &signers, file, is_file)?
                {
                    continue;
                }
                if now.is_some()
                    && !matches!(now, Some(EntryKind::File(f)) if f.class == file.class)
                {
                    removals.push(path.to_vec());
                }
                let attrs = old
                    .open_file(file, &signers)
                    .map_err(|e| VaultError::damage("opening the file", &e))?
                    .manifest()
                    .fs_attrs;
                let steers =
                    NormalPath::parse(path).is_ok_and(|normal| steering.is_steering(&normal));
                let flag = needs_review(attrs.map(|a| u32::from(a.mode())), steers);
                puts.push(Op::File(path.to_vec(), *file, attrs));
                (Action::Put, flag)
            }
            (Some(EntryKind::Symlink(target)), now) => {
                if now.is_some() {
                    removals.push(path.to_vec());
                }
                let steers =
                    NormalPath::parse(path).is_ok_and(|normal| steering.is_steering(&normal));
                puts.push(Op::Link(path.to_vec(), target.as_bytes().to_vec()));
                (Action::Put, needs_review(None, steers))
            }
            (Some(EntryKind::Directory), _) => {
                // The offender put a file or a link where the snapshot has a folder: the file
                // goes, and what the snapshot has below the folder comes back as the files
                // below it are judged (a folder with nothing in it is not restored).
                removals.push(path.to_vec());
                (Action::Remove, false)
            }
            (Some(_), _) => continue,
        };
        if decoy {
            plan.canaries += 1;
        } else {
            if flag {
                flagged.push(hash);
            }
            plan.paths.push(PlannedPath {
                path: path.to_vec(),
                action,
                flagged: flag,
            });
        }
    }
    // Removals first, deepest path first; then what is put back, shallowest first.
    removals.sort();
    removals.dedup();
    let mut ops: Vec<Op> = removals.into_iter().rev().map(Op::Remove).collect();
    puts.sort_by(|a, b| op_path(a).cmp(op_path(b)));
    ops.extend(puts);
    flagged.sort_unstable();
    flagged.dedup();
    plan.paths.sort_by(|a, b| a.path.cmp(&b.path));
    plan.collisions.sort();
    Ok(Worked { plan, ops, flagged })
}

fn op_path(op: &Op) -> &[u8] {
    match op {
        Op::Remove(p) | Op::Directory(p) | Op::Link(p, _) | Op::File(p, _, _) => p,
    }
}

fn open_old<'a>(
    backend: &'a dyn Backend,
    chosen: &'a Chosen,
    cache: &'a PackCache,
) -> Result<VaultReader<'a>, VaultError> {
    VaultReader::open(
        backend,
        &chosen.ring,
        TreeRoots::from(&chosen.root),
        ReadMode::Cached,
        Some(cache),
    )
    .map_err(|e| VaultError::damage("opening the snapshot's trees", &e))
}

/// Where a rollback of an offender would restore from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CleanPoint {
    /// The clean snapshot.
    pub snapshot: SnapshotInfo,
    /// When the guard first logged the offender's incident, Unix seconds.
    pub first_anomaly: u64,
}

/// The clean point of `offender`, as [`plan`] and [`rollback`] choose it, without reading the
/// trees: the key holder asks the guard's ledger for what changed since its time.
///
/// # Errors
///
/// As [`plan`].
pub fn clean_point(
    backend: &dyn Backend,
    opened: &Opened,
    offender: &[u8; 32],
) -> Result<CleanPoint, VaultError> {
    crate::snapshot::need_snapshots(&opened.ctx)?;
    let chosen = choose(backend, opened, offender)?;
    Ok(CleanPoint {
        snapshot: chosen.info,
        first_anomaly: chosen.first_anomaly,
    })
}

/// What a rollback of `request` would change, with nothing written.
///
/// # Errors
///
/// [`VaultError`]: no anomaly of the offender in the log or no snapshot before it
/// (`NotFound`), a record or root that does not verify (`Damage`).
pub fn plan(
    backend: &dyn Backend,
    opened: &Opened,
    request: &RollbackRequest,
) -> Result<RollbackPlan, VaultError> {
    crate::snapshot::need_snapshots(&opened.ctx)?;
    let chosen = choose(backend, opened, &request.offender)?;
    let cache = PackCache::new(CACHE_BYTES);
    let old = open_old(backend, &chosen, &cache)?;
    Ok(work(backend, opened, &old, &chosen, request)?.plan)
}

/// Rolls back in one commit on top of the newest root, with the Restore entry of the log in the
/// same commit (and, for the whole vault, the pinned snapshot of the tree it replaces). Nothing
/// is committed when nothing needs to change. A snapshot is never deleted and the lock of E17 is
/// never touched.
///
/// # Errors
///
/// As [`plan`]; `Usage` without presence; `Refused` for more changes than a commit takes or a
/// full set of snapshots. The vault is as it was when it fails.
pub fn rollback(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    request: &RollbackRequest,
) -> Result<RolledBack, VaultError> {
    rollback_within(
        opened,
        lock,
        backend,
        fs,
        now,
        request,
        WriterLimits::DEFAULT.max_changes,
    )
}

/// As [`rollback`], but with at most `most` changes (a commit takes
/// `WriterLimits::DEFAULT.max_changes`; a lower number is for a caller that wants a smaller job,
/// and for the tests of the limit itself).
///
/// # Errors
///
/// As [`rollback`]; `Refused` for more than `most` changes, before anything is written.
pub fn rollback_within(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    request: &RollbackRequest,
    most: usize,
) -> Result<RolledBack, VaultError> {
    if request.presence == Presence::None {
        return Err(VaultError::Usage(
            "a rollback is a protected change and needs presence".to_owned(),
        ));
    }
    crate::snapshot::need_snapshots(&opened.ctx)?;
    let chosen = choose(backend, opened, &request.offender)?;
    if let Some(wanted) = request.expect_snapshot
        && wanted != chosen.info.seq
    {
        return Err(VaultError::Refused(format!(
            "the log now points at snapshot {}, not the snapshot {wanted} that was shown: run \
             the dry run again",
            chosen.info.seq
        )));
    }
    let cache = PackCache::new(CACHE_BYTES);
    let old = open_old(backend, &chosen, &cache)?;
    let worked = work(backend, opened, &old, &chosen, request)?;
    let Worked { plan, ops, flagged } = worked;
    if ops.is_empty() {
        return Ok(RolledBack {
            plan,
            root_seq: None,
            pinned: None,
        });
    }
    if ops.len() > most {
        return Err(VaultError::Refused(format!(
            "the rollback would make {} changes and one commit takes at most {most}; roll back \
             the affected files only",
            ops.len()
        )));
    }
    let mut logs: Vec<Draft> = Vec::new();
    let mut entries = None;
    let mut pinned = None;
    if request.scope == Scope::Vault {
        // The tree about to be replaced is kept, pinned, in the same commit.
        let mut set = read_set(backend, opened)?;
        let (kept, entry) = write_record(opened, backend, &set, now, SnapshotOrigin::Pin)?;
        set.push(entry);
        logs.push(draft_of(crypthix_log::snapshot_create_details(
            kept.seq.get(),
            kept.root_seq,
            SnapshotOrigin::Pin,
        ))?);
        pinned = Some(kept.seq.get());
        entries = Some(set);
    }
    let record = RestoreRecord {
        snapshot: plan.snapshot.seq,
        scope: match request.scope {
            Scope::Vault => RestoreScope::Vault,
            Scope::Affected => RestoreScope::Affected,
        },
        presence: request.presence,
        changes: ops.len() as u64,
        collisions: plan.collisions.len() as u64,
        kept: plan.kept_clean + plan.unattributed_kept(request.scope),
        flagged: flagged.len() as u64,
        flagged_paths: flagged.iter().take(MAX_FLAGGED).copied().collect(),
        offender: Some(request.offender),
        pinned,
    };
    logs.push(Draft {
        kind: KIND_RESTORE,
        details: record
            .encode()
            .map_err(|e| VaultError::failed("log details", &e))?,
    });
    let root = commit_ops(
        opened,
        lock,
        backend,
        fs,
        now,
        &old,
        ops,
        logs,
        entries.as_deref(),
    )?;
    Ok(RolledBack {
        plan,
        root_seq: Some(root),
        pinned,
    })
}

impl RollbackPlan {
    /// The files nobody is known to have changed that this rollback left alone.
    fn unattributed_kept(&self, scope: Scope) -> u64 {
        if scope == Scope::Vault {
            0
        } else {
            self.unattributed
        }
    }
}

impl crate::held::HeldVault {
    /// Where a rollback of `offender` would restore from, see [`clean_point`].
    ///
    /// # Errors
    ///
    /// [`VaultError`], see [`plan`].
    pub fn rollback_clean_point(&self, offender: &[u8; 32]) -> Result<CleanPoint, VaultError> {
        self.check_current()?;
        clean_point(&self.backend, &self.opened, offender)
    }

    /// What a rollback of `request` would change, with nothing written (a dry run).
    ///
    /// # Errors
    ///
    /// [`VaultError`], see [`plan`].
    pub fn rollback_plan(&self, request: &RollbackRequest) -> Result<RollbackPlan, VaultError> {
        self.check_current()?;
        plan(&self.backend, &self.opened, request)
    }

    /// Rolls back, in one commit with the Restore entry, see [`rollback`].
    ///
    /// # Errors
    ///
    /// [`VaultError`]; the vault stays as it was when it fails.
    pub fn rollback(
        &mut self,
        now: u64,
        request: &RollbackRequest,
    ) -> Result<RolledBack, VaultError> {
        self.check_current()?;
        let result = rollback(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            request,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// As [`HeldVault::rollback`], with at most `most` changes (see [`rollback_within`]).
    ///
    /// # Errors
    ///
    /// [`VaultError`]; the vault stays as it was when it fails.
    pub fn rollback_limited(
        &mut self,
        now: u64,
        request: &RollbackRequest,
        most: usize,
    ) -> Result<RolledBack, VaultError> {
        self.check_current()?;
        let result = rollback_within(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            request,
            most,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// The program or agent tree of the newest anomaly the log holds, or none: the default
    /// target of a rollback. The walk stops at that entry, so it costs the entries above it.
    ///
    /// # Errors
    ///
    /// [`VaultError`] as for a walk of the log.
    pub fn latest_offender(&self) -> Result<Option<[u8; 32]>, VaultError> {
        self.check_current()?;
        let mut newest = None;
        walk_chain_until(&self.backend, &self.opened, &mut |entry| {
            if entry.kind == KIND_GUARD_ALERT
                && let Ok(summary) = DenySummary::decode(&entry.details)
                && (crypthix_snapshot::FIRST_ANOMALY_OPERATION
                    ..=crypthix_snapshot::LAST_ANOMALY_OPERATION)
                    .contains(&summary.operation)
            {
                newest = Some(summary.tree.first().copied().unwrap_or(summary.program));
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        })?;
        Ok(newest)
    }

    /// The Restore entries of the log, newest first, as `(sequence number, record)`.
    ///
    /// # Errors
    ///
    /// [`VaultError`] as for a walk of the log.
    pub fn restore_records(&self) -> Result<Vec<(u64, RestoreRecord)>, VaultError> {
        self.check_current()?;
        let mut found: BTreeMap<u64, RestoreRecord> = BTreeMap::new();
        walk_chain(&self.backend, &self.opened, &mut |entry| {
            if entry.kind == KIND_RESTORE
                && let Ok(record) = RestoreRecord::decode(&entry.details)
            {
                found.insert(entry.seq.get(), record);
            }
        })?;
        Ok(found.into_iter().rev().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tree_of_exactly_the_most_entries_is_read_and_one_more_is_refused_with_the_number() {
        assert!(check_size("the vault", MAX_ENTRIES).is_ok());
        let error = check_size("the vault", MAX_ENTRIES + 1).unwrap_err();
        assert!(matches!(error, VaultError::Refused(_)));
        let text = error.to_string();
        assert!(text.contains(&MAX_ENTRIES.to_string()), "{text}");
        assert!(text.contains("restore <path>"), "{text}");
    }
}

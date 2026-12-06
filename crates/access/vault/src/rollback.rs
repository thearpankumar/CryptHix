//! Ransomware rollback (U3, M-47): the last clean snapshot, the files the offender changed since,
//! and one commit that puts them back, keeps what other identities changed and reports every
//! file where the two collide. The commit carries the Restore entry of the log (FS-87, FS-88).
//!
//! Runs in the key holder, which holds the vault; the presence that makes it a protected change
//! is shown by the caller through the gate of A14 and passed in as [`Presence`].

use std::collections::{BTreeMap, BTreeSet};

use crypthix_core::index::EntryKind;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::table::PackCache;
use crypthix_core::write::WriterLimits;
use crypthix_guard::path_hash;
use crypthix_log::{
    DenySummary, Draft, KIND_GUARD_ALERT, KIND_RESTORE, MAX_FLAGGED, Presence, RestoreRecord,
};
use crypthix_policy::rules::{NormalPath, Policy};
pub use crypthix_snapshot::{Attribution, Scope};
use crypthix_snapshot::{Decision, Point, anomaly_since, last_clean, needs_review};
use crypthix_store::{Fs, WriterLock};
use crypthix_types::backend::{Backend, ReadMode};
use crypthix_types::registry::SnapshotOrigin;

use crate::error::VaultError;
use crate::log::walk_chain;
use crate::session::Opened;
use crate::snapshot::{
    Entries, Op, SnapshotInfo, commit_ops, draft_of, entries_in, info_of, list, pick, read_set,
    same_file, snapshot_root, verified, write_record,
};

/// The bytes of verified packs one rollback keeps.
const CACHE_BYTES: usize = 64 << 20;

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

/// What the log tells a rollback: when the offender first looked anomalous, and the decoys.
struct Facts {
    first_anomaly: Option<u64>,
    canaries: BTreeSet<[u8; 32]>,
}

fn read_facts(
    backend: &dyn Backend,
    opened: &Opened,
    offender: &[u8; 32],
) -> Result<Facts, VaultError> {
    let mut facts = Facts {
        first_anomaly: None,
        canaries: BTreeSet::new(),
    };
    let mut have_canaries = false;
    walk_chain(backend, opened, &mut |entry| {
        if entry.kind != KIND_GUARD_ALERT {
            return;
        }
        if let Ok(summary) = DenySummary::decode(&entry.details) {
            let since = anomaly_since(
                offender,
                &summary.program,
                &summary.tree,
                summary.operation,
                summary.since,
            );
            if let Some(since) = since {
                facts.first_anomaly = Some(facts.first_anomaly.map_or(since, |s| s.min(since)));
            }
        } else if !have_canaries && let Ok(set) = crypthix_log::CanarySet::decode(&entry.details) {
            // Newest first: the first set met is the one in force.
            have_canaries = true;
            facts.canaries = set.hashes.into_iter().collect();
        }
    })?;
    Ok(facts)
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
    let points: Vec<Point> = list(backend, opened)?
        .iter()
        .map(|s| Point {
            seq: s.seq,
            created_at: s.created_at,
        })
        .collect();
    let clean = last_clean(&points, first_anomaly).ok_or_else(|| {
        VaultError::NotFound(
            "NotFound: no snapshot was taken before the first anomaly (list them with \
             `snapshot list`)"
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
    let cache = PackCache::new(CACHE_BYTES);
    let current = VaultReader::open(
        backend,
        &opened.ctx.ring,
        TreeRoots::from(&opened.root),
        ReadMode::Cached,
        Some(&cache),
    )
    .map_err(|e| VaultError::damage("opening the trees", &e))?;
    let then: Entries = entries_in(old, b"")?;
    let is: Entries = entries_in(&current, b"")?;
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
    let paths: BTreeSet<&Vec<u8>> = then.keys().chain(is.keys()).collect();
    for path in paths {
        let (before, now) = (then.get(path), is.get(path));
        if before == now {
            continue;
        }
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
                    plan.collisions.push(path.clone());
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
                plan.collisions.push(path.clone());
            }
            continue;
        }
        let (action, flag) = match (before, now) {
            (None, _) => {
                removals.push(path.clone());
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
                    removals.push(path.clone());
                }
                let attrs = old
                    .open_file(file, &signers)
                    .map_err(|e| VaultError::damage("opening the file", &e))?
                    .manifest()
                    .fs_attrs;
                let steers =
                    NormalPath::parse(path).is_ok_and(|normal| steering.is_steering(&normal));
                let flag = needs_review(attrs.map(|a| u32::from(a.mode())), steers);
                puts.push(Op::File(path.clone(), *file, attrs));
                (Action::Put, flag)
            }
            (Some(EntryKind::Symlink(target)), now) => {
                if now.is_some() {
                    removals.push(path.clone());
                }
                let steers =
                    NormalPath::parse(path).is_ok_and(|normal| steering.is_steering(&normal));
                puts.push(Op::Link(path.clone(), target.as_bytes().to_vec()));
                (Action::Put, needs_review(None, steers))
            }
            (Some(_), _) => continue,
        };
        if flag {
            flagged.push(hash);
        }
        if decoy {
            plan.canaries += 1;
        } else {
            plan.paths.push(PlannedPath {
                path: path.clone(),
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
    if request.presence == Presence::None {
        return Err(VaultError::Usage(
            "a rollback is a protected change and needs presence".to_owned(),
        ));
    }
    crate::snapshot::need_snapshots(&opened.ctx)?;
    let chosen = choose(backend, opened, &request.offender)?;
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
    let most = WriterLimits::DEFAULT.max_changes;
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
        scope: if request.scope == Scope::Vault { 2 } else { 1 },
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

    /// The program or agent tree of the newest anomaly the log holds, or none: the default
    /// target of a rollback.
    ///
    /// # Errors
    ///
    /// [`VaultError`] as for a walk of the log.
    pub fn latest_offender(&self) -> Result<Option<[u8; 32]>, VaultError> {
        self.check_current()?;
        let mut newest = None;
        walk_chain(&self.backend, &self.opened, &mut |entry| {
            if newest.is_some() || entry.kind != KIND_GUARD_ALERT {
                return;
            }
            if let Ok(summary) = DenySummary::decode(&entry.details)
                && (crypthix_snapshot::FIRST_ANOMALY_OPERATION
                    ..=crypthix_snapshot::LAST_ANOMALY_OPERATION)
                    .contains(&summary.operation)
            {
                newest = Some(summary.tree.first().copied().unwrap_or(summary.program));
            }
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

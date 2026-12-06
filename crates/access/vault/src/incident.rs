//! Incidents (A15): opened from the guard's entries in the log, with holds on the snapshots they
//! need, and closed with a report. See `crypthix-log`'s `IncidentRecord`.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use crypthix_core::table::SnapshotEntry;
use crypthix_core::write::Change;
use crypthix_guard::incident::{
    MAX_SCAN_EVENTS, MAX_TALLIES, MAX_TIMELINE, RETENTION_SECS, Why, hold_reference, is_due, opens,
};
use crypthix_log::{
    ACTION_REVOKE, ACTION_ROLLBACK, ACTION_ROTATE, ACTION_UNFREEZE, AdminRecord, DenySummary,
    Draft, Entry, IncidentClose, IncidentOpen, IncidentRecord, KIND_APPROVAL, KIND_GUARD_ALERT,
    KIND_INCIDENT, KIND_POLICY_CHANGE, KIND_RESTORE, MAX_ACTION_SEQS, OP_RESPONSE_FREEZE_TREE,
    OP_RESPONSE_FREEZE_VAULT, OP_RESPONSE_REVOKE, OP_RESPONSE_ROTATE, Presence, ProtectedAction,
    RestoreRecord, Trigger,
};
use crypthix_snapshot::{
    EPISODE_GAP_SECS, FIRST_ANOMALY_OPERATION, LAST_ANOMALY_OPERATION, is_anomaly_of,
};
use crypthix_store::{Fs, WriterLock};
use crypthix_types::backend::Backend;
use crypthix_types::id::SnapshotSeq;
use crypthix_types::snapshot_lock::{MAX_HOLDS, SnapshotHold, SnapshotLock};

use crate::error::VaultError;
use crate::flow::{self, Extras};
use crate::log::walk_chain_until;
use crate::session::Opened;
use crate::snapshot::{need_snapshots, read_set};

/// A closed incident's report and where it is in the log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Closed {
    /// The sequence number of the close entry.
    pub seq: u64,
    /// Unix seconds of the close entry.
    pub time: u64,
    /// The report.
    pub report: IncidentClose,
}

/// One incident as a list shows it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IncidentInfo {
    /// The incident's number: the sequence number of the entry that opened it.
    pub id: u64,
    /// Unix seconds of the open entry.
    pub time: u64,
    /// What the open entry says.
    pub open: IncidentOpen,
    /// The close entry, when there is one.
    pub closed: Option<Closed>,
}

/// One entry of an incident's timeline: its place in the log and what it was, never a path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TimelineEntry {
    /// The sequence number.
    pub seq: u64,
    /// Unix seconds.
    pub time: u64,
    /// The kind of the entry.
    pub kind: u64,
    /// The operation of a kind 8 summary, else 0.
    pub operation: u8,
    /// The count of a kind 8 summary, else 0.
    pub count: u64,
}

/// An incident with its timeline, process tree and the actions the log shows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IncidentDetail {
    /// The incident.
    pub info: IncidentInfo,
    /// The entries of the incident, oldest first, at most the guard's bound.
    pub timeline: Vec<TimelineEntry>,
    /// The programs of the offender's tree as the summaries name them, hashes, sorted.
    pub tree: Vec<[u8; 32]>,
    /// The actions taken so far, as the bits of the close report.
    pub actions: u8,
    /// The log entries that made them, oldest first, at most 16.
    pub action_seqs: Vec<u64>,
    /// Whether the log shows the offender's freeze reaching the whole vault (operation 23) with
    /// no lifting of the vault's freeze after it: the unfreeze that matters is the vault's.
    pub vault_frozen: bool,
}

/// How far before an incident's first anomaly an entry may lie and still belong to its timeline
/// (seconds): the guard logs an alert after its window.
const SLACK_SECS: u64 = 60;

/// The most closed incidents the index keeps (M-49).
const MAX_CLOSED: usize = 64;

/// What the log said of one entry, as far as incidents care.
enum Event {
    Anomaly(DenySummary),
    Open {
        seq: u64,
        time: u64,
        record: IncidentOpen,
    },
    Close {
        seq: u64,
        time: u64,
        report: IncidentClose,
    },
}

/// The anomalies of one offender that no incident covers yet.
#[derive(Default)]
struct Tally {
    anomalies: u64,
    froze: bool,
    first: u64,
    last_until: u64,
    pinned: Option<u64>,
}

/// The incidents the log shows and the anomalies no open incident covers. The key holder keeps
/// one between flushes so that only new entries are read.
#[derive(Default)]
pub struct Index {
    scanned: u64,
    incidents: BTreeMap<u64, IncidentInfo>,
    tally: BTreeMap<[u8; 32], Tally>,
    /// Offenders that were due an incident and were dropped because more were due than the
    /// tally holds; they stay in the withheld count.
    dropped_due: usize,
}

fn event_of(entry: &Entry) -> Option<Event> {
    let seq = entry.seq.get();
    match entry.kind {
        KIND_GUARD_ALERT => {
            let summary = DenySummary::decode(&entry.details).ok()?;
            (FIRST_ANOMALY_OPERATION..=LAST_ANOMALY_OPERATION)
                .contains(&summary.operation)
                .then_some(Event::Anomaly(summary))
        }
        KIND_INCIDENT => match IncidentRecord::decode(&entry.details).ok()? {
            IncidentRecord::Open(record) => Some(Event::Open {
                seq,
                time: entry.time,
                record,
            }),
            IncidentRecord::Close(report) => Some(Event::Close {
                seq,
                time: entry.time,
                report,
            }),
        },
        _ => None,
    }
}

impl Index {
    fn covers(&self, summary: &DenySummary) -> bool {
        self.incidents.values().any(|info| {
            info.closed.is_none()
                && is_anomaly_of(
                    &info.open.offender,
                    &summary.program,
                    &summary.tree,
                    summary.operation,
                )
        })
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Anomaly(summary) => {
                if self.covers(&summary) {
                    return;
                }
                let key = summary.tree.first().copied().unwrap_or(summary.program);
                let tally = self.tally.entry(key).or_default();
                if tally.anomalies > 0
                    && summary.since > tally.last_until.saturating_add(EPISODE_GAP_SECS)
                {
                    *tally = Tally::default();
                }
                tally.first = if tally.anomalies == 0 {
                    summary.since
                } else {
                    tally.first.min(summary.since)
                };
                tally.anomalies = tally.anomalies.saturating_add(1);
                tally.last_until = tally.last_until.max(summary.until);
                if summary.operation == OP_RESPONSE_FREEZE_TREE
                    || summary.operation == OP_RESPONSE_FREEZE_VAULT
                {
                    tally.froze = true;
                    if summary.count > 0 {
                        tally.pinned = Some(summary.count);
                    }
                }
            }
            Event::Open { seq, time, record } => {
                self.tally.remove(&record.offender);
                self.incidents.insert(
                    seq,
                    IncidentInfo {
                        id: seq,
                        time,
                        open: record,
                        closed: None,
                    },
                );
            }
            Event::Close { seq, time, report } => {
                if let Some(info) = self.incidents.get_mut(&report.incident) {
                    info.closed = Some(Closed { seq, time, report });
                }
            }
        }
    }

    /// Drops closed incidents past the window and all but the newest [`MAX_CLOSED`] (M-49), and
    /// the anomalies that no one has added to for as long as the window and all but the newest
    /// [`MAX_TALLIES`] offenders. An open incident is never dropped: it holds snapshots.
    fn prune(&mut self, now: u64) {
        let cutoff = now.saturating_sub(RETENTION_SECS);
        self.incidents.retain(|_, info| {
            info.closed
                .as_ref()
                .is_none_or(|closed| closed.time >= cutoff)
        });
        let closed: Vec<u64> = self
            .incidents
            .iter()
            .filter(|(_, info)| info.closed.is_some())
            .map(|(id, _)| *id)
            .collect();
        for id in closed.iter().take(closed.len().saturating_sub(MAX_CLOSED)) {
            self.incidents.remove(id);
        }
        self.tally.retain(|_, tally| tally.last_until >= cutoff);
        if self.tally.len() > MAX_TALLIES {
            // Offenders that are not due go first, oldest first, so a flood of new programs
            // cannot push out one that froze or passed the threshold before its incident opens.
            let mut seen: Vec<(bool, u64, [u8; 32])> = self
                .tally
                .iter()
                .map(|(key, tally)| (is_due(tally.froze, tally.anomalies), tally.last_until, *key))
                .collect();
            seen.sort_unstable();
            for (due, _, key) in seen.iter().take(seen.len() - MAX_TALLIES) {
                if *due {
                    self.dropped_due = self.dropped_due.saturating_add(1);
                }
                self.tally.remove(key);
            }
        }
    }

    /// Reads the log newest first back to what was scanned and applies what it finds oldest
    /// first. A new index reads the whole chain: an open incident is found whatever its age, since
    /// it holds snapshots, and the walk never stops on an entry's time, which is its writer's
    /// clock (AS-8). What it keeps is bounded: every incident entry, and the newest
    /// [`MAX_SCAN_EVENTS`] anomalies inside the window.
    fn refresh(
        &mut self,
        backend: &dyn Backend,
        opened: &Opened,
        now: u64,
    ) -> Result<(), VaultError> {
        let head = head_seq(opened);
        if head == self.scanned {
            self.prune(now);
            return Ok(());
        }
        let cutoff = now.saturating_sub(RETENTION_SECS);
        let scanned = self.scanned;
        let mut found: Vec<Event> = Vec::new();
        let mut anomalies = 0_usize;
        walk_chain_until(backend, opened, &mut |entry| {
            if entry.seq.get() <= scanned {
                return ControlFlow::Break(());
            }
            match event_of(entry) {
                Some(Event::Anomaly(_)) if entry.time < cutoff || anomalies >= MAX_SCAN_EVENTS => {}
                Some(event) => {
                    if matches!(event, Event::Anomaly(_)) {
                        anomalies += 1;
                    }
                    found.push(event);
                }
                None => {}
            }
            ControlFlow::Continue(())
        })?;
        for event in found.into_iter().rev() {
            self.apply(event);
        }
        self.scanned = head;
        self.prune(now);
        Ok(())
    }

    /// The incident `id` as the index has it, whatever its state.
    fn info(&self, id: u64) -> Result<&IncidentInfo, VaultError> {
        self.incidents
            .get(&id)
            .ok_or_else(|| VaultError::NotFound(format!("no incident {id} in the log")))
    }

    /// How many incidents are open and how many of those alerts alone opened.
    fn open_counts(&self) -> (usize, usize) {
        let open = self.incidents.values().filter(|i| i.closed.is_none());
        let alerts = open
            .clone()
            .filter(|info| info.open.trigger == Trigger::Alerts)
            .count();
        (open.count(), alerts)
    }

    /// How many offenders have what an incident needs and have none, because of the limits,
    /// counting those the tally had to drop.
    fn withheld(&self) -> usize {
        let (open, alerts) = self.open_counts();
        self.tally
            .values()
            .filter(|t| {
                is_due(t.froze, t.anomalies) && opens(t.froze, t.anomalies, open, alerts).is_none()
            })
            .count()
            .saturating_add(self.dropped_due)
    }
}

fn head_seq(opened: &Opened) -> u64 {
    opened.root.log_head().map_or(0, |head| head.seq.get())
}

/// Adds the holds an incident needs: its clean snapshot and its pin, each only if the set has it,
/// nothing holds it already and the lock has room.
fn add_holds(lock: &mut SnapshotLock, set: &[SnapshotEntry], wanted: [Option<u64>; 2], id: u64) {
    for seq in wanted.into_iter().flatten() {
        let Ok(snapshot) = SnapshotSeq::try_new(seq) else {
            continue;
        };
        if lock.holds.len() >= MAX_HOLDS
            || !set.iter().any(|entry| entry.seq == snapshot)
            || lock.holds.iter().any(|hold| hold.seq == snapshot)
        {
            continue;
        }
        lock.holds.push(SnapshotHold {
            seq: snapshot,
            reference: hold_reference(id),
        });
    }
    lock.holds.sort_by_key(|hold| hold.seq);
}

fn draft_of(record: &IncidentRecord) -> Result<Draft, VaultError> {
    Ok(Draft {
        kind: KIND_INCIDENT,
        details: record
            .encode()
            .map_err(|e| VaultError::failed("log details", &e))?,
    })
}

/// One commit: the entry and the new lock together, so a crash leaves both or neither.
fn commit_with(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    draft: Draft,
    new_lock: &SnapshotLock,
) -> Result<(), VaultError> {
    let set = read_set(backend, opened)?;
    let landed = flow::commit_extras(
        opened,
        lock,
        backend,
        fs,
        Vec::<Change<'static>>::new(),
        now,
        vec![draft],
        Extras::SnapshotsLock(&set, new_lock),
    )?;
    flow::advance(opened, landed);
    Ok(())
}

fn open_due(
    index: &mut Index,
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
) -> Result<Vec<u64>, VaultError> {
    need_snapshots(&opened.ctx)?;
    index.refresh(backend, opened, now)?;
    let mut ordered: Vec<[u8; 32]> = index
        .tally
        .iter()
        .filter(|(_, tally)| is_due(tally.froze, tally.anomalies))
        .map(|(key, _)| *key)
        .collect();
    ordered.sort_by_key(|key| (index.tally.get(key).map_or(0, |t| t.first), *key));
    let mut ids = Vec::new();
    for key in ordered {
        let Some(tally) = index.tally.get(&key) else {
            continue;
        };
        let (open_now, open_alerts) = index.open_counts();
        let Some(why) = opens(tally.froze, tally.anomalies, open_now, open_alerts) else {
            continue;
        };
        // Only a snapshot that is not there (nothing before the first anomaly, or a record that
        // does not verify, which no rollback could use either) leaves the suggestion out: any
        // other error is returned, so the next flush looks again, since the entry cannot be
        // changed once it is written.
        let clean = match crate::rollback::clean_point(backend, opened, &key) {
            Ok(point) => Some(point.snapshot.seq),
            Err(VaultError::NotFound(_) | VaultError::Damage(_)) => None,
            Err(error) => return Err(error),
        };
        let record = IncidentOpen {
            trigger: match why {
                Why::Freeze => Trigger::Freeze,
                Why::Alerts => Trigger::Alerts,
            },
            offender: key,
            first_anomaly: tally.first.max(1),
            alerts: tally.anomalies,
            clean,
            pinned: tally.pinned,
        };
        let id = head_seq(opened) + 1;
        let set = read_set(backend, opened)?;
        let mut new_lock = opened.root.snapshot_lock().clone();
        add_holds(&mut new_lock, &set, [record.clean, record.pinned], id);
        commit_with(
            opened,
            lock,
            backend,
            fs,
            now,
            draft_of(&IncidentRecord::Open(record.clone()))?,
            &new_lock,
        )?;
        if head_seq(opened) != id {
            return Err(VaultError::Failed(
                "the incident's entry landed at another number than the one its holds name"
                    .to_owned(),
            ));
        }
        index.apply(Event::Open {
            seq: id,
            time: now,
            record,
        });
        index.scanned = id;
        ids.push(id);
    }
    Ok(ids)
}

/// What one entry is to an incident: its operation and count when it is an alert, and the action
/// it shows when it is one. `None` for an entry that has nothing to do with the incident.
///
/// A rotation is credited only when the log says one was made as a response: an emergency
/// rotation of the playbook or the rotation of the incident's own action, both kind 8 summaries
/// of operation 24 (a scheduled or a called rotation says nothing of the incident). A revocation
/// is credited for a summary of operation 25 that names the offender.
fn classify(
    entry: &Entry,
    id: u64,
    offender: &[u8; 32],
    closed: Option<u64>,
    tree: &mut BTreeSet<[u8; 32]>,
) -> Option<(u8, u64, u8)> {
    let seq = entry.seq.get();
    let (mut operation, mut count, mut action) = (0, 0, 0);
    match entry.kind {
        KIND_GUARD_ALERT => {
            let summary = DenySummary::decode(&entry.details).ok()?;
            let of_offender =
                is_anomaly_of(offender, &summary.program, &summary.tree, summary.operation);
            if !of_offender {
                return None;
            }
            if seq > id && summary.operation == OP_RESPONSE_ROTATE {
                action = ACTION_ROTATE;
            }
            operation = summary.operation;
            count = summary.count;
            tree.insert(summary.program);
            tree.extend(summary.tree.iter().copied());
            while tree.len() > MAX_TREE {
                tree.pop_last();
            }
        }
        KIND_INCIDENT => {
            if seq != id && closed != Some(seq) {
                return None;
            }
        }
        KIND_RESTORE if seq > id => {
            let restore = RestoreRecord::decode(&entry.details).ok()?;
            if restore.offender != Some(*offender) {
                return None;
            }
            action = ACTION_ROLLBACK;
        }
        KIND_POLICY_CHANGE if seq > id => {
            let change = AdminRecord::decode(&entry.details).ok()?;
            if change.action != ProtectedAction::PolicyTighten
                || change.presence == Presence::None
                || change.subject_program != Some(*offender)
            {
                return None;
            }
            action = PRESENT_TIGHTENING;
        }
        KIND_APPROVAL if seq > id => {
            let approval = AdminRecord::decode(&entry.details).ok()?;
            if approval.action != ProtectedAction::Unfreeze
                || approval.subject_program.is_some_and(|s| s != *offender)
            {
                return None;
            }
            action = ACTION_UNFREEZE;
        }
        _ => return None,
    }
    Some((operation, count, action))
}

/// What `classify` says of a tightening of the policy for the offender with presence: it is a
/// revocation of the incident only when the summary of operation 25 follows it in the same
/// commit, which `detail_of` checks. Not a bit of a report.
const PRESENT_TIGHTENING: u8 = 0x80;

/// The programs of an incident's tree a view lists, the smallest hashes.
const MAX_TREE: usize = 32;

/// One incident's timeline, tree and actions, in one walk of the log from the head back to just
/// before the incident's first anomaly. Each entry is classified as it is read and only what
/// belongs to the incident is kept, bounded by the timeline limit, so the memory of a view does
/// not follow the log (M-49). The walk stops at an entry before the incident's own whose time
/// lies more than [`SLACK_SECS`] before the first anomaly; an entry's time is its writer's clock
/// (AS-8), so that cut only shortens the part of the timeline that came before the incident and
/// never an action, which is always after it.
fn detail_of(
    backend: &dyn Backend,
    opened: &Opened,
    info: &IncidentInfo,
) -> Result<IncidentDetail, VaultError> {
    let id = info.id;
    let offender = info.open.offender;
    let closed_at = info.closed.as_ref().map(|c| c.seq);
    let mut newest_first: Vec<TimelineEntry> = Vec::new();
    let mut tree: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut actions = 0_u8;
    let mut action_seqs: Vec<u64> = Vec::new();
    let mut lifted = false;
    let mut vault_frozen: Option<bool> = None;
    let mut revoked_at: Option<u64> = None;
    walk_chain_until(backend, opened, &mut |entry| {
        let seq = entry.seq.get();
        if seq < id && entry.time.saturating_add(SLACK_SECS) < info.open.first_anomaly {
            return ControlFlow::Break(());
        }
        let Some((operation, count, action)) = classify(entry, id, &offender, closed_at, &mut tree)
        else {
            return ControlFlow::Continue(());
        };
        let mut action = action;
        if operation == OP_RESPONSE_REVOKE {
            revoked_at = Some(seq);
        }
        if action == PRESENT_TIGHTENING {
            // The summary of the revocation is the entry right after the tightening.
            action = if revoked_at == Some(seq + 1) {
                ACTION_REVOKE
            } else {
                0
            };
        }
        if action == ACTION_UNFREEZE
            && AdminRecord::decode(&entry.details).is_ok_and(|a| a.subject_program.is_none())
        {
            lifted = true;
        }
        if operation == OP_RESPONSE_FREEZE_VAULT && vault_frozen.is_none() {
            vault_frozen = Some(!lifted);
        }
        if action != 0 {
            actions |= action;
            // The oldest sixteen: this walk is newest first.
            let at = action_seqs.partition_point(|n| *n < seq);
            action_seqs.insert(at, seq);
            action_seqs.truncate(MAX_ACTION_SEQS);
        }
        if newest_first.len() < MAX_TIMELINE {
            newest_first.push(TimelineEntry {
                seq,
                time: entry.time,
                kind: entry.kind,
                operation,
                count,
            });
        }
        ControlFlow::Continue(())
    })?;
    newest_first.reverse();
    Ok(IncidentDetail {
        info: info.clone(),
        timeline: newest_first,
        tree: tree.into_iter().collect(),
        actions,
        action_seqs,
        vault_frozen: vault_frozen.unwrap_or(false),
    })
}

#[allow(clippy::too_many_arguments, reason = "one commit's parts")]
fn close(
    opened: &mut Opened,
    index: &mut Index,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    id: u64,
    now: u64,
    presence: Presence,
) -> Result<Closed, VaultError> {
    if presence == Presence::None {
        return Err(VaultError::Usage(
            "closing an incident needs presence: the passphrase or polkit".to_owned(),
        ));
    }
    need_snapshots(&opened.ctx)?;
    index.refresh(backend, opened, now)?;
    let info = index.info(id)?.clone();
    if info.closed.is_some() {
        return Err(VaultError::Refused(format!(
            "incident {id} is already closed"
        )));
    }
    let detail = detail_of(backend, opened, &info)?;
    let report = IncidentClose {
        incident: id,
        presence,
        actions: detail.actions,
        action_seqs: detail.action_seqs,
    };
    let mut new_lock = opened.root.snapshot_lock().clone();
    let mine = hold_reference(id);
    let mut kept = Vec::with_capacity(new_lock.holds.len());
    for hold in &new_lock.holds {
        if hold.reference != mine {
            kept.push(*hold);
            continue;
        }
        // Another open incident that needs the snapshot takes the hold over.
        let heir = index.incidents.values().find(|other| {
            other.closed.is_none()
                && other.id != id
                && (other.open.clean == Some(hold.seq.get())
                    || other.open.pinned == Some(hold.seq.get()))
        });
        if let Some(heir) = heir {
            kept.push(SnapshotHold {
                seq: hold.seq,
                reference: hold_reference(heir.id),
            });
        }
    }
    new_lock.holds = kept;
    let seq = head_seq(opened) + 1;
    commit_with(
        opened,
        lock,
        backend,
        fs,
        now,
        draft_of(&IncidentRecord::Close(report.clone()))?,
        &new_lock,
    )?;
    let closed = Closed {
        seq,
        time: now,
        report,
    };
    index.apply(Event::Close {
        seq,
        time: now,
        report: closed.report.clone(),
    });
    Ok(closed)
}

impl crate::held::HeldVault {
    /// Opens the incidents the log's guard entries call for: a freeze, or at least
    /// [`ALERT_THRESHOLD`](crypthix_guard::incident::ALERT_THRESHOLD) anomalies of one program or
    /// tree that no open incident covers, with at most
    /// [`MAX_OPEN`](crypthix_guard::incident::MAX_OPEN) open at once and at most
    /// [`MAX_OPEN_ALERTS`](crypthix_guard::incident::MAX_OPEN_ALERTS) of those opened by alerts
    /// alone. Each opens in one commit with its entry and the holds on its clean snapshot and its
    /// pin. Returns the numbers opened. Only the signed log decides: nothing a caller says takes
    /// part.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; what was opened stays opened.
    pub fn incident_open_due(&mut self, now: u64) -> Result<Vec<u64>, VaultError> {
        self.check_current()?;
        let result = open_due(
            &mut self.incident_index,
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// The incidents of the retention window (90 days), newest first. Open ones are listed
    /// whatever their age. The index is kept between calls, so a call reads only the entries
    /// written since the one before; the first reads the whole log.
    ///
    /// # Errors
    ///
    /// [`VaultError`] as for a walk of the log.
    pub fn incidents(&mut self, now: u64) -> Result<Vec<IncidentInfo>, VaultError> {
        self.check_current()?;
        self.incident_index
            .refresh(&self.backend, &self.opened, now)?;
        Ok(self
            .incident_index
            .incidents
            .values()
            .rev()
            .cloned()
            .collect())
    }

    /// How many offenders have an incident's due (a freeze, or enough anomalies) and none was
    /// opened because the limits of open incidents are reached (T-75, M-49): what the owner is
    /// told, since the incident that would show them is not there.
    #[must_use]
    pub fn incidents_withheld(&self) -> usize {
        self.incident_index.withheld()
    }

    /// One incident as the index shows it, with no walk of the log: what a request to act on an
    /// incident checks before it asks for presence.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; `NotFound` for a number that opened no incident, as far as the retention
    /// window shows.
    pub fn incident_info(&mut self, id: u64, now: u64) -> Result<IncidentInfo, VaultError> {
        self.check_current()?;
        self.incident_index
            .refresh(&self.backend, &self.opened, now)?;
        self.incident_index.info(id).cloned()
    }

    /// One incident with its timeline.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; `NotFound` for a number that opened no incident.
    pub fn incident_detail(&mut self, id: u64, now: u64) -> Result<IncidentDetail, VaultError> {
        self.check_current()?;
        self.incident_index
            .refresh(&self.backend, &self.opened, now)?;
        let info = self.incident_index.info(id)?.clone();
        detail_of(&self.backend, &self.opened, &info)
    }

    /// Closes an incident with presence, writing its report (the actions the log shows) and
    /// freeing the holds nothing else needs, in one commit.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; `Usage` without presence, `NotFound` for a number that opened no
    /// incident, `Refused` for one already closed. Nothing is written when it fails.
    pub fn incident_close(
        &mut self,
        id: u64,
        now: u64,
        presence: Presence,
    ) -> Result<Closed, VaultError> {
        self.check_current()?;
        let result = close(
            &mut self.opened,
            &mut self.incident_index,
            &self.lock,
            &self.backend,
            &self.fs,
            id,
            now,
            presence,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// The snapshots the lock holds, with the reference of each hold.
    #[must_use]
    pub fn snapshot_holds(&self) -> Vec<(u64, [u8; 32])> {
        self.opened
            .root
            .snapshot_lock()
            .holds
            .iter()
            .map(|hold| (hold.seq.get(), hold.reference))
            .collect()
    }
}

#[cfg(test)]
#[path = "incident_crash_tests.rs"]
mod crash_tests;

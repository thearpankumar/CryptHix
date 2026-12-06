//! Incidents (A15): opened from the guard's entries in the log, with holds on the snapshots they
//! need, and closed with a report. See `crypthix-log`'s `IncidentRecord`.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use crypthix_core::table::SnapshotEntry;
use crypthix_core::write::Change;
use crypthix_guard::incident::{MAX_TIMELINE, RETENTION_SECS, Why, hold_reference, opens};
use crypthix_log::{
    ACTION_REVOKE, ACTION_ROLLBACK, ACTION_ROTATE, ACTION_UNFREEZE, AdminRecord, DenySummary,
    Draft, Entry, IncidentClose, IncidentOpen, IncidentRecord, KIND_APPROVAL, KIND_GUARD_ALERT,
    KIND_INCIDENT, KIND_RESTORE, KIND_ROTATE, MAX_ACTION_SEQS, OP_RESPONSE_FREEZE_TREE,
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
    fn open_now(&self) -> usize {
        self.incidents
            .values()
            .filter(|info| info.closed.is_none())
            .count()
    }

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

    /// Drops closed incidents past the window and all but the newest [`MAX_CLOSED`] (M-49). An
    /// open incident is never dropped: it holds snapshots.
    fn prune(&mut self, now: u64) {
        let cutoff = now.saturating_sub(RETENTION_SECS);
        self.incidents
            .retain(|_, info| info.closed.is_none() || info.time >= cutoff);
        let closed: Vec<u64> = self
            .incidents
            .iter()
            .filter(|(_, info)| info.closed.is_some())
            .map(|(id, _)| *id)
            .collect();
        for id in closed.iter().take(closed.len().saturating_sub(MAX_CLOSED)) {
            self.incidents.remove(id);
        }
    }

    /// Reads the log newest first back to what was scanned (or, for a new index, back to the
    /// retention window) and applies what it finds oldest first.
    fn refresh(
        &mut self,
        backend: &dyn Backend,
        opened: &Opened,
        now: u64,
    ) -> Result<(), VaultError> {
        let head = head_seq(opened);
        if head == self.scanned {
            return Ok(());
        }
        let cutoff = if self.scanned == 0 {
            now.saturating_sub(RETENTION_SECS)
        } else {
            0
        };
        let scanned = self.scanned;
        let mut found: Vec<Event> = Vec::new();
        walk_chain_until(backend, opened, &mut |entry| {
            if entry.seq.get() <= scanned || entry.time < cutoff {
                return ControlFlow::Break(());
            }
            if let Some(event) = event_of(entry) {
                found.push(event);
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
    let mut ordered: Vec<([u8; 32], u64, Why)> = Vec::new();
    let mut open_now = index.open_now();
    let mut tallies: Vec<(&[u8; 32], &Tally)> = index.tally.iter().collect();
    tallies.sort_by_key(|(key, tally)| (tally.first, **key));
    for (key, tally) in tallies {
        if let Some(why) = opens(tally.froze, tally.anomalies, open_now) {
            ordered.push((*key, tally.first, why));
            open_now += 1;
        }
    }
    let mut ids = Vec::new();
    for (key, first, why) in ordered {
        let Some(tally) = index.tally.get(&key) else {
            continue;
        };
        let clean = crate::rollback::clean_point(backend, opened, &key)
            .ok()
            .map(|point| point.snapshot.seq);
        let record = IncidentOpen {
            trigger: match why {
                Why::Freeze => Trigger::Freeze,
                Why::Alerts => Trigger::Alerts,
            },
            offender: key,
            first_anomaly: first.max(1),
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
fn classify(
    entry: &Entry,
    id: u64,
    offender: &[u8; 32],
    closed: Option<&Closed>,
    tree: &mut BTreeSet<[u8; 32]>,
) -> Option<(u8, u64, u8)> {
    let seq = entry.seq.get();
    let (mut operation, mut count, mut action) = (0, 0, 0);
    match entry.kind {
        KIND_GUARD_ALERT => {
            let summary = DenySummary::decode(&entry.details).ok()?;
            if !is_anomaly_of(offender, &summary.program, &summary.tree, summary.operation) {
                return None;
            }
            operation = summary.operation;
            count = summary.count;
            tree.insert(summary.program);
            tree.extend(summary.tree.iter().copied());
            if seq > id {
                action = match summary.operation {
                    OP_RESPONSE_ROTATE => ACTION_ROTATE,
                    OP_RESPONSE_REVOKE => ACTION_REVOKE,
                    _ => 0,
                };
            }
        }
        KIND_INCIDENT => {
            if seq != id && closed.is_none_or(|c| c.seq != seq) {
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
        KIND_ROTATE if seq > id => action = ACTION_ROTATE,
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

fn detail_of(
    backend: &dyn Backend,
    opened: &Opened,
    id: u64,
) -> Result<IncidentDetail, VaultError> {
    let mut found: Vec<Entry> = Vec::new();
    let mut open: Option<(u64, IncidentOpen)> = None;
    let mut closed: Option<Closed> = None;
    walk_chain_until(backend, opened, &mut |entry| {
        let seq = entry.seq.get();
        if let Some((_, record)) = &open {
            if entry.time + SLACK_SECS < record.first_anomaly {
                return ControlFlow::Break(());
            }
        } else if seq < id {
            return ControlFlow::Break(());
        }
        if entry.kind == KIND_INCIDENT {
            match IncidentRecord::decode(&entry.details) {
                Ok(IncidentRecord::Open(record)) if seq == id => open = Some((entry.time, record)),
                Ok(IncidentRecord::Close(report)) if report.incident == id => {
                    closed = Some(Closed {
                        seq,
                        time: entry.time,
                        report,
                    });
                }
                _ => {}
            }
        }
        found.push(entry.clone());
        ControlFlow::Continue(())
    })?;
    let Some((time, record)) = open else {
        return Err(VaultError::NotFound(format!("no incident {id} in the log")));
    };
    found.reverse();
    let offender = record.offender;
    let mut timeline = Vec::new();
    let mut tree: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut actions = 0_u8;
    let mut action_seqs: Vec<u64> = Vec::new();
    for entry in &found {
        let seq = entry.seq.get();
        let Some((operation, count, action)) =
            classify(entry, id, &offender, closed.as_ref(), &mut tree)
        else {
            continue;
        };
        if action != 0 {
            actions |= action;
            if action_seqs.len() < MAX_ACTION_SEQS {
                action_seqs.push(seq);
            }
        }
        timeline.push(TimelineEntry {
            seq,
            time: entry.time,
            kind: entry.kind,
            operation,
            count,
        });
    }
    if timeline.len() > MAX_TIMELINE {
        timeline.drain(..timeline.len() - MAX_TIMELINE);
    }
    Ok(IncidentDetail {
        info: IncidentInfo {
            id,
            time,
            open: record,
            closed,
        },
        timeline,
        tree: tree.into_iter().take(32).collect(),
        actions,
        action_seqs,
    })
}

fn close(
    opened: &mut Opened,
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
    let detail = detail_of(backend, opened, id)?;
    if detail.info.closed.is_some() {
        return Err(VaultError::Refused(format!(
            "incident {id} is already closed"
        )));
    }
    let mut index = Index::default();
    index.refresh(backend, opened, now)?;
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
        let heir = index.incidents.values().find(|info| {
            info.closed.is_none()
                && info.id != id
                && (info.open.clean == Some(hold.seq.get())
                    || info.open.pinned == Some(hold.seq.get()))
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
    Ok(Closed {
        seq,
        time: now,
        report,
    })
}

impl crate::held::HeldVault {
    /// Opens the incidents the log's guard entries call for: a freeze, or at least
    /// [`ALERT_THRESHOLD`](crypthix_guard::incident::ALERT_THRESHOLD) anomalies of one program or
    /// tree that no open incident covers, with at most [`MAX_OPEN`](crypthix_guard::incident::MAX_OPEN) open at once. Each opens in
    /// one commit with its entry and the holds on its clean snapshot and its pin. Returns the
    /// numbers opened. Only the signed log decides: nothing a caller says takes part.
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

    /// The incidents of the retention window (90 days), newest first.
    ///
    /// # Errors
    ///
    /// [`VaultError`] as for a walk of the log.
    pub fn incidents(&self, now: u64) -> Result<Vec<IncidentInfo>, VaultError> {
        self.check_current()?;
        let mut index = Index::default();
        index.refresh(&self.backend, &self.opened, now)?;
        Ok(index.incidents.into_values().rev().collect())
    }

    /// One incident with its timeline.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; `NotFound` for a number that opened no incident.
    pub fn incident_detail(&self, id: u64) -> Result<IncidentDetail, VaultError> {
        self.check_current()?;
        detail_of(&self.backend, &self.opened, id)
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

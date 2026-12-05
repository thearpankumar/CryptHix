//! The embedded queue: jobs as files in `device/queue/` (format spec sections 16 and 18).
//!
//! It mitigates T-100 (a planted or forged file moves no counter or window: marks and in-flight
//! files are checked as jobs at open and a name alone moves nothing), T-101 (every stage change
//! is a rename and a sync of the folder, delivery is at-least-once, a failed sync stops the
//! queue) and T-102 (jobs, bytes, senders and the names read at open are bounded), which M-52
//! describes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::sync::{Mutex, MutexGuard};

use crypthix_crypto::key::MacKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{JobSeq, SenderId, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::FileType;

use crate::bus::{
    AckToken, Bus, BusError, Delivery, FullKind, JobId, PresenceWitness, Publish, Received, Refusal,
};
use crate::clock::Clock;
use crate::envelope::{self, Audience};
use crate::job::Job;
use crate::queue_fs::QueueFs;
use crate::queue_name::{self, Name, Stage};

/// Who the queue is for, and the key that authenticates its jobs.
pub struct QueueIdentity {
    /// The vault.
    pub vault: VaultId,
    /// The component that takes the jobs.
    pub recipient: SenderId,
    /// `K_queue` of this device.
    pub key: MacKey,
}

impl QueueIdentity {
    /// The identity of a queue.
    #[must_use]
    pub fn new(vault: VaultId, recipient: SenderId, key: MacKey) -> Self {
        Self {
            vault,
            recipient,
            key,
        }
    }
}

/// The bounds of a queue.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct QueueLimits {
    /// Queued and unacknowledged jobs.
    pub max_jobs: usize,
    /// Bytes of those jobs' files.
    pub max_bytes: u64,
    /// Senders remembered.
    pub max_senders: usize,
}

impl QueueLimits {
    /// Limits on jobs, bytes and senders.
    #[must_use]
    pub const fn new(max_jobs: usize, max_bytes: u64, max_senders: usize) -> Self {
        Self {
            max_jobs,
            max_bytes,
            max_senders,
        }
    }
}

impl Default for QueueLimits {
    fn default() -> Self {
        Self {
            max_jobs: 262_144,
            max_bytes: 512 << 20,
            max_senders: 256,
        }
    }
}

/// What opening found.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct OpenReport {
    /// Jobs waiting.
    pub queued: usize,
    /// Jobs handed out before and not acknowledged; they are delivered again.
    pub in_flight: usize,
    /// Handed-out jobs at or below the replay mark, removed.
    pub stale_removed: usize,
    /// Temporary files of a dead writer, removed.
    pub temp_removed: usize,
    /// Names of the right shape that are not canonical, ignored.
    pub non_canonical: usize,
    /// Replay marks that did not verify and were discarded by [`EmbeddedQueue::open_retrusting`]
    /// (always 0 after [`EmbeddedQueue::open`], which refuses such a mark).
    pub marks_reset: usize,
}

/// The longest job file: the preamble and the cap of the body of its type (FS-07).
const MAX_FILE: u64 = Preamble::LEN as u64 + FileType::QueueJob.max_body_len() as u64;

/// A job handed out and not acknowledged.
#[derive(Clone, Copy, Debug)]
struct Taken {
    len: u32,
    /// Whether a receiver holds it now. After a restart or a release it is offered again.
    leased: bool,
}

/// What the queue knows of one sender.
#[derive(Debug, Default)]
struct Sender {
    /// The highest acknowledged sequence number, the replay mark; 0 for none. Its file is the
    /// sender's `.done` record.
    done: u64,
    /// The lowest sequence number the next job may take: above every one this sender accepted. A
    /// name that a file already has is skipped, so a planted file cannot raise the counter.
    next: u64,
    queued: BTreeMap<u64, u32>,
    taken: BTreeMap<u64, Taken>,
}

impl Sender {
    /// The highest sequence number this sender had accepted: acknowledged or handed out.
    fn last(&self) -> u64 {
        self.taken
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .max(self.done)
    }
}

#[derive(Debug, Default)]
struct State {
    senders: BTreeMap<SenderId, Sender>,
    jobs: usize,
    bytes: u64,
    cursor: Option<SenderId>,
    failed: bool,
}

/// The embedded queue.
///
/// Every job is a file in the queue's folder, named `<sender>-<seq>.<stage>`: `.chx` while it
/// waits, `.taken` once handed out, and an acknowledged job's file is removed, except that the
/// newest acknowledged job of each sender stays as `.done`: it is the sender's replay mark, a
/// job that carries its own MAC, so the mark survives a restart and cannot be forged. Each
/// stage change is a rename followed by a sync of the folder, so after a crash a job is queued
/// or handed out or done, never lost.
pub struct EmbeddedQueue<F: QueueFs, C: Clock> {
    fs: F,
    clock: C,
    identity: QueueIdentity,
    limits: QueueLimits,
    state: Mutex<State>,
}

/// One change of the state, applied once the folder is synced.
enum Change {
    /// A queued job was handed out.
    Take(SenderId, u64),
    /// A handed-out job was handed out again.
    Offer(SenderId, u64),
    /// A job left the queue, refused or gone.
    Drop(SenderId, u64),
}

/// Why a job was not delivered.
enum Examined {
    Refused(FormatError),
    Io(io::Error),
}

/// A job to look at: the sender, the sequence number, whether it is handed out again, its size.
type Candidate = (SenderId, JobSeq, bool, u32);

impl<F: QueueFs, C: Clock> EmbeddedQueue<F, C> {
    /// Opens the queue in the folder `fs` is made for.
    ///
    /// Opening reads the folder's names and then the files that carry a sequence number's
    /// authority: the newest acknowledged job of each sender (its replay mark, which must
    /// verify: a mark that does not stops the queue, since it may have been replaced to reset the
    /// window) and every handed-out job (checked as a job). It never reads a waiting job, so its
    /// time and memory follow the names and the jobs in flight and not the jobs waiting or done.
    /// The names are bounded as well (T-102): a folder with more job names than `max_jobs`, plus
    /// two for each sender in `max_senders`, or with more senders than `max_senders`, is refused
    /// with [`BusError::Full`] before any file is read, since a queue that this code made never
    /// holds so many.
    ///
    /// # Errors
    ///
    /// [`BusError::Locked`] if another process holds the folder, [`BusError::Full`] for too many
    /// names, the format error of a replay mark that does not verify, or an I/O error.
    pub fn open(
        fs: F,
        clock: C,
        identity: QueueIdentity,
        limits: QueueLimits,
    ) -> Result<(Self, OpenReport), BusError> {
        Self::open_as(fs, clock, identity, limits, false)
    }

    /// [`open`](Self::open) that discards a replay mark that does not verify, with every sender
    /// whose mark it discards falling back to its newest older mark that verifies, or starting
    /// its window afresh if none does: a job the sender had acknowledged after that mark can be
    /// accepted again (a replay), like a device that has lost its state
    /// (FS-81, W5). It is the one way past a damaged mark, and is for a protected action of the
    /// daemon that has asked the user (A14) and logged it, never for a normal start. The count
    /// is in [`OpenReport::marks_reset`]. A mark that is damaged by a read error is not
    /// discarded: only one that was read and did not verify.
    ///
    /// # Errors
    ///
    /// [`BusError::PresenceRequired`] when `presence` says the user was not present before
    /// anything is opened; else as [`open`](Self::open), except for a mark that does not verify.
    pub fn open_retrusting(
        fs: F,
        clock: C,
        identity: QueueIdentity,
        limits: QueueLimits,
        presence: &dyn PresenceWitness,
    ) -> Result<(Self, OpenReport), BusError> {
        if !presence.shown() {
            return Err(BusError::PresenceRequired);
        }
        Self::open_as(fs, clock, identity, limits, true)
    }

    fn open_as(
        fs: F,
        clock: C,
        identity: QueueIdentity,
        limits: QueueLimits,
        retrust: bool,
    ) -> Result<(Self, OpenReport), BusError> {
        if !fs.lock()? {
            return Err(BusError::Locked);
        }
        let mut report = OpenReport::default();
        let mut found: Vec<(SenderId, JobSeq, Stage, u64)> = Vec::new();
        let mut temps = Vec::new();
        let mut senders: BTreeSet<SenderId> = BTreeSet::new();
        let mut too_many: Option<FullKind> = None;
        let name_cap = limits
            .max_jobs
            .saturating_add(limits.max_senders.saturating_mul(2));
        fs.list(&mut |name, len| {
            match queue_name::parse(name) {
                Name::Job(owner, number, Stage::Temp) => {
                    temps.push(queue_name::file_name(&owner, number, Stage::Temp));
                }
                Name::Job(owner, number, kind) => {
                    senders.insert(owner);
                    found.push((owner, number, kind, len));
                }
                Name::NonCanonical => report.non_canonical += 1,
                Name::Other => {}
            }
            if found.len() > name_cap || temps.len() > limits.max_jobs {
                too_many = Some(FullKind::Jobs);
            } else if senders.len() > limits.max_senders {
                too_many = Some(FullKind::Senders);
            }
            too_many.is_none()
        })?;
        if let Some(kind) = too_many {
            return Err(BusError::Full(kind));
        }
        for name in &temps {
            fs.remove(name)?;
            report.temp_removed += 1;
        }
        let mut state = State::default();
        let mut queue = Self {
            fs,
            clock,
            identity,
            limits,
            state: Mutex::new(State::default()),
        };
        queue.load_marks(&found, &mut state, &mut report, retrust)?;
        queue.load_jobs(&found, &mut state, &mut report)?;
        *queue.state.get_mut().map_err(|_| BusError::Failed)? = state;
        Ok((queue, report))
    }

    /// Opens a job file as a job: the MAC, the audience and the name. Nothing in a file that
    /// fails this moves a sequence number or the replay window.
    fn verify(&self, name: &str, sender: &SenderId, seq: JobSeq) -> Result<(), BusError> {
        let bytes = self.fs.read(name, MAX_FILE)?;
        let job = envelope::open_job(&bytes, &self.identity.key)?;
        if job.vault != self.identity.vault || job.recipient != self.identity.recipient {
            return Err(FormatError::Audience.into());
        }
        envelope::check_name(&job, sender, seq)?;
        Ok(())
    }

    /// Takes, for each sender, the newest `.done` file that checks as a job as its replay mark.
    /// Older ones are garbage of a crash between an acknowledgement and its clean-up. Nothing is
    /// removed until every sender's mark is settled, so a plain open that stops at a mark that
    /// does not verify leaves every file as it was. With `retrust` a mark that was read and does
    /// not verify is removed, and the sender falls back to its newest older mark that verifies
    /// (a smaller window than the lost one, never none while one verifies).
    fn load_marks(
        &self,
        found: &[(SenderId, JobSeq, Stage, u64)],
        state: &mut State,
        report: &mut OpenReport,
        retrust: bool,
    ) -> Result<(), BusError> {
        let mut marks: BTreeMap<SenderId, Vec<JobSeq>> = BTreeMap::new();
        for (sender, seq, stage, _) in found {
            if *stage == Stage::Done {
                marks.entry(*sender).or_default().push(*seq);
            }
        }
        let mut discard: Vec<String> = Vec::new();
        let mut garbage: Vec<String> = Vec::new();
        let mut kept: Vec<(SenderId, u64)> = Vec::new();
        for (sender, mut seqs) in marks {
            seqs.sort_unstable_by_key(|seq| std::cmp::Reverse(seq.get()));
            let mut chosen = None;
            for seq in seqs {
                let name = queue_name::file_name(&sender, seq, Stage::Done);
                if chosen.is_some() {
                    garbage.push(name);
                    continue;
                }
                match self.verify(&name, &sender, seq) {
                    Ok(()) => chosen = Some(seq.get()),
                    Err(BusError::Format(_)) if retrust => discard.push(name),
                    Err(error) => return Err(error),
                }
            }
            if let Some(done) = chosen {
                kept.push((sender, done));
            }
        }
        for (sender, done) in kept {
            state.senders.entry(sender).or_default().done = done;
        }
        report.marks_reset += discard.len();
        for name in discard.iter().chain(&garbage) {
            self.fs.remove(name)?;
        }
        if !discard.is_empty() {
            self.fs.sync_dir()?;
        }
        Ok(())
    }

    fn load_jobs(
        &self,
        found: &[(SenderId, JobSeq, Stage, u64)],
        state: &mut State,
        report: &mut OpenReport,
    ) -> Result<(), BusError> {
        for (sender, seq, stage, len) in found {
            let len32 = u32::try_from(*len).unwrap_or(u32::MAX);
            let entry = state.senders.entry(*sender).or_default();
            match stage {
                Stage::Queued => {
                    entry.queued.insert(seq.get(), len32);
                    report.queued += 1;
                }
                Stage::Taken => {
                    // A handed-out job moves the replay window, so it must be a real job above
                    // the mark; one at or below it is what a crash between an acknowledgement
                    // and its clean-up leaves, or a copy.
                    let name = queue_name::file_name(sender, *seq, Stage::Taken);
                    if seq.get() <= entry.done || self.verify(&name, sender, *seq).is_err() {
                        self.fs.remove(&name)?;
                        report.stale_removed += 1;
                        continue;
                    }
                    let lease = Taken {
                        len: len32,
                        leased: false,
                    };
                    entry.taken.insert(seq.get(), lease);
                    report.in_flight += 1;
                }
                Stage::Done | Stage::Temp => continue,
            }
            state.jobs += 1;
            state.bytes += len;
        }
        for sender in state.senders.values_mut() {
            sender.next = sender.last().saturating_add(1);
        }
        Ok(())
    }

    fn state(&self) -> Result<MutexGuard<'_, State>, BusError> {
        let state = self.state.lock().map_err(|_| BusError::Failed)?;
        if state.failed {
            return Err(BusError::Failed);
        }
        Ok(state)
    }

    /// Records that an I/O error left the folder in an unknown state: the queue stops (a failed
    /// fsync is never retried, since a retry can report success for data that is not on disk).
    fn fail(state: &mut State, error: io::Error) -> BusError {
        state.failed = true;
        BusError::Io(error)
    }

    /// Refuses a batch that would pass a bound, before anything is stored.
    fn check_room(
        &self,
        state: &State,
        files: &[(String, Vec<u8>)],
        next: &BTreeMap<SenderId, u64>,
    ) -> Result<(), BusError> {
        let bytes: u64 = files.iter().map(|(_, bytes)| bytes.len() as u64).sum();
        if state.jobs.saturating_add(files.len()) > self.limits.max_jobs {
            return Err(BusError::Full(FullKind::Jobs));
        }
        if state.bytes.saturating_add(bytes) > self.limits.max_bytes {
            return Err(BusError::Full(FullKind::Bytes));
        }
        let new_senders = next
            .keys()
            .filter(|s| !state.senders.contains_key(s))
            .count();
        if state.senders.len().saturating_add(new_senders) > self.limits.max_senders {
            return Err(BusError::Full(FullKind::Senders));
        }
        Ok(())
    }

    /// The jobs to look at, at most `max`: senders take turns starting after the one served last,
    /// each sender's handed-out jobs first and then its queued ones, lowest sequence first.
    fn plan(state: &State, max: usize) -> Vec<Candidate> {
        let after = state.cursor;
        let (later, earlier): (Vec<_>, Vec<_>) = state
            .senders
            .iter()
            .partition(|(sender, _)| after.is_none_or(|cursor| **sender > cursor));
        let mut lanes: Vec<VecDeque<Candidate>> = Vec::new();
        for (sender, entry) in later.into_iter().chain(earlier) {
            let again = entry
                .taken
                .iter()
                .filter(|(_, taken)| !taken.leased)
                .map(|(seq, taken)| (*seq, true, taken.len));
            let waiting = entry.queued.iter().map(|(seq, len)| (*seq, false, *len));
            let lane: VecDeque<Candidate> = again
                .chain(waiting)
                .take(max)
                .filter_map(|(seq, redelivery, len)| {
                    JobSeq::try_new(seq)
                        .ok()
                        .map(|seq| (*sender, seq, redelivery, len))
                })
                .collect();
            if !lane.is_empty() {
                lanes.push(lane);
            }
        }
        let mut plan = Vec::new();
        while plan.len() < max && lanes.iter().any(|lane| !lane.is_empty()) {
            for lane in &mut lanes {
                if plan.len() < max {
                    plan.extend(lane.pop_front());
                }
            }
        }
        plan
    }

    /// Reads a job and runs the checks of FS-86 on it, then compares its name with its content.
    /// `Ok(None)` if the file is gone.
    fn examine(
        &self,
        candidate: (SenderId, JobSeq, Stage, u32),
        now: u64,
        last: u64,
    ) -> Result<Option<Job>, Examined> {
        let (sender, seq, stage, len) = candidate;
        if u64::from(len) > MAX_FILE {
            return Err(Examined::Refused(FormatError::Limit));
        }
        let name = queue_name::file_name(&sender, seq, stage);
        let bytes = match self.fs.read(&name, MAX_FILE) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Err(Examined::Refused(FormatError::NameMismatch));
            }
            Err(error) => return Err(Examined::Io(error)),
        };
        let job = envelope::accept_job(
            &bytes,
            &self.identity.key,
            &self.audience(),
            now,
            JobSeq::try_new(last).ok(),
        )
        .map_err(Examined::Refused)?;
        envelope::check_name(&job, &sender, seq).map_err(Examined::Refused)?;
        Ok(Some(job))
    }

    /// The first sequence number from `from` up that no file of the sender has as a name, and that
    /// does not wrap (FS-04).
    fn first_free(entry: Option<&Sender>, from: u64) -> Result<JobSeq, BusError> {
        let mut seq = from;
        while entry.is_some_and(|sender| {
            sender.queued.contains_key(&seq) || sender.taken.contains_key(&seq)
        }) {
            seq = seq.checked_add(1).ok_or(FormatError::Limit)?;
        }
        if seq == u64::MAX {
            // The last number is never used, so that the counter above it always exists.
            return Err(FormatError::Limit.into());
        }
        Ok(JobSeq::try_new(seq)?)
    }

    fn audience(&self) -> Audience {
        Audience {
            vault: self.identity.vault,
            recipient: self.identity.recipient,
        }
    }

    fn apply(state: &mut State, changes: &[Change]) {
        for change in changes {
            match *change {
                Change::Take(sender, seq) => {
                    let entry = state.senders.entry(sender).or_default();
                    if let Some(len) = entry.queued.remove(&seq) {
                        entry.taken.insert(seq, Taken { len, leased: true });
                    }
                }
                Change::Offer(sender, seq) => {
                    if let Some(taken) = state
                        .senders
                        .get_mut(&sender)
                        .and_then(|entry| entry.taken.get_mut(&seq))
                    {
                        taken.leased = true;
                    }
                }
                Change::Drop(sender, seq) => {
                    let Some(entry) = state.senders.get_mut(&sender) else {
                        continue;
                    };
                    let len = entry
                        .queued
                        .remove(&seq)
                        .or_else(|| entry.taken.remove(&seq).map(|taken| taken.len));
                    if let Some(len) = len {
                        state.jobs = state.jobs.saturating_sub(1);
                        state.bytes = state.bytes.saturating_sub(u64::from(len));
                    }
                }
            }
        }
    }
}

impl<F: QueueFs, C: Clock> Bus for EmbeddedQueue<F, C> {
    fn publish(&self, batch: &[Publish]) -> Result<Vec<JobId>, BusError> {
        let mut state = self.state()?;
        if batch.is_empty() {
            return Ok(Vec::new());
        }
        let now = self.clock.now();
        let mut next: BTreeMap<SenderId, u64> = BTreeMap::new();
        let mut files: Vec<(String, Vec<u8>)> = Vec::with_capacity(batch.len());
        let mut ids = Vec::with_capacity(batch.len());
        for request in batch {
            if request.recipient != self.identity.recipient {
                return Err(FormatError::Audience.into());
            }
            if request.ttl_secs == 0 {
                return Err(FormatError::Schema.into());
            }
            let expires_at = now
                .checked_add(request.ttl_secs)
                .ok_or(FormatError::Limit)?;
            let entry = state.senders.get(&request.sender);
            let counter = next
                .entry(request.sender)
                .or_insert_with(|| entry.map_or(1, |sender| sender.next));
            let seq = Self::first_free(entry, *counter)?;
            *counter = seq.get().saturating_add(1);
            let job = Job::new(
                (request.sender, seq),
                (now, expires_at),
                (self.identity.vault, self.identity.recipient),
                (request.epoch, request.kind),
                request.payload.clone(),
            );
            let bytes = envelope::seal_job(&job, &self.identity.key)?;
            files.push((
                queue_name::file_name(&request.sender, seq, Stage::Temp),
                bytes,
            ));
            ids.push(JobId {
                sender: request.sender,
                seq,
            });
        }
        self.check_room(&state, &files, &next)?;
        let stored = (|| {
            self.fs.create_synced_many(&files)?;
            for id in &ids {
                let from = queue_name::file_name(&id.sender, id.seq, Stage::Temp);
                let to = queue_name::file_name(&id.sender, id.seq, Stage::Queued);
                self.fs.rename(&from, &to)?;
            }
            self.fs.sync_dir()
        })();
        if let Err(error) = stored {
            return Err(Self::fail(&mut state, error));
        }
        for (id, (_, bytes)) in ids.iter().zip(&files) {
            let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            let sender = state.senders.entry(id.sender).or_default();
            sender.queued.insert(id.seq.get(), len);
            sender.next = next.get(&id.sender).copied().unwrap_or(sender.next);
            state.jobs += 1;
            state.bytes += u64::from(len);
        }
        Ok(ids)
    }

    fn receive(&self, max: usize) -> Result<Received, BusError> {
        let mut state = self.state()?;
        let now = self.clock.now();
        let mut received = Received::default();
        let mut changes = Vec::new();
        let mut folder_changed = false;
        let mut served = state.cursor;
        // A read that fails ends the batch. It changes nothing on the disk, so the queue is not
        // stopped: the jobs of the batch so far are delivered, or, if there are none, the
        // error is returned, and the job is looked at again by the next call.
        let mut unread: Option<io::Error> = None;
        for (sender, seq, redelivery, len) in Self::plan(&state, max) {
            let previous = served;
            served = Some(sender);
            let entry = state.senders.get(&sender);
            // A job handed out again is held to the replay mark only; a queued one to every
            // sequence number the sender had accepted. The plan lists a sender's jobs in
            // ascending order, so the ones of this batch are below it and need no memory.
            let last = if redelivery {
                entry.map_or(0, |e| e.done)
            } else {
                entry.map_or(0, Sender::last)
            };
            let from_stage = if redelivery {
                Stage::Taken
            } else {
                Stage::Queued
            };
            match self.examine((sender, seq, from_stage, len), now, last) {
                Ok(Some(job)) => {
                    if redelivery {
                        changes.push(Change::Offer(sender, seq.get()));
                    } else {
                        let from = queue_name::file_name(&sender, seq, Stage::Queued);
                        let to = queue_name::file_name(&sender, seq, Stage::Taken);
                        if let Err(error) = self.fs.rename(&from, &to) {
                            return Err(Self::fail(&mut state, error));
                        }
                        folder_changed = true;
                        changes.push(Change::Take(sender, seq.get()));
                    }
                    received.deliveries.push(Delivery {
                        job,
                        token: AckToken::new(JobId { sender, seq }),
                        redelivered: redelivery,
                    });
                }
                Ok(None) => changes.push(Change::Drop(sender, seq.get())),
                Err(Examined::Refused(error)) => {
                    let name = queue_name::file_name(&sender, seq, from_stage);
                    if let Err(io) = self.fs.remove(&name) {
                        return Err(Self::fail(&mut state, io));
                    }
                    folder_changed = true;
                    changes.push(Change::Drop(sender, seq.get()));
                    received.refused.push(Refusal {
                        id: JobId { sender, seq },
                        error,
                    });
                }
                Err(Examined::Io(error)) => {
                    unread = Some(error);
                    served = previous;
                    break;
                }
            }
        }
        let synced = if folder_changed {
            self.fs.sync_dir()
        } else {
            Ok(())
        };
        if let Err(error) = synced {
            return Err(Self::fail(&mut state, error));
        }
        Self::apply(&mut state, &changes);
        state.cursor = served;
        match unread {
            Some(error) if received.deliveries.is_empty() && received.refused.is_empty() => {
                Err(error.into())
            }
            _ => Ok(received),
        }
    }

    fn acknowledge(&self, tokens: &[AckToken]) -> Result<(), BusError> {
        let mut state = self.state()?;
        let mut by_sender: BTreeMap<SenderId, BTreeSet<u64>> = BTreeMap::new();
        for token in tokens {
            let id = token.id();
            let leased = state
                .senders
                .get(&id.sender)
                .and_then(|entry| entry.taken.get(&id.seq.get()))
                .is_some_and(|taken| taken.leased);
            if !leased {
                return Err(BusError::UnknownDelivery);
            }
            by_sender.entry(id.sender).or_default().insert(id.seq.get());
        }
        // A job left behind below an acknowledged one would be at or below the replay mark after a
        // restart, and lost.
        for (sender, acked) in &by_sender {
            let highest = acked.last().copied().unwrap_or(0);
            let Some(entry) = state.senders.get(sender) else {
                return Err(BusError::UnknownDelivery);
            };
            if entry
                .taken
                .keys()
                .any(|seq| *seq < highest && !acked.contains(seq))
            {
                return Err(BusError::OutOfOrder);
            }
        }
        let mut old_marks = Vec::new();
        let mut removed = Vec::new();
        let done = (|| {
            for (sender, acked) in &by_sender {
                let highest = acked.last().copied().unwrap_or(0);
                for seq in acked {
                    let Ok(seq) = JobSeq::try_new(*seq) else {
                        continue;
                    };
                    let from = queue_name::file_name(sender, seq, Stage::Taken);
                    if seq.get() == highest {
                        let to = queue_name::file_name(sender, seq, Stage::Done);
                        self.fs.rename(&from, &to)?;
                    } else {
                        self.fs.remove(&from)?;
                    }
                }
                let before = state.senders.get(sender).map_or(0, |entry| entry.done);
                if let Ok(seq) = JobSeq::try_new(before) {
                    old_marks.push(queue_name::file_name(sender, seq, Stage::Done));
                }
            }
            self.fs.sync_dir()?;
            for name in &old_marks {
                self.fs.remove(name)?;
            }
            Ok::<(), io::Error>(())
        })();
        if let Err(error) = done {
            return Err(Self::fail(&mut state, error));
        }
        for (sender, acked) in &by_sender {
            let highest = acked.last().copied().unwrap_or(0);
            let entry = state.senders.entry(*sender).or_default();
            entry.done = highest;
            for seq in acked {
                if let Some(taken) = entry.taken.remove(seq) {
                    removed.push(u64::from(taken.len));
                }
            }
        }
        state.jobs = state.jobs.saturating_sub(removed.len());
        state.bytes = state.bytes.saturating_sub(removed.iter().sum());
        Ok(())
    }

    fn release(&self, tokens: &[AckToken]) -> Result<(), BusError> {
        let mut state = self.state()?;
        for token in tokens {
            let id = token.id();
            let leased = state
                .senders
                .get(&id.sender)
                .and_then(|entry| entry.taken.get(&id.seq.get()))
                .is_some_and(|taken| taken.leased);
            if !leased {
                return Err(BusError::UnknownDelivery);
            }
        }
        for token in tokens {
            let id = token.id();
            if let Some(taken) = state
                .senders
                .get_mut(&id.sender)
                .and_then(|entry| entry.taken.get_mut(&id.seq.get()))
            {
                taken.leased = false;
            }
        }
        Ok(())
    }
}

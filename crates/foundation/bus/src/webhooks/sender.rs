//! The delivery engine: every destination with its key, its outbox and its trust, driven by
//! one clock the caller injects.

use std::sync::atomic::{AtomicBool, Ordering};

use crypthix_crypto::hmac::hmac_sha256;
use crypthix_crypto::key::MacKey;

use super::body::{Format, render};
use super::notice::{Notice, NoticeKind, RawEvent, redact};
use super::outbox::{Outbox, OutboxStats};
use super::sign::sign;
use super::target::Target;
use super::transport::{Limits, Request, TlsTrust, send};

/// The most notices one destination sends in one [`Sender::tick`], so one busy destination
/// cannot hold up the others.
pub const MAX_PER_TICK: usize = 64;

/// Where a destination is and how it is written to.
#[derive(Clone, Debug)]
pub struct DestinationConfig {
    /// The destination's ID, which its key is derived from.
    pub id: [u8; 16],
    /// Where the notices are posted.
    pub target: Target,
    /// The shape of the body.
    pub format: Format,
}

/// One configured destination.
pub struct Destination {
    config: DestinationConfig,
    key: MacKey,
    trust: TlsTrust,
    outbox: Outbox,
}

impl Destination {
    /// A destination: `config`, signed with `key`, trusting `trust`, queued in `outbox`.
    #[must_use]
    pub fn new(config: DestinationConfig, key: MacKey, trust: TlsTrust, outbox: Outbox) -> Self {
        Self {
            config,
            key,
            trust,
            outbox,
        }
    }
}

/// What one tick did.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct TickReport {
    /// Notices delivered.
    pub delivered: u64,
    /// Tries that failed and will be repeated.
    pub retried: u64,
    /// Notices given up.
    pub dropped: u64,
    /// Outbox failures of the queue itself.
    pub queue_errors: u64,
}

/// One destination's counters, for `crypthix status`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DestinationStatus {
    /// The destination's ID.
    pub id: [u8; 16],
    /// Its outbox's counters, drops included.
    pub stats: OutboxStats,
}

/// All destinations.
pub struct Sender {
    destinations: Vec<Destination>,
    limits: Limits,
    closed: AtomicBool,
}

impl Sender {
    /// A sender for `destinations`, dialling under `limits`.
    #[must_use]
    pub fn new(destinations: Vec<Destination>, limits: Limits) -> Self {
        Self {
            destinations,
            limits,
            closed: AtomicBool::new(false),
        }
    }

    /// Makes every tick, now and later, send nothing more: a send already on the wire ends within
    /// its own time limit, and a closed sender never starts another (a lock, M-164). Queued
    /// notices stay in their outboxes for the next sender of the folder.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Whether [`Sender::close`] was called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// How many destinations there are.
    #[must_use]
    pub fn destination_count(&self) -> usize {
        self.destinations.len()
    }

    /// Redacts `event` and queues the notice at every destination; returns how many took it.
    /// A destination that is full counts the drop and the others are not affected.
    /// A test notice is bounded as [`Sender::notify_to`]'s is.
    pub fn notify(&self, event: &RawEvent) -> usize {
        let notice = redact(event);
        let test = notice.kind == NoticeKind::Test;
        self.destinations
            .iter()
            .filter(|destination| {
                if test {
                    destination.outbox.enqueue_test(&notice).is_ok()
                } else {
                    destination.outbox.enqueue(&notice).is_ok()
                }
            })
            .count()
    }

    /// Redacts `event` and queues the notice at the destination named `id` alone (`crypthix
    /// notify test`); returns 1, or 0 for no such destination, an outbox that has no spare room
    /// for a test (a test never takes the place of a real notice) or a failed one.
    pub fn notify_to(&self, id: &[u8; 16], event: &RawEvent) -> usize {
        let notice = redact(event);
        self.destinations
            .iter()
            .filter(|destination| destination.config.id == *id)
            .filter(|destination| destination.outbox.enqueue_test(&notice).is_ok())
            .count()
    }

    /// Tries the due notices of every destination at `now`. Each try is signed afresh with
    /// `now`, so a retry is never refused as stale.
    #[must_use]
    pub fn tick(&self, now: u64) -> TickReport {
        let mut report = TickReport::default();
        for index in 0..self.destinations.len() {
            let one = self.tick_destination(index, now);
            report.delivered += one.delivered;
            report.retried += one.retried;
            report.dropped += one.dropped;
            report.queue_errors += one.queue_errors;
        }
        report
    }

    /// Tries the due notices of destination `index` alone, so a caller can give each destination
    /// a thread and one that stalls delays no other. Destination 0's tick also tells the drops of
    /// all (M-162). An index past the last, and a closed sender, do nothing.
    #[must_use]
    pub fn tick_destination(&self, index: usize, now: u64) -> TickReport {
        let mut report = TickReport::default();
        if index == 0 && !self.is_closed() {
            self.report_drops(now);
        }
        if let Some(destination) = self.destinations.get(index) {
            self.tick_one(destination, now, &mut report);
        }
        report
    }

    /// Tells every destination what the outboxes dropped since the last tick, in one
    /// `outbox_drops` notice with the total (M-162). The notice is queued without counting a
    /// drop of its own, so a full outbox cannot make a drop of its drop notice forever; when no
    /// destination takes it, the counts are given back and the next tick tells again.
    fn report_drops(&self, now: u64) {
        let counts: Vec<u64> = self
            .destinations
            .iter()
            .map(|destination| destination.outbox.take_drop_report())
            .collect();
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return;
        }
        let mut raw = RawEvent::new(NoticeKind::OutboxDrops, now);
        raw.count = total;
        let notice = redact(&raw);
        let took = self
            .destinations
            .iter()
            .filter(|destination| destination.outbox.enqueue_report(&notice).is_ok())
            .count();
        if took == 0 {
            for (destination, count) in self.destinations.iter().zip(counts) {
                destination.outbox.restore_drop_report(count);
            }
        }
    }

    fn tick_one(&self, destination: &Destination, now: u64, report: &mut TickReport) {
        for _ in 0..MAX_PER_TICK {
            if self.is_closed() {
                return;
            }
            let pending = match destination.outbox.next(now) {
                Ok(Some(pending)) => pending,
                Ok(None) => return,
                Err(_) => {
                    report.queue_errors += 1;
                    return;
                }
            };
            let id = notice_id(&destination.key, pending.sequence(), &pending.notice);
            let body = render(&pending.notice, &id, destination.config.format);
            let headers = sign(&destination.key, &id, now, &body);
            let request = Request {
                target: &destination.config.target,
                headers: &headers,
                body: &body,
            };
            if send(&destination.trust, &request, self.limits).is_ok() {
                if destination.outbox.succeeded(&pending).is_err() {
                    report.queue_errors += 1;
                    return;
                }
                report.delivered += 1;
                continue;
            }
            match destination.outbox.failed(&pending, now) {
                Ok(super::outbox::Outcome::Retry(_)) => report.retried += 1,
                Ok(super::outbox::Outcome::Dropped) => report.dropped += 1,
                Err(_) => report.queue_errors += 1,
            }
            return;
        }
    }

    /// The counters of every destination.
    #[must_use]
    pub fn status(&self) -> Vec<DestinationStatus> {
        self.destinations
            .iter()
            .map(|destination| DestinationStatus {
                id: destination.config.id,
                stats: destination.outbox.stats(),
            })
            .collect()
    }
}

/// The id of a notice: the first 16 bytes of an HMAC under the destination's key of the notice's
/// sequence number and of the notice itself, so it is the same at every try and after a restart,
/// not guessable, and different for a different notice even where the queue took a sequence
/// number again after a lost mark (R-31 (4), (8)): a receiver that remembers ids (R-149) never
/// takes a new alert for the replay of an earlier one.
fn notice_id(key: &MacKey, sequence: u64, notice: &Notice) -> [u8; 16] {
    let mut text = b"notice-id".to_vec();
    text.extend_from_slice(&sequence.to_be_bytes());
    text.push(notice.kind.code());
    text.extend_from_slice(&notice.time.to_be_bytes());
    text.extend_from_slice(&notice.count.to_be_bytes());
    for program in &notice.programs {
        text.extend_from_slice(program);
    }
    text.extend_from_slice(&notice.incident.unwrap_or(u64::MAX).to_be_bytes());
    let tag = hmac_sha256(key, &text);
    let mut id = [0u8; 16];
    id.copy_from_slice(&tag.as_bytes()[..16]);
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(kind: NoticeKind, time: u64) -> Notice {
        redact(&RawEvent::new(kind, time))
    }

    #[test]
    fn an_id_is_stable_for_a_notice_and_differs_for_another_at_the_same_sequence() {
        // The queue can give a sequence number again after a lost replay mark (R-31 (4), (8));
        // a receiver that remembers ids must not take the new alert for the old one (R-149).
        let key = MacKey::from_bytes([9; 32]).expect("key");
        let freeze = notice(NoticeKind::FreezeVault, 1_700_000_000);
        assert_eq!(notice_id(&key, 7, &freeze), notice_id(&key, 7, &freeze));
        assert_ne!(
            notice_id(&key, 7, &freeze),
            notice_id(
                &key,
                7,
                &notice(NoticeKind::EmergencyRotation, 1_700_000_000)
            )
        );
        assert_ne!(
            notice_id(&key, 7, &freeze),
            notice_id(&key, 7, &notice(NoticeKind::FreezeVault, 1_700_000_001))
        );
        assert_ne!(notice_id(&key, 7, &freeze), notice_id(&key, 8, &freeze));
        let mut counted = freeze.clone();
        counted.count = 1;
        assert_ne!(notice_id(&key, 7, &freeze), notice_id(&key, 7, &counted));
        let mut with_incident = freeze.clone();
        with_incident.incident = Some(1);
        assert_ne!(
            notice_id(&key, 7, &freeze),
            notice_id(&key, 7, &with_incident)
        );
    }
}

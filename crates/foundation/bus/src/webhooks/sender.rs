//! The delivery engine: every destination with its key, its outbox and its trust, driven by
//! one clock the caller injects.

use crypthix_crypto::hmac::hmac_sha256;
use crypthix_crypto::key::MacKey;

use super::body::{Format, render};
use super::notice::{RawEvent, redact};
use super::outbox::{Outbox, OutboxStats};
use super::sign::sign;
use super::target::{AddrPolicy, Target};
use super::transport::{Request, Timeouts, TlsTrust, send};

/// The most notices one destination sends in one [`Sender::tick`], so one busy destination
/// cannot hold up the others.
pub const MAX_PER_TICK: usize = 64;

/// One configured destination.
pub struct Destination {
    id: [u8; 16],
    target: Target,
    format: Format,
    key: MacKey,
    trust: TlsTrust,
    outbox: Outbox,
}

impl Destination {
    /// A destination: where, in which format, signed with `key`, trusting `trust`, queued in
    /// `outbox`.
    #[must_use]
    pub fn new(
        (id, target, format): ([u8; 16], Target, Format),
        (key, trust): (MacKey, TlsTrust),
        outbox: Outbox,
    ) -> Self {
        Self {
            id,
            target,
            format,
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
    limits: (AddrPolicy, Timeouts),
}

impl Sender {
    /// A sender for `destinations`, dialling under `limits`.
    #[must_use]
    pub fn new(destinations: Vec<Destination>, limits: (AddrPolicy, Timeouts)) -> Self {
        Self {
            destinations,
            limits,
        }
    }

    /// Redacts `event` and queues the notice at every destination; returns how many took it.
    /// A destination that is full counts the drop and the others are not affected.
    #[expect(
        clippy::must_use_candidate,
        reason = "a producer need not read how many took it"
    )]
    pub fn notify(&self, event: &RawEvent) -> usize {
        let notice = redact(event);
        self.destinations
            .iter()
            .filter(|destination| destination.outbox.enqueue(&notice).is_ok())
            .count()
    }

    /// Tries the due notices of every destination at `now`. Each try is signed afresh with
    /// `now`, so a retry is never refused as stale.
    #[must_use]
    pub fn tick(&self, now: u64) -> TickReport {
        let mut report = TickReport::default();
        for destination in &self.destinations {
            self.tick_one(destination, now, &mut report);
        }
        report
    }

    fn tick_one(&self, destination: &Destination, now: u64, report: &mut TickReport) {
        for _ in 0..MAX_PER_TICK {
            let pending = match destination.outbox.next(now) {
                Ok(Some(pending)) => pending,
                Ok(None) => return,
                Err(_) => {
                    report.queue_errors += 1;
                    return;
                }
            };
            let id = notice_id(&destination.key, pending.sequence());
            let body = render(&pending.notice, &id, destination.format);
            let headers = sign(&destination.key, &id, now, &body);
            let request = Request {
                target: &destination.target,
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
                id: destination.id,
                stats: destination.outbox.stats(),
            })
            .collect()
    }
}

/// The id of a notice: the first 16 bytes of an HMAC of its sequence number under the
/// destination's key, so it is unique in the outbox, the same at every try and not guessable.
fn notice_id(key: &MacKey, sequence: u64) -> [u8; 16] {
    let mut text = b"notice-id".to_vec();
    text.extend_from_slice(&sequence.to_be_bytes());
    let tag = hmac_sha256(key, &text);
    let mut id = [0u8; 16];
    id.copy_from_slice(&tag.as_bytes()[..16]);
    id
}

//! The outbox of one destination: a first-in first-out queue on the embedded bus, bounded in
//! jobs and bytes, with retries that back off and a counter for everything it drops (M-31).
//!
//! One outbox for each destination, so a destination that is down holds up only its own
//! notices; the queue acknowledges in order, which is why the head is tried until it is
//! delivered or dropped.

use std::sync::Mutex;

use crypthix_types::cbor::{Document, Encoder, ItemKind, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, SenderId};

use super::notice::{MAX_PROGRAMS, Notice, NoticeKind, RawEvent, redact};
use crate::bus::{AckToken, Bus, BusError, Delivery, Publish};
use crate::job::JobKind;

/// How long a queued notice lives: a week, after which the queue itself removes it.
const TTL_SECS: u64 = 7 * 24 * 3_600;

/// The number of waiting notices at which a test notice is refused (see
/// [`Outbox::enqueue_test`]).
pub const TEST_ROOM: u64 = 16;

/// How a failed delivery is tried again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RetryPolicy {
    /// Seconds before the second try; each later wait doubles.
    pub base_secs: u64,
    /// The longest wait.
    pub cap_secs: u64,
    /// Tries in all; the notice is dropped after the last one fails.
    pub max_attempts: u32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            base_secs: 30,
            cap_secs: 900,
            max_attempts: 8,
        }
    }
}

/// What the outbox has dropped, and why. Nothing is dropped without one of these moving.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct DropCounts {
    /// Refused because the outbox was full.
    pub full: u64,
    /// Given up after the last try.
    pub attempts: u64,
    /// Stored but unreadable, or refused by the queue.
    pub corrupt: u64,
}

impl DropCounts {
    /// All of them.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.full + self.attempts + self.corrupt
    }
}

/// The outbox's counters, for `crypthix status`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct OutboxStats {
    /// Notices queued.
    pub queued: u64,
    /// Notices delivered.
    pub delivered: u64,
    /// Failed tries that will be repeated.
    pub retries: u64,
    /// Everything dropped since the daemon started.
    pub dropped: DropCounts,
}

/// The head of the outbox, due now.
#[derive(Debug)]
pub struct Pending {
    /// The notice.
    pub notice: Notice,
    /// The try this is, from 1.
    pub attempt: u32,
    token: AckToken,
}

impl Pending {
    /// The queue's sequence number of this notice: unique in its outbox and the same at every
    /// try and after a restart, so a receiver can tell a retry from a new notice.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.token.id().seq.get()
    }
}

/// What a failed try led to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// Try again at this time.
    Retry(u64),
    /// Given up; counted.
    Dropped,
}

/// Why a notice was not queued.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NotQueued;

/// Who publishes to whom, and at which epoch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Route {
    /// The publisher.
    pub sender: SenderId,
    /// The one who takes the notices off the queue.
    pub recipient: SenderId,
    /// The epoch the jobs are published at.
    pub epoch: Epoch,
}

/// The outbox of one destination.
pub struct Outbox {
    bus: Box<dyn Bus>,
    route: Route,
    policy: RetryPolicy,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    stats: OutboxStats,
    reported: u64,
    head: Option<Head>,
}

struct Head {
    delivery: Delivery,
    notice: Notice,
    attempts: u32,
    next_at: u64,
}

impl Outbox {
    /// An outbox over `bus`, publishing from `sender` to `recipient` at `epoch`.
    #[must_use]
    pub fn new(bus: Box<dyn Bus>, route: Route, policy: RetryPolicy) -> Self {
        Self {
            bus,
            route,
            policy,
            state: Mutex::new(State::default()),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // A poisoned lock is a bug elsewhere; the counters inside are still plain numbers.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Queues a notice.
    ///
    /// # Errors
    ///
    /// [`NotQueued`] when the outbox is full or failed; the drop is counted.
    pub fn enqueue(&self, notice: &Notice) -> Result<(), NotQueued> {
        let result = self.publish(notice);
        if result.is_err() {
            // Full, or a queue that stopped after an I/O error: either way the notice is gone.
            self.state().stats.dropped.full += 1;
        }
        result
    }

    /// Queues a test notice (`crypthix notify test`) only while fewer than [`TEST_ROOM`] notices
    /// wait, so tests can never hold more than that many of the outbox's places and never take
    /// the room a real notice needs. A refusal is not counted as a drop: a test is not an alert.
    ///
    /// # Errors
    ///
    /// [`NotQueued`] when that many notices already wait, or the outbox is full or failed.
    pub fn enqueue_test(&self, notice: &Notice) -> Result<(), NotQueued> {
        let waiting = {
            let stats = self.state().stats;
            stats
                .queued
                .saturating_sub(stats.delivered)
                .saturating_sub(stats.dropped.attempts)
                .saturating_sub(stats.dropped.corrupt)
        };
        if waiting >= TEST_ROOM {
            return Err(NotQueued);
        }
        self.publish(notice)
    }

    /// Queues the notice about drops. A refusal is not counted as a drop, so telling the owner
    /// of drops never makes more of them.
    ///
    /// # Errors
    ///
    /// [`NotQueued`] when the outbox is full or failed.
    pub fn enqueue_report(&self, notice: &Notice) -> Result<(), NotQueued> {
        self.publish(notice)
    }

    fn publish(&self, notice: &Notice) -> Result<(), NotQueued> {
        let Route {
            sender,
            recipient,
            epoch,
        } = self.route;
        let payload = encode_notice(notice).map_err(|_| NotQueued)?;
        let request = Publish::new(
            (sender, recipient),
            (JobKind::Alert, epoch),
            TTL_SECS,
            payload,
        );
        self.bus.publish(&[request]).map_err(|_| NotQueued)?;
        self.state().stats.queued += 1;
        Ok(())
    }

    /// The head, if it is due at `now`.
    ///
    /// # Errors
    ///
    /// A [`BusError`] of the queue.
    pub fn next(&self, now: u64) -> Result<Option<Pending>, BusError> {
        let mut state = self.state();
        loop {
            if state.head.is_none() {
                let received = self.bus.receive(1)?;
                state.stats.dropped.corrupt += u64::try_from(received.refused.len()).unwrap_or(0);
                let Some(delivery) = received.deliveries.into_iter().next() else {
                    return Ok(None);
                };
                if let Ok(notice) = decode_notice(&delivery.job.payload) {
                    state.head = Some(Head {
                        delivery,
                        notice,
                        attempts: 0,
                        next_at: 0,
                    });
                } else {
                    // Authenticated but not a notice: removed and counted, never a wedge.
                    self.bus.acknowledge(&[delivery.token])?;
                    state.stats.dropped.corrupt += 1;
                    continue;
                }
            }
            let Some(head) = state.head.as_ref() else {
                return Ok(None);
            };
            if head.next_at > now {
                return Ok(None);
            }
            return Ok(Some(Pending {
                notice: head.notice.clone(),
                attempt: head.attempts + 1,
                token: head.delivery.token,
            }));
        }
    }

    /// The head was delivered.
    ///
    /// # Errors
    ///
    /// A [`BusError`] of the queue.
    pub fn succeeded(&self, pending: &Pending) -> Result<(), BusError> {
        let mut state = self.state();
        self.bus.acknowledge(&[pending.token])?;
        state.head = None;
        state.stats.delivered += 1;
        Ok(())
    }

    /// The try failed.
    ///
    /// # Errors
    ///
    /// A [`BusError`] of the queue.
    pub fn failed(&self, pending: &Pending, now: u64) -> Result<Outcome, BusError> {
        let mut state = self.state();
        if pending.attempt >= self.policy.max_attempts {
            self.bus.acknowledge(&[pending.token])?;
            state.head = None;
            state.stats.dropped.attempts += 1;
            return Ok(Outcome::Dropped);
        }
        let doubling = 1u64.checked_shl(pending.attempt - 1).unwrap_or(u64::MAX);
        let wait = self
            .policy
            .base_secs
            .saturating_mul(doubling)
            .min(self.policy.cap_secs);
        let next_at = now.saturating_add(wait);
        if let Some(head) = state.head.as_mut() {
            head.attempts = pending.attempt;
            head.next_at = next_at;
        }
        state.stats.retries += 1;
        Ok(Outcome::Retry(next_at))
    }

    /// The counters.
    #[must_use]
    pub fn stats(&self) -> OutboxStats {
        self.state().stats
    }

    /// The drops since the last call, once: what the `outbox_drops` notice carries.
    #[must_use]
    pub fn take_drop_report(&self) -> u64 {
        let mut state = self.state();
        let total = state.stats.dropped.total();
        let new = total - state.reported;
        state.reported = total;
        new
    }

    /// Gives back `count` drops that [`take_drop_report`](Self::take_drop_report) handed out and
    /// that no notice carried, so the next report tells them.
    pub fn restore_drop_report(&self, count: u64) {
        let mut state = self.state();
        state.reported = state.reported.saturating_sub(count);
    }
}

/// The payload of a stored notice: a map `{1: kind, 2: time, 3: count, 4: [program hashes],
/// 5: incident}`.
///
/// # Errors
///
/// A [`FormatError`] for a notice the encoder's limits do not hold, which a notice from
/// [`redact`] never is: the outbox counts such a notice as dropped.
pub fn encode_notice(notice: &Notice) -> Result<Vec<u8>, FormatError> {
    if notice.programs.len() > MAX_PROGRAMS {
        return Err(FormatError::Limit);
    }
    let mut encoder = Encoder::new();
    let written = encoder.map(|map| {
        map.entry(1, |e| {
            e.uint(u64::from(notice.kind.code()));
            Ok(())
        })?;
        map.entry(2, |e| {
            e.uint(notice.time);
            Ok(())
        })?;
        map.entry(3, |e| {
            e.uint(notice.count);
            Ok(())
        })?;
        map.entry(4, |e| {
            e.array(|a| {
                for program in &notice.programs {
                    a.bytes(program);
                }
                Ok(())
            })
        })?;
        if let Some(incident) = notice.incident {
            map.entry(5, |e| {
                e.uint(incident);
                Ok(())
            })?;
        }
        Ok(())
    });
    written.and_then(|()| encoder.finish(&Limits::FORMAT_0))
}

/// The notice of a stored payload.
///
/// # Errors
///
/// A [`FormatError`] for anything but a well-formed notice.
pub fn decode_notice(payload: &[u8]) -> Result<Notice, FormatError> {
    let document = Document::parse(payload, &Limits::FORMAT_0)?;
    if document.root().kind()? != ItemKind::Map {
        return Err(FormatError::Schema);
    }
    let mut map = document.root().map()?;
    let kind = NoticeKind::from_code(map.required(1)?.uint()?).ok_or(FormatError::Schema)?;
    let mut raw = RawEvent::new(kind, map.required(2)?.uint()?);
    raw.count = map.required(3)?.uint()?;
    for program in map.required(4)?.array()? {
        if raw.programs.len() == MAX_PROGRAMS {
            return Err(FormatError::Limit);
        }
        raw.programs.push(program?.bytes_exact::<32>()?);
    }
    raw.incident = map.optional(5)?.map(|item| item.uint()).transpose()?;
    map.finish()?;
    Ok(redact(&raw))
}

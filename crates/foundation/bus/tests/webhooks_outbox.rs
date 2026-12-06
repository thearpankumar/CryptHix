//! The outbox: order, retries with backoff, bounds, drops that are counted, restarts.

mod common;

use std::sync::Arc;

use common::{Shared, SimFs, TestClock, id, open_with, recipient};
use crypthix_bus::QueueLimits;
use crypthix_bus::webhooks::notice::{Notice, NoticeKind, RawEvent, redact};
use crypthix_bus::webhooks::outbox::{
    Outbox, Outcome, RetryPolicy, Route, TEST_ROOM, decode_notice, encode_notice,
};
use crypthix_types::id::Epoch;

fn notice(n: u64) -> Notice {
    let mut raw = RawEvent::new(NoticeKind::GuardAlert, 1_000 + n);
    raw.count = n;
    raw.programs = vec![[u8::try_from(n % 200).expect("small"); 32]];
    raw.incident = Some(n);
    redact(&raw)
}

fn outbox(fs: &Arc<SimFs>, clock: &TestClock, limits: QueueLimits, policy: RetryPolicy) -> Outbox {
    let (queue, _) = open_with(Shared(fs.clone()), clock, limits).expect("opens");
    Outbox::new(
        Box::new(queue),
        Route {
            sender: id(0x51),
            recipient: recipient(),
            epoch: Epoch::try_new(1).expect("epoch"),
        },
        policy,
    )
}

fn policy() -> RetryPolicy {
    RetryPolicy {
        base_secs: 10,
        cap_secs: 60,
        max_attempts: 4,
    }
}

#[test]
fn a_payload_round_trips_and_a_bad_one_is_refused_without_a_panic() {
    let n = notice(3);
    assert_eq!(
        decode_notice(&encode_notice(&n).expect("encodes")).expect("decodes"),
        n
    );
    let bare = redact(&RawEvent::new(NoticeKind::Test, 9));
    assert_eq!(
        decode_notice(&encode_notice(&bare).expect("encodes")).expect("decodes"),
        bare
    );
    // A kind outside the list, a short hash, nine hashes and a non-map are all refused.
    for bad in [
        vec![0xa1, 0x01, 0x18, 0x63],
        vec![
            0xa4, 0x01, 0x01, 0x02, 0x01, 0x03, 0x00, 0x04, 0x81, 0x41, 0x00,
        ],
        vec![0x01],
        vec![],
        vec![0xff; 40],
    ] {
        assert!(decode_notice(&bad).is_err(), "{bad:?}");
    }
    // Eight hashes decode; nine are over the bound.
    let with = |count: usize| {
        let mut payload = vec![
            0xa4,
            0x01,
            0x01,
            0x02,
            0x00,
            0x03,
            0x00,
            0x04,
            0x80 + u8::try_from(count).expect("small"),
        ];
        for _ in 0..count {
            payload.extend_from_slice(&[0x58, 0x20]);
            payload.extend_from_slice(&[1; 32]);
        }
        payload
    };
    assert_eq!(decode_notice(&with(8)).expect("eight").programs.len(), 8);
    assert!(decode_notice(&with(9)).is_err());
}

#[test]
fn a_notice_the_format_cannot_hold_is_refused_at_the_door_and_counted() {
    // A notice with nine programs cannot come from `redact`, but a producer inside the crate
    // could build one: it must not be queued as an empty payload that later reads as corrupt.
    let mut big = notice(1);
    big.programs = vec![[1; 32]; 9];
    assert_eq!(
        encode_notice(&big),
        Err(crypthix_types::format_error::FormatError::Limit)
    );
    big.programs.truncate(8);
    assert!(encode_notice(&big).is_ok());
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(5_000);
    let outbox = outbox(&fs, &clock, QueueLimits::new(16, 1 << 20, 4), policy());
    let mut nine = notice(1);
    nine.programs = vec![[1; 32]; 9];
    assert!(outbox.enqueue(&nine).is_err());
    let stats = outbox.stats();
    assert_eq!(
        (stats.queued, stats.dropped.full, stats.dropped.corrupt),
        (0, 1, 0)
    );
    assert!(outbox.next(5_000).expect("reads").is_none());
}

#[test]
fn notices_are_delivered_in_order_and_counted() {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(5_000);
    let outbox = outbox(&fs, &clock, QueueLimits::new(16, 1 << 20, 4), policy());
    for n in 1..=3 {
        outbox.enqueue(&notice(n)).expect("queued");
    }
    for n in 1..=3 {
        let pending = outbox.next(5_000).expect("reads").expect("due");
        assert_eq!(pending.notice, notice(n));
        assert_eq!(pending.attempt, 1);
        outbox.succeeded(&pending).expect("acknowledged");
    }
    assert!(outbox.next(5_000).expect("reads").is_none());
    let stats = outbox.stats();
    assert_eq!(
        (stats.queued, stats.delivered, stats.dropped.total()),
        (3, 3, 0)
    );
}

#[test]
fn a_failed_head_waits_with_a_doubling_capped_backoff_then_is_dropped_and_counted() {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(5_000);
    let outbox = outbox(&fs, &clock, QueueLimits::new(16, 1 << 20, 4), policy());
    outbox.enqueue(&notice(1)).expect("queued");
    outbox.enqueue(&notice(2)).expect("queued");
    let mut now = 5_000;
    let mut waits = Vec::new();
    for attempt in 1..=4u32 {
        let pending = outbox.next(now).expect("reads").expect("due");
        assert_eq!((pending.notice.count, pending.attempt), (1, attempt));
        match outbox.failed(&pending, now).expect("recorded") {
            Outcome::Retry(at) => {
                waits.push(at - now);
                assert!(
                    outbox.next(at - 1).expect("reads").is_none(),
                    "not before it is due"
                );
                now = at;
            }
            Outcome::Dropped => assert_eq!(attempt, 4, "dropped only after the last try"),
        }
    }
    assert_eq!(waits, [10, 20, 40], "10, doubling");
    let stats = outbox.stats();
    assert_eq!(stats.retries, 3);
    assert_eq!(stats.dropped.attempts, 1);
    // The notice behind it is next, untouched.
    let pending = outbox.next(now).expect("reads").expect("due");
    assert_eq!((pending.notice.count, pending.attempt), (2, 1));
}

#[test]
fn the_wait_never_passes_its_cap() {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(1);
    let policy = RetryPolicy {
        base_secs: 40,
        cap_secs: 60,
        max_attempts: 6,
    };
    let outbox = outbox(&fs, &clock, QueueLimits::new(16, 1 << 20, 4), policy);
    outbox.enqueue(&notice(1)).expect("queued");
    let mut now = 1;
    for _ in 0..5 {
        let pending = outbox.next(now).expect("reads").expect("due");
        let Outcome::Retry(at) = outbox.failed(&pending, now).expect("recorded") else {
            panic!("tries remain");
        };
        assert!(at - now <= 60);
        now = at;
    }
}

#[test]
fn a_flood_fills_a_fixed_outbox_and_every_refusal_is_counted() {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(5_000);
    let outbox = outbox(&fs, &clock, QueueLimits::new(8, 1 << 20, 4), policy());
    let mut refused = 0;
    for n in 0..1_000 {
        if outbox.enqueue(&notice(n)).is_err() {
            refused += 1;
        }
    }
    assert_eq!(refused, 992);
    let stats = outbox.stats();
    assert_eq!((stats.queued, stats.dropped.full), (8, 992));
    assert_eq!(outbox.take_drop_report(), 992);
    assert_eq!(outbox.take_drop_report(), 0, "reported once");
    // The oldest are the ones kept, in order.
    let first = outbox.next(5_000).expect("reads").expect("due");
    assert_eq!(first.notice.count, 0);
}

#[test]
fn a_flood_of_tests_never_takes_more_than_its_room_and_leaves_the_rest_to_real_notices() {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(5_000);
    let limit = usize::try_from(TEST_ROOM).expect("small") * 4;
    let outbox = outbox(&fs, &clock, QueueLimits::new(limit, 1 << 20, 4), policy());
    let test = redact(&RawEvent::new(NoticeKind::Test, 1_000));
    let taken = (0..1_000)
        .filter(|_| outbox.enqueue_test(&test).is_ok())
        .count();
    assert_eq!(taken as u64, TEST_ROOM, "tests stop at their room");
    let stats = outbox.stats();
    assert_eq!(stats.dropped.full, 0, "a refused test is not a drop");
    // Every other place is still there for real notices.
    let real = (0..1_000)
        .filter(|n| outbox.enqueue(&notice(*n)).is_ok())
        .count();
    assert_eq!(
        real,
        limit - taken,
        "the real notices fill what the tests left"
    );
    // Delivered tests make room again, and a waiting real notice counts as waiting too.
    let head = outbox.next(5_000).expect("reads").expect("due");
    outbox.succeeded(&head).expect("acknowledges");
    assert!(outbox.enqueue(&notice(2_000)).is_ok());
    assert!(
        outbox.enqueue_test(&test).is_err(),
        "tests wait while a room's worth of notices wait, whatever they are"
    );
}

/// How many of the notices of [`notice`] (all of one size for a count under 24) an outbox
/// holds with `max_bytes` of room.
fn held_with(max_bytes: u64) -> u64 {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(5_000);
    let outbox = outbox(&fs, &clock, QueueLimits::new(1_000, max_bytes, 4), policy());
    for n in 0..20 {
        let _ = outbox.enqueue(&notice(n));
    }
    let stats = outbox.stats();
    assert_eq!(
        stats.queued + stats.dropped.full,
        20,
        "every notice is counted"
    );
    stats.queued
}

#[test]
fn the_byte_bound_holds_at_exactly_its_value_and_one_below() {
    // The size of one job, found by asking for the least room that holds one.
    let one = (1..2_000)
        .find(|room| held_with(*room) == 1)
        .expect("a size");
    assert_eq!(held_with(one - 1), 0);
    for jobs in [2, 5, 19] {
        assert_eq!(held_with(jobs * one), jobs, "room for exactly {jobs}");
        assert_eq!(
            held_with(jobs * one - 1),
            jobs - 1,
            "one byte short of {jobs}"
        );
    }
}

#[test]
fn a_restart_keeps_what_was_not_delivered() {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(5_000);
    {
        let outbox = outbox(&fs, &clock, QueueLimits::new(16, 1 << 20, 4), policy());
        outbox.enqueue(&notice(1)).expect("queued");
        outbox.enqueue(&notice(2)).expect("queued");
        let pending = outbox.next(5_000).expect("reads").expect("due");
        outbox.succeeded(&pending).expect("acknowledged");
        let _unacknowledged = outbox.next(5_000).expect("reads").expect("due");
    }
    let outbox = outbox_again(&fs, &clock);
    let pending = outbox.next(5_000).expect("reads").expect("due");
    assert_eq!(pending.notice, notice(2), "redelivered, and 1 is not");
}

fn outbox_again(fs: &Arc<SimFs>, clock: &TestClock) -> Outbox {
    outbox(fs, clock, QueueLimits::new(16, 1 << 20, 4), policy())
}

#[test]
fn drops_are_counted_by_cause_and_reported_once() {
    let fs = Arc::new(SimFs::new());
    let clock = TestClock::at(5_000);
    let outbox = outbox(&fs, &clock, QueueLimits::new(2, 1 << 20, 4), policy());
    assert_eq!(
        outbox.take_drop_report(),
        0,
        "nothing dropped, nothing said"
    );
    for n in 0..5 {
        let _ = outbox.enqueue(&notice(n));
    }
    assert_eq!(outbox.take_drop_report(), 3);
    assert_eq!(outbox.take_drop_report(), 0, "said once");
    // A report that no notice carried is given back and told with the next drops.
    let _ = outbox.enqueue(&notice(9));
    outbox.restore_drop_report(3);
    assert_eq!(outbox.take_drop_report(), 4);
}

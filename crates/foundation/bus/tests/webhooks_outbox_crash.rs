//! A crash at every step of the outbox's writes, on a disk that loses what was not synced
//! (M-44): a notice that was queued is delivered after the restart unless its delivery was
//! acknowledged, and one that was acknowledged is never sent again.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::{IMAGES, Shared, SimFs, TestClock, id, open_with, recipient};
use crypthix_bus::QueueLimits;
use crypthix_bus::webhooks::notice::{Notice, NoticeKind, RawEvent, redact};
use crypthix_bus::webhooks::outbox::{Outbox, RetryPolicy, Route};
use crypthix_testkit::for_each_case;
use crypthix_types::id::Epoch;

fn notice(n: u64) -> Notice {
    let mut raw = RawEvent::new(NoticeKind::GuardAlert, 1_000 + n);
    raw.count = n;
    redact(&raw)
}

fn outbox(fs: &Arc<SimFs>, clock: &TestClock) -> Option<Outbox> {
    let (queue, _) = open_with(Shared(fs.clone()), clock, QueueLimits::new(16, 1 << 20, 4)).ok()?;
    Some(Outbox::new(
        Box::new(queue),
        Route {
            sender: id(0x51),
            recipient: recipient(),
            epoch: Epoch::try_new(1).expect("epoch"),
        },
        RetryPolicy::default(),
    ))
}

#[derive(Default, Debug)]
struct Seen {
    queued: BTreeSet<u64>,
    /// Notices whose acknowledgement was called; one cut short may or may not have landed.
    ack_called: BTreeSet<u64>,
    acknowledged: BTreeSet<u64>,
}

/// Queues four, delivers two, leaves a third taken and not acknowledged, queues a fifth.
fn workload(fs: &Arc<SimFs>, clock: &TestClock) -> Seen {
    let mut seen = Seen::default();
    let _ = (|| -> Option<()> {
        let outbox = outbox(fs, clock)?;
        for n in 1..=4 {
            outbox.enqueue(&notice(n)).ok()?;
            seen.queued.insert(n);
        }
        for _ in 0..2 {
            let pending = outbox.next(5_000).ok()??;
            seen.ack_called.insert(pending.notice.count);
            outbox.succeeded(&pending).ok()?;
            seen.acknowledged.insert(pending.notice.count);
        }
        let _open = outbox.next(5_000).ok()??;
        outbox.enqueue(&notice(5)).ok()?;
        seen.queued.insert(5);
        Some(())
    })();
    seen
}

#[test]
fn a_crash_at_every_step_loses_no_queued_notice_and_repeats_no_delivered_one() {
    let clock = TestClock::at(5_000);
    let dry = Arc::new(SimFs::new());
    let finished = workload(&dry, &clock);
    assert_eq!(
        finished.queued.len(),
        5,
        "the dry run goes through: {finished:?}"
    );
    let total = dry.ops();
    assert!(total > 20, "{total} steps");
    let images = u64::try_from(IMAGES.len()).expect("small");
    for_each_case((total + 1) * images, |case| {
        let steps = case / images;
        let image = IMAGES[usize::try_from(case % images).unwrap_or(0)];
        let disk = Arc::new(SimFs::new());
        disk.crash_after(steps);
        let seen = workload(&disk, &clock);
        let survivor = Arc::new(disk.image(image));
        verify(&seen, &survivor, &clock).map_err(|message| {
            format!("crash after {steps} of {total} steps, {image:?}: {message}")
        })
    })
    .expect("every crash point leaves a sound outbox");
}

fn verify(seen: &Seen, disk: &Arc<SimFs>, clock: &TestClock) -> Result<(), String> {
    let outbox = outbox(disk, clock).ok_or("a restart did not open")?;
    let mut sent = Vec::new();
    while let Some(pending) = outbox.next(5_000).map_err(|e| format!("next: {e}"))? {
        sent.push(pending.notice.count);
        outbox
            .succeeded(&pending)
            .map_err(|e| format!("succeeded: {e}"))?;
    }
    let unique: BTreeSet<u64> = sent.iter().copied().collect();
    if unique.len() != sent.len() {
        return Err(format!(
            "a notice was sent twice after the restart: {sent:?}"
        ));
    }
    if sent.windows(2).any(|pair| pair[0] > pair[1]) {
        return Err(format!("the order was lost: {sent:?}"));
    }
    for n in &seen.queued {
        if !unique.contains(n) && !seen.ack_called.contains(n) {
            return Err(format!("notice {n} was queued and lost"));
        }
    }
    for n in &seen.acknowledged {
        if unique.contains(n) {
            return Err(format!(
                "notice {n} was sent again after its acknowledgement returned"
            ));
        }
    }
    if outbox.stats().dropped.total() != 0 {
        return Err(format!("a restart dropped notices: {:?}", outbox.stats()));
    }
    Ok(())
}

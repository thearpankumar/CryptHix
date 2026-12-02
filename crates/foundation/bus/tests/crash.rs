//! A crash at every step of enqueue, take and acknowledge, on a disk that loses what was not
//! synced (M-44, FS-86, T-101, M-52): each job is afterwards queued or done, never lost and never run again
//! once its acknowledgement returned, and no sequence number comes back.
//!
//! "Run" means what the queue can tell: a job is delivered, and an acknowledged job is never
//! delivered again. Delivery is at-least-once: a job delivered and not yet acknowledged when the
//! machine dies is delivered again, marked redelivered, because the queue cannot know whether its
//! effect happened; the receiver's idempotence (FS-86) carries that.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use common::{IMAGES, Shared, SimFs, TestClock, request};
use crypthix_bus::{AckToken, Bus, JobId, QueueLimits};
use crypthix_testkit::for_each_case;

/// What the workload saw succeed before the crash.
#[derive(Default, Debug)]
struct Seen {
    /// Payload number to the job's name, for every job whose publish returned.
    published: BTreeMap<u8, JobId>,
    delivered: BTreeSet<u8>,
    acknowledged: BTreeSet<u8>,
    /// Jobs of an acknowledgement that was called: it may have been cut short after it made
    /// some of them done, which is allowed, since the receiver had asked for it.
    ack_called: BTreeSet<u8>,
    /// Jobs of a publish that was in progress when the crash came.
    attempted: BTreeSet<u8>,
}

fn publish(queue: &dyn Bus, seen: &mut Seen, batch: &[(u8, u8)]) -> Option<()> {
    let requests: Vec<_> = batch.iter().map(|(s, n)| request(*s, *n)).collect();
    seen.attempted.extend(batch.iter().map(|(_, n)| *n));
    let ids = queue.publish(&requests).ok()?;
    for ((_, n), id) in batch.iter().zip(ids) {
        seen.published.insert(*n, id);
    }
    Some(())
}

fn take(queue: &dyn Bus, seen: &mut Seen, max: usize) -> Option<Vec<(u8, AckToken)>> {
    let received = queue.receive(max).ok()?;
    let mut out = Vec::new();
    for delivery in received.deliveries {
        let n = delivery.job.payload[2];
        seen.delivered.insert(n);
        out.push((n, delivery.token));
    }
    Some(out)
}

fn ack(queue: &dyn Bus, seen: &mut Seen, jobs: &[(u8, AckToken)]) -> Option<()> {
    let tokens: Vec<AckToken> = jobs.iter().map(|(_, t)| *t).collect();
    seen.ack_called.extend(jobs.iter().map(|(n, _)| *n));
    queue.acknowledge(&tokens).ok()?;
    seen.acknowledged.extend(jobs.iter().map(|(n, _)| *n));
    Some(())
}

/// Two senders, a batch, a take, an acknowledgement, another take left open, and more jobs.
fn workload(fs: &Arc<SimFs>, clock: &TestClock) -> Seen {
    let mut seen = Seen::default();
    let _ = (|| -> Option<()> {
        let (queue, _) =
            common::open_with(Shared(fs.clone()), clock, QueueLimits::default()).ok()?;
        publish(&queue, &mut seen, &[(1, 1), (2, 2), (1, 3)])?;
        publish(&queue, &mut seen, &[(1, 4)])?;
        let first = take(&queue, &mut seen, 3)?;
        ack(&queue, &mut seen, &first)?;
        let open_job = take(&queue, &mut seen, 1)?;
        publish(&queue, &mut seen, &[(2, 5)])?;
        let again = take(&queue, &mut seen, 5)?;
        // Hand one back and take it again, then acknowledge the lot.
        queue.release(&[open_job[0].1]).ok()?;
        let back = take(&queue, &mut seen, 5)?;
        let all: Vec<_> = open_job.iter().copied().chain(again).chain(back).collect();
        let mut unique: BTreeMap<u8, AckToken> = BTreeMap::new();
        for (n, token) in all {
            unique.insert(n, token);
        }
        let jobs: Vec<_> = unique.into_iter().collect();
        ack(&queue, &mut seen, &jobs)?;
        Some(())
    })();
    seen
}

#[test]
fn a_crash_at_every_step_loses_nothing_and_runs_nothing_twice() {
    let clock = TestClock::at(1_000);
    let dry = Arc::new(SimFs::new());
    let finished = workload(&dry, &clock);
    assert_eq!(
        finished.acknowledged.len(),
        5,
        "the dry run goes through: {finished:?}"
    );
    let total = dry.ops();
    assert!(total > 40, "{total} steps");
    let cases = (total + 1) * IMAGES.len() as u64;
    for_each_case(cases, |case| {
        let steps = case / IMAGES.len() as u64;
        let image = IMAGES[usize::try_from(case % IMAGES.len() as u64).unwrap_or(0)];
        let disk = Arc::new(SimFs::new());
        disk.crash_after(steps);
        let seen = workload(&disk, &clock);
        let survivor = Arc::new(disk.image(image));
        verify(&seen, &survivor, &clock).map_err(|message| {
            format!("crash after {steps} of {total} steps, {image:?}: {message}")
        })
    })
    .expect("every crash point leaves a sound queue");
}

fn verify(seen: &Seen, disk: &Arc<SimFs>, clock: &TestClock) -> Result<(), String> {
    let (queue, _) = common::open_with(Shared(disk.clone()), clock, QueueLimits::default())
        .map_err(|error| format!("a restart did not open: {error}"))?;
    let mut drained: Vec<(u8, bool)> = Vec::new();
    let mut tokens = Vec::new();
    loop {
        let received = queue.receive(100).map_err(|e| format!("receive: {e}"))?;
        if let Some(refusal) = received.refused.first() {
            return Err(format!("a job was refused after a crash: {refusal:?}"));
        }
        if received.deliveries.is_empty() {
            break;
        }
        for delivery in received.deliveries {
            drained.push((delivery.job.payload[2], delivery.redelivered));
            tokens.push(delivery.token);
        }
    }
    let ran: BTreeSet<u8> = drained.iter().map(|(n, _)| *n).collect();
    if ran.len() != drained.len() {
        return Err(format!("a job was delivered twice: {drained:?}"));
    }
    for n in seen.published.keys() {
        if !ran.contains(n) && !seen.acknowledged.contains(n) && !seen.ack_called.contains(n) {
            return Err(format!(
                "job {n} was lost: published and neither done nor queued"
            ));
        }
    }
    for n in &seen.acknowledged {
        if ran.contains(n) {
            return Err(format!(
                "job {n} was delivered again after its acknowledgement returned"
            ));
        }
    }
    for n in &ran {
        if !seen.attempted.contains(n) {
            return Err(format!("job {n} was never published"));
        }
    }
    for (n, redelivered) in &drained {
        if seen.delivered.contains(n) && !redelivered {
            return Err(format!(
                "job {n} was delivered before and not marked redelivered"
            ));
        }
    }
    // Acknowledge everything: the folder holds one replay mark for each sender and no more.
    queue
        .acknowledge(&tokens)
        .map_err(|e| format!("acknowledge: {e}"))?;
    for name in disk.names() {
        if name.rsplit_once('.').is_none_or(|(_, e)| e != "done") {
            return Err(format!("{name} is left in an empty queue"));
        }
    }
    if disk.names().len() > 2 {
        return Err(format!(
            "more than one mark for a sender: {:?}",
            disk.names()
        ));
    }
    // No sequence number comes back: a new job of each sender is above every one that was
    // delivered or acknowledged before.
    let fresh = queue
        .publish(&[request(1, 20), request(2, 21)])
        .map_err(|e| format!("publish after restart: {e}"))?;
    for (n, id) in &seen.published {
        if !(seen.delivered.contains(n) || seen.acknowledged.contains(n)) {
            continue;
        }
        let new = fresh
            .iter()
            .find(|f| f.sender == id.sender)
            .ok_or("sender")?;
        if new.seq <= id.seq {
            return Err(format!(
                "sequence number {} of {:?} came back",
                id.seq, id.sender
            ));
        }
    }
    Ok(())
}

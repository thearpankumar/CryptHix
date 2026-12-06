//! Measurement (E17 target): checking the pending changes at each hourly step adds at most 1 ms
//! for 64 pending changes. The target is the check alone: the delay of each change against both
//! counters. The tick commit that goes with it, one root and one log entry, is a commit's own
//! cost (R-75) and has no target of its own; it is timed once and printed.
//!
//! Run with `cargo bench -p crypthix-snapshot --bench pending_check` (a release build). A vault
//! gets 64 snapshots and a pending delete for each, and then the timer's step with no tick (the
//! check alone, nothing is committed) is timed over many calls. Prints the measurements and
//! exits non-zero when the target is missed. Not measured yet: this is run at the end of the
//! phase, with the other long measurements.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::fs;
use std::time::{Duration, Instant};

use crypthix_snapshot::TICK_SECS;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::lock::{Approver, Presence, request_delete, timer_step};
use crypthix_vault::snapshot::create;

use common::{NOW, Session, make, scratch};

const PENDING: u64 = 64;
const CALLS: usize = 1000;
/// The target: at most this long for one check.
const LIMIT: Duration = Duration::from_millis(1);

fn main() {
    let root = scratch("pendingcheck");
    let made = make(&root);
    let mut session = Session::open(&made);
    let who = Approver {
        presence: Presence::Passphrase,
        uid: 1000,
        program: [0; 32],
    };
    for n in 1..=PENDING {
        create(
            &mut session.opened,
            &session.lock,
            &session.backend,
            &session.fs,
            NOW + n,
            SnapshotOrigin::Hand,
        )
        .expect("a snapshot");
    }
    for n in 1..=PENDING {
        request_delete(
            &mut session.opened,
            &session.lock,
            &session.backend,
            &session.fs,
            NOW + 100 + n,
            n,
            &who,
        )
        .expect("a request");
    }
    let mut times = Vec::with_capacity(CALLS);
    for _ in 0..CALLS {
        let start = Instant::now();
        let step = timer_step(
            &mut session.opened,
            &session.lock,
            &session.backend,
            &session.fs,
            NOW + 200,
            false,
        )
        .expect("a step");
        times.push(start.elapsed());
        assert!(!step.ticked && step.applied.is_empty(), "nothing is due");
    }
    times.sort();
    let median = times[times.len() / 2];
    let worst = times[times.len() - 1];
    println!("check of {PENDING} pending changes: median {median:?}, worst {worst:?} of {CALLS}");
    println!("target: the median at most {LIMIT:?}");
    // The step that commits the tick (nothing is ready, so only the tick and its log entry).
    let start = Instant::now();
    let step = timer_step(
        &mut session.opened,
        &session.lock,
        &session.backend,
        &session.fs,
        NOW + 200 + TICK_SECS,
        true,
    )
    .expect("a tick step");
    let commit = start.elapsed();
    assert!(step.ticked && step.applied.is_empty(), "only the tick");
    println!("the tick commit with {PENDING} pending changes: {commit:?} (no target: a commit)");
    drop(session);
    let _ = fs::remove_dir_all(&root);
    if median > LIMIT {
        println!("target MISSED");
        std::process::exit(1);
    }
    println!("target met");
}

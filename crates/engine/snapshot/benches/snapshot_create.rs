//! Measurement (E11 target 1): creating a snapshot of a vault of 100,000 files takes at most
//! 50 ms, and the bytes written are the same for 1,000 and for 100,000 files and at most 1 MiB:
//! a snapshot is a signed record that names one root, not a copy of the tree.
//!
//! Run with `cargo bench -p crypthix-snapshot --bench snapshot_create` (a release build, a few
//! minutes: the vault of 100,000 files is written first, in commits of 20,000). Prints the
//! measurement and exits non-zero when a target is missed. Not measured yet: this is run at the
//! end of the phase, with the other long measurements.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::fs;
use std::time::{Duration, Instant};

use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::snapshot::create;

use common::{Made, NOW, Session, fill, make, scratch};

const SMALL: usize = 1_000;
const LARGE: usize = 100_000;
const ROUNDS: u64 = 5;
const TIME_LIMIT: Duration = Duration::from_millis(50);
const BYTES_LIMIT: u64 = 1 << 20;
/// "The same": the larger vault may write at most this many percent more bytes.
const SAME_PERCENT: u64 = 5;

/// Times `ROUNDS` creates on top of a vault of `files` files; returns the median time and the
/// bytes written by one create (the most of the rounds).
fn measure(name: &str, files: usize) -> (Duration, u64) {
    let root = scratch(name);
    let made: Made = make(&root);
    fill(&made, files, 16, NOW);
    let mut session = Session::open(&made);
    let mut times = Vec::new();
    let mut most = 0;
    for round in 0..ROUNDS {
        let before = session.backend.written().0;
        let start = Instant::now();
        create(
            &mut session.opened,
            &session.lock,
            &session.backend,
            &session.fs,
            NOW + 1 + round,
            SnapshotOrigin::Hand,
        )
        .expect("a snapshot");
        times.push(start.elapsed());
        most = most.max(session.backend.written().0 - before);
    }
    drop(session);
    let _ = fs::remove_dir_all(&root);
    times.sort();
    (times[times.len() / 2], most)
}

fn main() {
    let (small_time, small_bytes) = measure("snapcreate-small", SMALL);
    let (large_time, large_bytes) = measure("snapcreate-large", LARGE);
    println!("{SMALL} files: {small_time:?}, {small_bytes} bytes written");
    println!(
        "{LARGE} files: {large_time:?} (target at most {TIME_LIMIT:?}), {large_bytes} bytes written (target at most {BYTES_LIMIT})"
    );
    let mut missed = false;
    if large_time > TIME_LIMIT {
        println!("target 1 (time) MISSED");
        missed = true;
    }
    if large_bytes > BYTES_LIMIT {
        println!("target 1 (bytes, at most 1 MiB) MISSED");
        missed = true;
    }
    if large_bytes * 100 > small_bytes * (100 + SAME_PERCENT) {
        println!("target 1 (the same bytes for 1,000 and 100,000 files) MISSED");
        missed = true;
    }
    if missed {
        std::process::exit(1);
    }
    println!("target 1 met");
}

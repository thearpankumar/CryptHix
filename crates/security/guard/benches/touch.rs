//! Measurement: the guard adds at most 20 microseconds at the median to a touch of a file when it
//! tracks 10,000 programs (A7). A touch is what the decider does for every request that names a
//! path: hash the path, count the touch against the program's baseline and, for a read or a
//! change, check the canaries. Run with `cargo bench -p crypthix-guard --bench touch` (release
//! build); prints the measurement and exits non-zero when the target is missed.
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

use std::time::Instant;

use crypthix_guard::{Guard, Subject, Touch};

const TARGET_NANOS: u128 = 20_000;
const IDENTITIES: u64 = 10_000;
const TOUCHES: usize = 200_000;

fn subject(n: u64) -> Subject {
    let mut program = [0_u8; 32];
    program[..8].copy_from_slice(&n.to_be_bytes());
    Subject {
        program,
        device: 1,
        inode: n,
        start_ticks: 1,
        tree: None,
    }
}

fn main() {
    let mut guard = Guard::new();
    // A few canaries, as a vault has.
    let canaries: Vec<[u8; 32]> = (0..24_u8)
        .map(|n| Guard::hash_of(format!("canary/{n}").as_bytes()))
        .collect();
    guard.set_canaries(&canaries);
    let mut now = 1_800_000_000_u64;
    // Every program has touched something, so each has a baseline.
    for n in 0..IDENTITIES {
        let _ = guard.touch(subject(n), &Guard::hash_of(b"warm"), Touch::Read, now);
    }
    let paths: Vec<Vec<u8>> = (0..64)
        .map(|n| format!("project/src/module{n}/file.rs").into_bytes())
        .collect();
    let mut times: Vec<u128> = Vec::with_capacity(TOUCHES);
    for i in 0..TOUCHES {
        let n = u64::try_from(i).unwrap_or(0) % IDENTITIES;
        let path = &paths[i % paths.len()];
        let touch = if i % 3 == 0 {
            Touch::Write
        } else {
            Touch::Read
        };
        if i % 50_000 == 0 {
            now += 61;
        }
        let started = Instant::now();
        let hash = Guard::hash_of(path);
        let alert = guard.touch(subject(n), &hash, touch, now);
        times.push(started.elapsed().as_nanos());
        std::hint::black_box(alert);
    }
    times.sort_unstable();
    let median = times[times.len() / 2];
    println!(
        "a touch with {IDENTITIES} tracked programs: median {median} ns, p99 {} ns",
        times[times.len() * 99 / 100]
    );
    // A flood of new programs with the table full: each one at the cap evicts a batch, so the
    // cost of the scan is shared and the median of a touch of a new program is measured too.
    let mut flood: Vec<u128> = Vec::with_capacity(TOUCHES);
    let base = IDENTITIES + 1_000_000;
    for i in 0..TOUCHES {
        let n = base + u64::try_from(i).unwrap_or(0);
        now += u64::from(i % 20_000 == 0);
        let started = Instant::now();
        let alert = guard.touch(
            subject(n),
            &Guard::hash_of(&paths[i % paths.len()]),
            Touch::Read,
            now,
        );
        flood.push(started.elapsed().as_nanos());
        std::hint::black_box(alert);
    }
    flood.sort_unstable();
    let flood_median = flood[flood.len() / 2];
    println!(
        "a touch of a new program with the table full: median {flood_median} ns, p99 {} ns",
        flood[flood.len() * 99 / 100]
    );
    for (what, got) in [("tracked", median), ("new", flood_median)] {
        if got > TARGET_NANOS {
            println!("MISSED ({what}): the median must be at most 20 microseconds, was {got} ns");
            std::process::exit(1);
        }
    }
}

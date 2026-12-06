//! Measurement: the response playbook adds at most 5 microseconds at the median to the guard's
//! work on one signal when it tracks 10,000 identities (A8). The step is what the decider does
//! for each alert the guard raises (the level, the throttle and freeze bookkeeping, the budget)
//! and for the gate every request passes. Run with `cargo bench -p crypthix-guard --bench
//! playbook_step` (release build); prints the measurement and exits non-zero when the target is
//! missed.
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

use std::time::Instant;

use crypthix_guard::playbook::{Config, Op, Playbook};
use crypthix_guard::{Alert, Crossing, Signal, Subject};

const TARGET_NANOS: u128 = 5_000;
const IDENTITIES: u64 = 10_000;
const STEPS: usize = 200_000;

fn key(n: u64) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out[..8].copy_from_slice(&n.to_be_bytes());
    out
}

fn alert(n: u64, score: u32) -> Alert {
    Alert {
        crossing: Crossing {
            subject: Subject {
                program: key(n),
                device: 1,
                inode: n,
                start_ticks: 1,
                tree: None,
            },
            signal: Signal::MassWrites,
            score,
            immediate: false,
        },
        at: 0,
        suppressed: 0,
        learning: false,
    }
}

fn main() {
    let mut playbook = Playbook::new(Config::default());
    let now = 1_800_000_000_u64;
    // 10,000 identities the playbook tracks: each one throttled once, so the table is full.
    for n in 0..IDENTITIES {
        playbook.on_alert(&alert(n, 160), now);
    }
    let mut steps: Vec<u128> = Vec::with_capacity(STEPS);
    for i in 0..STEPS {
        let n = u64::try_from(i).unwrap_or(0) % IDENTITIES;
        // An alert that stays an alert and a gate for the request: the per-signal step.
        let signal = alert(n, 100);
        let started = Instant::now();
        let actions = playbook.on_alert(&signal, now + 1);
        let gate = playbook.gate(None, key(n), Op::Write, false, now + 1);
        steps.push(started.elapsed().as_nanos());
        std::hint::black_box((actions, gate));
    }
    steps.sort_unstable();
    let median = steps[steps.len() / 2];
    println!(
        "a playbook step with {IDENTITIES} tracked identities: median {median} ns, p99 {} ns \
         (target {TARGET_NANOS} ns)",
        steps[steps.len() * 99 / 100]
    );
    if median > TARGET_NANOS {
        println!("MISSED: the median is over the target");
        std::process::exit(1);
    }
}

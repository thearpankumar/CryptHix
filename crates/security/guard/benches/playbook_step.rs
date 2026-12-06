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

fn alert(n: u64, score: u32, immediate: bool) -> Alert {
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
            immediate,
        },
        at: 0,
        suppressed: 0,
        learning: false,
        context: false,
    }
}

/// The scores of the three kinds of step: an alert that stays one (below the throttle score),
/// a throttle and a freeze (past the freeze score, held back by the budget most of the time).
const KINDS: [(&str, u32); 3] = [("alert", 100), ("throttle", 160), ("freeze", 300)];

fn main() {
    let mut playbook = Playbook::new(Config::default());
    let base = 1_800_000_000_u64;
    // 10,000 identities the playbook tracks: each one throttled once, two of them frozen and
    // lifted again so that the table holds quiet periods too.
    for n in 0..IDENTITIES {
        playbook.on_alert(&alert(n, 160, false), base);
    }
    for n in 0..2 {
        playbook.on_alert(&alert(n, 0, true), base);
        playbook.unfreeze_tree(&key(n), base);
    }
    let mut steps: [Vec<u128>; 3] = std::array::from_fn(|_| Vec::with_capacity(STEPS));
    for i in 0..STEPS {
        let n = u64::try_from(i).unwrap_or(0) % IDENTITIES;
        // The clock moves a second every 20 steps, so the throttles end and the pruning scan of
        // the whole table, the budget window and the rethrottling all happen inside the
        // measured steps.
        let now = base + u64::try_from(i / 20).unwrap_or(0);
        let kind = i % KINDS.len();
        let signal = alert(n, KINDS[kind].1, false);
        let started = Instant::now();
        let actions = playbook.on_alert(&signal, now);
        let gate = playbook.gate(None, key(n), Op::Write, false, now);
        steps[kind].push(started.elapsed().as_nanos());
        std::hint::black_box((actions, gate));
    }
    let mut missed = false;
    for ((name, _), times) in KINDS.iter().zip(&mut steps) {
        times.sort_unstable();
        let median = times[times.len() / 2];
        println!(
            "a {name} step with {IDENTITIES} tracked identities: median {median} ns, p99 {} ns, \
             max {} ns (target {TARGET_NANOS} ns at the median)",
            times[times.len() * 99 / 100],
            times[times.len() - 1]
        );
        missed |= median > TARGET_NANOS;
    }
    if missed {
        println!("MISSED: a median is over the target");
        std::process::exit(1);
    }
}

//! Measurement: a request the decider answered before, from a process it already resolved, is
//! answered from its cache in at most 50 microseconds at the median (R-85); a first request,
//! which resolves the caller and walks the policy, is printed beside it. Run with `cargo bench
//! -p crypthixd --bench decider_cache` (release build); prints the measurement and exits
//! non-zero when the target is missed. The caller is this process with its real parents.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

use std::time::Instant;

use crypthix_fs::decision::{Caller, Decision, Operation, Verdict};
use crypthix_policy::rules::Policy;
use crypthixd::policy::PolicyDecision;

const TARGET_MICROS: u128 = 50;

fn main() {
    // With no rule the secret paths are denied by the built-in classes: a `Deny` is cacheable,
    // an `Ask` (the ordinary paths) never is.
    let decision = PolicyDecision::new(Policy::default()).expect("resolver");
    let who = Caller {
        pid: std::process::id(),
        uid: rustix::process::geteuid().as_raw(),
        gid: rustix::process::getegid().as_raw(),
    };
    let path: &[u8] = b"project/.env";
    let first = Instant::now();
    assert_eq!(decision.decide(&who, path, Operation::Read), Verdict::Deny);
    let first = first.elapsed().as_micros();
    let mut times: Vec<u128> = (0..20_000)
        .map(|_| {
            let started = Instant::now();
            let verdict = decision.decide(&who, path, Operation::Read);
            let took = started.elapsed().as_nanos();
            assert_eq!(verdict, Verdict::Deny);
            took
        })
        .collect();
    times.sort_unstable();
    let median = times[times.len() / 2];
    let stats = decision.cache_stats();
    println!(
        "first request {first} us; cached: median {median} ns, p99 {} ns; {} hits, {} misses",
        times[times.len() * 99 / 100],
        stats.hits,
        stats.misses
    );
    if stats.hits < 19_000 {
        println!("MISSED: the requests were not answered from the cache");
        std::process::exit(1);
    }
    if median / 1000 > TARGET_MICROS {
        println!("MISSED: the median must be at most {TARGET_MICROS} microseconds");
        std::process::exit(1);
    }
}

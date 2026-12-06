//! Target 1: resolving a cached identity (pidfd, start-time checks, cache hit) takes a median of
//! at most 50 µs and a p99 of at most 500 µs over 10,000 lookups.
//!
//! The caller is a child `sleep`, resolved once with `resolve_shared` and then 10,000 times: each
//! lookup is a hit of the cache of resolved callers, which reads the caller's start, parent,
//! image, executable, users and tracer again through the descriptors it holds and checks that
//! every parent still runs (a full read of every file follows each 250 ms; the lookups are
//! spaced 100 µs apart so that several of those full reads fall inside the run). Before the speed
//! item the bench called `resolve`, which reads every `/proc` file of the caller and of each of
//! its parents twice (it never uses that cache, and the daemon never calls it for a request):
//! that full resolution is still timed and printed (median 1.5 ms through 7 parents, measured on
//! 2026-12-06), and has no target.
//! The line on standard error gives the machine, its load and the result; the exit status is
//! non-zero when a target is missed. Run it with `cargo bench -p crypthix-policy --bench
//! identity_lookup` on a quiet machine, in a release build; it is not part of `cargo test`.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use crypthix_policy::identity::Resolver;

const LOOKUPS: usize = 10_000;
const MEDIAN_LIMIT: Duration = Duration::from_micros(50);
const P99_LIMIT: Duration = Duration::from_micros(500);

fn main() -> ExitCode {
    let mut child = Command::new("sleep")
        .arg("120")
        .env_remove("LD_LIBRARY_PATH")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    // The child may still be in the middle of `exec`; a refusal then is the resolver working.
    let mut resolver = Resolver::new().unwrap();
    let mut warmed = false;
    for _ in 0..1000 {
        if resolver.resolve(pid).is_ok() {
            warmed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(warmed, "the child could not be resolved");
    let mut times = Vec::with_capacity(LOOKUPS);
    let depth = resolver.resolve(pid).unwrap().ancestors.len();
    let mut shared = Resolver::new().unwrap();
    shared.resolve_shared(pid).unwrap();
    assert_eq!(
        shared.stats().live_hits,
        0,
        "the first lookup is a full one"
    );
    for _ in 0..LOOKUPS {
        let start = Instant::now();
        let identity = shared.resolve_shared(pid).unwrap();
        times.push(start.elapsed());
        std::hint::black_box(identity);
        // Requests arrive spread out: over the 1.5 s or so of the run the cache reads the whole
        // chain again every 250 ms, which a tight loop of 0.2 s would never reach.
        std::thread::sleep(Duration::from_micros(100));
    }
    let mut full = Vec::new();
    for _ in 0..1000 {
        let start = Instant::now();
        let identity = resolver.resolve(pid).unwrap();
        full.push(start.elapsed());
        std::hint::black_box(identity);
    }
    full.sort_unstable();
    assert_eq!(
        shared.stats().live_hits,
        LOOKUPS as u64,
        "every timed lookup must be a hit of the cache of resolved callers"
    );
    eprintln!(
        "identity_lookup: full resolution through {depth} parents (no target): median {:?}",
        full[full.len() / 2]
    );
    child.kill().unwrap();
    child.wait().unwrap();
    times.sort_unstable();
    let median = times[LOOKUPS / 2];
    let p99 = times[LOOKUPS * 99 / 100];
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    eprintln!(
        "identity_lookup: median {median:?} (limit {MEDIAN_LIMIT:?}), p99 {p99:?} (limit {P99_LIMIT:?}), slowest {:?} (a full recheck), cache {:?}; {cpus} CPUs, load {}",
        times[LOOKUPS - 1],
        shared.stats(),
        load.trim()
    );
    if median <= MEDIAN_LIMIT && p99 <= P99_LIMIT {
        ExitCode::SUCCESS
    } else {
        eprintln!("identity_lookup: TARGET MISSED");
        ExitCode::FAILURE
    }
}

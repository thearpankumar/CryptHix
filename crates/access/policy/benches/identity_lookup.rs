//! Target 1: resolving a cached identity (pidfd, start-time checks, cache hit) takes a median of
//! at most 50 µs and a p99 of at most 500 µs over 10,000 lookups.
//!
//! The caller is a child `sleep`, resolved once to fill the hash cache and then 10,000 times.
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
    for _ in 0..LOOKUPS {
        let start = Instant::now();
        let identity = resolver.resolve(pid).unwrap();
        times.push(start.elapsed());
        std::hint::black_box(identity);
    }
    child.kill().unwrap();
    child.wait().unwrap();
    times.sort_unstable();
    let median = times[LOOKUPS / 2];
    let p99 = times[LOOKUPS * 99 / 100];
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    eprintln!(
        "identity_lookup: median {median:?} (limit {MEDIAN_LIMIT:?}), p99 {p99:?} (limit {P99_LIMIT:?}), cache {:?}; {cpus} CPUs, load {}",
        resolver.stats(),
        load.trim()
    );
    if median <= MEDIAN_LIMIT && p99 <= P99_LIMIT {
        ExitCode::SUCCESS
    } else {
        eprintln!("identity_lookup: TARGET MISSED");
        ExitCode::FAILURE
    }
}

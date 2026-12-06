//! Target: a request that meets an answer already given adds a median of at most 20 µs to a
//! file-system request.
//!
//! What the prompt layer adds to a request is building the subject (program, process tree, path,
//! operation) and looking it up among the answers. The table is as full as it can be (1,024
//! allow-once grants and 1,024 remembered denials) and the grant that matches is the last one, so
//! this is the worst lookup, not a typical one. The caller's identity is resolved before the
//! prompt layer is reached, and that cost belongs to the identity target, not to this one. Run it
//! with `cargo bench -p crypthix-policy --bench prompt_cached`; it exits non-zero when the target
//! is missed.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_policy::prompts::{
    MAX_DENIED, MAX_ONCE, PromptQueue, Request, Resolution, Subject, TreeMember,
};

const LOOKUPS: usize = 200_000;
const MEDIAN_LIMIT: Duration = Duration::from_micros(20);

fn subject(number: u32, path: &[u8]) -> Subject {
    let byte = u8::try_from(number % 251).unwrap();
    Subject {
        uid: 1000,
        pid: 2000 + number,
        start_ticks: u64::from(number),
        program: [byte; 32],
        exe_path: b"/usr/bin/some-program".to_vec(),
        tree: (0..4)
            .map(|n| TreeMember {
                program: [n; 32],
                pid: 10 + u32::from(n),
                start_ticks: 1,
            })
            .collect(),
        path: path.to_vec(),
        operation: 5,
        changed: Vec::new(),
    }
}

fn main() -> ExitCode {
    let queue = PromptQueue::new();
    // Grants and denials, each opened as a prompt and answered, until both tables are full.
    for number in 0..u32::try_from(MAX_ONCE).unwrap() {
        let wanted = subject(number, format!("src/file{number}.rs").as_bytes());
        let Request::Pending(id) = queue.request(&wanted, 0) else {
            panic!("a prompt opens");
        };
        queue.resolve(id, 1000, Resolution::Allow, 0).unwrap();
    }
    for number in 0..u32::try_from(MAX_DENIED).unwrap() {
        let wanted = subject(10_000 + number, format!("secrets/key{number}").as_bytes());
        let Request::Pending(id) = queue.request(&wanted, 0) else {
            panic!("a prompt opens");
        };
        queue.resolve(id, 1000, Resolution::Deny, 0).unwrap();
    }
    let last = u32::try_from(MAX_ONCE).unwrap() - 1;
    let path = format!("src/file{last}.rs");
    let mut times = Vec::with_capacity(LOOKUPS);
    for _ in 0..LOOKUPS {
        let start = Instant::now();
        let wanted = subject(last, path.as_bytes());
        let answer = queue.check(&wanted, 1_000);
        times.push(start.elapsed());
        assert_eq!(answer, Some(Request::Granted), "the grant is found");
    }
    times.sort_unstable();
    let median = times[LOOKUPS / 2];
    let p99 = times[LOOKUPS * 99 / 100];
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    eprintln!(
        "prompt_cached: median {median:?} (limit {MEDIAN_LIMIT:?}), p99 {p99:?}, \
         {MAX_ONCE} grants and {MAX_DENIED} denials, {cpus} CPUs, load {}",
        load.trim()
    );
    if median <= MEDIAN_LIMIT {
        ExitCode::SUCCESS
    } else {
        eprintln!("prompt_cached: TARGET MISSED");
        ExitCode::FAILURE
    }
}

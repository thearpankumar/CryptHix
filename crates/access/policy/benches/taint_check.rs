//! Target: the taint check of a secret read takes a median of at most 20 µs.
//!
//! The book holds as many projects as a record can name (16), each with a full list of changed
//! files, and the read is in the last of them, so the check walks every project and builds the
//! line for the prompt. Run it with `cargo bench -p crypthix-policy --bench taint_check`; it
//! exits non-zero when the target is missed. It is not part of the fast suite. Last measured
//! 2026-12-06: median 1.76 µs, met.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_log::MAX_TAINT_PROJECTS;
use crypthix_policy::rules::NormalPath;
use crypthix_policy::taint::{MAX_LISTED_FILES, TaintBook};

const CHECKS: usize = 200_000;
const MEDIAN_LIMIT: Duration = Duration::from_micros(20);

fn main() -> ExitCode {
    let mut book = TaintBook::new(2);
    for project in 0..MAX_TAINT_PROJECTS {
        for file in 0..MAX_LISTED_FILES {
            let path =
                NormalPath::parse(format!("work/p{project}/src/f{file}.rs").as_bytes()).unwrap();
            let _ = book.mark(&path);
        }
    }
    let secret =
        NormalPath::parse(format!("work/p{}/.env", MAX_TAINT_PROJECTS - 1).as_bytes()).unwrap();
    let mut times = Vec::with_capacity(CHECKS);
    for _ in 0..CHECKS {
        let start = Instant::now();
        let tainted = book.is_tainted(&secret);
        let listed = book.changed(&secret);
        times.push(start.elapsed());
        assert!(
            tainted && listed.files.len() == MAX_LISTED_FILES,
            "the project is tainted"
        );
    }
    times.sort_unstable();
    let median = times[CHECKS / 2];
    let p99 = times[CHECKS * 99 / 100];
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    eprintln!(
        "taint_check: median {median:?} (limit {MEDIAN_LIMIT:?}), p99 {p99:?}, \
         {MAX_TAINT_PROJECTS} projects of {MAX_LISTED_FILES} files, load {}",
        load.trim()
    );
    if median <= MEDIAN_LIMIT {
        ExitCode::SUCCESS
    } else {
        eprintln!("taint_check: TARGET MISSED");
        ExitCode::FAILURE
    }
}

//! Target: 10,000 denials in one minute write at most 100 log entries.
//!
//! The denials come from many programs and many paths, the worst shape for aggregation, and are
//! spread over a minute that starts at the worst place: the middle of a window, so that the
//! minute meets two windows. Each summary the aggregator hands over is one entry of the log
//! (the key holder writes one entry for each), so the number of summaries is the number of
//! entries; the counts must add up to every denial. Run it with `cargo bench -p crypthix-policy
//! --bench deny_storm`; it exits non-zero when the target is missed.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]

use std::process::ExitCode;

use crypthix_policy::denylog::{Denial, DenyAggregator, WINDOW_SECS};

const DENIALS: u32 = 10_000;
const ENTRY_LIMIT: usize = 100;

fn main() -> ExitCode {
    let aggregator = DenyAggregator::new();
    let start = 5_000 * WINDOW_SECS + WINDOW_SECS / 2;
    for n in 0..DENIALS {
        let program = u8::try_from(n % 200).unwrap_or(0);
        let path = u8::try_from(n / 200 % 250).unwrap_or(0);
        let at = start + u64::from(n) * 60 / u64::from(DENIALS);
        aggregator.record(
            &Denial {
                program: [program; 32],
                path: [path; 32],
                operation: 1 + u8::try_from(n % 5).unwrap_or(0),
                tree: &[],
            },
            at,
        );
    }
    let entries = aggregator.drain(start + 10 * WINDOW_SECS);
    let counted: u64 = entries.iter().map(|e| e.count).sum::<u64>() + aggregator.lost();
    eprintln!(
        "deny_storm: {DENIALS} denials in one minute made {} entries (limit {ENTRY_LIMIT}), \
         counted {counted}",
        entries.len()
    );
    if entries.len() <= ENTRY_LIMIT && counted == u64::from(DENIALS) {
        ExitCode::SUCCESS
    } else {
        eprintln!("deny_storm: TARGET MISSED");
        ExitCode::FAILURE
    }
}

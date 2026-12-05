//! Measurement (E12 target 2): `crypthix log --verify` of 100,000 entries takes at most 2 seconds.
//! Run with `cargo bench -p crypthix-log --bench verify_time` (release build); the chain is built
//! straight through the production append in segments of 4,000 entries, then the whole chain is
//! checked (every signature, seal, link and count) and timed. Prints the measurement and exits
//! non-zero when the target is missed.
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(2);

fn main() {
    let built = common::build();
    let start = Instant::now();
    let report = built
        .log()
        .verify_chain(built.head, None, &mut |_| {})
        .expect("the chain verifies");
    let took = start.elapsed();
    assert_eq!(report.entries, common::ENTRIES, "every entry was checked");
    println!(
        "verified {} entries in {} segments: {took:?} (target at most {LIMIT:?})",
        report.entries, report.segments
    );
    if took > LIMIT {
        println!("target 2 MISSED");
        std::process::exit(1);
    }
    println!("target 2 met");
}

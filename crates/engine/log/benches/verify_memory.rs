//! Measurement (E12 target 3): verifying a log of 100,000 entries takes at most 64 MiB of memory,
//! because the chain is streamed one segment at a time and never loaded whole. Run with
//! `cargo bench -p crypthix-log --bench verify_memory` (release build, Linux). The resident set
//! before the check (the memory backend holds the segments themselves) is taken, the kernel's
//! peak counter is reset, the chain is verified, and the growth of the peak above the baseline is
//! the memory of the check. Prints the measurement and exits non-zero when the target is missed.
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]
#![cfg(target_os = "linux")]

mod common;

use std::fs;

const LIMIT_KIB: u64 = 64 * 1024;

fn status_kib(field: &str) -> u64 {
    fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .expect("the field")
}

fn main() {
    let built = common::build();
    // "5" resets the peak resident set (`VmHWM`) of this process to its current size.
    fs::write("/proc/self/clear_refs", "5").expect("the peak counter is reset");
    let before = status_kib("VmRSS:");
    let report = built
        .log()
        .verify_chain(built.head, None, &mut |_| {})
        .expect("the chain verifies");
    let grown = status_kib("VmHWM:").saturating_sub(before);
    assert_eq!(report.entries, common::ENTRIES, "every entry was checked");
    println!(
        "verified {} entries: peak {} KiB above {before} KiB at the start (target at most {LIMIT_KIB} KiB)",
        report.entries, grown
    );
    if grown > LIMIT_KIB {
        println!("target 3 MISSED");
        std::process::exit(1);
    }
    println!("target 3 met");
}

//! Measurement (E12 target 2): `crypthix log --verify` of 100,000 entries takes at most 2
//! seconds. Run with `cargo bench -p crypthix-log --bench verify_time` (release build); the chain
//! is built straight through the production append in segments of 4,000 entries, then the whole
//! chain is checked (every signature, seal, link and count) and timed. Prints the measurement
//! and exits non-zero when the target is missed.
//!
//! Measured in review on the development machine: 5.5 s, 55 microseconds an entry (a strict
//! Ed25519 verification, which cannot be batched (FS-14), an HKDF and CX-AEAD open into protected
//! memory and the CBOR decoding), so the target is missed there until the maintainer decides
//! between a faster check and a restated target.
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::time::{Duration, Instant};

use crypthix_testkit::MemoryBackend;

const LIMIT: Duration = Duration::from_secs(2);

fn main() {
    let material = common::Material::new();
    let backend = MemoryBackend::new();
    let head = material.build(&backend);
    let lookup = material.lookup();
    let log = material.log(&backend, &lookup);
    let start = Instant::now();
    let report = log
        .verify_chain(head, None, &mut |_| {})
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

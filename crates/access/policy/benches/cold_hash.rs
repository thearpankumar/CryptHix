//! Target 4: a cold hash of a 50 MiB binary runs at least at 500 MiB/s.
//!
//! The file is written, then read with `hash_executable`, the call a first lookup of a binary
//! makes, three times; the best time counts, since the first read may go to the disk and the
//! target is about hashing a file the machine has read before. Run it with `cargo bench -p
//! crypthix-policy --bench cold_hash`; it exits non-zero when the target is missed.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::fs::{self, File};
use std::process::ExitCode;
use std::time::Instant;

use crypthix_policy::identity::hash_executable;

const SIZE: usize = 50 << 20;
const MIB_PER_SECOND: f64 = 500.0;

fn main() -> ExitCode {
    let dir = std::env::temp_dir().join(format!("chx-policy-hash-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("binary");
    // Bytes that do not repeat in a way the hash could shortcut.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let content: Vec<u8> = (0..SIZE)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            state.to_le_bytes()[5]
        })
        .collect();
    fs::write(&file, &content).unwrap();
    let mut best = f64::MAX;
    for _ in 0..3 {
        let opened = File::open(&file).unwrap();
        let start = Instant::now();
        let hash = hash_executable(opened).unwrap();
        best = best.min(start.elapsed().as_secs_f64());
        std::hint::black_box(hash);
    }
    fs::remove_dir_all(&dir).unwrap();
    let rate = f64::from(u32::try_from(SIZE >> 20).unwrap()) / best;
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    eprintln!(
        "cold_hash: {rate:.0} MiB/s (limit {MIB_PER_SECOND:.0}) for 50 MiB, {cpus} CPUs, load {}",
        load.trim()
    );
    if rate >= MIB_PER_SECOND {
        ExitCode::SUCCESS
    } else {
        eprintln!("cold_hash: TARGET MISSED");
        ExitCode::FAILURE
    }
}

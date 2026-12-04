//! Measurement: the median `getattr` of a file the mount already knows takes at most 100
//! microseconds through the handlers (A1 target 3). Run with
//! `cargo bench -p crypthix-fs --bench getattr` (release build); prints the measurement and exits
//! non-zero when the target is missed.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Instant;

use common::{Everything, config, fill, make, open, owner};
use crypthix_fs::handlers::FsCore;
use crypthix_fs::vault_backend::VaultBackend;

const TARGET_MICROS: u128 = 100;

fn main() {
    let (path, id) = make("getattr");
    let mut vault = open(&path, &id);
    fill(&mut vault, "d", 200);
    let fs = FsCore::new(
        VaultBackend::new(Arc::new(Mutex::new(Some(vault))), || common::NOW),
        Everything,
        config(),
    );
    let who = owner();
    let dir = fs.lookup(&who, 1, b"d").expect("dir").ino;
    let file = fs.lookup(&who, dir, b"f000100").expect("file").ino;
    let mut times: Vec<u128> = (0..100_000)
        .map(|_| {
            let started = Instant::now();
            fs.getattr(&who, file).expect("getattr");
            started.elapsed().as_nanos()
        })
        .collect();
    times.sort_unstable();
    let median = times[times.len() / 2];
    println!(
        "getattr of a known file: median {median} ns, p99 {} ns",
        times[times.len() * 99 / 100]
    );
    if median / 1000 > TARGET_MICROS {
        println!("MISSED: the median must be at most {TARGET_MICROS} microseconds");
        std::process::exit(1);
    }
}

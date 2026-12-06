//! Measurement: a mounted, idle vault of 100,000 files adds at most 64 MiB resident (A1 target 5).
//! The handlers' own part is measured here, over a vault built through the engine in commits of
//! 5,000 files; the kernel session's part is read in the virtual machine (measured
//! 2026-12-06: the handlers add 54 MiB for 100,000 files, target 64 MiB, met;
//! `cargo bench -p crypthix-fs --bench mount_io` with a mount). Run with
//! `cargo bench -p crypthix-fs --bench idle_memory` (release build); prints the measurement and
//! exits non-zero when the target is missed.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

mod common;

use std::sync::{Arc, Mutex};

use common::{Everything, config, fill, make, open, owner, rss_kib};
use crypthix_fs::handlers::FsCore;
use crypthix_fs::vault_backend::VaultBackend;

const TARGET_MIB: u64 = 64;

fn main() {
    let (path, id) = make("idle");
    let mut vault = open(&path, &id);
    for dir in 0..10 {
        fill(&mut vault, &format!("d{dir}"), 10_000);
    }
    let before = rss_kib();
    let fs = FsCore::new(
        VaultBackend::new(Arc::new(Mutex::new(Some(vault))), || common::NOW),
        Everything,
        config(),
    );
    let who = owner();
    // A shell looking around: the root, one folder, a few files.
    let dir = fs.lookup(&who, 1, b"d3").expect("dir").ino;
    for n in 0..100 {
        let name = format!("f{:06}", n * 97);
        let file = fs.lookup(&who, dir, name.as_bytes()).expect("file").ino;
        fs.getattr(&who, file).expect("getattr");
    }
    let after = rss_kib();
    let added = after.saturating_sub(before) / 1024;
    println!(
        "100,000 files, idle: the mount's handlers add {added} MiB resident (rss {before} KiB before, {after} KiB after)"
    );
    if added > TARGET_MIB {
        println!("MISSED: at most {TARGET_MIB} MiB");
        std::process::exit(1);
    }
}

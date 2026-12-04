//! What a commit holds in ordinary memory grows by a measured amount for each of its objects.
//! Alone in its process, so the peak resident memory is the commit's and no other test's. The
//! peak comes from `/proc`, so this runs on Linux only.
#![cfg(target_os = "linux")]

mod vault;

use std::io::Write;

use crypthix_core::blob::ObjectClass;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use vault::{TestVault, put_owned};

/// The process's peak resident memory in bytes (`VmHWM`), which only grows.
#[cfg(target_os = "linux")]
fn peak_rss() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("proc");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("VmHWM");
    let kib: usize = line
        .split_whitespace()
        .nth(1)
        .and_then(|number| number.parse().ok())
        .expect("a number");
    kib * 1024
}

fn files(count: usize) -> Vec<Change<'static>> {
    (0..count)
        .map(|i| {
            put_owned(
                &format!("d{}/f{i:06}", i % 50),
                ObjectClass::Ordinary,
                vec![7u8; 64],
            )
        })
        .collect()
}

/// Commits `count` files and returns the peak resident memory after it and the bytes stored.
#[cfg(target_os = "linux")]
fn commit_and_peak(count: usize) -> (usize, usize) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let changes = files(count);
    let _outcome = vault
        .commit_to(&backend, Base::Empty, changes)
        .expect("commits");
    let stored: usize = backend.files().values().map(Vec::len).sum();
    (peak_rss(), stored)
}

#[cfg(target_os = "linux")]
#[test]
fn the_memory_of_a_commit_grows_by_a_bounded_amount_for_each_object() {
    let (small_peak, small_stored) = commit_and_peak(1_000);
    let (large_peak, large_stored) = commit_and_peak(4_000);
    // The packs the commit stored are the backend's memory, not the commit's.
    let grown = (large_peak - small_peak).saturating_sub(large_stored - small_stored);
    let per_object = grown / 3_000;
    writeln!(
        std::io::stderr(),
        "peak resident memory of a commit: 1,000 files {} KiB, 4,000 files {} KiB, less {} KiB \
         stored: {per_object} bytes for each more object",
        small_peak / 1024,
        large_peak / 1024,
        (large_stored - small_stored) / 1024
    )
    .expect("stderr");
    // Measured: see the backlog. A growth past this for each object is a regression.
    assert!(
        per_object <= 12 * 1024,
        "{per_object} bytes for each object"
    );
}

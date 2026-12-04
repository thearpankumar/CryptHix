//! Measurements of one KEK rotation on the local backend (slow, so ignored). Two steps, in two
//! processes so that the memory of the second is the rotation's alone:
//!
//! ```text
//! CRYPTHIX_ROTATE_DIR=<folder> CRYPTHIX_ROTATE_OBJECTS=1000000 \
//!   cargo test --release -p crypthix-store --test rotate_scale build -- --ignored --nocapture
//! CRYPTHIX_ROTATE_DIR=<folder> CRYPTHIX_ROTATE_OBJECTS=1000000 \
//!   cargo test --release -p crypthix-store --test rotate_scale rotate -- --ignored --nocapture
//! ```
//!
//! `CRYPTHIX_ROTATE_PER_PACK` (default 500) is the number of objects each pack record stands for:
//! the pack table is read through its tree with an index of 24 bytes a pack, so the memory of a
//! rotation and of a reader grows with the records, and a vault of many small packs (1 here) is
//! the one that shows it. Both tests assert the targets: at most 64 MiB above the process before
//! it for up to 100,000 pack records, and at most 128 MiB at 1,000,000 or more (`peak_limit_mib`).
//!
//! The vault is the synthetic one of `Writer::synthetic_first_root`: real wraps and nodes, no
//! files, since a rotation reads neither manifests nor data packs.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]
#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    reason = "arithmetic of a measurement"
)]

mod common;
#[path = "../../core/tests/vault/mod.rs"]
mod vault;

use std::path::PathBuf;
use std::time::Instant;

use crypthix_crypto::secure_mem;
use crypthix_store::VaultDir;
use vault::{TestVault, committed};

fn dir() -> PathBuf {
    PathBuf::from(std::env::var_os("CRYPTHIX_ROTATE_DIR").expect("CRYPTHIX_ROTATE_DIR"))
}

fn objects() -> u64 {
    std::env::var("CRYPTHIX_ROTATE_OBJECTS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(100_000)
}

fn per_pack() -> u64 {
    std::env::var("CRYPTHIX_ROTATE_PER_PACK")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(500)
}

/// A field of `/proc/self/status` in kB.
fn status_kb(field: &str) -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").expect("status");
    text.lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.trim_start_matches(':').split_whitespace().next())
        .and_then(|number| number.parse().ok())
        .expect("a field")
}

/// The most memory above the process before it that a rotation or a read may hold, in MiB, in a
/// vault of `n` objects with `per_pack` objects to a pack record: 64 up to 100,000 records, 128
/// for the bound at 2^20 (the item's targets).
fn peak_limit_mib(n: u64, per_pack: u64) -> f64 {
    if n / per_pack.max(1) >= 1_000_000 {
        128.0
    } else {
        64.0
    }
}

fn folder_bytes(root: &std::path::Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![root.to_owned()];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path).expect("reads") {
            let entry = entry.expect("entry");
            let meta = entry.metadata().expect("meta");
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total += meta.len();
            }
        }
    }
    total
}

#[test]
#[ignore = "slow: builds a synthetic vault on a real disk"]
fn build() {
    let n = objects();
    let path = dir().join(format!("v{n}-{}", per_pack()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("folder");
    let vault_dir = VaultDir::create(&path.join("v")).expect("creates");
    let lock = vault_dir.lock_writer().expect("locks");
    let backend = vault_dir.writer_backend(&lock).expect("backend");
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let started = Instant::now();
    let file = committed(vault.synthetic_to(&backend, n, per_pack()).expect("builds"));
    println!(
        "built {n} objects in {:.1} s, root {} bytes, store {} MiB",
        started.elapsed().as_secs_f64(),
        file.len(),
        folder_bytes(vault_dir.path()) >> 20
    );
}

#[test]
#[ignore = "slow: rotates a synthetic vault on a real disk"]
fn rotate() {
    let n = objects();
    let path = dir().join(format!("v{n}-{}", per_pack()));
    let vault_dir = VaultDir::open(&path.join("v")).expect("opens");
    let lock = vault_dir.lock_writer().expect("locks");
    let backend = vault_dir.writer_backend(&lock).expect("backend");
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let base = vault.current(&backend).expect("a root");
    let before_store = folder_bytes(vault_dir.path());
    // Reset the peak of the resident set, so the high-water mark is the rotation's.
    std::fs::write("/proc/self/clear_refs", "5").expect("resets the peak");
    let rss_before = status_kb("VmRSS");
    let started = Instant::now();
    let (outcome, stats) = vault
        .rotate_stats(&backend, &base, 3, 6, &[], &[], 1_700_000_100)
        .expect("rotates");
    let seconds = started.elapsed().as_secs_f64();
    let peak_kb = status_kb("VmHWM");
    committed(outcome);
    let written = folder_bytes(vault_dir.path()) - before_store;
    let status = secure_mem::status();
    println!(
        "ROTATE objects={n} per_pack={} seconds={seconds:.2} peak_above_mib={:.1} nodes={} node_bytes={} \
         shard_bytes={} store_growth={} ratio={:.3} dek_wraps={} pack_key_wraps={} \
         key_slots_total={} key_slots_used={} cache_locked={} cache_share={}",
        per_pack(),
        (peak_kb.saturating_sub(rss_before)) as f64 / 1024.0,
        stats.nodes,
        stats.node_bytes,
        stats.shard_bytes,
        written,
        stats.shard_bytes as f64 / stats.node_bytes as f64,
        stats.dek_wraps,
        stats.pack_key_wraps,
        status.key_slots_total,
        status.key_slots_used,
        status.cache_locked,
        status.cache_share
    );
    let above = peak_kb.saturating_sub(rss_before) as f64 / 1024.0;
    assert!(
        above <= peak_limit_mib(n, per_pack()),
        "a rotation held {above:.1} MiB above the process"
    );
}

#[test]
#[ignore = "slow: reads a synthetic vault on a real disk"]
fn read() {
    use crypthix_core::read::{TreeRoots, VaultReader};
    use crypthix_core::table::PackCache;
    use crypthix_types::backend::ReadMode;

    let n = objects();
    let path = dir().join(format!("v{n}-{}", per_pack()));
    let vault_dir = VaultDir::open(&path.join("v")).expect("opens");
    let lock = vault_dir.lock_writer().expect("locks");
    let backend = vault_dir.writer_backend(&lock).expect("backend");
    let mut vault = TestVault::new();
    vault.learn_epoch(3, 6);
    let base = vault.current(&backend).expect("a root");
    std::fs::write("/proc/self/clear_refs", "5").expect("resets the peak");
    let rss_before = status_kb("VmRSS");
    let started = Instant::now();
    let cache = PackCache::new(64 << 20);
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&base),
        ReadMode::Cached,
        Some(&cache),
    )
    .expect("opens");
    let opened = started.elapsed().as_secs_f64();
    // Every seventh pack in an order that is not the sequence's: random lookups by ID.
    let ids: Vec<_> = reader
        .pack_records()
        .step_by(7)
        .map(|record| record.expect("reads").pack_id)
        .collect();
    let started = Instant::now();
    let mut looked = 0_u64;
    for at in 0..ids.len() {
        let id = &ids[(at * 7919) % ids.len()];
        reader.pack_record(id).expect("reads").expect("listed");
        looked += 1;
    }
    let lookups = started.elapsed().as_secs_f64();
    let peak_kb = status_kb("VmHWM");
    println!(
        "READ objects={n} per_pack={} packs={} open_seconds={opened:.2} lookups={looked} \
         lookup_us={:.1} peak_above_mib={:.1} held_bytes={}",
        per_pack(),
        reader.pack_table().len(),
        lookups * 1e6 / looked.max(1) as f64,
        (peak_kb.saturating_sub(rss_before)) as f64 / 1024.0,
        reader.pack_table().held_bytes(),
    );
    let above = peak_kb.saturating_sub(rss_before) as f64 / 1024.0;
    assert!(
        above <= peak_limit_mib(n, per_pack()),
        "a reader held {above:.1} MiB above the process"
    );
}

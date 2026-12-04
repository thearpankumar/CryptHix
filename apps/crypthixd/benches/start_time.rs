//! Measurement: the daemon answers within 300 ms of its start. Run with `cargo bench -p crypthixd --bench start_time` (release build); prints the
//! measurement and exits non-zero when the target is missed.
#![cfg(target_os = "linux")]
#![allow(
    unused_imports,
    dead_code,
    reason = "shared header; each benchmark uses some"
)]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

#[path = "../tests/common/mod.rs"]
mod common;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

use common::{PASSPHRASE, connect, get, make_store, me, put, unlock};
use crypthix_api::request::Request;

fn rss_kib(pid: u32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .expect("VmRSS")
}

fn daemon_rss_kib(front: u32) -> (u64, u64) {
    let holder = common::children(front)[0];
    (rss_kib(front), rss_kib(holder))
}

fn vault_id_of(vault: &Path) -> crypthix_types::id::VaultId {
    let name = vault.file_name().and_then(|n| n.to_str()).expect("name");
    let bytes = crypthix_vault::session::parse_hex16(name).expect("a vault folder name");
    crypthix_types::id::VaultId::try_from_bytes(bytes).expect("id")
}

/// The `percent`th percentile of a sorted sample (nearest rank).
fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    let rank = (sorted.len() * percent).div_ceil(100);
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn shard_count(vault: &Path) -> usize {
    let mut n = 0;
    for fan in fs::read_dir(vault.join("store/shards"))
        .expect("shards")
        .flatten()
    {
        n += fs::read_dir(fan.path()).expect("fan").count();
    }
    n
}

fn measure() {
    let mut best = Duration::MAX;
    let mut all = Vec::new();
    for _ in 0..7 {
        let env = make_store("ready", me());
        let start = Instant::now();
        let daemon = common::spawn(&env);
        let elapsed = start.elapsed();
        let mut client = connect(&daemon);
        assert!(client.call(&Request::Status, &[]).expect("answers").ok);
        all.push(elapsed);
        best = best.min(elapsed);
    }
    all.sort();
    println!(
        "ready within: median {:?}, worst {:?}, best {best:?}",
        all[3], all[6]
    );
    assert!(all[6] <= Duration::from_millis(300), "{all:?}");
}

fn main() {
    // `cargo bench` passes `--bench`; nothing else is read.
    measure();
}

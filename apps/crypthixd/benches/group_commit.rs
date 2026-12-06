//! Measurement: a hundred puts that arrive together write a tenth of the packs of separate commits. Run with `cargo bench -p crypthixd --bench group_commit` (release build); prints the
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
    let work_of = |name: &str| {
        let env = make_store(name, me());
        let daemon = common::spawn(&env);
        let mut client = connect(&daemon);
        assert!(unlock(&mut client, PASSPHRASE).ok);
        let work = env.root.parent().expect("base").join("work");
        fs::create_dir_all(&work).expect("work");
        (env, daemon, client, work)
    };
    // Separate commits: one put at a time, each waits for its commit.
    let (env, daemon, mut client, work) = work_of("sep");
    let before = shard_count(&env.vault);
    let mut separate = Vec::new();
    for n in 0..100_u8 {
        let start = Instant::now();
        assert!(put(&mut client, &work, &format!("f{n}"), &[n; 4096]).ok);
        separate.push(start.elapsed());
    }
    let separate_packs = shard_count(&env.vault) - before;
    separate.sort();
    drop((client, daemon));
    // The same 100 puts arriving together.
    let (env, daemon, client, work) = work_of("grp");
    drop(client);
    let before = shard_count(&env.vault);
    let socket = daemon.socket.clone();
    let started = Instant::now();
    let mut grouped: Vec<Duration> = std::thread::scope(|scope| {
        let work = &work;
        let handles: Vec<_> = (0..100_u8)
            .map(|n: u8| {
                let socket = socket.clone();
                scope.spawn(move || {
                    let mut c = crypthix_api::client::Client::connect(&socket).expect("connects");
                    let start = Instant::now();
                    assert!(put(&mut c, work, &format!("f{n}"), &[n; 4096]).ok);
                    start.elapsed()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("join"))
            .collect()
    });
    let total = started.elapsed();
    let grouped_packs = shard_count(&env.vault) - before;
    grouped.sort();
    let per_commit = total / 100;
    println!(
        "separate: {separate_packs} packs, median {:?}, p99 {:?}",
        separate[50], separate[98]
    );
    println!(
        "grouped: {grouped_packs} packs, total {total:?} ({per_commit:?} a put), median latency {:?}, p99 {:?}",
        grouped[50], grouped[98]
    );
    assert!(
        grouped_packs * 10 <= separate_packs,
        "{grouped_packs} against {separate_packs}"
    );
    assert!(
        per_commit * 2 <= separate[50],
        "{per_commit:?} against {:?}",
        separate[50]
    );
    let mut verify = connect(&daemon);
    // The first connection was dropped: a new one is a new session of the same vault.
    assert!(verify.call(&Request::Verify, &[]).expect("answers").ok);
    let (answer, bytes) = get(&mut verify, &work, "f7");
    assert!(answer.ok && bytes == vec![7_u8; 4096]);
}

fn main() {
    // `cargo bench` passes `--bench`; nothing else is read.
    measure();
}

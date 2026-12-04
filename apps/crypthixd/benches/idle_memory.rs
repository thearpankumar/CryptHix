//! Measurement: the daemon idles small with a vault of 100000 files open and does not grow. Run with `cargo bench -p crypthixd --bench idle_memory` (release build); prints the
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
    const FILES: usize = 100_000;
    let env = make_store("big", me());
    let work = env.root.parent().expect("base").join("work");
    fs::create_dir_all(&work).expect("work");
    let source = work.join("source");
    fs::write(&source, b"x").expect("source");
    // The vault is built straight through the engine, by the same held vault the daemon's key
    // holder uses (the opening order, the checked epoch and the commit order of
    // `crypthix-vault`), in a few large commits; only the daemon's own idle state is measured.
    {
        use crypthix_core::blob::ObjectClass;
        use crypthix_core::index::IndexPath;
        use crypthix_keys::Credential;
        use crypthix_vault::held::{HeldVault, PutJob};
        // 5,000 sources are open at once in one commit.
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        let wanted = 20_000.min(limit.maximum.unwrap_or(20_000));
        rustix::process::setrlimit(
            rustix::process::Resource::Nofile,
            rustix::process::Rlimit {
                current: Some(wanted),
                maximum: limit.maximum,
            },
        )
        .expect("raises the descriptor limit");
        let id_text = env
            .vault
            .file_name()
            .and_then(|n| n.to_str())
            .expect("name");
        let id = crypthix_types::id::VaultId::try_from_bytes(
            crypthix_vault::session::parse_hex16(id_text).expect("hex"),
        )
        .expect("id");
        let passphrase = crypthix_crypto::key::Passphrase::new_normalized(PASSPHRASE.to_owned())
            .expect("passphrase");
        let mut vault = HeldVault::open(
            &env.vault,
            &id,
            &Credential::Passphrase(&passphrase),
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let started = Instant::now();
        for first in (0..FILES).step_by(5_000) {
            let jobs: Vec<PutJob> = (first..first + 5_000)
                .map(|n| PutJob {
                    path: IndexPath::try_new(format!("d{}/f{n}", n / 1000).as_bytes())
                        .expect("path"),
                    class: ObjectClass::Ordinary,
                    source: fs::File::open(&source).expect("open"),
                })
                .collect();
            vault
                .commit_group(jobs, 1_700_000_100)
                .unwrap_or_else(|e| panic!("{e}"));
        }
        println!("built {FILES} files in {:?}", started.elapsed());
        println!("entries: {}", vault.summary().entries);
    }
    // A fresh daemon on the finished vault, unlocked, idle.
    let daemon = common::spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    std::thread::sleep(Duration::from_secs(2));
    let front = daemon.child.id();
    let (front_idle, holder_idle) = daemon_rss_kib(front);
    for _ in 0..10_000 {
        assert!(client.call(&Request::Status, &[]).expect("answers").ok);
    }
    let (front_after, holder_after) = daemon_rss_kib(front);
    println!(
        "idle: front {front_idle} KiB + holder {holder_idle} KiB = {} MiB; after 10,000 status: front {front_after} + holder {holder_after} KiB",
        (front_idle + holder_idle) / 1024
    );
    assert!(
        front_idle + holder_idle <= 64 * 1024,
        "idle resident memory"
    );
    assert!(
        (front_after + holder_after).saturating_sub(front_idle + holder_idle) <= 1024,
        "grew over 10,000 status requests"
    );
}

fn main() {
    // `cargo bench` passes `--bench`; nothing else is read.
    measure();
}

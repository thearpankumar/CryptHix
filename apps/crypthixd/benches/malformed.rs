//! Measurement: a thousand malformed messages neither stop nor grow the daemon. Run with `cargo bench -p crypthixd --bench malformed` (release build); prints the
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
    use std::os::unix::net::UnixStream;
    let env = make_store("malformed", me());
    let daemon = common::spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let front = daemon.child.id();
    // Warm up so that thread stacks and buffers are in place, then measure.
    let send = |bytes: &[u8]| {
        let mut stream = UnixStream::connect(&daemon.socket).expect("connects");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let _ = stream.write_all(bytes);
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut sink = Vec::new();
        let _ = std::io::Read::read_to_end(&mut stream, &mut sink);
    };
    let big = format!(
        "{{\"id\":1,\"method\":\"get\",\"path\":\"{}\"}}",
        "a".repeat(60_000)
    );
    let messages: Vec<Vec<u8>> = vec![
        vec![0xff; 4],
        [&65_536_u32.to_be_bytes()[..], &[b'x'; 65_536]].concat(),
        [&5_u32.to_be_bytes()[..], b"{bad}"].concat(),
        [
            &u32::try_from(big.len()).expect("len").to_be_bytes()[..],
            big.as_bytes(),
        ]
        .concat(),
        [
            &30_u32.to_be_bytes()[..],
            b"{\"id\":1,\"method\":\"mount\"}      ",
        ]
        .concat(),
    ];
    for round in 0..50 {
        send(&messages[round % messages.len()]);
    }
    let (front_before, holder_before) = daemon_rss_kib(front);
    for round in 0..1000 {
        send(&messages[round % messages.len()]);
    }
    let (front_after, holder_after) = daemon_rss_kib(front);
    println!(
        "front {front_before} -> {front_after} KiB, holder {holder_before} -> {holder_after} KiB"
    );
    assert!(
        front_after.saturating_sub(front_before) <= 1024,
        "front grew"
    );
    assert!(
        holder_after.saturating_sub(holder_before) <= 1024,
        "holder grew"
    );
    assert!(
        client
            .call(&Request::Status, &[])
            .expect("still answers")
            .ok
    );
}

fn main() {
    // `cargo bench` passes `--bench`; nothing else is read.
    measure();
}

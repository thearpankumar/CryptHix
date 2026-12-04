//! Measurements of the daemon (release build, `cargo test --release -p crypthixd --test perf --
//! --ignored --nocapture --test-threads=1`). Each test asserts its target.
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]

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

#[test]
#[ignore = "slow: run at phase end"]
fn the_daemon_answers_within_300_ms_of_its_start() {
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

#[test]
#[ignore = "slow: run at phase end"]
fn a_status_round_trip_is_fast() {
    let env = make_store("status-rt", me());
    let daemon = common::spawn(&env);
    let mut client = connect(&daemon);
    assert!(unlock(&mut client, PASSPHRASE).ok);
    let mut times = Vec::with_capacity(10_000);
    for _ in 0..10_000 {
        let start = Instant::now();
        let answer = client.call(&Request::Status, &[]).expect("answers");
        times.push(start.elapsed());
        assert!(answer.ok);
    }
    times.sort();
    let (median, p99) = (times[5_000], percentile(&times, 99));
    println!(
        "status: median {median:?}, p99 {p99:?}, max {:?}",
        times[9_999]
    );
    assert!(median <= Duration::from_millis(2), "median {median:?}");
    assert!(p99 <= Duration::from_millis(10), "p99 {p99:?}");
}

#[test]
#[ignore = "slow: run at phase end"]
fn a_hundred_puts_in_one_window_write_a_tenth_of_the_packs_of_separate_commits() {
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

#[test]
#[ignore = "slow: run at phase end"]
fn a_thousand_malformed_messages_neither_stop_nor_grow_the_daemon() {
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

#[test]
#[ignore = "slow: run at phase end"]
fn the_daemon_idles_small_with_a_vault_of_100000_files_open_and_does_not_grow() {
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

//! Measurements of the local backend (slow, so ignored; run them in a release build with
//! `cargo test --release -p crypthix-store --test perf -- --ignored --nocapture --test-threads=1`,
//! with `CRYPTHIX_PERF_DIR` on the disk to measure). Each prints what it measured and asserts the
//! target of the backlog item. Last measured 2026-12-06: a small commit median 62 ms and p99 82 ms
//! with 8 to 11 fsyncs against 20 and 60 ms, MISSED (the same as in Phase 1).
#![cfg(target_os = "linux")]
#![expect(clippy::print_stdout, reason = "a measurement prints its table")]
#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::format_collect,
    reason = "arithmetic of a measurement"
)]

mod common;
#[path = "../../core/tests/vault/mod.rs"]
mod vault;

use std::time::{Duration, Instant};

use common::counting_fs::CountingFs;
use common::perf_dir;
use crypthix_core::blob::ObjectClass;
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::write::Base;
use crypthix_store::{LocalBackend, RealFs, VaultDir};
use vault::{TestVault, committed, noise, put_owned};

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let index = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[index]
}

#[test]
#[ignore = "slow: measures commits on a real disk"]
fn a_commit_of_one_small_file_takes_at_most_20_ms_at_the_median() {
    let dir = VaultDir::create(&perf_dir("t1").join("v")).expect("creates");
    let backend = LocalBackend::new(CountingFs::new(RealFs::new(dir.path().to_owned())));
    let vault = TestVault::new();
    let first = committed(
        vault
            .commit_to(
                &backend,
                Base::Empty,
                vec![put_owned("seed", ObjectClass::Ordinary, noise(4096, 0))],
            )
            .expect("first commit"),
    );
    let mut root: OpenedRoot = vault.open_root(&first, &LastAccepted::Nothing);
    let mut times = Vec::new();
    let mut syncs = Vec::new();
    for n in 1..=300u64 {
        let changes = vec![put_owned(
            &format!("f{n}"),
            ObjectClass::Ordinary,
            noise(4096, n),
        )];
        let before = backend.fs().syncs();
        let started = Instant::now();
        let file = committed(
            vault
                .commit_to(&backend, Base::After(&root), changes)
                .expect("commits"),
        );
        times.push(started.elapsed());
        syncs.push(backend.fs().syncs() - before);
        root = vault.open_root(&file, &LastAccepted::Nothing);
    }
    let ms = |slot: usize| {
        backend.fs().nanos[slot].load(std::sync::atomic::Ordering::Relaxed) as f64 / 300.0 / 1e6
    };
    println!(
        "per commit (ms): create+fsync {:.1}, folder fsync {:.1}, link {:.1}, reads {:.1} ({} opens), remove {:.1}",
        ms(0),
        ms(1),
        ms(2),
        ms(3),
        backend
            .fs()
            .opens
            .load(std::sync::atomic::Ordering::Relaxed)
            / 300,
        ms(4)
    );
    times.sort();
    println!(
        "commit of one 4 KiB file: median {:?}, p99 {:?}, min {:?}, max {:?}; fsyncs per commit {:?}..{:?}",
        percentile(&times, 0.5),
        percentile(&times, 0.99),
        times[0],
        times[times.len() - 1],
        syncs.iter().min(),
        syncs.iter().max()
    );
    // The fsync count is a function of the files written: a data pack, two meta packs and the
    // root, each a file fsync and a folder fsync (a new fan-out folder adds one).
    assert!(syncs.iter().all(|&n| (8..=8 + 4).contains(&n)), "{syncs:?}");
    assert!(
        percentile(&times, 0.5) <= Duration::from_millis(20),
        "median over target"
    );
    assert!(
        percentile(&times, 0.99) <= Duration::from_millis(60),
        "p99 over target"
    );
}

#[test]
#[ignore = "slow: measures the disk and the commit's CPU alone"]
fn where_the_time_of_a_small_commit_goes() {
    use crypthix_testkit::MemoryBackend;
    let vault = TestVault::new();
    let memory = MemoryBackend::new();
    let first = committed(
        vault
            .commit_to(
                &memory,
                Base::Empty,
                vec![put_owned("seed", ObjectClass::Ordinary, noise(4096, 0))],
            )
            .expect("first commit"),
    );
    let mut root = vault.open_root(&first, &LastAccepted::Nothing);
    let mut times = Vec::new();
    for n in 1..=100u64 {
        let started = Instant::now();
        let file = committed(
            vault
                .commit_to(
                    &memory,
                    Base::After(&root),
                    vec![put_owned(
                        &format!("f{n}"),
                        ObjectClass::Ordinary,
                        noise(4096, n),
                    )],
                )
                .expect("commits"),
        );
        times.push(started.elapsed());
        root = vault.open_root(&file, &LastAccepted::Nothing);
    }
    times.sort();
    println!("commit with no disk: median {:?}", percentile(&times, 0.5));
    // The disk: a 256 KiB file written and fsynced, linked and its folder fsynced.
    let dir = VaultDir::create(&perf_dir("t1disk").join("v")).expect("creates");
    let backend = dir.backend();
    use crypthix_types::backend::{Backend, PutMode};
    let bytes = vec![7u8; 256 * 1024];
    let mut puts = Vec::new();
    for n in 0..200u64 {
        let mut id = [0x33u8; 32];
        id[1..9].copy_from_slice(&n.to_be_bytes());
        let key = crypthix_types::store_key::StoreKey::Shard(
            crypthix_types::id::ShardId::try_from_bytes(id).expect("non-zero"),
        );
        let started = Instant::now();
        let _ = backend.put(&key, &bytes, PutMode::IfAbsent).expect("puts");
        puts.push(started.elapsed());
    }
    puts.sort();
    println!(
        "one 256 KiB put (2 fsyncs): median {:?}, p99 {:?}",
        percentile(&puts, 0.5),
        percentile(&puts, 0.99)
    );
}

#[test]
#[ignore = "slow: a store of 1,000,000 shard files"]
fn a_store_of_a_million_shards_opens_and_commits_without_listing_or_a_read_per_shard() {
    use common::sim_fs::{Image, SimFs};
    let vault = TestVault::new();
    // A vault with one commit, and a copy of its disk with a million shard files added.
    let base = LocalBackend::new(SimFs::with_layout());
    let first = committed(
        vault
            .commit_to(
                &base,
                Base::Empty,
                vec![put_owned("seed", ObjectClass::Ordinary, noise(4096, 0))],
            )
            .expect("first commit"),
    );
    let root = vault.open_root(&first, &LastAccepted::Nothing);
    let ops_of = |extra: u64| {
        let disk = base.fs().image(Image::Lost);
        for n in 0..extra {
            let mut id = [0x77u8; 32];
            id[..8].copy_from_slice(&n.to_be_bytes());
            let name = format!("store/shards/{:02x}/{}.chx", id[0], hex(&id));
            disk.plant(&name, b"x");
        }
        let started = Instant::now();
        // Opening the store: no call touches a shard.
        let backend = LocalBackend::new(disk);
        let opened = backend.fs().counts();
        let outcome = vault
            .commit_to(
                &backend,
                Base::After(&root),
                vec![put_owned("one-more", ObjectClass::Ordinary, noise(4096, 1))],
            )
            .expect("commits");
        assert!(matches!(
            outcome,
            crypthix_core::write::CommitOutcome::Committed(_)
        ));
        let counts = backend.fs().counts();
        println!(
            "{extra} extra shards: opens {}, lists {}, listed entries {}, took {:?}",
            counts.opens - opened.opens,
            counts.lists - opened.lists,
            counts.listed_entries - opened.listed_entries,
            started.elapsed()
        );
        (
            opened.lists,
            counts.lists,
            counts.opens - opened.opens,
            counts.listed_entries,
        )
    };
    let (_, lists_empty, opens_empty, _) = ops_of(0);
    let (_, lists_million, opens_million, listed) = ops_of(1_000_000);
    assert_eq!(
        lists_million, lists_empty,
        "no directory is listed more than without the shards"
    );
    assert_eq!(listed, 0, "nothing is listed");
    assert!(
        opens_million.abs_diff(opens_empty) <= opens_empty / 20 + 2,
        "file opens: {opens_million} against {opens_empty}"
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
#[ignore = "slow: writes 1 GiB twice"]
fn a_gibibyte_in_commits_reaches_half_the_speed_of_plain_files() {
    use std::io::Write;
    const FILES: u64 = 1024;
    const MIB: usize = 1 << 20;
    let dir = perf_dir("t3");
    // The baseline: the same bytes as plain files, each written and fsynced, the folder
    // fsynced after every 64 files.
    let plain_dir = dir.join("plain");
    std::fs::create_dir_all(&plain_dir).expect("folder");
    let started = Instant::now();
    for n in 0..FILES {
        let bytes = noise(MIB, n);
        let mut file = std::fs::File::create(plain_dir.join(format!("f{n}"))).expect("creates");
        file.write_all(&bytes).expect("writes");
        file.sync_all().expect("fsyncs");
        if n % 64 == 63 {
            std::fs::File::open(&plain_dir)
                .expect("opens")
                .sync_all()
                .expect("fsyncs");
        }
    }
    let plain = started.elapsed();
    // The same through commits of 64 files.
    let vault_dir = VaultDir::create(&dir.join("v")).expect("creates");
    let backend = LocalBackend::new(CountingFs::new(RealFs::new(vault_dir.path().to_owned())));
    let vault = TestVault::new();
    let mut root: Option<OpenedRoot> = None;
    let mut in_commits = Duration::ZERO;
    for batch in 0..FILES / 64 {
        let changes: Vec<_> = (0..64)
            .map(|k| {
                let n = batch * 64 + k;
                put_owned(&format!("f{n}"), ObjectClass::Ordinary, noise(MIB, n))
            })
            .collect();
        let started = Instant::now();
        let file = committed(
            vault
                .commit_to(
                    &backend,
                    root.as_ref().map_or(Base::Empty, Base::After),
                    changes,
                )
                .expect("commits"),
        );
        in_commits += started.elapsed();
        root = Some(vault.open_root(&file, &LastAccepted::Nothing));
    }
    let secs = |slot: usize| {
        backend.fs().nanos[slot].load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e9
    };
    println!(
        "commit time split (s): create+fsync {:.2}, folder fsync {:.2}, link {:.2}, reads {:.2} ({} opens)",
        secs(0),
        secs(1),
        secs(2),
        secs(3),
        backend
            .fs()
            .opens
            .load(std::sync::atomic::Ordering::Relaxed)
    );
    let rate = |t: Duration| 1024.0 / t.as_secs_f64();
    println!(
        "1 GiB: plain files {plain:?} ({:.0} MiB/s), commits of 64 {in_commits:?} ({:.0} MiB/s), ratio {:.2}",
        rate(plain),
        rate(in_commits),
        plain.as_secs_f64() / in_commits.as_secs_f64()
    );
    assert!(
        in_commits.as_secs_f64() <= plain.as_secs_f64() * 2.0,
        "under half the plain speed"
    );
}

fn status_kib(field: &str) -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").expect("status");
    text.lines()
        .find_map(|line| line.strip_prefix(field))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("{field} in /proc/self/status"))
}

/// A source that holds what a walk would answer: the shards `referenced` by the one root and
/// the candidates of its list.
struct Synthetic {
    referenced: std::collections::BTreeSet<crypthix_types::id::ShardId>,
    list: Vec<crypthix_store::Candidate>,
}

impl crypthix_store::RootSource for Synthetic {
    fn issued_at(&self, _: crypthix_types::id::RootSeq) -> Result<u64, crypthix_store::GcError> {
        Ok(0)
    }
    fn referenced(
        &self,
        _: crypthix_types::id::RootSeq,
    ) -> Result<std::collections::BTreeSet<crypthix_types::id::ShardId>, crypthix_store::GcError>
    {
        Ok(self.referenced.clone())
    }
    fn candidates(
        &self,
        _: crypthix_types::id::RootSeq,
    ) -> Result<Vec<crypthix_store::Candidate>, crypthix_store::GcError> {
        Ok(self.list.clone())
    }
    fn pinned(
        &self,
        _: crypthix_types::id::RootSeq,
    ) -> Result<Vec<crypthix_types::id::RootSeq>, crypthix_store::GcError> {
        Ok(Vec::new())
    }
}

/// Mark and sweep over `packs` shard files on disk: (time of the mark, of the sweep, peak
/// memory above the process before each, in KiB).
fn mark_and_sweep(packs: u64) -> (Duration, Duration, u64, u64) {
    use crypthix_store::{Candidate, GcPolicy, plan_mark, sweep};
    use crypthix_types::backend::{Backend, PutMode};
    use crypthix_types::id::{RootSeq, ShardId};
    use crypthix_types::store_key::StoreKey;
    let dir = VaultDir::create(&perf_dir("t4").join("v")).expect("creates");
    let lock = dir.lock_writer().expect("locks");
    let backend = dir.backend();
    let seq = RootSeq::try_new(1).expect("non-zero");
    let _ = backend
        .put(&StoreKey::Root(seq), b"root", PutMode::IfAbsent)
        .expect("puts");
    let mut ids = Vec::new();
    for n in 0..packs {
        let mut bytes = [0x5au8; 32];
        bytes[..8].copy_from_slice(&n.to_be_bytes());
        bytes[8..16].copy_from_slice(&n.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
        let id = ShardId::try_from_bytes(bytes).expect("non-zero");
        // Setup is not measured, so the files are made without a fsync each.
        let name = dir
            .path()
            .join("store")
            .join(StoreKey::Shard(id).to_string());
        std::fs::create_dir_all(name.parent().expect("parent")).expect("folder");
        std::fs::write(name, b"x").expect("writes");
        ids.push(id);
    }
    // One in ten is live; the rest is garbage.
    let referenced: std::collections::BTreeSet<_> = ids.iter().step_by(10).copied().collect();
    let policy = GcPolicy {
        max_candidates: usize::try_from(packs).expect("fits") + 1,
        ..GcPolicy::DEFAULT
    };
    let mut source = Synthetic {
        referenced,
        list: Vec::new(),
    };
    let measure = |run: &mut dyn FnMut()| -> (Duration, u64) {
        std::fs::write("/proc/self/clear_refs", "5\n").expect("resets the peak");
        let before = status_kib("VmRSS:");
        let started = Instant::now();
        run();
        let took = started.elapsed();
        (took, status_kib("VmHWM:").saturating_sub(before))
    };
    let mut plan = None;
    let (mark_time, mark_kib) = measure(&mut || {
        plan =
            Some(plan_mark(&backend, &source, &dir, &lock, policy, 1_000_000, seq).expect("plans"));
    });
    let plan = plan.expect("planned");
    assert_eq!(
        plan.list.len() as u64,
        packs - packs.div_ceil(10),
        "the garbage is marked"
    );
    // The list as a root would hold it, marked long ago.
    source.list = plan
        .list
        .iter()
        .map(|c| Candidate {
            marked_at_time: 0,
            ..*c
        })
        .collect();
    let mut outcome = None;
    let (sweep_time, sweep_kib) = measure(&mut || {
        outcome =
            Some(sweep(&backend, &source, &dir, &lock, policy, 1_000_000, seq).expect("sweeps"));
    });
    assert_eq!(outcome.expect("swept").deleted.len(), plan.list.len());
    (mark_time, sweep_time, mark_kib, sweep_kib)
}

#[test]
#[ignore = "slow: 110,000 shard files"]
fn mark_and_sweep_of_a_hundred_thousand_packs_is_linear_and_bounded() {
    let (m10, s10, mk10, sk10) = mark_and_sweep(10_000);
    let (m100, s100, mk100, sk100) = mark_and_sweep(100_000);
    println!(
        "10,000 packs: mark {m10:?} ({mk10} KiB), sweep {s10:?} ({sk10} KiB); 100,000 packs: mark {m100:?} ({mk100} KiB), sweep {s100:?} ({sk100} KiB); time ratio mark {:.1}, sweep {:.1}",
        m100.as_secs_f64() / m10.as_secs_f64(),
        s100.as_secs_f64() / s10.as_secs_f64()
    );
    assert!(
        mk100.max(sk100) <= 64 * 1024,
        "more than 64 MiB above the process"
    );
    assert!(m100.as_secs_f64() <= 12.0 * m10.as_secs_f64());
    assert!(s100.as_secs_f64() <= 12.0 * s10.as_secs_f64());
}

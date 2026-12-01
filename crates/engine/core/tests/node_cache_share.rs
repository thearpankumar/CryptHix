//! What the caches of verified nodes lock together (T-31): every cached node is locked within
//! one share of the process's `RLIMIT_MEMLOCK`, the working buffers keep their reserve, and a
//! node that cannot be locked there is read and not cached. Each test runs in a process of its
//! own whose limit is set for it alone.
#![cfg(target_os = "linux")]

mod vault;

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use crypthix_core::blob::ObjectClass;
use crypthix_core::read::{TreeRoots, VaultReader};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::tree::NodeCache;
use crypthix_core::write::Base;
use crypthix_crypto::secure_mem::{self, Level, SecretBuf, WORKING_RESERVE};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::ReadMode;
use vault::{TestVault, committed, put_owned};

const CHILD: &str = "CRYPTHIX_TEST_CHILD";
const CHILD_DONE: &str = "child checks passed:";

/// Whether the hard `RLIMIT_MEMLOCK` lets a child raise its soft limit to `kib` KiB. Where it
/// does not the test skips and says so on standard error, and fails where
/// `CRYPTHIX_REQUIRE_SECRETMEM=1` says the system has what the check needs (CI sets it).
#[expect(clippy::print_stderr, reason = "a skipped check says so")]
fn hard_limit_allows(kib: u64) -> bool {
    let output = Command::new("sh")
        .arg("-c")
        .arg("ulimit -H -l")
        .output()
        .expect("runs sh");
    let text = String::from_utf8_lossy(&output.stdout);
    let hard = text.trim();
    if hard == "unlimited" || hard.parse::<u64>().is_ok_and(|hard| hard >= kib) {
        return true;
    }
    assert!(
        std::env::var_os("CRYPTHIX_REQUIRE_SECRETMEM").is_none_or(|value| value != "1"),
        "the hard RLIMIT_MEMLOCK is {hard} KiB, below the {kib} KiB the check needs, but CRYPTHIX_REQUIRE_SECRETMEM=1"
    );
    eprintln!("skipped: the hard RLIMIT_MEMLOCK ({hard} KiB) is below {kib} KiB");
    false
}

/// Runs `body` in a process of its own with the soft `RLIMIT_MEMLOCK` at `kib` KiB.
#[expect(clippy::print_stdout, reason = "tells the parent test the checks ran")]
fn in_child(name: &str, kib: u64, body: fn()) {
    if std::env::var_os(CHILD).is_some_and(|child| child == name) {
        body();
        println!("{CHILD_DONE} {name}");
        return;
    }
    if !hard_limit_allows(kib) {
        return;
    }
    let exe = std::env::current_exe().expect("test binary");
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "ulimit -S -l {kib} && exec \"$0\" --exact {name} --nocapture --test-threads=1"
        ))
        .arg(exe)
        .env(CHILD, name)
        .output()
        .expect("runs sh");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("{CHILD_DONE} {name}\n")),
        "child failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn world(files: usize) -> (TestVault, MemoryBackend, OpenedRoot) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let changes = (0..files)
        .map(|i| {
            put_owned(
                &format!("d{}/f{i:05}", i % 7),
                ObjectClass::Ordinary,
                vec![u8::try_from(i % 251).expect("a byte"); 40],
            )
        })
        .collect();
    let file = committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("commits"),
    );
    let root = vault.open_root(&file, &LastAccepted::Nothing);
    (vault, backend, root)
}

fn open<'a>(
    vault: &'a TestVault,
    backend: &'a MemoryBackend,
    root: &OpenedRoot,
    nodes: &'a NodeCache,
) -> VaultReader<'a> {
    VaultReader::open(
        backend,
        &vault.ring,
        TreeRoots::from(root),
        ReadMode::Cached,
        None,
    )
    .expect("opens")
    .with_node_cache(nodes)
}

fn read_paths(reader: &VaultReader<'_>, files: usize, from: usize, step: usize) {
    for i in (from..files).step_by(step) {
        let path = format!("d{}/f{i:05}", i % 7);
        assert!(reader.entry(path.as_bytes()).expect("reads").is_some());
    }
}

/// A node cache whose entries are small, so that several fit one share.
fn small_cache() -> NodeCache {
    NodeCache::new(4 * 1024 * 1024)
}

#[test]
fn with_8_mib_two_caches_lock_within_their_share_and_the_reserve_stays_free() {
    in_child(
        "with_8_mib_two_caches_lock_within_their_share_and_the_reserve_stays_free",
        8 * 1024,
        || {
            let files = 9_000;
            let (vault, backend, root) = world(files);
            let (one, two) = (small_cache(), small_cache());
            let (a, b) = (
                open(&vault, &backend, &root, &one),
                open(&vault, &backend, &root, &two),
            );
            read_paths(&a, files, 0, 7);
            read_paths(&b, files, 2, 7);
            assert!(!one.is_empty() && !two.is_empty());
            assert_eq!(one.weakest_level(), Some(Level::Locked));
            assert_eq!(two.weakest_level(), Some(Level::Locked));
            let status = secure_mem::status();
            assert_eq!(status.cache_locked, one.locked_bytes() + two.locked_bytes());
            assert!(status.cache_locked > 0 && status.cache_locked <= status.cache_share);
            // More caches that read everything find the share spent by the others: their nodes
            // are read and not cached, and the share is never passed.
            let mut more: Vec<NodeCache> = Vec::new();
            while more.last().is_none_or(|last| last.stats().refused == 0) {
                assert!(more.len() < 8, "the share is never spent");
                more.push(small_cache());
                let last = more.last().expect("just pushed");
                let step = if more.len() == 1 { 1 } else { 40 };
                read_paths(&open(&vault, &backend, &root, last), files, 0, step);
                let status = secure_mem::status();
                assert!(status.cache_locked <= status.cache_share, "{status:?}");
            }
            let held: usize = more.iter().map(NodeCache::locked_bytes).sum();
            let status = secure_mem::status();
            assert_eq!(
                status.cache_locked,
                one.locked_bytes() + two.locked_bytes() + held
            );
            // The first cache reads more than it holds: its oldest nodes make room for the newest
            // (only its own share is given back, the others' is not touched).
            let evictions = one.stats().evictions;
            read_paths(&a, files, 1, 25);
            assert!(
                one.stats().evictions > evictions,
                "with the share spent by others the cache lets its oldest nodes go for the newest: {:?}",
                one.stats()
            );
            let status = secure_mem::status();
            assert!(status.cache_locked <= status.cache_share, "{status:?}");
            let held: usize = more.iter().map(NodeCache::locked_bytes).sum();
            assert_eq!(
                status.cache_locked,
                one.locked_bytes() + two.locked_bytes() + held,
                "evictions and refusals give back exactly what they hold"
            );
            drop(more);
            // A new working buffer of the stated reserve is locked.
            let working = SecretBuf::try_zeroed(WORKING_RESERVE).expect("working buffer");
            assert_eq!(working.level(), Some(Level::Locked));
            drop(working);
            // The share comes back exactly: on clear and on drop.
            let kept = two.locked_bytes();
            one.clear();
            assert_eq!(one.locked_bytes(), 0);
            assert_eq!(secure_mem::status().cache_locked, kept);
            drop((a, b));
            drop(two);
            assert_eq!(secure_mem::status().cache_locked, 0);
        },
    );
}

fn nothing_is_cached_but_everything_works() {
    let files = 400;
    let (vault, backend, root) = world(files);
    let cache = NodeCache::default();
    let reader = open(&vault, &backend, &root, &cache);
    read_paths(&reader, files, 0, 3);
    assert!(cache.is_empty(), "no node can be locked in the share");
    assert_eq!(cache.locked_bytes(), 0);
    assert!(cache.stats().refused > 0);
    let status = secure_mem::status();
    assert_eq!(
        (status.cache_share, status.cache_locked),
        (0, 0),
        "{status:?}"
    );
    // A commit and a file read work, and the cache is still empty.
    let file = committed(
        vault
            .commit_to(
                &backend,
                Base::After(&root),
                vec![put_owned("d1/new", ObjectClass::Ordinary, vec![7; 5_000])],
            )
            .expect("commits"),
    );
    let second = vault.open_root(&file, &LastAccepted::Root(root.accepted()));
    let bytes = vault
        .read_file(&backend, &second, "d1/new", ReadMode::Cached, None)
        .expect("reads");
    assert_eq!(bytes, vec![7; 5_000]);
    assert!(cache.is_empty());
}

#[test]
fn with_64_kib_nothing_is_cached_and_everything_works() {
    in_child(
        "with_64_kib_nothing_is_cached_and_everything_works",
        64,
        nothing_is_cached_but_everything_works,
    );
}

#[test]
fn with_a_limit_below_the_reserve_nothing_is_cached_and_everything_works() {
    in_child(
        "with_a_limit_below_the_reserve_nothing_is_cached_and_everything_works",
        5 * 1024,
        nothing_is_cached_but_everything_works,
    );
}

#[test]
fn with_a_limit_of_zero_nothing_is_cached_and_everything_works() {
    in_child(
        "with_a_limit_of_zero_nothing_is_cached_and_everything_works",
        0,
        nothing_is_cached_but_everything_works,
    );
}

#[test]
fn many_threads_with_caches_never_pass_the_share_and_give_it_all_back() {
    in_child(
        "many_threads_with_caches_never_pass_the_share_and_give_it_all_back",
        8 * 1024,
        || {
            let files = 1_500;
            let (vault, backend, root) = world(files);
            let done = AtomicBool::new(false);
            let share = {
                let probe = SecretBuf::try_zeroed(1).expect("buffer");
                drop(probe);
                secure_mem::status().cache_share
            };
            let worst = std::thread::scope(|scope| {
                let sampler = scope.spawn(|| {
                    let mut worst = 0;
                    while !done.load(Ordering::Acquire) {
                        worst = worst.max(secure_mem::status().cache_locked);
                    }
                    worst
                });
                let workers: Vec<_> = (0..8)
                    .map(|thread| {
                        let (vault, backend, root) = (&vault, &backend, &root);
                        scope.spawn(move || {
                            let cache = small_cache();
                            let reader = open(vault, backend, root, &cache);
                            read_paths(&reader, files, thread, 8);
                            read_paths(&reader, files, thread + 4, 8);
                        })
                    })
                    .collect();
                for worker in workers {
                    worker.join().expect("worker");
                }
                done.store(true, Ordering::Release);
                sampler.join().expect("sampler")
            });
            assert!(worst <= share, "{worst} passed the share {share}");
            assert_eq!(secure_mem::status().cache_locked, 0, "every cache is gone");
        },
    );
}

/// A working buffer that fits the buffers' share alone but not beside full caches (more than
/// the `WORKING_RESERVE` the caches leave: Argon2id's blocks are such a buffer) is locked: the
/// caches give back what no reader holds (F-057). Caches that readers hold keep their nodes.
#[test]
fn a_working_buffer_larger_than_the_reserve_is_locked_beside_full_caches() {
    in_child(
        "a_working_buffer_larger_than_the_reserve_is_locked_beside_full_caches",
        8 * 1024,
        || {
            let files = 9_000;
            let (vault, backend, root) = world(files);
            let mut caches: Vec<NodeCache> = Vec::new();
            while caches.last().is_none_or(|last| last.stats().refused == 0) {
                assert!(caches.len() < 8, "the share is never spent");
                caches.push(small_cache());
                let last = caches.last().expect("just pushed");
                let step = if caches.len() == 1 { 1 } else { 40 };
                read_paths(&open(&vault, &backend, &root, last), files, 0, step);
            }
            let status = secure_mem::status();
            assert!(status.cache_locked > status.cache_share / 2, "{status:?}");
            // 6 MiB beside 2.5 MiB of caches in 6.5 MiB: 4 MiB is all the reserve promises.
            let big = SecretBuf::try_zeroed(6 * 1024 * 1024).expect("working buffer");
            assert_eq!(big.level(), Some(Level::Locked));
            assert!(secure_mem::status().cache_locked < status.cache_locked);
            // The caches still work and still hold what is left.
            let first = caches.first().expect("a cache");
            read_paths(&open(&vault, &backend, &root, first), files, 0, 7);
            drop(big);
            drop(caches);
            assert_eq!(secure_mem::status().cache_locked, 0);
        },
    );
}

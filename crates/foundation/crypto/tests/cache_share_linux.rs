//! The locked memory that caches may take together (T-31, F-050), in processes of their own
//! whose `RLIMIT_MEMLOCK` is set for the child only.
#![cfg(all(target_os = "linux", not(miri)))]

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use crypthix_crypto::secure_mem::{self, Level, SecretBuf, WORKING_RESERVE};

const CHILD: &str = "CRYPTHIX_TEST_CHILD";
const CHILD_DONE: &str = "child checks passed:";
const MIB: u64 = 1024 * 1024;

/// A node-sized entry: two data pages with the usual 4 KiB pages.
const ENTRY: usize = 5000;

/// Skips where the hard limit is under 8 MiB, saying so, and fails there where
/// `CRYPTHIX_REQUIRE_SECRETMEM=1` says the system has what the check needs (CI sets it).
#[expect(clippy::print_stderr, reason = "a skipped check says so")]
fn has_8_mib() -> bool {
    let hard = rustix::process::getrlimit(rustix::process::Resource::Memlock).maximum;
    if hard.is_none_or(|bytes| bytes >= 8 * MIB) {
        return true;
    }
    assert!(
        std::env::var_os("CRYPTHIX_REQUIRE_SECRETMEM").is_none_or(|value| value != "1"),
        "the hard RLIMIT_MEMLOCK is below 8 MiB, but CRYPTHIX_REQUIRE_SECRETMEM=1"
    );
    eprintln!("skipped: the hard RLIMIT_MEMLOCK is below 8 MiB");
    false
}

fn page() -> usize {
    rustix::param::page_size()
}

/// What `ENTRY` bytes lock: whole data pages, no guard pages.
fn locked_per_entry() -> usize {
    let locked = ENTRY.div_ceil(page()) * page();
    assert_eq!(SecretBuf::locked_len_for(ENTRY), locked);
    locked
}

#[expect(clippy::print_stdout, reason = "tells the parent test the checks ran")]
fn in_child(name: &str, checks: fn()) {
    if let Some(child) = std::env::var_os(CHILD) {
        assert_eq!(child, name);
        checks();
        println!("{CHILD_DONE} {name}");
        return;
    }
    let output = Command::new(std::env::current_exe().expect("test binary"))
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, name)
        .output()
        .expect("the test binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("{CHILD_DONE} {name}\n")),
        "child failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn set_memlock(soft: u64, hard: u64) {
    rustix::process::setrlimit(
        rustix::process::Resource::Memlock,
        rustix::process::Rlimit {
            current: Some(soft),
            maximum: Some(hard),
        },
    )
    .expect("lowering a limit is allowed");
}

/// A field of `/proc/self/status` in kB (`VmSize`, `VmLck`).
fn proc_kb(field: &str) -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("procfs is mounted");
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| panic!("no {field} in /proc/self/status"))
}

/// Takes entries into `into` until the caches' share has no room for one more.
fn fill(into: &mut Vec<SecretBuf>) -> usize {
    let mut taken = 0;
    while let Some(buf) = SecretBuf::try_copy_for_cache(&[7; ENTRY]).expect("not too large") {
        into.push(buf);
        taken += 1;
        assert!(taken < 100_000, "the share has no end");
    }
    taken
}

/// Takes working buffers of 64 KiB until one is not locked, keeps the locked ones in `into` and
/// drops that one: the bytes the buffers' share had room for.
fn fill_working(into: &mut Vec<SecretBuf>) -> usize {
    let mut locked = 0;
    loop {
        let buf = SecretBuf::try_zeroed(64 * 1024).expect("a working buffer");
        if buf.level() != Some(Level::Locked) {
            return locked;
        }
        locked += buf.locked_len();
        into.push(buf);
        assert!(into.len() < 1_000, "the share has no end");
    }
}

/// Cache buffers count against the buffers' share too: with the caches' share full, working
/// buffers get that much less, and when the cache buffers are freed they get it all back.
#[test]
fn cache_buffers_take_from_the_buffers_share_and_give_it_back() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "cache_buffers_take_from_the_buffers_share_and_give_it_back",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let mut held = Vec::new();
            let whole = fill_working(&mut held);
            held.clear();
            assert!(whole > 0);
            let mut cache = Vec::new();
            let _ = fill(&mut cache);
            let cached = secure_mem::status().cache_locked;
            assert!(cached > 0);
            let mut working = Vec::new();
            let left = fill_working(&mut working);
            assert!(
                cached + left <= whole,
                "{cached} cached and {left} working past the buffers' share of {whole}"
            );
            assert!(left >= WORKING_RESERVE, "the reserve was taken: {left}");
            working.clear();
            cache.clear();
            let mut again = Vec::new();
            assert_eq!(
                fill_working(&mut again),
                whole,
                "all of the share came back"
            );
        },
    );
}

/// With the buffers' share spent by working buffers a cache buffer is refused, not made unlocked,
/// and nothing stays charged to the caches' share.
#[test]
fn a_cache_buffer_is_refused_when_working_buffers_hold_the_share_and_charges_nothing() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_cache_buffer_is_refused_when_working_buffers_hold_the_share_and_charges_nothing",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let mut held = Vec::new();
            let _ = fill_working(&mut held);
            for _ in 0..4 {
                assert!(
                    SecretBuf::try_copy_for_cache(&[7; ENTRY])
                        .expect("size")
                        .is_none(),
                    "a cache buffer where the buffers' share is spent"
                );
            }
            assert_eq!(
                secure_mem::status().cache_locked,
                0,
                "a refusal charged the share"
            );
            held.clear();
            assert!(
                SecretBuf::try_copy_for_cache(&[7; ENTRY])
                    .expect("size")
                    .is_some()
            );
        },
    );
}

/// A cache buffer is a buffer: the first one of a process is what `status` reports.
#[test]
fn the_first_cache_buffer_is_what_status_reports_for_buffers() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "the_first_cache_buffer_is_what_status_reports_for_buffers",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            assert_eq!(secure_mem::status().buffer_level, None);
            let buf = SecretBuf::try_copy_for_cache(&[7; ENTRY])
                .expect("size")
                .expect("room");
            assert_eq!(buf.level(), Some(Level::Locked));
            assert_eq!(secure_mem::status().buffer_level, Some(Level::Locked));
        },
    );
}

#[test]
fn with_8_mib_two_caches_fill_their_share_and_working_buffers_keep_the_reserve() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "with_8_mib_two_caches_fill_their_share_and_working_buffers_keep_the_reserve",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let first = SecretBuf::try_zeroed(1).expect("sets up the pool");
            let status = secure_mem::status();
            assert!(status.cache_share > 0, "{status:?}");
            assert!(
                status.cache_share <= usize::try_from(8 * MIB).unwrap() - WORKING_RESERVE,
                "{status:?}"
            );
            let (mut one, mut two) = (Vec::new(), Vec::new());
            // Two caches take turns, so neither alone is what fills the share.
            let mut turn = 0;
            while let Some(buf) = SecretBuf::try_copy_for_cache(&[7; ENTRY]).expect("size") {
                if turn % 2 == 0 { &mut one } else { &mut two }.push(buf);
                turn += 1;
            }
            assert!(
                !one.is_empty() && !two.is_empty(),
                "{} {}",
                one.len(),
                two.len()
            );
            for buf in one.iter().chain(&two) {
                assert_eq!(
                    buf.level(),
                    Some(Level::Locked),
                    "every cached node is locked"
                );
                assert_eq!(buf.locked_len(), locked_per_entry());
            }
            assert_eq!(
                SecretBuf::try_zeroed(ENTRY).expect("buf").locked_len() % page(),
                0
            );
            let status = secure_mem::status();
            assert_eq!(
                status.cache_locked,
                (one.len() + two.len()) * locked_per_entry()
            );
            assert!(status.cache_locked <= status.cache_share);
            assert!(
                status.cache_share - status.cache_locked < locked_per_entry(),
                "filled to the share: {status:?}"
            );
            // The buffer that set up the pool is gone, so nothing but the caches holds any of the
            // buffers' share: the reserve is there for a working buffer, and it is locked.
            drop(first);
            let working = SecretBuf::try_zeroed(WORKING_RESERVE).expect("a working buffer");
            assert_eq!(working.level(), Some(Level::Locked));
            let status = secure_mem::status();
            assert_eq!(status.buffer_level, Some(Level::Locked), "{status:?}");
            drop(working);
        },
    );
}

#[test]
fn a_64_kib_limit_caches_nothing() {
    in_child("a_64_kib_limit_caches_nothing", || {
        no_cache_under(64 * 1024);
    });
}

#[test]
fn a_limit_below_the_reserve_caches_nothing() {
    in_child("a_limit_below_the_reserve_caches_nothing", || {
        no_cache_under(5 * MIB);
    });
}

#[test]
fn a_zero_limit_caches_nothing() {
    in_child("a_zero_limit_caches_nothing", || no_cache_under(0));
}

fn no_cache_under(limit: u64) {
    set_memlock(limit, limit);
    let lck = proc_kb("VmLck");
    for _ in 0..4 {
        assert!(
            SecretBuf::try_copy_for_cache(&[7; ENTRY])
                .expect("size")
                .is_none(),
            "{limit}"
        );
    }
    assert_eq!(
        proc_kb("VmLck"),
        lck,
        "nothing was locked, not even for a moment"
    );
    let status = secure_mem::status();
    assert_eq!(
        (status.cache_share, status.cache_locked),
        (0, 0),
        "{status:?}"
    );
    // Working buffers still work, at the level the limit gives, and status says that level.
    let working = SecretBuf::try_zeroed(64 * 1024).expect("a working buffer");
    let level = working.level().expect("mapped");
    let status = secure_mem::status();
    assert_eq!(status.buffer_level, Some(level), "{status:?}");
    // An unlocked buffer holds none of the lock limit.
    if level != Level::Locked {
        assert_eq!(working.locked_len(), 0);
    }
    if limit == 0 {
        assert_eq!(level, Level::DumpExcluded);
    }
}

#[test]
fn the_share_is_reserved_before_the_mapping_is_locked() {
    if !has_8_mib() {
        return;
    }
    in_child("the_share_is_reserved_before_the_mapping_is_locked", || {
        set_memlock(8 * MIB, 8 * MIB);
        let _pool = SecretBuf::try_zeroed(1).expect("pool");
        let share = secure_mem::status().cache_share;
        assert!(share > 0);
        let lck = proc_kb("VmLck");
        let big = vec![1_u8; share + 1];
        assert!(
            SecretBuf::try_copy_for_cache(&big).expect("size").is_none(),
            "an entry over the share is refused"
        );
        assert_eq!(proc_kb("VmLck"), lck, "it was never locked");
        assert_eq!(secure_mem::status().cache_locked, 0);
        let working = SecretBuf::try_zeroed(WORKING_RESERVE).expect("working");
        assert_eq!(working.level(), Some(Level::Locked));
    });
}

#[test]
fn dropping_gives_the_share_back_exactly_in_any_order() {
    if !has_8_mib() {
        return;
    }
    in_child("dropping_gives_the_share_back_exactly_in_any_order", || {
        set_memlock(8 * MIB, 8 * MIB);
        let _pool = SecretBuf::try_zeroed(1).expect("pool");
        let mut held = Vec::new();
        let count = fill(&mut held);
        assert!(count >= 4, "{count}");
        let per = locked_per_entry();
        assert_eq!(secure_mem::status().cache_locked, count * per);
        drop(held.remove(1));
        assert_eq!(secure_mem::status().cache_locked, (count - 1) * per);
        drop(held.pop());
        assert_eq!(secure_mem::status().cache_locked, (count - 2) * per);
        held.clear();
        assert_eq!(secure_mem::status().cache_locked, 0);
        let again = fill(&mut held);
        assert_eq!(again, count, "all of the share is usable again");
    });
}

#[test]
fn many_threads_never_pass_the_share() {
    if !has_8_mib() {
        return;
    }
    in_child("many_threads_never_pass_the_share", || {
        set_memlock(8 * MIB, 8 * MIB);
        let _pool = SecretBuf::try_zeroed(1).expect("pool");
        let share = secure_mem::status().cache_share;
        let done = AtomicBool::new(false);
        let (worst, got) = std::thread::scope(|scope| {
            let sampler = scope.spawn(|| {
                let mut worst = 0;
                while !done.load(Ordering::Acquire) {
                    worst = worst.max(secure_mem::status().cache_locked);
                }
                worst
            });
            let workers: Vec<_> = (0..16)
                .map(|seed| {
                    scope.spawn(move || {
                        let mut got = 0_usize;
                        let mut held = Vec::new();
                        for round in 0..300_usize {
                            let size = 1 + (round * 977 + seed * 131) % 30_000;
                            if let Some(buf) =
                                SecretBuf::try_copy_for_cache(&vec![3; size]).expect("size")
                            {
                                got += 1;
                                held.push(buf);
                            }
                            if held.len() > 6 {
                                held.remove(round % 3);
                            }
                        }
                        got
                    })
                })
                .collect();
            let got: usize = workers.into_iter().map(|w| w.join().expect("worker")).sum();
            done.store(true, Ordering::Release);
            (sampler.join().expect("sampler"), got)
        });
        assert!(got > 0, "some entries were cached");
        assert!(worst <= share, "{worst} passed the share {share}");
        assert_eq!(secure_mem::status().cache_locked, 0, "all given back");
    });
}

#[test]
fn a_limit_lowered_at_run_time_stops_caching_and_returns_what_was_held() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_limit_lowered_at_run_time_stops_caching_and_returns_what_was_held",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let _pool = SecretBuf::try_zeroed(1).expect("pool");
            let mut held = Vec::new();
            assert!(fill(&mut held) > 0);
            set_memlock(0, 0);
            assert_eq!(secure_mem::status().cache_share, 0);
            assert!(
                SecretBuf::try_copy_for_cache(&[1; 10])
                    .expect("size")
                    .is_none()
            );
            held.clear();
            assert_eq!(secure_mem::status().cache_locked, 0, "no underflow");
        },
    );
}

#[test]
fn a_forked_child_starts_with_its_own_share() {
    if !has_8_mib() {
        return;
    }
    in_child("a_forked_child_starts_with_its_own_share", || {
        set_memlock(8 * MIB, 8 * MIB);
        let _pool = SecretBuf::try_zeroed(1).expect("pool");
        let mut held = Vec::new();
        let count = fill(&mut held);
        assert!(count > 0);
        // SAFETY: this process runs only this test on one thread; the child ends in `_exit`.
        #[expect(unsafe_code, reason = "fork has no safe interface")]
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let ok = secure_mem::status().cache_locked == 0
                && SecretBuf::try_copy_for_cache(&[1; ENTRY])
                    .ok()
                    .flatten()
                    .is_some();
            // SAFETY: ends the child at once without running the parent's destructors.
            #[expect(unsafe_code, reason = "_exit has no safe interface")]
            unsafe {
                libc::_exit(if ok { 0 } else { 3 })
            }
        }
        let mut status = 0;
        // SAFETY: waits for our own child with a valid out pointer.
        #[expect(unsafe_code, reason = "waitpid has no safe interface here")]
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(waited, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "{status}"
        );
        assert_eq!(
            secure_mem::status().cache_locked,
            count * locked_per_entry()
        );
    });
}

#[test]
fn mapped_bytes_equal_what_the_kernel_mapped() {
    in_child("mapped_bytes_equal_what_the_kernel_mapped", || {
        // The first buffer sets up the key pool, which maps memory of its own.
        drop(SecretBuf::try_zeroed(1).expect("pool"));
        for len in [1_usize, 4095, 4096, 4097, 100_000, 1 << 20] {
            let before = proc_kb("VmSize");
            let buf = SecretBuf::try_zeroed(len).expect("a buffer");
            let after = proc_kb("VmSize");
            let expected = SecretBuf::mapped_bytes(len).expect("fits");
            assert_eq!((after - before) * 1024, expected, "{len}");
            drop(buf);
        }
        assert_eq!(SecretBuf::mapped_bytes(0), Some(0));
    });
}

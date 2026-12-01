//! A working buffer is never given a lower level because caches hold locked memory it could
//! have (T-31): caches give back what no reader holds when a working charge is refused.
//! Processes of their own, whose `RLIMIT_MEMLOCK` is set for the child only (this machine's is
//! 8 MiB, which cannot lock a real Argon2id derivation of 256 MiB: the sizes here are the same
//! arithmetic at the smallest size that shows it, and the unit tests of `lock_budget` run it at
//! the real sizes).
#![cfg(all(target_os = "linux", not(miri)))]

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crypthix_crypto::secure_mem::{self, Level, Reclaim, SecretBuf};

const CHILD: &str = "CRYPTHIX_TEST_CHILD";
const CHILD_DONE: &str = "child checks passed:";
const MIB: u64 = 1024 * 1024;
const ENTRY: usize = 5000;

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

/// A cache of entries a test can hold on to: `reclaim` frees the entries nobody else holds.
struct Cache {
    entries: Mutex<Vec<Arc<SecretBuf>>>,
    reclaims: AtomicUsize,
}

impl Cache {
    fn filled() -> Arc<Self> {
        let cache = Arc::new(Self {
            entries: Mutex::new(Vec::new()),
            reclaims: AtomicUsize::new(0),
        });
        while let Some(buf) = SecretBuf::try_copy_for_cache(&[7; ENTRY]).expect("size") {
            cache.entries.lock().expect("lock").push(Arc::new(buf));
        }
        let weak: std::sync::Weak<dyn Reclaim> = Arc::downgrade(&cache) as _;
        secure_mem::register_reclaimer(weak);
        cache
    }

    fn locked(&self) -> usize {
        self.entries
            .lock()
            .expect("lock")
            .iter()
            .map(|buf| buf.locked_len())
            .sum()
    }
}

impl Reclaim for Cache {
    fn reclaim(&self, bytes: usize) -> usize {
        self.reclaims.fetch_add(1, Ordering::AcqRel);
        let mut freed = 0;
        let mut entries = self.entries.lock().expect("lock");
        let mut at = 0;
        while at < entries.len() && freed < bytes {
            if Arc::strong_count(&entries[at]) == 1 {
                freed += entries.remove(at).locked_len();
            } else {
                at += 1;
            }
        }
        freed
    }
}

/// 6 MiB fit the buffers' 6.5 MiB alone, but not beside 2.5 MiB of full caches: more than the
/// 4 MiB `WORKING_RESERVE` that caches always leave.
const BIG: usize = 6 * 1024 * 1024;

#[test]
fn a_working_buffer_that_fits_alone_is_locked_beside_full_caches() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_working_buffer_that_fits_alone_is_locked_beside_full_caches",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let cache = Cache::filled();
            assert!(cache.locked() > 2 * 1024 * 1024, "the share is full");
            let big = SecretBuf::try_zeroed(BIG).expect("a working buffer");
            assert_eq!(big.level(), Some(Level::Locked), "caches gave memory back");
            assert!(cache.reclaims.load(Ordering::Acquire) > 0);
            assert!(secure_mem::status().cache_locked < cache.locked() + 1);
        },
    );
}

#[test]
fn the_same_from_a_second_thread() {
    if !has_8_mib() {
        return;
    }
    in_child("the_same_from_a_second_thread", || {
        set_memlock(8 * MIB, 8 * MIB);
        let cache = Cache::filled();
        let level = std::thread::spawn(|| SecretBuf::try_zeroed(BIG).expect("buffer").level())
            .join()
            .expect("thread");
        assert_eq!(level, Some(Level::Locked));
        drop(cache);
    });
}

#[test]
fn nothing_is_given_back_for_a_buffer_that_fits() {
    if !has_8_mib() {
        return;
    }
    in_child("nothing_is_given_back_for_a_buffer_that_fits", || {
        set_memlock(8 * MIB, 8 * MIB);
        let cache = Cache::filled();
        let before = cache.locked();
        let small = SecretBuf::try_zeroed(64 * 1024).expect("buffer");
        assert_eq!(small.level(), Some(Level::Locked));
        assert_eq!(cache.locked(), before, "the caches were left alone");
        assert_eq!(cache.reclaims.load(Ordering::Acquire), 0);
    });
}

/// Only what is needed is given back, and entries a reader holds are not let go (they would
/// free nothing): the buffer then falls a level, as it did before; that is what the guarantee
/// does not cover.
#[test]
fn entries_in_use_are_kept_and_the_buffer_falls_a_level_only_for_them() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "entries_in_use_are_kept_and_the_buffer_falls_a_level_only_for_them",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let cache = Cache::filled();
            let held: Vec<Arc<SecretBuf>> = cache
                .entries
                .lock()
                .expect("lock")
                .iter()
                .cloned()
                .collect();
            let big = SecretBuf::try_zeroed(BIG).expect("a working buffer");
            assert_eq!(
                big.level(),
                Some(Level::DumpExcluded),
                "every entry is in use, so nothing could be given back"
            );
            assert_eq!(cache.locked(), held.iter().map(|b| b.locked_len()).sum());
            drop(big);
            drop(held);
            let again = SecretBuf::try_zeroed(BIG).expect("a working buffer");
            assert_eq!(again.level(), Some(Level::Locked), "readers let go");
        },
    );
}

/// A reclaimer that asks for a working buffer while it gives memory back does not recurse or
/// wait for itself.
struct Greedy(AtomicUsize);

impl Reclaim for Greedy {
    fn reclaim(&self, _bytes: usize) -> usize {
        self.0.fetch_add(1, Ordering::AcqRel);
        let inner = SecretBuf::try_zeroed(BIG).expect("buffer");
        let _ = inner.level();
        0
    }
}

#[test]
fn a_reclaimer_that_allocates_does_not_recurse() {
    if !has_8_mib() {
        return;
    }
    in_child("a_reclaimer_that_allocates_does_not_recurse", || {
        set_memlock(8 * MIB, 8 * MIB);
        let greedy = Arc::new(Greedy(AtomicUsize::new(0)));
        let weak: std::sync::Weak<dyn Reclaim> = Arc::downgrade(&greedy) as _;
        secure_mem::register_reclaimer(weak);
        // Full caches, registered after it, make the first big buffer need a round.
        let cache = Cache::filled();
        let _first = SecretBuf::try_zeroed(BIG).expect("buffer");
        let _second = SecretBuf::try_zeroed(BIG).expect("buffer");
        assert_eq!(
            greedy.0.load(Ordering::Acquire),
            1,
            "once, not inside itself"
        );
        drop(cache);
    });
}

#[test]
fn a_dropped_cache_is_forgotten() {
    if !has_8_mib() {
        return;
    }
    in_child("a_dropped_cache_is_forgotten", || {
        set_memlock(8 * MIB, 8 * MIB);
        let cache = Cache::filled();
        drop(cache);
        let big = SecretBuf::try_zeroed(BIG).expect("buffer");
        assert_eq!(big.level(), Some(Level::Locked));
    });
}

/// A forked child holds none of the parent's caches' memory and must not call into them.
#[test]
fn a_forked_child_does_not_call_the_parents_caches() {
    if !has_8_mib() {
        return;
    }
    in_child("a_forked_child_does_not_call_the_parents_caches", || {
        set_memlock(8 * MIB, 8 * MIB);
        let cache = Cache::filled();
        let _ = secure_mem::status();
        let before = cache.reclaims.load(Ordering::Acquire);
        // SAFETY: this process runs only this test on one thread; the child ends in `_exit`.
        #[expect(unsafe_code, reason = "fork has no safe interface")]
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let big = SecretBuf::try_zeroed(BIG);
            let ok = big.is_ok() && cache.reclaims.load(Ordering::Acquire) == before;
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
    });
}

/// A buffer that cannot fit the share even beside empty caches gets nothing from the caches:
/// giving back would help it nothing.
#[test]
fn a_buffer_larger_than_the_share_leaves_the_caches_alone() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_buffer_larger_than_the_share_leaves_the_caches_alone",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let cache = Cache::filled();
            let before = cache.locked();
            let huge = SecretBuf::try_zeroed(7 * 1024 * 1024).expect("buffer");
            assert_eq!(huge.level(), Some(Level::DumpExcluded));
            assert_eq!(cache.locked(), before);
            assert_eq!(cache.reclaims.load(Ordering::Acquire), 0);
        },
    );
}

/// A reclaimer that counts the times it is asked.
struct Counting(AtomicUsize);

impl Reclaim for Counting {
    fn reclaim(&self, _bytes: usize) -> usize {
        self.0.fetch_add(1, Ordering::AcqRel);
        0
    }
}

/// The caches are asked in turn only until enough came back: one that gave the whole shortfall
/// leaves the next one alone.
#[test]
fn the_caches_are_asked_only_until_enough_came_back() {
    if !has_8_mib() {
        return;
    }
    in_child("the_caches_are_asked_only_until_enough_came_back", || {
        set_memlock(8 * MIB, 8 * MIB);
        let cache = Cache::filled();
        let counting = Arc::new(Counting(AtomicUsize::new(0)));
        let weak: std::sync::Weak<dyn Reclaim> = Arc::downgrade(&counting) as _;
        secure_mem::register_reclaimer(weak);
        let big = SecretBuf::try_zeroed(BIG).expect("buffer");
        assert_eq!(big.level(), Some(Level::Locked));
        assert!(cache.reclaims.load(Ordering::Acquire) > 0);
        assert_eq!(
            counting.0.load(Ordering::Acquire),
            0,
            "the first cache gave enough, so the second was not asked"
        );
    });
}

/// A forked child whose own working charge is refused does not ask its parent's caches, whose
/// memory it does not hold: asking would drop nodes that are not mapped there.
#[test]
fn a_forked_child_with_a_refused_charge_does_not_ask_the_parents_caches() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_forked_child_with_a_refused_charge_does_not_ask_the_parents_caches",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let cache = Cache::filled();
            let _ = secure_mem::status();
            let before = cache.reclaims.load(Ordering::Acquire);
            // SAFETY: this process runs only this test on one thread; the child ends in `_exit`.
            #[expect(unsafe_code, reason = "fork has no safe interface")]
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                // The child's own caches fill its own share, then a working buffer is refused.
                let mut own = Vec::new();
                while let Ok(Some(buf)) = SecretBuf::try_copy_for_cache(&[7; ENTRY]) {
                    own.push(buf);
                }
                let big = SecretBuf::try_zeroed(BIG);
                let asked = cache.reclaims.load(Ordering::Acquire) != before;
                let ok = big.is_ok() && !own.is_empty() && !asked;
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
        },
    );
}

/// Locks `bytes` with a direct `mlock`, which the kernel counts and this crate's own count does
/// not (as a library or another part of the process would).
#[expect(unsafe_code, reason = "mmap and mlock have no safe interface")]
fn lock_outside_the_budget(bytes: usize) -> *mut core::ffi::c_void {
    use rustix::mm::{MapFlags, ProtFlags, mlock, mmap_anonymous};
    // SAFETY: a new private anonymous mapping that nothing else uses; it is never unmapped.
    let base = unsafe {
        mmap_anonymous(
            core::ptr::null_mut(),
            bytes,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE,
        )
    }
    .expect("map");
    // SAFETY: the mapping made above, `bytes` long.
    unsafe { mlock(base, bytes) }.expect("lock within the limit");
    base
}

/// The count lets a working buffer through but the kernel refuses its `mlock`, since something
/// else locked memory that only the kernel counts: the caches are asked to give back, and the
/// lock is tried again, so the buffer is locked as it would be with no cache at all.
#[test]
fn a_working_buffer_the_kernel_refuses_is_locked_after_the_caches_give_back() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_working_buffer_the_kernel_refuses_is_locked_after_the_caches_give_back",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let cache = Cache::filled();
            let cached = cache.locked();
            assert!(cached > 2 * 1024 * 1024, "the share is full");
            // 5 MiB outside the count, 2.5 MiB of caches: 7.5 of the kernel's 8 MiB.
            lock_outside_the_budget(5 * 1024 * 1024);
            let buf = SecretBuf::try_zeroed(1024 * 1024).expect("a working buffer");
            assert_eq!(
                buf.level(),
                Some(Level::Locked),
                "the kernel refused the first lock and the caches gave memory back"
            );
            assert!(cache.reclaims.load(Ordering::Acquire) > 0);
            assert!(cache.locked() < cached);
        },
    );
}

/// With every entry held by a reader nothing can be given back, so the buffer falls a level:
/// what the guarantee does not cover.
#[test]
fn a_buffer_the_kernel_refuses_falls_when_readers_hold_every_entry() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_buffer_the_kernel_refuses_falls_when_readers_hold_every_entry",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let cache = Cache::filled();
            let held: Vec<Arc<SecretBuf>> = cache
                .entries
                .lock()
                .expect("lock")
                .iter()
                .cloned()
                .collect();
            lock_outside_the_budget(5 * 1024 * 1024);
            let buf = SecretBuf::try_zeroed(1024 * 1024).expect("a working buffer");
            assert_eq!(buf.level(), Some(Level::DumpExcluded));
            drop(held);
        },
    );
}

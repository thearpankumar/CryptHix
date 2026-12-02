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

// ---- key arenas and refusals the kernel makes (the pool never holds its lock across a cache) ----

use std::sync::atomic::{AtomicBool, AtomicPtr};
use std::time::{Duration, Instant};

use crypthix_crypto::key::SealKey;
use crypthix_crypto::secure_mem::Config;

const PAGE: usize = 4096;
/// Locked pages that only the kernel counts, which a callback of a test gives back.
static OUTSIDE: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(core::ptr::null_mut());
static OUTSIDE_LEN: AtomicUsize = AtomicUsize::new(0);

/// A deadlock must fail the child, not hang the run.
fn watchdog() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(60));
        std::process::abort();
    });
}

/// Locks `bytes` outside the budget and remembers them for [`give_outside_back`].
fn hold_outside(bytes: usize) {
    OUTSIDE_LEN.store(bytes, Ordering::SeqCst);
    OUTSIDE.store(lock_outside_the_budget(bytes), Ordering::SeqCst);
}

fn give_outside_back() {
    let base = OUTSIDE.swap(core::ptr::null_mut(), Ordering::SeqCst);
    if !base.is_null() {
        // SAFETY: the mapping made by `hold_outside`, never unmapped.
        #[expect(unsafe_code, reason = "munlock has no safe interface")]
        unsafe { rustix::mm::munlock(base, OUTSIDE_LEN.load(Ordering::SeqCst)) }.expect("unlock");
    }
}

fn pool_child(minimum: Level) -> Vec<SealKey> {
    set_memlock(8 * MIB, 8 * MIB);
    let config = Config::default()
        .with_strongest(Level::Locked)
        .with_minimum(minimum)
        .with_pages_per_arena(1)
        .with_max_pages(64);
    let status = secure_mem::init(config).expect("one arena");
    (0..status.key_slots_total)
        .map(|_| SealKey::random().expect("a slot of the first arena"))
        .collect()
}

/// Fills every locked page the kernel allows, outside the budget, so the next lock is refused.
fn fill_kernel_limit(cached: usize) {
    hold_outside(8 * 1024 * 1024 - PAGE - cached);
}

/// A reclaimer that runs `act` on every call and gives memory back by unlocking `OUTSIDE`.
struct Acting {
    calls: AtomicUsize,
    act: fn(usize),
}

impl Reclaim for Acting {
    fn reclaim(&self, _bytes: usize) -> usize {
        let call = self.calls.fetch_add(1, Ordering::AcqRel);
        (self.act)(call);
        give_outside_back();
        PAGE
    }
}

fn register(acting: &Arc<Acting>) {
    let weak: std::sync::Weak<dyn Reclaim> = Arc::downgrade(acting) as _;
    secure_mem::register_reclaimer(weak);
}

/// During the growth of a key arena a callback may ask for the status and for a key: it runs
/// with no lock of the pool held, and the arena keeps its level once the memory came back.
#[test]
fn a_callback_that_asks_for_status_and_a_key_runs_while_an_arena_grows() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_callback_that_asks_for_status_and_a_key_runs_while_an_arena_grows",
        || {
            watchdog();
            let _keys = pool_child(Level::Locked);
            fill_kernel_limit(0);
            let acting = Arc::new(Acting {
                calls: AtomicUsize::new(0),
                act: |_| {
                    let _ = secure_mem::status();
                    let _ = SealKey::random();
                },
            });
            register(&acting);
            let key = SealKey::random().expect("the arena is locked after the memory came back");
            assert_eq!(key.level(), Level::Locked);
            assert!(acting.calls.load(Ordering::Acquire) > 0);
            assert_eq!(secure_mem::status().key_level, Some(Level::Locked));
        },
    );
}

/// A callback that waits for another thread that is asking for a key: the pool's lock is free
/// while the callback runs, so the other thread's request completes and the callback returns.
/// Were the lock held across the callback, this would deadlock (the watchdog aborts the child).
#[test]
fn a_callback_that_waits_for_a_thread_asking_for_a_key_does_not_deadlock() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_callback_that_waits_for_a_thread_asking_for_a_key_does_not_deadlock",
        || {
            watchdog();
            let _keys = pool_child(Level::Locked);
            fill_kernel_limit(0);
            let acting = Arc::new(Acting {
                calls: AtomicUsize::new(0),
                act: |call| {
                    if call == 0 {
                        // The pool is full, so the other thread grows it too: its request needs
                        // the pool's lock, which this callback's thread must not hold.
                        let other = std::thread::spawn(SealKey::random);
                        let _ = other.join().expect("the other thread finished");
                    }
                },
            });
            register(&acting);
            let key = SealKey::random().expect("the arena is locked after the memory came back");
            assert_eq!(key.level(), Level::Locked);
        },
    );
}

/// Threads that find the pool full and grow it at once, each mapping a real arena (locked, with
/// no lock of the pool held while it maps): every one gets a locked key, the arenas added keep to
/// the page cap and the pool holds nothing it was not asked for.
#[test]
fn threads_that_grow_the_pool_at_once_with_real_mappings_all_get_locked_keys() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "threads_that_grow_the_pool_at_once_with_real_mappings_all_get_locked_keys",
        || {
            watchdog();
            set_memlock(8 * MIB, 8 * MIB);
            let config = Config::default()
                .with_strongest(Level::Locked)
                .with_minimum(Level::Locked)
                .with_pages_per_arena(1)
                .with_max_pages(6);
            let status = secure_mem::init(config).expect("one arena");
            let held: Vec<SealKey> = (0..status.key_slots_total)
                .map(|_| SealKey::random().expect("a slot of the first arena"))
                .collect();
            let gate = std::sync::Barrier::new(8);
            let keys: Vec<SealKey> = std::thread::scope(|scope| {
                let asking: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            gate.wait();
                            SealKey::random().expect("a locked key")
                        })
                    })
                    .collect();
                asking
                    .into_iter()
                    .map(|thread| thread.join().expect("no panic"))
                    .collect()
            });
            assert!(keys.iter().all(|key| key.level() == Level::Locked));
            let after = secure_mem::status();
            assert!(
                after.key_slots_total > status.key_slots_total,
                "the pool grew"
            );
            assert!(
                after.key_slots_total <= 6 * status.key_slots_total,
                "the pool kept to its page cap: {} slots of {} per page",
                after.key_slots_total,
                status.key_slots_total
            );
            assert_eq!(after.key_level, Some(Level::Locked));
            drop((held, keys));
        },
    );
}

/// A callback that panics leaves the pool usable: no poisoned lock, and the next key maps.
#[test]
fn a_callback_that_panics_leaves_the_pool_and_its_counts_working() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_callback_that_panics_leaves_the_pool_and_its_counts_working",
        || {
            watchdog();
            let _keys = pool_child(Level::Locked);
            fill_kernel_limit(0);
            let acting = Arc::new(Acting {
                calls: AtomicUsize::new(0),
                act: |call| assert!(call != 0, "a callback that fails"),
            });
            register(&acting);
            // The panic ends the thread that asked; the pool and the counts must outlive it.
            let asked = std::thread::spawn(SealKey::random);
            assert!(
                asked.join().is_err(),
                "the callback's panic reaches the caller"
            );
            give_outside_back();
            let _ = secure_mem::status();
            let key = SealKey::random().expect("the pool still works");
            assert_eq!(key.level(), Level::Locked);
        },
    );
}

/// A reclaimer whose first call takes every entry out and unlocks them only when a second
/// refusal has asked and found nothing left: the state in which one thread has everything that
/// can be given back and has not yet given it.
struct Parking {
    entries: Mutex<Vec<Arc<SecretBuf>>>,
    calls: AtomicUsize,
    taken: AtomicBool,
    go: AtomicBool,
    done: AtomicBool,
}

fn wait_for(flag: &AtomicBool) {
    let start = Instant::now();
    while !flag.load(Ordering::SeqCst) {
        assert!(start.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(1));
    }
}

impl Reclaim for Parking {
    fn reclaim(&self, _bytes: usize) -> usize {
        if self.calls.fetch_add(1, Ordering::AcqRel) == 0 {
            let taken: Vec<_> = std::mem::take(&mut *self.entries.lock().expect("lock"));
            self.taken.store(true, Ordering::SeqCst);
            wait_for(&self.go);
            let freed = taken.iter().map(|buf| buf.locked_len()).sum();
            drop(taken);
            give_outside_back();
            self.done.store(true, Ordering::SeqCst);
            freed
        } else {
            self.go.store(true, Ordering::SeqCst);
            wait_for(&self.done);
            0
        }
    }
}

fn parked_cache() -> (Arc<Parking>, usize) {
    let parking = Arc::new(Parking {
        entries: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
        taken: AtomicBool::new(false),
        go: AtomicBool::new(false),
        done: AtomicBool::new(false),
    });
    while let Some(buf) = SecretBuf::try_copy_for_cache(&[7; ENTRY]).expect("size") {
        parking.entries.lock().expect("lock").push(Arc::new(buf));
    }
    let weak: std::sync::Weak<dyn Reclaim> = Arc::downgrade(&parking) as _;
    secure_mem::register_reclaimer(weak);
    let cached = parking
        .entries
        .lock()
        .expect("lock")
        .iter()
        .map(|b| b.locked_len())
        .sum();
    (parking, cached)
}

/// Two refusals at once: the first has taken the entries out and not unlocked them when the
/// second asks and gets 0. Both must be locked, since there is room for both.
fn two_refusals(second_is_a_key: bool) {
    watchdog();
    let _keys = pool_child(Level::Locked);
    let (parking, cached) = parked_cache();
    fill_kernel_limit(cached);
    let first = std::thread::spawn(|| SecretBuf::try_zeroed(1024 * 1024).expect("buffer"));
    wait_for(&parking.taken);
    let second = std::thread::spawn(move || {
        if second_is_a_key {
            SealKey::random().map(|key| key.level()).map_err(|_| ())
        } else {
            Ok(SecretBuf::try_zeroed(1024 * 1024)
                .expect("buffer")
                .level()
                .expect("a level"))
        }
    });
    let first = first.join().expect("first thread");
    let second = second.join().expect("second thread");
    assert_eq!(first.level(), Some(Level::Locked), "the first refusal");
    assert_eq!(
        second,
        Ok(Level::Locked),
        "the second refusal got 0 and tried again"
    );
}

#[test]
fn two_refusals_at_once_both_lock_a_working_buffer() {
    if !has_8_mib() {
        return;
    }
    in_child("two_refusals_at_once_both_lock_a_working_buffer", || {
        two_refusals(false);
    });
}

#[test]
fn two_refusals_at_once_lock_a_working_buffer_and_a_key_arena() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "two_refusals_at_once_lock_a_working_buffer_and_a_key_arena",
        || two_refusals(true),
    );
}

/// A refusal that never clears ends after the bound: the callback is asked a bounded number of
/// times and the buffer, or the arena, falls a level.
#[test]
fn a_refusal_that_never_clears_ends_after_the_bound() {
    if !has_8_mib() {
        return;
    }
    in_child("a_refusal_that_never_clears_ends_after_the_bound", || {
        watchdog();
        let _keys = pool_child(Level::DumpExcluded);
        fill_kernel_limit(0);
        let nothing = Arc::new(Cache::empty());
        let weak: std::sync::Weak<dyn Reclaim> = Arc::downgrade(&nothing) as _;
        secure_mem::register_reclaimer(weak);
        let buf = SecretBuf::try_zeroed(1024 * 1024).expect("buffer");
        assert_eq!(buf.level(), Some(Level::DumpExcluded));
        let for_buffer = nothing.reclaims.load(Ordering::Acquire);
        assert!((1..=16).contains(&for_buffer), "{for_buffer} rounds");
        let key = SealKey::random().expect("a lower level is allowed here");
        assert_eq!(key.level(), Level::DumpExcluded);
        let for_both = nothing.reclaims.load(Ordering::Acquire);
        assert!(
            (for_buffer + 1..=for_buffer + 16).contains(&for_both),
            "{for_both}"
        );
    });
}

impl Cache {
    fn empty() -> Self {
        Self {
            entries: Mutex::new(Vec::new()),
            reclaims: AtomicUsize::new(0),
        }
    }
}

/// A callback that panics while a working buffer's lock is retried leaves no charge behind: the
/// same buffer is locked afterwards, which a leaked 6 MiB would make impossible within 6.5 MiB.
#[test]
fn a_panic_in_a_callback_leaves_no_charge_for_a_working_buffer() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_panic_in_a_callback_leaves_no_charge_for_a_working_buffer",
        || {
            watchdog();
            let _keys = pool_child(Level::DumpExcluded);
            fill_kernel_limit(0);
            let acting = Arc::new(Acting {
                calls: AtomicUsize::new(0),
                act: |call| assert!(call != 0, "a callback that fails"),
            });
            register(&acting);
            let asked = std::thread::spawn(|| SecretBuf::try_zeroed(BIG).map(|_| ()));
            assert!(
                asked.join().is_err(),
                "the callback's panic ends the thread"
            );
            give_outside_back();
            let buf = SecretBuf::try_zeroed(BIG).expect("a working buffer");
            assert_eq!(
                buf.level(),
                Some(Level::Locked),
                "no charge was left behind"
            );
        },
    );
}

/// A reclaimer that gives nothing back on its first calls and the memory on the third.
struct Late {
    calls: AtomicUsize,
}

impl Reclaim for Late {
    fn reclaim(&self, _bytes: usize) -> usize {
        if self.calls.fetch_add(1, Ordering::AcqRel) >= 2 {
            give_outside_back();
            return PAGE;
        }
        0
    }
}

/// A refusal that clears only on a later round is tried again after the rounds that gave back
/// nothing: a working buffer and a key arena are both locked.
#[test]
fn a_refusal_that_clears_on_a_later_round_is_still_tried_again() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_refusal_that_clears_on_a_later_round_is_still_tried_again",
        || {
            watchdog();
            let _keys = pool_child(Level::Locked);
            fill_kernel_limit(0);
            let late = Arc::new(Late {
                calls: AtomicUsize::new(0),
            });
            let weak: std::sync::Weak<dyn Reclaim> = Arc::downgrade(&late) as _;
            secure_mem::register_reclaimer(weak);
            let key = SealKey::random().expect("an arena");
            assert_eq!(key.level(), Level::Locked);
            assert!(late.calls.load(Ordering::Acquire) >= 3);
            // And again for a working buffer, with the memory taken once more.
            fill_kernel_limit(PAGE);
            late.calls.store(0, Ordering::Release);
            let buf = SecretBuf::try_zeroed(PAGE).expect("a buffer");
            assert_eq!(buf.level(), Some(Level::Locked));
        },
    );
}

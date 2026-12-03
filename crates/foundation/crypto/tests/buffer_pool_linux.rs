//! Node-sized buffers are kept for reuse (T-31): a dropped pooled buffer is wiped and its
//! mapping, with its guard pages and its charge to the caches' share of `RLIMIT_MEMLOCK`, serves
//! the next buffer of that size; the idle ones are given back for a working buffer; and a forked
//! child never uses its parent's. Each test runs in a process of its own (the pool is
//! process-wide), on one thread.
#![cfg(all(target_os = "linux", not(miri)))]

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crypthix_crypto::secure_mem::{self, Level, Reclaim, SecretBuf};
use rustix::process::{Pid, WaitOptions, WaitStatus};

const CHILD: &str = "CRYPTHIX_TEST_CHILD";
const CHILD_DONE: &str = "child checks passed:";
const MIB: u64 = 1024 * 1024;
const NODE: usize = 9_000;

fn page() -> usize {
    SecretBuf::page_size()
}

/// The bytes of a node of `NODE` bytes in whole pages: what an idle or used pooled buffer holds.
fn node_pages() -> usize {
    NODE.div_ceil(page()) * page()
}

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

#[test]
fn a_dropped_buffer_is_wiped_and_its_mapping_serves_the_next_of_that_size() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_dropped_buffer_is_wiped_and_its_mapping_serves_the_next_of_that_size",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let mut first = SecretBuf::try_zeroed_pooled(NODE).expect("a node-sized buffer");
            assert_eq!(first.level(), Some(Level::Locked));
            assert_eq!(first.len(), NODE);
            let used = secure_mem::status();
            assert_eq!((used.cache_locked, used.pool_idle), (node_pages(), 0));
            first.as_mut_slice().fill(0xAB);
            let address = first.as_slice().as_ptr();
            drop(first);
            let idle = secure_mem::status();
            assert_eq!(
                (idle.cache_locked, idle.pool_idle),
                (0, node_pages()),
                "an idle one keeps its mapping and is held by no cache"
            );
            let second = SecretBuf::try_zeroed_pooled(NODE).expect("again");
            assert_eq!(second.as_slice().as_ptr(), address, "the same mapping");
            assert!(second.iter().all(|byte| *byte == 0), "wiped, whole");
            assert_eq!(secure_mem::status().pool_idle, 0, "taken, so not idle");
            drop(second);
            // Another size is another mapping; the first stays idle.
            let other = SecretBuf::try_zeroed_pooled(page() + 1).expect("two pages");
            assert_ne!(other.as_slice().as_ptr(), address);
            let both = secure_mem::status();
            assert_eq!(
                (both.cache_locked, both.pool_idle),
                (2 * page(), node_pages())
            );
        },
    );
}

/// A copy for a cache, which the node cache makes every entry with, comes from the pool too, so
/// a node that leaves a cache serves the next one that enters it.
#[test]
fn a_cache_copy_that_is_dropped_serves_the_next_cache_copy() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_cache_copy_that_is_dropped_serves_the_next_cache_copy",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let first = SecretBuf::try_copy_for_cache(&[7; NODE])
                .expect("size")
                .expect("room in the share");
            let address = first.as_slice().as_ptr();
            assert_eq!(first.as_slice(), &[7; NODE][..]);
            drop(first);
            assert_eq!(secure_mem::status().pool_idle, node_pages());
            let second = SecretBuf::try_copy_for_cache(&[9; NODE])
                .expect("size")
                .expect("the idle one");
            assert_eq!(second.as_slice().as_ptr(), address, "the same mapping");
            assert_eq!(second.as_slice(), &[9; NODE][..], "the new bytes only");
        },
    );
}

/// The plaintext of an `open` is in a pooled buffer: the next open of a blob of that size has the
/// mapping of the one before, wiped.
#[test]
fn an_open_takes_its_plaintext_buffer_from_the_pool() {
    use crypthix_crypto::aad::Aad;
    use crypthix_crypto::cx_aead::{self, NonceKind};
    use crypthix_crypto::key::SealKey;
    use crypthix_crypto::label::AadLabel;

    if !has_8_mib() {
        return;
    }
    in_child("an_open_takes_its_plaintext_buffer_from_the_pool", || {
        set_memlock(8 * MIB, 8 * MIB);
        let key = SealKey::random().expect("a key");
        let aad = Aad::new(AadLabel::BlobData).field(&[2; 16]);
        let sealed = cx_aead::seal(&key, &aad, &[5; NODE], NonceKind::Hedged).expect("seals");
        let first = cx_aead::open(&key, &aad, &sealed).expect("opens");
        assert_eq!(first.as_slice(), &[5; NODE][..]);
        let address = first.as_slice().as_ptr();
        drop(first);
        assert_eq!(secure_mem::status().pool_idle, node_pages());
        let second = cx_aead::open(&key, &aad, &sealed).expect("opens again");
        assert_eq!(second.as_slice().as_ptr(), address, "the same mapping");
        assert_eq!(second.as_slice(), &[5; NODE][..]);
    });
}

/// A cache that is full of unheld entries, as the node cache is, which `reclaim` can empty.
struct Cache {
    entries: Mutex<Vec<SecretBuf>>,
    reclaims: AtomicUsize,
}

impl Reclaim for Cache {
    fn reclaim(&self, bytes: usize) -> usize {
        self.reclaims.fetch_add(1, Ordering::AcqRel);
        let mut entries = self.entries.lock().expect("lock");
        let mut freed = 0;
        while freed < bytes {
            let Some(entry) = entries.pop() else { break };
            freed += entry.locked_len();
        }
        freed
    }
}

/// Idle buffers are cache memory: a working buffer that fits alone is locked, and they are what
/// is given back first (they were registered before any other cache), so none stays idle and
/// charged while the working buffer needed the room.
#[test]
fn idle_buffers_are_given_back_for_a_working_buffer() {
    if !has_8_mib() {
        return;
    }
    in_child("idle_buffers_are_given_back_for_a_working_buffer", || {
        set_memlock(8 * MIB, 8 * MIB);
        // Idle buffers of three sizes: 3, 4 and 1 pages.
        let held: Vec<SecretBuf> = [NODE, 13_500, 4_000]
            .iter()
            .map(|len| SecretBuf::try_zeroed_pooled(*len).expect("a node-sized buffer"))
            .collect();
        drop(held);
        let idle = secure_mem::status();
        assert_eq!(idle.pool_idle, 8 * page(), "three, four and one pages idle");
        assert_eq!(idle.cache_locked, 0);
        // The rest of the caches' share, in entries nobody holds.
        let cache = Arc::new(Cache {
            entries: Mutex::new(Vec::new()),
            reclaims: AtomicUsize::new(0),
        });
        while let Some(buf) = SecretBuf::try_copy_for_cache(&[7; 5000]).expect("size") {
            cache.entries.lock().expect("lock").push(buf);
        }
        let weak: std::sync::Weak<dyn Reclaim> = Arc::downgrade(&cache) as _;
        secure_mem::register_reclaimer(weak);
        // 6 MiB fit the buffers' share alone, not beside a full caches' share.
        let big = SecretBuf::try_zeroed(6 * 1024 * 1024).expect("a working buffer");
        assert_eq!(big.level(), Some(Level::Locked), "the caches gave back");
        let cache_held: usize = cache
            .entries
            .lock()
            .expect("lock")
            .iter()
            .map(SecretBuf::locked_len)
            .sum();
        let after = secure_mem::status();
        assert_eq!(after.cache_locked, cache_held);
        assert_eq!(
            after.pool_idle, 0,
            "no idle buffer is left holding a charge"
        );
    });
}

/// When the caches' share has no room a pooled buffer is an ordinary one, never a weaker one:
/// locked from the working share, and not kept for reuse when it goes.
#[test]
fn a_full_cache_share_gives_an_ordinary_buffer_that_is_not_kept() {
    if !has_8_mib() {
        return;
    }
    in_child(
        "a_full_cache_share_gives_an_ordinary_buffer_that_is_not_kept",
        || {
            set_memlock(8 * MIB, 8 * MIB);
            let mut full = Vec::new();
            while let Some(buf) = SecretBuf::try_copy_for_cache(&[7; 5000]).expect("size") {
                full.push(buf);
            }
            let share = secure_mem::status().cache_locked;
            let ordinary = SecretBuf::try_zeroed_pooled(NODE).expect("a buffer");
            assert_eq!(ordinary.level(), Some(Level::Locked), "the working share");
            assert_eq!(
                secure_mem::status().cache_locked,
                share,
                "not a cache entry"
            );
            drop(ordinary);
            assert_eq!(secure_mem::status().cache_locked, share, "and not kept");
            drop(full);
        },
    );
}

#[test]
fn a_forked_child_does_not_use_its_parents_idle_buffers() {
    in_child(
        "a_forked_child_does_not_use_its_parents_idle_buffers",
        fork_and_check,
    );
}

fn fork_and_check() {
    let mut idle = SecretBuf::try_zeroed_pooled(NODE).expect("a buffer");
    idle.as_mut_slice().fill(1);
    let address = idle.as_slice().as_ptr();
    let held = SecretBuf::try_zeroed_pooled(NODE).expect("a buffer the child inherits");
    drop(idle);
    let Some(child) = fork() else {
        run_child(|| {
            // The parent's idle mapping is not the child's: a new buffer is a new mapping, and
            // dropping the inherited one neither wipes nor keeps it.
            drop(held);
            let mine = SecretBuf::try_zeroed_pooled(NODE).expect("the child's own buffer");
            assert!(mine.iter().all(|byte| *byte == 0));
            assert_ne!(
                mine.as_slice().as_ptr(),
                address,
                "not the parent's idle mapping"
            );
            let again = SecretBuf::try_zeroed_pooled(NODE).expect("a second");
            drop(mine);
            drop(again);
            let reused = SecretBuf::try_zeroed_pooled(NODE).expect("a third");
            assert!(
                reused.iter().all(|byte| *byte == 0),
                "the child's own pool works"
            );
        });
    };
    let status = wait(child);
    assert_eq!(
        status.exit_status(),
        Some(0),
        "the forked child failed: {status:?}"
    );
    // The parent's idle buffer is still its own, and still wiped.
    let again = SecretBuf::try_zeroed_pooled(NODE).expect("the parent's idle buffer");
    assert_eq!(again.as_slice().as_ptr(), address);
    assert!(again.iter().all(|byte| *byte == 0));
    drop(held);
}

fn wait(child: Pid) -> WaitStatus {
    let (_, status) = rustix::process::waitpid(Some(child), WaitOptions::empty())
        .expect("waitpid")
        .expect("the child was waited for");
    status
}

/// Forks: the child's pid in the parent, `None` in the child.
#[expect(unsafe_code, reason = "fork has no safe interface")]
fn fork() -> Option<Pid> {
    // SAFETY: the process runs only this test on one thread (`--exact`, `--test-threads=1`),
    // so no other thread holds a lock the child needs; the child ends in `run_child`.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    Pid::from_raw(pid)
}

/// Runs `body` as the whole of a forked child: exit status 0 if it returns, 101 if it panics.
#[expect(unsafe_code, reason = "_exit has no safe interface")]
#[expect(clippy::print_stderr, reason = "a failed check says why")]
fn run_child(body: impl FnOnce()) -> ! {
    std::panic::set_hook(Box::new(|info| {
        eprintln!("forked child: {info}");
        // SAFETY: `_exit` ends the process at once, without unwinding into the test harness
        // the child copied from its parent.
        unsafe { libc::_exit(101) }
    }));
    body();
    // SAFETY: as above.
    unsafe { libc::_exit(0) }
}

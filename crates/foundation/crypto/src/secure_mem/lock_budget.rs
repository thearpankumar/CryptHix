//! The bytes this process has locked, kept below `RLIMIT_MEMLOCK` before the kernel is asked.
//!
//! The limit is split in two: key arenas may lock up to the key reserve, and plaintext buffers
//! only what is left of the limit after it. So no amount of open plaintext (a large `open`, an
//! Argon2id run) can push the next key arena down a level, and since arenas are never unmapped,
//! keep it there. The reserve is what the process's key pool can ever charge: its configured
//! [`max_pages`](crate::secure_mem::Config::max_pages) plus two guard pages per arena
//! (`Config::lock_reserve`). Each charge reads it from that pool, which the first key or the
//! first plaintext buffer sets up if [`init`](crate::secure_mem::init) has not (`global`), so
//! no buffer is ever locked before the reserve it must leave is known, and the reserve never
//! changes once it is: an `init` after the first buffer is refused rather than given a larger
//! reserve that buffers already hold part of. When the limit is below the reserve, keys may
//! lock all of it and buffers none, so buffers are then left out of core dumps but not locked.
//!
//! The kernel counts one limit for both, so the split is this crate's own; the two shares add
//! up to at most the real limit. The budget is a hint that saves a doomed system call, not the
//! enforcement: the kernel's own accounting decides, and every refusal from it is handled (see
//! `Region::new`).
//!
//! The budget enforces the soft `RLIMIT_MEMLOCK` even for a process with `CAP_IPC_LOCK`, which
//! is conservative: [`mlock(2)`](https://man7.org/linux/man-pages/man2/mlock.2.html) says that
//! since Linux 2.6.9 "no limits are placed on the amount of memory that a privileged process can
//! lock", and kernels before the CVE-2026-93243 fix extended that to `memfd_secret` pages, so
//! such a process could lock more than this budget lets it. Patched kernels no longer exempt it
//! for secret memory, which they charge per user for as long as the pages exist
//! (upstream [commit 97d34aa65c29](https://git.kernel.org/linus/97d34aa65c29), Linux 7.3-rc2;
//! [Red Hat bug 2540263](https://bugzilla.redhat.com/show_bug.cgi?id=2540263),
//! [Debian tracker](https://security-tracker.debian.org/tracker/CVE-2026-93243)), so the budget
//! is right there. Keeping to the limit costs a privileged
//! process at most a fall back to [`Level::DumpExcluded`](crate::secure_mem::Level::DumpExcluded)
//! for some buffers; an unlimited limit (`RLIM_INFINITY`) counts as `usize::MAX` bytes.
//!
//! Only Linux locks memory, so elsewhere and under Miri this is just [`Budget`], the share
//! named by every mapping; the arithmetic of the split is still built for tests there.

use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(all(target_os = "linux", not(miri)))]
use crate::secure_mem::{global, reclaim};

/// Which share of the limit a mapping is charged to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Budget {
    /// Key arenas, up to the key reserve.
    Keys,
    /// Plaintext buffers, up to what the key reserve leaves of the limit.
    Buffers,
    /// Locked buffers of long-lived caches: counted here and in [`Budget::Buffers`], up to a
    /// fixed share of it that leaves [`WORKING_RESERVE`] for working buffers; a larger working
    /// buffer is made room for by the caches giving back (see `reclaim`).
    Cache,
}

/// Bytes of the buffers' share of the lock limit that caches never lock, so working buffers of
/// up to this size (plaintext, the chunker window, zstd contexts, passphrases) find them free
/// without asking anyone. It does not cover Argon2id, which needs 256 MiB to 4 GiB: a larger
/// working buffer is not given a lower level for a cache, because a refused working charge makes
/// the registered caches give back what no reader holds and is then tried again
/// ([`reclaim`](crate::secure_mem::register_reclaimer)).
pub const WORKING_RESERVE: usize = 4 * 1024 * 1024;

/// The most all caches of a process lock together, whatever the limit is.
pub(crate) const CACHE_SHARE_MAX: usize = 32 * 1024 * 1024;

/// The bytes caches may lock together under `limit` when `reserve` is kept for keys.
pub(crate) fn cache_share(limit: usize, reserve: usize) -> usize {
    let buffers = share(Budget::Buffers, limit, reserve);
    buffers
        .saturating_sub(WORKING_RESERVE)
        .min(buffers / 2)
        .min(CACHE_SHARE_MAX)
}

/// The bytes mapped for `len` bytes of data on pages of `page` bytes: the data pages and the
/// two guard pages; `None` on overflow or above `isize::MAX`.
pub(crate) fn mapped_bytes_with(page: usize, len: usize) -> Option<usize> {
    if page == 0 {
        return None;
    }
    let pages = len.div_ceil(page);
    if pages == 0 {
        return Some(0);
    }
    let total = pages.checked_mul(page)?.checked_add(page.checked_mul(2)?)?;
    isize::try_from(total).ok().map(|_| total)
}

/// Locked and secret bytes charged by the live key arenas of this process.
#[cfg(all(target_os = "linux", not(miri)))]
static KEYS: AtomicUsize = AtomicUsize::new(0);

/// Locked bytes charged by the live plaintext buffers of this process.
#[cfg(all(target_os = "linux", not(miri)))]
static BUFFERS: AtomicUsize = AtomicUsize::new(0);

/// Locked bytes of the live cache buffers, which are also in [`BUFFERS`].
#[cfg(all(target_os = "linux", not(miri)))]
static CACHE: AtomicUsize = AtomicUsize::new(0);

/// Zeroes both counts when a forked child takes its generation (see `fork_generation`): none of
/// the parent's locked mappings exists in the child (`MADV_DONTFORK`, and `mlock` is not
/// inherited), so its counts would refuse the child what its own limit allows. The reserve
/// needs no reset: the child reads it from a pool of its own. Only atomic stores, so a
/// `pthread_atfork` child handler may call it.
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn forget_inherited() {
    KEYS.store(0, Ordering::Release);
    // The same order as a release: the caches' part of `BUFFERS` never passes `CACHE`.
    BUFFERS.store(0, Ordering::Release);
    CACHE.store(0, Ordering::Release);
}

/// Reserves `bytes` of `budget`'s share of the memory-lock limit, or returns `false` if they
/// would pass it.
///
/// Callers charge an `mlock` for the data pages it locks, as the kernel does, and a
/// `memfd_secret` mapping for all of it, guard pages included, on purpose. Kernels before the
/// CVE-2026-93243 fix check the whole mapping against the limit when it is mapped
/// (`secretmem_mmap` calls `mlock_future_ok` with the mapping's full length; [`mm/secretmem.c`
/// in v6.12][v6.12]), so there the charge is exact. Patched kernels charge each page when it is
/// first faulted in (`secretmem_fault` through `secretmem_account_folio`; [`mm/secretmem.c` in
/// mainline][mainline]), and the guard pages are never touched, so there it over-charges by two
/// pages an arena: a conservative hint that refuses a little early, never too late.
///
/// Memory other processes of the same user hold is not counted, though patched kernels count
/// it: they charge secret pages to the user (`user->locked_vm`), not the process. So a pass here
/// does not promise the kernel agrees: `Region::new` faults secret pages in through a system
/// call, which turns a refusal at fault time into an error instead of a `SIGBUS`. That path,
/// and the guard-page over-charge, are checked on a patched kernel by the `kernel-test` CI job
/// (`.github/workflows/kernel-test.yml`), whose test
/// `a_secret_arena_refused_at_fault_time_falls_back_to_locked` has another process of the user
/// hold secret pages so the kernel refuses an arena this budget lets through.
///
/// [v6.12]: https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/mm/secretmem.c?h=v6.12
/// [mainline]: https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/mm/secretmem.c
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn try_charge(budget: Budget, bytes: usize) -> bool {
    let (limit, reserve) = (limit(), global::key_lock_reserve());
    if budget == Budget::Cache {
        return charge_cache_on(
            &BUFFERS,
            &CACHE,
            bytes,
            share(Budget::Buffers, limit, reserve),
            share(Budget::Cache, limit, reserve),
        );
    }
    let (counter, room) = (counter(budget), share(budget, limit, reserve));
    if charge_on(counter, bytes, room) {
        return true;
    }
    // A working buffer is never given a lower level for memory a cache could give back: the
    // caches are asked for the shortfall, then the charge is tried once more (see `reclaim`).
    // Keys have a share of their own that no cache draws on.
    if budget != Budget::Buffers {
        return false;
    }
    let charged = counter.load(Ordering::Acquire);
    let Some(need) = reclaim_need(charged, CACHE.load(Ordering::Acquire), bytes, room) else {
        return false;
    };
    reclaim::run(need) > 0 && charge_on(counter, bytes, room)
}

/// What the caches must give back for a working charge of `bytes` to fit `room` on top of
/// `charged` (all buffer bytes, `cached` of them the caches'): `None` if it would not fit with
/// the caches empty either, since giving cache memory back then helps nothing.
#[cfg_attr(
    not(any(test, all(target_os = "linux", not(miri)))),
    expect(dead_code, reason = "only Linux locks memory")
)]
fn reclaim_need(charged: usize, cached: usize, bytes: usize, room: usize) -> Option<usize> {
    let others = charged.saturating_sub(cached);
    if others.checked_add(bytes).is_none_or(|total| total > room) {
        return None;
    }
    Some(charged.saturating_add(bytes).saturating_sub(room))
}

/// Whether the caches' share has room for `bytes` now: a hint that saves mapping memory that
/// cannot be locked; [`try_charge`] decides. Redundant for the result, which is why a test cannot
/// tell it from "always yes": a refused charge makes `Region::new` return an unlocked region,
/// which `try_new_cached` drops (wiped and unmapped, nothing charged) and answers `None`, exactly
/// what the hint answers without mapping. It is kept for the work: with a spent share every read
/// of a node would otherwise map, guard and unmap a region first.
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn cache_has_room(bytes: usize) -> bool {
    share(Budget::Cache, limit(), global::key_lock_reserve())
        .checked_sub(CACHE.load(Ordering::Acquire))
        .is_some_and(|room| room >= bytes)
}

/// The caches' share under the current limit and the bytes they hold locked, for `status`.
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn cache_report() -> (usize, usize) {
    (
        share(Budget::Cache, limit(), global::key_lock_reserve()),
        CACHE.load(Ordering::Acquire),
    )
}

/// Returns `bytes` reserved by [`try_charge`] on `budget` when their mapping is freed.
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn release(budget: Budget, bytes: usize) {
    if budget == Budget::Cache {
        release_cache_on(&BUFFERS, &CACHE, bytes, || {});
    } else {
        counter(budget).fetch_sub(bytes, Ordering::AcqRel);
    }
}

#[cfg(all(target_os = "linux", not(miri)))]
fn counter(budget: Budget) -> &'static AtomicUsize {
    match budget {
        Budget::Keys => &KEYS,
        Budget::Buffers => &BUFFERS,
        Budget::Cache => &CACHE,
    }
}

/// The bytes of `limit` `budget` may lock when `reserve` is kept for keys: keys get the reserve
/// (or the whole limit, if it is smaller), buffers the rest. The two shares add up to `limit`.
#[cfg_attr(
    not(any(test, all(target_os = "linux", not(miri)))),
    expect(dead_code, reason = "only Linux locks memory")
)]
fn share(budget: Budget, limit: usize, reserve: usize) -> usize {
    let keys = reserve.min(limit);
    match budget {
        Budget::Keys => keys,
        Budget::Buffers => limit - keys,
        Budget::Cache => cache_share(limit, reserve),
    }
}

/// Charges `bytes` to the caches' count, then to the buffers' count, or to neither.
///
/// Order matters together with [`release_cache_on`]: the caches' part of `buffers` is the bytes
/// charged to both counts, and it never passes `cache`, which never passes the caches' share. A
/// charge adds to `cache` first and to `buffers` second, a release takes off `buffers` first and
/// `cache` second, and a refusal by `buffers` takes back only `cache`, so at every point between
/// two steps the part of `buffers` that caches hold is at most `cache`. The other order lets a
/// second cache charge find room in `cache` that `buffers` still counts, so for a moment
/// `buffers` holds the old and the new bytes at once and a working buffer, which has the room
/// the share leaves, is refused and stays swappable for its whole life.
#[cfg_attr(
    not(any(test, all(target_os = "linux", not(miri)))),
    expect(dead_code, reason = "only Linux locks memory")
)]
fn charge_cache_on(
    buffers: &AtomicUsize,
    cache: &AtomicUsize,
    bytes: usize,
    buffers_limit: usize,
    cache_limit: usize,
) -> bool {
    charge_cache_between(buffers, cache, bytes, buffers_limit, cache_limit, || {})
}

/// [`charge_cache_on`] with `between` run after the first of its two steps, for a test that
/// stops there.
#[cfg_attr(
    not(any(test, all(target_os = "linux", not(miri)))),
    expect(dead_code, reason = "only Linux locks memory")
)]
fn charge_cache_between(
    buffers: &AtomicUsize,
    cache: &AtomicUsize,
    bytes: usize,
    buffers_limit: usize,
    cache_limit: usize,
    between: impl FnOnce(),
) -> bool {
    if !charge_on(cache, bytes, cache_limit) {
        return false;
    }
    between();
    if !charge_on(buffers, bytes, buffers_limit) {
        // The caches' bytes are buffer bytes too: without room there, the share is given back.
        cache.fetch_sub(bytes, Ordering::AcqRel);
        return false;
    }
    true
}

/// Gives `bytes` of a cache charge back: off `buffers` first, then off `cache` (see
/// [`charge_cache_on`]). `between` runs after the first step, for a test that stops there.
#[cfg_attr(
    not(any(test, all(target_os = "linux", not(miri)))),
    expect(dead_code, reason = "only Linux locks memory")
)]
fn release_cache_on(
    buffers: &AtomicUsize,
    cache: &AtomicUsize,
    bytes: usize,
    between: impl FnOnce(),
) {
    buffers.fetch_sub(bytes, Ordering::AcqRel);
    between();
    cache.fetch_sub(bytes, Ordering::AcqRel);
}

/// Adds `bytes` to `counter` if the total stays within `limit`; `false` leaves it unchanged.
#[cfg_attr(
    not(any(test, all(target_os = "linux", not(miri)))),
    expect(dead_code, reason = "only Linux locks memory")
)]
fn charge_on(counter: &AtomicUsize, bytes: usize, limit: usize) -> bool {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |charged| {
            charge(charged, bytes, limit)
        })
        .is_ok()
}

/// `charged + bytes` if that stays within `limit`.
#[cfg_attr(
    not(any(test, all(target_os = "linux", not(miri)))),
    expect(dead_code, reason = "only Linux locks memory")
)]
fn charge(charged: usize, bytes: usize, limit: usize) -> Option<usize> {
    charged.checked_add(bytes).filter(|total| *total <= limit)
}

/// What `budget` may still lock in this process right now: its share of the limit less what is
/// already charged to it. Tests running at the same time may take some of it. `cfg(test)` is an
/// attribute of its own so cargo-mutants, which looks for it, leaves this test helper alone.
#[cfg(test)]
#[cfg(all(target_os = "linux", not(miri)))]
pub(crate) fn room(budget: Budget) -> usize {
    share(budget, limit(), global::key_lock_reserve())
        .saturating_sub(counter(budget).load(Ordering::Acquire))
}

/// The soft `RLIMIT_MEMLOCK` in bytes; `usize::MAX` when unlimited or unknown.
#[cfg(all(target_os = "linux", not(miri)))]
fn limit() -> usize {
    use rustix::process::{self, Resource};

    limit_bytes(process::getrlimit(Resource::Memlock).current)
}

/// A soft limit as `getrlimit` gives it (`None` for `RLIM_INFINITY`) in bytes: `usize::MAX`
/// when unlimited or past the address space.
#[cfg_attr(
    not(any(test, all(target_os = "linux", not(miri)))),
    expect(dead_code, reason = "only Linux locks memory")
)]
fn limit_bytes(current: Option<u64>) -> usize {
    current.map_or(usize::MAX, |bytes| {
        usize::try_from(bytes).unwrap_or(usize::MAX)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_charge_fits_up_to_the_limit_and_no_further() {
        assert_eq!(charge(4, 4, 8), Some(8));
        assert_eq!(charge(4, 5, 8), None);
        assert_eq!(
            charge(1, usize::MAX, usize::MAX),
            None,
            "overflow is refused"
        );
    }

    #[test]
    fn keys_get_their_reserve_and_buffers_only_the_rest() {
        assert_eq!(share(Budget::Keys, 100, 30), 30);
        assert_eq!(share(Budget::Buffers, 100, 30), 70);
        assert_eq!(
            share(Budget::Keys, 20, 30),
            20,
            "a limit below the reserve all goes to keys"
        );
        assert_eq!(share(Budget::Buffers, 20, 30), 0);
        assert_eq!(share(Budget::Keys, usize::MAX, 30), 30);
        assert_eq!(share(Budget::Buffers, usize::MAX, 30), usize::MAX - 30);
    }

    /// An unlimited `RLIMIT_MEMLOCK` (no limit, or `CAP_IPC_LOCK` with `RLIM_INFINITY`) is
    /// `usize::MAX` bytes: keys keep exactly their reserve, buffers may lock all the rest, and
    /// only an overflowing total is refused.
    #[test]
    fn an_unlimited_limit_still_splits_and_charges() {
        let unlimited = limit_bytes(None);
        assert_eq!(unlimited, usize::MAX);
        assert_eq!(limit_bytes(Some(4096)), 4096);
        assert_eq!(limit_bytes(Some(u64::MAX)), usize::MAX);
        let reserve = crate::secure_mem::Config::default().lock_reserve();
        let keys = share(Budget::Keys, unlimited, reserve);
        let buffers = share(Budget::Buffers, unlimited, reserve);
        assert_eq!(keys, reserve, "keys get their reserve, not the whole limit");
        assert_eq!(buffers, usize::MAX - reserve);
        let key_counter = AtomicUsize::new(0);
        assert!(charge_on(&key_counter, reserve, keys));
        assert!(
            !charge_on(&key_counter, 1, keys),
            "keys stop at the reserve"
        );
        let buffer_counter = AtomicUsize::new(0);
        let half = usize::MAX / 2;
        assert!(
            charge_on(&buffer_counter, half, buffers),
            "half the address space fits"
        );
        assert!(
            charge_on(&buffer_counter, buffers - half, buffers),
            "up to the limit"
        );
        assert!(
            !charge_on(&buffer_counter, 1, buffers),
            "the total cannot overflow"
        );
    }

    /// On a counter of its own, so neither this process's `RLIMIT_MEMLOCK` nor what other
    /// tests hold changes the outcome.
    #[test]
    fn charges_add_up_and_a_refused_one_changes_nothing() {
        let counter = AtomicUsize::new(0);
        assert!(charge_on(&counter, 3, 8));
        assert!(charge_on(&counter, 5, 8), "up to the limit exactly");
        assert!(!charge_on(&counter, 1, 8), "one past it");
        assert_eq!(
            counter.load(Ordering::Acquire),
            8,
            "the refusal took nothing"
        );
    }

    #[cfg(all(target_os = "linux", not(miri)))]
    #[test]
    fn each_budget_counts_on_its_own_counter() {
        let counters = [
            counter(Budget::Keys),
            counter(Budget::Buffers),
            counter(Budget::Cache),
        ];
        for (at, one) in counters.iter().enumerate() {
            for other in &counters[at + 1..] {
                assert!(!std::ptr::eq(*one, *other));
            }
        }
    }

    /// A cache charge is in both counters, and a release takes it off both in two steps. Another
    /// thread can run between them. The caches' part of the buffers' count must never pass the
    /// caches' count, so room that is not yet given back in `buffers` is never offered in
    /// `cache`, and a working buffer can charge what the caches' share leaves at every point.
    #[test]
    fn a_release_stopped_between_its_two_steps_offers_no_cache_room_twice() {
        const LIMIT: usize = 10; // the buffers' share
        const SHARE: usize = 5; // the caches' share of it
        let (buffers, cache) = (AtomicUsize::new(0), AtomicUsize::new(0));
        assert!(charge_cache_on(&buffers, &cache, SHARE, LIMIT, SHARE));
        let mut ran = false;
        release_cache_on(&buffers, &cache, SHARE, || {
            ran = true;
            // Another thread caches again: it must not find room that `buffers` still counts.
            assert!(
                !charge_cache_on(&buffers, &cache, SHARE, LIMIT, SHARE),
                "cache room was offered while the buffers' count still held it"
            );
            assert!(
                cache.load(Ordering::Acquire) >= buffers.load(Ordering::Acquire),
                "the caches' part of the buffers' count passed the caches' count"
            );
            // A working buffer takes what the share leaves, here.
            assert!(charge_on(&buffers, LIMIT - SHARE, LIMIT));
            charge_off(&buffers, LIMIT - SHARE);
        });
        assert!(ran, "the hook runs between the steps");
        assert_eq!(buffers.load(Ordering::Acquire), 0);
        assert_eq!(cache.load(Ordering::Acquire), 0);
    }

    /// A charge stopped between its two steps has charged the caches' count and not yet the
    /// buffers': the caches' part of the buffers' count never passes the caches' count there
    /// (with no other buffer, the buffers' count is at most the caches').
    #[test]
    fn a_charge_stopped_between_its_two_steps_has_not_charged_the_buffers_first() {
        let (buffers, cache) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let mut ran = false;
        assert!(charge_cache_between(&buffers, &cache, 4, 10, 5, || {
            ran = true;
            assert!(
                buffers.load(Ordering::Acquire) <= cache.load(Ordering::Acquire),
                "the buffers' count held bytes the caches' count did not"
            );
            assert_eq!(cache.load(Ordering::Acquire), 4);
        }));
        assert!(ran);
        assert_eq!(
            (
                buffers.load(Ordering::Acquire),
                cache.load(Ordering::Acquire)
            ),
            (4, 4)
        );
    }

    /// A charge refused for lack of room in the buffers' count takes the caches' count back, so
    /// neither counter moves.
    #[test]
    fn a_cache_charge_refused_by_the_buffers_changes_neither_count() {
        let (buffers, cache) = (AtomicUsize::new(0), AtomicUsize::new(0));
        assert!(charge_on(&buffers, 8, 10));
        assert!(!charge_cache_on(&buffers, &cache, 4, 10, 5));
        assert_eq!(buffers.load(Ordering::Acquire), 8);
        assert_eq!(cache.load(Ordering::Acquire), 0);
        assert!(
            !charge_cache_on(&buffers, &cache, 6, 20, 5),
            "past the share"
        );
        assert_eq!(cache.load(Ordering::Acquire), 0);
    }

    /// Argon2id at its smallest (256 MiB) and its largest (4 GiB), at the real sizes: the
    /// buffers' share is what the limit leaves of the key reserve, the caches hold their whole
    /// share, and what must be given back is exactly what makes the derivation fit.
    #[test]
    fn what_caches_give_back_for_argon2id_at_the_real_sizes() {
        const GIB: usize = 1024 * MIB;
        let keys = MIB + MIB / 2;
        for (limit, bytes) in [
            (270 * MIB, 256 * MIB),
            (256 * MIB + keys, 256 * MIB),
            (4 * GIB + 100 * MIB, 4 * GIB),
        ] {
            let room = share(Budget::Buffers, limit, keys);
            let cached = share(Budget::Cache, limit, keys);
            // Caches full, nothing else held.
            let need = reclaim_need(cached, cached, bytes, room);
            let expect = (cached + bytes).saturating_sub(room);
            assert_eq!(need, Some(expect), "limit {limit}, derivation {bytes}");
            assert!(expect <= cached);
        }
        // The example of the finding: 270 MiB limit, 1.5 MiB key reserve, 32 MiB of caches:
        // 268.5 MiB for buffers, 236.5 left, so 19.5 MiB must come back.
        let room = share(Budget::Buffers, 270 * MIB, keys);
        assert_eq!(room, 268 * MIB + MIB / 2);
        assert_eq!(
            reclaim_need(32 * MIB, 32 * MIB, 256 * MIB, room),
            Some(19 * MIB + MIB / 2)
        );
        // It fits already: nothing to give back.
        assert_eq!(reclaim_need(0, 0, 256 * MIB, room), Some(0));
        // Larger than the share even with empty caches: giving back helps nothing.
        assert_eq!(reclaim_need(32 * MIB, 32 * MIB, 269 * MIB, room), None);
        // Other working buffers count against it, caches do not: 10 MiB of them and 250 MiB
        // wanted leave 8.5 MiB of room beside no cache, so only what is needed comes back.
        assert_eq!(
            reclaim_need(10 * MIB + 32 * MIB, 32 * MIB, 250 * MIB, room),
            Some(23 * MIB + MIB / 2)
        );
        assert_eq!(
            reclaim_need(100 * MIB + 32 * MIB, 32 * MIB, 200 * MIB, room),
            None,
            "other working buffers leave too little even with the caches empty"
        );
    }

    fn charge_off(counter: &AtomicUsize, bytes: usize) {
        counter.fetch_sub(bytes, Ordering::AcqRel);
    }

    const MIB: usize = 1024 * 1024;

    /// The caches' share is what the buffers' share leaves after the working reserve, never more
    /// than half of it and never more than the fixed cap.
    #[test]
    fn the_cache_share_leaves_the_working_reserve_and_is_capped() {
        assert_eq!(WORKING_RESERVE, 4 * MIB, "the stated reserve");
        let keys = MIB + MIB / 2;
        // This machine's 8 MiB: 6.5 MiB for buffers, 2.5 MiB for caches.
        assert_eq!(cache_share(8 * MIB, keys), 5 * MIB / 2);
        // Half of the buffers' share where that is less than what the reserve leaves.
        assert_eq!(cache_share(keys + 6 * MIB, keys), 2 * MIB);
        assert_eq!(cache_share(keys + 10 * MIB, keys), 5 * MIB);
        // The reserve exactly, one page past it, and below it.
        assert_eq!(cache_share(keys + WORKING_RESERVE, keys), 0);
        assert_eq!(cache_share(keys + WORKING_RESERVE + 4096, keys), 4096);
        assert_eq!(cache_share(keys + WORKING_RESERVE - 1, keys), 0);
        assert_eq!(
            cache_share(64 * 1024, keys),
            0,
            "a small limit caches nothing"
        );
        assert_eq!(cache_share(0, keys), 0);
        assert_eq!(
            cache_share(keys - 1, keys),
            0,
            "a limit below the key reserve"
        );
        // The cap, also for an unlimited limit.
        assert_eq!(cache_share(keys + 200 * MIB, keys), CACHE_SHARE_MAX);
        assert_eq!(cache_share(usize::MAX, keys), CACHE_SHARE_MAX);
        assert_eq!(share(Budget::Cache, 8 * MIB, keys), 5 * MIB / 2);
    }

    /// Whatever the share is, buffers keep at least the reserve once caches have locked all of
    /// theirs.
    #[test]
    fn caches_at_their_share_leave_buffers_the_reserve() {
        let keys = MIB + MIB / 2;
        for limit in [5 * MIB, 8 * MIB, 9 * MIB, 20 * MIB, 100 * MIB, usize::MAX] {
            let buffers = share(Budget::Buffers, limit, keys);
            let left = buffers - share(Budget::Cache, limit, keys);
            assert!(
                left >= WORKING_RESERVE.min(buffers),
                "{limit}: {left} of {buffers}"
            );
        }
    }

    /// Data pages and two guard pages, for each page size, with checked arithmetic.
    #[test]
    fn mapped_bytes_count_data_and_both_guard_pages_for_any_page_size() {
        for page in [4096_usize, 16 * 1024, 64 * 1024] {
            assert_eq!(mapped_bytes_with(page, 0), Some(0), "nothing is mapped");
            assert_eq!(mapped_bytes_with(page, 1), Some(3 * page));
            assert_eq!(mapped_bytes_with(page, page), Some(3 * page));
            assert_eq!(mapped_bytes_with(page, page + 1), Some(4 * page));
            assert_eq!(mapped_bytes_with(page, 10 * page), Some(12 * page));
        }
        assert_eq!(mapped_bytes_with(4096, 1), Some(12288));
        assert_eq!(mapped_bytes_with(16384, 1), Some(49152));
        assert_eq!(mapped_bytes_with(65536, 1), Some(196_608));
        assert_eq!(mapped_bytes_with(4096, usize::MAX), None, "overflow");
        let most = usize::try_from(isize::MAX).expect("isize fits usize");
        assert_eq!(
            mapped_bytes_with(4096, most - 8192 + 1),
            None,
            "past isize::MAX"
        );
        let fits = (most - 8192) / 4096 * 4096;
        assert_eq!(mapped_bytes_with(4096, fits), Some(fits + 8192));
    }
}

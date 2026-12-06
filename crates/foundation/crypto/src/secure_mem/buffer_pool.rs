//! Idle node-sized plaintext buffers kept for reuse, so a hot path that opens many small blobs
//! does not map, guard, lock, wipe and unmap a block of its own for each one.
//!
//! A mapping costs about 16 microseconds at 9 KB (seven system calls and the faults of its
//! pages), which was a third of the time to open a tree node. The pool keeps the mappings of
//! buffers that were dropped, at most [`IDLE_PER_CLASS`] of each size in pages, wiped before they
//! are kept, and hands one out again for the next buffer of that size.
//!
//! **Nothing weaker than a buffer of its own.** A pooled buffer is a whole [`SecretVec`] made
//! like any cache entry: its own mapping between two guard pages, locked, out of core dumps and
//! forked children, and charged to the caches' share of the lock limit (`Budget::Cache`), since
//! an idle one is just what a cache is, locked memory nobody needs right now. When that share has
//! no room, or the kernel will not lock the mapping, no pooled buffer is made and the caller
//! gets an ordinary one. Idle buffers are registered as [`Reclaim`]: a working buffer that the
//! budget refuses first asks them (with the node caches) to give their memory back, so the pool
//! never costs a working buffer a level. A buffer in use is held like a cache entry a reader
//! holds, which is not given back (see [`reclaim`](crate::secure_mem)).
//!
//! **Wiped on release.** A buffer that goes back is zeroed whole before it is kept or dropped,
//! and so the next one starts with zeros, as [`SecretBuf::try_zeroed`] promises.
//!
//! **Fork.** The pool belongs to the key pool, which belongs to one fork generation: a forked
//! child starts with a pool of its own and never touches its parent's idle buffers, which it
//! does not have (`MADV_DONTFORK`). A buffer that the child inherits and drops there is not put
//! in the child's pool: it is dropped, which leaves the parent's mapping alone.
//!
//! [`SecretBuf::try_zeroed`]: crate::secure_mem::SecretBuf::try_zeroed

use std::sync::Mutex;

use zeroize::Zeroize;

use crate::secure_mem::lock_budget;
use crate::secure_mem::reclaim;
use crate::secure_mem::region::Region;
use crate::secure_mem::{MemError, Reclaim, SecretVec};

/// The largest buffer that is pooled: a node of the trees is 3 to 15 KB, and a larger buffer is
/// one a caller maps for itself.
pub(crate) const POOLED_MAX_BYTES: usize = 16 * 1024;

/// Idle buffers kept for each size in pages: at most this many mappings, so the pool holds under
/// 320 KiB of the caches' share.
pub(crate) const IDLE_PER_CLASS: usize = 8;

/// Idle buffers, by size in pages.
pub(crate) struct BufferPool {
    idle: Mutex<Vec<Vec<SecretVec<u8>>>>,
}

impl BufferPool {
    pub(crate) fn new() -> Self {
        Self {
            idle: Mutex::new(Vec::new()),
        }
    }

    /// The idle lists, locked. Nothing that holds the lock can panic (a push, a pop and a resize),
    /// so a poisoned lock is a bug and is not reached into.
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Vec<SecretVec<u8>>>> {
        self.idle
            .lock()
            .expect("the buffer pool lock is never poisoned")
    }

    /// An idle buffer of the class of `len` bytes, or a new locked one charged to the caches'
    /// share; `Ok(None)` if there is none and no locked one can be made.
    ///
    /// `len` is at least 1 and at most [`POOLED_MAX_BYTES`]. The lock is held only to take an
    /// idle buffer out: a new one is mapped with no lock held, since a refused lock asks the
    /// caches, this pool among them, to give memory back.
    ///
    /// # Errors
    ///
    /// [`MemError::TooLarge`].
    pub(crate) fn take(&self, len: usize) -> Result<Option<SecretVec<u8>>, MemError> {
        let page = Region::page_size();
        let class = len.div_ceil(page).max(1);
        let idle = self.lock().get_mut(class - 1).and_then(Vec::pop);
        if let Some(vec) = idle {
            lock_budget::pool_idle_removed(vec.as_slice().len());
            return Ok(Some(vec));
        }
        SecretVec::try_new_cached(class * page)
    }

    /// Wipes `vec` whole and keeps it if there is room, else drops it. A buffer the process
    /// inherited across a fork is dropped untouched: its mapping is its parent's.
    pub(crate) fn give(&self, mut vec: SecretVec<u8>) {
        // Inside a round of reclaiming the buffer is let go to free locked memory: kept idle it
        // would stay charged, and the round would have freed nothing.
        if !vec.in_this_process() || reclaim::reclaiming_here() {
            return;
        }
        vec.as_mut_slice().zeroize();
        let page = Region::page_size();
        let class = (vec.as_slice().len() / page).max(1);
        let rejected = {
            let mut idle = self.lock();
            if idle.len() < class {
                idle.resize_with(class, Vec::new);
            }
            let list = &mut idle[class - 1];
            if list.len() < IDLE_PER_CLASS {
                lock_budget::pool_idle_added(vec.as_slice().len());
                list.push(vec);
                None
            } else {
                Some(vec)
            }
        };
        // Wiped and unmapped with no lock held.
        drop(rejected);
    }

    /// Unmaps every idle buffer, wiped and with no lock held (M-11).
    pub(crate) fn drain(&self) {
        let taken: Vec<SecretVec<u8>> = self.lock().iter_mut().flat_map(std::mem::take).collect();
        let bytes: usize = taken.iter().map(|vec| vec.as_slice().len()).sum();
        lock_budget::pool_idle_removed(bytes);
        drop(taken);
    }

    /// Buffers idle now.
    #[cfg(all(test, target_os = "linux", not(miri)))]
    pub(crate) fn idle_count(&self) -> usize {
        self.lock().iter().map(Vec::len).sum()
    }
}

impl Reclaim for BufferPool {
    /// Unmaps idle buffers, largest first, until `bytes` of locked memory are free (or none are
    /// left); the unmapping, which wipes, is done with no lock held.
    fn reclaim(&self, bytes: usize) -> usize {
        let mut taken: Vec<SecretVec<u8>> = Vec::new();
        let mut given = 0_usize;
        {
            let mut idle = self.lock();
            'classes: for list in idle.iter_mut().rev() {
                while given < bytes {
                    let Some(vec) = list.pop() else {
                        continue 'classes;
                    };
                    given += vec.as_slice().len();
                    taken.push(vec);
                }
                break;
            }
        }
        lock_budget::pool_idle_removed(given);
        drop(taken);
        given
    }
}

#[cfg(all(test, target_os = "linux", not(miri)))]
mod tests {
    use super::*;

    fn page() -> usize {
        Region::page_size()
    }

    /// A locked buffer of `len` bytes from `pool`, or `None` where this system will not lock
    /// one (a skip is said on standard error, and is a failure where `CRYPTHIX_REQUIRE_SECRETMEM`
    /// says the system can).
    #[expect(clippy::print_stderr, reason = "a skipped check says so")]
    fn take(pool: &BufferPool, len: usize) -> Option<SecretVec<u8>> {
        let taken = pool.take(len).expect("a size that maps");
        if taken.is_none() {
            assert!(
                std::env::var_os("CRYPTHIX_REQUIRE_SECRETMEM").is_none_or(|value| value != "1"),
                "no locked buffer, but CRYPTHIX_REQUIRE_SECRETMEM=1"
            );
            eprintln!("skipped: no locked memory for a pooled buffer");
        }
        taken
    }

    #[test]
    fn a_given_buffer_is_wiped_kept_and_handed_out_again() {
        let pool = BufferPool::new();
        let Some(mut vec) = take(&pool, 100) else {
            return;
        };
        let address = vec.as_slice().as_ptr();
        vec.as_mut_slice().fill(0xAB);
        pool.give(vec);
        assert_eq!(pool.idle_count(), 1);
        let idle = pool.idle.lock().expect("lock");
        assert!(
            idle[0][0].as_slice().iter().all(|byte| *byte == 0),
            "wiped whole before it was kept"
        );
        drop(idle);
        let again = pool.take(100).expect("size").expect("the idle one");
        assert_eq!(again.as_slice().as_ptr(), address, "the same mapping");
        assert!(again.as_slice().iter().all(|byte| *byte == 0));
        assert_eq!(pool.idle_count(), 0);
    }

    #[test]
    fn buffers_are_kept_by_their_size_in_pages() {
        let pool = BufferPool::new();
        let (Some(one), Some(two)) = (take(&pool, page()), take(&pool, page() + 1)) else {
            return;
        };
        let (one_at, two_at) = (one.as_slice().as_ptr(), two.as_slice().as_ptr());
        assert_eq!(one.as_slice().len(), page());
        assert_eq!(two.as_slice().len(), 2 * page());
        pool.give(one);
        pool.give(two);
        assert_eq!(pool.idle_count(), 2);
        assert_eq!(
            pool.take(1)
                .expect("size")
                .expect("idle")
                .as_slice()
                .as_ptr(),
            one_at
        );
        assert_eq!(
            pool.take(2 * page())
                .expect("size")
                .expect("idle")
                .as_slice()
                .as_ptr(),
            two_at
        );
    }

    #[test]
    fn the_pool_keeps_a_bounded_number_of_each_size() {
        let pool = BufferPool::new();
        let mut held = Vec::new();
        for _ in 0..IDLE_PER_CLASS + 4 {
            match take(&pool, 10) {
                Some(vec) => held.push(vec),
                None => return,
            }
        }
        for vec in held {
            pool.give(vec);
        }
        assert_eq!(pool.idle_count(), IDLE_PER_CLASS);
    }

    #[test]
    fn idle_buffers_are_given_back_to_a_reclaim_and_never_more_than_asked_by_a_page() {
        let pool = BufferPool::new();
        let mut held = Vec::new();
        for _ in 0..3 {
            match take(&pool, 10) {
                Some(vec) => held.push(vec),
                None => return,
            }
        }
        for vec in held {
            pool.give(vec);
        }
        assert_eq!(pool.reclaim(1), page(), "one buffer covers a byte");
        assert_eq!(pool.idle_count(), 2);
        assert_eq!(pool.reclaim(10 * page()), 2 * page(), "all it has");
        assert_eq!(pool.idle_count(), 0);
        assert_eq!(pool.reclaim(page()), 0);
    }

    #[test]
    fn a_buffer_inherited_across_a_fork_is_dropped_and_not_kept() {
        let pool = BufferPool::new();
        let Some(mut vec) = take(&pool, 10) else {
            return;
        };
        vec.pretend_inherited();
        pool.give(vec);
        assert_eq!(pool.idle_count(), 0, "a mapping the child does not have");
    }

    /// The mapping of a pooled buffer is the one every buffer has: an inaccessible page before
    /// and after its data, which a linear overrun reaches first.
    #[test]
    fn a_pooled_buffer_lies_between_two_guard_pages() {
        let pool = BufferPool::new();
        let Some(vec) = take(&pool, 9_000) else {
            return;
        };
        let start = vec.as_slice().as_ptr() as usize;
        let end = start + vec.as_slice().len();
        let maps = std::fs::read_to_string("/proc/self/maps").expect("maps");
        let lines: Vec<(usize, usize, &str)> = maps
            .lines()
            .filter_map(|line| {
                let (range, rest) = line.split_once(' ')?;
                let (from, to) = range.split_once('-')?;
                Some((
                    usize::from_str_radix(from, 16).ok()?,
                    usize::from_str_radix(to, 16).ok()?,
                    rest.split(' ').next()?,
                ))
            })
            .collect();
        let at = lines
            .iter()
            .position(|(from, to, _)| *from <= start && end <= *to)
            .expect("the data lies in one area");
        assert_eq!(lines[at].2, "rw-p");
        let (before, after) = (lines[at - 1], lines[at + 1]);
        assert_eq!(
            (before.1, before.2),
            (lines[at].0, "---p"),
            "a guard before"
        );
        assert_eq!((after.0, after.2), (lines[at].1, "---p"), "a guard after");
        // A neighbour's guard may join ours in one area, so at least a page.
        assert!(before.1 - before.0 >= page());
        assert!(after.1 - after.0 >= page());
    }

    /// A cache that gives memory back by letting go of buffers: inside a round of reclaiming
    /// they must be unmapped, not kept idle, or what the round frees would stay charged.
    #[test]
    fn a_buffer_dropped_inside_a_round_of_reclaiming_is_unmapped_not_kept() {
        use std::sync::{Arc, Weak};

        struct Lets {
            pool: Arc<BufferPool>,
            held: Mutex<Vec<SecretVec<u8>>>,
        }
        impl Reclaim for Lets {
            fn reclaim(&self, _bytes: usize) -> usize {
                let held = std::mem::take(&mut *self.held.lock().expect("lock"));
                let given = held.iter().map(|vec| vec.as_slice().len()).sum();
                for vec in held {
                    self.pool.give(vec);
                }
                given
            }
        }
        let pool = Arc::new(BufferPool::new());
        let Some(vec) = take(&pool, 10) else {
            return;
        };
        let lets = Arc::new(Lets {
            pool: Arc::clone(&pool),
            held: Mutex::new(vec![vec]),
        });
        let weak: Weak<dyn Reclaim> = Arc::downgrade(&lets) as _;
        crate::secure_mem::register_reclaimer(weak);
        assert!(crate::secure_mem::reclaim::run(1) >= page());
        assert_eq!(
            pool.idle_count(),
            0,
            "unmapped, so the round's memory is free"
        );
        // Outside a round the same drop is kept.
        let Some(vec) = take(&pool, 10) else {
            return;
        };
        pool.give(vec);
        assert_eq!(pool.idle_count(), 1);
    }
}

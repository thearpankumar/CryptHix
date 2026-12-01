//! Caches give back locked memory when a working buffer is refused (F-057).
//!
//! Caches (the node caches of `crypthix-core`) lock memory within their own share of the
//! buffers' part of `RLIMIT_MEMLOCK` (`Budget::Cache`), which leaves
//! [`WORKING_RESERVE`](crate::secure_mem::WORKING_RESERVE) for working buffers. A working buffer
//! can be larger than that reserve, Argon2id's blocks (256 MiB to 4 GiB) above all, and then a
//! full cache would push it a level down although it fits without the cache. So when the budget
//! refuses a working charge, every registered cache is asked for the shortfall, and the charge is
//! tried once more before any lower level is used. A working buffer never gets a lower level
//! because of memory a cache could give back.
//!
//! **What this guarantees:** every entry no reader holds is given back, as far as the shortfall
//! needs it, before a working buffer falls. **What it does not:** an entry a reader still holds
//! frees nothing when the cache lets go of it, so caches do not give it up and the buffer falls as
//! it did before; locked memory held by other working buffers or keys; and a limit that cannot
//! fit the buffer alone.
//!
//! **Why it cannot deadlock or run where it must not.** The callback runs only on the thread whose
//! working charge was refused, never in a `Drop` (a release only subtracts from a count), never in
//! the `pthread_atfork` handler (which only stores zeros) and never for a cache charge. A cache's
//! `reclaim` must not hold its own lock while it calls anything that can allocate a working
//! buffer, and no cache lock may be held across a working allocation: the registry lock is held
//! only to copy the list, never across a callback, and a callback that itself asks for a working
//! buffer finds the thread already reclaiming and gets no second round. A child made by `fork`
//! never calls its parent's caches, whose memory it does not hold: each registration records the
//! fork generation, and a stale one is skipped.

use std::cell::Cell;
use std::sync::{Arc, Mutex, Weak};

use crate::secure_mem::fork_generation::{self, Generation};

/// Something that holds locked memory it can give back.
pub trait Reclaim: Send + Sync {
    /// Gives back at least `bytes` of locked memory if it can, of what it holds and nobody else
    /// holds; returns the bytes it gave back. Called on the thread whose working buffer was
    /// refused, so it must not hold a lock that a thread allocating a working buffer can hold.
    fn reclaim(&self, bytes: usize) -> usize;
}

struct Registered {
    generation: Generation,
    cache: Weak<dyn Reclaim>,
}

static REGISTRY: Mutex<Vec<Registered>> = Mutex::new(Vec::new());

thread_local! {
    static RECLAIMING: Cell<bool> = const { Cell::new(false) };
}

/// Registers a cache. Only a weak reference is kept: a dropped cache is forgotten.
pub fn register_reclaimer(cache: Weak<dyn Reclaim>) {
    let generation = fork_generation::current();
    let Ok(mut registry) = REGISTRY.lock() else {
        return;
    };
    // Registrations of dead caches and of the parent of a forked child are dropped here.
    registry.retain(|entry| entry.generation == generation && entry.cache.strong_count() > 0);
    registry.push(Registered { generation, cache });
}

/// Asks the registered caches for `bytes`, in registration order, until they gave that many;
/// returns what was given back. Does nothing inside a callback of its own thread.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    expect(dead_code, reason = "only Linux locks memory")
)]
pub(crate) fn run(bytes: usize) -> usize {
    if bytes == 0 || RECLAIMING.with(Cell::get) {
        return 0;
    }
    let generation = fork_generation::current();
    let caches: Vec<Arc<dyn Reclaim>> = {
        let Ok(registry) = REGISTRY.lock() else {
            return 0;
        };
        registry
            .iter()
            .filter(|entry| entry.generation == generation)
            .filter_map(|entry| entry.cache.upgrade())
            .collect()
    };
    RECLAIMING.with(|flag| flag.set(true));
    let _end = EndOfRound;
    let mut given = 0_usize;
    for cache in &caches {
        if given >= bytes {
            break;
        }
        given = given.saturating_add(cache.reclaim(bytes - given));
    }
    given
}

/// Ends a round on drop, so a callback that panics does not leave this thread unable to reclaim.
struct EndOfRound;

impl Drop for EndOfRound {
    fn drop(&mut self) {
        RECLAIMING.with(|flag| flag.set(false));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct Counting(AtomicUsize);

    impl Reclaim for Counting {
        fn reclaim(&self, _bytes: usize) -> usize {
            self.0.fetch_add(1, Ordering::AcqRel);
            0
        }
    }

    /// The list is one for the whole process, so the tests that read it run one at a time, each
    /// from an empty list.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    fn alone() -> std::sync::MutexGuard<'static, ()> {
        let guard = ONE_AT_A_TIME.lock().expect("no test panicked holding it");
        REGISTRY.lock().expect("lock").clear();
        guard
    }

    /// The list holds caches that are alive and drops the others when one more is registered.
    #[test]
    fn the_list_keeps_live_caches_and_forgets_dropped_ones() {
        let _alone = alone();
        let size = || REGISTRY.lock().expect("lock").len();
        let first: Arc<dyn Reclaim> = Arc::new(Counting(AtomicUsize::new(0)));
        let second: Arc<dyn Reclaim> = Arc::new(Counting(AtomicUsize::new(0)));
        register_reclaimer(Arc::downgrade(&first));
        register_reclaimer(Arc::downgrade(&second));
        assert_eq!(size(), 2);
        drop(second);
        let third: Arc<dyn Reclaim> = Arc::new(Counting(AtomicUsize::new(0)));
        register_reclaimer(Arc::downgrade(&third));
        assert_eq!(size(), 2, "the dropped one was forgotten");
        drop((first, third));
    }

    /// A cache registered in another process (a forked child's parent) is never asked, and the
    /// ones of this process are, in order.
    #[test]
    fn a_cache_of_another_process_is_not_asked() {
        let _alone = alone();
        let ours = Arc::new(Counting(AtomicUsize::new(0)));
        let theirs = Arc::new(Counting(AtomicUsize::new(0)));
        let weak_ours: Weak<dyn Reclaim> = Arc::downgrade(&ours) as _;
        let weak_theirs: Weak<dyn Reclaim> = Arc::downgrade(&theirs) as _;
        register_reclaimer(weak_ours);
        // Pushed after, since registering drops the entries of other processes too.
        REGISTRY.lock().expect("lock").push(Registered {
            generation: fork_generation::current().of_another_process(),
            cache: weak_theirs,
        });
        assert_eq!(run(1), 0);
        assert_eq!(ours.0.load(Ordering::Acquire), 1, "asked once");
        assert_eq!(
            theirs.0.load(Ordering::Acquire),
            0,
            "the other process's was not"
        );
    }
}

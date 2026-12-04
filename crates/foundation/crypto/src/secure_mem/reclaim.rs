//! Caches give back locked memory when a working buffer is refused.
//!
//! Caches (the node caches of `crypthix-core`) lock memory within their own share of the
//! buffers' part of `RLIMIT_MEMLOCK` (`Budget::Cache`), which leaves
//! [`WORKING_RESERVE`](crate::secure_mem::WORKING_RESERVE) for working buffers. A working buffer
//! can be larger than that reserve, Argon2id's blocks (256 MiB to 4 GiB) above all, and then a
//! full cache would push it a level down although it fits without the cache. So when the budget
//! refuses a working charge, every registered cache is asked for the shortfall, and the charge is
//! tried again, in a bounded number of rounds, before any lower level is used. While it waits, no
//! cache charge succeeds, so the memory a round frees goes to the working buffer and not to the
//! next cache insert; a charge that was past that check when the wait began inserts its entry
//! within a round or two and the next round gives it back. The same asking and trying again
//! follows a refusal by the kernel that the crate's own count did not predict (memory that
//! something else in the process locks, which only the kernel counts): the lock is tried again
//! after the caches gave back, for working buffers and key arenas alike.
//!
//! **What this guarantees:** every entry no reader holds is given back, as far as the shortfall
//! needs it, before a working buffer falls, also while other threads insert into caches or
//! allocate (the rounds are bounded: a thread that keeps winning the memory a round freed can
//! still end the rounds with the buffer refused). **What it does not:** an entry a reader still
//! holds frees nothing when the cache lets go of it, so caches do not give it up and the buffer
//! falls as it did before; locked memory held by other working buffers or keys; a limit that
//! cannot fit the buffer alone; and a refusal by the kernel for a reason other than the lock
//! limit.
//!
//! **Why it cannot deadlock or run where it must not.** The callback runs only on the thread whose
//! working charge was refused, never in a `Drop` (a release only subtracts from a count), never in
//! the `pthread_atfork` handler (which only stores zeros) and never for a cache charge. A cache's
//! `reclaim` must not hold its own lock while it calls anything that can allocate a working
//! buffer, and no cache lock may be held across a working allocation: the registry lock is held
//! only to copy the list, never across a callback, and a callback that itself asks for a working
//! buffer finds the thread already reclaiming and gets no second round. A child made by `fork`
//! never calls its parent's caches, whose memory it does not hold, and never waits on a lock a
//! thread of the parent held at the fork: the registry belongs to one fork generation and is
//! published through an atomic pointer, like the key pool (`global`), and a child that finds the
//! one of an earlier generation makes its own before it touches any lock, leaving the inherited
//! registry, and the lock inside it, alone for good.

#![expect(
    unsafe_code,
    reason = "a lock-free pointer to the registry, so a forked child never waits on a lock"
)]

use std::cell::Cell;
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Arc, Mutex, Weak};

use crate::secure_mem::fork_generation::{self, Generation};

/// Something that holds locked memory it can give back.
pub trait Reclaim: Send + Sync {
    /// Gives back at least `bytes` of locked memory if it can, of what it holds and nobody else
    /// holds; returns the bytes it gave back. Called on the thread whose working buffer was
    /// refused, so it must not hold a lock that a thread allocating a working buffer can hold.
    fn reclaim(&self, bytes: usize) -> usize;
}

/// The caches of one fork generation. Never freed, so a pointer to one stays valid for the life
/// of the process; the one a forked child inherits is only read for its generation.
struct Registry {
    generation: Generation,
    caches: Mutex<Vec<Weak<dyn Reclaim>>>,
}

/// The registry of this process: null, or one from [`Box::into_raw`] in [`registry_in`] that is
/// never freed. An atomic rather than a `Mutex` or `OnceLock` for the reason the key pool's
/// pointer is: another thread of the parent may hold the lock at the fork.
static REGISTRY: AtomicPtr<Registry> = AtomicPtr::new(ptr::null_mut());

thread_local! {
    static RECLAIMING: Cell<bool> = const { Cell::new(false) };
}

/// The registry of the running process's generation in `published`, made and published if there
/// is none or the one there belongs to an earlier generation (a forked child's parent's), whose
/// lock is never taken.
fn registry_in(published: &AtomicPtr<Registry>) -> &'static Registry {
    let generation = fork_generation::current();
    loop {
        let seen = published.load(Ordering::Acquire);
        // SAFETY: null, or a registry that is never freed (see `REGISTRY`); in a forked child it
        // points into the child's own copy of the parent's heap, valid memory of which only the
        // generation is read here.
        if let Some(registry) = unsafe { seen.as_ref() }
            && registry.generation == generation
        {
            return registry;
        }
        let new = Box::into_raw(Box::new(Registry {
            generation,
            caches: Mutex::new(Vec::new()),
        }));
        match published.compare_exchange(seen, new, Ordering::AcqRel, Ordering::Acquire) {
            // SAFETY: `new` is a live allocation from `Box::into_raw` just above, now published
            // and never freed.
            Ok(_) => return unsafe { &*new },
            // SAFETY: another thread published first, so `new` was never shared; this reclaims
            // the only owner of the allocation made above.
            Err(_) => drop(unsafe { Box::from_raw(new) }),
        }
    }
}

/// Registers a cache. Only a weak reference is kept: a dropped cache is forgotten.
pub fn register_reclaimer(cache: Weak<dyn Reclaim>) {
    register_in(registry_in(&REGISTRY), cache);
}

fn register_in(registry: &Registry, cache: Weak<dyn Reclaim>) {
    let Ok(mut caches) = registry.caches.lock() else {
        return;
    };
    // Registrations of dead caches are dropped here.
    caches.retain(|entry| entry.strong_count() > 0);
    caches.push(cache);
}

/// Whether this thread is inside a cache's `reclaim`, where no second round is made.
pub(crate) fn reclaiming_here() -> bool {
    RECLAIMING.with(Cell::get)
}

/// Asks the registered caches for `bytes`, in registration order, until they gave that many;
/// returns what was given back. Does nothing inside a callback of its own thread.
#[cfg_attr(
    not(all(target_os = "linux", not(miri))),
    expect(dead_code, reason = "only Linux locks memory")
)]
pub(crate) fn run(bytes: usize) -> usize {
    run_in(registry_in(&REGISTRY), bytes)
}

fn run_in(registry: &Registry, bytes: usize) -> usize {
    if bytes == 0 || reclaiming_here() {
        return 0;
    }
    let caches: Vec<Arc<dyn Reclaim>> = {
        let Ok(caches) = registry.caches.lock() else {
            return 0;
        };
        caches.iter().filter_map(Weak::upgrade).collect()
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
    use std::sync::atomic::AtomicUsize;

    use super::*;

    struct Counting(AtomicUsize);

    impl Reclaim for Counting {
        fn reclaim(&self, _bytes: usize) -> usize {
            self.0.fetch_add(1, Ordering::AcqRel);
            0
        }
    }

    /// A registry of the test's own: the process's is touched by every refused charge.
    fn own_registry() -> Registry {
        Registry {
            generation: fork_generation::current(),
            caches: Mutex::new(Vec::new()),
        }
    }

    /// The list holds caches that are alive and drops the others when one more is registered.
    #[test]
    fn the_list_keeps_live_caches_and_forgets_dropped_ones() {
        let registry = own_registry();
        let size = || registry.caches.lock().expect("lock").len();
        let first: Arc<dyn Reclaim> = Arc::new(Counting(AtomicUsize::new(0)));
        let second: Arc<dyn Reclaim> = Arc::new(Counting(AtomicUsize::new(0)));
        register_in(&registry, Arc::downgrade(&first));
        register_in(&registry, Arc::downgrade(&second));
        assert_eq!(size(), 2);
        drop(second);
        let third: Arc<dyn Reclaim> = Arc::new(Counting(AtomicUsize::new(0)));
        register_in(&registry, Arc::downgrade(&third));
        assert_eq!(size(), 2, "the dropped one was forgotten");
        drop((first, third));
    }

    /// The registry of an earlier generation is never used: a new one is published in its place,
    /// without its caches, which a forked child's memory does not hold.
    #[test]
    fn a_registry_of_another_generation_is_replaced_and_not_asked() {
        let published = AtomicPtr::new(ptr::null_mut());
        let ours = Arc::new(Counting(AtomicUsize::new(0)));
        let stale = Box::into_raw(Box::new(Registry {
            generation: fork_generation::current().of_another_process(),
            caches: Mutex::new(Vec::new()),
        }));
        published.store(stale, Ordering::Release);
        let theirs = Arc::new(Counting(AtomicUsize::new(0)));
        let weak_theirs: Weak<dyn Reclaim> = Arc::downgrade(&theirs) as _;
        // SAFETY: `stale` is the live allocation made above.
        register_in(unsafe { &*stale }, weak_theirs);
        let current = registry_in(&published);
        assert!(!ptr::eq(current, stale), "a registry of this generation");
        let weak_ours: Weak<dyn Reclaim> = Arc::downgrade(&ours) as _;
        register_in(current, weak_ours);
        assert_eq!(run_in(current, 1), 0);
        assert_eq!(ours.0.load(Ordering::Acquire), 1, "asked once");
        assert_eq!(theirs.0.load(Ordering::Acquire), 0, "the other one was not");
        assert!(
            ptr::eq(registry_in(&published), current),
            "the one of this generation stays"
        );
        // The process's registries are never freed; these two are the test's own, so it frees
        // them (and with them the weak references they hold), which Miri's leak check needs.
        let current = published.swap(ptr::null_mut(), Ordering::AcqRel);
        // SAFETY: both are live allocations of `Box::into_raw` (above and in `registry_in`) that
        // nothing else can reach: `published` is this test's own and now empty.
        unsafe {
            drop(Box::from_raw(current));
            drop(Box::from_raw(stale));
        }
    }

    /// A thread of the parent holds the registry lock at the fork. The child registers a cache
    /// and runs a round, and neither waits for a lock the child can never see released. The
    /// alarm kills a child that does wait.
    #[cfg(all(target_os = "linux", not(miri)))]
    #[test]
    #[expect(unsafe_code, reason = "fork and _exit have no safe interface")]
    fn a_child_forked_while_the_registry_lock_is_held_does_not_wait_on_it() {
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc;

        static PUBLISHED: AtomicPtr<Registry> = AtomicPtr::new(ptr::null_mut());
        let registry = registry_in(&PUBLISHED);
        let holding = Arc::new(AtomicBool::new(false));
        let (release, released) = mpsc::channel::<()>();
        let holder = {
            let holding = Arc::clone(&holding);
            std::thread::spawn(move || {
                let guard = registry.caches.lock().expect("lock");
                holding.store(true, Ordering::Release);
                released.recv().expect("released");
                drop(guard);
            })
        };
        while !holding.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // SAFETY: the child only registers, runs a round and calls `_exit`; the allocator and
        // the registry are the only things it touches, both fork-safe here (glibc resets its own
        // locks in its fork handlers, and the registry is the point of the test).
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // SAFETY: a plain system call.
            unsafe { libc::alarm(10) };
            let cache = Arc::new(Counting(AtomicUsize::new(0)));
            let weak: Weak<dyn Reclaim> = Arc::downgrade(&cache) as _;
            register_in(registry_in(&PUBLISHED), weak);
            let _ = run_in(registry_in(&PUBLISHED), 1);
            let asked = cache.0.load(Ordering::Acquire) == 1;
            // SAFETY: ends the child at once, without unwinding into the copied harness.
            unsafe { libc::_exit(i32::from(!asked)) }
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above, writing only `status`.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        release.send(()).expect("the holder waits");
        holder.join().expect("holder");
        assert_eq!(waited, pid, "waitpid");
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the child waited on the registry lock or did not ask its cache: {status}"
        );
    }
}

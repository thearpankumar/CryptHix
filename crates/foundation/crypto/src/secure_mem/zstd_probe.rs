//! What tests see of zstd's protected allocations: which are live, and a way to make one fail.
//!
//! Failures are armed per thread, since libzstd calls the allocator on the thread that uses the
//! context. Live blocks are kept for the whole process, each with the thread that allocated it, so
//! a context made on one thread and dropped on another is gone from the first thread's list too.
//! A context may be freed while its thread's locals are being destroyed, so every access to a
//! thread-local here tolerates one that is already gone (`try_with`): a panic in the free
//! callback aborts the process. Compiled only for this crate's own tests and for the test-only
//! `vectors` feature (FS-01: a release build never enables it).

use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// One live block libzstd holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LiveBlock {
    /// Address of its first byte.
    pub addr: usize,
    /// Bytes libzstd asked for.
    pub len: usize,
}

/// Every live block, with the number of the thread that allocated it.
static LIVE: Mutex<Vec<(u64, LiveBlock)>> = Mutex::new(Vec::new());
static THREADS: AtomicU64 = AtomicU64::new(1);

std::thread_local! {
    /// This thread's number, given at its first allocation; no destructor, so always readable.
    static THREAD: Cell<u64> = const { Cell::new(0) };
    /// Allocations still to succeed before one fails; `None` when no failure is armed.
    static FAIL_AFTER: Cell<Option<usize>> = const { Cell::new(None) };
    static FAILED: Cell<usize> = const { Cell::new(0) };
}

/// Disarms the failure when dropped.
#[must_use]
pub struct FailGuard(());

impl Drop for FailGuard {
    fn drop(&mut self) {
        let _ = FAIL_AFTER.try_with(|after| after.set(None));
    }
}

/// Makes this thread's allocation number `after` (0 is the next) fail, once, as the kernel
/// refusing the mapping would, and counts it in [`failures`].
pub fn fail_allocation(after: usize) -> FailGuard {
    FAILED.set(0);
    FAIL_AFTER.set(Some(after));
    FailGuard(())
}

/// How many allocations this thread had made to fail since the last [`fail_allocation`].
#[must_use]
pub fn failures() -> usize {
    FAILED.get()
}

/// The blocks that contexts made on this thread hold now, wherever they are used or dropped.
#[must_use]
pub fn live_blocks() -> Vec<LiveBlock> {
    let me = thread_number();
    LIVE.lock().map_or_else(
        |_| Vec::new(),
        |live| {
            live.iter()
                .filter(|(thread, _)| *thread == me)
                .map(|(_, block)| *block)
                .collect()
        },
    )
}

fn thread_number() -> u64 {
    THREAD
        .try_with(|number| {
            if number.get() == 0 {
                number.set(THREADS.fetch_add(1, Ordering::Relaxed));
            }
            number.get()
        })
        .unwrap_or(0)
}

/// Whether the armed failure is due now.
pub(super) fn should_fail() -> bool {
    FAIL_AFTER
        .try_with(|after| match after.get() {
            Some(0) => {
                after.set(None);
                FAILED.with(|failed| failed.set(failed.get() + 1));
                true
            }
            Some(left) => {
                after.set(Some(left - 1));
                false
            }
            None => false,
        })
        .unwrap_or(false)
}

std::thread_local! {
    /// Frees this thread made, and how many of them were not all zero once wiped.
    #[cfg(test)]
    static FREES: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// Counts a free and whether its memory was all zero after the wipe, just before it was unmapped.
#[cfg(test)]
pub(super) fn wiped(all_zero: bool) {
    let _ = FREES.try_with(|frees| {
        let (count, unwiped) = frees.get();
        frees.set((count + 1, unwiped + usize::from(!all_zero)));
    });
}

/// This thread's frees since it started, and how many were not wiped.
#[cfg(test)]
pub(super) fn frees_and_unwiped() -> (usize, usize) {
    FREES.get()
}

pub(super) fn made(block: LiveBlock) {
    let me = thread_number();
    if let Ok(mut live) = LIVE.lock() {
        live.push((me, block));
    }
}

pub(super) fn freed(addr: usize) {
    if let Ok(mut live) = LIVE.lock() {
        live.retain(|(_, block)| block.addr != addr);
    }
}

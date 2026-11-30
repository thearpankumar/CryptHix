//! Runs a workload once per crash point and checks what a restart would find (M-44).

use std::any::Any;
use std::error::Error;
use std::fmt;
use std::panic;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use crypthix_types::backend::{Backend, BackendError};

use crate::fault::Fault;
use crate::fault_backend::FaultBackend;
use crate::memory_backend::MemoryBackend;
use crate::op::{Op, OpKind};
use crypthix_types::store_key::StoreKey;

/// Where a run was crashed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CrashPoint {
    /// Operations that completed before the crash.
    pub after: u64,
    /// Operations the workload makes when nothing crashes.
    pub total: u64,
    /// The last operation that completed, if any.
    pub last: Option<Op>,
}

/// Why [`for_each_crash_point`] failed.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CrashFailure {
    /// The workload failed without any fault, so there is nothing to crash.
    DryRun(BackendError),
    /// A crashed run did not repeat the dry run's operations up to the crash, so the workload
    /// is not deterministic and its crash points mean nothing.
    Nondeterministic {
        /// Where the run was crashed.
        point: CrashPoint,
    },
    /// The state left by a crash broke an invariant.
    Invariant {
        /// Where the run was crashed.
        point: CrashPoint,
        /// What the check reported.
        message: String,
    },
}

impl fmt::Display for CrashFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CrashFailure::DryRun(error) => write!(f, "workload failed with no fault: {error}"),
            CrashFailure::Nondeterministic { point } => write!(
                f,
                "crash after {} of {} ops: the workload did not repeat its dry run",
                point.after, point.total
            ),
            CrashFailure::Invariant { point, message } => {
                write!(f, "crash after {} of {} ops", point.after, point.total)?;
                if let Some(op) = point.last {
                    write!(f, " (last: {:?} {:?})", op.kind, op.key)?;
                }
                write!(f, ": {message}")
            }
        }
    }
}

impl Error for CrashFailure {}

/// [`for_each_crash_point`] for a workload whose file names are not the same on every run, as
/// the shard names of the real write path are (the hash of random bytes): two runs are the same
/// if their operations are of the same kind on the same kind of file (a shard is a shard; a root
/// is the root with that sequence number) and put the same number of bytes, so a workload that
/// reorders its writes, or writes a different file, is still told apart.
///
/// # Errors
///
/// As [`for_each_crash_point`].
pub fn for_each_crash_point_shaped<T>(
    setup: impl Fn() -> MemoryBackend + Sync,
    workload: impl Fn(&dyn Backend) -> Result<T, BackendError> + Sync,
    check: impl Fn(CrashPoint, &MemoryBackend) -> Result<(), String> + Sync,
) -> Result<u64, CrashFailure> {
    drive(setup, workload, check, same_shape)
}

/// [`for_each_crash_point_shaped`] for a workload whose number of reads is not the same on every
/// run, as a commit's final check is: it reads the new nodes and the links to kept ones, and
/// which nodes are new depends on the random IDs of the blobs it stores, so how many packs it
/// fetches varies. Reads change nothing, so what must repeat is the sequence of writes: a
/// crashed run must make the same puts and deletes, in the same order and of the same shape, as
/// the dry run up to the crash. A run that has no more operations to crash has finished, and its
/// result is checked as the last crash point. Crash points go a few operations past the dry run's
/// count, since a run may read more. The last write of a commit, the root, is still crashed
/// before and after.
///
/// # Errors
///
/// As [`for_each_crash_point`], where a run is nondeterministic if its writes differ from the dry
/// run's.
pub fn for_each_crash_point_reads_vary<T>(
    setup: impl Fn() -> MemoryBackend + Sync,
    workload: impl Fn(&dyn Backend) -> Result<T, BackendError> + Sync,
    check: impl Fn(CrashPoint, &MemoryBackend) -> Result<(), String> + Sync,
) -> Result<u64, CrashFailure> {
    /// Crash points past the dry run's count: a run may make a few more reads.
    const SLACK: u64 = 12;
    let writes = |log: &[Op]| -> Vec<Op> {
        log.iter()
            .filter(|op| matches!(op.kind, OpKind::Put | OpKind::Delete))
            .copied()
            .collect()
    };
    let dry = FaultBackend::new(setup(), Fault::None);
    workload(&dry).map_err(CrashFailure::DryRun)?;
    let total = dry.ops();
    let log = dry.log();
    let dry_writes = writes(&log);
    run_points(total + SLACK, |after| {
        let backend = FaultBackend::new(setup(), Fault::CrashAfter(after));
        let _ = workload(&backend);
        let last = after
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| log.get(index).copied());
        let point = CrashPoint { after, total, last };
        let ran = backend.log();
        let prefix = usize::try_from(after).unwrap_or(usize::MAX).min(ran.len());
        let ran_writes = writes(&ran[..prefix]);
        let same = ran_writes.len() <= dry_writes.len()
            && ran_writes
                .iter()
                .zip(&dry_writes)
                .all(|(x, y)| same_shape(x, y));
        if !same {
            return Err(CrashFailure::Nondeterministic { point });
        }
        let survivor = backend.into_inner();
        check(point, &survivor).map_err(|message| CrashFailure::Invariant { point, message })
    })?;
    Ok(total)
}

/// Whether two operations are of the same kind on the same kind of file, whatever the file's ID,
/// with the same length for a put: a shard is a shard and a root with a given sequence number is
/// that root.
fn same_shape(a: &Op, b: &Op) -> bool {
    a.kind == b.kind
        && a.len == b.len
        && match (a.key, b.key) {
            (Some(x @ StoreKey::Root(_)), Some(y)) => x == y,
            (Some(x), Some(y)) => std::mem::discriminant(&x) == std::mem::discriminant(&y),
            (None, None) => true,
            _ => false,
        }
}

/// Crashes `workload` after every possible number of operations and checks each result.
///
/// The workload first runs once without faults to count its `N` operations. Then, for every
/// `k` in `0..=N`, it runs on a fresh store from `setup` with [`Fault::CrashAfter`]`(k)`; its
/// result is ignored, as a crashed process returns nothing. `check` receives the files that
/// survived, as a restarted process would find them, and returns an error message if an
/// invariant is broken. The workload must be deterministic.
///
/// Returns `N`.
///
/// # Errors
///
/// [`CrashFailure::DryRun`] if the workload fails without faults,
/// [`CrashFailure::Nondeterministic`] if a crashed run's operations before the crash differ
/// from the dry run's, or [`CrashFailure::Invariant`] for the first crash point whose check
/// fails.
pub fn for_each_crash_point<T>(
    setup: impl Fn() -> MemoryBackend + Sync,
    workload: impl Fn(&dyn Backend) -> Result<T, BackendError> + Sync,
    check: impl Fn(CrashPoint, &MemoryBackend) -> Result<(), String> + Sync,
) -> Result<u64, CrashFailure> {
    drive(setup, workload, check, |a, b| a == b)
}

fn drive<T>(
    setup: impl Fn() -> MemoryBackend + Sync,
    workload: impl Fn(&dyn Backend) -> Result<T, BackendError> + Sync,
    check: impl Fn(CrashPoint, &MemoryBackend) -> Result<(), String> + Sync,
    same_op: impl Fn(&Op, &Op) -> bool + Sync,
) -> Result<u64, CrashFailure> {
    let dry = FaultBackend::new(setup(), Fault::None);
    workload(&dry).map_err(CrashFailure::DryRun)?;
    let total = dry.ops();
    let log = dry.log();

    run_points(total, |after| {
        let backend = FaultBackend::new(setup(), Fault::CrashAfter(after));
        // A crashed workload's result is meaningless; only the surviving files matter.
        let _ = workload(&backend);
        let last = after
            .checked_sub(1)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| log.get(index).copied());
        let point = CrashPoint { after, total, last };
        // The run must have made the same first `after` operations, and tried one more unless
        // the crash point is the end.
        let ran = backend.log();
        let prefix = usize::try_from(after).unwrap_or(usize::MAX);
        let reached = after == total || backend.ops() > after;
        let prefix_same = match (ran.get(..prefix), log.get(..prefix)) {
            (Some(a), Some(b)) => a.iter().zip(b).all(|(x, y)| same_op(x, y)),
            (None, None) => true,
            _ => false,
        };
        if !reached || !prefix_same {
            return Err(CrashFailure::Nondeterministic { point });
        }
        let survivor = backend.into_inner();
        check(point, &survivor).map_err(|message| CrashFailure::Invariant { point, message })
    })?;
    Ok(total)
}

/// Runs `one` for every case `0..cases` on several threads, each case once, and returns the
/// error of the lowest failing case (the same on every run); `Ok` if none fails. A panic in
/// `one` fails the caller with its own message. For the fault loops of other tests, whose cases
/// are the cells of a table (a lie at a read, a damage to a shard).
///
/// # Errors
///
/// The error of the lowest case that fails.
pub fn for_each_case<E: Send>(
    cases: u64,
    one: impl Fn(u64) -> Result<(), E> + Sync,
) -> Result<(), E> {
    match cases.checked_sub(1) {
        Some(last) => run_points(last, one),
        None => Ok(()),
    }
}

/// The most threads that run crash points at once. Each holds a copy of the store and runs a
/// whole workload, which for a commit maps protected buffers of its own, so the count is
/// bounded whatever the machine offers: 8 workers of a commit hold at most 8 times its few MiB.
const MAX_WORKERS: usize = 8;

/// How many threads run `points` crash points: the machine's parallelism, at most
/// [`MAX_WORKERS`] and never more than the points.
fn worker_count(points: u64) -> usize {
    let available = thread::available_parallelism().map_or(1, usize::from);
    let wanted = usize::try_from(points).unwrap_or(usize::MAX);
    available.min(MAX_WORKERS).min(wanted).max(1)
}

/// Records the case a worker was running if it panics: names it on standard error (a panic in a
/// scoped thread reaches the test only as "a scoped thread panicked"), keeps it for the join so
/// the lowest panicking case is the one reported, and stops higher cases from starting.
struct CaseGuard<'a> {
    case: u64,
    slot: &'a AtomicU64,
    lowest_failure: &'a AtomicU64,
}

impl Drop for CaseGuard<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.slot.store(self.case, Ordering::SeqCst);
            self.lowest_failure.fetch_min(self.case, Ordering::SeqCst);
            #[expect(clippy::print_stderr, reason = "names the case of a panicking worker")]
            {
                eprintln!("crash point {} panicked", self.case);
            }
        }
    }
}

/// Runs `one` for every crash point `0..=last` on [`worker_count`] threads, each point once, and
/// returns the failure of the lowest failing point (so the same one on every run, whichever
/// thread finishes first). Workers take points in order, so when the lowest failure is known
/// every lower point has been started, and the workers stop taking points above it. A panic in
/// a worker fails the test with the message of the lowest panicking point, whichever thread ran
/// it, and counts as a failure at its point for the points above it.
fn run_points<E: Send>(last: u64, one: impl Fn(u64) -> Result<(), E> + Sync) -> Result<(), E> {
    let next = AtomicU64::new(0);
    let lowest_failure = AtomicU64::new(u64::MAX);
    let failure: Mutex<Option<(u64, E)>> = Mutex::new(None);
    let workers = worker_count(last.saturating_add(1));
    let panicked_at: Vec<AtomicU64> = (0..workers).map(|_| AtomicU64::new(u64::MAX)).collect();
    let worker = |slot: &AtomicU64| {
        loop {
            let after = next.fetch_add(1, Ordering::SeqCst);
            if after > last || after > lowest_failure.load(Ordering::SeqCst) {
                return;
            }
            let _guard = CaseGuard {
                case: after,
                slot,
                lowest_failure: &lowest_failure,
            };
            if let Err(error) = one(after) {
                let mut slot = failure.lock().expect("no worker panics holding the lock");
                if slot.as_ref().is_none_or(|(at, _)| after < *at) {
                    *slot = Some((after, error));
                }
                lowest_failure.fetch_min(after, Ordering::SeqCst);
            }
        }
    };
    let panics = thread::scope(|scope| {
        let handles: Vec<_> = panicked_at
            .iter()
            .map(|slot| scope.spawn(|| worker(slot)))
            .collect();
        let mut lowest_panic: Option<(u64, Box<dyn Any + Send>)> = None;
        for (handle, slot) in handles.into_iter().zip(&panicked_at) {
            if let Err(payload) = handle.join() {
                let case = slot.load(Ordering::SeqCst);
                if lowest_panic.as_ref().is_none_or(|(at, _)| case < *at) {
                    lowest_panic = Some((case, payload));
                }
            }
        }
        lowest_panic
    });
    if let Some((_, payload)) = panics {
        // The worker's own message, not the scope's "a scoped thread panicked".
        panic::resume_unwind(payload);
    }
    match failure
        .into_inner()
        .expect("no worker panics holding the lock")
    {
        Some((_, error)) => Err(error),
        None => Ok(()),
    }
}

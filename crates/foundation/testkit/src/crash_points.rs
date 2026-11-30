//! Runs a workload once per crash point and checks what a restart would find (M-44).

use std::error::Error;
use std::fmt;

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
    setup: impl Fn() -> MemoryBackend,
    workload: impl Fn(&dyn Backend) -> Result<T, BackendError>,
    check: impl FnMut(CrashPoint, &MemoryBackend) -> Result<(), String>,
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
    setup: impl Fn() -> MemoryBackend,
    workload: impl Fn(&dyn Backend) -> Result<T, BackendError>,
    mut check: impl FnMut(CrashPoint, &MemoryBackend) -> Result<(), String>,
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
    for after in 0..=total + SLACK {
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
        check(point, &survivor).map_err(|message| CrashFailure::Invariant { point, message })?;
    }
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
    setup: impl Fn() -> MemoryBackend,
    workload: impl Fn(&dyn Backend) -> Result<T, BackendError>,
    check: impl FnMut(CrashPoint, &MemoryBackend) -> Result<(), String>,
) -> Result<u64, CrashFailure> {
    drive(setup, workload, check, |a, b| a == b)
}

fn drive<T>(
    setup: impl Fn() -> MemoryBackend,
    workload: impl Fn(&dyn Backend) -> Result<T, BackendError>,
    mut check: impl FnMut(CrashPoint, &MemoryBackend) -> Result<(), String>,
    same_op: impl Fn(&Op, &Op) -> bool,
) -> Result<u64, CrashFailure> {
    let dry = FaultBackend::new(setup(), Fault::None);
    workload(&dry).map_err(CrashFailure::DryRun)?;
    let total = dry.ops();
    let log = dry.log();

    for after in 0..=total {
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
        check(point, &survivor).map_err(|message| CrashFailure::Invariant { point, message })?;
    }
    Ok(total)
}

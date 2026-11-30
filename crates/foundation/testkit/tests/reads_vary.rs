//! A crash driver for workloads whose number of reads changes from run to run (M-44).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crypthix_testkit::{
    CrashFailure, MemoryBackend, for_each_crash_point_reads_vary, for_each_crash_point_shaped,
};
use crypthix_types::backend::{Backend, BackendError, ByteRange, PutMode, ReadMode};
use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::StoreKey;

fn shard(n: u8) -> StoreKey {
    StoreKey::Shard(ShardId::try_from_bytes([n; 32]).expect("non-zero"))
}

fn setup() -> MemoryBackend {
    MemoryBackend::from_files(BTreeMap::from([(
        StoreKey::Root(RootSeq::FIRST),
        b"1".to_vec(),
    )]))
}

/// Two writes with a number of reads between them that is different on every run.
fn varying(runs: &AtomicU64, swap: bool) -> impl Fn(&dyn Backend) -> Result<(), BackendError> + '_ {
    move |backend| {
        let reads = runs.fetch_add(1, Ordering::SeqCst) % 4;
        let (a, b) = if swap { (2, 1) } else { (1, 2) };
        let _ = backend.put(&shard(a), &[a; 8], PutMode::IfAbsent)?;
        for _ in 0..reads {
            let _ = backend.get(&shard(a), ByteRange::prefix(8), ReadMode::Uncached)?;
        }
        let _ = backend.put(&shard(b), &[b; 8], PutMode::IfAbsent)?;
        Ok(())
    }
}

#[test]
fn a_workload_whose_reads_vary_is_crashed_at_every_write() {
    let runs = AtomicU64::new(0);
    let seen_after_first_write = AtomicBool::new(false);
    let total = for_each_crash_point_reads_vary(setup, varying(&runs, false), |_, survivor| {
        let files = survivor.files();
        // The second shard exists only if the first does.
        if files.contains_key(&shard(2)) && !files.contains_key(&shard(1)) {
            return Err("second write without the first".to_owned());
        }
        if files.contains_key(&shard(1)) && !files.contains_key(&shard(2)) {
            seen_after_first_write.store(true, Ordering::SeqCst);
        }
        Ok(())
    })
    .expect("every crash point is safe");
    assert!(total >= 2);
    assert!(
        seen_after_first_write.load(Ordering::SeqCst),
        "a crash between the two writes was checked"
    );
}

#[test]
fn the_strict_driver_refuses_the_same_workload() {
    let runs = AtomicU64::new(0);
    let result = for_each_crash_point_shaped(setup, varying(&runs, false), |_, _| Ok(()));
    assert!(matches!(result, Err(CrashFailure::Nondeterministic { .. })));
}

#[test]
fn writes_that_change_order_between_runs_are_still_refused() {
    let runs = AtomicU64::new(0);
    let order = |backend: &dyn Backend| {
        let n = runs.fetch_add(1, Ordering::SeqCst);
        let (a, b) = if n == 0 { (1, 2) } else { (2, 1) };
        let _ = backend.put(&shard(a), &[a; 8], PutMode::IfAbsent)?;
        // A put of another length makes the two orders differ in shape.
        let _ = backend.put(&shard(b), &[b; 12][..8 + usize::from(b)], PutMode::IfAbsent)?;
        Ok(())
    };
    let result = for_each_crash_point_reads_vary(setup, order, |_, _| Ok(()));
    assert!(matches!(result, Err(CrashFailure::Nondeterministic { .. })));
}

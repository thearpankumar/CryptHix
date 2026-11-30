//! The crash drivers run their crash points on several threads (a faster test of the same
//! cases): every case once, the first failing case in order reported on every run, a panic in a
//! worker failing the test, and a workload that does not repeat still found.

use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, ThreadId};
use std::time::Duration;

use crypthix_testkit::{
    CrashFailure, MemoryBackend, for_each_crash_point, for_each_crash_point_reads_vary,
    for_each_crash_point_shaped,
};
use crypthix_types::backend::{Backend, BackendError, PutMode};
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

/// Twenty-four puts: 24 operations, so 25 crash points.
fn workload(backend: &dyn Backend) -> Result<(), BackendError> {
    for n in 1..=24 {
        let _ = backend.put(&shard(n), &[n; 8], PutMode::IfAbsent)?;
    }
    Ok(())
}

fn many_threads() -> bool {
    thread::available_parallelism().is_ok_and(|n| n.get() > 1)
}

#[test]
fn every_crash_point_is_checked_exactly_once() {
    for driver in 0..3 {
        let seen = Mutex::new(Vec::new());
        let check = |point: crypthix_testkit::CrashPoint, _: &MemoryBackend| {
            seen.lock().expect("not poisoned").push(point.after);
            Ok(())
        };
        let total = match driver {
            0 => for_each_crash_point(setup, workload, check),
            1 => for_each_crash_point_shaped(setup, workload, check),
            _ => for_each_crash_point_reads_vary(setup, workload, check),
        }
        .expect("every point is safe");
        assert_eq!(total, 24);
        let mut seen = seen.into_inner().expect("not poisoned");
        seen.sort_unstable();
        // The reads-vary driver also goes a few points past the dry run's count.
        let wanted: Vec<u64> = (0..seen.len() as u64).collect();
        assert_eq!(
            seen, wanted,
            "driver {driver}: each point once, none missing"
        );
        assert!(seen.len() >= 25, "driver {driver}: {} points", seen.len());
    }
}

#[test]
fn the_crash_points_are_spread_over_threads() {
    if !many_threads() {
        return;
    }
    let ids = Mutex::new(HashSet::<ThreadId>::new());
    for_each_crash_point(setup, workload, |_, _| {
        ids.lock()
            .expect("not poisoned")
            .insert(thread::current().id());
        // Long enough that one worker cannot take every point before another starts.
        thread::sleep(Duration::from_millis(20));
        Ok(())
    })
    .expect("every point is safe");
    let used = ids.into_inner().expect("not poisoned").len();
    assert!(used > 1, "the checks ran on {used} thread");
}

#[test]
fn the_first_failing_point_in_order_is_the_one_reported_on_every_run() {
    for _ in 0..20 {
        // Point 7 fails slowly and point 19 fails at once, so a driver that reports whichever
        // finishes first reports 19.
        let failure = for_each_crash_point(setup, workload, |point, _| match point.after {
            7 => {
                thread::sleep(Duration::from_millis(40));
                Err("seven".to_owned())
            }
            19 => Err("nineteen".to_owned()),
            _ => Ok(()),
        })
        .expect_err("two points fail");
        let CrashFailure::Invariant { point, message } = failure else {
            panic!("{failure:?}");
        };
        assert_eq!((point.after, message.as_str()), (7, "seven"));
    }
}

#[test]
fn the_lowest_failing_point_wins_when_a_higher_one_is_found_last() {
    for _ in 0..20 {
        // Points 0 and 1 are both running when they fail, 0 after 10 ms and 1 after 60 ms, so the
        // failure found last is the higher point's: a driver that keeps the last one reports 1.
        let failure = for_each_crash_point(setup, workload, |point, _| match point.after {
            0 => {
                thread::sleep(Duration::from_millis(10));
                Err("zero".to_owned())
            }
            1 => {
                thread::sleep(Duration::from_millis(60));
                Err("one".to_owned())
            }
            _ => Ok(()),
        })
        .expect_err("two points fail");
        let CrashFailure::Invariant { point, message } = failure else {
            panic!("{failure:?}");
        };
        assert_eq!((point.after, message.as_str()), (0, "zero"));
    }
}

#[test]
#[should_panic(expected = "a check that panics")]
fn a_panic_in_a_worker_fails_the_test() {
    let _ = for_each_crash_point(setup, workload, |point, _| {
        assert!(point.after != 13, "a check that panics");
        Ok(())
    });
}

#[test]
fn the_lowest_panicking_point_is_the_one_reported_on_every_run() {
    for _ in 0..20 {
        // Point 7 panics slowly and point 19 at once, so a join in thread order or a report of
        // whichever panics first names 19.
        let outcome = std::panic::catch_unwind(|| {
            let _ = for_each_crash_point(setup, workload, |point, _| {
                if point.after == 7 {
                    thread::sleep(Duration::from_millis(40));
                    panic!("seven panics");
                }
                assert!(point.after != 19, "nineteen panics");
                Ok(())
            });
        });
        let payload = outcome.expect_err("two points panic");
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .expect("a text payload");
        assert!(message.contains("seven panics"), "{message}");
    }
}

#[test]
fn a_workload_that_does_not_repeat_is_still_found() {
    let runs = AtomicU64::new(0);
    let wobbly = |backend: &dyn Backend| {
        // Every run writes the same shards except the 9th, which writes one of another length.
        let run = runs.fetch_add(1, Ordering::SeqCst);
        for n in 1..=24u8 {
            let len = if run == 9 && n == 3 { 9 } else { 8 };
            let _ = backend.put(&shard(n), &vec![n; len], PutMode::IfAbsent)?;
        }
        Ok(())
    };
    let result = for_each_crash_point_shaped(setup, wobbly, |_, _| Ok(()));
    assert!(
        matches!(result, Err(CrashFailure::Nondeterministic { .. })),
        "{result:?}"
    );
}

#[test]
fn a_failure_names_its_case() {
    let failure = for_each_crash_point_reads_vary(setup, workload, |point, _| {
        if point.after == 5 {
            Err("broken".to_owned())
        } else {
            Ok(())
        }
    })
    .expect_err("point 5 fails");
    assert!(
        failure.to_string().contains("crash after 5 of 24 ops"),
        "{failure}"
    );
}

#[test]
fn every_case_of_a_table_runs_once_and_the_first_failure_in_order_is_reported() {
    use crypthix_testkit::for_each_case;
    let seen = Mutex::new(Vec::new());
    for_each_case(37, |case| -> Result<(), String> {
        seen.lock().expect("not poisoned").push(case);
        Ok(())
    })
    .expect("no case fails");
    let mut seen = seen.into_inner().expect("not poisoned");
    seen.sort_unstable();
    assert_eq!(seen, (0..37).collect::<Vec<_>>());
    for _ in 0..20 {
        let error = for_each_case(37, |case| match case {
            4 => {
                thread::sleep(Duration::from_millis(30));
                Err("four")
            }
            30 => Err("thirty"),
            _ => Ok(()),
        })
        .expect_err("two cases fail");
        assert_eq!(error, "four");
    }
    assert_eq!(for_each_case(0, |_| Err::<(), _>("never")), Ok(()));
}

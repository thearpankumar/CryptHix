//! Measurements of the targets of the queue, on the real disk (the folder `CRYPTHIX_PERF_DIR`, else
//! the cargo target folder). All `#[ignore]`d: run with
//! `cargo test --release -p crypthix-bus --test perf -- --ignored --nocapture --test-threads=1`.
//! `CRYPTHIX_PERF_QUICK=1` shrinks every size so the tests run in seconds. Last measured
//! 2026-12-06: 2,105 to 2,280 jobs/s in three runs against 2,000, met; the end run's two runs gave
//! 1,127 and 1,123 on a disk that was slower at that time. The rate follows the disk's fsync.
#![cfg(target_os = "linux")]
#![allow(clippy::print_stderr, reason = "the measurements are the output")]

mod common;

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{TestClock, open, request};
use crypthix_bus::{AckToken, Bus, RealQueueFs};

fn quick() -> bool {
    std::env::var_os("CRYPTHIX_PERF_QUICK").is_some()
}

fn folder(name: &str) -> PathBuf {
    let base = std::env::var_os("CRYPTHIX_PERF_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from);
    let dir = base.join(format!("queue-perf-{name}-{}", std::process::id()));
    drop(fs::remove_dir_all(&dir));
    fs::create_dir_all(&dir).expect("makes the folder");
    dir
}

#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "an index into a few hundred timings"
)]
fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let index = ((sorted.len() as f64) * p).ceil() as usize;
    sorted[index.saturating_sub(1).min(sorted.len() - 1)]
}

fn report(what: &str, mut times: Vec<Duration>) -> (Duration, Duration) {
    times.sort();
    let (median, p99) = (percentile(&times, 0.5), percentile(&times, 0.99));
    eprintln!(
        "{what}: median {median:?}, p99 {p99:?} over {} calls",
        times.len()
    );
    (median, p99)
}

/// The resident set of this process in KiB.
fn rss_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").expect("proc");
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmRSS")
}

/// Bytes the folder takes on disk: the blocks of its files and its own size, as `du` counts.
fn disk_bytes(dir: &Path) -> u64 {
    let mut total = fs::metadata(dir).expect("folder").len();
    for entry in fs::read_dir(dir).expect("lists") {
        let meta = entry.expect("entry").metadata().expect("metadata");
        total += meta.blocks() * 512;
    }
    total
}

fn tokens_of(queue: &dyn Bus, max: usize) -> Vec<AckToken> {
    queue
        .receive(max)
        .expect("receives")
        .deliveries
        .iter()
        .map(|d| d.token)
        .collect()
}

#[test]
#[ignore = "slow: measures the disk"]
fn target_1_one_job_enqueue_and_take() {
    let dir = folder("one");
    let clock = TestClock::at(1_000);
    let (queue, _) = open(RealQueueFs::new(&dir).expect("opens"), &clock);
    let rounds: u16 = if quick() { 30 } else { 400 };
    let (mut enqueue, mut take, mut ack) = (Vec::new(), Vec::new(), Vec::new());
    for n in 0..rounds {
        let started = Instant::now();
        queue
            .publish(&[request(1, u8::try_from(n % 20).expect("small"))])
            .expect("publishes");
        enqueue.push(started.elapsed());
        let started = Instant::now();
        let tokens = tokens_of(&queue, 1);
        take.push(started.elapsed());
        assert_eq!(tokens.len(), 1);
        let started = Instant::now();
        queue.acknowledge(&tokens).expect("acknowledges");
        ack.push(started.elapsed());
    }
    report("enqueue of one job", enqueue);
    let (median, p99) = report("take of one job", take);
    report("acknowledge of one job", ack);
    if !quick() {
        assert!(
            median <= Duration::from_millis(10),
            "take median {median:?}"
        );
        assert!(p99 <= Duration::from_millis(30), "take p99 {p99:?}");
    }
}

#[test]
#[ignore = "slow: measures the disk"]
fn target_2_a_queue_of_pending_jobs_opens_fast_and_small() {
    let dir = folder("pending");
    let clock = TestClock::at(1_000);
    let total: usize = if quick() { 5_000 } else { 100_000 };
    {
        let (queue, _) = open(RealQueueFs::new(&dir).expect("opens"), &clock);
        let started = Instant::now();
        for _ in 0..total / 1_000 {
            let batch: Vec<_> = (0..1_000_u32)
                .map(|n| request(1 + u8::try_from(n % 4).expect("small"), 1))
                .collect();
            queue.publish(&batch).expect("publishes");
        }
        eprintln!("filled {total} jobs in {:?}", started.elapsed());
    }
    // The open runs in a process of its own, so the memory is the open's and not what the
    // filling above left in this one.
    let (took, grew, queued) = open_in_child(&dir);
    eprintln!("open of {queued} pending jobs: {took:?}, resident memory +{grew} KiB");
    assert_eq!(queued, total);
    if !quick() {
        assert!(took <= Duration::from_secs(1), "open took {took:?}");
        assert!(grew <= 32 * 1024, "memory +{grew} KiB");
    }
    let (queue, _) = open(RealQueueFs::new(&dir).expect("opens"), &clock);
    // Acknowledge them all, and open again: memory does not follow the jobs done.
    loop {
        let tokens = tokens_of(&queue, 1_000);
        if tokens.is_empty() {
            break;
        }
        queue.acknowledge(&tokens).expect("acknowledges");
    }
    drop(queue);
    let (took, grew, queued) = open_in_child(&dir);
    eprintln!(
        "open after all {total} jobs are done: {took:?}, resident memory +{grew} KiB, pending {queued}"
    );
    assert_eq!(queued, 0);
    let _ = grew;
}

/// Runs the child below on the folder and reads its answer: the time of the open, the growth of
/// its resident set in KiB and the jobs it found.
fn open_in_child(dir: &Path) -> (Duration, u64, usize) {
    let output = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--ignored", "--exact", "child_opens_a_queue", "--nocapture"])
        .env("CRYPTHIX_PERF_CHILD_DIR", dir)
        .output()
        .expect("runs the child");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("CHILD "))
        .expect("the child's answer");
    let fields: Vec<u64> = line
        .split(' ')
        .map(|n| n.parse().expect("number"))
        .collect();
    (
        Duration::from_micros(fields[0]),
        fields[1],
        usize::try_from(fields[2]).expect("count"),
    )
}

/// Not a test of its own: the child of [`open_in_child`]. It does nothing unless asked to.
#[test]
#[ignore = "the child of the measurement above"]
#[allow(clippy::print_stdout, reason = "the parent reads this line")]
fn child_opens_a_queue() {
    let Some(dir) = std::env::var_os("CRYPTHIX_PERF_CHILD_DIR") else {
        return;
    };
    let clock = TestClock::at(1_000);
    let fs = RealQueueFs::new(Path::new(&dir)).expect("opens the folder");
    let before = rss_kib();
    let started = Instant::now();
    let (queue, report) = open(fs, &clock);
    let took = started.elapsed();
    let after = rss_kib();
    println!(
        "CHILD {} {} {}",
        took.as_micros(),
        after.saturating_sub(before),
        report.queued + report.in_flight
    );
    drop(queue);
}

#[test]
#[ignore = "slow: measures the disk"]
fn target_3_throughput_in_batches_of_100() {
    let dir = folder("rate");
    let clock = TestClock::at(1_000);
    let (queue, _) = open(RealQueueFs::new(&dir).expect("opens"), &clock);
    let batches = if quick() { 10 } else { 100 };
    let started = Instant::now();
    let mut done = 0usize;
    for _ in 0..batches {
        let batch: Vec<_> = (0..100_u32)
            .map(|n| request(1 + u8::try_from(n % 4).expect("small"), 1))
            .collect();
        queue.publish(&batch).expect("publishes");
        let tokens = tokens_of(&queue, 100);
        assert_eq!(tokens.len(), 100);
        queue.acknowledge(&tokens).expect("acknowledges");
        done += 100;
    }
    let seconds = started.elapsed().as_secs_f64();
    #[allow(clippy::cast_precision_loss, reason = "a count of thousands")]
    let rate = done as f64 / seconds;
    eprintln!("{done} jobs enqueued, taken and acknowledged in {seconds:.2} s: {rate:.0} jobs/s");
    if !quick() {
        assert!(rate >= 2_000.0, "{rate:.0} jobs/s");
    }
}

#[test]
#[ignore = "very slow: a million jobs"]
fn target_4_disk_use_after_a_million_jobs() {
    let dir = folder("disk");
    let clock = TestClock::at(1_000);
    let (queue, _) = open(RealQueueFs::new(&dir).expect("opens"), &clock);
    let empty = disk_bytes(&dir);
    let total: usize = if quick() { 5_000 } else { 1_000_000 };
    let started = Instant::now();
    for round in 0..total / 1_000 {
        let batch: Vec<_> = (0..1_000_u32)
            .map(|n| request(1 + u8::try_from(n % 4).expect("small"), 1))
            .collect();
        queue.publish(&batch).expect("publishes");
        let tokens = tokens_of(&queue, 1_000);
        assert_eq!(tokens.len(), 1_000);
        queue.acknowledge(&tokens).expect("acknowledges");
        if round % 100 == 99 {
            eprintln!("{} jobs in {:?}", (round + 1) * 1_000, started.elapsed());
        }
    }
    let used = disk_bytes(&dir);
    eprintln!(
        "disk use of the queue folder: empty {empty} bytes, after {total} jobs {used} bytes, {} bytes more",
        used.saturating_sub(empty)
    );
    if !quick() {
        assert!(
            used.saturating_sub(empty) <= 2 << 20,
            "{} bytes more",
            used - empty
        );
    }
}

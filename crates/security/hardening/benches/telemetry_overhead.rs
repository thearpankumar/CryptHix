//! Target: the eBPF telemetry (O6) adds at most 5% to a build-like workload. Measured at phase
//! end, in the virtual machine, as root: it loads BPF programs, so it refuses to run anywhere
//! else (`CRYPTHIX_VM_DIR` must be set, as for `tests/bpf_vm.rs`).
//!
//! The workload is what a build does to the machine: many short programs started one after the
//! other (fork, exec, exit) and many small files made, opened, read, renamed and removed. It runs
//! with the guard loaded and the telemetry not started, and with the telemetry started and read
//! once a second as the helper does. The two are alternated for a few cycles (the guard is taken
//! away and loaded again between them), and the medians are compared. The benchmark also checks
//! that the telemetry saw the workload, so a telemetry that counts nothing cannot pass.
//!
//! Run: `cargo bench -p crypthix-hardening --features bpf-lsm --bench telemetry_overhead`. It
//! exits non-zero when the target is missed, when it cannot measure, or when the telemetry saw
//! nothing.

#![cfg(all(target_os = "linux", feature = "bpf-lsm"))]
#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "the measurements are the output"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crypthix_hardening::bpf::loader::{Guard, LoadConfig};

/// The most the telemetry may add, in percent of the workload's time.
const TARGET_PERCENT: f64 = 5.0;
/// Alternations of "telemetry off" and "telemetry on".
const CYCLES: usize = 3;
/// Runs of the workload in each state of each cycle.
const RUNS: usize = 5;
/// Programs started and files handled in one run of the workload.
const PROGRAMS: usize = 400;
const FILES: usize = 4_000;

/// One run of the workload in `dir`: the time it took.
fn workload(dir: &Path) -> Duration {
    let start = Instant::now();
    for _ in 0..PROGRAMS {
        let status = Command::new("/bin/true")
            .stdin(Stdio::null())
            .status()
            .expect("starts /bin/true");
        assert!(status.success());
    }
    let mut seen = 0_u64;
    for n in 0..FILES {
        let path = dir.join(format!("f{n}"));
        fs::File::create(&path)
            .and_then(|mut f| f.write_all(&[7; 512]))
            .expect("writes");
        let mut buf = Vec::new();
        fs::File::open(&path)
            .and_then(|mut f| f.read_to_end(&mut buf))
            .expect("reads");
        seen += buf.len() as u64;
        let moved = dir.join(format!("g{n}"));
        fs::rename(&path, &moved).expect("renames");
        fs::remove_file(&moved).expect("removes");
    }
    assert_eq!(seen, FILES as u64 * 512);
    start.elapsed()
}

fn median(times: &mut [Duration]) -> Duration {
    times.sort();
    times[times.len() / 2]
}

fn load() -> Guard {
    Guard::load(&LoadConfig {
        pin_dir: PathBuf::from("/sys/fs/bpf/crypthix-bench"),
        daemon_uid: 990,
        helper_tgid: std::process::id(),
    })
    .expect("the guard loads and attaches in the guest")
}

fn main() -> ExitCode {
    let Some(vm_dir) = std::env::var_os("CRYPTHIX_VM_DIR") else {
        eprintln!("telemetry_overhead loads BPF programs: run it in the virtual machine only");
        return ExitCode::FAILURE;
    };
    let dir = PathBuf::from(vm_dir).join("telemetry-overhead");
    fs::create_dir_all(&dir).unwrap();
    let (mut off, mut on) = (Vec::new(), Vec::new());
    let mut counted = 0_u64;
    for _ in 0..CYCLES {
        // Telemetry off: the guard alone.
        let guard = load();
        for _ in 0..RUNS {
            off.push(workload(&dir));
        }
        guard.unpin_all();
        // Telemetry on, read once a second by a thread, as the helper reads it.
        let mut guard = load();
        guard.start_telemetry().expect("the telemetry starts");
        let guard = Arc::new(Mutex::new(guard));
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let (guard, stop) = (Arc::clone(&guard), Arc::clone(&stop));
            std::thread::spawn(move || {
                let mut events = 0_u64;
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(read) = guard.lock().unwrap().read_telemetry() {
                        events += read.events.len() as u64;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                events
            })
        };
        for _ in 0..RUNS {
            on.push(workload(&dir));
        }
        stop.store(true, Ordering::Relaxed);
        counted += reader.join().unwrap();
        Arc::into_inner(guard)
            .unwrap()
            .into_inner()
            .unwrap()
            .unpin_all();
    }
    let _ = fs::remove_dir_all(&dir);
    let (off, on) = (median(&mut off), median(&mut on));
    let percent = (on.as_secs_f64() / off.as_secs_f64() - 1.0) * 100.0;
    println!("workload without telemetry: {off:?}");
    println!("workload with telemetry:    {on:?}");
    println!("telemetry overhead: {percent:.2}% (target at most {TARGET_PERCENT}%)");
    println!("exec, fork and exit events the telemetry read: {counted}");
    if counted == 0 {
        eprintln!("the telemetry saw nothing: the measurement means nothing");
        return ExitCode::FAILURE;
    }
    if percent > TARGET_PERCENT {
        eprintln!("MISSED: the telemetry adds {percent:.2}%, over {TARGET_PERCENT}%");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

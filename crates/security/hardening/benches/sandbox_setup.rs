//! Target: setting the sandbox of one process (`no_new_privs`, a Landlock ruleset, a seccomp
//! allowlist) takes at most 5 ms.
//!
//! The sandbox cannot be undone, so each measurement runs in a fresh child process (this program
//! started with `child`), which times `sandbox::apply` and prints the microseconds. The parent
//! starts it eleven times and takes the median. Run it with `cargo bench -p crypthix-hardening
//! --bench sandbox_setup`; it exits non-zero when the target is missed.

#![allow(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "the measurements are the output"
)]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::process::{Command, ExitCode};
use std::time::Instant;

use crypthix_hardening::landlock::Rules;
use crypthix_hardening::sandbox::{Extra, Profile, apply};

const TARGET_MICROS: u128 = 5_000;
const RUNS: usize = 11;

fn child() -> ExitCode {
    let profile = Profile {
        name: "the benchmark",
        disk: Some(Rules {
            read: vec!["/".into()],
            read_execute: Vec::new(),
            read_write: vec![std::env::temp_dir()],
            connect_tcp: false,
        }),
        extra: &[Extra::WaitForChildren],
        unix_sockets: true,
        internet_sockets: false,
        require_landlock: false,
    };
    let start = Instant::now();
    let result = apply(&profile);
    let micros = start.elapsed().as_micros();
    if let Err(reason) = result {
        eprintln!("the sandbox was not set: {reason}");
        return ExitCode::FAILURE;
    }
    println!("{micros}");
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    if std::env::args().any(|a| a == "child") {
        return child();
    }
    let exe = std::env::current_exe().unwrap();
    let mut times: Vec<u128> = (0..RUNS)
        .map(|_| {
            let out = Command::new(&exe).arg("child").output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        })
        .collect();
    times.sort_unstable();
    let median = times[RUNS / 2];
    eprintln!(
        "sandbox setup for one process: median {median} us, best {} us, worst {} us (target at most {TARGET_MICROS} us)",
        times[0],
        times[RUNS - 1]
    );
    if median <= TARGET_MICROS {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

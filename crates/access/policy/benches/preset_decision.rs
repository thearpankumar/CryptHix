//! Target (U2): a decision on a preset secret path, with every preset loaded, takes a median of
//! at most 5 µs.
//!
//! The policy is the built-in one (every secret pattern, every steering pattern and every
//! preset) with a hundred rules of a user's own besides. The decisions cover a preset program
//! reading its own secret, a program that no preset names reading it, a secret nobody is named
//! for and a path outside every pattern. Run it with `cargo bench -p crypthix-policy --bench
//! preset_decision`; it exits non-zero when the target is missed.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::fmt::Write;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_policy::identity::{ExeHash, FileId, ProcessIdentity, ProgramId};
use crypthix_policy::rules::{NormalPath, Operation, Policy};

const DECISIONS: usize = 200_000;
const MEDIAN_LIMIT: Duration = Duration::from_micros(5);

fn caller(path: &str, byte: u8) -> ProcessIdentity {
    let hash = ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).unwrap();
    let program = ProgramId::new(FileId::new(1, u64::from(byte)), hash);
    let mut caller = ProcessIdentity::new(program, path.as_bytes().to_vec());
    caller.exe_protected = true;
    caller
}

fn main() -> ExitCode {
    let mut text = String::from("version = 1\n");
    for number in 0..100 {
        writeln!(
            text,
            "[[rule]]\npath = \"projects/p{number}/**\"\nallow = [\"/usr/bin/tool{}\"]",
            number % 7
        )
        .unwrap();
    }
    let policy = Policy::parse(text.as_bytes()).unwrap();
    let callers = [
        caller("/usr/bin/ssh", 1),
        caller("/usr/bin/python3", 2),
        caller("/usr/bin/docker", 3),
        caller("/usr/bin/kubectl", 4),
    ];
    let paths: Vec<NormalPath> = [
        "home/u/.ssh/id_ed25519",
        "home/u/.aws/credentials",
        "home/u/.kube/config",
        "home/u/projects/p3/.env",
        "home/u/.config/gcloud/credentials.db",
        "home/u/projects/p5/src/main.rs",
        "home/u/.docker/config.json",
        "home/u/server.pem",
        // The copies an editor and Python make are decided through the shadow list (A9).
        "home/u/.ssh/.id_ed25519.swp",
        "home/u/projects/p3/.env~",
        "home/u/projects/p5/src/__pycache__/main.cpython-312.pyc",
    ]
    .iter()
    .map(|text| NormalPath::parse(text.as_bytes()).unwrap())
    .collect();
    let mut times = Vec::with_capacity(DECISIONS);
    for round in 0..DECISIONS {
        let (who, path) = (&callers[round % callers.len()], &paths[round % paths.len()]);
        let start = Instant::now();
        let decision = policy.decide(who, path, Operation::Read);
        times.push(start.elapsed());
        std::hint::black_box(decision);
    }
    times.sort_unstable();
    let median = times[DECISIONS / 2];
    let p99 = times[DECISIONS * 99 / 100];
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    eprintln!(
        "preset_decision: median {median:?} (limit {MEDIAN_LIMIT:?}), p99 {p99:?}, {cpus} CPUs, load {}",
        load.trim()
    );
    if median <= MEDIAN_LIMIT {
        ExitCode::SUCCESS
    } else {
        eprintln!("preset_decision: TARGET MISSED");
        ExitCode::FAILURE
    }
}

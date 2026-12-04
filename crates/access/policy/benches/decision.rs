//! Target 2: a policy decision over 1,000 rules takes a median of at most 5 µs.
//!
//! The rules are per-project, the way a policy of that size is written (`projects/pNNN/**` and
//! the secrets below it), so each has a component of its own that the index files it under; a
//! policy of a thousand rules that all start with `**/*` would be tried one by one and is not
//! what the target measures. The decisions cover a secret read by a named program, a secret
//! read by an unknown one and an ordinary read. Run it with `cargo bench -p crypthix-policy
//! --bench decision`; it exits non-zero when the target is missed.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::fmt::Write;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_policy::identity::{
    Ancestry, ExeHash, FileId, HardeningMode, LaunchFlags, Placement, ProcessIdentity, ProgramId,
};
use crypthix_policy::rules::{NormalPath, Operation, Policy};

const RULES: usize = 1000;
const DECISIONS: usize = 200_000;
const MEDIAN_LIMIT: Duration = Duration::from_micros(5);

fn caller(path: &str, byte: u8) -> ProcessIdentity {
    ProcessIdentity {
        pid: 1,
        start_ticks: 1,
        program: ProgramId {
            file: FileId {
                dev: 1,
                ino: u64::from(byte),
            },
            hash: ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).unwrap(),
        },
        exe_path: path.as_bytes().to_vec(),
        exe_protected: true,
        uids: [1000; 4],
        cgroup: None,
        ancestors: Vec::new(),
        ancestry: Ancestry::Complete,
        launch: LaunchFlags::none(),
        has_tty: true,
        placement: Placement::Host,
        mode: HardeningMode::Degraded,
    }
}

fn main() -> ExitCode {
    let mut text = String::from("version = 1\n");
    for number in 0..RULES / 2 {
        writeln!(
            text,
            "[[rule]]\npath = \"projects/p{number}/**\"\nallow = [\"/usr/bin/tool{}\"]\n\
             [[rule]]\npath = \"projects/p{number}/.env*\"\nallow = [\"/usr/bin/tool{}\"]",
            number % 7,
            number % 5
        )
        .unwrap();
    }
    let policy = Policy::parse(text.as_bytes()).unwrap();
    assert_eq!(policy.rule_count(), RULES);
    let callers = [caller("/usr/bin/tool3", 3), caller("/usr/bin/other", 9)];
    let paths: Vec<NormalPath> = (0..64)
        .map(|n| {
            let project = (n * 37) % (RULES / 2);
            let leaf = ["src/main.rs", ".env", "docs/a/b/c.md", ".ssh/id_rsa"][n % 4];
            NormalPath::parse(format!("projects/p{project}/{leaf}").as_bytes()).unwrap()
        })
        .collect();
    let mut times = Vec::with_capacity(DECISIONS);
    for round in 0..DECISIONS {
        let (who, path) = (&callers[round % 2], &paths[round % paths.len()]);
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
        "decision: median {median:?} (limit {MEDIAN_LIMIT:?}), p99 {p99:?}, {RULES} rules, {cpus} CPUs, load {}",
        load.trim()
    );
    if median <= MEDIAN_LIMIT {
        ExitCode::SUCCESS
    } else {
        eprintln!("decision: TARGET MISSED");
        ExitCode::FAILURE
    }
}

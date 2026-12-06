//! Target: agent matching adds a median of at most 10 µs to a decision at the ancestor depth the
//! resolver reads, 16.
//!
//! The caller has the longest chain the resolver reads, 16 ancestors, none of which is an agent
//! (the walk visits every one against every profile), and the same chain with the agent's own
//! executable as its last member (the match is found at the end of the walk). The difference
//! between a decision with agent profiles and one with none is what matching adds. Run it with
//! `cargo bench -p crypthix-policy --bench agent_match --features test-support`; it exits
//! non-zero when the target is missed. It is not part of the fast suite. Last measured 2026-12-06:
//! 5.46 µs, met.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_policy::identity::{Ancestor, ExeHash, FileId, ProcessIdentity, ProgramId};
use crypthix_policy::rules::{NormalPath, Operation, Policy};

const DEPTH: usize = crypthix_policy::identity::MAX_ANCESTORS;
const DECISIONS: usize = 200_000;
const MEDIAN_LIMIT: Duration = Duration::from_micros(10);

fn program(byte: u8) -> ProgramId {
    ProgramId::new(
        FileId::new(1, u64::from(byte)),
        ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).unwrap(),
    )
}

fn caller(last: &str) -> ProcessIdentity {
    let mut who = ProcessIdentity::new(program(1), b"/usr/bin/cat".to_vec());
    who.exe_protected = true;
    for n in 0..DEPTH {
        let path = if n + 1 == DEPTH {
            last.to_owned()
        } else {
            format!("/usr/lib/some/long/path/to/program{n}")
        };
        who.ancestors.push(Ancestor::new(
            100 + u32::try_from(n).unwrap(),
            1,
            program(u8::try_from(n).unwrap() + 2),
            path.into_bytes(),
        ));
    }
    who
}

fn median(policy: &Policy, who: &ProcessIdentity, path: &NormalPath) -> Duration {
    let mut times = Vec::with_capacity(DECISIONS);
    for _ in 0..DECISIONS {
        let start = Instant::now();
        let decision = policy.evaluate(who, path, Operation::Read);
        times.push(start.elapsed());
        std::hint::black_box(decision.decision.verdict);
    }
    times.sort_unstable();
    times[DECISIONS / 2]
}

fn main() -> ExitCode {
    let policy = Policy::parse(b"version = 1\n").unwrap();
    let bare = Policy::parse(b"version = 1\n")
        .unwrap()
        .without_agents_for_tests();
    let path = NormalPath::parse(b"projects/app/src/main.rs").unwrap();
    let none = caller("/usr/bin/bash");
    let found = caller("/home/u/.local/share/claude/versions/2.1.0");
    let with_none = median(&policy, &none, &path);
    let with_found = median(&policy, &found, &path);
    let without = median(&bare, &none, &path);
    let added = with_none.max(with_found).saturating_sub(without);
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    eprintln!(
        "agent_match: depth {DEPTH}, no agent {with_none:?}, agent at the end {with_found:?}, \
         no profiles {without:?}, added {added:?} (limit {MEDIAN_LIMIT:?}), load {}",
        load.trim()
    );
    if added <= MEDIAN_LIMIT {
        ExitCode::SUCCESS
    } else {
        eprintln!("agent_match: TARGET MISSED");
        ExitCode::FAILURE
    }
}

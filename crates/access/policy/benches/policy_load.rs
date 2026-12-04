//! Target 3: loading and checking a 1,000-rule `policy.toml` takes at most 20 ms.
//!
//! It times `load_policy_file` (the ownership checks, the bounded read and the parse) on a file
//! of 1,000 rules, the median of 21 loads. Run it with `cargo bench -p crypthix-policy --bench
//! policy_load`; it exits non-zero when the target is missed.

#![allow(clippy::print_stderr, reason = "the measurements are the output")]
#![allow(
    clippy::unwrap_used,
    reason = "a benchmark that cannot start has nothing to report"
)]

use std::fmt::Write;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crypthix_policy::rules::load_policy_file;

const RULES: usize = 1000;
const LOADS: usize = 21;
const LIMIT: Duration = Duration::from_millis(20);

fn main() -> ExitCode {
    let dir = std::env::temp_dir().join(format!("chx-policy-load-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut text = String::from("version = 1\n");
    for number in 0..RULES {
        writeln!(
            text,
            "[[rule]]\npath = \"projects/p{number}/**/.env*\"\nallow = [\"/usr/bin/tool{}\", \"/usr/bin/git\"]\nproject = \"projects/p{number}\"",
            number % 7
        )
        .unwrap();
    }
    let file = dir.join("policy.toml");
    fs::write(&file, &text).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let owner = rustix::process::getuid().as_raw();
    let mut times = Vec::with_capacity(LOADS);
    for _ in 0..LOADS {
        let start = Instant::now();
        let policy = load_policy_file(&file, owner).unwrap();
        times.push(start.elapsed());
        assert_eq!(policy.rule_count(), RULES);
    }
    fs::remove_dir_all(&dir).unwrap();
    times.sort_unstable();
    let median = times[LOADS / 2];
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    eprintln!(
        "policy_load: median {median:?} (limit {LIMIT:?}) for {} bytes, {RULES} rules, {cpus} CPUs, load {}",
        text.len(),
        load.trim()
    );
    if median <= LIMIT {
        ExitCode::SUCCESS
    } else {
        eprintln!("policy_load: TARGET MISSED");
        ExitCode::FAILURE
    }
}

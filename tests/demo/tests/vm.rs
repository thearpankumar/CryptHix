//! Runs `tests/demo/demo.py` in a throwaway virtual machine and checks each of its results.
//!
//! Slow, and needs KVM, `vng` and release builds, so it is ignored in the normal run:
//!
//! ```text
//! cargo build --release -p crypthix-cli -p crypthixd -p crypthix-helper
//! cargo build --release -p crypthixd --example seed_policy
//! cargo test --manifest-path tests/Cargo.toml -p crypthix-demo --test vm -- --ignored --nocapture
//! ```
//!
//! The test passes only if the guest itself reports success: the runner returns the guest
//! script's exit status, and a guest that never finishes is a failure.
#![cfg(target_os = "linux")]
#![expect(
    clippy::print_stdout,
    reason = "the guest's log is the record of the run"
)]

use std::path::PathBuf;
use std::process::{Command, Stdio};

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// What the demo must print, as a line each, for the result to count.
const RESULTS: [&str; 6] = [
    "CHECK 0 ok: cat, the program the user chose, reads .env",
    "CHECK 1 ok: the npm postinstall (node) could not read .env",
    "CHECK 2 ok: the agent started with `crypthix agent run claude-code` could not read .env",
    "CHECK 3 ok: python read the code in the vault",
    "CHECK 3 ok: git status and git commit work in the project",
    "CHECK 4 ok: the agent's denied read of .env is in the feed",
];

#[test]
#[ignore = "slow: run at phase end; needs a throwaway virtual machine (vng, KVM) and release builds"]
fn vm_the_demo_shows_a_denied_postinstall_and_agent_and_working_python_and_git() {
    let root = repo();
    let out = Command::new("sh")
        .arg(root.join("tests/bench/run-vm.sh"))
        .arg(root.join("tests/demo/demo.py"))
        .env("CRYPTHIX_VM_TIMEOUT", "900")
        .env(
            "CRYPTHIX_VM_OUT",
            std::env::var("CRYPTHIX_VM_OUT").unwrap_or_else(|_| {
                root.join("target/tmp")
                    .join(format!("demo-out-{}", std::process::id()))
                    .to_string_lossy()
                    .into_owned()
            }),
        )
        .stdin(Stdio::null())
        .output()
        .expect("the runner starts");
    let log = String::from_utf8_lossy(&out.stdout).into_owned();
    println!("{log}{}", String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "the guest did not report success: {:?}",
        out.status
    );
    for line in RESULTS {
        assert!(
            log.lines().any(|l| l.starts_with(line)),
            "the guest's log lacks: {line}"
        );
    }
    assert!(
        log.lines().any(|l| l == "demo ok: every check passed"),
        "the guest did not say the demo passed"
    );
    assert!(
        !log.contains("CHECK") || !log.contains("FAILED"),
        "a check failed in the guest"
    );
    assert!(
        !log.contains("demo-secret-value-1234")
            || log.matches("demo-secret-value-1234").count() <= 1,
        "the secret appeared in the log beyond the chosen program's own read"
    );
}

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
const RESULTS: [&str; 11] = [
    "CHECK 0 ok: cat, the program the user chose, reads .env",
    "CHECK 0 ok: python3, outside any guard, reads .env",
    "CHECK 0 ok: node, outside npm, reads .env",
    "CHECK 1 ok: the npm postinstall (node) could not read .env",
    "CHECK 2 ok: the agent started with `crypthix agent run claude-code` read the code but could not read .env",
    "CHECK 3 ok: python read the code in the vault",
    "CHECK 3 ok: git status and git commit work in the project",
    "CHECK 3 ok: git status does not list .env to git",
    "CHECK 4 ok: the agent's denied read of .env is in the feed",
    "CHECK 4 ok: the denials of node (under npm) and the agent on the one .env path are in the log",
    "demo ok: every check passed",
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
            // Outside the repository: the guest can write only here.
            std::env::var("CRYPTHIX_VM_OUT").unwrap_or_else(|_| {
                std::env::temp_dir()
                    .join(format!("crypthix-demo-out-{}", std::process::id()))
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
        !log.contains("CHECK") || !log.contains("FAILED"),
        "a check failed in the guest"
    );
    assert_eq!(
        log.matches("demo-secret-value-1234").count(),
        0,
        "the secret appeared in the guest's log: no run prints it"
    );
}

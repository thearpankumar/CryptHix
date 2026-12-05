//! OQ-8: an agent that runs its commands in a sandbox of its own (Claude Code's bubblewrap, Codex's
//! Landlock and seccomp) is still the same tree to the daemon. A process in a new PID namespace is
//! resolved from the PID the daemon sees (the host one, which is what a file-system request
//! carries), and a sandbox that only unshares namespaces and restricts what a process may do leaves
//! the control group the launcher made unchanged, so cgroup matching survives it (M-4, R-65).
//!
//! Needs `bwrap` and unprivileged user namespaces; where either is missing the test says so and
//! passes, since a runner may refuse them.

#![cfg(target_os = "linux")]

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crypthix_policy::identity::{Placement, Resolver};

struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The processes below `pid` whose executable is called `name`.
fn descendant(pid: u32, name: &str) -> Option<u32> {
    let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).ok()?;
    for child in children
        .split_whitespace()
        .filter_map(|c| c.parse::<u32>().ok())
    {
        let comm = std::fs::read_to_string(format!("/proc/{child}/comm")).unwrap_or_default();
        if comm.trim() == name {
            return Some(child);
        }
        if let Some(found) = descendant(child, name) {
            return Some(found);
        }
    }
    None
}

#[test]
fn a_process_in_a_bubblewrap_pid_namespace_keeps_its_control_group_and_is_found_by_its_host_pid() {
    let sandbox = Command::new("bwrap")
        .args([
            "--unshare-pid",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
        ])
        .args(["sleep", "30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(sandbox) = sandbox else {
        let _ = writeln!(std::io::stderr(), "skipped: bwrap cannot be started");
        return;
    };
    let sandbox = Reaped(sandbox);
    let deadline = Instant::now() + Duration::from_secs(5);
    let inner = loop {
        if let Some(pid) = descendant(sandbox.0.id(), "sleep") {
            break pid;
        }
        if Instant::now() > deadline
            || std::fs::read_to_string(format!("/proc/{}/stat", sandbox.0.id())).is_err()
        {
            let _ = writeln!(
                std::io::stderr(),
                "skipped: bwrap did not start a sandbox here"
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut resolver = Resolver::new().expect("resolver");
    let inside = resolver
        .resolve(inner)
        .expect("the sandboxed process resolves by its host PID");
    let own = resolver
        .resolve(std::process::id())
        .expect("this process resolves");
    // The sandbox is another PID namespace, which the placement says...
    assert_eq!(inside.placement, Placement::Foreign);
    // ...and the control group is the launcher's, so a scope the launcher made still names it.
    assert_eq!(inside.cgroup, own.cgroup);
    assert!(inside.cgroup.is_some(), "a cgroup v2 path");
    // The sandbox's own program is in the ancestry, then the tree continues to this test.
    assert!(
        inside.ancestors.iter().any(|a| a.pid == std::process::id()),
        "the chain reaches the launcher: {:?}",
        inside.ancestors.iter().map(|a| a.pid).collect::<Vec<_>>()
    );
}

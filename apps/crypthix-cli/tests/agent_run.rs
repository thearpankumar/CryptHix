//! `crypthix agent run` with stand-in programs: a `systemd-run` that records how it was called
//! and a `claude` that prints what it was given, both found through `PATH`. No control group is
//! made and no real agent runs.
#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("agent-run-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

fn script(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// `systemd-run` as a stand-in: logs its arguments, answers the probe (`true`) at once and
/// otherwise runs what follows the `--`.
const SYSTEMD: &str = r#"printf '%s\n' "$@" >> "$LOG"
echo --- >> "$LOG"
while [ "$1" != "--" ]; do shift; done
shift
exec "$@""#;

fn crypthix(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_crypthix"))
        .args(args)
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("LOG", dir.join("log"))
        .env("HOME", dir)
        .output()
        .expect("runs")
}

#[test]
fn an_agent_is_started_in_a_scope_with_its_options_first_and_the_users_words_untouched() {
    let dir = bin_dir("ok");
    script(&dir, "systemd-run", SYSTEMD);
    script(&dir, "claude", "printf 'arg:%s\\n' \"$@\"");
    let out = crypthix(
        &dir,
        &["agent", "run", "claude-code", "--resume", "--", "-p"],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        printed.lines().collect::<Vec<_>>(),
        [
            "arg:--settings",
            "arg:{\"cleanupPeriodDays\":1}",
            "arg:--resume",
            "arg:--",
            "arg:-p"
        ]
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("transcripts are cleaned up"));
    let log = std::fs::read_to_string(dir.join("log")).expect("log");
    let calls: Vec<&str> = log.split("---\n").filter(|c| !c.is_empty()).collect();
    assert_eq!(calls.len(), 2, "the probe, then the agent: {log}");
    assert!(calls[0].contains("--unit=crypthix-agent-probe-") && calls[0].contains("true"));
    assert!(
        calls[1].contains("--unit=crypthix-agent-claude-code-"),
        "{}",
        calls[1]
    );
    assert!(calls[1].contains("--scope") && calls[1].contains("--user"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_agents_exit_status_is_the_launchers_and_a_scope_nobody_registered_is_said_to_grant_nothing()
{
    let dir = bin_dir("status");
    script(&dir, "systemd-run", SYSTEMD);
    script(&dir, "claude", "exit 3");
    // No daemon answers on this socket, and the stand-in makes no real scope.
    let out = Command::new(env!("CARGO_BIN_EXE_crypthix"))
        .args(["--socket"])
        .arg(dir.join("none.sock"))
        .args(["agent", "run", "claude-code"])
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("LOG", dir.join("log"))
        .env("HOME", &dir)
        .output()
        .expect("runs");
    assert_eq!(
        out.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains(
            "the agent's scope is not registered (the scope did not appear), so it gets no \
             access to code from its profile: it is denied secrets and asked about every other \
             file like an unknown program, and the tree grants nothing"
        ),
        "{said}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_agent_that_a_signal_ended_gives_the_launcher_exit_status_128_plus_the_signal() {
    let dir = bin_dir("signal");
    script(&dir, "systemd-run", SYSTEMD);
    script(&dir, "claude", "kill -TERM $$");
    let out = Command::new(env!("CARGO_BIN_EXE_crypthix"))
        .args(["--socket"])
        .arg(dir.join("none.sock"))
        .args(["agent", "run", "claude-code"])
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .env("LOG", dir.join("log"))
        .env("HOME", &dir)
        .output()
        .expect("runs");
    assert_eq!(out.status.code(), Some(143), "{out:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_name_that_is_not_a_profile_name_starts_nothing() {
    let dir = bin_dir("bad");
    script(&dir, "systemd-run", SYSTEMD);
    let out = crypthix(&dir, &["agent", "run", "../evil"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not an agent name"));
    assert!(!dir.join("log").exists(), "systemd-run was never called");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "slow: run at phase end; needs a user systemd that makes scopes"]
fn with_the_real_systemd_the_agent_sees_its_scope_in_its_own_cgroup() {
    let dir = bin_dir("real");
    script(&dir, "codex", "cat /proc/self/cgroup");
    let out = Command::new(env!("CARGO_BIN_EXE_crypthix"))
        .args(["agent", "run", "codex"])
        .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
        .output()
        .expect("runs");
    let printed = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        printed.contains("crypthix-agent-codex-") && printed.contains(".scope"),
        "{printed}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

//! A child that does not outlive the process that started it (R-67).

#![expect(
    unsafe_code,
    reason = "Command::pre_exec runs code between fork and exec"
)]

use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Makes `command`'s child get `SIGTERM` when the process that spawns it dies, so a launcher
/// that is killed does not leave the program it started running with nobody above it.
///
/// The kernel's signal is tied to the thread that spawns, so call this and spawn from the
/// thread that lives as long as the launcher (the main thread). It survives `exec` of an
/// ordinary program and is cleared by a set-user-ID one. If the parent died before the signal
/// was set, the spawn fails instead of running an orphan.
pub fn die_with_parent(command: &mut Command) -> &mut Command {
    use rustix::process::{Signal, getppid, set_parent_process_death_signal};

    let parent = rustix::process::getpid();
    // SAFETY: the closure runs in the forked child before exec and calls only prctl(2) and
    // getppid(2), which are async-signal-safe, and allocates nothing.
    unsafe {
        command.pre_exec(move || {
            set_parent_process_death_signal(Some(Signal::TERM)).map_err(io::Error::from)?;
            // A parent that died before the signal was set left this process to init.
            if getppid().is_none_or(|ppid| ppid != parent) {
                return Err(io::Error::other("the parent process is gone"));
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    const ROLE: &str = "CRYPTHIX_TEST_DIE_WITH_PARENT";

    /// Run again as the launcher: starts `sleep` that dies with it, prints its ID and ends.
    #[test]
    #[expect(
        clippy::zombie_processes,
        reason = "the child is left running on purpose: it must end because its parent died"
    )]
    fn launcher_role() {
        if std::env::var_os(ROLE).is_none() {
            return;
        }
        let child = die_with_parent(Command::new("sleep").arg("60"))
            // Not the test's pipes, or the test would wait for the child to end by itself.
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("sleep starts");
        writeln!(std::io::stdout(), "child {}", child.id()).expect("stdout");
    }

    #[test]
    fn a_child_is_ended_when_the_launcher_dies() {
        let me = std::env::current_exe().expect("test binary");
        let out = Command::new(me)
            .args(["--exact", "child::tests::launcher_role", "--nocapture"])
            .env(ROLE, "1")
            .output()
            .expect("launcher runs");
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        let pid: i32 = text
            .lines()
            .find_map(|l| l.strip_prefix("child "))
            .expect("the launcher printed the child's ID")
            .trim()
            .parse()
            .expect("an ID");
        // The signal arrives as the launcher's thread ends; the child then exits and its
        // reaper (init or a subreaper) removes it.
        let gone = (0..100).any(|_| {
            let alive = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| !s.contains(") Z "));
            if alive {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            !alive
        });
        assert!(gone, "sleep {pid} outlived its launcher");
    }

    #[test]
    fn a_child_lives_while_the_launcher_does() {
        let mut child = die_with_parent(&mut Command::new("true"))
            .spawn()
            .expect("true starts");
        assert!(child.wait().expect("waits").success());
    }
}

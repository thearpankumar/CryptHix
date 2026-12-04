//! The passphrase prompt on a real terminal (a pseudo-terminal): echo, line editing and signals
//! are off while it reads, and every way out puts them back, Ctrl-C included.
#![cfg(target_os = "linux")]

mod common;

use std::os::fd::OwnedFd;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{BIN, PASSPHRASE, vault};
use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};

fn pty() -> (OwnedFd, OwnedFd) {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("opens a master");
    grantpt(&master).expect("grants");
    unlockpt(&master).expect("unlocks");
    let name = ptsname(&master, Vec::new()).expect("names the slave");
    let slave = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY,
        Mode::empty(),
    )
    .expect("opens the slave");
    (master, slave)
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "timed out waiting for {what}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Kills and reaps a child that a failed check would leave at its prompt: a left-over `crypthix`
/// holds secret memory, which kernels count per user, so it would fail the lock-limit tests that
/// run after this one.
struct Reaper(Option<std::process::Child>);

impl Drop for Reaper {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Starts `status` on a terminal and waits until its prompt has switched the echo off.
fn start(name: &str) -> (std::process::Child, OwnedFd, OwnedFd) {
    let store = vault(name);
    let (master, slave) = pty();
    let all = LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG;
    // Looked at before the program starts: once it runs, its prompt may switch the modes off
    // before this thread reads them.
    assert!(
        tcgetattr(&slave).expect("modes").local_modes.contains(all),
        "a new terminal echoes, edits lines and signals"
    );
    let mut child = Reaper(Some(
        Command::new(BIN)
            .arg("--store")
            .arg(&store)
            .arg("status")
            .stdin(Stdio::from(slave.try_clone().expect("dup")))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("starts"),
    ));
    wait_until("the prompt", || {
        !tcgetattr(&slave)
            .expect("modes")
            .local_modes
            .intersects(LocalModes::ECHO)
    });
    let during = tcgetattr(&slave).expect("modes").local_modes;
    assert!(
        !during.intersects(all),
        "echo, line editing and signals are off while the passphrase is read: {during:?}"
    );
    (child.0.take().expect("the child"), master, slave)
}

#[test]
fn ctrl_c_at_the_prompt_ends_it_and_puts_the_terminal_back() {
    let (child, master, slave) = start("tty-ctrl-c");
    rustix::io::write(&master, b"half a pass\x03").expect("types");
    let output = child.wait_with_output().expect("waits");
    assert_eq!(
        output.status.code(),
        Some(1),
        "an ended prompt is a failure"
    );
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("Interrupted"), "{err}");
    assert!(!err.contains("half a pass"), "{err}");
    let after = tcgetattr(&slave).expect("modes").local_modes;
    assert!(
        after.contains(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG),
        "the terminal was left as the prompt found it: {after:?}"
    );
}

#[test]
fn a_passphrase_typed_with_corrections_opens_the_vault_and_is_never_echoed() {
    let (child, master, slave) = start("tty-typed");
    // A wrong letter, a Backspace, the rest, and Enter as a terminal sends it (CR).
    let typed = format!("{PASSPHRASE}x\x7f\r");
    rustix::io::write(&master, typed.as_bytes()).expect("types");
    let output = child.wait_with_output().expect("waits");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("root: 1"));
    // Nothing the terminal sent back to the typist (its echo) holds the passphrase.
    rustix::fs::fcntl_setfl(&master, OFlags::NONBLOCK).expect("non-blocking");
    let mut echoed = [0_u8; 4096];
    let n = rustix::io::read(&master, &mut echoed).unwrap_or(0);
    assert!(
        !String::from_utf8_lossy(&echoed[..n]).contains("sparrow"),
        "the terminal echoed the passphrase"
    );
    let after = tcgetattr(&slave).expect("modes").local_modes;
    assert!(after.contains(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG));
}

//! `crypthix-helper`: the one root component of the mount (M-21, T-62). It mounts a user's
//! vault at the user's own mount point and hands the `/dev/fuse` descriptor to the daemon, so
//! the daemon needs no privilege and `user_allow_other` is never set. It answers one question,
//! asked by the daemon alone, and holds no keys, no state and no plaintext.
//!
//! `crypthix-helper --store DIR --socket PATH [--daemon-exe PATH] [--bpf-guard [--protect PATH]...]`: the daemon is the owner of
//! the store `DIR`; the socket is made with that owner's name on it and mode `0600`, in a folder
//! that only root (the helper's user) can write, checked with every folder above it at start.

use std::io::Write;
use std::process::ExitCode;

#[cfg(all(target_os = "linux", feature = "bpf-lsm"))]
mod guard;
#[cfg(target_os = "linux")]
mod run;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run::run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            let _ = writeln!(std::io::stderr(), "crypthix-helper: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    let _ = writeln!(std::io::stderr(), "crypthix-helper: Linux only");
    ExitCode::FAILURE
}

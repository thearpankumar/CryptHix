//! Landlock, seccomp, BPF-LSM, fs-verity checks and eBPF telemetry.
//!
//! So far: who is on the other end of a Unix socket ([`peer`]) and the process's own settings
//! (non-dumpable, no core file, capabilities: [`process`]).

#[cfg(target_os = "linux")]
pub mod peer;
#[cfg(target_os = "linux")]
pub mod process;

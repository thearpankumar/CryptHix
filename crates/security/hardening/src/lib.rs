//! Landlock, seccomp, BPF-LSM, fs-verity checks and eBPF telemetry.
//!
//! So far: who is on the other end of a Unix socket ([`peer`]).

#[cfg(target_os = "linux")]
pub mod peer;
#[cfg(target_os = "linux")]
pub mod process;

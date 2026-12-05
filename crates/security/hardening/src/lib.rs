//! Landlock, seccomp, BPF-LSM, fs-verity checks and eBPF telemetry.
//!
//! So far: who is on the other end of a Unix socket ([`peer`]) and the process's own settings
//! (non-dumpable, no core file, capabilities: [`process`]), and a seccomp filter that takes away
//! the calls that reach into another process's memory ([`seccomp`]).

#[cfg(target_os = "linux")]
pub mod integrity;
#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod peer;
#[cfg(target_os = "linux")]
pub mod process;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod verity;

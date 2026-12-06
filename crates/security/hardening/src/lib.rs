//! Landlock, seccomp, BPF-LSM, fs-verity checks and eBPF telemetry.
//!
//! So far: who is on the other end of a Unix socket ([`peer`]), the process's own settings
//! (non-dumpable, no core file, capabilities: [`process`]), a seccomp filter that takes away the
//! calls that reach into another process's memory and an allowlist filter ([`seccomp`]), a
//! Landlock ruleset ([`landlock`]), the three together as a profile per process ([`sandbox`]),
//! the fs-verity digest and the IMA attribute of a file read through a descriptor ([`verity`]),
//! the check of a daemon's own executables ([`integrity`]), and the protocol of the process that
//! opens another process's guarded `/proc` files for the decider ([`proc_inspect`]).

#[cfg(target_os = "linux")]
pub mod bpf;
#[cfg(target_os = "linux")]
pub mod child;
#[cfg(target_os = "linux")]
pub mod integrity;
#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod logind;
#[cfg(target_os = "linux")]
pub mod peer;
#[cfg(target_os = "linux")]
pub mod proc_inspect;
#[cfg(target_os = "linux")]
pub mod process;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod verity;

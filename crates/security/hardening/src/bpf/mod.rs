//! The BPF-LSM guard (O4, M-20, M-22, M-28, threat model 3.2): what the kernel programs decide,
//! the layout of the maps they share with the root helper, and the heartbeat that tells the
//! daemon whether they are still there.
//!
//! [`policy`] is the rule set in Rust, the twin of `bpf/guard.bpf.c`, so that every case is
//! tested without a kernel; the virtual-machine tests run the same cases against the real
//! programs. [`layout`] is the byte layout of keys and values and the names of maps, links and
//! pins. [`heartbeat`] is the state machine behind Full and Degraded. With the `bpf-lsm`
//! feature, [`loader`] loads, attaches and pins the programs with `aya`; only the root helper
//! calls it. [`status`] is the file the helper writes the verdict to and the daemon reads.

pub mod exec_check;
pub mod heartbeat;
pub mod layout;
pub mod policy;
pub mod status;
pub mod telemetry;
pub mod watch;

#[cfg(feature = "bpf-lsm")]
pub mod loader;
#[cfg(feature = "bpf-lsm")]
pub mod object;

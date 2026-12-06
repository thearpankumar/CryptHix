//! Opening a vault and committing to it, in the one order the format requires.
//!
//! The order of opening is in [`session`] (config, keys, device state, device set, then the
//! newest root checked against the stored state), the typed path from an opened epoch key file to
//! the root's active epoch is in [`epoch`], and the order of a write (lock, commit, root, device
//! state) is in [`flow`]. The command line and the daemon both use these, so neither builds an
//! [`epoch::CheckedEpoch`] or a root source from unchecked parts.
//!
//! The local store exists on Linux only, so this crate is empty elsewhere (backlog rule 7).

#![cfg(target_os = "linux")]

pub mod canary;
pub mod epoch;
pub mod error;
pub mod flow;
pub mod fs;
pub mod gc;
pub mod held;
pub mod incident;
pub mod init;
pub mod lock;
pub mod log;
pub mod read;
pub mod rollback;
pub mod session;
pub mod snapshot;

pub use error::VaultError;

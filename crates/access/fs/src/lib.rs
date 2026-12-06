//! The transparent encrypted folder: the file-system logic of the FUSE mount (A1).
//!
//! [`handlers::FsCore`] answers every request of the kernel's file-system protocol for one vault
//! owner. It holds no kernel types, so every rule is tested by calling its handlers directly:
//!
//! - the caller's user is checked on every request, and every request, lookups and listings
//!   included, goes to a [`decision::Decision`] (M-15, M-23, T-10);
//! - what a request carries (names, paths, sizes, offsets) is checked before anything is
//!   allocated or looked up ([`request`], M-29);
//! - secret-class files are opened with direct I/O and never keep a page cache (M-1);
//! - what is written is staged in protected memory and committed whole, in the vault's commit
//!   order, when the file is flushed, synced or released ([`staging`]);
//! - extended attributes are never stored or served (OQ-14).
//!
//! The vault is reached through [`backend::FsBackend`]; in the daemon, the process that serves
//! the kernel holds no key and reaches it through [`remote::RemoteBackend`].

pub mod attr;
pub mod backend;
pub mod decision;
pub mod errno;
#[cfg(all(target_os = "linux", feature = "server"))]
pub mod fuse;
#[cfg(target_os = "linux")]
pub mod guard_client;
#[cfg(target_os = "linux")]
pub mod guard_proto;
pub mod handlers;
#[cfg(target_os = "linux")]
pub mod helper_client;
#[cfg(target_os = "linux")]
pub mod helper_proto;
#[cfg(target_os = "linux")]
pub mod helper_server;
#[cfg(target_os = "linux")]
pub mod leak;
#[cfg(target_os = "linux")]
pub mod mountpoint;
#[cfg(target_os = "linux")]
pub mod mounts;
mod mutate;
#[cfg(target_os = "linux")]
pub mod remote;
pub mod request;
pub mod staging;
mod state;
mod tree_ops;
#[cfg(target_os = "linux")]
pub mod vault_backend;

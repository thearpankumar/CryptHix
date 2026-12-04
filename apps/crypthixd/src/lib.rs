//! The CryptHix daemon: a front process that answers callers on a socket, a key-holder process
//! that holds every key, and a mount process that serves the kernel's file-system protocol and
//! holds none (M-29, M-56, T-74).
//!
//! Linux only, like the store. This is an app, so it is where the concrete crates are wired
//! together (backlog rule 6).

#[cfg(target_os = "linux")]
pub mod front;
#[cfg(target_os = "linux")]
pub mod holder;
#[cfg(target_os = "linux")]
pub mod layout;
#[cfg(target_os = "linux")]
pub mod mode;
#[cfg(target_os = "linux")]
pub mod mount;
#[cfg(target_os = "linux")]
pub mod mountproc;
#[cfg(target_os = "linux")]
pub mod policy;
#[cfg(target_os = "linux")]
pub mod startup;

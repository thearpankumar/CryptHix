//! The CryptHix daemon: a front process that answers callers on a socket and a key-holder
//! process that holds every key (M-29, T-74).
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
pub mod startup;

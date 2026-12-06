//! The local socket API: the messages, their bounded parser and their framing (M-29, T-19).
//!
//! [`json`], [`request`], [`frame`], [`internal`] and [`vault_channel`] are pure and hold no key: they are what the
//! daemon's front process runs on bytes that come from an untrusted caller, and limits are
//! checked before anything is allocated for what they bound. [`peer`], [`fds`] and [`client`]
//! work on Unix sockets and exist on Linux only (backlog rule 7).

pub mod admin_channel;
#[cfg(target_os = "linux")]
pub mod client;
#[cfg(target_os = "linux")]
pub mod fds;
pub mod frame;
pub mod internal;
pub mod json;
#[cfg(target_os = "linux")]
pub mod peer;
pub mod presence;
pub mod request;
pub mod vault_channel;

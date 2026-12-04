//! The local socket API: the messages, their bounded parser and their framing (M-29, T-19).
//!
//! Everything here is pure and holds no key: it is what the daemon's front process runs on bytes
//! that come from an untrusted caller. Limits are checked before anything is allocated for what
//! they bound.

pub mod client;
pub mod fds;
pub mod frame;
pub mod internal;
pub mod json;
pub mod peer;
pub mod request;

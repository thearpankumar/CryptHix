//! Webhooks and the SIEM bridge (M4): what leaves the daemon, and how.
//!
//! Only a [`Notice`](notice::Notice) leaves: an event kind, a time, a count, hashes of programs
//! and an incident number, made from a [`RawEvent`](notice::RawEvent) by the one function
//! [`redact`](notice::redact) (threat model section 10, T-59). Each body is rendered by
//! [`body`] and signed by [`sign`] with the HMAC key of its destination.

pub mod body;
pub mod config;
pub mod key;
pub mod notice;
pub mod outbox;
pub mod sender;
pub mod sign;
pub mod target;
pub mod transport;
pub mod wire;

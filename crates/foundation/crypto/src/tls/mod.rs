//! TLS for the webhook sender (M4): the one place a TLS crate is named.

mod client;
#[cfg(feature = "test-tls")]
pub mod test_support;

pub use client::*;

//! The `crypthix` command line: `init`, `put`, `get`, `verify`, `rotate` and `status`.
//!
//! This is an app, so it is where the concrete crates are wired together (backlog rule 6).

pub mod args;
pub mod commands;
pub mod crockford;
pub mod epoch;
pub mod error;
pub mod flow;
pub mod hardening;
pub mod init;
pub mod secret_input;
pub mod session;

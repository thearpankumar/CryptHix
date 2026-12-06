//! The `crypthix` command line: `init`, `put`, `get`, `verify`, `rotate` and `status`.
//!
//! Linux only for now: the store's file backend is, so off Linux this crate has no modules and
//! the `crypthix` program only says so.
//!
//! This is an app, so it is where the concrete crates are wired together (backlog rule 6).

#[cfg(target_os = "linux")]
pub mod agent_add;
#[cfg(target_os = "linux")]
pub mod agent_run;
#[cfg(target_os = "linux")]
pub mod args;
#[cfg(target_os = "linux")]
pub mod commands;
#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod doctor;
#[cfg(target_os = "linux")]
pub use crypthix_vault::epoch;
#[cfg(target_os = "linux")]
pub mod error {
    //! The errors a command ends with.
    pub use crypthix_vault::error::VaultError as CliError;
}
#[cfg(target_os = "linux")]
pub use crypthix_vault::flow;
#[cfg(target_os = "linux")]
pub mod hardening;
#[cfg(target_os = "linux")]
pub use crypthix_vault::init;
#[cfg(target_os = "linux")]
pub mod raw_out;
#[cfg(target_os = "linux")]
pub mod secret_input;
#[cfg(target_os = "linux")]
pub mod secrets_import;
#[cfg(target_os = "linux")]
pub use crypthix_vault::session;

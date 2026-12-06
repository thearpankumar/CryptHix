//! The CryptHix daemon: a front process that answers callers on a socket, a key-holder process
//! that holds every key, a mount process that serves the kernel's file-system protocol and
//! holds none, and a decider that reads callers' identities for the mount's policy and sees
//! neither keys nor the kernel's protocol (M-29, M-56, T-74).
//!
//! Linux only, like the store. This is an app, so it is where the concrete crates are wired
//! together (backlog rule 6).

#[cfg(target_os = "linux")]
pub mod admin;
#[cfg(target_os = "linux")]
pub mod approve;
#[cfg(target_os = "linux")]
pub mod binary;
#[cfg(target_os = "linux")]
pub mod decider;
#[cfg(target_os = "linux")]
pub mod front;
#[cfg(target_os = "linux")]
pub mod holder;
#[cfg(target_os = "linux")]
pub mod holder_admin;
#[cfg(target_os = "linux")]
/// The incident workflow, in the key holder (A15).
pub mod holder_incident;
/// The notice destinations in the key holder (M4).
#[cfg(all(target_os = "linux", feature = "webhooks"))]
pub mod holder_notify;
#[cfg(target_os = "linux")]
/// A rollback after an attack, in the key holder (U3).
pub mod holder_rollback;
/// The wipe of keys before the machine sleeps (M-11).
pub mod holder_sleep;
/// The vault's TPM slot in the key holder (O3).
pub mod holder_tpm;
#[cfg(target_os = "linux")]
/// The process that opens a caller's guarded `/proc` files for the decider (R-160).
pub mod inspector;
#[cfg(target_os = "linux")]
pub mod layout;
#[cfg(target_os = "linux")]
pub mod leak_notice;
#[cfg(target_os = "linux")]
pub mod mode;
#[cfg(target_os = "linux")]
pub mod mount;
#[cfg(target_os = "linux")]
pub mod mountproc;
#[cfg(all(test, target_os = "linux", feature = "webhooks"))]
mod notice_sites;
#[cfg(all(target_os = "linux", feature = "webhooks"))]
/// The process that sends notices (M4).
pub mod notifier;
/// The key holder's side of the notices (M4).
#[cfg(all(target_os = "linux", feature = "webhooks"))]
pub mod notify;
/// The same, in a build without a notifier: it does nothing.
#[cfg(all(target_os = "linux", not(feature = "webhooks")))]
#[path = "notify_off.rs"]
pub mod notify;
#[cfg(target_os = "linux")]
pub mod notify_event;
#[cfg(target_os = "linux")]
pub mod policy;
#[cfg(target_os = "linux")]
pub mod polkit;
#[cfg(target_os = "linux")]
pub mod prompts;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(target_os = "linux")]
pub mod startup;

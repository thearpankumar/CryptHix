//! Canaries, behaviour baselines, scoring, response playbook and incidents.
//!
//! This part builds the signal pipeline (A6): the [`Signal`] type of the vision's section 5.7,
//! per-program scores that decay ([`Scoreboard`]), an alert threshold and a rate bound
//! ([`AlertLimiter`]), and the canaries and honey keys ([`canary`], [`registry`]). The guard holds
//! no state on disk and takes no action itself. The [`playbook`] (A8) turns an alert into the actions
//! a process should apply (throttle, freeze a tree or the vault, rotate, revoke) within a budget;
//! it only returns them and the daemon applies them. Time is always an argument, so tests move it
//! by hand.

pub mod alert;
pub mod behaviour;
pub mod canary;
pub mod entropy;
pub mod guard;
pub mod incident;
pub mod ledger;
pub mod playbook;
pub mod registry;
pub mod score;
pub mod signal;

pub use alert::{Alert, AlertLimiter};
pub use guard::{Guard, LEARNING_SECONDS, ProcessCounts, Status, Touch};
pub use registry::{CanaryRegistry, path_hash};
pub use score::{Crossing, Scoreboard, Subject};
pub use signal::Signal;

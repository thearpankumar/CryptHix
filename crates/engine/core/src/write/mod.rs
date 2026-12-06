//! The write path: from a source of plaintext to a committed root (FS-87, FS-88).

mod blob_placer;
#[cfg(all(test, feature = "vectors"))]
mod candidate_history_tests;
#[cfg(all(test, feature = "vectors"))]
mod candidate_tests;
mod commit;
#[cfg(test)]
pub(crate) mod cost_tests;
mod data_packs;
#[cfg(test)]
mod edit_fault_tests;
mod edit_hooks;
#[cfg(test)]
mod folder_fault_tests;
#[cfg(test)]
pub(crate) mod folder_model_tests;
mod folder_oracle;
#[cfg(test)]
mod folder_oracle_tests;
#[cfg(all(test, feature = "vectors"))]
mod gate_tests;
#[cfg(all(test, feature = "vectors"))]
mod history_tests;
#[cfg(test)]
mod hostile_manifest_tests;
mod limits;
mod located_placer;
mod log_hook;
#[cfg(all(test, feature = "vectors"))]
mod lookup_error_tests;
#[cfg(test)]
mod lost_changes_tests;
#[cfg(test)]
mod medium_change_tests;
mod meta_packs;
mod node_links;
mod object_writer;
mod overlay;
#[cfg(test)]
mod overlay_tests;
mod pack_store;
mod reuse;
mod rotate;
mod rotate_check;
#[cfg(test)]
pub(crate) mod rotate_faults;
#[cfg(all(test, feature = "vectors"))]
mod rotate_tests;
#[cfg(feature = "vectors")]
mod synthetic;

pub(crate) use reuse::{Absent, Reuse, record_has_candidate};

pub use limits::WriterLimits;

pub use commit::{Base, Change, CommitOutcome, CommitParams, RootExtras, Writer};
pub use log_hook::{CommitFacts, CommitLog, MadeObject, Rotation};
pub use rotate::{RotateParams, RotateStats};

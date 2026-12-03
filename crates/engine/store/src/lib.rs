//! Storage backends, erasure coding, shard placement and Object Lock.
//!
//! This part of the crate is the local backend (format spec sections 17 and 18): the `store/`
//! folder of one vault behind the [`Backend`](crypthix_types::backend::Backend) trait, the
//! single-writer lock, the device state and the sweep of garbage collection.

mod device_state;
mod fs;
#[cfg(target_os = "linux")]
mod gc;
mod local;
#[cfg(target_os = "linux")]
mod vault_dir;

pub use device_state::{
    DeviceState, MAX_SLOT_PARAMS, SlotParams, StateError, StateRead, is_enrolled, read_state,
    retrust_state, state_key, unauthenticated_slot_params, write_state,
};
#[cfg(target_os = "linux")]
pub use fs::RealFs;
pub use fs::{Fs, FsEntry, FsMeta, NotRegular};
#[cfg(target_os = "linux")]
pub use gc::{
    Candidate, GcError, GcPolicy, MarkPlan, Retention, RootSource, SweepOutcome, plan_mark,
    plan_mark_dropping_list, retained_roots, sweep,
};
pub use local::LocalBackend;
#[cfg(target_os = "linux")]
pub use vault_dir::{LockError, VaultDir, WriterLock};

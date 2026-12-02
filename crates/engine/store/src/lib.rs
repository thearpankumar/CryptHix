//! Storage backends, erasure coding, shard placement and Object Lock.
//!
//! This part of the crate is the local backend (format spec sections 17 and 18): the `store/`
//! folder of one vault behind the [`Backend`](crypthix_types::backend::Backend) trait, the
//! single-writer lock, the device state and the sweep of garbage collection.

mod fs;
mod local;
#[cfg(target_os = "linux")]
mod vault_dir;

#[cfg(target_os = "linux")]
pub use fs::RealFs;
pub use fs::{Fs, FsEntry, FsMeta, NotRegular};
pub use local::LocalBackend;
#[cfg(target_os = "linux")]
pub use vault_dir::{LockError, VaultDir, WriterLock};

//! Helpers shared by the store tests.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

pub(crate) mod sim_fs;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::StoreKey;

/// A fresh empty folder under the cargo target folder (never `/tmp`, which is memory).
pub(crate) fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("makes the scratch folder");
    dir
}

pub(crate) fn shard(first: u8, rest: u8) -> StoreKey {
    let mut bytes = [rest; 32];
    bytes[0] = first;
    StoreKey::Shard(ShardId::try_from_bytes(bytes).expect("non-zero"))
}

pub(crate) fn root(seq: u64) -> StoreKey {
    StoreKey::Root(RootSeq::try_new(seq).expect("non-zero"))
}

//! The snapshot lock state of a signed root, on hostile bytes (format spec 14.1, FS-93, E17).

use crypthix_types::snapshot_lock::{MAX_HOLDS, MAX_PENDING, SnapshotLock};

use crate::oracle::{OracleLimits, accepts};

/// Reads `data` as the map under key 6 of a root's sealed part.
///
/// # Panics
///
/// If a lock that reads is not a document the minicbor oracle accepts, lists more than 64
/// pending changes or holds, does not write and read back as itself or writes longer than it was
/// read (a writer only drops unknown keys), or if the reader panics.
pub fn snapshot_lock(data: &[u8]) {
    let Ok(lock) = SnapshotLock::parse(data) else {
        return;
    };
    assert!(
        accepts(data, &OracleLimits::FS_11),
        "a lock read from a document the oracle refuses"
    );
    assert!(lock.pending.len() <= MAX_PENDING, "pending over the limit");
    assert!(lock.holds.len() <= MAX_HOLDS, "holds over the limit");
    let written = lock
        .to_bytes()
        .expect("a lock that was read can be written");
    assert!(written.len() <= data.len(), "a written lock grew");
    assert_eq!(
        SnapshotLock::parse(&written).as_ref(),
        Ok(&lock),
        "a lock does not survive a write"
    );
}

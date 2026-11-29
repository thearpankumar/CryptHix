//! A leaf entry of the path index on hostile bytes (FS-73, FS-71, FS-20).

use crypthix_core::index::{EntryKind, IndexEntry, MAX_TARGET_LEN, validate_path};
use crypthix_types::cbor::{Encoder, Limits};

use crate::oracle::{OracleLimits, accepts};

/// Reads `data` as one leaf entry and checks what it is.
///
/// # Panics
///
/// If an entry that reads is not a document the minicbor oracle accepts, has a path that
/// breaks FS-71, a file with version 0 or a symlink target over 4,096 bytes, does not write and
/// read back as itself, or is longer when written than when read (a writer only drops unknown
/// keys); or a reader panics.
pub fn index_entry(data: &[u8]) {
    let Ok(entry) = IndexEntry::decode(data) else {
        return;
    };
    assert!(
        accepts(data, &OracleLimits::FS_11),
        "an entry read from a document the oracle refuses"
    );
    assert_eq!(
        validate_path(entry.path().as_bytes()),
        Ok(()),
        "an entry with a bad path"
    );
    match entry.kind() {
        EntryKind::File(file) => assert!(file.object_version >= 1, "a file of version 0"),
        EntryKind::Symlink(target) => {
            assert!(target.as_bytes().len() <= MAX_TARGET_LEN, "a long target");
        }
        _ => {}
    }
    let mut encoder = Encoder::new();
    entry
        .write_map(&mut encoder)
        .expect("an entry that was read can be written");
    let written = encoder
        .finish(&Limits::FORMAT_0)
        .expect("one item within the limits");
    assert!(written.len() <= data.len(), "a written entry grew");
    assert!(
        accepts(&written, &OracleLimits::FS_11),
        "written bytes refused"
    );
    assert_eq!(
        IndexEntry::decode(&written).as_ref(),
        Ok(&entry),
        "an entry does not survive a write"
    );
}

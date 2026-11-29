//! A leaf entry of the path index, and the index root of the signed vault root, on hostile bytes
//! (FS-73, FS-71, FS-72, FS-20).

use crypthix_core::index::{EntryKind, IndexEntry, IndexRoot, MAX_TARGET_LEN, validate_path};
use crypthix_types::cbor::{Encoder, Limits};

use crate::oracle::{OracleLimits, accepts};

/// Reads `data` as one leaf entry and as an index root, and checks what each is.
///
/// # Panics
///
/// If an entry that reads is not a document the minicbor oracle accepts, has a path that
/// breaks FS-71, a file with version 0 or a symlink target over 4,096 bytes, does not write and
/// read back as itself, or is longer when written than when read (a writer only drops unknown
/// keys); a root that reads is not a document the oracle accepts, names a node without an epoch,
/// has a level of 16 or more or does not write and read back as itself; or a reader panics.
pub fn index_entry(data: &[u8]) {
    if let Ok(root) = IndexRoot::decode(data) {
        assert!(
            accepts(data, &OracleLimits::FS_11),
            "a root read from a document the oracle refuses"
        );
        assert!(root.reference.epoch.is_some(), "a root without an epoch");
        assert!(root.level < 16, "a root of 16 levels or more");
        let mut encoder = Encoder::new();
        root.write(&mut encoder)
            .expect("a root that was read can be written");
        let written = encoder
            .finish(&Limits::FORMAT_0)
            .expect("one item within the limits");
        assert!(written.len() <= data.len(), "a written root grew");
        assert_eq!(
            IndexRoot::decode(&written),
            Ok(root),
            "a root does not survive a write"
        );
    }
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

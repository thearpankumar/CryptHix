//! Tree nodes share packs (FS-58, FS-59, FS-95 item 7, part 7d1, F-029): how many packs a
//! commit stores for its meta blobs, and what they hold.

mod vault;

use std::collections::BTreeSet;

use crypthix_core::blob::ObjectClass;
use crypthix_core::pack::PackKind;
use crypthix_core::root::LastAccepted;
use crypthix_core::table::PackRecord;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::id::ShardId;

use crypthix_types::store_key::StoreKey;
use vault::{TestVault, committed, put};

/// The shard files of a backend.
fn shards(backend: &MemoryBackend) -> BTreeSet<ShardId> {
    backend
        .files()
        .keys()
        .filter_map(|key| match key {
            StoreKey::Shard(id) => Some(*id),
            _ => None,
        })
        .collect()
}

/// What one commit stored: the size classes of its data packs, of its meta packs that the pack
/// table lists, and of the packs that hold the pack table's own nodes (which it does not list).
#[derive(Debug, PartialEq, Eq)]
struct Stored {
    data: Vec<u8>,
    meta: Vec<u8>,
    table: Vec<u8>,
}

fn class_of(backend: &MemoryBackend, id: &ShardId) -> u8 {
    // A shard is a 188-byte preamble and header and the pack (k = 1).
    let len = backend.file(&StoreKey::Shard(*id)).expect("stored").len() - 188;
    u8::try_from(len.trailing_zeros()).expect("a class")
}

fn stored_since(
    vault: &TestVault,
    backend: &MemoryBackend,
    before: &BTreeSet<ShardId>,
    root: &[u8],
) -> Stored {
    let opened = vault.open_root(root, &LastAccepted::Nothing);
    let records: Vec<PackRecord> = vault.pack_records(backend, &opened);
    let mut stored = Stored {
        data: Vec::new(),
        meta: Vec::new(),
        table: Vec::new(),
    };
    for id in shards(backend).difference(before) {
        let class = class_of(backend, id);
        match records.iter().find(|record| record.shard_ids == [*id]) {
            Some(record) if record.pack_kind == PackKind::Data => stored.data.push(class),
            Some(_) => stored.meta.push(class),
            None => stored.table.push(class),
        }
    }
    stored.data.sort_unstable();
    stored.meta.sort_unstable();
    stored.table.sort_unstable();
    stored
}

fn vault_of(files: usize) -> (TestVault, MemoryBackend, Vec<u8>) {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let changes: Vec<Change<'static>> = (0..files)
        .map(|n| {
            put(
                &format!("d{:02}/f{n:05}", n % 17),
                ObjectClass::Ordinary,
                b"xy",
            )
        })
        .map(|change| match change {
            Change::PutFile { path, class, .. } => Change::PutFile {
                path,
                class,
                source: Box::new(std::io::Cursor::new(b"xy".to_vec())),
            },
            other => other,
        })
        .collect();
    let root = committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("commits"),
    );
    (vault, backend, root)
}

#[test]
fn a_small_commit_stores_two_meta_packs_whatever_the_depth_and_the_place() {
    // 100 files: trees of 2 levels; 2,500: 3 levels. The change is one new file at the front,
    // the middle and the end of the key order.
    let mut seen: Vec<Stored> = Vec::new();
    for files in [100, 2_500] {
        let (vault, backend, root) = vault_of(files);
        let base = vault.open_root(&root, &LastAccepted::Nothing);
        for name in ["a-first", "d08/middle", "zz-last"] {
            let scratch = MemoryBackend::from_files(backend.files());
            let before = shards(&scratch);
            let new = committed(
                vault
                    .commit_to(
                        &scratch,
                        Base::After(&base),
                        vec![put(name, ObjectClass::Ordinary, b"new")],
                    )
                    .expect("commits"),
            );
            let stored = stored_since(&vault, &scratch, &before, &new);
            // Every commit still writes every node of every tree (part 7d2 edits paths), so
            // what grows is the volume: the shared meta pack's class, never the count.
            assert_eq!(stored.meta.len(), 1, "{files} files, {name}: {stored:?}");
            assert_eq!(stored.table.len(), 1, "{files} files, {name}: {stored:?}");
            assert_eq!(stored.data.len(), 1, "{files} files, {name}: {stored:?}");
            seen.push(stored);
        }
    }
    for pair in seen.chunks(3) {
        assert_eq!(pair[0], pair[1], "the place of the change shows nowhere");
        assert_eq!(pair[1], pair[2]);
    }
}

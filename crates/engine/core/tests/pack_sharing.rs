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
            let opened = vault.open_root(&new, &LastAccepted::Nothing);
            let roots = crypthix_core::read::TreeRoots::from(&opened);
            // 100 files: trees of 2 levels at most; 2,500: the index and the key table take 3.
            let deepest = roots.index.level.max(roots.key_table.level);
            assert_eq!(
                deepest >= 2,
                files == 2_500,
                "{files} files: level {deepest}"
            );
            let stored = stored_since(&vault, &scratch, &before, &new);
            // A commit writes the nodes its change touches (part 7d2): one shared meta pack and
            // one for the pack table, whatever the vault.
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

/// With a small meta class the nodes of a commit fill several packs, so a pack fills between
/// children and their parent inside a real commit: every reference still resolves (the commit
/// reads its own trees back through the root before it puts it) and a reader finds every file.
#[test]
fn a_vault_past_one_pack_commits_with_its_trees_across_many_packs() {
    use crypthix_core::write::WriterLimits;
    let limits = WriterLimits {
        meta_pack_class: 18,
        ..WriterLimits::DEFAULT
    };
    let vault = TestVault::new().with_limits(limits);
    let backend = MemoryBackend::new();
    let changes: Vec<Change<'static>> = (0..1_200)
        .map(|n| {
            vault::put_owned(
                &format!("d{:02}/f{n:05}", n % 13),
                ObjectClass::Ordinary,
                vec![7, 8],
            )
        })
        .collect();
    let before = shards(&backend);
    let root = committed(
        vault
            .commit_to(&backend, Base::Empty, changes)
            .expect("commits"),
    );
    let stored = stored_since(&vault, &backend, &before, &root);
    assert!(stored.meta.len() > 2, "{stored:?}");
    assert!(stored.meta.iter().all(|class| *class <= 18), "{stored:?}");
    let opened = vault.open_root(&root, &LastAccepted::Nothing);
    assert_eq!(vault.paths(&backend, &opened).len(), 1_200 + 13);
    for name in ["d00/f00000", "d05/f00005", "d02/f00600", "d03/f01199"] {
        let read = vault
            .read_file(
                &backend,
                &opened,
                name,
                crypthix_types::backend::ReadMode::Uncached,
                None,
            )
            .expect("reads");
        assert_eq!(read, vec![7, 8], "{name}");
    }
}

/// The point of part 7d2: the classes of the packs a small commit stores no longer follow the
/// size of the vault (before, a commit wrote every node of the four trees, and at 2,500 files
/// the shared meta pack was of a larger class than at 100).
#[test]
fn a_small_commit_stores_the_same_packs_in_a_small_vault_and_in_a_large_one() {
    let mut seen: Vec<Stored> = Vec::new();
    for files in [100, 2_500] {
        let (vault, backend, root) = vault_of(files);
        let base = vault.open_root(&root, &LastAccepted::Nothing);
        let before = shards(&backend);
        let new = committed(
            vault
                .commit_to(
                    &backend,
                    Base::After(&base),
                    vec![put("d08/added", ObjectClass::Ordinary, b"new")],
                )
                .expect("commits"),
        );
        seen.push(stored_since(&vault, &backend, &before, &new));
    }
    assert_eq!(seen[0], seen[1], "{seen:?}");
    assert!(
        seen[1]
            .meta
            .iter()
            .chain(&seen[1].table)
            .all(|class| *class == 18),
        "the nodes of one commit fit the smallest class: {seen:?}"
    );
}

/// FS-91, part 7d2: nodes of the base root are kept only while the root names no garbage
/// collection candidate, since the candidate tree cannot be read yet and a kept node could lie
/// in a pack that is one. With a candidate named, every tree is written whole again.
#[test]
fn nodes_are_kept_only_while_the_root_names_no_garbage_collection_candidate() {
    use crypthix_core::table::BlobRef;
    use crypthix_core::tree::TreeRoot;
    use crypthix_types::id::{BlobId, Epoch};
    let (vault, backend, root) = vault_of(2_500);
    let base = vault.open_root(&root, &LastAccepted::Nothing);
    let mut seen: Vec<Stored> = Vec::new();
    for candidates in [0u64, 1] {
        let scratch = MemoryBackend::from_files(backend.files());
        let before = shards(&scratch);
        let new = committed(
            vault
                .commit_with(
                    &scratch,
                    Base::After(&base),
                    vec![put("d08/added", ObjectClass::Ordinary, b"new")],
                    |extras| {
                        let reference = BlobRef::new(
                            BlobId::try_from_bytes([6; 32]).expect("non-zero"),
                            vault::hash(6),
                            Some(Epoch::try_new(2).expect("non-zero")),
                        );
                        extras.gc_candidates = Some(TreeRoot::new(reference, 0, candidates));
                    },
                )
                .expect("commits"),
        );
        let opened = vault.open_root(&new, &LastAccepted::Nothing);
        assert_eq!(vault.paths(&scratch, &opened).len(), 2_500 + 17 + 1);
        seen.push(stored_since(&vault, &scratch, &before, &new));
    }
    assert_eq!(seen[0].meta, [18], "{seen:?}");
    assert!(seen[1].meta[0] > 18, "every node written again: {seen:?}");
}

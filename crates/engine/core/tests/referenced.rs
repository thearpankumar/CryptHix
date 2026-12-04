//! The complete verified walk of a root: which shards it references (FS-91, FS-88).

mod vault;

use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::sync::Mutex;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::ReadError;
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::pack::PackKind;
use crypthix_core::read::{TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::table::CandidateEntry;
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::{StoreKey, StorePrefix};
use vault::{TestVault, committed, noise, path, put_owned};

fn all_shards(backend: &MemoryBackend) -> BTreeSet<ShardId> {
    backend
        .files()
        .keys()
        .filter_map(|key| match key {
            StoreKey::Shard(id) => Some(*id),
            _ => None,
        })
        .collect()
}

fn walk(vault: &TestVault, backend: &dyn Backend, root: &OpenedRoot) -> BTreeSet<ShardId> {
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    referenced_shards(backend, &vault.ring, root, &signers, WalkLimits::DEFAULT).expect("walks")
}

fn commit(
    vault: &TestVault,
    backend: &MemoryBackend,
    base: Option<&OpenedRoot>,
    changes: Vec<Change<'static>>,
) -> OpenedRoot {
    let file = committed(
        vault
            .commit_to(backend, base.map_or(Base::Empty, Base::After), changes)
            .expect("commits"),
    );
    vault.open_root(&file, &LastAccepted::Nothing)
}

#[test]
fn a_walk_of_a_fresh_vault_references_every_shard() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let root = commit(
        &vault,
        &backend,
        None,
        vec![
            put_owned("a.txt", ObjectClass::Ordinary, noise(300_000, 1)),
            put_owned("d/b.txt", ObjectClass::Ordinary, noise(9_000, 2)),
        ],
    );
    let referenced = walk(&vault, &backend, &root);
    assert!(!referenced.is_empty(), "walk");
    assert_eq!(referenced, all_shards(&backend));
}

#[test]
fn what_a_newer_root_dropped_is_unreferenced_by_it_and_still_by_the_old_one() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let old = commit(
        &vault,
        &backend,
        None,
        vec![put_owned("big", ObjectClass::Ordinary, noise(600_000, 3))],
    );
    let new = commit(
        &vault,
        &backend,
        Some(&old),
        vec![
            Change::Remove(path("big")),
            put_owned("small", ObjectClass::Ordinary, noise(5_000, 4)),
        ],
    );
    let (of_old, of_new) = (walk(&vault, &backend, &old), walk(&vault, &backend, &new));
    let everything = all_shards(&backend);
    assert_eq!(
        of_old.union(&of_new).copied().collect::<BTreeSet<_>>(),
        everything,
        "together they reference what was stored"
    );
    let only_old: Vec<_> = of_old.difference(&of_new).collect();
    assert!(
        !only_old.is_empty(),
        "the data pack of the removed file belongs to the old root alone"
    );
    assert!(of_new.iter().all(|s| everything.contains(s)));
}

#[test]
fn the_walk_does_not_depend_on_what_a_root_lists_as_candidates() {
    // Every stored shard marked, as a hostile or faulty marker could: the walk still says which
    // are referenced, since it reads the trees and not the list.
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = commit(
        &vault,
        &backend,
        None,
        vec![put_owned("f", ObjectClass::Ordinary, noise(200_000, 5))],
    );
    let data: BTreeSet<ShardId> = vault
        .pack_records(&backend, &first)
        .iter()
        .filter(|record| record.pack_kind == PackKind::Data)
        .flat_map(|record| record.shard_ids.clone())
        .collect();
    assert!(!data.is_empty(), "data packs");
    let entries: Vec<_> = all_shards(&backend)
        .into_iter()
        .map(|shard_id| CandidateEntry {
            shard_id,
            marked_at_seq: 1,
            marked_at_time: 0,
        })
        .collect();
    let file = committed(
        vault
            .commit_marked(&backend, Base::After(&first), Vec::new(), &entries)
            .expect("marks"),
    );
    let marked = vault.open_root(&file, &LastAccepted::Nothing);
    let walked = walk(&vault, &backend, &marked);
    assert!(
        data.is_subset(&walked),
        "the data pack of a file the root keeps is referenced although it is listed as a candidate"
    );
    let unreferenced: Vec<_> = all_shards(&backend).difference(&walked).copied().collect();
    assert!(
        unreferenced.iter().all(|shard| !data.contains(shard)),
        "only superseded nodes are left over"
    );
}

fn try_walk(
    vault: &TestVault,
    backend: &dyn Backend,
    root: &OpenedRoot,
) -> Result<BTreeSet<ShardId>, ReadError> {
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    referenced_shards(backend, &vault.ring, root, &signers, WalkLimits::DEFAULT)
}

#[test]
fn the_walk_reaches_what_the_last_commit_never_touched() {
    // The commit's own check stops at the links it makes (FS-91): the manifests and chunks of
    // files it does not touch, and the nodes below a node it keeps, stay unread. The walk reads
    // them, so damage there is an error and nothing may be concluded.
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = commit(
        &vault,
        &backend,
        None,
        vec![
            put_owned("untouched", ObjectClass::Ordinary, noise(400_000, 7)),
            put_owned("other", ObjectClass::Ordinary, noise(5_000, 8)),
        ],
    );
    let second = commit(
        &vault,
        &backend,
        Some(&first),
        vec![put_owned("new", ObjectClass::Ordinary, noise(3_000, 9))],
    );
    assert!(try_walk(&vault, &backend, &second).is_ok());
    let data: Vec<ShardId> = vault
        .pack_records(&backend, &second)
        .iter()
        .filter(|record| record.pack_kind == PackKind::Data)
        .flat_map(|record| record.shard_ids.clone())
        .collect();
    assert!(data.len() >= 2, "{data:?}");
    for shard in data {
        let key = StoreKey::Shard(shard);
        let mut files = backend.files();
        // Lost.
        let lost = {
            files.remove(&key);
            MemoryBackend::from_files(files.clone())
        };
        assert!(
            try_walk(&vault, &lost, &second).is_err(),
            "a lost data shard"
        );
        // Flipped.
        let mut files = backend.files();
        if let Some(bytes) = files.get_mut(&key) {
            let middle = bytes.len() / 2;
            bytes[middle] ^= 1;
        }
        let flipped = MemoryBackend::from_files(files);
        assert!(
            try_walk(&vault, &flipped, &second).is_err(),
            "a damaged data shard"
        );
    }
}

#[test]
fn a_lost_node_pack_is_an_error_too() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let root = commit(
        &vault,
        &backend,
        None,
        vec![put_owned("f", ObjectClass::Ordinary, noise(5_000, 1))],
    );
    let meta: Vec<ShardId> = vault
        .pack_records(&backend, &root)
        .iter()
        .filter(|record| record.pack_kind == PackKind::Meta)
        .flat_map(|record| record.shard_ids.clone())
        .collect();
    assert!(!meta.is_empty(), "meta packs");
    for shard in meta {
        let mut files = backend.files();
        files.remove(&StoreKey::Shard(shard));
        let damaged = MemoryBackend::from_files(files);
        assert!(
            try_walk(&vault, &damaged, &root).is_err(),
            "a lost meta shard"
        );
    }
}

#[test]
fn the_marked_entries_of_a_root_are_read_back_whole() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = commit(
        &vault,
        &backend,
        None,
        vec![put_owned("f", ObjectClass::Ordinary, noise(2_000, 5))],
    );
    let entries: Vec<_> = (1..=3u8)
        .map(|n| CandidateEntry {
            shard_id: ShardId::try_from_bytes([n; 32]).expect("non-zero"),
            marked_at_seq: u64::from(n),
            marked_at_time: 1_000 + u64::from(n),
        })
        .collect();
    let file = committed(
        vault
            .commit_marked(&backend, Base::After(&first), Vec::new(), &entries)
            .expect("marks"),
    );
    let marked = vault.open_root(&file, &LastAccepted::Nothing);
    let reader = VaultReader::open(
        &backend,
        &vault.ring,
        TreeRoots::from(&marked),
        ReadMode::Cached,
        None,
    )
    .expect("opens");
    let read = reader
        .candidate_entries(marked.gc_candidates(), 100)
        .expect("reads the list");
    assert_eq!(read, entries);
    assert_eq!(
        reader.candidate_entries(first.gc_candidates(), 100),
        Ok(Vec::new())
    );
    assert_eq!(
        reader.candidate_entries(marked.gc_candidates(), 2),
        Err(FormatError::Limit.into())
    );
}

#[test]
fn the_name_a_root_was_stored_under_must_be_its_sequence() {
    // FS-92: the value in a name equals the value in the file. A backend that serves the file of
    // root 1 under the name of root 2 would otherwise show a device its newest root.
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let root = commit(
        &vault,
        &backend,
        None,
        vec![put_owned("f", ObjectClass::Ordinary, noise(2_000, 5))],
    );
    let verified = root.verified();
    assert_eq!(verified.check_name(root.root_seq()), Ok(()));
    let other = RootSeq::try_new(2).expect("non-zero");
    assert_eq!(verified.check_name(other), Err(FormatError::NameMismatch));
}

#[test]
fn a_walk_of_a_vault_whose_trees_span_many_packs_references_every_shard() {
    // Small packs, so the nodes of each tree lie in packs of their own: a tree the walk does not
    // read would leave its packs out of the set.
    use crypthix_core::write::WriterLimits;
    let vault = TestVault::new().with_limits(
        WriterLimits::DEFAULT
            .with_meta_pack_class(18)
            .with_data_pack_class(18),
    );
    let backend = MemoryBackend::new();
    let mut roots: Vec<OpenedRoot> = Vec::new();
    for batch in 0..4u64 {
        let changes = (0..150u64)
            .map(|n| {
                let id = batch * 150 + n;
                put_owned(
                    &format!("dir{}/file-{id:04}", id % 7),
                    ObjectClass::Ordinary,
                    noise(300, id),
                )
            })
            .collect();
        let next = commit(&vault, &backend, roots.last(), changes);
        roots.push(next);
    }
    let (root, older) = roots.split_last().expect("committed");
    let records = vault.pack_records(&backend, root);
    let meta = records
        .iter()
        .filter(|record| record.pack_kind == PackKind::Meta)
        .count();
    assert!(meta >= 6, "the nodes of the trees span packs: {meta}");
    let newest = walk(&vault, &backend, root);
    let stored = all_shards(&backend);
    assert!(newest.is_subset(&stored));
    // Everything the newest root references is read; what it leaves out is only what the older
    // roots' superseded nodes took.
    let data: BTreeSet<ShardId> = records
        .iter()
        .filter(|record| record.pack_kind == PackKind::Data)
        .flat_map(|record| record.shard_ids.clone())
        .collect();
    assert!(data.is_subset(&newest), "every data pack of kept files");
    let unreferenced: BTreeSet<ShardId> = stored.difference(&newest).copied().collect();
    // Each commit writes the pack table's nodes again (it lists the commit's new packs), so the
    // packs of the older tables are left behind whatever else a commit keeps. Which shared meta
    // pack a later commit leaves wholly behind depends on how the random object IDs spread the
    // key table and the location tree, so the check is over every stored shard.
    assert!(!unreferenced.is_empty(), "older nodes were superseded");
    let used_before: BTreeSet<ShardId> = older
        .iter()
        .flat_map(|old| walk(&vault, &backend, old))
        .collect();
    assert!(
        unreferenced.is_subset(&used_before),
        "a shard no root references was left out"
    );
    // The most recent commit's own packs are all referenced.
    let latest_meta = records
        .iter()
        .rev()
        .find(|record| record.pack_kind == PackKind::Meta)
        .expect("a meta pack");
    assert!(latest_meta.shard_ids.iter().all(|s| newest.contains(s)));
}

#[test]
fn a_candidate_list_over_the_walks_limit_stops_the_walk() {
    let vault = TestVault::new();
    let backend = MemoryBackend::new();
    let first = commit(
        &vault,
        &backend,
        None,
        vec![put_owned("f", ObjectClass::Ordinary, noise(2_000, 5))],
    );
    let entries: Vec<_> = (1..=3u8)
        .map(|n| CandidateEntry {
            shard_id: ShardId::try_from_bytes([n; 32]).expect("non-zero"),
            marked_at_seq: 2,
            marked_at_time: 1,
        })
        .collect();
    let file = committed(
        vault
            .commit_marked(&backend, Base::After(&first), Vec::new(), &entries)
            .expect("marks"),
    );
    let marked = vault.open_root(&file, &LastAccepted::Nothing);
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    let tight = WalkLimits {
        candidate_entries: 2,
        ..WalkLimits::DEFAULT
    };
    assert_eq!(
        referenced_shards(&backend, &vault.ring, &marked, &signers, tight),
        Err(FormatError::Limit.into())
    );
    assert!(
        referenced_shards(
            &backend,
            &vault.ring,
            &marked,
            &signers,
            WalkLimits::DEFAULT
        )
        .is_ok()
    );
}

/// A backend that notes every shard read through it, which the test uses as an oracle that
/// shares no code with the walk under test.
struct Log<'a> {
    inner: &'a MemoryBackend,
    read: Mutex<BTreeSet<ShardId>>,
}

impl Backend for Log<'_> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        if let StoreKey::Shard(id) = key {
            let _ = self.read.lock().expect("lock").insert(*id);
        }
        self.inner.get(key, range, read)
    }
    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.inner.stat(key)
    }
    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        self.inner.put(key, bytes, mode)
    }
    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        self.inner.list(prefix, visit)
    }
    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.inner.delete(key)
    }
}

#[test]
fn the_walk_names_the_packs_of_key_table_and_location_nodes_that_no_file_lookup_reads() {
    // Most files are removed in the second commit. The oracle is `verify_trees`, a full read of
    // every node of every tree, through a backend that logs shard reads: the walk must name at
    // least those packs. The two full reads of the walk are pinned on their own by
    // `stale_leaves_that_only_the_full_reads_reach_...`, whose vault has leaves that no lookup reaches.
    use crypthix_core::write::WriterLimits;
    let vault = TestVault::new().with_limits(
        WriterLimits::DEFAULT
            .with_meta_pack_class(18)
            .with_data_pack_class(18),
    );
    let backend = MemoryBackend::new();
    let changes = (0..400u64)
        .map(|n| put_owned(&format!("f{n:04}"), ObjectClass::Ordinary, noise(200, n)))
        .collect();
    let first = commit(&vault, &backend, None, changes);
    let removals = (1..400u64)
        .map(|n| Change::Remove(path(&format!("f{n:04}"))))
        .collect();
    let second = commit(&vault, &backend, Some(&first), removals);
    let log = Log {
        inner: &backend,
        read: Mutex::new(BTreeSet::new()),
    };
    let reader = VaultReader::open(
        &log,
        &vault.ring,
        TreeRoots::from(&second),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    reader.verify_trees().expect("every node reads");
    let trees = log.read.lock().expect("lock").clone();
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    // The walk must name every pack that a node of any tree lies in, and the one file's chunks.
    let walked = referenced_shards(
        &backend,
        &vault.ring,
        &second,
        &signers,
        WalkLimits::DEFAULT,
    )
    .expect("walks");
    assert!(
        trees.is_subset(&walked),
        "the walk missed {} shards that a node of a tree lies in",
        trees.difference(&walked).count()
    );
    // And the removed files' data is not named: the walk is not simply everything.
    assert!(walked.len() < all_shards(&backend).len());
}

/// The kinds of node (`0x02` manifest, `0x03` index, `0x04` key table, `0x05` location) that
/// each meta pack of the root's pack table holds, read from the pack headers.
fn node_kinds(
    vault: &TestVault,
    backend: &MemoryBackend,
    root: &OpenedRoot,
) -> std::collections::BTreeMap<ShardId, BTreeSet<u8>> {
    use crypthix_core::pack::{PackKeys, PackKind, open_pack_header};
    use crypthix_core::shard::{ShardExpect, open_shard};
    let files = backend.files();
    let mut kinds = std::collections::BTreeMap::new();
    for record in vault.pack_records(backend, root) {
        if record.pack_kind != PackKind::Meta {
            continue;
        }
        let key = vault
            .ring
            .get(record.wrap_epoch)
            .expect("epoch held")
            .unwrap_pack_key(&record.pack_id, &record.wrap)
            .expect("opens the wrap");
        let keys = PackKeys::derive(&key, vault.vault_id, record.pack_id).expect("derives");
        let id = record.shard_ids[0];
        let file = files.get(&StoreKey::Shard(id)).expect("stored");
        let expect = ShardExpect::new(id, 0, 1, 0, record.size_class, record.pack_hash);
        let pack = open_shard(&keys, &expect, file).expect("opens");
        let set = open_pack_header(&keys, PackKind::Meta, &pack)
            .expect("header")
            .map(|entry| entry.loc_key().as_bytes()[0])
            .collect();
        kinds.insert(id, set);
    }
    kinds
}

/// A vault in which most files were removed after a first commit of many, so that the old
/// location entries and key entries of the removed ones stay (nothing removes them before
/// compaction) in leaves that only a full read of their tree reaches.
struct Stale {
    vault: TestVault,
    backend: MemoryBackend,
    root: OpenedRoot,
    /// Packs whose only nodes are location nodes that no lookup of the one live file reaches.
    location: BTreeSet<ShardId>,
    /// Likewise for key-table nodes.
    keys: BTreeSet<ShardId>,
}

const STALE_FILES: u64 = 24_000;

fn stale_vault() -> Stale {
    use crypthix_core::write::WriterLimits;
    let vault = TestVault::new().with_limits(
        WriterLimits::DEFAULT
            .with_meta_pack_class(18)
            .with_data_pack_class(18),
    );
    let backend = MemoryBackend::new();
    let changes = (0..STALE_FILES)
        .map(|n| put_owned(&format!("f{n:05}"), ObjectClass::Ordinary, noise(200, n)))
        .collect();
    let first = commit(&vault, &backend, None, changes);
    let removals = (1..STALE_FILES)
        .map(|n| Change::Remove(path(&format!("f{n:05}"))))
        .collect();
    let root = commit(&vault, &backend, Some(&first), removals);
    // What the lookups of the live file and the walk of the index read, and what a full read of
    // the trees reads: the difference is the packs that only the full reads reach.
    let all = Log {
        inner: &backend,
        read: Mutex::new(BTreeSet::new()),
    };
    let reader = VaultReader::open(
        &all,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    reader.verify_trees().expect("every node reads");
    let trees = all.read.lock().expect("lock").clone();
    let live = Log {
        inner: &backend,
        read: Mutex::new(BTreeSet::new()),
    };
    vault
        .read_file(&live, &root, "f00000", ReadMode::Uncached, None)
        .expect("reads the live file");
    let reader = VaultReader::open(
        &live,
        &vault.ring,
        TreeRoots::from(&root),
        ReadMode::Uncached,
        None,
    )
    .expect("opens");
    reader.below(b"").expect("the index");
    let looked_up = live.read.lock().expect("lock").clone();
    let only_trees: BTreeSet<ShardId> = trees.difference(&looked_up).copied().collect();
    let kinds = node_kinds(&vault, &backend, &root);
    let only = |code: u8| -> BTreeSet<ShardId> {
        only_trees
            .iter()
            .filter(|id| kinds.get(id).is_some_and(|k| k.iter().all(|c| *c == code)))
            .copied()
            .collect()
    };
    let (location, keys) = (only(0x05), only(0x04));
    Stale {
        vault,
        backend,
        root,
        location,
        keys,
    }
}

fn walk_result(
    vault: &TestVault,
    backend: &dyn Backend,
    root: &OpenedRoot,
) -> Result<BTreeSet<ShardId>, ReadError> {
    let verifying = vault.signer.verifying_key();
    let signers = [ManifestSigner::from_verified(&verifying, vault.device_id)];
    referenced_shards(backend, &vault.ring, root, &signers, WalkLimits::DEFAULT)
}

#[test]
fn stale_leaves_that_only_the_full_reads_reach_are_named_by_the_walk_and_damage_in_them_fails_it() {
    // One vault for all of it, since its first commit of 24,000 files takes a while to build.
    let stale = stale_vault();
    for (what, packs) in [("location", &stale.location), ("key table", &stale.keys)] {
        assert!(!packs.is_empty(), "no pack of stale {what} nodes alone");
    }
    let walked = walk_result(&stale.vault, &stale.backend, &stale.root).expect("walks");
    for (what, packs) in [("location", &stale.location), ("key table", &stale.keys)] {
        assert!(
            packs.is_subset(&walked),
            "the walk left out a pack of stale {what} nodes: a sweep would delete it"
        );
    }
    // A damaged stale leaf is an error: nothing may be concluded from a walk that could not
    // read what it was meant to read.
    for (what, packs) in [("location", &stale.location), ("key table", &stale.keys)] {
        for id in packs {
            let mut stored = stale.backend.files();
            let file = stored.get_mut(&StoreKey::Shard(*id)).expect("stored");
            let middle = file.len() / 2;
            file[middle] ^= 1;
            let damaged = MemoryBackend::from_files(stored);
            assert!(
                walk_result(&stale.vault, &damaged, &stale.root).is_err(),
                "a damaged pack of stale {what} nodes passed the walk"
            );
        }
    }
}

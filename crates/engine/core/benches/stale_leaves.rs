//! A walk of a root names the packs of stale leaves that only a full read of the trees reaches,
//! and a damaged one fails the walk (FS-91, FS-88), in a vault of 24,000 files whose first
//! commit is then removed but for one file: `cargo bench -p crypthix-core --bench stale_leaves`.
//! It builds a large vault, so it is not in the main test suite; it exits non-zero when a check
//! fails, and the long checks run it.

#[path = "../tests/vault/mod.rs"]
mod vault;

use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::sync::Mutex;
use std::time::Instant;

use crypthix_core::blob::ObjectClass;
use crypthix_core::error::ReadError;
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::root::{LastAccepted, OpenedRoot};
use crypthix_core::write::{Base, Change};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::id::ShardId;
use crypthix_types::store_key::{StoreKey, StorePrefix};
use vault::{TestVault, committed, noise, path, put_owned};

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

#[expect(clippy::print_stdout, reason = "a benchmark reports what it ran")]
fn main() {
    let started = Instant::now();
    stale_leaves_that_only_the_full_reads_reach_are_named_by_the_walk_and_damage_in_them_fails_it();
    println!(
        "stale leaves: every check passed in {:.1} s",
        started.elapsed().as_secs_f64()
    );
}

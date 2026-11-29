//! A commit cuts every tree with the split key of the active epoch (FS-95 item 6): the same
//! directories committed under epoch 3 and under epoch 2 make the nodes that a build under the
//! respective epoch's key makes, and those differ.

mod vault;

use crypthix_core::blob::MetaKind;
use crypthix_core::index::{IndexEntry, IndexPath};
use crypthix_core::root::{EpochEntry, EpochState};
use crypthix_core::table::{BlobRef, EpochKeys};
use crypthix_core::tree::{
    MAX_FANOUT, MAX_NODE_BYTES, MIN_NODE_ITEMS, ShapeLimits, TARGET_SHIFT, tree_shape,
};
use crypthix_core::write::{Base, Change};
use crypthix_crypto::hash::Hash32;
use crypthix_testkit::MemoryBackend;
use crypthix_types::id::{BlobId, Epoch};
use vault::{TestVault, committed, hash};

const DIRECTORIES: usize = 1400;

fn names() -> Vec<String> {
    (0..DIRECTORIES).map(|i| format!("d{i:05}")).collect()
}

/// The number of nodes of the path index that a build of these directories under `epoch`'s key
/// makes, by the model of the rule (the tree builder with the format's parameters).
fn index_nodes(vault: &TestVault, epoch: Epoch) -> usize {
    let reference = BlobRef::new(
        BlobId::try_from_bytes([1; 32]).expect("non-zero"),
        Hash32::try_from_bytes([2; 32]).expect("non-zero"),
        Some(epoch),
    );
    let entries: Vec<IndexEntry> = names()
        .iter()
        .map(|name| IndexEntry::directory(IndexPath::try_new(name.as_bytes()).expect("path")))
        .collect();
    let split = vault
        .ring
        .get(epoch)
        .expect("held")
        .meta_key(MetaKind::Index)
        .expect("key")
        .split_key();
    let shape = tree_shape(
        entries,
        &reference,
        split,
        ShapeLimits {
            fanout: MAX_FANOUT,
            max_bytes: MAX_NODE_BYTES,
            min_items: MIN_NODE_ITEMS,
            target_shift: TARGET_SHIFT,
        },
    )
    .expect("builds");
    shape.widths.iter().map(Vec::len).sum()
}

/// Commits the directories with `epoch` active and returns the number of blobs the location
/// tree lists, which is the nodes of the index and key table and nothing else (no file).
fn located(vault: &TestVault, epoch: Epoch) -> u64 {
    let backend = MemoryBackend::new();
    let changes = names()
        .iter()
        .map(|name| Change::MakeDirectory(vault::path(name)))
        .collect();
    let root = committed(
        vault
            .commit_with(&backend, Base::Empty, changes, |extras| {
                extras.epochs = vec![EpochEntry {
                    epoch,
                    file_hash: hash(12),
                    state: EpochState::Active,
                }];
            })
            .expect("commits"),
    );
    let opened = vault.open_root(&root, &crypthix_core::root::LastAccepted::Nothing);
    crypthix_core::read::VaultReader::open(
        &backend,
        &vault.ring,
        crypthix_core::read::TreeRoots::from(&opened),
        crypthix_types::backend::ReadMode::Cached,
        None,
    )
    .expect("opens")
    .verify_trees()
    .expect("verifies")
    .location
}

#[test]
fn a_commit_cuts_the_trees_with_the_split_key_of_the_active_epoch() {
    let mut vault = TestVault::new();
    let (two, three) = (
        Epoch::try_new(2).expect("non-zero"),
        Epoch::try_new(3).expect("non-zero"),
    );
    vault
        .ring
        .insert(EpochKeys::derive(&vault.kek, vault.vault_id, three).expect("derives"))
        .expect("inserts");
    let (model_two, model_three) = (index_nodes(&vault, two), index_nodes(&vault, three));
    assert_ne!(
        model_two, model_three,
        "the two epochs must cut these names into different numbers of nodes"
    );
    vault.epoch = two;
    let under_two = located(&vault, two);
    vault.epoch = three;
    let under_three = located(&vault, three);
    // Everything but the index nodes is the same in both commits: the same key table (empty),
    // no manifest, no data.
    assert_eq!(
        under_three + model_two as u64,
        under_two + model_three as u64,
        "{under_two} blobs under epoch 2 and {under_three} under epoch 3, the model says \
         {model_two} and {model_three} index nodes"
    );
}

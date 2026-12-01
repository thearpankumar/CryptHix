//! The cache of verified nodes against a reader without one: the same answers, errors included,
//! for every size of cache and every order of reads; nothing answered for another vault, kind,
//! epoch or place; nothing kept after a failed check; the bound; threads.

use std::collections::HashMap;

use crypthix_types::format_error::FormatError;
use crypthix_types::id::BlobId;
use proptest::prelude::*;

use crate::error::ReadError;
use crate::table::epoch_keys_tests::{kek, vault};
use crate::table::test_support::epoch;
use crate::table::{BlobRef, EpochKeyring, EpochKeys};
use crate::tree::node_cache::{NodeCache, NodeKey};
use crate::tree::test_support::{Item, Store, build, item, key_bytes, ring};
use crate::tree::{TreeReader, TreeRoot};

/// A level, a first key, an upper bound and a count: where a parent says a node lies.
type Place = (u8, Option<Vec<u8>>, Option<Vec<u8>>, u64);

type Reader<'a, S> = TreeReader<'a, Item, BlobRef, S>;

/// A tree of 700 keys at the format's own parameters (about 50 to a node: three levels).
fn world() -> (Store, TreeRoot<BlobRef>) {
    let store = Store::default();
    let root = build(&store, (0..700u32).map(|n| n * 3));
    assert!(root.level >= 1, "level {}", root.level);
    (store, root)
}

/// A reader that reads `blobs` from its own copy, so threads share only the cache.
fn owned(blobs: HashMap<BlobId, Vec<u8>>) -> impl FnMut(&BlobRef) -> Result<Vec<u8>, ReadError> {
    move |reference| {
        blobs
            .get(&reference.blob_id)
            .cloned()
            .ok_or(ReadError::NotFound)
    }
}

#[test]
fn the_key_is_everything_that_was_verified() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::default();
    let mut reader = Reader::new(root.clone(), &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    assert_eq!(reader.get(&key_bytes(30)).expect("reads"), Some(item(30)));
    let blob = root.reference;
    let key = NodeKey {
        vault: vault(),
        kind: 0x04,
        blob_id: blob.blob_id,
        blob_hash: *blob.blob_hash.as_bytes(),
        epoch: epoch(2),
    };
    assert!(cache.lookup(&key).is_some(), "the root node is kept");
    let other_blob = BlobId::try_from_bytes([0xee; 32]).expect("non-zero");
    for changed in [
        NodeKey {
            vault: crypthix_types::id::VaultId::try_from_bytes([0xaa; 16]).expect("non-zero"),
            ..key.clone()
        },
        NodeKey {
            kind: 0x03,
            ..key.clone()
        },
        NodeKey {
            kind: 0x05,
            ..key.clone()
        },
        NodeKey {
            blob_id: other_blob,
            ..key.clone()
        },
        NodeKey {
            blob_hash: [9; 32],
            ..key.clone()
        },
        NodeKey {
            epoch: epoch(3),
            ..key.clone()
        },
    ] {
        assert!(cache.lookup(&changed).is_none(), "{changed:?}");
    }
}

#[test]
fn the_place_is_checked_again_on_every_hit_with_the_errors_of_a_read() {
    let (store, root) = world();
    let ring = ring();
    let warm = NodeCache::default();
    let mut cached = Reader::new(root.clone(), &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&warm));
    cached.get(&key_bytes(30)).expect("fills");
    let mut bare = Reader::new(root.clone(), &ring, store.source()).expect("opens");
    let reference = root.reference;
    let level = root.level;
    let cases: [Place; 5] = [
        (level, None, None, root.count),
        (level + 1, None, None, root.count),
        (level, None, None, root.count + 1),
        (level, Some(key_bytes(1)), None, root.count),
        (level, None, Some(key_bytes(0)), root.count),
    ];
    for (level, first, hi, count) in cases {
        let with = cached
            .load(&reference, level, first.as_deref(), hi.as_deref(), count)
            .map(|node| node.count);
        let without = bare
            .load(&reference, level, first.as_deref(), hi.as_deref(), count)
            .map(|node| node.count);
        assert_eq!(
            with, without,
            "level {level} count {count} {first:?} {hi:?}"
        );
    }
    // A hit never answers a node read at another place with success.
    assert_eq!(
        cached
            .load(&reference, level, None, None, root.count + 1)
            .map(|_| ()),
        Err(ReadError::Format(FormatError::Merkle))
    );
}

#[test]
fn a_hit_still_needs_the_epochs_key_and_never_answers_another_vault() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::default();
    let mut reader = Reader::new(root.clone(), &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    reader.get(&key_bytes(30)).expect("fills");
    // A keyring that no longer holds the epoch: the node is cached and the key is required.
    let empty = EpochKeyring::new(vault());
    let mut no_key = Reader::new(root.clone(), &empty, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    assert_eq!(
        no_key.get(&key_bytes(30)),
        Err(ReadError::Format(FormatError::MissingKey))
    );
    // Another vault's keyring: its key differs, its cache key differs, the read fails to open.
    let other_vault = crypthix_types::id::VaultId::try_from_bytes([0x77; 16]).expect("non-zero");
    let mut other = EpochKeyring::new(other_vault);
    other
        .insert(EpochKeys::derive(&kek(5), other_vault, epoch(2)).expect("derives"))
        .expect("inserts");
    let mut foreign = Reader::new(root, &other, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    assert_eq!(
        foreign.get(&key_bytes(30)),
        Err(ReadError::Format(FormatError::Decrypt))
    );
}

#[test]
fn a_failed_check_keeps_nothing_and_evicts_nothing() {
    let (store, root) = world();
    let ring = ring();
    // Room for a few nodes only, so a wrong eviction would show.
    let cache = NodeCache::new(4 * NodeCache::weight(9_000, 50, None));
    let mut reader = Reader::new(root.clone(), &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    reader.get(&key_bytes(30)).expect("fills");
    let (len, bytes, evictions) = (cache.len(), cache.bytes(), cache.stats().evictions);
    // The same tree with every blob changed: what is cached still answers, and a node that is not
    // cached fails the hash check.
    let mut lies = store.snapshot();
    for blob in lies.values_mut() {
        blob[0] ^= 1;
    }
    let mut damaged = Reader::new(root, &ring, owned(lies))
        .expect("opens")
        .with_nodes(Some(&cache));
    assert_eq!(damaged.get(&key_bytes(30)), Ok(Some(item(30))));
    assert_eq!(
        damaged.get(&key_bytes(2_000)).map(|_| ()),
        Err(ReadError::Format(FormatError::Binding))
    );
    assert_eq!((cache.len(), cache.bytes()), (len, bytes), "nothing kept");
    assert_eq!(cache.stats().evictions, evictions, "nothing evicted");
}

/// What a read gives, for the model: the entry or the exact error.
fn answer<S: crate::tree::NodeSource<BlobRef>>(
    reader: &mut Reader<'_, S>,
    key: u32,
) -> Result<Option<Item>, ReadError> {
    reader.get(&key_bytes(key))
}

#[derive(Clone, Debug)]
enum Op {
    Get(u32),
    Walk,
    Fresh(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        6 => (0u32..2_200).prop_map(Op::Get),
        1 => Just(Op::Walk),
        2 => (0usize..4).prop_map(Op::Fresh),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// With a cache of every size (none, one node, a few, many) and any order of reads, walks and
    /// new readers over the same cache, the answers and the errors are those without a cache.
    #[test]
    fn a_cache_of_any_size_changes_no_answer(ops in proptest::collection::vec(op(), 1..60)) {
        let (store, root) = world();
        let ring = ring();
        let node = NodeCache::weight(9_000, 50, None);
        let sizes = [0, node, 4 * node, 64 * node];
        let mut caches: Vec<NodeCache> = sizes.iter().map(|size| NodeCache::new(*size)).collect();
        let mut bare = Reader::new(root.clone(), &ring, store.source()).expect("opens");
        for op in ops {
            match op {
                Op::Get(key) => {
                    let expected = answer(&mut bare, key);
                    for cache in &caches {
                        let mut reader = Reader::new(root.clone(), &ring, store.source())
                            .expect("opens")
                            .with_nodes(Some(cache));
                        prop_assert_eq!(answer(&mut reader, key), expected);
                        prop_assert!(cache.bytes() <= cache.limit());
                    }
                }
                Op::Walk => {
                    let expected: Result<Vec<Item>, ReadError> = bare.iter().collect();
                    for cache in &caches {
                        let mut reader = Reader::new(root.clone(), &ring, store.source())
                            .expect("opens")
                            .with_nodes(Some(cache));
                        let got: Result<Vec<Item>, ReadError> = reader.iter().collect();
                        prop_assert_eq!(got, expected.clone());
                    }
                }
                Op::Fresh(which) => caches[which] = NodeCache::new(sizes[which]),
            }
        }
    }
}

#[test]
fn threads_that_read_the_same_nodes_get_the_same_answers_and_the_bound_holds() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::new(8 * NodeCache::weight(9_000, 50, None));
    let blobs = store.snapshot();
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for thread in 0..8u32 {
            let (cache, ring, root, blobs, barrier) =
                (&cache, &ring, root.clone(), blobs.clone(), &barrier);
            scope.spawn(move || {
                let mut reader = Reader::new(root, ring, owned(blobs))
                    .expect("opens")
                    .with_nodes(Some(cache));
                barrier.wait();
                for round in 0..300u32 {
                    // Every thread reads the same keys first, then its own.
                    let key = if round < 50 {
                        round * 7
                    } else {
                        (round * 13 + thread) % 2_200
                    };
                    let expected = (key % 3 == 0 && key < 2_100).then(|| item(key));
                    assert_eq!(reader.get(&key_bytes(key)).expect("reads"), expected);
                    assert!(cache.bytes() <= cache.limit());
                }
            });
        }
    });
    assert!(cache.stats().hits > 0);
}

#[test]
fn no_lock_is_held_while_the_source_is_read() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::default();
    let blobs = store.snapshot();
    // The source asks the cache questions while the reader is inside a read: a lock held across
    // the fetch would deadlock here.
    let source = |reference: &BlobRef| {
        let _ = (cache.len(), cache.bytes(), cache.stats());
        blobs
            .get(&reference.blob_id)
            .cloned()
            .ok_or(ReadError::NotFound)
    };
    let mut reader = Reader::new(root, &ring, source)
        .expect("opens")
        .with_nodes(Some(&cache));
    assert_eq!(reader.get(&key_bytes(30)), Ok(Some(item(30))));
    assert!(!cache.is_empty());
}

#[test]
fn a_node_is_held_in_protected_memory_and_the_weight_counts_its_pages_and_overheads() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::default();
    let mut reader = Reader::new(root, &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    reader.get(&key_bytes(30)).expect("reads");
    assert!(
        cache.weakest_level() > Some(crypthix_crypto::secure_mem::Level::Heap)
            || cfg!(not(target_os = "linux")),
        "{:?}",
        cache.weakest_level()
    );
    // One page of data, two guard pages, the offsets and a fixed overhead, at least.
    assert!(NodeCache::weight(1, 1, None) >= 3 * 4096 + 8);
    assert!(NodeCache::weight(4097, 1, None) > NodeCache::weight(4096, 1, None));
    assert!(NodeCache::weight(100, 50, None) > NodeCache::weight(100, 1, None));
    assert!(cache.bytes() >= cache.len() * 3 * 4096);
    let debug = format!("{cache:?}");
    assert!(
        !debug.contains("Item") && debug.contains("nodes"),
        "{debug}"
    );
}

#[test]
fn a_cache_that_cannot_get_protected_memory_never_fails_a_read() {
    let (store, root) = world();
    let ring = ring();
    // The first, second and third node kept fail to map: the reads go on, and what could be
    // kept is kept, so a cache that fills the memory a system allows cannot stop a read.
    for failing in 0..3 {
        let cache = NodeCache::default();
        let guard = crate::fault::inject(crate::fault::Fault::Allocation(failing));
        let mut reader = Reader::new(root.clone(), &ring, store.source())
            .expect("opens")
            .with_nodes(Some(&cache));
        for key in [30, 33, 600, 1_200, 2_000] {
            let expected = (key % 3 == 0 && key < 2_100).then(|| item(key));
            assert_eq!(reader.get(&key_bytes(key)), Ok(expected), "key {key}");
        }
        assert!(crate::fault::fired(), "the fault did not fire at {failing}");
        drop(guard);
        assert_eq!(cache.stats().refused, 1, "failing {failing}");
        assert!(!cache.is_empty());
    }
}

#[test]
fn a_node_kept_for_one_epoch_is_not_answered_for_another() {
    use crate::table::test_support::epoch;
    let (store, root) = world();
    // A keyring that holds epochs 2 and 3: the same blob named under epoch 3 is not the node that
    // epoch 2 opened.
    let mut both = ring();
    both.insert(EpochKeys::derive(&kek(5), vault(), epoch(3)).expect("derives"))
        .expect("inserts");
    let cache = NodeCache::default();
    let mut reader = Reader::new(root.clone(), &both, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    reader.get(&key_bytes(30)).expect("fills");
    let mut other = root;
    other.reference.epoch = Some(epoch(3));
    let mut elsewhere = Reader::new(other, &both, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    assert_eq!(
        elsewhere.get(&key_bytes(30)),
        Err(ReadError::Format(FormatError::Decrypt))
    );
}

#[test]
fn the_least_recently_used_node_leaves_first_and_a_hit_renews_a_node() {
    use crate::tree::test_support::leaf_cbor;
    let plain = leaf_cbor(&[1, 2, 3]);
    let weight = NodeCache::weight(plain.len(), 3, None);
    let cache = NodeCache::new(2 * weight);
    let key = |n: u8| NodeKey {
        vault: vault(),
        kind: 0x04,
        blob_id: BlobId::try_from_bytes([n; 32]).expect("non-zero"),
        blob_hash: [n; 32],
        epoch: epoch(2),
    };
    cache.insert(key(1), &plain, 0, 3, None);
    cache.insert(key(2), &plain, 0, 3, None);
    assert_eq!(cache.len(), 2);
    // Node 1 is the older; a hit renews it, so room for node 3 is made by dropping node 2.
    assert!(cache.lookup(&key(1)).is_some());
    cache.insert(key(3), &plain, 0, 3, None);
    assert!(
        cache.lookup(&key(2)).is_none(),
        "the least recently used node stayed"
    );
    assert!(cache.lookup(&key(1)).is_some());
    assert!(cache.lookup(&key(3)).is_some());
    assert_eq!(cache.stats().evictions, 1);
    assert!(cache.bytes() <= cache.limit());
}

#[test]
fn a_check_that_fails_on_the_place_keeps_nothing() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::default();
    let mut reader = Reader::new(root.clone(), &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    // The root read under a count that is not its own: it fails after the seal opened.
    let wrong = reader.load(&root.reference, root.level, None, None, root.count + 1);
    assert_eq!(
        wrong.map(|_| ()),
        Err(ReadError::Format(FormatError::Merkle))
    );
    assert!(cache.is_empty(), "a node that failed a check was kept");
}

#[test]
fn a_lookup_in_a_kept_node_checks_the_level_the_parent_gives() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::default();
    let mut reader = Reader::new(root.clone(), &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    reader.get(&key_bytes(30)).expect("fills");
    // A root that claims one level more than the root node has: a lookup through the kept node
    // must refuse it as a read does (`Merkle`), not search a node of another level.
    let mut taller = root;
    taller.level += 1;
    let mut liar = Reader::new(taller, &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    assert_eq!(
        liar.get(&key_bytes(30)),
        Err(ReadError::Format(FormatError::Merkle))
    );
}

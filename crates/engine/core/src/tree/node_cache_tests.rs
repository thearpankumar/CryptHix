//! The cache of verified nodes against a reader without one: the same answers, errors included,
//! for every size of cache and every order of reads; nothing answered for another vault, kind,
//! epoch or place; nothing kept after a failed check; the bound; threads.

use std::collections::HashMap;

use crypthix_crypto::secure_mem::SecretBuf;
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_node_is_held_in_protected_memory_and_the_weight_counts_its_pages_and_overheads() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::default();
    let mut reader = Reader::new(root, &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    reader.get(&key_bytes(30)).expect("reads");
    // In protected memory, never the heap on Linux. That every cached node is `Locked`, within
    // the caches' one share, is checked in `tests/node_cache_share.rs`, in processes of their own:
    // the tests of this crate run side by side and hold that share by turns.
    let level = cache.weakest_level().expect("a node is held");
    assert!(
        level >= crypthix_crypto::secure_mem::Level::DumpExcluded || cfg!(not(target_os = "linux"))
    );
    // The data pages and two guard pages in the system's page size, the offsets and a fixed
    // overhead, at least.
    let mapped = |len: usize| SecretBuf::mapped_bytes(len).expect("fits");
    assert_eq!(NodeCache::weight(1, 0, None), mapped(1) + 512);
    assert_eq!(
        NodeCache::weight(0, 0, None),
        mapped(1) + 512,
        "an empty node maps one page"
    );
    assert!(NodeCache::weight(1, 1, None) >= mapped(1) + 8);
    assert!(NodeCache::weight(4097, 1, None) > NodeCache::weight(4096, 1, None));
    assert!(NodeCache::weight(100, 50, None) > NodeCache::weight(100, 1, None));
    assert_eq!(
        NodeCache::weight(100, 50, None) - NodeCache::weight(100, 1, None),
        49 * std::mem::size_of::<(u32, u32)>()
    );
    assert!(cache.bytes() >= cache.len() * mapped(1));
    let debug = format!("{cache:?}");
    assert!(
        !debug.contains("Item") && debug.contains("nodes"),
        "{debug}"
    );
}

#[test]
fn a_locator_prints_no_pack_record() {
    let record = crate::table::test_support::record(9, 1);
    let locator = crate::tree::node_cache::Locator {
        record,
        offset: 7,
        length: 300,
    };
    let text = format!("{locator:?}");
    assert!(text.contains("offset") && text.contains("300"), "{text}");
    for secret in ["wrap", "shard", "pack_id", "pack_hash", "9, 9"] {
        assert!(!text.contains(secret), "{text}");
    }
}

#[test]
fn a_huge_limit_is_clamped_so_the_memory_areas_of_a_cache_stay_bounded() {
    // Each entry is three memory areas (two guard pages and its data) and the process has about
    // 65,530 of them: no limit may allow more than `MAX_ENTRIES` entries, whatever it says.
    let cache = NodeCache::new(usize::MAX);
    assert!(
        cache.limit() <= NodeCache::MAX_ENTRIES * NodeCache::weight(1, 1, None),
        "{}",
        cache.limit()
    );
    assert!(cache.limit() >= crate::tree::DEFAULT_NODE_CACHE_BYTES);
    assert_eq!(NodeCache::new(1 << 20).limit(), 1 << 20);
    assert_eq!(NodeCache::new(0).limit(), 0);
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

/// The weight of an entry is the pages the system maps for it, data and both guard pages, so it
/// is right where pages are 16 KiB or 64 KiB too (a node of 1 byte maps 192 KiB there), tested
/// here on any machine; on this one it is the weight of the real page size.
#[test]
fn the_weight_follows_the_page_size_of_the_system() {
    let overhead = |items: usize| items * std::mem::size_of::<(u32, u32)>() + 512;
    for page in [4096_usize, 16 * 1024, 64 * 1024] {
        assert_eq!(
            NodeCache::weight_on(page, 1, 0, None),
            3 * page + 512,
            "{page}"
        );
        assert_eq!(
            NodeCache::weight_on(page, page, 3, None),
            3 * page + overhead(3)
        );
        assert_eq!(
            NodeCache::weight_on(page, page + 1, 3, None),
            4 * page + overhead(3)
        );
        assert_eq!(
            NodeCache::weight_on(page, 0, 0, None),
            3 * page + 512,
            "an empty node maps a page"
        );
    }
    assert_eq!(
        NodeCache::weight_on(64 * 1024, 1, 0, None),
        192 * 1024 + 512
    );
    assert_eq!(
        NodeCache::weight_on(0, 1, 0, None),
        usize::MAX,
        "no page, no cache entry"
    );
    assert_eq!(
        NodeCache::weight(100, 5, None),
        NodeCache::weight_on(SecretBuf::page_size(), 100, 5, None)
    );
}

/// The bytes of the lock limit a cache counts are those of the nodes it holds, after every
/// insertion, eviction and the clear: the share is given back exactly.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn the_locked_bytes_a_cache_counts_are_those_of_its_nodes_through_evictions_and_clear() {
    let (store, root) = world();
    let ring = ring();
    let cache = NodeCache::new(2 * NodeCache::weight(9_000, 50, None));
    let mut reader = Reader::new(root, &ring, store.source())
        .expect("opens")
        .with_nodes(Some(&cache));
    for key in [30, 33, 600, 1_200, 2_000, 3, 900, 1_500, 1_800] {
        reader.get(&key_bytes(key)).expect("reads");
        assert_eq!(cache.locked_bytes(), cache.recount_locked(), "key {key}");
    }
    assert!(cache.stats().evictions > 0, "{:?}", cache.stats());
    assert!(cache.locked_bytes() > 0 && cache.locked_bytes() <= cache.len() * 64 * 1024);
    cache.clear();
    assert_eq!((cache.locked_bytes(), cache.recount_locked()), (0, 0));
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

#[cfg(all(target_os = "linux", not(miri)))]
mod leaving {
    //! An entry that leaves the cache (evicted, cleared, dropped with it) leaves no copy of its
    //! bytes in the process: the cache holds one copy, in a protected buffer, and lets it go.
    use std::fs::File;
    use std::os::unix::fs::FileExt;

    use super::*;
    use crate::tree::node_cache::{Locator, NodeKey};

    /// A marker the binary does not hold in one piece.
    fn marker() -> Vec<u8> {
        let seed = std::hint::black_box(37u8);
        (0..40u8).map(|i| i.wrapping_mul(seed) ^ 0xa7).collect()
    }

    /// `{-1: 0, -2: [bstr(marker)]}`, a node of one item.
    fn node(marker: &[u8]) -> Vec<u8> {
        let mut cbor = vec![0xa2, 0x20, 0x00, 0x21, 0x81, 0x58, 0x28];
        cbor.extend_from_slice(marker);
        cbor
    }

    fn key(n: u8) -> NodeKey {
        NodeKey {
            vault: vault(),
            kind: 4,
            blob_id: BlobId::try_from_bytes([n; 32]).expect("non-zero"),
            blob_hash: [n; 32],
            epoch: epoch(2),
        }
    }

    /// How many places of the process hold `marker`.
    fn copies(marker: &[u8]) -> usize {
        let mem = File::open("/proc/self/mem").expect("own memory");
        let maps = std::fs::read_to_string("/proc/self/maps").expect("procfs");
        let mut buffer = vec![0u8; 1 << 20];
        let mut found = 0;
        for line in maps.lines() {
            let mut fields = line.split_whitespace();
            let (start, end) = fields
                .next()
                .and_then(|range| range.split_once('-'))
                .expect("range");
            let perms = fields.next().expect("perms");
            let name = fields.nth(3).unwrap_or("");
            if !perms.starts_with('r') || name.starts_with("[vvar") || name.starts_with("[vsyscall")
            {
                continue;
            }
            let (start, end) = (
                usize::from_str_radix(start, 16).expect("hex"),
                usize::from_str_radix(end, 16).expect("hex"),
            );
            let mut at = start;
            while at < end {
                let want = (end - at).min(buffer.len());
                let Ok(read) = mem.read_at(&mut buffer[..want], at as u64) else {
                    at += 4096;
                    continue;
                };
                if read == 0 {
                    at += 4096;
                    continue;
                }
                let own = buffer.as_ptr().addr()..buffer.as_ptr().addr() + buffer.len();
                for (index, window) in buffer[..read].windows(marker.len()).enumerate() {
                    if window == marker && !own.contains(&(at + index)) {
                        found += 1;
                    }
                }
                // A marker split across two reads is not looked for: the buffer is 1 MiB and
                // the entry sits in a mapping of its own.
                buffer[..read].fill(0);
                at += read;
            }
        }
        found
    }

    fn insert(cache: &NodeCache, n: u8, marker: &[u8]) {
        let mut cbor = node(marker);
        cache.insert(key(n), &cbor, 0, 1, None::<Locator>);
        cbor.fill(0);
    }

    /// A cache that is asked for locked memory by a refused working buffer lets go of the nodes
    /// no reader holds and keeps the one a reader holds (it would free nothing), until the
    /// reader lets go.
    #[test]
    fn a_cache_asked_for_memory_lets_go_of_what_no_reader_holds_and_keeps_what_one_holds() {
        let cache = NodeCache::default();
        for n in 1..=4 {
            insert(&cache, n, &[n; 40]);
        }
        let held = cache.lookup(&key(2)).expect("kept");
        let given = cache.give_back(usize::MAX);
        assert!(given > 0, "something was given back");
        assert_eq!(cache.len(), 1, "only the held node is left");
        assert_eq!(cache.locked_bytes(), cache.recount_locked());
        for n in [1, 3, 4] {
            assert!(cache.lookup(&key(n)).is_none(), "node {n} was let go");
        }
        assert!(cache.lookup(&key(2)).is_some(), "the held node stays");
        // Asked for nothing, it gives nothing; asked for one node's worth, it gives one.
        assert_eq!(cache.give_back(0), 0);
        drop(held);
        let more = cache.give_back(1);
        assert!(
            more > 0 && cache.is_empty(),
            "the node is let go once nobody holds it"
        );
        for n in 1..=4 {
            insert(&cache, n, &[n; 40]);
        }
        let one = cache.give_back(1);
        assert_eq!(cache.len(), 3, "one node's worth was enough");
        assert!(one > 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn an_entry_that_leaves_by_eviction_clear_or_drop_leaves_no_copy_and_a_held_one_lives_until_let_go()
     {
        // The count reads the whole process's memory: in a process of its own, so the memory of
        // the tests that run beside it is not read too.
        const ALONE: &str = "CRYPTHIX_NODE_CACHE_COPIES_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let module = module_path!()
                .split_once("::")
                .map_or(module_path!(), |(_, path)| path);
            let name = format!(
                "{module}::an_entry_that_leaves_by_eviction_clear_or_drop_leaves_no_copy_and_a_held_one_lives_until_let_go"
            );
            let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([name.as_str(), "--exact", "--test-threads=1"])
                .env(ALONE, "1")
                .output()
                .expect("the test binary runs");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "{:?}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let marker = marker();
        // The test's own marker is one copy; the rest are the cache's.
        let base = copies(&marker);
        let one = NodeCache::weight(node(&marker).len(), 1, None);
        let cache = NodeCache::new(one + one / 2);
        insert(&cache, 1, &marker);
        assert_eq!(cache.len(), 1);
        assert_eq!(
            copies(&marker) - base,
            1,
            "the cache holds exactly one copy"
        );
        // A reader holds the entry while it is evicted: the copy lives until it lets go.
        let held = cache.lookup(&key(1)).expect("kept");
        insert(&cache, 2, &[0x11; 40]);
        assert_eq!(cache.stats().evictions, 1);
        assert!(cache.lookup(&key(1)).is_none());
        assert_eq!(
            copies(&marker) - base,
            1,
            "a reader still holds the evicted node"
        );
        drop(held);
        assert_eq!(copies(&marker) - base, 0, "evicted and let go");
        insert(&cache, 3, &marker);
        assert_eq!(copies(&marker) - base, 1);
        cache.clear();
        assert_eq!(copies(&marker) - base, 0, "cleared");
        insert(&cache, 4, &marker);
        assert_eq!(copies(&marker) - base, 1);
        drop(cache);
        assert_eq!(copies(&marker) - base, 0, "dropped with the cache");
    }
}

/// The eviction that makes room when the caches' share has none, run on the cache's own
/// accounting with a model of the share in place of the allocator: the real allocator and the
/// share are run by `tests/node_cache_share.rs`, in processes of their own.
mod share_model {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use crypthix_crypto::secure_mem::SecretBuf;
    use crypthix_types::id::BlobId;

    use crate::table::epoch_keys_tests::vault;
    use crate::table::test_support::epoch;
    use crate::tree::node_cache::{Allocator, NodeCache, NodeKey, Probe};

    fn key(n: u8) -> NodeKey {
        NodeKey {
            vault: vault(),
            kind: 4,
            blob_id: BlobId::try_from_bytes([n; 32]).expect("non-zero"),
            blob_hash: [n; 32],
            epoch: epoch(2),
        }
    }

    fn node(n: u8) -> Vec<u8> {
        let mut cbor = vec![0xa2, 0x20, 0x00, 0x21, 0x81, 0x58, 0x28];
        cbor.extend_from_slice(&[n; 40]);
        cbor
    }

    fn put(cache: &NodeCache, n: u8) {
        cache.insert(key(n), &node(n), 0, 1, None);
    }

    /// An allocator whose share is full while `full` is set, and that counts its calls.
    fn allocator(full: &Arc<AtomicBool>, calls: &Arc<AtomicUsize>) -> Allocator {
        let (full, calls) = (Arc::clone(full), Arc::clone(calls));
        Box::new(move |plain| {
            calls.fetch_add(1, Ordering::SeqCst);
            if full.load(Ordering::SeqCst) {
                return Ok(None);
            }
            SecretBuf::try_copy_from(plain).map(Some).map_err(|_| ())
        })
    }

    /// A cache's lock is never held while it asks for a buffer: the allocation can ask the
    /// caches to give memory back (`Reclaim`), and a cache that holds its lock then would wait
    /// for itself. The allocator takes the cache's lock itself, at every call: on the first
    /// try of an insert, on its retry after nodes were let go, and when a reclaim runs.
    #[test]
    fn the_cache_lock_is_free_whenever_a_buffer_is_asked_for() {
        let seen: Arc<Mutex<Option<Probe>>> = Arc::new(Mutex::new(None));
        let calls = Arc::new(AtomicUsize::new(0));
        let full_once = Arc::new(AtomicBool::new(false));
        let alloc: Allocator = {
            let (seen, calls, full_once) = (
                Arc::clone(&seen),
                Arc::clone(&calls),
                Arc::clone(&full_once),
            );
            Box::new(move |plain| {
                calls.fetch_add(1, Ordering::SeqCst);
                let probe = seen.lock().expect("lock").clone().expect("set");
                assert!(
                    probe.lock_is_free(),
                    "the cache's lock is held while a buffer is asked for"
                );
                if full_once.swap(false, Ordering::SeqCst) {
                    return Ok(None);
                }
                SecretBuf::try_copy_from(plain).map(Some).map_err(|_| ())
            })
        };
        let cache = NodeCache::with_allocator(usize::MAX, alloc);
        *seen.lock().expect("lock") = Some(cache.probe());
        for n in 1..=3 {
            put(&cache, n);
        }
        // A node that finds the share full is kept at its second miss: the first asks once.
        full_once.store(true, Ordering::SeqCst);
        put(&cache, 4);
        assert_eq!(calls.load(Ordering::SeqCst), 4, "the first miss asked once");
        assert_eq!(cache.len(), 3, "and kept nothing");
        full_once.store(true, Ordering::SeqCst);
        put(&cache, 4);
        assert_eq!(calls.load(Ordering::SeqCst), 6, "the retry asked again");
        assert!(cache.probe().reclaim(1) > 0);
    }

    #[test]
    fn a_node_a_reader_holds_is_not_let_go_to_make_room_that_it_would_not_free() {
        let (full, calls) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let cache = NodeCache::with_allocator(usize::MAX, allocator(&full, &calls));
        for n in 1..=3 {
            put(&cache, n);
        }
        let held: Vec<_> = (1..=3)
            .map(|n| cache.lookup(&key(n)).expect("kept"))
            .collect();
        full.store(true, Ordering::SeqCst);
        // The share is full and every node is held: letting one go would free nothing. (A node
        // that finds the share full is looked at at its second miss, so each is put twice.)
        put(&cache, 4);
        put(&cache, 4);
        assert_eq!((cache.len(), cache.stats().evictions), (3, 0));
        assert_eq!(cache.recount_locked(), cache.locked_bytes());
        // One reader lets go: only that node is let go, and the retry still finds no room.
        let mut held = held;
        drop(held.remove(0));
        put(&cache, 5);
        put(&cache, 5);
        assert_eq!((cache.len(), cache.stats().evictions), (2, 1));
        assert_eq!(cache.recount_locked(), cache.locked_bytes());
        assert!(cache.lookup(&key(5)).is_none() && cache.lookup(&key(4)).is_none());
    }

    #[test]
    fn a_share_that_frees_up_after_an_eviction_keeps_the_new_node_and_one_eviction_is_all() {
        let (full, calls) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let armed = Arc::new(AtomicBool::new(false));
        let inner = allocator(&full, &calls);
        let alloc: Allocator = {
            let armed = Arc::clone(&armed);
            Box::new(move |plain| {
                if armed.swap(false, Ordering::SeqCst) {
                    return Ok(None);
                }
                inner(plain)
            })
        };
        let cache = NodeCache::with_allocator(usize::MAX, alloc);
        for n in 1..=3 {
            put(&cache, n);
        }
        // The first miss of a node that finds the share full keeps nothing and lets nothing go;
        // the second does.
        armed.store(true, Ordering::SeqCst);
        put(&cache, 4);
        assert_eq!(
            (cache.len(), cache.stats().evictions),
            (3, 0),
            "a first miss"
        );
        armed.store(true, Ordering::SeqCst);
        put(&cache, 4);
        assert_eq!(
            (cache.len(), cache.stats().evictions),
            (3, 1),
            "the oldest left"
        );
        assert!(cache.lookup(&key(1)).is_none() && cache.lookup(&key(4)).is_some());
        assert_eq!(cache.recount_locked(), cache.locked_bytes());
    }

    /// Under a full share a node is kept at its second miss and not at its first (a lookup of a
    /// random object reads a leaf it will not read again: keeping it costs a mapped buffer and
    /// the eviction of another, which was 40 of 130 microseconds of a cold lookup), and the cache
    /// remembers only the last 4,096 first misses.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn under_a_full_share_a_node_is_kept_at_its_second_miss_and_first_misses_are_bounded() {
        let (full, calls) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let cache = NodeCache::with_allocator(usize::MAX, allocator(&full, &calls));
        for n in 1..=3 {
            put(&cache, n);
        }
        full.store(true, Ordering::SeqCst);
        put(&cache, 4);
        assert_eq!((cache.len(), cache.stats().evictions), (3, 0), "first miss");
        assert!(cache.lookup(&key(4)).is_none());
        // The share has room again: a node is kept at once, as ever, whatever it missed before.
        full.store(false, Ordering::SeqCst);
        put(&cache, 5);
        assert!(
            cache.lookup(&key(5)).is_some(),
            "no admission rule without pressure"
        );
        // Full again: 4 was seen once, so its next miss is its second.
        full.store(true, Ordering::SeqCst);
        put(&cache, 4);
        assert_eq!(cache.stats().evictions, 1, "second miss: kept, one let go");
        // 4,096 other first misses push a remembered one out: node 6 needs two misses again.
        put(&cache, 6);
        for n in 0..4096_u32 {
            let mut other = key(7);
            other.blob_hash[..4].copy_from_slice(&n.to_be_bytes());
            cache.insert(other, &node(7), 0, 1, None);
        }
        let before = cache.stats().evictions;
        put(&cache, 6);
        assert_eq!(
            cache.stats().evictions,
            before,
            "forgotten: a first miss again"
        );
        put(&cache, 6);
        assert!(cache.stats().evictions > before, "and then its second");
    }

    /// Nodes that no reader holds but that would not free enough for the new one are not let go:
    /// the retry could not succeed, and the cache would lose them for nothing.
    #[test]
    fn nodes_that_would_not_cover_the_need_are_not_let_go() {
        let (full, calls) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let cache = NodeCache::with_allocator(usize::MAX, allocator(&full, &calls));
        put(&cache, 1);
        put(&cache, 2);
        full.store(true, Ordering::SeqCst);
        // A node of several pages needs more locked bytes than the two small ones hold together.
        // (A two-byte string length holds it where a page is under 32 KiB, as on x86-64 and most
        // Arm systems; with larger pages two small nodes already lock more than this one.)
        if 2 * SecretBuf::page_size() + 1 > 60_000 {
            return;
        }
        let big = vec![0_u8; 2 * SecretBuf::page_size() + 1];
        let mut cbor = vec![0xa2, 0x20, 0x00, 0x21, 0x81, 0x59];
        cbor.extend_from_slice(&u16::try_from(big.len()).expect("small").to_be_bytes());
        cbor.extend_from_slice(&big);
        assert!(SecretBuf::locked_len_for(cbor.len()) > cache.locked_bytes());
        cache.insert(key(9), &cbor, 0, 1, None);
        assert_eq!(
            cache.stats().refused,
            1,
            "the node was refused for want of room"
        );
        assert_eq!((cache.len(), cache.stats().evictions), (2, 0));
        assert_eq!(cache.recount_locked(), cache.locked_bytes());
    }

    #[test]
    fn a_node_already_kept_makes_no_buffer_and_lets_nothing_go() {
        let (full, calls) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );
        let cache = NodeCache::with_allocator(usize::MAX, allocator(&full, &calls));
        put(&cache, 1);
        put(&cache, 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        full.store(true, Ordering::SeqCst);
        put(&cache, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2, "no buffer for a node kept");
        assert_eq!((cache.len(), cache.stats().evictions), (2, 0));
    }
}

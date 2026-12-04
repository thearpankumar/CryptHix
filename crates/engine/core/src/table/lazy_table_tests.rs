//! A loaded pack table holds an index and a bounded cache of records, not the records: every
//! lookup and walk gives what the whole table gives, and every check of the table's tree stays
//! (FS-58, FS-62 to FS-64, FS-93).

use crypthix_types::format_error::FormatError;
use crypthix_types::id::{PackId, ShardId};

use crate::blob::{MetaContext, MetaKey, MetaKind};
use crate::error::ReadError;
use crate::table::epoch_keys_tests::{kek, vault};
use crate::table::test_support::{Shards, epoch, located_tree, pack_id, record};
use crate::table::{EpochKeyring, LocatedRef, PackReader, PackRecord, PackTable};
use crate::tree::TreeRoot;
use crate::tree::test_support::ring;

fn key() -> MetaKey {
    MetaKey::derive(
        &kek(5),
        MetaContext::new(vault(), MetaKind::PackTable, epoch(2)),
    )
    .expect("derives")
}

/// The record of pack `n`: an ID scrambled so that the order of IDs is not the order of
/// sequence numbers, sequence number `n`.
fn many(n: u32) -> PackRecord {
    let mut id = [0_u8; 16];
    id[..8].copy_from_slice(
        &u64::from(n)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .to_be_bytes(),
    );
    id[8..12].copy_from_slice(&n.to_be_bytes());
    id[15] = 0xAA;
    PackRecord {
        pack_id: PackId::try_from_bytes(id).expect("non-zero"),
        ..record(1, u64::from(n))
    }
}

fn records(count: u32) -> Vec<PackRecord> {
    (1..=count).map(many).collect()
}

fn reader<'a>(
    ring: &'a EpochKeyring,
    shards: &'a Shards,
) -> PackReader<'a, impl crate::table::ShardSource + 'a> {
    PackReader::new(ring, shards.source())
}

/// A table of `count` records written as a tree whose nodes lie in packs `1..` (one each).
struct World {
    packs: Vec<crate::table::test_support::PackFix>,
    root: TreeRoot<LocatedRef>,
    records: Vec<PackRecord>,
}

fn world(count: u32) -> World {
    let records = records(count);
    let (packs, root) = located_tree(records.clone(), &key(), 1);
    World {
        packs,
        root,
        records,
    }
}

fn shards(world: &World) -> Shards {
    Shards::new(&world.packs.iter().collect::<Vec<_>>())
}

#[test]
fn a_table_can_be_shared_between_threads() {
    fn sync<T: Sync + Send>() {}
    sync::<PackTable>();
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_loaded_table_answers_every_lookup_and_walk_as_the_whole_table_does() {
    let world = world(6_000);
    let (ring, source) = (ring(), shards(&world));
    let loaded = PackTable::load(world.root.clone(), &ring, source.source()).expect("loads");
    let whole = PackTable::from_records(world.records.clone()).expect("whole");
    let packs = reader(&ring, &source);
    assert_eq!(
        (loaded.len(), loaded.weight(), loaded.last_seq()),
        (whole.len(), whole.weight(), whole.last_seq())
    );
    assert_eq!(loaded.len(), 6_000);
    for wanted in &world.records {
        assert_eq!(
            loaded.record(&wanted.pack_id, &packs),
            Ok(Some(wanted.clone())),
            "seq {}",
            wanted.pack_seq
        );
    }
    for n in [1_u8, 7, 200] {
        assert_eq!(loaded.record(&pack_id(n), &packs), Ok(None));
        assert_eq!(whole.record(&pack_id(n), &packs), Ok(None));
    }
    let walked: Result<Vec<PackRecord>, ReadError> = loaded.iter(reader(&ring, &source)).collect();
    assert_eq!(walked, Ok(world.records.clone()));
    for wanted in world.records.iter().step_by(97) {
        let changed = PackRecord {
            size_class: 19,
            ..wanted.clone()
        };
        for probe in [wanted, &changed, &record(9, 9)] {
            assert_eq!(
                loaded.check_inline(probe, &packs),
                whole.check_inline(probe, &packs),
                "seq {}",
                probe.pack_seq
            );
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_loaded_table_holds_an_index_and_a_bounded_cache_and_no_records() {
    let world = world(6_000);
    let (ring, source) = (ring(), shards(&world));
    let loaded = PackTable::load(world.root.clone(), &ring, source.source())
        .expect("loads")
        .with_record_cache(20_000);
    let whole = PackTable::from_records(world.records.clone()).expect("whole");
    let after_load = loaded.held_bytes();
    assert!(
        after_load <= 6_000 * 24 + 4_096,
        "an index of 24 bytes a pack, not the records: {after_load}"
    );
    assert!(
        whole.held_bytes() >= 6_000 * 250,
        "the whole table holds its records: {}",
        whole.held_bytes()
    );
    let packs = reader(&ring, &source);
    for wanted in &world.records {
        loaded.record(&wanted.pack_id, &packs).expect("reads");
    }
    assert!(loaded.cached_records() > 0, "a lookup is kept");
    assert!(
        loaded.cached_records() < 100,
        "the cache is bounded by its bytes: {}",
        loaded.cached_records()
    );
    assert!(
        loaded.held_bytes() <= after_load + 20_000 + 4_096,
        "after every lookup: {}",
        loaded.held_bytes()
    );
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_record_that_was_dropped_to_make_room_is_read_again_and_equals_itself() {
    let world = world(3_000);
    let (ring, source) = (ring(), shards(&world));
    let loaded = PackTable::load(world.root.clone(), &ring, source.source())
        .expect("loads")
        .with_record_cache(2_000);
    let packs = reader(&ring, &source);
    let first = &world.records[1_500];
    let reads = |source: &Shards| source.reads.get();
    let before = reads(&source);
    assert_eq!(
        loaded.record(&first.pack_id, &packs),
        Ok(Some(first.clone()))
    );
    let cold = reads(&source) - before;
    assert!(cold > 0, "a record that is not held is read from the tree");
    let before = reads(&source);
    assert_eq!(
        loaded.record(&first.pack_id, &packs),
        Ok(Some(first.clone()))
    );
    assert_eq!(reads(&source), before, "a held record costs no read");
    for other in world.records.iter().step_by(11) {
        loaded.record(&other.pack_id, &packs).expect("reads");
    }
    let before = reads(&source);
    assert_eq!(
        loaded.record(&first.pack_id, &packs),
        Ok(Some(first.clone()))
    );
    assert!(reads(&source) > before, "it was dropped and is read again");
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_pack_the_index_does_not_hold_is_not_listed_and_costs_no_read() {
    let world = world(600);
    let (ring, source) = (ring(), shards(&world));
    let loaded = PackTable::load(world.root.clone(), &ring, source.source()).expect("loads");
    let before = source.reads.get();
    assert_eq!(
        loaded.record(&pack_id(250), &reader(&ring, &source)),
        Ok(None)
    );
    assert_eq!(source.reads.get(), before);
}

/// A node of the table that the store no longer gives, or gives damaged, is an error at a
/// lookup of a record it holds: never "the table does not list the pack", never another record.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_damaged_or_missing_node_is_an_error_at_a_lookup_and_never_a_wrong_answer() {
    let world = world(3_000);
    let (ring, good) = (ring(), shards(&world));
    let loaded = PackTable::load(world.root.clone(), &ring, good.source())
        .expect("loads")
        .with_record_cache(0);
    let wanted = &world.records[1_234];
    // Every node pack missing.
    let none = Shards::new(&[]);
    assert_eq!(
        loaded.record(&wanted.pack_id, &reader(&ring, &none)),
        Err(ReadError::NotFound)
    );
    // Every node pack damaged by one byte in its body: the shard hash fails first.
    let mut damaged = world
        .packs
        .iter()
        .map(|pack| crate::table::test_support::PackFix {
            record: pack.record.clone(),
            shard: pack.shard.clone(),
        })
        .collect::<Vec<_>>();
    for pack in &mut damaged {
        pack.shard[300] ^= 1;
    }
    let bad = Shards::new(&damaged.iter().collect::<Vec<_>>());
    assert_eq!(
        loaded.record(&wanted.pack_id, &reader(&ring, &bad)),
        Err(ReadError::Format(FormatError::ShardHash))
    );
    // A store that answers every shard with the file of another: names do not match hashes.
    let one = world.packs[0].shard.clone();
    let liar = |_: &ShardId| Ok(one.clone());
    assert_eq!(
        loaded.record(&wanted.pack_id, &PackReader::new(&ring, liar)),
        Err(ReadError::Format(FormatError::ShardHash))
    );
    // The walk stops at the first error and says so.
    let mut walk = loaded.iter(reader(&ring, &bad));
    assert!(matches!(walk.next(), Some(Err(_))));
    let all: Result<Vec<PackRecord>, ReadError> = loaded.iter(reader(&ring, &bad)).collect();
    assert!(all.is_err());
}

/// A located ref of a node whose inline record differs from the record the table lists for that
/// pack is `Binding` at load, whether the table's record comes before the ref or after it.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn an_inline_record_that_differs_from_the_listed_one_is_binding_in_either_order() {
    // 400 records make several leaves; the node packs are packs 1.. (IDs `[n; 16]`).
    for (index, seq) in [(0_usize, 1_u64), (399, 400)] {
        let mut list = records(400);
        // The record at `index` names the pack of a node near the middle, with another hash.
        let node = pack_id(1 + 3);
        list[index] = PackRecord {
            pack_id: node,
            pack_seq: seq,
            size_class: 19,
            ..record(1, seq)
        };
        let (packs, root) = located_tree(list, &key(), 1);
        let source = Shards::new(&packs.iter().collect::<Vec<_>>());
        let ring = ring();
        assert_eq!(
            PackTable::load(root, &ring, source.source()).map(|_| ()),
            Err(ReadError::Format(FormatError::Binding)),
            "listed at index {index}"
        );
    }
}

/// The same pack listed twice is `Binding` and a sequence that does not increase is refused by
/// the tree before any record is kept.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_repeated_pack_id_is_binding_at_load() {
    let mut list = records(900);
    list[700] = PackRecord {
        pack_id: list[10].pack_id,
        ..list[700].clone()
    };
    let (packs, root) = located_tree(list, &key(), 1);
    let source = Shards::new(&packs.iter().collect::<Vec<_>>());
    let ring = ring();
    assert_eq!(
        PackTable::load(root, &ring, source.source()).map(|_| ()),
        Err(ReadError::Format(FormatError::Binding))
    );
}

/// A miss reads the records that follow in the tree too, since packs written together lie
/// together in the table: reading the packs of one file costs one read of the table, not one for
/// each pack.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_miss_keeps_the_records_that_follow_it() {
    let world = world(3_000);
    let (ring, source) = (ring(), shards(&world));
    let loaded = PackTable::load(world.root.clone(), &ring, source.source()).expect("loads");
    let packs = reader(&ring, &source);
    let first = &world.records[1_000];
    assert_eq!(
        loaded.record(&first.pack_id, &packs),
        Ok(Some(first.clone()))
    );
    let before = source.reads.get();
    for next in &world.records[1_001..1_006] {
        assert_eq!(loaded.record(&next.pack_id, &packs), Ok(Some(next.clone())));
    }
    assert_eq!(
        source.reads.get(),
        before,
        "the next five records were kept"
    );
}

/// The epochs the pack keys are wrapped under are collected as the table is read, so a rotation
/// can check that it holds every one before it stores anything.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
fn a_table_names_the_epochs_its_pack_keys_are_wrapped_under() {
    let mut list = records(300);
    for at in [10, 200] {
        list[at].wrap_epoch = epoch(5);
    }
    let (packs, root) = located_tree(list.clone(), &key(), 1);
    let (ring, source) = (ring(), Shards::new(&packs.iter().collect::<Vec<_>>()));
    let loaded = PackTable::load(root, &ring, source.source()).expect("loads");
    let whole = PackTable::from_records(list).expect("whole");
    let wanted = vec![epoch(2), epoch(5)];
    assert_eq!(loaded.wrap_epochs().copied().collect::<Vec<_>>(), wanted);
    assert_eq!(whole.wrap_epochs().copied().collect::<Vec<_>>(), wanted);
}

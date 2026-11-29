//! Measurements that chose the parameters of the split rule (FS-95): for realistic entries of each
//! of the four trees and vaults from 100 to 1,000,000 files, how many nodes and bytes a tree has,
//! how deep it is, and how many nodes and bytes one changed entry rewrites. Ignored, since it
//! takes minutes; run it with
//!
//! ```text
//! cargo test -p crypthix-core --release --lib measure -- --ignored --nocapture
//! ```

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_lossless,
    clippy::print_stdout,
    reason = "a measurement that prints a table: its numbers are means, not data"
)]

use crypthix_crypto::hash;
use crypthix_crypto::label::HashLabel;
use crypthix_types::id::{BlobId, DekId, ObjectId};

use crate::blob::SplitKey;
use crate::index::IndexEntry;
use crate::index::test_support::file;
use crate::pack::LocKey;
use crate::table::test_support::{epoch, record};
use crate::table::{BlobRef, KeyEntry, LocatedRef, LocationEntry, PackRecord};
use crate::tree::node::{Body, Node};
use crate::tree::test_support::node_key;
use crate::tree::{NodeLimits, TreeEntry, TreeRef, TreeWriter};

/// Every node of a tree: its level, size and the entries below it.
struct Shape {
    nodes: Vec<(u8, usize, u64)>,
    contents: Vec<Vec<u8>>,
    entries: u64,
}

fn blob_of(bytes: &[u8]) -> BlobRef {
    let digest = hash::hash(HashLabel::Blob, bytes);
    BlobRef::new(
        BlobId::try_from_bytes(*digest.as_bytes()).expect("non-zero"),
        digest,
        Some(epoch(2)),
    )
}

fn located_of(bytes: &[u8]) -> LocatedRef {
    LocatedRef::new(blob_of(bytes), record(1, 1), 0, bytes.len() as u64)
}

fn build<E: TreeEntry, R: TreeRef>(
    entries: impl IntoIterator<Item = E>,
    split: &SplitKey,
    reference: fn(&[u8]) -> R,
    keep: bool,
) -> Shape {
    let mut nodes = Vec::new();
    let mut contents = Vec::new();
    let mut count = 0u64;
    // CRYPTHIX_SHIFT and CRYPTHIX_MIN try other parameters of the rule.
    let var = |name: &str, default: usize| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let limits = NodeLimits {
        target_shift: u32::try_from(var("CRYPTHIX_SHIFT", 5)).expect("small"),
        min_items: var("CRYPTHIX_MIN", 16),
        ..NodeLimits::FORMAT_0
    };
    let mut writer = TreeWriter::with_limits(
        |level: u8, bytes: &[u8]| {
            let node = Node::<E, R>::decode_with(bytes, level, limits)?;
            nodes.push((level, bytes.len(), node.count));
            if keep {
                contents.push(bytes.to_vec());
            }
            Ok(reference(bytes))
        },
        split,
        limits,
    );
    for entry in entries {
        writer.push(entry).expect("pushes");
        count += 1;
    }
    writer.finish().expect("finishes");
    let _ = Body::<E, R>::Leaf;
    Shape {
        nodes,
        contents,
        entries: count,
    }
}

/// The nodes and bytes per level, the depth, and the expected nodes and bytes on the path of one
/// entry chosen uniformly (what replacing a value rewrites).
fn report(name: &str, n: usize, shape: &Shape, replaced: &str) {
    let depth = shape.nodes.iter().map(|(l, ..)| *l).max().unwrap_or(0) as usize + 1;
    let mut per_level = vec![(0usize, 0usize); depth];
    let mut path_bytes = 0f64;
    for (level, size, count) in &shape.nodes {
        per_level[*level as usize].0 += 1;
        per_level[*level as usize].1 += size;
        path_bytes += *size as f64 * *count as f64 / shape.entries as f64;
    }
    let total: usize = per_level.iter().map(|(_, b)| b).sum();
    let nodes: Vec<usize> = per_level.iter().map(|(n, _)| *n).collect();
    println!(
        "{name:10} n={n:>9} depth={depth} nodes/level={nodes:?} total={total:>11} B  mean leaf={:>6.0} B  \
         one changed entry: {depth} nodes, {path_bytes:>8.0} B on its path {replaced}",
        per_level[0].1 as f64 / per_level[0].0 as f64,
    );
}

/// The nodes of `after` that `before` does not have: what a commit that reuses unchanged nodes
/// writes.
fn written(before: &Shape, after: &Shape) -> (usize, usize) {
    let had: std::collections::HashSet<&Vec<u8>> = before.contents.iter().collect();
    let new: Vec<&Vec<u8>> = after.contents.iter().filter(|c| !had.contains(c)).collect();
    (new.len(), new.iter().map(|c| c.len()).sum())
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for chunk in out.chunks_mut(8) {
            let v = self.next().to_be_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        out[0] |= 1;
        out
    }
}

fn path_of(i: usize) -> String {
    format!(
        "src/module_{:04}/component_{:03}/file_{i:07}.rs",
        i / 10_000,
        (i / 100) % 100
    )
}

fn key_entry(id: [u8; 16]) -> KeyEntry {
    KeyEntry {
        object_id: ObjectId::try_from_bytes(id).expect("non-zero"),
        dek_id: DekId::try_from_bytes([1; 16]).expect("non-zero"),
        dek_salt: [2; 32],
        wrap_epoch: epoch(2),
        wrap: [3; 104],
    }
}

fn location_entry(object: [u8; 16], blob: [u8; 32]) -> LocationEntry {
    let object = ObjectId::try_from_bytes(object).expect("non-zero");
    let blob = BlobId::try_from_bytes(blob).expect("non-zero");
    LocationEntry {
        loc_key: LocKey::data(&object, &blob),
        pack_id: crate::table::test_support::pack_id(9),
    }
}

/// Samples of an insert and a removal at random places of `entries` (sorted), each a rebuild of
/// the whole tree compared by node plaintext: the mean nodes and bytes a commit would write.
fn sampled<E: TreeEntry + Clone, R: TreeRef>(
    name: &str,
    entries: &[E],
    split: &SplitKey,
    reference: fn(&[u8]) -> R,
    extra: impl Fn(&E) -> Option<E>,
) {
    let before = build(entries.iter().cloned(), split, reference, true);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let samples = 12;
    let (mut ins, mut rem) = ((0usize, 0usize), (0usize, 0usize));
    let mut done = 0;
    while done < samples {
        let at = (rng.next() as usize) % entries.len();
        let Some(added) = extra(&entries[at]) else {
            continue;
        };
        let mut with: Vec<E> = entries.to_vec();
        with.insert(at + 1, added);
        let (n, b) = written(&before, &build(with, split, reference, true));
        ins = (ins.0 + n, ins.1 + b);
        let mut without: Vec<E> = entries.to_vec();
        without.remove(at);
        let (n, b) = written(&before, &build(without, split, reference, true));
        rem = (rem.0 + n, rem.1 + b);
        done += 1;
    }
    println!(
        "{name:10} n={:>9} {samples} samples: insert writes {:.1} nodes {:.0} B, removal {:.1} nodes {:.0} B",
        entries.len(),
        ins.0 as f64 / samples as f64,
        ins.1 as f64 / samples as f64,
        rem.0 as f64 / samples as f64,
        rem.1 as f64 / samples as f64,
    );
}

#[test]
#[ignore = "slow: builds trees of up to 5,000,000 entries; run it to choose the parameters of the rule"]
fn measure_node_costs() {
    let key_of = |kind| {
        let key = node_key();
        crate::blob::MetaKey::derive(
            &crate::table::epoch_keys_tests::kek(5),
            crate::blob::MetaContext::new(*key.context().vault_id(), kind, epoch(2)),
        )
        .expect("derives")
    };
    let (idx, kt, loc, pt) = (
        key_of(crate::blob::MetaKind::Index),
        key_of(crate::blob::MetaKind::KeyTable),
        key_of(crate::blob::MetaKind::Location),
        key_of(crate::blob::MetaKind::PackTable),
    );
    for files in [100usize, 1_000, 10_000, 100_000, 1_000_000] {
        let index: Vec<IndexEntry> = (0..files)
            .map(|i| file(&path_of(i), (i % 250 + 1) as u8))
            .collect();
        report(
            "index",
            files,
            &build(index.iter().cloned(), idx.split_key(), blob_of, false),
            "(replace)",
        );
        if files <= 100_000 {
            sampled("index", &index, idx.split_key(), blob_of, |e| {
                let text = String::from_utf8(e.path().as_bytes().to_vec()).ok()?;
                Some(file(&format!("{text}a"), 7))
            });
        }
        drop(index);
        let mut rng = Rng(1);
        let mut ids: Vec<[u8; 16]> = (0..files).map(|_| rng.bytes()).collect();
        ids.sort_unstable();
        let table: Vec<KeyEntry> = ids.iter().map(|id| key_entry(*id)).collect();
        report(
            "keytable",
            files,
            &build(table.iter().copied(), kt.split_key(), blob_of, false),
            "(replace)",
        );
        if files <= 100_000 {
            sampled("keytable", &table, kt.split_key(), blob_of, |e| {
                // The same object with a larger DEK ID sorts right after the entry.
                let mut other = *e;
                other.dek_id = DekId::try_from_bytes([2; 16]).expect("non-zero");
                Some(other)
            });
        }
        drop(table);
        // About five blobs (chunks and the manifest) a file; keys `0x01 || object || blob`.
        let mut locations: Vec<LocationEntry> = Vec::new();
        for id in &ids {
            for _ in 0..5 {
                locations.push(location_entry(*id, rng.bytes()));
            }
        }
        locations.sort_by(|a, b| a.key().cmp(&b.key()));
        locations.dedup_by(|a, b| a.key() == b.key());
        report(
            "location",
            files,
            &build(
                locations.iter().cloned(),
                loc.split_key(),
                located_of,
                false,
            ),
            "(replace)",
        );
        if files <= 10_000 {
            sampled("location", &locations, loc.split_key(), located_of, |e| {
                let mut other = e.clone();
                let mut raw = other.loc_key.as_bytes().to_vec();
                let last = raw.len() - 1;
                if raw[last] == 0xFF {
                    return None;
                }
                raw[last] = 0xFF;
                other.loc_key = LocKey::from_bytes(&raw).ok()?;
                Some(other)
            });
        }
        drop(locations);
        // A pack of about 4 MiB holds about 16 chunks of 256 KiB: one record per three files.
        let packs: Vec<PackRecord> = (0..=files / 3)
            .map(|i| record(1 + (i % 200) as u8, i as u64 + 1))
            .collect();
        report(
            "packtable",
            files / 3 + 1,
            &build(packs.iter().cloned(), pt.split_key(), located_of, false),
            "(replace)",
        );
    }
}

/// What the split key costs a holder of an epoch's keys that never writes: `EpochKeys::derive`
/// derives four of them with the other keys of the epoch (FS-95 item 6). Prints the time of one
/// derivation of all the keys of an epoch with and of the four split keys alone, and the share.
#[test]
#[ignore = "a measurement: run with --release --ignored --nocapture"]
fn the_split_keys_cost_of_an_epoch() {
    use std::time::Instant;

    use crate::blob::{MetaContext, MetaKind};
    use crate::table::EpochKeys;
    use crate::table::epoch_keys_tests::{kek, vault};

    let rounds = 2000;
    let kek = kek(5);
    let epoch = epoch(2);
    let start = Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(EpochKeys::derive(&kek, vault(), epoch).expect("derives"));
    }
    let whole = start.elapsed();
    let start = Instant::now();
    for _ in 0..rounds {
        for kind in [
            MetaKind::Index,
            MetaKind::KeyTable,
            MetaKind::Location,
            MetaKind::PackTable,
        ] {
            std::hint::black_box(
                SplitKey::derive(&kek, &MetaContext::new(vault(), kind, epoch)).expect("derives"),
            );
        }
    }
    let split = start.elapsed();
    println!(
        "EpochKeys::derive {:.1} us, of which the four split keys {:.1} us ({:.0} %)",
        whole.as_secs_f64() * 1e6 / f64::from(rounds),
        split.as_secs_f64() * 1e6 / f64::from(rounds),
        100.0 * split.as_secs_f64() / whole.as_secs_f64()
    );
}

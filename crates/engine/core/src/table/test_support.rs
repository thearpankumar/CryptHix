//! Helpers the tests of the tables and trees share: a tiny CBOR writer that can also write
//! what the real encoder refuses, and sample values.

use std::cell::Cell;
use std::collections::HashMap;

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_types::id::{BlobId, Epoch, PackId, ShardId};

use crate::error::ReadError;
use crate::pack::{LocKey, PackKeys, PackKind, build_pack};
use crate::shard::build_shard;
use crate::table::epoch_keys_tests::{self, vault};
use crate::table::{BlobRef, LocatedRef, PackRecord};

fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | u8::try_from(n).expect("small")],
        24..=0xff => vec![m | 0x18, u8::try_from(n).expect("one byte")],
        0x100..=0xffff => [
            &[m | 0x19][..],
            &u16::try_from(n).expect("two").to_be_bytes(),
        ]
        .concat(),
        0x1_0000..=0xffff_ffff => [
            &[m | 0x1a][..],
            &u32::try_from(n).expect("four").to_be_bytes(),
        ]
        .concat(),
        _ => [&[m | 0x1b][..], &n.to_be_bytes()].concat(),
    }
}

pub(crate) fn uint(n: u64) -> Vec<u8> {
    head(0, n)
}

pub(crate) fn bstr(bytes: &[u8]) -> Vec<u8> {
    [head(2, bytes.len() as u64), bytes.to_vec()].concat()
}

pub(crate) fn array(items: &[Vec<u8>]) -> Vec<u8> {
    [head(4, items.len() as u64), items.concat()].concat()
}

/// A map in the deterministic key order.
pub(crate) fn map(entries: &[(i64, Vec<u8>)]) -> Vec<u8> {
    let mut encoded: Vec<(Vec<u8>, &Vec<u8>)> = entries
        .iter()
        .map(|(key, value)| {
            let key = if *key >= 0 {
                head(0, key.unsigned_abs())
            } else {
                head(1, key.unsigned_abs() - 1)
            };
            (key, value)
        })
        .collect();
    encoded.sort();
    let mut out = head(5, encoded.len() as u64);
    for (key, value) in encoded {
        out.extend_from_slice(&key);
        out.extend_from_slice(value);
    }
    out
}

/// `entries` with the value of `key` replaced, or the key added.
pub(crate) fn with(entries: &[(i64, Vec<u8>)], key: i64, value: Vec<u8>) -> Vec<(i64, Vec<u8>)> {
    let mut out: Vec<(i64, Vec<u8>)> = entries.iter().filter(|e| e.0 != key).cloned().collect();
    out.push((key, value));
    out
}

/// `entries` without `key`.
pub(crate) fn without(entries: &[(i64, Vec<u8>)], key: i64) -> Vec<(i64, Vec<u8>)> {
    entries.iter().filter(|e| e.0 != key).cloned().collect()
}

pub(crate) fn blob_id(n: u8) -> BlobId {
    BlobId::try_from_bytes([n; 32]).expect("non-zero")
}

pub(crate) fn hash(n: u8) -> Hash32 {
    Hash32::try_from_bytes([n; 32]).expect("non-zero")
}

pub(crate) fn epoch(n: u32) -> Epoch {
    Epoch::try_new(n).expect("non-zero")
}

pub(crate) fn pack_id(n: u8) -> PackId {
    PackId::try_from_bytes([n; 16]).expect("non-zero")
}

pub(crate) fn blob_ref(n: u8) -> BlobRef {
    BlobRef::new(blob_id(n), hash(n), Some(epoch(2)))
}

/// A valid record of pack `n`, sequence `seq`, k = 1, m = 0.
pub(crate) fn record(n: u8, seq: u64) -> PackRecord {
    PackRecord {
        pack_id: pack_id(n),
        pack_seq: seq,
        size_class: 18,
        k: 1,
        m: 0,
        shard_ids: vec![ShardId::try_from_bytes([n; 32]).expect("non-zero")],
        pack_hash: hash(n | 0x80),
        wrap_epoch: epoch(2),
        wrap: [n; 104],
        pack_kind: PackKind::Meta,
    }
}

pub(crate) fn located(n: u8) -> LocatedRef {
    LocatedRef::new(blob_ref(n), record(n, u64::from(n)), 0, 200)
}

/// The record's map as a vector of entries, to edit one field at a time.
pub(crate) fn record_entries() -> Vec<(i64, Vec<u8>)> {
    vec![
        (-1, bstr(&[7; 16])),
        (-2, uint(1)),
        (-3, uint(18)),
        (-4, uint(1)),
        (-5, uint(0)),
        (-6, array(&[bstr(&[8; 32])])),
        (-7, bstr(&[9; 32])),
        (-8, uint(2)),
        (-9, bstr(&[6; 104])),
        (-10, uint(2)),
    ]
}

/// A pack built for a test, with the shard that holds it and the record that names it.
pub(crate) struct PackFix {
    pub(crate) record: PackRecord,
    pub(crate) shard: Vec<u8>,
}

/// Pack `n` (ID `[n; 16]`, pack key `[n; 32]`), sequence `seq`, of `blobs`, one shard, the pack
/// key wrapped under epoch 2 of the keys the epoch-key tests use.
pub(crate) fn make_pack(n: u8, seq: u64, kind: PackKind, blobs: &[(LocKey, Vec<u8>)]) -> PackFix {
    let pack_key = KdfKey::from_bytes([n; 32]).expect("non-zero");
    let keys = PackKeys::derive(&pack_key, vault(), pack_id(n)).expect("derives");
    let refs: Vec<(LocKey, &[u8])> = blobs
        .iter()
        .map(|(key, blob)| (key.clone(), blob.as_slice()))
        .collect();
    let pack = build_pack(&keys, kind, &refs).expect("builds");
    let shard = build_shard(&keys, &pack).expect("builds");
    let record = PackRecord {
        pack_id: pack_id(n),
        pack_seq: seq,
        size_class: pack.size_class(),
        k: 1,
        m: 0,
        shard_ids: vec![*shard.shard_id()],
        pack_hash: hash::hash(HashLabel::Pack, pack.bytes()),
        wrap_epoch: epoch(2),
        wrap: epoch_keys_tests::keys(5, 2)
            .wrap_pack_key(&pack_id(n), &pack_key)
            .expect("wraps"),
        pack_kind: kind,
    };
    PackFix {
        record,
        shard: shard.bytes().to_vec(),
    }
}

/// A shard source over some packs; it counts the shards it gives.
pub(crate) struct Shards {
    files: HashMap<ShardId, Vec<u8>>,
    pub(crate) reads: Cell<usize>,
}

impl Shards {
    pub(crate) fn new(packs: &[&PackFix]) -> Self {
        Self {
            files: packs
                .iter()
                .map(|pack| (pack.record.shard_ids[0], pack.shard.clone()))
                .collect(),
            reads: Cell::new(0),
        }
    }

    pub(crate) fn source(&self) -> impl Fn(&ShardId) -> Result<Vec<u8>, ReadError> + '_ {
        |id| {
            self.reads.set(self.reads.get() + 1);
            self.files.get(id).cloned().ok_or(ReadError::NotFound)
        }
    }
}

/// Writes a tree of `entries` whose every node is sealed under `key` and put in a pack of its
/// own (a meta pack with ID `[n; 16]` from `first_pack` up, sequence `n`), so the references are
/// located refs. Returns the packs and the root.
pub(crate) fn located_tree<E: crate::tree::TreeEntry>(
    entries: impl IntoIterator<Item = E>,
    key: &crate::blob::MetaKey,
    first_pack: u8,
) -> (Vec<PackFix>, crate::tree::TreeRoot<LocatedRef>) {
    let mut packs: Vec<PackFix> = Vec::new();
    let mut writer = crate::tree::TreeWriter::new(
        |_level: u8, cbor: &[u8]| {
            let sealed = crate::blob::seal_meta_blob(key, cbor)?;
            let n = first_pack + u8::try_from(packs.len()).expect("few packs");
            let loc_key = LocKey::meta(E::KIND.code(), sealed.blob_id()).expect("kind");
            let reference = BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch(2)));
            let length = sealed.sealed().len() as u64;
            let pack = make_pack(
                n,
                u64::from(n),
                PackKind::Meta,
                &[(loc_key, sealed.into_sealed())],
            );
            let located = LocatedRef::new(reference, pack.record.clone(), 0, length);
            packs.push(pack);
            Ok(located)
        },
        key.split_key(),
    );
    for entry in entries {
        writer.push(entry).expect("pushes");
    }
    let root = writer.finish().expect("finishes");
    (packs, root)
}

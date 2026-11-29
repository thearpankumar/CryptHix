//! Helpers the tests of the tables and trees share: a tiny CBOR writer that can also write
//! what the real encoder refuses, and sample values.

use crypthix_crypto::hash::Hash32;
use crypthix_types::id::{BlobId, Epoch, PackId, ShardId};

use crate::pack::PackKind;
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
        pack_hash: hash(n.wrapping_add(100)),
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

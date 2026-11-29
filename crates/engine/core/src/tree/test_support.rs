//! Helpers the tests of the tree share: a small entry type, a keyring, an in-memory store of
//! sealed nodes and builders of hostile nodes.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use crypthix_types::cbor::{Decoder, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::BlobId;

use crate::blob::{MetaContext, MetaKey, MetaKind, SealedMeta, seal_meta_blob};
use crate::error::ReadError;
use crate::table::epoch_keys_tests::{kek, vault};
use crate::table::test_support::{array, bstr, epoch, map, uint};
use crate::table::{BlobRef, EpochKeyring, EpochKeys};
use crate::tree::{TreeEntry, TreeRoot};

/// `{-1 key (4 bytes), -2 value}`, sealed as key-table nodes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Item {
    pub(crate) key: u32,
    pub(crate) value: u8,
}

pub(crate) fn item(key: u32) -> Item {
    Item {
        key,
        value: u8::try_from(key % 251).expect("small"),
    }
}

impl TreeEntry for Item {
    const KIND: MetaKind = MetaKind::KeyTable;

    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.key.to_be_bytes().to_vec())
    }

    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.bytes(&self.key.to_be_bytes());
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.uint(u64::from(self.value));
                Ok(())
            })
        })
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let key = u32::from_be_bytes(map.required(-1)?.bytes_exact()?);
        let value = u8::try_from(map.required(-2)?.uint()?).map_err(|_| FormatError::Schema)?;
        map.finish()?;
        Ok(Self { key, value })
    }
}

/// The keyring of epoch 2 of the vault the other tests use.
pub(crate) fn ring() -> EpochKeyring {
    let mut ring = EpochKeyring::new(vault());
    ring.insert(EpochKeys::derive(&kek(5), vault(), epoch(2)).expect("derives"))
        .expect("inserts");
    ring
}

pub(crate) fn node_key() -> MetaKey {
    MetaKey::derive(
        &kek(5),
        MetaContext::new(vault(), MetaKind::KeyTable, epoch(2)),
    )
    .expect("derives")
}

/// Sealed nodes by blob ID, and how many were fetched.
#[derive(Default)]
pub(crate) struct Store {
    blobs: RefCell<HashMap<BlobId, Vec<u8>>>,
    pub(crate) fetches: Cell<usize>,
}

impl Store {
    pub(crate) fn put(&self, sealed: SealedMeta) -> BlobRef {
        let reference = BlobRef::to_sealed(*sealed.blob_id(), sealed.sealed(), Some(epoch(2)));
        self.blobs
            .borrow_mut()
            .insert(*sealed.blob_id(), sealed.into_sealed());
        reference
    }

    /// Stores `bytes` as they are, under a reference that matches them.
    pub(crate) fn put_raw(&self, n: u8, bytes: Vec<u8>) -> BlobRef {
        let id = BlobId::try_from_bytes([n; 32]).expect("non-zero");
        let reference = BlobRef::to_sealed(id, &bytes, Some(epoch(2)));
        self.blobs.borrow_mut().insert(id, bytes);
        reference
    }

    /// Seals `cbor` as a key-table node and stores it.
    pub(crate) fn seal(&self, cbor: &[u8]) -> BlobRef {
        self.put(seal_meta_blob(&node_key(), cbor).expect("seals"))
    }

    /// The number of blobs stored.
    pub(crate) fn len(&self) -> usize {
        self.blobs.borrow().len()
    }

    /// A copy of the stored bytes of a blob.
    pub(crate) fn take(&self, reference: &BlobRef) -> Vec<u8> {
        self.blobs
            .borrow()
            .get(&reference.blob_id)
            .cloned()
            .expect("stored")
    }

    /// Changes the stored bytes of a blob.
    pub(crate) fn tamper(&self, reference: &BlobRef, change: impl FnOnce(&mut Vec<u8>)) {
        change(
            self.blobs
                .borrow_mut()
                .get_mut(&reference.blob_id)
                .expect("stored"),
        );
    }

    /// A source for a `TreeReader` that counts fetches.
    pub(crate) fn source(&self) -> impl FnMut(&BlobRef) -> Result<Vec<u8>, ReadError> + '_ {
        |reference| {
            self.fetches.set(self.fetches.get() + 1);
            self.blobs
                .borrow()
                .get(&reference.blob_id)
                .cloned()
                .ok_or(ReadError::NotFound)
        }
    }
}

/// The CBOR of a reference.
pub(crate) fn ref_cbor(reference: &BlobRef) -> Vec<u8> {
    let mut encoder = Encoder::new();
    reference.write(&mut encoder).expect("writes");
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

/// The CBOR of a leaf node at level 0 of the given keys.
pub(crate) fn leaf_cbor(keys: &[u32]) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.uint(0);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.array(|e| {
                    for key in keys {
                        item(*key).write(e)?;
                    }
                    Ok(())
                })
            })
        })
        .expect("encodes");
    // The encoder's limits are not applied: a node over the fan-out is a valid CBOR document.
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

/// A child entry: `(first key, reference, leaf count)`.
pub(crate) type ChildSpec = (Vec<u8>, BlobRef, u64);

/// The CBOR of an inner node.
pub(crate) fn inner_cbor(level: u64, children: &[ChildSpec]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = children
        .iter()
        .map(|(key, reference, count)| {
            map(&[
                (-1, bstr(key)),
                (-2, ref_cbor(reference)),
                (-3, uint(*count)),
            ])
        })
        .collect();
    map(&[(-1, uint(level)), (-2, array(&items))])
}

pub(crate) fn key_bytes(key: u32) -> Vec<u8> {
    key.to_be_bytes().to_vec()
}

/// Builds a tree of the given keys, as a writer does.
pub(crate) fn build(store: &Store, keys: impl IntoIterator<Item = u32>) -> TreeRoot<BlobRef> {
    let items: Vec<Item> = keys.into_iter().map(item).collect();
    let (blobs, root) = crate::tree::write_sealed_tree(items, &node_key()).expect("builds");
    for blob in blobs {
        store.put(blob);
    }
    root
}

/// `{-1 key (any length), -2 padding}`: an entry whose encoded size a test chooses, sealed as
/// key-table nodes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Fat {
    pub(crate) key: Vec<u8>,
    pub(crate) pad: usize,
}

impl Fat {
    /// An entry whose key is `n` in four bytes then `0xAA` up to `key_len` bytes (at least 4),
    /// so keys of increasing `n` increase.
    pub(crate) fn new(n: u32, key_len: usize, pad: usize) -> Self {
        let mut key = n.to_be_bytes().to_vec();
        key.resize(key_len.max(4), 0xAA);
        Self { key, pad }
    }

    /// The bytes of its CBOR, worked out by hand: map head, key -1, a byte string, key -2, a
    /// byte string.
    pub(crate) fn encoded_len(&self) -> usize {
        1 + 1 + bstr_len(self.key.len()) + 1 + bstr_len(self.pad)
    }
}

/// The bytes of a CBOR byte string of `n` bytes.
pub(crate) fn bstr_len(n: usize) -> usize {
    n + head_len(n)
}

/// The bytes of a CBOR head with argument `n` (up to 2^32 − 1 here).
pub(crate) fn head_len(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=255 => 2,
        256..=65_535 => 3,
        _ => 5,
    }
}

impl TreeEntry for Fat {
    const KIND: MetaKind = MetaKind::KeyTable;

    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&self.key)
    }

    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.bytes(&self.key);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.bytes(&vec![0u8; self.pad]);
                Ok(())
            })
        })
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let key = map.required(-1)?.bytes()?.to_vec();
        let pad = map.required(-2)?.bytes()?.len();
        map.finish()?;
        Ok(Self { key, pad })
    }
}

/// The widths of the nodes of each level (leaves first) that the rule of section 10.5 gives for
/// `entries`, worked out from the sizes alone and independently of the writer: take the next
/// entry unless the node would pass `fanout` entries or `max_bytes` (the 4 bytes of the map and
/// the level and the array head included). A child is its first key, a reference of
/// `ref_len` bytes and a count.
pub(crate) fn model_widths(
    entries: &[Fat],
    ref_len: usize,
    fanout: usize,
    max_bytes: usize,
) -> Vec<Vec<usize>> {
    let group = |sizes: &[usize]| -> Vec<usize> {
        let mut widths = Vec::new();
        let (mut n, mut bytes) = (0usize, 0usize);
        for size in sizes {
            if n > 0 && (n + 1 > fanout || 4 + head_len(n + 1) + bytes + size > max_bytes) {
                widths.push(n);
                (n, bytes) = (0, 0);
            }
            n += 1;
            bytes += size;
        }
        widths.push(n);
        widths
    };
    let mut sizes: Vec<usize> = entries.iter().map(Fat::encoded_len).collect();
    let mut keys: Vec<usize> = entries.iter().map(|e| e.key.len()).collect();
    let mut counts: Vec<u64> = vec![1; entries.len()];
    let mut levels = Vec::new();
    loop {
        let widths = group(&sizes);
        let done = widths.len() == 1;
        levels.push(widths.clone());
        if done {
            return levels;
        }
        let (mut next_keys, mut next_counts) = (Vec::new(), Vec::new());
        let mut at = 0;
        for width in widths {
            next_keys.push(keys[at]);
            next_counts.push(counts[at..at + width].iter().sum::<u64>());
            at += width;
        }
        keys = next_keys;
        counts = next_counts;
        sizes = keys
            .iter()
            .zip(&counts)
            .map(|(key, count)| {
                let count = usize::try_from(*count).expect("small");
                1 + (1 + bstr_len(*key)) + (1 + ref_len) + (1 + head_len(count))
            })
            .collect();
    }
}

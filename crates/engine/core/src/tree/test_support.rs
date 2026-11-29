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

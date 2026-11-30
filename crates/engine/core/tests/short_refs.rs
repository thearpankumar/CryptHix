//! The short form of a located ref (FS-58, part 7d1) through the public API: a node of the pack
//! table whose child lies in the node's own pack, read through the real reader, and every wrong
//! use of the form with its exact error.

use std::collections::HashMap;

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind, seal_meta_blob};
use crypthix_core::error::ReadError;
use crypthix_core::pack::{LocKey, PackKeys, PackKind, build_pack};
use crypthix_core::shard::build_shard;
use crypthix_core::table::{
    BlobRef, EpochKeyring, EpochKeys, LocatedRef, LocatedSource, PackReader, PackRecord,
};
use crypthix_core::tree::{TreeReader, TreeRoot, TreeWriter};
use crypthix_crypto::hash;
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch, ObjectId, PackId, ShardId, VaultId};

const EPOCH: u32 = 2;

fn vault() -> VaultId {
    VaultId::try_from_bytes([1; 16]).expect("non-zero")
}

fn kek() -> KdfKey {
    KdfKey::from_bytes([5; 32]).expect("non-zero")
}

fn epoch() -> Epoch {
    Epoch::try_new(EPOCH).expect("non-zero")
}

fn epoch_keys() -> EpochKeys {
    EpochKeys::derive(&kek(), vault(), epoch()).expect("derives")
}

fn ring() -> EpochKeyring {
    let mut ring = EpochKeyring::new(vault());
    ring.insert(epoch_keys()).expect("inserts");
    ring
}

fn meta_key(kind: MetaKind) -> MetaKey {
    MetaKey::derive(&kek(), MetaContext::new(vault(), kind, epoch())).expect("derives")
}

fn blob_id(n: u8) -> BlobId {
    BlobId::try_from_bytes([n; 32]).expect("non-zero")
}

fn pack_id(n: u8) -> PackId {
    PackId::try_from_bytes([n; 16]).expect("non-zero")
}

/// The shard files by ID, as a backend would hold them.
#[derive(Default)]
struct Backend {
    files: HashMap<ShardId, Vec<u8>>,
}

impl Backend {
    fn get(&self, id: &ShardId) -> Result<Vec<u8>, ReadError> {
        self.files.get(id).cloned().ok_or(ReadError::NotFound)
    }
}

/// Puts `blobs` into pack `n` of `kind`, stores its shard and returns its record.
fn put_pack(
    backend: &mut Backend,
    n: u8,
    seq: u64,
    kind: PackKind,
    blobs: &[(LocKey, Vec<u8>)],
) -> PackRecord {
    let pack_key = KdfKey::from_bytes([n; 32]).expect("non-zero");
    let keys = PackKeys::derive(&pack_key, vault(), pack_id(n)).expect("derives");
    let refs: Vec<(LocKey, &[u8])> = blobs
        .iter()
        .map(|(k, b)| (k.clone(), b.as_slice()))
        .collect();
    let pack = build_pack(&keys, kind, &refs).expect("builds");
    let shard = build_shard(&keys, &pack).expect("builds");
    backend
        .files
        .insert(*shard.shard_id(), shard.bytes().to_vec());
    PackRecord {
        pack_id: pack_id(n),
        pack_seq: seq,
        size_class: pack.size_class(),
        k: 1,
        m: 0,
        shard_ids: vec![*shard.shard_id()],
        pack_hash: hash::hash(HashLabel::Pack, pack.bytes()),
        wrap_epoch: epoch(),
        wrap: epoch_keys()
            .wrap_pack_key(&pack_id(n), &pack_key)
            .expect("wraps"),
        pack_kind: kind,
    }
}

/// The CBOR of a leaf with one pack record, as the writer makes it.
fn leaf_of(record: &PackRecord) -> Vec<u8> {
    let key = meta_key(MetaKind::PackTable);
    let mut cbor = Vec::new();
    let mut writer = TreeWriter::new(
        |_level: u8, bytes: &[u8]| {
            cbor = bytes.to_vec();
            let sealed = seal_meta_blob(&key, bytes)?;
            Ok(BlobRef::to_sealed(
                *sealed.blob_id(),
                sealed.sealed(),
                Some(epoch()),
            ))
        },
        key.split_key(),
    );
    writer.push(record.clone()).expect("pushes");
    writer.finish().expect("finishes");
    cbor
}

/// An inner node at level 1 with one child, whose reference `reference` writes.
fn parent_of(
    first_key: &[u8],
    count: u64,
    reference: impl FnOnce(&mut Encoder) -> Result<(), FormatError>,
) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder
        .map(|map| {
            map.entry(-1, |e| {
                e.uint(1);
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.array(|e| {
                    e.map(|child| {
                        child.entry(-1, |e| {
                            e.bytes(first_key);
                            Ok(())
                        })?;
                        child.entry(-2, reference)?;
                        child.entry(-3, |e| {
                            e.uint(count);
                            Ok(())
                        })
                    })
                })
            })
        })
        .expect("writes");
    encoder.finish(&Limits::FORMAT_0).expect("one item")
}

fn short(
    reference: &BlobRef,
    offset: u64,
    length: u64,
) -> impl FnOnce(&mut Encoder) -> Result<(), FormatError> + '_ {
    move |e| {
        e.map(|map| {
            map.entry(-1, |e| reference.write(e))?;
            map.entry(-3, |e| {
                e.uint(offset);
                Ok(())
            })?;
            map.entry(-4, |e| {
                e.uint(length);
                Ok(())
            })
        })
    }
}

struct Pieces {
    backend: Backend,
    root: TreeRoot<LocatedRef>,
    entry: PackRecord,
}

/// A pack table of one entry in two nodes: a leaf and its parent, in one pack in the order
/// `leaf_first` says; the parent's child is the short form at `child_at` (the leaf's own place
/// when `None`), named by `child_id` (the leaf's own ID when `None`).
fn build(leaf_first: bool, child_at: Option<(u64, u64)>, child_id: Option<BlobRef>) -> Pieces {
    let key = meta_key(MetaKind::PackTable);
    let mut backend = Backend::default();
    let entry = {
        // Any valid record: the entry that the tree holds.
        let mut scratch = Backend::default();
        put_pack(
            &mut scratch,
            9,
            1,
            PackKind::Data,
            &[(
                LocKey::data(&ObjectId::try_from_bytes([1; 16]).expect("id"), &blob_id(1)),
                vec![7; 100],
            )],
        )
    };
    let leaf = seal_meta_blob(&key, &leaf_of(&entry)).expect("seals");
    let leaf_ref = BlobRef::to_sealed(*leaf.blob_id(), leaf.sealed(), Some(epoch()));
    let leaf_len = leaf.sealed().len() as u64;
    // The parent's CBOR does not depend on where the leaf lies except by two numbers: build it
    // for the place asked.
    let leaf_at = if leaf_first { 0 } else { 100_000 };
    let (offset, length) = child_at.unwrap_or((leaf_at, leaf_len));
    let named = child_id.unwrap_or(leaf_ref);
    let parent_cbor = parent_of(
        &entry.pack_seq.to_be_bytes(),
        1,
        short(&named, offset, length),
    );
    let parent = seal_meta_blob(&key, &parent_cbor).expect("seals");
    let parent_ref = BlobRef::to_sealed(*parent.blob_id(), parent.sealed(), Some(epoch()));
    let parent_len = parent.sealed().len() as u64;
    let kind = MetaKind::PackTable;
    let leaf_key = LocKey::meta(kind.code(), leaf.blob_id()).expect("key");
    let parent_key = LocKey::meta(kind.code(), parent.blob_id()).expect("key");
    let (blobs, parent_offset) = if leaf_first {
        (
            vec![
                (leaf_key, leaf.into_sealed()),
                (parent_key, parent.into_sealed()),
            ],
            leaf_len,
        )
    } else {
        // The parent first, then the leaf: the child lies after its parent.
        (
            vec![
                (parent_key, parent.into_sealed()),
                (leaf_key, leaf.into_sealed()),
            ],
            0,
        )
    };
    let record = put_pack(&mut backend, 1, 1, PackKind::Meta, &blobs);
    let root = TreeRoot::new(
        LocatedRef::new(parent_ref, record, parent_offset, parent_len),
        1,
        1,
    );
    Pieces {
        backend,
        root,
        entry,
    }
}

fn read(pieces: &Pieces) -> Result<Vec<PackRecord>, ReadError> {
    let ring = ring();
    let shards = |id: &ShardId| pieces.backend.get(id);
    let source = LocatedSource::new(PackReader::new(&ring, shards), MetaKind::PackTable, None);
    let mut tree =
        TreeReader::<PackRecord, LocatedRef, _>::new(pieces.root.clone(), &ring, source)?;
    tree.iter().collect()
}

#[test]
fn a_node_whose_child_lies_in_its_own_pack_in_the_short_form_reads() {
    let pieces = build(true, None, None);
    assert_eq!(read(&pieces), Ok(vec![pieces.entry.clone()]));
}

#[test]
fn a_child_after_its_parent_or_at_its_place_is_layout() {
    // The child lies after its parent in the pack: refused before any pack is opened for it.
    let after = build(false, None, None);
    assert_eq!(read(&after), Err(ReadError::Format(FormatError::Layout)));
    // The child is named at the parent's own place.
    let probe = build(true, None, None);
    let own = (probe.root.reference.offset, probe.root.reference.length);
    let at_parent = build(true, Some(own), None);
    // The parent's length changed with its numbers, so name the exact place of the final one.
    let own = (
        at_parent.root.reference.offset,
        at_parent.root.reference.length,
    );
    let _ = own;
    assert_eq!(
        read(&at_parent),
        Err(ReadError::Format(FormatError::Layout))
    );
}

#[test]
fn a_short_child_that_the_pack_does_not_list_there_is_binding() {
    let probe = build(true, None, None);
    // Another blob ID at the right place: the header lists no such blob.
    let wrong = BlobRef::new(
        blob_id(77),
        hash::hash(HashLabel::Blob, b"x"),
        Some(epoch()),
    );
    let named = build(true, None, Some(wrong));
    assert_eq!(read(&named), Err(ReadError::Format(FormatError::Binding)));
    // The right blob at another offset.
    let leaf_len = probe.root.reference.offset;
    let shifted = build(true, Some((1, leaf_len - 1)), None);
    assert_eq!(read(&shifted), Err(ReadError::Format(FormatError::Binding)));
}

#[test]
fn a_damaged_or_swapped_pack_is_a_shard_hash_error() {
    let mut pieces = build(true, None, None);
    let id = pieces.root.reference.record.shard_ids[0];
    let mut file = pieces.backend.get(&id).expect("there");
    file[300] ^= 1;
    pieces.backend.files.insert(id, file);
    assert_eq!(
        read(&pieces),
        Err(ReadError::Format(FormatError::ShardHash))
    );
    // Another pack's shard in its place, under the same name.
    let other = build(true, Some((0, 100)), None);
    let id_other = other.root.reference.record.shard_ids[0];
    let swapped = other.backend.get(&id_other).expect("there");
    let mut pieces = build(true, None, None);
    let own = pieces.root.reference.record.shard_ids[0];
    pieces.backend.files.insert(own, swapped);
    assert_eq!(
        read(&pieces),
        Err(ReadError::Format(FormatError::ShardHash))
    );
}

#[test]
fn the_same_nodes_under_a_parent_in_another_pack_do_not_resolve_there() {
    // A second pack holds only a copy of the parent. The child's bytes are fine and lie in the
    // first pack, but the short form resolves against the parent's pack, whose header lists no
    // such blob (a reference that changes meaning when its node moves is never taken for the
    // old one).
    let good = build(true, None, None);
    let ring = ring();
    let shards = |id: &ShardId| good.backend.get(id);
    let first = PackReader::new(&ring, shards);
    let parent_key = LocKey::meta(
        MetaKind::PackTable.code(),
        &good.root.reference.reference.blob_id,
    )
    .expect("key");
    let sealed = first
        .blob(
            &good.root.reference.record,
            &parent_key,
            Some((good.root.reference.offset, good.root.reference.length)),
        )
        .expect("reads the parent");
    let mut backend = Backend::default();
    // After a filler of the child's size, so the child's place lies before the parent and only
    // the header can say that the blob is not there.
    let filler_len = usize::try_from(good.root.reference.offset).expect("small");
    let filler = (
        LocKey::meta(MetaKind::PackTable.code(), &blob_id(55)).expect("key"),
        vec![5; filler_len],
    );
    let record = put_pack(
        &mut backend,
        2,
        2,
        PackKind::Meta,
        &[filler, (parent_key, sealed)],
    );
    let mut moved = Pieces {
        backend,
        root: TreeRoot::new(
            LocatedRef::new(
                good.root.reference.reference,
                record,
                good.root.reference.offset,
                good.root.reference.length,
            ),
            1,
            1,
        ),
        entry: good.entry.clone(),
    };
    assert_eq!(read(&moved), Err(ReadError::Format(FormatError::Binding)));
    // The same pack with the pack table it came from is fine, so the error is the move.
    moved.root = good.root.clone();
    moved.backend = Backend {
        files: good.backend.files.clone(),
    };
    assert_eq!(read(&moved), Ok(vec![good.entry]));
}

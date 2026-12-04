//! The check of a node and the children that lie in its own pack (FS-88).

use std::collections::BTreeMap;

use crypthix_crypto::hash::Hash32;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, Epoch, PackId, ShardId};

use crate::blob::MetaKind;
use crate::error::WriteError;
use crate::pack::PackKind;
use crate::table::{BlobRef, LocatedRef, LocationEntry, PackRecord};
use crate::tree::node::{Body, Node};
use crate::tree::{NodeLimits, TreeEntry};

/// A reference for the node at `offset` of the pack being filled, standing in for the one it
/// will have once the pack is final: it names the pack and the place, which is all a short
/// child resolves against and all the layout check of its children uses (a child lies before
/// its parent). The rest of the record is never read from it; the class is the largest, so no
/// body bound refuses a child that the real pack, a class this size or smaller, would accept.
pub(crate) fn stub_located(pack_id: PackId, offset: u64) -> Result<LocatedRef, FormatError> {
    stub_located_with(pack_id, offset, 1)
}

/// A stub whose record lists `shards` shard IDs (1 to 255): what the cut rule counts for a child
/// in a pack of that many shards (FS-95 item 2 counts the record as it is). The format 0 writer
/// makes one shard (k = 1, m = 0, [`WRITER_SHARDS`]); a kept child's record says its own.
pub(crate) fn stub_located_with(
    pack_id: PackId,
    offset: u64,
    shards: usize,
) -> Result<LocatedRef, FormatError> {
    let filler = Hash32::try_from_bytes([1; 32])?;
    Ok(LocatedRef::new(
        BlobRef::new(BlobId::try_from_bytes([1; 32])?, filler, None),
        stub_record(pack_id, shards)?,
        offset,
        crate::pack::MIN_BLOB_LEN,
    ))
}

/// How many shards the format 0 writer makes of a pack (k = 1, m = 0, FS-61).
pub(crate) const WRITER_SHARDS: usize = 1;

/// The record of a stub (see [`stub_located`]) with `shards` shards (k = 1 and m the rest).
pub(crate) fn stub_record(pack_id: PackId, shards: usize) -> Result<PackRecord, FormatError> {
    let m = u8::try_from(shards.saturating_sub(1)).map_err(|_| FormatError::Limit)?;
    if m > 254 {
        return Err(FormatError::Limit);
    }
    Ok(PackRecord {
        pack_id,
        pack_seq: 1,
        size_class: crate::pack::MAX_SIZE_CLASS,
        k: 1,
        m,
        shard_ids: vec![ShardId::try_from_bytes([1; 32])?; shards.max(1)],
        pack_hash: Hash32::try_from_bytes([1; 32])?,
        wrap_epoch: Epoch::try_new(1)?,
        wrap: [0; 104],
        pack_kind: PackKind::Meta,
    })
}

/// The blobs of the pack being checked, in order, with the offset each lies at, and where each
/// blob ID is: built once for a pack, so checking its nodes costs a lookup per child.
pub(crate) struct PackView<'p> {
    pack_id: PackId,
    blobs: Vec<(BlobId, &'p [u8], u64)>,
    index_of: BTreeMap<BlobId, usize>,
}

impl<'p> PackView<'p> {
    /// The view of `pack_id` holding the sealed blobs `blobs`, laid end to end from offset 0.
    pub(crate) fn new(pack_id: PackId, blobs: impl Iterator<Item = (BlobId, &'p [u8])>) -> Self {
        let mut at = 0u64;
        let blobs: Vec<(BlobId, &[u8], u64)> = blobs
            .map(|(id, sealed)| {
                let start = at;
                at += sealed.len() as u64;
                (id, sealed, start)
            })
            .collect();
        let index_of = blobs
            .iter()
            .enumerate()
            .map(|(index, (id, ..))| (*id, index))
            .collect();
        Self {
            pack_id,
            blobs,
            index_of,
        }
    }

    /// The offset blob number `index` lies at.
    pub(crate) fn offset(&self, index: usize) -> Option<u64> {
        self.blobs.get(index).map(|(.., at)| *at)
    }
}

/// Checks the node `plain`, blob number `index` of `view`: every child whose reference resolves
/// into this pack must be a blob of it, before the node, at the offset and length the reference
/// names, whose bytes hash to the reference's `blob_hash`. The blobs of the view are the bytes
/// the writer holds; each was compared with the pack as read back, at the offset its header
/// gives, before this node was (a child lies before its parent), so they are the stored bytes.
/// Children in other packs are checked by the read through the new root.
///
/// # Errors
///
/// `ReadBack` for a child that is not as its reference says; the format error of a node that
/// does not decode.
pub(crate) fn check_links(
    kind: MetaKind,
    level: u8,
    plain: &[u8],
    view: &PackView<'_>,
    index: usize,
) -> Result<(), WriteError> {
    match kind {
        MetaKind::Location => check::<LocationEntry>(level, plain, view, index),
        MetaKind::PackTable => check::<PackRecord>(level, plain, view, index),
        _ => Ok(()),
    }
}

fn check<E: TreeEntry>(
    level: u8,
    plain: &[u8],
    view: &PackView<'_>,
    index: usize,
) -> Result<(), WriteError> {
    if level == 0 {
        // A leaf holds entries and no references.
        return Ok(());
    }
    let offset = view.offset(index).ok_or(WriteError::Sequence)?;
    let parent = stub_located(view.pack_id, offset)?;
    let node =
        Node::<E, LocatedRef>::decode_under(plain, level, NodeLimits::FORMAT_0, Some(&parent))?;
    let Body::Inner(children) = node.body else {
        return Ok(());
    };
    for child in children {
        let reference = &child.reference;
        if reference.record.pack_id != view.pack_id {
            continue;
        }
        let at = *view
            .index_of
            .get(&reference.reference.blob_id)
            .ok_or(WriteError::ReadBack)?;
        let (_, sealed, start) = view.blobs[at];
        // `at >= index` cannot be reached for a node that decoded: blobs lie in the order they
        // are listed, so a child at a lower offset than its node has a lower index, and
        // `read_child` refused any child that does not end before the node's offset (`Layout`).
        // It stays as a second guard for the pack as read.
        if at >= index
            || start != reference.offset
            || sealed.len() as u64 != reference.length
            || !reference.reference.matches(sealed)
        {
            return Err(WriteError::ReadBack);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::key::KdfKey;
    use crypthix_types::id::VaultId;

    use super::*;
    use crate::pack::{LocKey, PackKeys, PackKind, build_pack};
    use crate::table::BlobRef;

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_offsets_of_a_view_are_those_the_pack_builder_gives_its_entries() {
        // The placer hands out offsets by the same running sum, and every short reference of a
        // node is written with one: they must be the offsets of the pack's own header.
        let pack_id = PackId::try_from_bytes([4; 16]).expect("non-zero");
        let keys = PackKeys::derive(
            &KdfKey::from_bytes([5; 32]).expect("non-zero"),
            VaultId::try_from_bytes([1; 16]).expect("non-zero"),
            pack_id,
        )
        .expect("derives");
        let sizes = [72usize, 100, 4_096, 73, 1_000];
        let blobs: Vec<(BlobId, Vec<u8>)> = sizes
            .iter()
            .enumerate()
            .map(|(n, len)| {
                (
                    BlobId::try_from_bytes([u8::try_from(n).expect("small") + 1; 32])
                        .expect("non-zero"),
                    vec![7; *len],
                )
            })
            .collect();
        let listed: Vec<(LocKey, &[u8])> = blobs
            .iter()
            .map(|(id, bytes)| (LocKey::meta(5, id).expect("key"), bytes.as_slice()))
            .collect();
        let pack = build_pack(&keys, PackKind::Meta, &listed).expect("builds");
        let view = PackView::new(pack_id, blobs.iter().map(|(id, b)| (*id, b.as_slice())));
        for (index, entry) in pack.entries().iter().enumerate() {
            assert_eq!(view.offset(index), Some(entry.offset()), "blob {index}");
        }
        assert_eq!(view.offset(sizes.len()), None);
    }

    /// A view of a pack with two blobs, 100 and 60 bytes, the second the parent's place.
    fn view_of(pack_id: PackId) -> (PackView<'static>, Vec<u8>) {
        static FIRST: [u8; 100] = [7; 100];
        static SECOND: [u8; 90] = [8; 90];
        let view = PackView::new(
            pack_id,
            [
                (BlobId::try_from_bytes([1; 32]).expect("id"), &FIRST[..]),
                (BlobId::try_from_bytes([2; 32]).expect("id"), &SECOND[..]),
            ]
            .into_iter(),
        );
        (view, FIRST.to_vec())
    }

    /// An inner node whose one child names `blob` at `offset` and `length` in `pack_id`, with the
    /// hash of `sealed`.
    fn node_with_child(
        pack_id: PackId,
        blob: u8,
        sealed: &[u8],
        offset: u64,
        length: u64,
    ) -> Vec<u8> {
        let mut record = crate::table::test_support::record(1, 1);
        record.pack_id = pack_id;
        let reference = LocatedRef::new(
            BlobRef::to_sealed(
                BlobId::try_from_bytes([blob; 32]).expect("id"),
                sealed,
                Some(crate::table::test_support::epoch(2)),
            ),
            record,
            offset,
            length,
        );
        crate::tree::node::encode_inner(
            1,
            &[crate::tree::Child {
                first_key: vec![1],
                reference,
                count: 1,
            }],
        )
        .expect("encodes")
    }

    #[test]
    fn a_child_in_this_pack_must_be_one_of_its_blobs_at_its_place_with_its_hash() {
        // The lie that the read-back test used (an ID that is in the pack) is a different
        // check from a child that names this pack but is not one of its blobs.
        let pack_id = PackId::try_from_bytes([4; 16]).expect("non-zero");
        let (view, first) = view_of(pack_id);
        for kind in [MetaKind::Location, MetaKind::PackTable] {
            let ok = node_with_child(pack_id, 1, &first, 0, 100);
            check_links(kind, 1, &ok, &view, 1).expect("a good child passes");
            for (what, plain) in [
                (
                    "a blob that is not in the pack",
                    node_with_child(pack_id, 9, &first, 0, 100),
                ),
                (
                    "the wrong offset",
                    node_with_child(pack_id, 1, &first, 1, 100),
                ),
                (
                    "the wrong length",
                    node_with_child(pack_id, 1, &first, 0, 99),
                ),
                (
                    "the wrong hash",
                    node_with_child(pack_id, 1, &[0; 100], 0, 100),
                ),
                (
                    "the node itself",
                    node_with_child(pack_id, 2, &first, 100, 90),
                ),
            ] {
                assert!(
                    matches!(
                        check_links(kind, 1, &plain, &view, 1),
                        Err(WriteError::ReadBack | WriteError::Format(_))
                    ),
                    "{kind:?}: {what}"
                );
            }
            // A child in another pack is the final read's to check, not this one's.
            let other = PackId::try_from_bytes([5; 16]).expect("non-zero");
            let elsewhere = node_with_child(other, 9, &first, 0, 100);
            check_links(kind, 1, &elsewhere, &view, 1).expect("left to the read through the root");
        }
    }
}

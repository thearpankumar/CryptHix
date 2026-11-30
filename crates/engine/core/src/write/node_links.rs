//! The check of a node and the children that lie in its own pack (FS-88).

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
    let filler = Hash32::try_from_bytes([1; 32])?;
    Ok(LocatedRef::new(
        BlobRef::new(BlobId::try_from_bytes([1; 32])?, filler, None),
        stub_record(pack_id)?,
        offset,
        crate::pack::MIN_BLOB_LEN,
    ))
}

/// The record of a stub (see [`stub_located`]) with one shard, as the format 0 writer makes.
pub(crate) fn stub_record(pack_id: PackId) -> Result<PackRecord, FormatError> {
    Ok(PackRecord {
        pack_id,
        pack_seq: 1,
        size_class: crate::pack::MAX_SIZE_CLASS,
        k: 1,
        m: 0,
        shard_ids: vec![ShardId::try_from_bytes([1; 32])?],
        pack_hash: Hash32::try_from_bytes([1; 32])?,
        wrap_epoch: Epoch::try_new(1)?,
        wrap: [0; 104],
        pack_kind: PackKind::Meta,
    })
}

/// Checks the node `plain` of the pack `pack_id`, which `siblings` are the blobs of (ID, sealed
/// bytes, offset) and where the node is blob number `index` at `offset`: every child whose
/// reference resolves into this pack must be a blob of it, before the node, at the offset and
/// length the reference names, whose bytes hash to the reference's `blob_hash`. Children in
/// other packs are checked by the read through the new root.
///
/// # Errors
///
/// `ReadBack` for a child that is not as its reference says; the format error of a node that
/// does not decode.
pub(crate) fn check_links(
    kind: MetaKind,
    level: u8,
    plain: &[u8],
    pack_id: PackId,
    offset: u64,
    index: usize,
    siblings: &[(BlobId, &[u8], u64)],
) -> Result<(), WriteError> {
    match kind {
        MetaKind::Location => {
            check::<LocationEntry>(level, plain, pack_id, offset, index, siblings)
        }
        MetaKind::PackTable => check::<PackRecord>(level, plain, pack_id, offset, index, siblings),
        _ => Ok(()),
    }
}

fn check<E: TreeEntry>(
    level: u8,
    plain: &[u8],
    pack_id: PackId,
    offset: u64,
    index: usize,
    siblings: &[(BlobId, &[u8], u64)],
) -> Result<(), WriteError> {
    if level == 0 {
        // A leaf holds entries and no references.
        return Ok(());
    }
    let parent = stub_located(pack_id, offset)?;
    let node =
        Node::<E, LocatedRef>::decode_under(plain, level, NodeLimits::FORMAT_0, Some(&parent))?;
    let Body::Inner(children) = node.body else {
        return Ok(());
    };
    for child in children {
        let reference = &child.reference;
        if reference.record.pack_id != pack_id {
            continue;
        }
        let at = siblings
            .iter()
            .position(|(id, ..)| *id == reference.reference.blob_id)
            .ok_or(WriteError::ReadBack)?;
        let (_, sealed, start) = siblings[at];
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

//! The shape of a tree after an edit, for the vector runners (`vectors` feature only).

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use crypthix_types::id::BlobId;

use super::edit_with;
use crate::blob::{MetaKey, seal_meta_blob};
use crate::error::{ReadError, WriteError};
use crate::table::{BlobRef, EpochKeyring};
use crate::tree::node::Body;
use crate::tree::{
    NodeLimits, RebuildError, ShapeLimits, TreeEntry, TreeReader, TreeRoot, TreeShape, TreeWriter,
};

type Store = RefCell<HashMap<BlobId, Vec<u8>>>;

/// Seals a node under `key` and keeps it in `store`.
fn put(store: &Store, key: &MetaKey, cbor: &[u8]) -> Result<BlobRef, WriteError> {
    let sealed = seal_meta_blob(key, cbor)?;
    let reference = BlobRef::to_sealed(
        *sealed.blob_id(),
        sealed.sealed(),
        Some(key.context().epoch()),
    );
    store
        .borrow_mut()
        .insert(*sealed.blob_id(), sealed.sealed().to_vec());
    Ok(reference)
}

fn get(store: &Store, reference: &BlobRef) -> Result<Vec<u8>, ReadError> {
    store
        .borrow()
        .get(&reference.blob_id)
        .cloned()
        .ok_or(ReadError::NotFound)
}

/// Builds the tree of `base` under `key`, applies `changes` to it by an edit (`Some(entry)` adds
/// or replaces the entry under that key, `None` removes it) and returns the shape of the result:
/// the widths of its nodes by level, its root's level and its count (FS-95 item 9). The bounds
/// and parameters of a node are `shape`'s.
///
/// # Errors
///
/// The error of building, editing or reading the tree.
pub fn edited_shape<E: TreeEntry + Clone>(
    base: impl IntoIterator<Item = E>,
    changes: BTreeMap<Vec<u8>, Option<E>>,
    key: &MetaKey,
    ring: &EpochKeyring,
    shape: ShapeLimits,
) -> Result<TreeShape, WriteError> {
    let limits = NodeLimits {
        fanout: shape.fanout,
        max_bytes: shape.max_bytes,
        min_items: shape.min_items,
        target_shift: shape.target_shift,
    };
    let store = Store::default();
    let mut writer = TreeWriter::<E, BlobRef, _>::with_limits(
        |_level: u8, cbor: &[u8]| put(&store, key, cbor),
        key.split_key(),
        limits,
    );
    for entry in base {
        writer.push(entry)?;
    }
    let root = writer.finish()?;
    let mut old = TreeReader::<E, BlobRef, _>::with_limits(
        root,
        ring,
        |reference: &BlobRef| get(&store, reference),
        limits,
    )?;
    let edited = edit_with(
        &mut old,
        changes,
        |_level: u8, cbor: &[u8]| put(&store, key, cbor),
        key.split_key(),
        limits,
        key.context().epoch(),
    )
    .map_err(|error| match error {
        RebuildError::Read(error) => WriteError::from(error),
        RebuildError::Write(error) => error,
        RebuildError::OtherEpoch => crypthix_types::format_error::FormatError::Binding.into(),
    })?;
    read_shape::<E>(&store, ring, &edited, limits)
}

/// The shape of the tree `root` names, read node by node through the reader's own checks.
fn read_shape<E: TreeEntry>(
    store: &Store,
    ring: &EpochKeyring,
    root: &TreeRoot<BlobRef>,
    limits: NodeLimits,
) -> Result<TreeShape, WriteError> {
    let (top, count) = (root.level, root.count);
    let mut tree = TreeReader::<E, BlobRef, _>::with_limits(
        root.clone(),
        ring,
        |reference: &BlobRef| get(store, reference),
        limits,
    )?;
    let mut widths: Vec<Vec<usize>> = vec![Vec::new(); usize::from(top) + 1];
    let mut level = vec![(root.reference, None::<Vec<u8>>, root.count)];
    for at in (0..=top).rev() {
        let mut next = Vec::new();
        for (reference, first, count) in level {
            let node = tree.load(&reference, at, first.as_deref(), None, count)?;
            match node.body {
                Body::Leaf(entries) => widths[usize::from(at)].push(entries.len()),
                Body::Inner(children) => {
                    widths[usize::from(at)].push(children.len());
                    next.extend(
                        children
                            .into_iter()
                            .map(|child| (child.reference, Some(child.first_key), child.count)),
                    );
                }
            }
        }
        level = next;
    }
    Ok(TreeShape {
        widths,
        level: top,
        count,
    })
}

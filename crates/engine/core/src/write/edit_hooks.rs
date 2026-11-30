//! The places where a unit test may make a tree edit go wrong (the seam of `tree::fault`). Each
//! function is the identity in a production build, so the commit's own lines stay straight.

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::blob::MetaKind;
use crate::table::PackRecord;
use crate::write::pack_store::Outputs;

/// The changes the edit of a tree is given, as an armed fault leaves them (the commit's own list,
/// which the final check compares against, is never touched).
#[cfg(test)]
pub(super) fn faulted<E: crate::tree::fault::Tamper>(
    changes: Cow<'_, BTreeMap<Vec<u8>, Option<E>>>,
    key_of: impl Fn(&E) -> Vec<u8>,
) -> Cow<'_, BTreeMap<Vec<u8>, Option<E>>> {
    let mut changes = changes.into_owned();
    crate::tree::fault::tamper(&mut changes, key_of);
    Cow::Owned(changes)
}

/// The changes the edit of a tree is given.
#[cfg(not(test))]
pub(super) fn faulted<E: Clone>(
    changes: Cow<'_, BTreeMap<Vec<u8>, Option<E>>>,
    _key_of: impl Fn(&E) -> Vec<u8>,
) -> Cow<'_, BTreeMap<Vec<u8>, Option<E>>> {
    changes
}

/// The root an edit returned, or the base root if that fault is armed, and a node recorded as
/// stored that no link reaches if that one is.
#[cfg(test)]
pub(super) fn after_edit<R: Clone>(kind: MetaKind, base_root: &R, root: R, out: &mut Outputs) -> R {
    use crate::tree::fault::{self, Fault};
    let root = if fault::fires(kind, Fault::OldRoot) {
        base_root.clone()
    } else {
        root
    };
    if fault::fires(kind, Fault::PhantomNode) {
        let id = crypthix_types::id::BlobId::try_from_bytes([0xdd; 32]).expect("non-zero");
        out.nodes.insert((kind.code(), id));
    }
    root
}

/// The root an edit returned.
#[cfg(not(test))]
pub(super) const fn after_edit<R>(
    _kind: MetaKind,
    _base_root: &R,
    root: R,
    _out: &mut Outputs,
) -> R {
    root
}

/// The new pack records as an armed fault leaves them.
#[cfg(test)]
pub(super) fn faulted_records(records: Vec<PackRecord>) -> Vec<PackRecord> {
    use crate::tree::fault::{self, Fault};
    let mut by_seq: BTreeMap<Vec<u8>, Option<PackRecord>> = records
        .into_iter()
        .map(|record| (record.pack_seq.to_be_bytes().to_vec(), Some(record)))
        .collect();
    fault::tamper(&mut by_seq, |record: &PackRecord| {
        record.pack_seq.to_be_bytes().to_vec()
    });
    let mut records = by_seq.into_values().flatten().collect::<Vec<PackRecord>>();
    if fault::fires(MetaKind::PackTable, Fault::StaleSeq)
        && let Some(first) = records.first_mut()
    {
        first.pack_seq = 1;
    }
    records
}

/// The new pack records.
#[cfg(not(test))]
pub(super) const fn faulted_records(records: Vec<PackRecord>) -> Vec<PackRecord> {
    records
}

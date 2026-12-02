//! The places where a unit test may make a tree edit go wrong (the seam of `tree::fault`). Each
//! function is the identity in a production build, so the commit's own lines stay straight.

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::blob::MetaKind;
use crate::error::ReadError;
use crate::table::PackRecord;
#[cfg(test)]
use crate::tree::change_feed::MapFeed;
use crate::tree::change_feed::{ChangeFeed, Stream};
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

/// A feed handed on as it is.
struct Pass<'a, E>(&'a dyn ChangeFeed<E>);

impl<E> ChangeFeed<E> for Pass<'_, E> {
    fn stream(&self) -> Stream<'_, E> {
        self.0.stream()
    }

    fn change_at(&self, key: &[u8]) -> Result<Option<Option<E>>, ReadError> {
        self.0.change_at(key)
    }

    fn put_below(&self, prefix: &[u8]) -> Result<bool, ReadError> {
        self.0.put_below(prefix)
    }

    fn exact(&self) -> bool {
        self.0.exact()
    }
}

/// The changes the edit of a tree is given, as a feed. A test that armed a fault gets the
/// changes read into a map and tampered with (the lists are small there), and then the edit
/// filters what changes nothing as it does for any map; otherwise the feed is passed on as it
/// is, and the commit's own feed, which the final check is given, is never touched.
#[cfg(test)]
pub(super) fn faulted_feed<'a, E: crate::tree::fault::Tamper + 'a>(
    feed: &'a dyn ChangeFeed<E>,
    key_of: impl Fn(&E) -> Vec<u8>,
) -> Box<dyn ChangeFeed<E> + 'a> {
    use crate::tree::fault::{self, Fault};
    let armed = [Fault::Lose, Fault::Replace, Fault::Add]
        .iter()
        .any(|armed| fault::is_armed(E::KIND, *armed));
    if !armed {
        return Box::new(Pass(feed));
    }
    let mut changes: BTreeMap<Vec<u8>, Option<E>> = feed
        .stream()
        .collect::<Result<_, _>>()
        .expect("the changes read");
    fault::tamper(&mut changes, key_of);
    Box::new(OwnedFeed(changes))
}

/// The changes the edit of a tree is given.
#[cfg(not(test))]
pub(super) fn faulted_feed<'a, E: Clone + 'a>(
    feed: &'a dyn ChangeFeed<E>,
    _key_of: impl Fn(&E) -> Vec<u8>,
) -> Box<dyn ChangeFeed<E> + 'a> {
    Box::new(Pass(feed))
}

/// A feed that owns its changes.
#[cfg(test)]
struct OwnedFeed<E>(BTreeMap<Vec<u8>, Option<E>>);

#[cfg(test)]
impl<E: Clone> ChangeFeed<E> for OwnedFeed<E> {
    fn stream(&self) -> Stream<'_, E> {
        Box::new(
            self.0
                .iter()
                .map(|(key, change)| Ok((key.clone(), change.clone()))),
        )
    }

    fn change_at(&self, key: &[u8]) -> Result<Option<Option<E>>, ReadError> {
        MapFeed(&self.0).change_at(key)
    }

    fn put_below(&self, prefix: &[u8]) -> Result<bool, ReadError> {
        MapFeed(&self.0).put_below(prefix)
    }

    fn exact(&self) -> bool {
        false
    }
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

thread_local! {
    /// Entries a test puts into the overlay before the commit's own changes: a base that a
    /// hostile device signed, which the public API cannot make (two paths of one object, say).
    #[cfg(all(test, feature = "vectors"))]
    static PRIMED: std::cell::RefCell<Vec<crate::index::IndexEntry>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Entries to put before the changes of the next commit on this thread (tests only).
#[cfg(all(test, feature = "vectors"))]
pub(super) fn prime_with(entries: Vec<crate::index::IndexEntry>) {
    PRIMED.with(|primed| *primed.borrow_mut() = entries);
}

/// Puts what a test primed into `overlay`, once.
#[cfg(all(test, feature = "vectors"))]
pub(super) fn prime(overlay: &mut crate::write::overlay::Overlay) {
    for entry in PRIMED.with(|primed| std::mem::take(&mut *primed.borrow_mut())) {
        overlay.put(entry);
    }
}

#[cfg(not(all(test, feature = "vectors")))]
pub(super) fn prime(_overlay: &mut crate::write::overlay::Overlay) {}

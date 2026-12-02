//! Faults that unit tests put into the commit's tree edits, to show that the final check stops
//! each one on its own: an edit that loses a change, replaces an entry, adds one or returns the
//! old root, a node that is stored and never linked, and an edit that gives up after it stored
//! nodes. Compiled in tests only; production code has no such seam.

use std::cell::RefCell;
use std::collections::BTreeMap;

use crate::blob::MetaKind;
use crate::index::{IndexEntry, IndexPath};
use crate::pack::LocKey;
use crate::table::{KeyEntry, LocationEntry, PackRecord};
use crypthix_types::id::{BlobId, DekId, ObjectId, PackId};

/// What goes wrong in one tree's edit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Fault {
    /// The first change of the tree never reaches the edit.
    Lose,
    /// The first added or replaced entry reaches the edit as another entry.
    Replace,
    /// The edit gets one entry more than the commit asked for.
    Add,
    /// The edit's result is the base root.
    OldRoot,
    /// A node is recorded as stored for the tree and no link reaches it.
    PhantomNode,
    /// The edit meets a node it may not keep after it stored one.
    RefuseKeep,
    /// The first new pack record carries a sequence number the table already has.
    StaleSeq,
    /// The first entry of the first new leaf an edit writes is written as another entry under
    /// its key: when no change names it, it is an entry carried over from the old leaf (a value changed in place: no count moves).
    AlterKept,
    /// As `AlterKept`, but the first entry's value is another entry's: the value of the second
    /// entry of the leaf under the first's key.
    SwapKept,
    /// The last entry of the first new leaf an edit writes is another entry under a key just
    /// after its own, in its place, so the count, the first key and the range of the leaf hold.
    InventKept,
}

thread_local! {
    static ARMED: RefCell<Vec<(MetaKind, Fault)>> = const { RefCell::new(Vec::new()) };
    static HANDED: std::cell::Cell<[usize; 4]> = const { std::cell::Cell::new([0; 4]) };
    static EXTRA_CANDIDATES: RefCell<Vec<crypthix_types::id::ShardId>> = const { RefCell::new(Vec::new()) };
    static AFTER_CLEAR: std::cell::Cell<(usize, usize)> =
        const { std::cell::Cell::new((usize::MAX, usize::MAX)) };
    static FINAL_CACHES: std::cell::Cell<[usize; 2]> = const { std::cell::Cell::new([0; 2]) };
    static PACK_CACHES: std::cell::Cell<[usize; 3]> = const { std::cell::Cell::new([0; 3]) };
    static PLACED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Shards that the next commits on this thread see as listed in the root's candidates, besides
/// the list the root names: a seam that puts a hostile or wrong list in front of the gate of
/// FS-91 (no honest sequence of commits makes a list name the pack of the nodes that locate it).
pub(crate) fn extra_candidates() -> Vec<crypthix_types::id::ShardId> {
    EXTRA_CANDIDATES.with(|extra| extra.borrow().clone())
}

/// Runs `body` with `shards` added to every candidate list a commit reads on this thread.
#[cfg(feature = "vectors")]
pub(crate) fn with_extra_candidates<T>(
    shards: Vec<crypthix_types::id::ShardId>,
    body: impl FnOnce() -> T,
) -> T {
    let before = EXTRA_CANDIDATES.with(|extra| extra.replace(shards));
    let result = body();
    EXTRA_CANDIDATES.with(|extra| extra.replace(before));
    result
}

/// What the commit last gave its final check, as the lengths of its lists: the index changes,
/// the key-table changes, the new location entries and the new pack records.
pub(crate) fn last_handover() -> [usize; 4] {
    HANDED.with(std::cell::Cell::get)
}

/// The commit gave its final check lists of these lengths.
pub(crate) fn note_handover(lens: [usize; 4]) {
    HANDED.with(|handed| handed.set(lens));
}

/// How many nodes the final check's own cache and the commit's cache held when the final check
/// was done (the lookups of the commit and the check use different caches, FS-88).
pub(crate) fn last_final_check_caches() -> [usize; 2] {
    FINAL_CACHES.with(std::cell::Cell::get)
}

/// The final check ended with these many nodes in its own cache and in the commit's.
pub(crate) fn note_final_check_caches(lens: [usize; 2]) {
    FINAL_CACHES.with(|caches| caches.set(lens));
}

/// The nodes and pack bytes the commit's own caches held right after the final check began and
/// let go of them (`usize::MAX` twice if no commit ran on this thread).
pub(crate) fn last_commit_caches_after_clear() -> (usize, usize) {
    AFTER_CLEAR.with(std::cell::Cell::get)
}

/// The commit's own caches held these many nodes and pack bytes after they were let go of.
pub(crate) fn note_commit_caches_after_clear(held: (usize, usize)) {
    AFTER_CLEAR.with(|cell| cell.set(held));
}

/// The bytes the commit's three caches of packs held when they were last read (its lookups, the
/// final check's reads of the base and the check of the new roots).
pub(crate) fn last_pack_caches() -> [usize; 3] {
    PACK_CACHES.with(std::cell::Cell::get)
}

/// The cache `which` (0 to 2) of the commit holds `bytes` of packs.
pub(crate) fn note_pack_cache(which: usize, bytes: usize) {
    PACK_CACHES.with(|caches| {
        let mut held = caches.get();
        held[which] = bytes;
        caches.set(held);
    });
}

/// Arms `fault` for the next edit of the tree of `kind` on this thread.
pub(crate) fn arm(kind: MetaKind, fault: Fault) {
    ARMED.with(|armed| armed.borrow_mut().push((kind, fault)));
    PLACED.with(|placed| placed.set(0));
}

/// Disarms everything.
pub(crate) fn disarm() {
    ARMED.with(|armed| armed.borrow_mut().clear());
}

/// Whether `fault` is armed for `kind`; it fires once.
pub(crate) fn fires(kind: MetaKind, fault: Fault) -> bool {
    ARMED.with(|armed| {
        let mut armed = armed.borrow_mut();
        armed
            .iter()
            .position(|item| *item == (kind, fault))
            .map(|at| armed.remove(at))
            .is_some()
    })
}

/// Whether `fault` is still armed for `kind` (it did not fire).
pub(crate) fn is_armed(kind: MetaKind, fault: Fault) -> bool {
    ARMED.with(|armed| armed.borrow().contains(&(kind, fault)))
}

/// An edit starts: it has stored no node yet.
pub(crate) fn start_edit() {
    PLACED.with(|placed| placed.set(0));
}

/// A node was handed to the placer.
pub(crate) fn note_placed() {
    PLACED.with(|placed| placed.set(placed.get() + 1));
}

/// Whether an edit of `kind` that has stored a node must now meet one it may not keep.
pub(crate) fn refuse_keep(kind: MetaKind) -> bool {
    PLACED.with(std::cell::Cell::get) > 0 && fires(kind, Fault::RefuseKeep)
}

/// An entry the faults can change.
pub(crate) trait Tamper: Clone {
    /// The kind of tree.
    const KIND: MetaKind;
    /// The same key, another entry.
    fn replaced(&self) -> Self;
    /// An entry nobody asked for, with its own key.
    fn extra(&self) -> Self;
    /// This entry's key with `other`'s value.
    fn swapped(&self, other: &Self) -> Self;
    /// This entry's value under a key next to its own (above or below it, between its
    /// neighbours with all but a vanishing chance), or above every key of the leaf for a
    /// counter.
    fn invented(&self) -> Self;
}

impl Tamper for IndexEntry {
    const KIND: MetaKind = MetaKind::Index;
    fn replaced(&self) -> Self {
        let path = IndexPath::try_new(self.path().as_bytes()).expect("a path");
        if matches!(self.kind(), crate::index::EntryKind::Directory) {
            IndexEntry::symlink(
                path,
                crate::index::SymlinkTarget::try_new(b"elsewhere").expect("a target"),
            )
        } else {
            IndexEntry::directory(path)
        }
    }
    fn extra(&self) -> Self {
        IndexEntry::directory(IndexPath::try_new(b"zzz-extra").expect("a path"))
    }
    fn swapped(&self, other: &Self) -> Self {
        // Two directories have the same content: then the swap is a replacement.
        let swapped = self.with_content_of(other);
        if swapped == *self {
            self.replaced()
        } else {
            swapped
        }
    }
    fn invented(&self) -> Self {
        let mut path = self.path().as_bytes().to_vec();
        path.push(0x01);
        self.at_path(IndexPath::try_new(&path).expect("a path"))
    }
}

impl Tamper for KeyEntry {
    const KIND: MetaKind = MetaKind::KeyTable;
    fn replaced(&self) -> Self {
        let mut entry = *self;
        entry.dek_salt = [0x5a; 32];
        entry
    }
    fn extra(&self) -> Self {
        let mut entry = *self;
        entry.object_id = ObjectId::try_from_bytes([0xee; 16]).expect("non-zero");
        entry.dek_id = DekId::try_from_bytes([0xee; 16]).expect("non-zero");
        entry
    }
    fn swapped(&self, other: &Self) -> Self {
        let mut entry = *self;
        entry.dek_salt = other.dek_salt;
        entry.wrap = other.wrap;
        entry.wrap_epoch = other.wrap_epoch;
        entry
    }
    fn invented(&self) -> Self {
        let mut id = *self.dek_id.as_bytes();
        id[15] ^= 1;
        let mut entry = *self;
        entry.dek_id = DekId::try_from_bytes(id).expect("non-zero");
        entry
    }
}

impl Tamper for LocationEntry {
    const KIND: MetaKind = MetaKind::Location;
    fn replaced(&self) -> Self {
        Self {
            loc_key: self.loc_key.clone(),
            pack_id: PackId::try_from_bytes([0x77; 16]).expect("non-zero"),
        }
    }
    fn extra(&self) -> Self {
        let id = BlobId::try_from_bytes([0xee; 32]).expect("non-zero");
        Self {
            loc_key: LocKey::meta(0x03, &id).expect("a key"),
            pack_id: self.pack_id,
        }
    }
    fn swapped(&self, other: &Self) -> Self {
        // Blobs of one pack share its ID: then the swap is a replacement.
        if other.pack_id == self.pack_id {
            self.replaced()
        } else {
            Self {
                loc_key: self.loc_key.clone(),
                pack_id: other.pack_id,
            }
        }
    }
    fn invented(&self) -> Self {
        let mut bytes = self.loc_key.as_bytes().to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        Self {
            loc_key: LocKey::from_bytes(&bytes).expect("a key"),
            pack_id: self.pack_id,
        }
    }
}

impl Tamper for PackRecord {
    const KIND: MetaKind = MetaKind::PackTable;
    fn replaced(&self) -> Self {
        let mut record = self.clone();
        record.pack_hash = crate::table::test_support::hash(0xee);
        record
    }
    fn extra(&self) -> Self {
        let mut record = self.clone();
        record.pack_id = PackId::try_from_bytes([0xee; 16]).expect("non-zero");
        record.pack_seq += 1_000_000;
        record
    }
    fn swapped(&self, other: &Self) -> Self {
        let mut record = other.clone();
        record.pack_id = self.pack_id;
        record.pack_seq = self.pack_seq;
        record
    }
    fn invented(&self) -> Self {
        let mut record = self.clone();
        record.pack_id = PackId::try_from_bytes([0xdd; 16]).expect("non-zero");
        record.pack_seq += 1;
        record
    }
}

/// The changes of the tree of `E` as an armed fault leaves them.
pub(crate) fn tamper<E: Tamper>(
    changes: &mut BTreeMap<Vec<u8>, Option<E>>,
    key_of: impl Fn(&E) -> Vec<u8>,
) {
    if fires(E::KIND, Fault::Lose) {
        let first = changes.keys().next().cloned();
        if let Some(first) = first {
            changes.remove(&first);
        }
    }
    if fires(E::KIND, Fault::Replace) {
        let some = changes
            .iter()
            .find_map(|(key, change)| change.as_ref().map(|entry| (key.clone(), entry.clone())));
        if let Some((key, entry)) = some {
            changes.insert(key, Some(entry.replaced()));
        }
    }
    if fires(E::KIND, Fault::Add) {
        let some = changes.values().find_map(Clone::clone);
        if let Some(entry) = some {
            let extra = entry.extra();
            changes.insert(key_of(&extra), Some(extra));
        }
    }
}

/// The entries of a new leaf an edit writes, as an armed fault leaves them: the first is
/// replaced by another entry under its key.
pub(crate) fn alter_kept<E: Tamper>(entries: &mut [E]) {
    if let Some(first) = entries.first().cloned()
        && fires(E::KIND, Fault::AlterKept)
    {
        entries[0] = first.replaced();
    }
    if entries.len() >= 2
        && let Some(other) = entries.get(1).cloned()
        && fires(E::KIND, Fault::SwapKept)
    {
        entries[0] = entries[0].swapped(&other);
    }
    if let Some(last) = entries.last().cloned()
        && fires(E::KIND, Fault::InventKept)
    {
        let at = entries.len() - 1;
        entries[at] = last.invented();
    }
}

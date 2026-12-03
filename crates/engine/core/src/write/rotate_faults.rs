//! Test seams that make a rotation lose, change or keep an entry, so a test can show that the
//! final check of the rotation stops it by itself (FS-88 for E7).

use std::cell::Cell;

use crypthix_types::id::Epoch;

use crate::table::{KeyEntry, PackRecord};

/// One fault, applied to every entry (or the first) the rotation writes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tamper {
    /// A DEK wrap that holds a different key.
    WrongDek,
    /// A DEK wrap left under the old epoch (the entry as it was read).
    OldDekWrap,
    /// A pack record whose pack key is another key.
    WrongPackKey,
    /// A pack record left under the old epoch.
    OldPackWrap,
    /// The first entry of the tree whose entry type name contains the text is not written.
    Lose(&'static str),
    /// The first pack record is dropped.
    LosePackRecord,
    /// The first location entry of the nodes written is dropped.
    LoseLocation,
    /// The path index root of the base root is returned as the new one.
    OldIndexRoot,
    /// A node that no tree names is recorded as stored.
    PhantomNode,
    /// A synthetic vault whose index entries carry an unknown key (a reader keeps one it does
    /// not know, FS-20), so a rotation has some to drop.
    UnknownKeys,
    /// The path index is re-sealed with the unknown keys of its entries kept.
    KeepUnknownKeys,
    /// The packs the rotation writes get their pack keys wrapped under the old epoch.
    NewRecordOldEpoch,
    /// The first pack the rotation writes is listed under the `pack_id` of the first old pack.
    RepeatedPackId,
}

/// The fault now active.
pub(crate) fn active() -> Option<Tamper> {
    TAMPER.with(Cell::get)
}

/// Whether the entry type `name` loses its first entry now (the fault fires once).
pub(crate) fn lose(name: &str) -> bool {
    match active() {
        Some(Tamper::Lose(part)) if name.contains(part) => {
            TAMPER.with(|cell| cell.set(None));
            true
        }
        _ => false,
    }
}

thread_local! {
    static TAMPER: Cell<Option<Tamper>> = const { Cell::new(None) };
}

/// Runs `body` with `fault` active on this thread.
pub(crate) fn with<T>(fault: Tamper, body: impl FnOnce() -> T) -> T {
    TAMPER.with(|cell| cell.set(Some(fault)));
    let out = body();
    TAMPER.with(|cell| cell.set(None));
    out
}

/// The epoch whose KEK wraps the keys of the packs the rotation writes: the base's, under the
/// fault `NewRecordOldEpoch` (the wraps are real and open, and so is every other check).
pub(crate) fn pack_wrap_epoch(new: Epoch, old: Epoch) -> Epoch {
    if active() == Some(Tamper::NewRecordOldEpoch) {
        old
    } else {
        new
    }
}

/// The records the rotation adds, with the first one named as the first old pack under the fault
/// `RepeatedPackId`.
pub(crate) fn repeat_pack_id(
    mut new: Vec<PackRecord>,
    reader: &crate::read::VaultReader<'_>,
) -> Vec<PackRecord> {
    if active() == Some(Tamper::RepeatedPackId)
        && let Some(first) = new.first_mut()
        && let Some(Ok(old)) = reader.pack_table().iter(reader.packs()).next()
    {
        first.pack_id = old.pack_id;
    }
    new
}

pub(crate) fn key_entry(new: KeyEntry, old: KeyEntry) -> KeyEntry {
    match active() {
        Some(Tamper::OldDekWrap) => old,
        _ => new,
    }
}

pub(crate) fn record(new: PackRecord, old: &PackRecord) -> PackRecord {
    match active() {
        Some(Tamper::OldPackWrap) => old.clone(),
        _ => new,
    }
}

//! Test seams that make a rotation lose, change or keep an entry, so a test can show that the
//! final check of the rotation stops it by itself (FS-88 for E7).

use std::cell::Cell;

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

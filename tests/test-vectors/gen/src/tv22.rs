//! TV-22: the groups of TV-10 that read a tree or a pack through real packs and sealed nodes
//! (FS-58, FS-95 item 4): `TreeRead`, `PackResolve`, `InlineRecord` and `LocatedTree`. They were
//! TV-10's until part 7d4, when they moved here so TV-10 stays under the 1 MiB limit of the
//! hygiene check; the builders are TV-10's (`tv10::reads_set`), so every case is the same.

use crate::vector_set::VectorSet;

pub(crate) fn set() -> VectorSet {
    crate::tv10::reads_set()
}

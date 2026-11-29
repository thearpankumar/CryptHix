//! What a pack holds (FS-59).

/// Data blobs and meta blobs go into separate packs (FS-59).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum PackKind {
    /// Data blobs, with `loc_key`s of 49 bytes.
    Data,
    /// Meta blobs, with `loc_key`s of 33 bytes.
    Meta,
}

impl PackKind {
    /// The `pack_kind` of the header and the pack record: 1 data, 2 meta.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            PackKind::Data => 1,
            PackKind::Meta => 2,
        }
    }

    /// The kind with this code, or `None`.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(PackKind::Data),
            2 => Some(PackKind::Meta),
            _ => None,
        }
    }

    /// The length of a `loc_key` in a pack of this kind.
    pub(crate) const fn loc_key_len(self) -> usize {
        match self {
            PackKind::Data => 49,
            PackKind::Meta => 33,
        }
    }
}

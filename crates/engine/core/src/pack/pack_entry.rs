//! One blob in a pack header (FS-60).

use crate::pack::LocKey;

/// `[loc_key, offset, length]`: where a sealed blob lies in its pack.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct PackEntry {
    loc_key: LocKey,
    offset: u64,
    length: u64,
}

impl PackEntry {
    /// An entry; the bounds are checked against a pack when it is built or opened.
    #[must_use]
    pub const fn new(loc_key: LocKey, offset: u64, length: u64) -> Self {
        Self {
            loc_key,
            offset,
            length,
        }
    }

    /// The blob's location key.
    #[must_use]
    pub const fn loc_key(&self) -> &LocKey {
        &self.loc_key
    }

    /// Where the sealed blob starts in the pack.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// The length of the sealed blob.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }
}

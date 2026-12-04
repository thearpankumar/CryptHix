//! The attributes the mount shows.

use crate::backend::NodeKind;

/// The mode of a directory, which the vault does not store.
pub const DIR_MODE: u16 = 0o755;
/// The mode of a link.
pub const LINK_MODE: u16 = 0o777;
/// The mode of a file that has none stored.
pub const FILE_MODE: u16 = 0o644;

/// What `stat` gives. Every entry belongs to the vault's owner.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Attr {
    /// The inode number.
    pub ino: u64,
    /// What it is.
    pub kind: NodeKind,
    /// The length.
    pub size: u64,
    /// The permission bits.
    pub mode: u16,
    /// The modification time in nanoseconds since the Unix epoch.
    pub mtime_ns: u64,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
}

/// Changes a caller asks for with `setattr`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct SetAttr {
    /// A new mode.
    pub mode: Option<u16>,
    /// A new length.
    pub size: Option<u64>,
    /// A new modification time: `Some(None)` is "now".
    pub mtime_ns: Option<Option<u64>>,
}

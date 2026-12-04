//! What the mount needs from the vault (the engine side).

use std::io::Read;

use crypthix_crypto::secure_mem::SecretBuf;

use crate::errno::Errno;

/// What an entry is.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeKind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link.
    Symlink,
}

/// What the vault says about one entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stat {
    /// What it is.
    pub kind: NodeKind,
    /// The length of a file; the length of the target of a link; 0 for a directory.
    pub size: u64,
    /// Whether the file is of the secret class.
    pub secret: bool,
    /// The mode (`fs_attrs`), if one was stored.
    pub mode: Option<u16>,
    /// The modification time in nanoseconds (`fs_attrs`), if one was stored.
    pub mtime_ns: Option<u64>,
}

/// One entry of a directory listing: what it is, without opening a manifest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Child {
    /// The name.
    pub name: Vec<u8>,
    /// What it is.
    pub kind: NodeKind,
}

/// One change of a commit. Several of them land together, in this order, in one root.
#[non_exhaustive]
pub enum Change<'a> {
    /// A file with this content.
    Put {
        /// Its path.
        path: Vec<u8>,
        /// Whether it is of the secret class.
        secret: bool,
        /// The mode to store.
        mode: u16,
        /// The modification time to store, in nanoseconds.
        mtime_ns: u64,
        /// The content.
        content: Box<dyn Read + 'a>,
    },
    /// The same content with another mode and time: a version of the file whose content the
    /// vault reads from the current one, so a `chmod` of a large file loads none of it here.
    Retag {
        /// Its path.
        path: Vec<u8>,
        /// The mode to store.
        mode: u16,
        /// The modification time to store, in nanoseconds.
        mtime_ns: u64,
    },
    /// A directory.
    Mkdir(Vec<u8>),
    /// A symbolic link.
    Symlink {
        /// Its path.
        path: Vec<u8>,
        /// Where it points.
        target: Vec<u8>,
    },
    /// Removes a file, a link or an empty directory.
    Remove(Vec<u8>),
    /// Moves an entry, and what is below it, to a path that has no entry.
    Rename {
        /// The old path.
        from: Vec<u8>,
        /// The new path.
        to: Vec<u8>,
    },
}

/// The vault, as the mount uses it. Every answer has passed the engine's checks.
pub trait FsBackend: Send + Sync {
    /// A number that changes whenever the vault's contents may have changed, by this mount or
    /// by anything else that commits to the vault (the daemon's own `put`). The handlers keep
    /// what they know of an entry until it changes. `None`: unknown, so ask every time.
    fn generation(&self) -> Option<u64> {
        None
    }

    /// The entry at `path`, or `None`.
    ///
    /// # Errors
    ///
    /// [`Errno::EIO`] when the vault cannot answer or a check failed.
    fn stat(&self, path: &[u8]) -> Result<Option<Stat>, Errno>;

    /// Up to `max` children of the directory `dir`, in name order, after the name `after`.
    ///
    /// # Errors
    ///
    /// [`Errno::EIO`] when the vault cannot answer or a check failed.
    fn children(&self, dir: &[u8], after: Option<&[u8]>, max: usize) -> Result<Vec<Child>, Errno>;

    /// Up to `len` bytes of the file at `offset`, fewer only at its end.
    ///
    /// # Errors
    ///
    /// [`Errno::ENOENT`], or [`Errno::EIO`] when a check failed.
    fn read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, Errno>;

    /// Where the link at `path` points.
    ///
    /// # Errors
    ///
    /// [`Errno::ENOENT`], [`Errno::EINVAL`] for something that is not a link, or [`Errno::EIO`].
    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno>;

    /// Commits `changes` in one root, in the vault's commit order, read back and checked whole.
    /// Either all land or none.
    ///
    /// # Errors
    ///
    /// [`Errno::ENOENT`] for a file a change names that is not there, [`Errno::EINVAL`] for a
    /// change the vault's rules refuse (the handlers check the usual causes, such as an entry
    /// that exists, before they ask); [`Errno::EIO`] for the rest.
    fn commit(&self, changes: Vec<Change<'_>>) -> Result<(), Errno>;
}

//! What the mount needs of a held vault: stat, listing, ranged reads and commits of tree
//! changes with the mode and time of a file (`fs_attrs`).
//!
//! Every answer passes the engine's checks: an entry through the verified index, a file's
//! manifest through its signature and chain, a chunk through its seal and its place in the
//! signed chunk list. A read of a range opens only the chunks it covers, so the plaintext MAC
//! of the whole file is not checked by it (format spec 11: ranged reads, A1).

use std::io::{self, Read};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::{EntryKind, FileEntry, IndexPath, ListedChild, SymlinkTarget};
use crypthix_core::manifest::{FsAttrs, MAX_MODE};
use crypthix_core::read::{ChunkPlaintext, ObjectRead, TreeRoots, VaultReader};
use crypthix_core::table::PackCache;
use crypthix_core::tree::NodeCache;
use crypthix_core::write::Change;
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_types::backend::ReadMode;
use crypthix_types::id::ObjectId;

use crate::error::VaultError;
use crate::flow;
use crate::held::HeldVault;
use crate::read::signers_of;

/// The bytes of verified packs the mount's reads keep.
const PACK_CACHE_BYTES: usize = 64 << 20;
/// The bytes of verified tree nodes the mount's reads keep.
const NODE_CACHE_BYTES: usize = 16 << 20;

/// What a file's reads keep between requests: its chunk lengths and the last chunk opened, so a
/// run of small sequential reads opens each chunk once.
struct Hot {
    object: ObjectId,
    version: u64,
    /// The path the entry was found at, and the root it was found in: while both hold, the
    /// entry (and so the manifest) is the one read.
    path: Vec<u8>,
    root_seq: u64,
    /// Where each chunk ends: the running sum of the chunk lengths.
    ends: Vec<u64>,
    chunk: Option<(usize, SecretBuf)>,
}

/// What the mount's reads keep between requests (ciphertext and protected memory only).
pub struct FsCache {
    packs: PackCache,
    nodes: NodeCache,
    hot: Mutex<Option<Hot>>,
    opens: AtomicU64,
}

impl FsCache {
    pub(crate) fn new() -> Self {
        Self {
            packs: PackCache::new(PACK_CACHE_BYTES),
            nodes: NodeCache::new(NODE_CACHE_BYTES),
            hot: Mutex::new(None),
            opens: AtomicU64::new(0),
        }
    }

    /// How many times a read opened a file's manifest (the signature, Merkle root and chunk list
    /// checks): once for a file, and again for each chunk a read crosses into.
    #[must_use]
    pub fn manifest_opens(&self) -> u64 {
        self.opens.load(Ordering::Relaxed)
    }
}

/// What an entry is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FsKind {
    /// A file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link.
    Symlink,
}

/// What a held vault says about one entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FsStat {
    /// What it is.
    pub kind: FsKind,
    /// Length of a file, or of a link's target; 0 for a directory.
    pub size: u64,
    /// Whether a file is of the secret class.
    pub secret: bool,
    /// The stored mode, if the file has `fs_attrs`.
    pub mode: Option<u16>,
    /// The stored modification time in nanoseconds, if the file has `fs_attrs`.
    pub mtime_ns: Option<u64>,
}

/// One child of a directory.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FsChild {
    /// Its name.
    pub name: Vec<u8>,
    /// What it is.
    pub kind: FsKind,
}

/// One change of a commit.
#[non_exhaustive]
pub enum FsChange<'a> {
    /// A file with this content.
    Put {
        /// Its path.
        path: Vec<u8>,
        /// Whether it is of the secret class.
        secret: bool,
        /// The mode.
        mode: u16,
        /// The modification time in nanoseconds.
        mtime_ns: u64,
        /// The content.
        source: Box<dyn Read + 'a>,
    },
    /// The same content, a new mode and time: the content is read from the current version.
    Retag {
        /// Its path.
        path: Vec<u8>,
        /// The mode.
        mode: u16,
        /// The modification time in nanoseconds.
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
    /// Moves an entry and what is below it.
    Rename {
        /// The old path.
        from: Vec<u8>,
        /// The new path.
        to: Vec<u8>,
    },
}

fn kind_of(entry: &EntryKind) -> FsKind {
    match entry {
        EntryKind::Directory => FsKind::Dir,
        EntryKind::Symlink(_) => FsKind::Symlink,
        _ => FsKind::File,
    }
}

/// A file's content read from the current version, chunk by chunk, for a retag: the plaintext
/// MAC of the whole file is checked when the last byte has been given.
pub(crate) struct ChunkSource<'a> {
    read: Option<ObjectRead<'a>>,
    chunk: Option<ChunkPlaintext>,
    at: usize,
}

impl<'a> ChunkSource<'a> {
    pub(crate) const fn new(read: ObjectRead<'a>) -> Self {
        Self {
            read: Some(read),
            chunk: None,
            at: 0,
        }
    }
}

impl Read for ChunkSource<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let broken = |_| io::Error::other("the file did not verify");
        loop {
            if let Some(chunk) = &self.chunk {
                let bytes = chunk.as_slice();
                if self.at < bytes.len() {
                    let n = out.len().min(bytes.len() - self.at);
                    out[..n].copy_from_slice(&bytes[self.at..self.at + n]);
                    self.at += n;
                    return Ok(n);
                }
                self.chunk = None;
            }
            let Some(read) = self.read.as_mut() else {
                return Ok(0);
            };
            if let Some(chunk) = read.next_chunk().map_err(broken)? {
                self.chunk = Some(chunk);
                self.at = 0;
            } else {
                if let Some(read) = self.read.take() {
                    let _complete = read.finish().map_err(broken)?;
                }
                return Ok(0);
            }
        }
    }
}

impl HeldVault {
    fn fs_reader(&self) -> Result<VaultReader<'_>, VaultError> {
        self.check_current()?;
        VaultReader::open(
            &self.backend,
            &self.opened.ctx.ring,
            TreeRoots::from(&self.opened.root),
            ReadMode::Cached,
            Some(&self.fs_cache.packs),
        )
        .map(|reader| reader.with_node_cache(&self.fs_cache.nodes))
        .map_err(|e| VaultError::damage("opening the trees", &e))
    }

    fn fs_file(reader: &VaultReader<'_>, path: &[u8]) -> Result<Option<FileOrOther>, VaultError> {
        let entry = reader
            .entry(path)
            .map_err(|e| VaultError::damage("index lookup", &e))?;
        Ok(entry.map(|entry| match entry.kind() {
            EntryKind::File(file) => FileOrOther::File(*file),
            EntryKind::Symlink(target) => FileOrOther::Link(target.as_bytes().to_vec()),
            _ => FileOrOther::Dir,
        }))
    }

    /// The entry at `path` (`b""` is the root).
    ///
    /// # Errors
    ///
    /// [`VaultError`] when a check failed.
    pub fn fs_stat(&self, path: &[u8]) -> Result<Option<FsStat>, VaultError> {
        if path.is_empty() {
            self.check_current()?;
            return Ok(Some(FsStat {
                kind: FsKind::Dir,
                size: 0,
                secret: false,
                mode: None,
                mtime_ns: None,
            }));
        }
        let reader = self.fs_reader()?;
        let stat = |kind, size| FsStat {
            kind,
            size,
            secret: false,
            mode: None,
            mtime_ns: None,
        };
        Ok(match Self::fs_file(&reader, path)? {
            None => None,
            Some(FileOrOther::Dir) => Some(stat(FsKind::Dir, 0)),
            Some(FileOrOther::Link(target)) => Some(stat(FsKind::Symlink, target.len() as u64)),
            Some(FileOrOther::File(file)) => {
                let signers = signers_of(&self.opened)?;
                let read = reader
                    .open_file(&file, &signers)
                    .map_err(|e| VaultError::damage("opening the file", &e))?;
                let manifest = read.manifest();
                Some(FsStat {
                    kind: FsKind::File,
                    size: manifest.plaintext_len,
                    secret: manifest.class == ObjectClass::Secret,
                    mode: manifest.fs_attrs.map(|a| a.mode()),
                    mtime_ns: manifest.fs_attrs.map(|a| a.mtime_ns()),
                })
            }
        })
    }

    /// Up to `max` children of `dir` after the name `after`, in name order.
    ///
    /// # Errors
    ///
    /// [`VaultError`] when a check failed.
    pub fn fs_children(
        &self,
        dir: &[u8],
        after: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<FsChild>, VaultError> {
        let reader = self.fs_reader()?;
        let skip = if dir.is_empty() { 0 } else { dir.len() + 1 };
        let children = reader
            .children(dir, after, max)
            .map_err(|e| VaultError::damage("listing", &e))?;
        Ok(children
            .iter()
            .map(|child| FsChild {
                name: child
                    .path()
                    .as_bytes()
                    .get(skip..)
                    .unwrap_or_default()
                    .to_vec(),
                kind: match child {
                    ListedChild::Entry(entry) => kind_of(entry.kind()),
                    _ => FsKind::Dir,
                },
            })
            .collect())
    }

    /// Up to `len` bytes of the file at `offset`, fewer only at its end.
    ///
    /// A request for the file whose chunk was read last, while the vault's root has not moved,
    /// opens neither the trees nor the manifest; a request that needs another chunk opens the
    /// manifest once (the checks of the signature, the Merkle root and the chunk list) and reads
    /// the chunks it covers. A sequential read therefore opens the manifest once for each chunk
    /// it crosses into ([`FsCache::manifest_opens`]).
    ///
    /// # Errors
    ///
    /// [`VaultError`]: no such file, or damage.
    pub fn fs_read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, VaultError> {
        let root_seq = self.opened.root.root_seq().get();
        let mut guard = self
            .fs_cache
            .hot
            .lock()
            .map_err(|_| VaultError::Failed("the read cache is poisoned".to_owned()))?;
        let fresh = guard
            .as_ref()
            .is_some_and(|h| h.root_seq == root_seq && h.path == path);
        let reader;
        let mut read: Option<ObjectRead<'_>> = None;
        let mut file: Option<FileEntry> = None;
        if fresh {
            self.check_current()?;
        } else {
            reader = self.fs_reader()?;
            let Some(FileOrOther::File(entry)) = Self::fs_file(&reader, path)? else {
                return Err(VaultError::NotFound(
                    "NotFound: no such file in the vault".to_owned(),
                ));
            };
            if !guard
                .as_ref()
                .is_some_and(|h| h.object == entry.object_id && h.version == entry.object_version)
            {
                let opened = self.open_read(&reader, &entry)?;
                self.fs_cache.opens.fetch_add(1, Ordering::Relaxed);
                let mut ends = Vec::new();
                let mut sum = 0u64;
                for chunk in &opened.manifest().chunks {
                    sum = sum.saturating_add(chunk.plain_len);
                    ends.push(sum);
                }
                *guard = Some(Hot {
                    object: entry.object_id,
                    version: entry.object_version,
                    path: path.to_vec(),
                    root_seq,
                    ends,
                    chunk: None,
                });
                read = Some(opened);
            } else if let Some(hot) = guard.as_mut() {
                hot.path = path.to_vec();
                hot.root_seq = root_seq;
            }
            file = Some(entry);
        }
        let hot = guard
            .as_mut()
            .ok_or_else(|| VaultError::Failed("the read cache is empty".to_owned()))?;
        let total = hot.ends.last().copied().unwrap_or(0);
        if len == 0 || offset >= total {
            return SecretBuf::try_copy_from(&[]).map_err(|e| VaultError::failed("buffer", &e));
        }
        let end = total.min(offset.saturating_add(len as u64));
        let mut out = SecretBuf::try_zeroed(usize::try_from(end - offset).unwrap_or(0))
            .map_err(|e| VaultError::failed("buffer", &e))?;
        // The first chunk that ends after `offset`: prefix sums and a binary search, not a scan.
        let first = hot.ends.partition_point(|stop| *stop <= offset);
        for index in first..hot.ends.len() {
            let start = if index == 0 { 0 } else { hot.ends[index - 1] };
            if start >= end {
                break;
            }
            let stop = hot.ends[index];
            if hot.chunk.as_ref().is_none_or(|(i, _)| *i != index) {
                let copy = match (read.as_mut(), file.take()) {
                    (Some(opened), _) => Self::copy_chunk(opened, index)?,
                    (None, entry) => {
                        let (object, version) = (hot.object, hot.version);
                        match self.reload_chunk(path, entry, (object, version), index) {
                            Ok(copy) => copy,
                            Err(error) => {
                                *guard = None;
                                return Err(error);
                            }
                        }
                    }
                };
                hot.chunk = Some((index, copy));
            }
            let (_, chunk) = hot
                .chunk
                .as_ref()
                .ok_or_else(|| VaultError::Failed("the chunk is not loaded".to_owned()))?;
            let first_byte = offset.max(start);
            let last_byte = end.min(stop);
            let from = usize::try_from(first_byte - start).unwrap_or(0);
            let to = usize::try_from(last_byte - start).unwrap_or(0);
            let at = usize::try_from(first_byte - offset).unwrap_or(0);
            out.as_mut_slice()[at..at + (to - from)].copy_from_slice(&chunk.as_slice()[from..to]);
        }
        Ok(out)
    }

    /// The sequence number of the root this vault holds: it changes with every commit, whoever
    /// makes it, so what a mount read of an entry is current while it stays the same.
    #[must_use]
    pub fn fs_generation(&self) -> u64 {
        self.opened.root.root_seq().get()
    }

    fn copy_chunk(opened: &mut ObjectRead<'_>, index: usize) -> Result<SecretBuf, VaultError> {
        let plain = opened
            .chunk_at(index)
            .map_err(|e| VaultError::damage("reading a chunk", &e))?;
        SecretBuf::try_copy_from(plain.as_slice()).map_err(|e| VaultError::failed("buffer", &e))
    }

    /// One chunk of the file at `path`, whose manifest is opened again: the trees are read
    /// again, and the entry must still be the version the cache holds.
    fn reload_chunk(
        &self,
        path: &[u8],
        entry: Option<FileEntry>,
        version: (ObjectId, u64),
        index: usize,
    ) -> Result<SecretBuf, VaultError> {
        let reader = self.fs_reader()?;
        let entry = match entry {
            Some(entry) => entry,
            None => match Self::fs_file(&reader, path)? {
                Some(FileOrOther::File(entry))
                    if (entry.object_id, entry.object_version) == version =>
                {
                    entry
                }
                _ => {
                    return Err(VaultError::Failed(
                        "the file changed while it was read".to_owned(),
                    ));
                }
            },
        };
        let mut opened = self.open_read(&reader, &entry)?;
        self.fs_cache.opens.fetch_add(1, Ordering::Relaxed);
        Self::copy_chunk(&mut opened, index)
    }

    /// How many times a ranged read opened a file's manifest ([`FsCache::manifest_opens`]).
    #[must_use]
    pub fn fs_manifest_opens(&self) -> u64 {
        self.fs_cache.manifest_opens()
    }

    fn open_read<'r>(
        &self,
        reader: &'r VaultReader<'r>,
        file: &FileEntry,
    ) -> Result<ObjectRead<'r>, VaultError> {
        let signers = signers_of(&self.opened)?;
        reader
            .open_file(file, &signers)
            .map_err(|e| VaultError::damage("opening the file", &e))
    }

    /// Where the link at `path` points.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: no such link, or damage.
    pub fn fs_readlink(&self, path: &[u8]) -> Result<Vec<u8>, VaultError> {
        let reader = self.fs_reader()?;
        match Self::fs_file(&reader, path)? {
            Some(FileOrOther::Link(target)) => Ok(target),
            _ => Err(VaultError::Failed("that path is not a link".to_owned())),
        }
    }

    /// One commit of `changes`, in order, in one root: read back and checked whole, and the
    /// device state follows. Returns the new root's sequence number.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; nothing is changed when it fails.
    pub fn fs_commit(&mut self, changes: Vec<FsChange<'_>>, now: u64) -> Result<u64, VaultError> {
        self.fs_commit_logged(changes, now, Vec::new())
    }

    /// As [`fs_commit`](Self::fs_commit), with `entries` appended to the log in the same
    /// commit, so they land with the root that holds the changes or not at all.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; nothing is changed when it fails.
    pub fn fs_commit_logged(
        &mut self,
        changes: Vec<FsChange<'_>>,
        now: u64,
        entries: Vec<crypthix_log::Draft>,
    ) -> Result<u64, VaultError> {
        self.check_current()?;
        let landed = {
            // A retag reads the file it keeps from the current version while the commit writes
            // the next: the readers live as long as the commit.
            let readers: Vec<VaultReader<'_>> = changes
                .iter()
                .filter(|c| matches!(c, FsChange::Retag { .. }))
                .map(|_| self.fs_reader())
                .collect::<Result<_, _>>()?;
            let mut retag_readers = readers.iter();
            let signers = signers_of(&self.opened)?;
            let mut converted = Vec::with_capacity(changes.len());
            for change in changes {
                converted.push(match change {
                    FsChange::Retag {
                        path,
                        mode,
                        mtime_ns,
                    } => {
                        let reader = retag_readers
                            .next()
                            .ok_or_else(|| VaultError::Failed("retag".to_owned()))?;
                        let Some(FileOrOther::File(file)) = Self::fs_file(reader, &path)? else {
                            return Err(VaultError::NotFound(
                                "NotFound: no such file in the vault".to_owned(),
                            ));
                        };
                        let read = reader
                            .open_file(&file, &signers)
                            .map_err(|e| VaultError::damage("opening the file", &e))?;
                        Change::PutFile {
                            path: to_path(&path)?,
                            class: file.class,
                            source: Box::new(ChunkSource {
                                read: Some(read),
                                chunk: None,
                                at: 0,
                            }),
                            fs_attrs: Some(attrs(mode, mtime_ns)?),
                        }
                    }
                    other => convert(other)?,
                });
            }
            flow::commit_with_entries(
                &self.opened,
                &self.lock,
                &self.backend,
                &self.fs,
                converted,
                now,
                entries,
            )
            .inspect_err(|error| self.note(error))?
        };
        let seq = landed.root.root_seq().get();
        flow::advance(&mut self.opened, landed);
        Ok(seq)
    }
}

enum FileOrOther {
    File(FileEntry),
    Link(Vec<u8>),
    Dir,
}

fn to_path(path: &[u8]) -> Result<IndexPath, VaultError> {
    IndexPath::try_new(path)
        .map_err(|e| VaultError::Usage(format!("a path the vault refuses: {e:?}")))
}

fn attrs(mode: u16, mtime_ns: u64) -> Result<FsAttrs, VaultError> {
    FsAttrs::new(mode & MAX_MODE, mtime_ns).map_err(|e| VaultError::failed("attributes", &e))
}

/// A change that needs nothing from the vault.
fn convert(change: FsChange<'_>) -> Result<Change<'_>, VaultError> {
    Ok(match change {
        FsChange::Put {
            path,
            secret,
            mode,
            mtime_ns,
            source,
        } => Change::PutFile {
            path: to_path(&path)?,
            class: if secret {
                ObjectClass::Secret
            } else {
                ObjectClass::Ordinary
            },
            source,
            fs_attrs: Some(attrs(mode, mtime_ns)?),
        },
        FsChange::Mkdir(path) => Change::MakeDirectory(to_path(&path)?),
        FsChange::Symlink { path, target } => Change::PutSymlink {
            path: to_path(&path)?,
            target: SymlinkTarget::try_new(&target).map_err(|e| {
                VaultError::Usage(format!("a link target the vault refuses: {e:?}"))
            })?,
        },
        FsChange::Remove(path) => Change::Remove(to_path(&path)?),
        FsChange::Rename { from, to } => Change::Rename {
            from: to_path(&from)?,
            to: to_path(&to)?,
        },
        FsChange::Retag { .. } => return Err(VaultError::Failed("retag".to_owned())),
    })
}

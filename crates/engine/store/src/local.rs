//! The local backend: the `store/` folder of a vault (format spec sections 17 and 18).

use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crypthix_types::backend::{Backend, BackendError, ByteRange, Capabilities, DeleteOutcome};
use crypthix_types::backend::{ListEntry, ObjectMeta, PutMode, PutOutcome, ReadMode};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::fs::{Fs, FsEntry, NotRegular};

/// Where temporary files are written, beside `store/` on the same file system so a link
/// between them is possible, and out of the way of anything a backend lists.
pub(crate) const TMP_DIR: &str = "device/tmp";

/// The `store/` folder of one vault behind the [`Backend`] trait.
///
/// Every file a root commits to is written under a new name and never replaced (FS-87): a
/// temporary file is written and fsynced, linked to its name without replacing anything (the
/// compare-and-swap for roots), and the directory is fsynced. The share slots alone are
/// replaced, by a rename.
///
/// A folder fsync that fails leaves a name whose durability nobody knows, and a retry of the
/// fsync can report success without the data being on disk (fsyncgate). The backend therefore
/// stops for good: every later call fails with `Io(Other)` until the process opens the vault
/// again and reads what is really there. A commit whose root put failed this way reads the root
/// back, fails that read too, and so is never reported as committed.
#[derive(Debug)]
pub struct LocalBackend<F: Fs> {
    fs: F,
    failed: AtomicBool,
}

impl<F: Fs> LocalBackend<F> {
    /// A backend over `fs`, rooted at the vault folder.
    pub fn new(fs: F) -> Self {
        Self {
            fs,
            failed: AtomicBool::new(false),
        }
    }

    /// Whether a folder fsync failed, which makes the backend refuse every call (see the type).
    pub fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    fn check_alive(&self) -> Result<(), BackendError> {
        if self.has_failed() {
            Err(BackendError::Io(io::ErrorKind::Other))
        } else {
            Ok(())
        }
    }

    /// Fsyncs a folder; a failure stops the backend (never retried: fsyncgate).
    fn sync(&self, dir: &Path) -> Result<(), BackendError> {
        self.fs.sync_dir(dir).map_err(|error| {
            self.failed.store(true, Ordering::Release);
            map_error(error)
        })
    }

    /// The file operations underneath.
    pub fn fs(&self) -> &F {
        &self.fs
    }
}

fn store_path(key: &StoreKey) -> PathBuf {
    Path::new("store").join(key.to_string())
}

fn prefix_dir(prefix: StorePrefix) -> PathBuf {
    Path::new("store").join(prefix.to_string().trim_end_matches('/'))
}

fn temp_path() -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // The name only has to be unique; it is not secret and no key or nonce comes from it.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    Path::new(TMP_DIR).join(format!(
        "{:x}-{nanos:x}-{:x}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn map_error(error: io::Error) -> BackendError {
    if error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<NotRegular>)
    {
        BackendError::NotRegularFile
    } else {
        BackendError::from(error)
    }
}

/// `EPERM` from a link is what a file system without hard links answers (link(2)).
#[cfg(unix)]
pub(crate) fn is_no_links(error: &io::Error) -> bool {
    error.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error())
}

/// Windows has no `errno`, and its error for a missing link is not `EPERM`.
#[cfg(not(unix))]
pub(crate) fn is_no_links(_error: &io::Error) -> bool {
    false
}

fn link_error(error: io::Error) -> BackendError {
    if is_no_links(&error) {
        BackendError::Unsupported
    } else {
        map_error(error)
    }
}

impl<F: Fs> LocalBackend<F> {
    fn parent(path: &Path) -> &Path {
        path.parent().unwrap_or_else(|| Path::new(""))
    }

    fn put_new(&self, key: &StoreKey, bytes: &[u8]) -> Result<PutOutcome, BackendError> {
        let dest = store_path(key);
        let tmp = temp_path();
        self.fs.create_synced(&tmp, bytes).map_err(|error| {
            let _ = self.fs.remove(&tmp);
            map_error(error)
        })?;
        let linked = self.link_into_place(key, &tmp, &dest);
        // The temporary name has done its job whatever happened; a crash before this leaves a
        // stray file that the next writer's cleanup removes.
        let _ = self.fs.remove(&tmp);
        linked
    }

    fn link_into_place(
        &self,
        key: &StoreKey,
        tmp: &Path,
        dest: &Path,
    ) -> Result<PutOutcome, BackendError> {
        let mut result = self.fs.link_new(tmp, dest);
        if matches!(&result, Err(error) if error.kind() == io::ErrorKind::NotFound)
            && matches!(key, StoreKey::Shard(_))
        {
            // The fan-out folder is new. Creating it is a name in `shards/`, so that folder is
            // fsynced too (FS-87).
            let fanout = Self::parent(dest);
            if self.fs.mkdir(fanout).map_err(map_error)? {
                self.sync(Self::parent(fanout))?;
            }
            result = self.fs.link_new(tmp, dest);
        }
        match result {
            Ok(()) => {
                self.sync(Self::parent(dest))?;
                Ok(PutOutcome::Created)
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                // The name may be an earlier put's whose folder fsync never ran (a crash
                // between link and fsync, or a failed one that stopped another process): the
                // answer "it exists" is given only once the folder is durable.
                self.sync(Self::parent(dest))?;
                Ok(PutOutcome::AlreadyExists)
            }
            Err(error) => Err(link_error(error)),
        }
    }

    fn put_replace(&self, key: &StoreKey, bytes: &[u8]) -> Result<PutOutcome, BackendError> {
        let dest = store_path(key);
        let tmp = temp_path();
        let done = self
            .fs
            .create_synced(&tmp, bytes)
            .and_then(|()| self.fs.rename(&tmp, &dest))
            .map_err(map_error);
        if done.is_err() {
            let _ = self.fs.remove(&tmp);
            return done.map(|()| PutOutcome::Created);
        }
        self.sync(Self::parent(&dest))?;
        Ok(PutOutcome::Created)
    }

    fn list_files(
        &self,
        dir: &Path,
        name_prefix: &str,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>, BackendError> {
        let mut flow = ControlFlow::Continue(());
        self.fs
            .list_dir(dir, &mut |entry: FsEntry| {
                if entry.directory {
                    return true;
                }
                let Some(name) = entry.name.to_str() else {
                    return true;
                };
                let item = match StoreKey::parse(&format!("{name_prefix}{name}")) {
                    Ok(None) => return true,
                    Err(_) => ListEntry::NonCanonical,
                    Ok(Some(key)) => match entry.len {
                        Some(len) => ListEntry::File {
                            key,
                            meta: ObjectMeta::new(len),
                        },
                        // A symlink or another odd entry under a real name.
                        None => ListEntry::NonCanonical,
                    },
                };
                flow = visit(item);
                flow.is_continue()
            })
            .map_err(map_error)?;
        Ok(flow)
    }
}

impl<F: Fs> Backend for LocalBackend<F> {
    fn capabilities(&self) -> Capabilities {
        Capabilities::ATOMIC_CREATE
            .union(Capabilities::UNCACHED_READ)
            .union(Capabilities::RANGED_GET)
    }

    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        self.check_alive()?;
        let uncached = read == ReadMode::Uncached;
        let bytes = self
            .fs
            .read_at(&store_path(key), range.start(), range.len(), uncached)
            .map_err(map_error)?;
        range.check_response(&bytes)?;
        Ok(bytes)
    }

    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.check_alive()?;
        match self.fs.stat(&store_path(key)).map_err(map_error)? {
            None => Ok(None),
            Some(meta) if meta.regular => Ok(Some(ObjectMeta::new(meta.len))),
            Some(_) => Err(BackendError::NotRegularFile),
        }
    }

    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        self.check_alive()?;
        let too_big = u64::try_from(bytes.len()).map_or(true, |len| len > key.max_file_len());
        if too_big {
            return Err(BackendError::Io(io::ErrorKind::InvalidInput));
        }
        match mode {
            PutMode::IfAbsent => self.put_new(key, bytes),
            // Only share slots are replaced (FS-87): a root, shard, config, key or device file
            // is written once, so a replace of one is refused with nothing written.
            PutMode::Replace if matches!(key, StoreKey::Slot(_)) => self.put_replace(key, bytes),
            // A replace of any other file, and any mode this backend does not know.
            _ => Err(BackendError::Unsupported),
        }
    }

    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        self.check_alive()?;
        match prefix {
            StorePrefix::Shards => {
                let mut fanouts: Vec<String> = Vec::new();
                self.fs
                    .list_dir(&prefix_dir(prefix), &mut |entry| {
                        match (entry.directory, entry.name.to_str()) {
                            (true, Some(name)) if is_fanout_name(name) => {
                                fanouts.push(name.to_owned());
                            }
                            _ => {}
                        }
                        true
                    })
                    .map_err(map_error)?;
                for fanout in fanouts {
                    let dir = prefix_dir(prefix).join(&fanout);
                    let flow = self.list_files(&dir, &format!("shards/{fanout}/"), visit)?;
                    if flow.is_break() {
                        break;
                    }
                }
                Ok(())
            }
            other => self
                .list_files(&prefix_dir(other), &other.to_string(), visit)
                .map(|_| ()),
        }
    }

    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.check_alive()?;
        // The sweep deletes shards; a share slot is removed when its owner takes a TPM slot away
        // (O3: only the key layer deletes a slot, and only one it read as a TPM slot). A root,
        // config or key is never deleted (FS-80: a root sequence is never reused).
        if matches!(key, StoreKey::Slot(_)) {
            let removed = self.fs.remove(&store_path(key)).map_err(map_error)?;
            // A removal that a crash undoes would keep a slot the user took away.
            self.sync(Self::parent(&store_path(key)))?;
            return Ok(if removed {
                DeleteOutcome::Deleted
            } else {
                DeleteOutcome::NotFound
            });
        }
        if !matches!(key, StoreKey::Shard(_)) {
            return Err(BackendError::Unsupported);
        }
        // No folder fsync: only garbage is ever deleted (the sweep proved nothing references the
        // shard), so a delete a crash loses leaves the shard stored and unreferenced, which the
        // next mark lists again. A sweep of 100,000 shards makes no fsync (FS-91).
        if self.fs.remove(&store_path(key)).map_err(map_error)? {
            Ok(DeleteOutcome::Deleted)
        } else {
            Ok(DeleteOutcome::NotFound)
        }
    }
}

/// A folder name of two hex digits of either case: an uppercase one is listed so its files are
/// reported as non-canonical.
fn is_fanout_name(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

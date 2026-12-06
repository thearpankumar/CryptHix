//! `crypthix secrets import`: moves existing secret files into the vault (U2).
//!
//! Each file is read once into protected memory and stored as a secret-class object. The object
//! is then read back through every check of the reader and compared with the bytes read. Only
//! then is the file overwritten with zeros, synced and removed. The order leaves the plaintext
//! or a verified copy at every instant, so a crash at any step loses nothing; a second run
//! finishes the work. A file that is a link, a special file, owned by another user, has a second
//! name, is over [`MAX_IMPORT_BYTES`] or changes while it is read is refused and left alone, and a
//! file that changes after it was read (while the batch is committed) is read again before the
//! zeros and left as it is if it no longer holds what the vault holds.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::manifest::FsAttrs;
use crypthix_core::write::Change;
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_store::WriterLock;
use crypthix_types::backend::Backend;
use crypthix_vault::read::read_file_of;
use rustix::fs::{Mode, OFlags};

use crate::error::CliError;
use crate::flow;
use crate::session::Opened;

/// The largest file an import takes, in bytes: a secret is small, and this is one chunk.
pub const MAX_IMPORT_BYTES: u64 = 1 << 20;
/// The most files of one commit.
pub const BATCH_FILES: usize = 256;
/// The most plaintext held in protected memory for one commit: a batch ends at the file that
/// reaches it.
pub const BATCH_BYTES: u64 = 16 << 20;

/// What the import says before it starts, because it cannot be said afterwards if it stops.
pub const OVERWRITE_WARNING: &str = "Warning: overwriting a file does not erase it everywhere. On an SSD, on a copy-on-write, \
journaling or compressed file system (btrfs, ZFS, APFS, ext4 with data journaling) and under a \
snapshot, old blocks can stay on the device. Copies in backups and cloud syncs remain, and git \
history keeps every version that was ever committed. Treat a secret that sat in any of these \
as exposed and change it.";

/// A point of the work after which a test makes the process stop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// A file was read into protected memory.
    Prepared,
    /// The commit that holds the file landed.
    Committed,
    /// The object was read back and equals the file.
    ReadBack,
    /// The first half of the file was overwritten.
    OverwriteHalf,
    /// The file was overwritten and synced.
    Overwritten,
    /// The file was removed and its folder synced.
    Removed,
}

/// The vault an import writes to.
pub struct Target<'a> {
    /// Where shards go.
    pub backend: &'a dyn Backend,
    /// The file system of the vault folder.
    pub fs: &'a dyn crypthix_store::Fs,
    /// The opened vault; its root moves with each commit.
    pub opened: &'a mut Opened,
    /// The proof of the writer lock.
    pub lock: &'a WriterLock,
}

/// What an import did.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Outcome {
    /// Files now in the vault and gone from the disk.
    pub imported: usize,
    /// Files refused, left where they are.
    pub refused: usize,
}

struct Prepared {
    path: PathBuf,
    vault_path: String,
    bytes: SecretBuf,
    attrs: FsAttrs,
    identity: (u64, u64),
    /// The handle the file was read from, to make it writable without a second look at the name.
    handle: File,
    /// Already in the vault with these bytes: nothing to commit.
    stored: bool,
}

/// Compares what a read yields with what was read from the disk, without keeping a copy.
///
/// `same` is whether every byte equals the file's; `partial` is whether every byte of the file
/// is the vault's byte or zero, which is what a file looks like when an earlier import stopped
/// part way through overwriting it.
struct Compare<'a> {
    expected: &'a [u8],
    at: usize,
    same: bool,
    partial: bool,
}

impl Write for Compare<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let end = self.at.saturating_add(bytes.len());
        if let Some(file) = self.expected.get(self.at..end) {
            for (disk, stored) in file.iter().zip(bytes) {
                if disk != stored {
                    self.same = false;
                    self.partial &= *disk == 0;
                }
            }
        } else {
            self.same = false;
            self.partial = false;
        }
        self.at = end;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) fn open_plain(path: &Path, flags: OFlags) -> Result<File, rustix::io::Errno> {
    // No link is followed at the last component, and a FIFO or a device is looked at, not waited
    // for.
    rustix::fs::open(
        path,
        flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
}

/// The path of the file in the vault: below `root`, plain, with no link on the way.
fn vault_path_of(root: &Path, file: &Path) -> Result<String, &'static str> {
    let rel = file
        .strip_prefix(root)
        .map_err(|_| "outside the root folder")?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(name) => parts.push(name.to_str().ok_or("a name that is not UTF-8")?),
            _ => return Err("a path with . or .. in it"),
        }
    }
    if parts.is_empty() {
        return Err("no file name");
    }
    let text = parts.join("/");
    IndexPath::try_new(text.as_bytes()).map_err(|_| "a path the vault does not take")?;
    let resolved = std::fs::canonicalize(file).map_err(|_| "a path that cannot be resolved")?;
    let real_root = std::fs::canonicalize(root).map_err(|_| "a root that cannot be resolved")?;
    if resolved != real_root.join(rel) {
        return Err("a path through a link");
    }
    Ok(text)
}

fn prepare(root: &Path, file: &Path) -> Result<Prepared, &'static str> {
    let vault_path = vault_path_of(root, file)?;
    let mut handle = open_plain(file, OFlags::RDONLY).map_err(|_| "cannot be opened")?;
    let meta = handle.metadata().map_err(|_| "cannot be examined")?;
    if !meta.is_file() {
        return Err("not a regular file");
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err("owned by another user");
    }
    if meta.nlink() != 1 {
        return Err("has a second name");
    }
    if meta.len() > MAX_IMPORT_BYTES {
        return Err("over the size limit");
    }
    let len = usize::try_from(meta.len()).map_err(|_| "over the size limit")?;
    let mut bytes = SecretBuf::try_zeroed_pooled(len).map_err(|_| "no protected memory")?;
    handle
        .read_exact(bytes.as_mut_slice())
        .map_err(|_| "changed while it was read")?;
    // One byte more means the size it reported is not what it holds.
    let mut probe = SecretBuf::try_zeroed(1).map_err(|_| "no protected memory")?;
    if handle
        .read(probe.as_mut_slice())
        .map_err(|_| "changed while it was read")?
        != 0
    {
        return Err("changed while it was read");
    }
    let after = handle.metadata().map_err(|_| "cannot be examined")?;
    if after.len() != meta.len()
        || after.mtime() != meta.mtime()
        || after.mtime_nsec() != meta.mtime_nsec()
    {
        return Err("changed while it was read");
    }
    let mtime_ns = u64::try_from(meta.mtime())
        .ok()
        .and_then(|s| s.checked_mul(1_000_000_000))
        .and_then(|n| n.checked_add(u64::try_from(meta.mtime_nsec()).unwrap_or(0)))
        .unwrap_or(0);
    let mode = u16::try_from(meta.mode() & 0o777).map_err(|_| "a mode the vault cannot hold")?;
    let attrs = FsAttrs::new(mode, mtime_ns).map_err(|_| "a mode the vault cannot hold")?;
    Ok(Prepared {
        path: file.to_path_buf(),
        vault_path,
        bytes,
        attrs,
        identity: (meta.dev(), meta.ino()),
        handle,
        stored: false,
    })
}

/// What the vault holds at a path, compared with the bytes of the file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Held {
    /// Nothing.
    Nothing,
    /// A secret-class object with the same bytes.
    Same,
    /// A secret-class object the file is a part-overwritten copy of.
    Leftover,
    /// Anything else.
    Other,
}

/// Reads `path` back from the vault as `opened` shows it and compares it with `bytes`.
fn compare_stored(
    target: &Target<'_>,
    path: &str,
    bytes: &[u8],
) -> Result<(Held, Option<u16>), CliError> {
    let mut sink = Compare {
        expected: bytes,
        at: 0,
        same: true,
        partial: true,
    };
    match read_file_of(
        target.backend,
        &target.opened.ctx,
        &target.opened.root,
        path,
        &mut sink,
    ) {
        Ok(read) => {
            let whole = sink.at == bytes.len()
                && read.length == bytes.len() as u64
                && read.class == ObjectClass::Secret;
            let held = if whole && sink.same {
                Held::Same
            } else if whole && sink.partial {
                Held::Leftover
            } else {
                Held::Other
            };
            Ok((held, read.mode))
        }
        Err(CliError::NotFound(_)) => Ok((Held::Nothing, None)),
        // A path that is a directory or the like is a refusal of that file, not of the work.
        Err(CliError::Failed(_)) => Ok((Held::Other, None)),
        Err(other) => Err(other),
    }
}

fn changed_error() -> CliError {
    CliError::Failed(
        "a file changed after it was read and is not what the vault holds; it is left as it is"
            .to_owned(),
    )
}

/// Writes `count` zero bytes in fixed blocks, so the memory does not follow the file's size.
fn write_zeros(file: &mut File, count: usize) -> std::io::Result<()> {
    let block = [0_u8; 8 * 1024];
    let mut left = count;
    while left > 0 {
        let step = left.min(block.len());
        file.write_all(&block[..step])?;
        left -= step;
    }
    Ok(())
}

/// Reads the file again through the handle it was read from and fails unless every byte is the
/// one the vault holds (or a zero, for a file an earlier import part-overwrote). The file waits
/// in a batch through a commit and its read-back, and a program may rewrite it in place meanwhile
/// (M-68): that newer content is in no vault and must not be zeroed.
fn still_the_file(item: &Prepared) -> Result<(), CliError> {
    let mut handle = &item.handle;
    handle
        .seek(SeekFrom::Start(0))
        .map_err(|_| changed_error())?;
    let expected = item.bytes.as_slice();
    let mut block = [0_u8; 8 * 1024];
    let mut at = 0_usize;
    loop {
        let got = handle.read(&mut block).map_err(|_| changed_error())?;
        if got == 0 {
            break;
        }
        let end = at.checked_add(got).ok_or_else(changed_error)?;
        let stored = expected.get(at..end).ok_or_else(changed_error)?;
        let same = block
            .iter()
            .zip(stored)
            .all(|(disk, held)| disk == held || (item.stored && *disk == 0));
        if !same {
            return Err(changed_error());
        }
        at = end;
    }
    if at == expected.len() {
        Ok(())
    } else {
        Err(changed_error())
    }
}

fn overwrite_and_remove(
    item: &Prepared,
    hook: &mut dyn FnMut(Step) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let io = |e: &dyn std::fmt::Debug| CliError::failed("overwriting a file", e);
    still_the_file(item)?;
    // A read-only key (mode 0400) is made writable through the handle it was read from.
    if item.attrs.mode() & 0o200 == 0 {
        rustix::fs::fchmod(&item.handle, Mode::from_raw_mode(0o600)).map_err(|e| io(&e))?;
    }
    let mut file = open_plain(&item.path, OFlags::RDWR).map_err(|e| io(&e))?;
    let meta = file.metadata().map_err(|e| io(&e.kind()))?;
    if (meta.dev(), meta.ino()) != item.identity || !meta.is_file() || meta.nlink() != 1 {
        return Err(CliError::Failed(
            "a file was replaced while it was imported; it is left as it is".to_owned(),
        ));
    }
    let len = item.bytes.as_slice().len();
    if meta.len() != len as u64 {
        return Err(changed_error());
    }
    let half = len / 2;
    write_zeros(&mut file, half).map_err(|e| io(&e.kind()))?;
    file.flush().map_err(|e| io(&e.kind()))?;
    hook(Step::OverwriteHalf)?;
    write_zeros(&mut file, len - half).map_err(|e| io(&e.kind()))?;
    file.sync_all().map_err(|e| io(&e.kind()))?;
    drop(file);
    hook(Step::Overwritten)?;
    std::fs::remove_file(&item.path).map_err(|e| io(&e.kind()))?;
    if let Some(parent) = item.path.parent() {
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| io(&e.kind()))?;
    }
    hook(Step::Removed)
}

fn commit_batch(target: &mut Target<'_>, batch: &[Prepared], now: u64) -> Result<(), CliError> {
    let mut changes = Vec::new();
    for item in batch.iter().filter(|i| !i.stored) {
        let path = IndexPath::try_new(item.vault_path.as_bytes())
            .map_err(|e| CliError::Usage(format!("vault path refused: {e:?}")))?;
        changes.push(Change::PutFile {
            fs_attrs: Some(item.attrs),
            path,
            class: ObjectClass::Secret,
            source: Box::new(item.bytes.as_slice()),
        });
    }
    if changes.is_empty() {
        return Ok(());
    }
    let landed = flow::commit(
        target.opened,
        target.lock,
        target.backend,
        target.fs,
        changes,
        now,
    )?;
    target.opened.root = landed.root;
    target.opened.state = Some(landed.state);
    target.opened.log_tail = landed.log_tail;
    Ok(())
}

fn finish_batch(
    target: &mut Target<'_>,
    batch: &mut Vec<Prepared>,
    now: u64,
    hook: &mut dyn FnMut(Step) -> Result<(), CliError>,
    outcome: &mut Outcome,
) -> Result<(), CliError> {
    commit_batch(target, batch, now)?;
    for item in batch.iter() {
        hook(Step::Committed)?;
        let (back, mode) = compare_stored(target, &item.vault_path, item.bytes.as_slice())?;
        let mode_kept = item.stored || mode == Some(item.attrs.mode());
        if !mode_kept || (back != Held::Same && !(item.stored && back == Held::Leftover)) {
            return Err(CliError::Failed(
                "the vault's copy did not read back as the file; nothing was removed".to_owned(),
            ));
        }
        hook(Step::ReadBack)?;
        overwrite_and_remove(item, hook)?;
        outcome.imported += 1;
    }
    batch.clear();
    Ok(())
}

/// Imports `files`, each as the file at its path below `root`. Refusals are told on `err` by
/// the number of the file, never by its name or content.
///
/// # Errors
///
/// [`CliError`] when the vault cannot be written or read back, or the disk cannot be written;
/// whatever was removed before the error is in the vault.
pub fn import(
    target: &mut Target<'_>,
    root: &Path,
    files: &[PathBuf],
    now: u64,
    hook: &mut dyn FnMut(Step) -> Result<(), CliError>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<Outcome, CliError> {
    let say = |w: &mut dyn Write, text: &str| {
        w.write_all(text.as_bytes())
            .and_then(|()| w.flush())
            .map_err(|e| CliError::failed("output", &e.kind()))
    };
    say(err, &format!("{OVERWRITE_WARNING}\n"))?;
    let mut outcome = Outcome::default();
    let mut batch: Vec<Prepared> = Vec::new();
    let mut held = 0_u64;
    let mut seen: Vec<&Path> = Vec::new();
    for (ordinal, file) in files.iter().enumerate() {
        let number = ordinal + 1;
        let verdict = if seen.contains(&file.as_path()) {
            Err("named more than once")
        } else {
            seen.push(file);
            prepare(root, file)
        };
        let mut item = match verdict {
            Ok(item) => item,
            Err(why) => {
                outcome.refused += 1;
                say(err, &format!("file {number}: refused, {why}\n"))?;
                continue;
            }
        };
        match compare_stored(target, &item.vault_path, item.bytes.as_slice())?.0 {
            Held::Nothing => {}
            Held::Same | Held::Leftover => item.stored = true,
            Held::Other => {
                outcome.refused += 1;
                say(
                    err,
                    &format!(
                        "file {number}: refused, the vault holds something else at its path\n"
                    ),
                )?;
                continue;
            }
        }
        hook(Step::Prepared)?;
        held += item.bytes.as_slice().len() as u64;
        batch.push(item);
        if batch.len() >= BATCH_FILES || held >= BATCH_BYTES {
            finish_batch(target, &mut batch, now, hook, &mut outcome)?;
            held = 0;
        }
    }
    finish_batch(target, &mut batch, now, hook, &mut outcome)?;
    say(
        out,
        &format!(
            "imported {}, refused {}\n",
            outcome.imported, outcome.refused
        ),
    )?;
    Ok(outcome)
}

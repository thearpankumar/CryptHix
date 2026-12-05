//! Snapshot operations of an open vault (E11, format spec 14.1): create, list, prune by the
//! retention policy, pin, and point-in-time restore of a file, a folder or the whole vault.
//!
//! A snapshot is a signed record (`snapshots/<seq>.chx`) that names one root, and one entry of
//! the root's snapshot tree; both are written by a commit that also appends the Snapshot entry
//! of the genome log (FS-87, FS-88), so a snapshot costs the same for any vault. A restore is a
//! new commit on top of the newest root: history is never rewritten.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use crypthix_core::index::{EntryKind, FileEntry, IndexPath};
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{ObjectRead, TreeRoots, VaultReader};
use crypthix_core::root::{DeviceStatus, LastAccepted, OpenedRoot};
use crypthix_core::table::{EpochKeyring, PackCache, SnapshotEntry};
use crypthix_core::write::Change;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_log::{
    Draft, KIND_SNAPSHOT, MAX_PRUNED_PER_ENTRY, snapshot_create_details, snapshot_prune_details,
    snapshot_restore_details,
};
use crypthix_snapshot::{
    CertifiedKey, Policy, RECORD_FILE_LIMIT, SnapshotRecord, plan_prune, record_hash, seal_record,
};
use crypthix_store::{Fs, WriterLock};
use crypthix_types::backend::{Backend, ByteRange, ListEntry, PutMode, PutOutcome, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{KeyId, RootSeq, SnapshotSeq};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::error::VaultError;
use crate::flow::{self, Extras, Landed};
use crate::fs::ChunkSource;
use crate::read::signers_of;
use crate::session::{Ctx, Opened, epoch_keyring, verify_root};

/// The most bytes of a root file read to open a snapshot's root.
const ROOT_READ: u64 = 2 << 20;
/// The bytes of verified packs one restore keeps.
/// The block a file comparison reads from each side.
const COMPARE_BLOCK: usize = 64 << 10;
const RESTORE_CACHE_BYTES: usize = 64 << 20;

/// One live snapshot, as its verified record says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SnapshotInfo {
    /// The snapshot's number.
    pub seq: u64,
    /// The root it names.
    pub root_seq: u64,
    /// Unix seconds, from the signer's clock.
    pub created_at: u64,
    /// Made by a freeze: retention never prunes it.
    pub pinned: bool,
}

/// Which snapshot a restore reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum At {
    /// The snapshot with this number.
    Seq(u64),
    /// The newest snapshot made at or before this time (Unix seconds).
    Time(u64),
}

/// What a restore puts back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RestoreScope<'a> {
    /// A file, or a folder and everything below it.
    Path(&'a str),
    /// The whole vault; the current tree is kept as a pinned snapshot first.
    All,
}

/// What a restore did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Restored {
    /// The new root, or none when the tree already matched.
    pub root_seq: Option<u64>,
    /// How many changes the commit made.
    pub changes: u64,
    /// The snapshot of the current tree taken first (whole-vault restore only).
    pub pre_snapshot: Option<u64>,
}

fn advance(opened: &mut Opened, landed: Landed) {
    opened.root = landed.root;
    opened.state = Some(landed.state);
    opened.log_tail = landed.log_tail;
}

fn need_snapshots(ctx: &Ctx) -> Result<(), VaultError> {
    if ctx.config.verified().facts().features.has_snapshots() {
        Ok(())
    } else {
        Err(VaultError::Failed(
            "this vault was made before snapshots and has none: ro_compat bit 1 is set by              `init`, and a later commit cannot add it (format 0 is a draft); make a new vault              and copy the data"
                .to_owned(),
        ))
    }
}

/// The entries of the snapshot tree of `opened`'s root, read through the real tree code.
fn read_set(backend: &dyn Backend, opened: &Opened) -> Result<Vec<SnapshotEntry>, VaultError> {
    set_of(backend, &opened.ctx.ring, &opened.root)
}

/// The entries of the snapshot tree of any verified root.
pub(crate) fn set_of(
    backend: &dyn Backend,
    ring: &EpochKeyring,
    root: &OpenedRoot,
) -> Result<Vec<SnapshotEntry>, VaultError> {
    let reader = VaultReader::open(
        backend,
        ring,
        TreeRoots::from(root),
        ReadMode::Uncached,
        None,
    )
    .map_err(|e| VaultError::damage("opening the trees", &e))?;
    reader
        .snapshot_entries(root.snapshot_set())
        .map_err(|e| VaultError::damage("snapshot set", &e))
}

/// The certified key for a record's signer: the certificate with `sign-root` of a device the
/// set lists (FS-76). Key IDs are compared in constant time (FS-15).
fn certified(ctx: &Ctx, signer: &KeyId) -> Result<CertifiedKey, FormatError> {
    let wanted = Hash32::try_from_bytes(*signer.as_bytes()).map_err(|_| FormatError::CertChain)?;
    let certificate = ctx
        .certificates
        .iter()
        .find(|c| Hash32::try_from_bytes(*c.key().key_id().as_bytes()).is_ok_and(|id| id == wanted))
        .ok_or(FormatError::CertChain)?;
    let signer = certificate.snapshot_signer(&ctx.vault_id)?;
    if !ctx
        .set
        .facts()
        .devices
        .iter()
        .any(|d| d.device_id == signer.device_id)
    {
        return Err(FormatError::CertChain);
    }
    Ok(CertifiedKey {
        key: signer.key,
        device_id: signer.device_id,
    })
}

/// A record read from the store and checked against the entry that lists it: its hash (before
/// anything is decoded), then its signature and body (FS-93), then that its number, time and pin
/// are the entry's, then that its signer was still a signer at the root it names.
pub(crate) fn record_of(
    backend: &dyn Backend,
    ctx: &Ctx,
    entry: &SnapshotEntry,
) -> Result<SnapshotRecord, VaultError> {
    let key = StoreKey::Snapshot(entry.seq);
    let file = backend
        .get(
            &key,
            ByteRange::prefix(RECORD_FILE_LIMIT as u64 + 1),
            ReadMode::Uncached,
        )
        .map_err(|e| VaultError::damage("snapshot record", &e))?;
    if record_hash(&file) != entry.record_hash {
        return Err(VaultError::damage("snapshot record", &FormatError::Binding));
    }
    let record = SnapshotRecord::open(&file, &ctx.vault_id, |id| certified(ctx, id))
        .map_err(|e| VaultError::damage("snapshot record", &e))?;
    if record.seq != entry.seq
        || record.created_at != entry.created_at
        || record.pinned != entry.pinned
    {
        return Err(VaultError::damage("snapshot record", &FormatError::Binding));
    }
    // A device revoked at a root signs nothing that names that root or a later one.
    let revoked = ctx
        .set
        .facts()
        .devices
        .iter()
        .find(|d| d.device_id == record.device_id)
        .is_some_and(|d| {
            d.status != DeviceStatus::Active
                && record.root_seq >= d.revoked_at.map_or(1, RootSeq::get)
        });
    if revoked {
        return Err(VaultError::damage("snapshot record", &FormatError::Revoked));
    }
    Ok(record)
}

fn info_of(record: &SnapshotRecord) -> SnapshotInfo {
    SnapshotInfo {
        seq: record.seq.get(),
        root_seq: record.root_seq,
        created_at: record.created_at,
        pinned: record.pinned,
    }
}

/// The snapshots the newest root lists, each record read and verified.
///
/// # Errors
///
/// [`VaultError`]: damage in the set or a record.
pub fn list(backend: &dyn Backend, opened: &Opened) -> Result<Vec<SnapshotInfo>, VaultError> {
    read_set(backend, opened)?
        .iter()
        .map(|entry| {
            let record = record_of(backend, &opened.ctx, entry)?;
            if record.root_seq > opened.root.root_seq().get() {
                return Err(VaultError::damage(
                    "snapshot record",
                    &FormatError::Rollback,
                ));
            }
            Ok(info_of(&record))
        })
        .collect()
}

/// The highest snapshot number any record file of the store has: record files are never
/// deleted, so a pruned number is not given again (FS-92, v0.53).
fn highest_stored(backend: &dyn Backend) -> Result<u64, VaultError> {
    let mut highest = 0;
    backend
        .list(StorePrefix::Snapshots, &mut |entry| {
            if let ListEntry::File {
                key: StoreKey::Snapshot(seq),
                ..
            } = entry
            {
                highest = highest.max(seq.get());
            }
            ControlFlow::Continue(())
        })
        .map_err(|e| VaultError::failed("listing snapshots", &e))?;
    Ok(highest)
}

fn draft(details: Result<Vec<u8>, FormatError>) -> Result<Draft, VaultError> {
    Ok(Draft {
        kind: KIND_SNAPSHOT,
        details: details.map_err(|e| VaultError::failed("log details", &e))?,
    })
}

/// Takes a snapshot of the current root, and logs it in the same commit. `pinned` is a freeze's:
/// retention never prunes it.
///
/// # Errors
///
/// [`VaultError`]: a vault with no snapshots, a full set, or a failed commit; nothing is
/// changed when it fails (a record that was written stays as an orphan that nothing names).
pub fn create(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    pinned: bool,
) -> Result<SnapshotInfo, VaultError> {
    need_snapshots(&opened.ctx)?;
    let mut entries = read_set(backend, opened)?;
    if entries.len() >= crypthix_core::root::MAX_SNAPSHOTS {
        return Err(VaultError::Failed(
            "the vault lists the most snapshots it may; prune some first".to_owned(),
        ));
    }
    let highest = entries
        .iter()
        .map(|e| e.seq.get())
        .max()
        .unwrap_or(0)
        .max(highest_stored(backend)?);
    let seq = highest
        .checked_add(1)
        .and_then(|n| SnapshotSeq::try_new(n).ok())
        .ok_or_else(|| VaultError::Failed("snapshot numbers are used up".to_owned()))?;
    let record = SnapshotRecord {
        vault_id: opened.ctx.vault_id,
        seq,
        root_seq: opened.root.root_seq().get(),
        root_hash: *opened.root.root_hash(),
        created_at: now,
        device_id: opened.ctx.device_id,
        pinned,
    };
    let file = seal_record(&record, &opened.ctx.signer)
        .map_err(|e| VaultError::failed("snapshot record", &e))?;
    let key = StoreKey::Snapshot(seq);
    let put = backend
        .put(&key, &file, PutMode::IfAbsent)
        .map_err(|e| VaultError::failed("writing the snapshot record", &e))?;
    // Read back what the store holds: a name already taken, or a store that lost the file, is a
    // refusal, never a snapshot that names nothing.
    let back = backend
        .get(
            &key,
            ByteRange::prefix(RECORD_FILE_LIMIT as u64 + 1),
            ReadMode::Uncached,
        )
        .map_err(|e| VaultError::failed("reading the snapshot record back", &e))?;
    if back != file {
        let why = if put == PutOutcome::AlreadyExists {
            "the record's name is taken by another file"
        } else {
            "the record read back is not the record written"
        };
        return Err(VaultError::Failed(why.to_owned()));
    }
    entries.push(SnapshotEntry {
        seq,
        record_hash: record_hash(&file),
        created_at: now,
        pinned,
    });
    let log = draft(snapshot_create_details(seq.get(), record.root_seq, pinned))?;
    let landed = flow::commit_extras(
        opened,
        lock,
        backend,
        fs,
        Vec::<Change<'static>>::new(),
        now,
        vec![log],
        Extras::Snapshots(&entries),
    )?;
    advance(opened, landed);
    Ok(info_of(&record))
}

/// Prunes the snapshots the policy no longer keeps (never a pinned one, never one dated after
/// `now`) and logs it in the same commit. No commit is made when nothing is to be pruned.
/// Returns the numbers pruned; their record files stay in the store.
///
/// # Errors
///
/// [`VaultError`].
pub fn prune(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    policy: Policy,
) -> Result<Vec<u64>, VaultError> {
    need_snapshots(&opened.ctx)?;
    let entries = read_set(backend, opened)?;
    // Retention decides by the times of verified records, never by the set's copy alone.
    let mut facts = Vec::with_capacity(entries.len());
    for entry in &entries {
        let record = record_of(backend, &opened.ctx, entry)?;
        facts.push((record.seq, record.created_at, record.pinned));
    }
    let gone = plan_prune(&facts, now, policy);
    if gone.is_empty() {
        return Ok(Vec::new());
    }
    let kept: Vec<SnapshotEntry> = entries
        .into_iter()
        .filter(|entry| !gone.contains(&entry.seq))
        .collect();
    let numbers: Vec<u64> = gone.iter().map(|seq| seq.get()).collect();
    let mut logs = Vec::new();
    for chunk in numbers.chunks(MAX_PRUNED_PER_ENTRY) {
        logs.push(draft(snapshot_prune_details(chunk))?);
    }
    let landed = flow::commit_extras(
        opened,
        lock,
        backend,
        fs,
        Vec::<Change<'static>>::new(),
        now,
        logs,
        Extras::Snapshots(&kept),
    )?;
    advance(opened, landed);
    Ok(numbers)
}

/// The snapshot a restore reads, from a number or a time.
fn resolve(snapshots: &[SnapshotInfo], at: At) -> Result<SnapshotInfo, VaultError> {
    let found = match at {
        At::Seq(seq) => snapshots.iter().find(|s| s.seq == seq),
        At::Time(time) => snapshots
            .iter()
            .filter(|s| s.created_at <= time)
            .max_by_key(|s| (s.created_at, s.seq)),
    };
    found.copied().ok_or_else(|| {
        VaultError::NotFound(
            "NotFound: no such snapshot (list them with `snapshot list`)".to_owned(),
        )
    })
}

/// A snapshot's root, opened: the file must have the hash the record names, and passes every
/// check of a root (FS-79) except monotonicity, which is for the newest root.
fn snapshot_root(
    backend: &dyn Backend,
    opened: &Opened,
    record: &SnapshotRecord,
) -> Result<(OpenedRoot, EpochKeyring), VaultError> {
    let seq =
        RootSeq::try_new(record.root_seq).map_err(|e| VaultError::damage("snapshot record", &e))?;
    let file = backend
        .get(
            &StoreKey::Root(seq),
            ByteRange::prefix(ROOT_READ),
            ReadMode::Uncached,
        )
        .map_err(|e| VaultError::damage("the snapshot's root", &e))?;
    if hash::hash(HashLabel::RootChain, &file) != record.root_hash {
        return Err(VaultError::damage(
            "the snapshot's root",
            &FormatError::Binding,
        ));
    }
    let ctx = &opened.ctx;
    let (root, _checked) = verify_root(
        &file,
        seq,
        &ctx.unlocked,
        &ctx.config,
        &ctx.set,
        &ctx.certificates,
        &LastAccepted::Nothing,
    )?;
    let ring = epoch_keyring(&ctx.unlocked, &root)?;
    Ok((root, ring))
}

/// What a restore does to one path.
#[derive(Debug)]
enum Op {
    Remove(Vec<u8>),
    Directory(Vec<u8>),
    Link(Vec<u8>, Vec<u8>),
    File(Vec<u8>, crypthix_core::index::FileEntry),
}

type Entries = BTreeMap<Vec<u8>, EntryKind>;

fn entries_in(reader: &VaultReader<'_>, scope: &[u8]) -> Result<Entries, VaultError> {
    let mut out = Entries::new();
    let read = |e: crypthix_core::error::ReadError| VaultError::damage("index", &e);
    if !scope.is_empty()
        && let Some(entry) = reader.entry(scope).map_err(read)?
    {
        out.insert(scope.to_vec(), entry.kind().clone());
    }
    for entry in reader.below(scope).map_err(read)? {
        out.insert(entry.path().as_bytes().to_vec(), entry.kind().clone());
    }
    Ok(out)
}

/// The changes that make `current` what `snapshot` is, inside one scope: removals first, deepest
/// path first, then what the snapshot has that the tree lacks or has otherwise, shallowest
/// first. An entry that is the same in both (the same object, version and manifest) is left.
fn plan(snapshot: &Entries, current: &Entries) -> Vec<Op> {
    let mut ops = Vec::new();
    for (path, now) in current.iter().rev() {
        let keep = match (snapshot.get(path), now) {
            (Some(EntryKind::Directory), EntryKind::Directory) => true,
            (Some(EntryKind::File(then)), EntryKind::File(is)) => then.class == is.class,
            _ => false,
        };
        if !keep {
            ops.push(Op::Remove(path.clone()));
        }
    }
    for (path, then) in snapshot {
        if current.get(path) == Some(then) {
            continue;
        }
        ops.push(match then {
            EntryKind::Directory => Op::Directory(path.clone()),
            EntryKind::Symlink(target) => Op::Link(path.clone(), target.as_bytes().to_vec()),
            EntryKind::File(file) => Op::File(path.clone(), *file),
            _ => continue,
        });
    }
    ops
}

/// Whether two file entries hold the same bytes and the same mode, compared a block at a time in
/// locked memory (the plaintext never sits in a growing buffer).
fn same_file(
    old: &VaultReader<'_>,
    current: &VaultReader<'_>,
    signers: &[ManifestSigner<'_>],
    then: &FileEntry,
    is: &FileEntry,
) -> Result<bool, VaultError> {
    fn open<'r>(
        reader: &'r VaultReader<'_>,
        entry: &FileEntry,
        signers: &[ManifestSigner<'_>],
    ) -> Result<ObjectRead<'r>, VaultError> {
        reader
            .open_file(entry, signers)
            .map_err(|e| VaultError::damage("opening the file", &e))
    }
    let (a, b) = (open(old, then, signers)?, open(current, is, signers)?);
    let (ma, mb) = (a.manifest(), b.manifest());
    if ma.plaintext_len != mb.plaintext_len || ma.fs_attrs != mb.fs_attrs || ma.class != mb.class {
        return Ok(false);
    }
    let (mut a, mut b) = (ChunkSource::new(a), ChunkSource::new(b));
    let buffer =
        || SecretBuf::try_zeroed(COMPARE_BLOCK).map_err(|e| VaultError::failed("buffer", &e));
    let (mut left, mut right) = (buffer()?, buffer()?);
    loop {
        let n = fill(&mut a, left.as_mut_slice())?;
        let m = fill(&mut b, right.as_mut_slice())?;
        if n != m || left.as_slice()[..n] != right.as_slice()[..m] {
            return Ok(false);
        }
        if n == 0 {
            return Ok(true);
        }
    }
}

/// Reads until `out` is full or the file ends; the count is below `out.len()` only at the end.
fn fill(source: &mut impl std::io::Read, out: &mut [u8]) -> Result<usize, VaultError> {
    let mut at = 0;
    while at < out.len() {
        let n = source
            .read(&mut out[at..])
            .map_err(|e| VaultError::damage("reading a file", &e))?;
        if n == 0 {
            break;
        }
        at += n;
    }
    Ok(at)
}

fn to_path(path: &[u8]) -> Result<IndexPath, VaultError> {
    IndexPath::try_new(path)
        .map_err(|e| VaultError::Usage(format!("a path the vault refuses: {e:?}")))
}

/// What a restore of `scope` changes in the vault's current tree to make it the snapshot's.
fn restore_ops(
    backend: &dyn Backend,
    opened: &Opened,
    old: &VaultReader<'_>,
    scope: &[u8],
) -> Result<Vec<Op>, VaultError> {
    let cache = PackCache::new(RESTORE_CACHE_BYTES);
    let current = VaultReader::open(
        backend,
        &opened.ctx.ring,
        TreeRoots::from(&opened.root),
        ReadMode::Cached,
        Some(&cache),
    )
    .map_err(|e| VaultError::damage("opening the trees", &e))?;
    let then = entries_in(old, scope)?;
    let is = entries_in(&current, scope)?;
    if then.is_empty() && is.is_empty() {
        return Err(VaultError::NotFound(
            "NotFound: no such path in the snapshot or the vault".to_owned(),
        ));
    }
    let signers = signers_of(opened)?;
    let mut kept = Vec::new();
    for op in plan(&then, &is) {
        // A file the tree holds again as a newer version is not a change when its bytes and mode
        // are the snapshot's: a second restore of the same snapshot is a no-op.
        if let Op::File(path, file) = &op
            && let Some(EntryKind::File(is_file)) = is.get(path)
            && same_file(old, &current, &signers, file, is_file)?
        {
            continue;
        }
        kept.push(op);
    }
    Ok(kept)
}

/// Restores a file, a folder or the whole vault from a snapshot, in one new commit on top of the
/// newest root, with the Snapshot entry of the log in the same commit. What the snapshot lacks
/// inside the scope is removed too, so the scope ends as the snapshot had it. A whole-vault
/// restore first keeps the current tree as a pinned snapshot (its own commit). No commit is made
/// when the scope already matches.
///
/// # Errors
///
/// [`VaultError`]: no such snapshot or path (`NotFound`), a record or root that does not verify
/// (`Damage`), or a failed commit; the vault is as it was, apart from the safety snapshot.
pub fn restore(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    at: At,
    scope: RestoreScope<'_>,
) -> Result<Restored, VaultError> {
    let scope_bytes: Vec<u8> = match scope {
        RestoreScope::All => Vec::new(),
        RestoreScope::Path(path) => {
            to_path(path.as_bytes())?;
            path.as_bytes().to_vec()
        }
    };
    let snapshots = list(backend, opened)?;
    let wanted = resolve(&snapshots, at)?;
    let entry = read_set(backend, opened)?
        .into_iter()
        .find(|e| e.seq.get() == wanted.seq)
        .ok_or_else(|| VaultError::Failed("the snapshot left the set".to_owned()))?;
    let record = record_of(backend, &opened.ctx, &entry)?;
    let (old_root, old_ring) = snapshot_root(backend, opened, &record)?;
    let cache = PackCache::new(RESTORE_CACHE_BYTES);
    let old = VaultReader::open(
        backend,
        &old_ring,
        TreeRoots::from(&old_root),
        ReadMode::Cached,
        Some(&cache),
    )
    .map_err(|e| VaultError::damage("opening the snapshot's trees", &e))?;
    let ops = restore_ops(backend, opened, &old, &scope_bytes)?;
    if ops.is_empty() {
        return Ok(Restored {
            root_seq: None,
            changes: 0,
            pre_snapshot: None,
        });
    }
    // The tree about to be replaced is kept first. It is pinned, so retention never takes it:
    // the data a mistaken restore replaced stays until a protected deletion (E17).
    let pre_snapshot = if scope == RestoreScope::All {
        Some(create(opened, lock, backend, fs, now, true)?.seq)
    } else {
        None
    };
    let changes = ops.len() as u64;
    let log = draft(snapshot_restore_details(
        wanted.seq,
        scope == RestoreScope::All,
        changes,
    ))?;
    let landed = {
        let signers = signers_of(opened)?;
        let mut built: Vec<Change<'_>> = Vec::with_capacity(ops.len());
        for op in ops {
            built.push(match op {
                Op::Remove(path) => Change::Remove(to_path(&path)?),
                Op::Directory(path) => Change::MakeDirectory(to_path(&path)?),
                Op::Link(path, target) => Change::PutSymlink {
                    path: to_path(&path)?,
                    target: crypthix_core::index::SymlinkTarget::try_new(&target)
                        .map_err(|e| VaultError::failed("link target", &e))?,
                },
                Op::File(path, file) => {
                    let read = old
                        .open_file(&file, &signers)
                        .map_err(|e| VaultError::damage("opening the file", &e))?;
                    let fs_attrs = read.manifest().fs_attrs;
                    Change::PutFile {
                        path: to_path(&path)?,
                        class: file.class,
                        source: Box::new(ChunkSource::new(read)),
                        fs_attrs,
                    }
                }
            });
        }
        flow::commit_extras(
            opened,
            lock,
            backend,
            fs,
            built,
            now,
            vec![log],
            Extras::None,
        )?
    };
    let root_seq = landed.root.root_seq().get();
    advance(opened, landed);
    Ok(Restored {
        root_seq: Some(root_seq),
        changes,
        pre_snapshot,
    })
}

impl crate::held::HeldVault {
    /// The snapshots the vault lists, each record verified.
    ///
    /// # Errors
    ///
    /// [`VaultError`].
    pub fn snapshot_list(&self) -> Result<Vec<SnapshotInfo>, VaultError> {
        self.check_current()?;
        list(&self.backend, &self.opened)
    }

    /// Takes a snapshot of the current root; `pinned` for a freeze's.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; the vault stays as it was when it fails.
    pub fn snapshot_create(&mut self, now: u64, pinned: bool) -> Result<SnapshotInfo, VaultError> {
        self.check_current()?;
        let result = create(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            pinned,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// Takes a pinned snapshot, which retention never prunes: the snapshot of a freeze (E17).
    /// Nothing calls it yet.
    ///
    /// # Errors
    ///
    /// As [`crate::held::HeldVault::snapshot_create`].
    pub fn snapshot_pin(&mut self, now: u64) -> Result<SnapshotInfo, VaultError> {
        self.snapshot_create(now, true)
    }

    /// Prunes the snapshots `policy` no longer keeps; returns their numbers.
    ///
    /// # Errors
    ///
    /// [`VaultError`].
    pub fn snapshot_prune(&mut self, now: u64, policy: Policy) -> Result<Vec<u64>, VaultError> {
        self.check_current()?;
        let result = prune(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            policy,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// Restores a file, a folder or the whole vault from a snapshot, in a new commit.
    ///
    /// # Errors
    ///
    /// [`VaultError`].
    pub fn snapshot_restore(
        &mut self,
        now: u64,
        at: At,
        scope: RestoreScope<'_>,
    ) -> Result<Restored, VaultError> {
        self.check_current()?;
        let result = restore(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            at,
            scope,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }
}

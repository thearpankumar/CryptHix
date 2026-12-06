//! Snapshot operations of an open vault (E11, format spec 14.1): create, list, prune by the
//! retention policy, pin, and point-in-time restore of a file, a folder or the whole vault.
//!
//! A snapshot is a signed record (`snapshots/<seq>.chx`) that names one root, and one entry of
//! the root's snapshot tree; both are written by a commit that also appends the Snapshot entry
//! of the genome log (FS-87, FS-88), so a snapshot costs the same for any vault. A restore is a
//! new commit on top of the newest root: history is never rewritten.

use std::collections::BTreeMap;
use std::io::{self, Read};

use crypthix_core::index::{EntryKind, FileEntry, IndexPath};
use crypthix_core::manifest::{FsAttrs, ManifestSigner};
use crypthix_core::read::{ObjectRead, TreeRoots, VaultReader};
use crypthix_core::root::{DeviceStatus, OpenedRoot};
use crypthix_core::table::{EpochKeyring, PackCache, SnapshotEntry};
use crypthix_core::write::{Change, WriterLimits};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::secure_mem::SecretBuf;
use crypthix_log::{
    Draft, KIND_SNAPSHOT, MAX_PRUNED_PER_ENTRY, snapshot_create_details, snapshot_prune_details,
    snapshot_restore_details,
};
use crypthix_snapshot::{
    CertifiedKey, MAX_PINNED, Policy, RECORD_FILE_LIMIT, SnapshotRecord, plan_prune_except,
    record_hash, seal_record,
};
use crypthix_store::{Fs, WriterLock};
use crypthix_types::backend::{Backend, ByteRange, PutMode, PutOutcome, ReadMode};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{KeyId, RootSeq, SnapshotSeq};
use crypthix_types::registry::{Features, SnapshotOrigin};
use crypthix_types::store_key::StoreKey;

use crate::error::VaultError;
use crate::flow::{self, Extras};
use crate::fs::ChunkSource;
use crate::read::signers_of;
use crate::session::{Ctx, Opened, read_root};

/// The gap the hourly snapshot keeps, in seconds.
const HOURLY_GAP: u64 = 3600;
/// The block a file comparison reads from each side.
const COMPARE_BLOCK: usize = 64 << 10;
/// The bytes of verified packs one restore keeps.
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
    /// Who made it: the timer, a pin (never pruned) or a user.
    pub origin: SnapshotOrigin,
}

impl std::fmt::Display for SnapshotInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let days = i64::try_from(self.created_at / 86_400).unwrap_or(0);
        let rest = self.created_at % 86_400;
        // The civil date of a day count (Howard Hinnant's algorithm), in UTC.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + era * 400 + i64::from(month <= 2);
        write!(
            f,
            "snapshot {}  root {}  {year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
            self.seq,
            self.root_seq,
            rest / 3600,
            rest % 3600 / 60,
            rest % 60
        )?;
        match self.origin {
            SnapshotOrigin::Pin => f.write_str("  pinned"),
            SnapshotOrigin::Hand => f.write_str("  by hand"),
            _ => Ok(()),
        }
    }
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
    /// A file, or a folder and everything below it, made exactly what the snapshot had: what the
    /// snapshot lacks inside it is removed.
    Path(&'a str),
    /// As [`RestoreScope::Path`], but nothing is removed that the snapshot lacks: only what it
    /// has is put back. The daemon offers this one (the API has no delete, M-84).
    AddOnly(&'a str),
    /// The whole vault; the current tree is kept as a pinned snapshot first.
    All,
}

/// What the hourly call did: the snapshot it took and the numbers it pruned.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Hourly {
    /// The snapshot taken, when one was due.
    pub created: Option<SnapshotInfo>,
    /// The numbers pruned by the default policy in the same call.
    pub pruned: Vec<u64>,
}

/// What a restore did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Restored {
    /// The new root, or none when the tree already matched.
    pub root_seq: Option<u64>,
    /// How many changes the commit made.
    pub changes: u64,
    /// Entries the tree has and the snapshot lacks, left in place by [`RestoreScope::AddOnly`].
    pub left: u64,
    /// The snapshot of the current tree taken first (whole-vault restore only).
    pub pre_snapshot: Option<u64>,
}

fn need_bit(features: Features) -> Result<(), VaultError> {
    if features.has_snapshots() {
        Ok(())
    } else {
        Err(VaultError::Failed(
            "this vault was made before snapshots and has none: ro_compat bit 1 is set by \
             `init`, and a later commit cannot add it (format 0 is a draft); make a new vault \
             and copy the data"
                .to_owned(),
        ))
    }
}

pub(crate) fn need_snapshots(ctx: &Ctx) -> Result<(), VaultError> {
    need_bit(ctx.config.verified().facts().features)
}

/// The entries of the snapshot tree of `opened`'s root, read through the real tree code.
pub(crate) fn read_set(
    backend: &dyn Backend,
    opened: &Opened,
) -> Result<Vec<SnapshotEntry>, VaultError> {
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
/// anything is decoded), then its signature and body (FS-93), then that its number, time and origin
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
        || record.origin != entry.origin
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

pub(crate) fn info_of(record: &SnapshotRecord) -> SnapshotInfo {
    SnapshotInfo {
        seq: record.seq.get(),
        root_seq: record.root_seq,
        created_at: record.created_at,
        origin: record.origin,
    }
}

/// A record that verified against its entry (`record_of`) and names a root that exists: a
/// record that names a root newer than the newest one is `Rollback`.
pub(crate) fn verified(
    backend: &dyn Backend,
    opened: &Opened,
    entry: &SnapshotEntry,
) -> Result<SnapshotRecord, VaultError> {
    let record = record_of(backend, &opened.ctx, entry)?;
    if record.root_seq > opened.root.root_seq().get() {
        return Err(VaultError::damage(
            "snapshot record",
            &FormatError::Rollback,
        ));
    }
    Ok(record)
}

/// The snapshots the newest root lists, each record read and verified.
///
/// # Errors
///
/// [`VaultError`]: damage in the set or a record.
pub fn list(backend: &dyn Backend, opened: &Opened) -> Result<Vec<SnapshotInfo>, VaultError> {
    read_set(backend, opened)?
        .iter()
        .map(|entry| verified(backend, opened, entry).map(|record| info_of(&record)))
        .collect()
}

pub(crate) fn draft_of(details: Result<Vec<u8>, FormatError>) -> Result<Draft, VaultError> {
    Ok(Draft {
        kind: KIND_SNAPSHOT,
        details: details.map_err(|e| VaultError::failed("log details", &e))?,
    })
}

/// The most numbers one create skips: a name that is taken (the number of a pruned snapshot,
/// whose record file stays, or a file a hostile store planted) is skipped, so that a number is
/// never given twice and one planted name cannot stop every later create.
const MAX_TAKEN_NAMES: usize = crypthix_core::root::MAX_SNAPSHOTS + 1;

/// Writes the record of a snapshot of the current root and reads it back; the caller puts the
/// returned entry in the set it commits. `entries` is the set as it is now.
pub(crate) fn write_record(
    opened: &Opened,
    backend: &dyn Backend,
    entries: &[SnapshotEntry],
    now: u64,
    origin: SnapshotOrigin,
) -> Result<(SnapshotRecord, SnapshotEntry), VaultError> {
    if entries.len() >= crypthix_core::root::MAX_SNAPSHOTS {
        return Err(VaultError::Failed(format!(
            "the vault lists the most snapshots it may ({}); retention prunes the oldest ones",
            crypthix_core::root::MAX_SNAPSHOTS
        )));
    }
    let pins = entries.iter().filter(|e| e.origin.is_pinned()).count();
    if origin.is_pinned() && pins as u64 >= MAX_PINNED {
        return Err(VaultError::Refused(format!(
            "the vault holds {MAX_PINNED} pinned snapshots, the most it keeps; retention never removes a pin, and removing one is a protected action (E17)"
        )));
    }
    let mut number = entries.iter().map(|e| e.seq.get()).max().unwrap_or(0);
    for _ in 0..MAX_TAKEN_NAMES {
        number = number
            .checked_add(1)
            .ok_or_else(|| VaultError::Failed("snapshot numbers are used up".to_owned()))?;
        let seq = SnapshotSeq::try_new(number)
            .map_err(|_| VaultError::Failed("snapshot numbers are used up".to_owned()))?;
        let record = SnapshotRecord {
            vault_id: opened.ctx.vault_id,
            seq,
            root_seq: opened.root.root_seq().get(),
            root_hash: *opened.root.root_hash(),
            created_at: now,
            device_id: opened.ctx.device_id,
            origin,
        };
        let file = seal_record(&record, &opened.ctx.signer)
            .map_err(|e| VaultError::failed("snapshot record", &e))?;
        let key = StoreKey::Snapshot(seq);
        let put = backend
            .put(&key, &file, PutMode::IfAbsent)
            .map_err(|e| VaultError::failed("writing the snapshot record", &e))?;
        if put == PutOutcome::AlreadyExists {
            continue;
        }
        // Read back what the store holds: a store that lost the file is a refusal, never a
        // snapshot that names nothing.
        let back = backend
            .get(
                &key,
                ByteRange::prefix(RECORD_FILE_LIMIT as u64 + 1),
                ReadMode::Uncached,
            )
            .map_err(|e| VaultError::failed("reading the snapshot record back", &e))?;
        if back != file {
            return Err(VaultError::Failed(
                "the record read back is not the record written".to_owned(),
            ));
        }
        let entry = SnapshotEntry {
            seq,
            record_hash: record_hash(&file),
            created_at: now,
            origin,
        };
        return Ok((record, entry));
    }
    Err(VaultError::Failed(
        "too many snapshot names are taken by files that no snapshot lists".to_owned(),
    ))
}

/// Takes a snapshot of the current root, and logs it in the same commit. `origin` says who made
/// it: a pin (a freeze's) is never pruned, and at most [`MAX_PINNED`] are held.
///
/// Creating, pruning and pinning are protected actions once the lock of E17 and the presence
/// checks of A14 exist; this function has no guard of its own, and a caller must not offer it
/// to a program without one.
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
    origin: SnapshotOrigin,
) -> Result<SnapshotInfo, VaultError> {
    need_snapshots(&opened.ctx)?;
    let mut entries = read_set(backend, opened)?;
    let (record, entry) = write_record(opened, backend, &entries, now, origin)?;
    entries.push(entry);
    let log = draft_of(snapshot_create_details(
        record.seq.get(),
        record.root_seq,
        origin,
    ))?;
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
    flow::advance(opened, landed);
    Ok(info_of(&record))
}

/// What a response of the playbook logs (A8): a summary of kind 8 whose operation says what was
/// done. Names programs and paths by hashes only (FS-84).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Response {
    /// One of the `OP_RESPONSE_*` codes.
    pub operation: u8,
    /// The program the response is about.
    pub program: [u8; 32],
    /// The hash of the path that raised it.
    pub path: [u8; 32],
    /// The program hashes of the tree.
    pub tree: Vec<[u8; 32]>,
}

/// What [`respond`] did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Responded {
    /// The pin the same commit made.
    pub pinned: Option<SnapshotInfo>,
    /// A pin was wanted and refused because the vault holds the most pins; the response is logged
    /// all the same.
    pub pin_refused: bool,
}

/// Logs a response of the playbook in one commit and, for a freeze, pins a snapshot in the same
/// commit (FS-87, FS-88). A pin past the cap is refused and said so (`pin_refused`), never
/// dropped silently; the log entry lands either way.
///
/// # Errors
///
/// [`VaultError`]; nothing changes when it fails.
pub fn respond(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    what: &Response,
    pin: bool,
) -> Result<Responded, VaultError> {
    let summary = |count: u64| -> Result<Draft, VaultError> {
        Ok(Draft {
            kind: crypthix_log::KIND_GUARD_ALERT,
            details: crypthix_log::DenySummary {
                program: what.program,
                path: what.path,
                operation: what.operation,
                count,
                since: now,
                until: now,
                tree: what.tree.clone(),
            }
            .encode()
            .map_err(|e| VaultError::failed("log details", &e))?,
        })
    };
    if pin {
        need_snapshots(&opened.ctx)?;
        let mut entries = read_set(backend, opened)?;
        match write_record(opened, backend, &entries, now, SnapshotOrigin::Pin) {
            Ok((record, entry)) => {
                entries.push(entry);
                let log = draft_of(snapshot_create_details(
                    record.seq.get(),
                    record.root_seq,
                    SnapshotOrigin::Pin,
                ))?;
                let landed = flow::commit_extras(
                    opened,
                    lock,
                    backend,
                    fs,
                    Vec::<Change<'static>>::new(),
                    now,
                    vec![log, summary(record.seq.get())?],
                    Extras::Snapshots(&entries),
                )?;
                flow::advance(opened, landed);
                return Ok(Responded {
                    pinned: Some(info_of(&record)),
                    pin_refused: false,
                });
            }
            Err(VaultError::Refused(_)) => {}
            Err(other) => return Err(other),
        }
    }
    let landed = flow::commit_with_entries(
        opened,
        lock,
        backend,
        fs,
        Vec::<Change<'static>>::new(),
        now,
        vec![summary(0)?],
    )?;
    flow::advance(opened, landed);
    Ok(Responded {
        pinned: None,
        pin_refused: pin,
    })
}

/// The log entries of one prune: its numbers, at most [`MAX_PRUNED_PER_ENTRY`] to an entry
/// (an entry's details are at most 4,096 bytes).
pub(crate) fn prune_drafts(numbers: &[u64]) -> Result<Vec<Draft>, VaultError> {
    numbers
        .chunks(MAX_PRUNED_PER_ENTRY)
        .map(|chunk| draft_of(snapshot_prune_details(chunk)))
        .collect()
}

/// Prunes the snapshots the policy no longer keeps (never a pinned one, never one dated after
/// `now`; a hand-made one only beyond the newest 20) and logs it in the same commit. No commit is made when nothing is to be pruned.
/// Returns the numbers pruned; their record files stay in the store.
///
/// Retention decides by the set's own entries, which the signed root commits to, and reads no
/// record: a snapshot whose record file is lost or damaged is still listed, and pruning is how
/// its place is freed (a hostile store that damages one record cannot stop retention). Pruning
/// is a protected action once E17 and A14 exist; see [`create`].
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
    let facts: Vec<_> = entries
        .iter()
        .map(|entry| (entry.seq, entry.created_at, entry.origin))
        .collect();
    let held: Vec<SnapshotSeq> = opened
        .root
        .snapshot_lock()
        .holds
        .iter()
        .map(|hold| hold.seq)
        .collect();
    let gone = plan_prune_except(&facts, now, policy, &held);
    if gone.is_empty() {
        return Ok(Vec::new());
    }
    let kept: Vec<SnapshotEntry> = entries
        .into_iter()
        .filter(|entry| !gone.contains(&entry.seq))
        .collect();
    let numbers: Vec<u64> = gone.iter().map(|seq| seq.get()).collect();
    let landed = flow::commit_extras(
        opened,
        lock,
        backend,
        fs,
        Vec::<Change<'static>>::new(),
        now,
        prune_drafts(&numbers)?,
        Extras::Snapshots(&kept),
    )?;
    flow::advance(opened, landed);
    Ok(numbers)
}

/// The key holder's hourly work: the prune by the retention in force first, then one snapshot
/// when no timer snapshot dated at or before `now` is less than an hour old. The prune decides
/// by `retention_now`, never later than `now` (the key holder's `RetentionClock`): the wall clock
/// alone would let a clock moved forward expire every snapshot at once, with no delay (M-32). The prune comes first so
/// that a full set is freed before a create is refused for it, and the due check reads only the
/// timer's own snapshots, so one made by hand never delays the timer. One snapshot per gap, so a
/// suspend of days makes one, not one for each missed hour. `None` when nothing was due, and for
/// a vault made before snapshots.
///
/// # Errors
///
/// [`VaultError`].
pub fn hourly(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    retention_now: u64,
) -> Result<Option<Hourly>, VaultError> {
    // A vault made before snapshots has none to take: nothing is due, and it is no error.
    if need_snapshots(&opened.ctx).is_err() {
        return Ok(None);
    }
    let policy = crate::lock::effective_policy(opened);
    let pruned = prune(opened, lock, backend, fs, retention_now.min(now), policy)?;
    // The set's own entries decide (the signed root commits to them); no record is read.
    let newest = read_set(backend, opened)?
        .iter()
        .filter(|entry| entry.origin == SnapshotOrigin::Timer)
        .map(|entry| entry.created_at)
        .filter(|created| *created <= now)
        .max();
    let due = newest.is_none_or(|created| now - created >= HOURLY_GAP);
    let created = if due {
        Some(create(
            opened,
            lock,
            backend,
            fs,
            now,
            SnapshotOrigin::Timer,
        )?)
    } else {
        None
    };
    if created.is_none() && pruned.is_empty() {
        return Ok(None);
    }
    Ok(Some(Hourly { created, pruned }))
}

/// The entry a restore reads, from a number or a time. Only the chosen entry's record is read
/// afterwards, so a damaged record of another snapshot does not stop a restore. A time is
/// compared with the entry's `created_at`, which the chosen record must repeat (`Binding`).
pub(crate) fn pick(entries: &[SnapshotEntry], at: At) -> Result<SnapshotEntry, VaultError> {
    let found = match at {
        At::Seq(seq) => entries.iter().find(|e| e.seq.get() == seq),
        At::Time(time) => entries
            .iter()
            .filter(|e| e.created_at <= time)
            .max_by_key(|e| (e.created_at, e.seq.get())),
    };
    found.copied().ok_or_else(|| {
        VaultError::NotFound(
            "NotFound: no such snapshot (list them with `snapshot list`)".to_owned(),
        )
    })
}

/// A snapshot's root, opened: the file must have the hash the record names, and passes every
/// check of a root (FS-79) except monotonicity, which is for the newest root.
pub(crate) fn snapshot_root(
    backend: &dyn Backend,
    opened: &Opened,
    record: &SnapshotRecord,
) -> Result<(OpenedRoot, EpochKeyring), VaultError> {
    let seq =
        RootSeq::try_new(record.root_seq).map_err(|e| VaultError::damage("snapshot record", &e))?;
    read_root(backend, &opened.ctx, seq, Some(&record.root_hash))
}

/// What a restore does to one path.
#[derive(Debug)]
pub(crate) enum Op {
    Remove(Vec<u8>),
    Directory(Vec<u8>),
    Link(Vec<u8>, Vec<u8>),
    File(Vec<u8>, FileEntry, Option<FsAttrs>),
}

pub(crate) type Entries = BTreeMap<Vec<u8>, EntryKind>;

pub(crate) fn entries_in(reader: &VaultReader<'_>, scope: &[u8]) -> Result<Entries, VaultError> {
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
fn plan(snapshot: &Entries, current: &Entries, remove_extras: bool) -> Vec<Op> {
    let mut ops = Vec::new();
    for (path, now) in current.iter().rev() {
        // Add-only: an entry the snapshot has no entry for stays; one it has differently is
        // still replaced.
        if !remove_extras && !snapshot.contains_key(path) {
            continue;
        }
        let keep = match (snapshot.get(path), now) {
            (Some(EntryKind::Directory), EntryKind::Directory) => true,
            (Some(EntryKind::File(then)), EntryKind::File(is)) => then.class == is.class,
            (Some(EntryKind::Symlink(then)), EntryKind::Symlink(is)) => then == is,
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
            EntryKind::File(file) => Op::File(path.clone(), *file, None),
            _ => continue,
        });
    }
    ops
}

/// Whether two file entries hold the same bytes and the same mode, compared a block at a time in
/// locked memory (the plaintext never sits in a growing buffer).
pub(crate) fn same_file(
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

pub(crate) fn to_path(path: &[u8]) -> Result<IndexPath, VaultError> {
    IndexPath::try_new(path)
        .map_err(|e| VaultError::Usage(format!("a path the vault refuses: {e:?}")))
}

/// A file of the snapshot, opened when the commit first reads it and closed at its end, so a
/// restore holds the manifest and keys of one file at a time and never those of every changed
/// file (FS-87: what a commit holds follows named limits, not the number of files).
pub(crate) struct LazyFile<'a, 'b, 'c> {
    reader: &'a VaultReader<'b>,
    entry: FileEntry,
    signers: &'a [ManifestSigner<'c>],
    open: Option<ChunkSource<'a>>,
    done: bool,
}

impl Read for LazyFile<'_, '_, '_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.done {
            return Ok(0);
        }
        if self.open.is_none() {
            let read = self
                .reader
                .open_file(&self.entry, self.signers)
                .map_err(|_| io::Error::other("the file did not verify"))?;
            self.open = Some(ChunkSource::new(read));
        }
        let n = match self.open.as_mut() {
            Some(source) => source.read(out)?,
            None => 0,
        };
        if n == 0 {
            self.open = None;
            self.done = true;
        }
        Ok(n)
    }
}

/// What a restore of `scope` changes in the vault's current tree to make it the snapshot's.
pub(crate) fn restore_ops(
    backend: &dyn Backend,
    opened: &Opened,
    old: &VaultReader<'_>,
    scope: &[u8],
    remove_extras: bool,
) -> Result<(Vec<Op>, u64), VaultError> {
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
    for op in plan(&then, &is, remove_extras) {
        let op = match op {
            Op::File(path, file, _) => {
                // A file the tree holds again as a newer version is not a change when its bytes
                // and mode are the snapshot's: a second restore of the same snapshot is a no-op.
                if let Some(EntryKind::File(is_file)) = is.get(&path)
                    && same_file(old, &current, &signers, &file, is_file)?
                {
                    continue;
                }
                // The mode and time come from the snapshot's manifest; the reader is dropped at
                // once, and the commit opens the file again when it reads it.
                let attrs = old
                    .open_file(&file, &signers)
                    .map_err(|e| VaultError::damage("opening the file", &e))?
                    .manifest()
                    .fs_attrs;
                Op::File(path, file, attrs)
            }
            other => other,
        };
        kept.push(op);
    }
    let left = if remove_extras {
        0
    } else {
        is.keys().filter(|path| !then.contains_key(*path)).count() as u64
    };
    Ok((kept, left))
}

/// Makes `ops` one commit on top of the newest root, with `logs` appended in the same commit and,
/// when the snapshot set changed, its new entries. A file is read from `old` when the commit
/// first needs it. Returns the new root's number.
#[expect(clippy::too_many_arguments, reason = "the parts of one commit")]
pub(crate) fn commit_ops(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    old: &VaultReader<'_>,
    ops: Vec<Op>,
    logs: Vec<Draft>,
    snapshots: Option<&[SnapshotEntry]>,
) -> Result<u64, VaultError> {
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
                Op::File(path, file, fs_attrs) => Change::PutFile {
                    path: to_path(&path)?,
                    class: file.class,
                    source: Box::new(LazyFile {
                        reader: old,
                        entry: file,
                        signers: &signers,
                        open: None,
                        done: false,
                    }),
                    fs_attrs,
                },
            });
        }
        let extras = snapshots.map_or(Extras::None, Extras::Snapshots);
        flow::commit_extras(opened, lock, backend, fs, built, now, logs, extras)?
    };
    let root_seq = landed.root.root_seq().get();
    flow::advance(opened, landed);
    Ok(root_seq)
}

/// Restores a file, a folder or the whole vault from a snapshot, in one new commit on top of the
/// newest root, with the Snapshot entry of the log in the same commit. What the snapshot lacks
/// inside the scope is removed too, so the scope ends as the snapshot had it. A whole-vault
/// restore also keeps the current tree as a pinned snapshot, in the same commit (so a restore
/// that fails leaves no snapshot behind, and one that lands leaves both). No commit is made
/// when the scope already matches.
///
/// Memory: the paths and index entries of the scope in the snapshot and in the tree are held
/// (the limit is that of the commit, `max_changes` changes, refused before anything is stored),
/// and the manifest and keys of one file at a time; the plaintext of a file is read in chunks.
/// The time follows the changed files. A restore is not measured against a large vault yet.
///
/// # Errors
///
/// [`VaultError`]: no such snapshot or path (`NotFound`), a record or root that does not verify
/// (`Damage`), too many changes, or a failed commit; the vault is as it was.
pub fn restore(
    opened: &mut Opened,
    lock: &WriterLock,
    backend: &dyn Backend,
    fs: &dyn Fs,
    now: u64,
    at: At,
    scope: RestoreScope<'_>,
) -> Result<Restored, VaultError> {
    need_snapshots(&opened.ctx)?;
    let scope_bytes: Vec<u8> = match scope {
        RestoreScope::All => Vec::new(),
        RestoreScope::Path(path) | RestoreScope::AddOnly(path) => {
            to_path(path.as_bytes())?;
            path.as_bytes().to_vec()
        }
    };
    let remove_extras = !matches!(scope, RestoreScope::AddOnly(_));
    let mut entries = read_set(backend, opened)?;
    let wanted = pick(&entries, at)?;
    let record = verified(backend, opened, &wanted)?;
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
    let (ops, left) = restore_ops(backend, opened, &old, &scope_bytes, remove_extras)?;
    if ops.is_empty() {
        return Ok(Restored {
            root_seq: None,
            changes: 0,
            left,
            pre_snapshot: None,
        });
    }
    let most = WriterLimits::DEFAULT.max_changes;
    if ops.len() > most {
        return Err(VaultError::Refused(format!(
            "the restore would make {} changes and one commit takes at most {most}; restore a \
             folder at a time",
            ops.len()
        )));
    }
    let changes = ops.len() as u64;
    let mut logs = Vec::new();
    // The tree about to be replaced is kept in the same commit, pinned, so retention never
    // takes it: the data a mistaken restore replaced stays until a protected deletion (E17).
    let pre_snapshot = if scope == RestoreScope::All {
        let (kept, entry) = write_record(opened, backend, &entries, now, SnapshotOrigin::Pin)?;
        entries.push(entry);
        logs.push(draft_of(snapshot_create_details(
            kept.seq.get(),
            kept.root_seq,
            SnapshotOrigin::Pin,
        ))?);
        Some(kept.seq.get())
    } else {
        None
    };
    logs.push(draft_of(snapshot_restore_details(
        wanted.seq.get(),
        scope == RestoreScope::All,
        changes,
    ))?);
    let extras = if pre_snapshot.is_some() {
        Some(entries.as_slice())
    } else {
        None
    };
    let root_seq = commit_ops(opened, lock, backend, fs, now, &old, ops, logs, extras)?;
    Ok(Restored {
        root_seq: Some(root_seq),
        changes,
        left,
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

    /// Takes a snapshot of the current root: `Hand` for a user's, `Pin` for a freeze's.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; the vault stays as it was when it fails.
    pub fn snapshot_create(
        &mut self,
        now: u64,
        origin: SnapshotOrigin,
    ) -> Result<SnapshotInfo, VaultError> {
        self.check_current()?;
        let result = create(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            origin,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// Logs a response of the playbook and, for a freeze, pins a snapshot in the same commit, see
    /// [`respond`].
    ///
    /// # Errors
    ///
    /// [`VaultError`]; the vault stays as it was when it fails.
    pub fn respond(
        &mut self,
        now: u64,
        what: &Response,
        pin: bool,
    ) -> Result<Responded, VaultError> {
        self.check_current()?;
        let result = respond(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            what,
            pin,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// Applies the responses the decider asks for, in order, each logged in a commit of its own
    /// (M-31): the first freeze of the batch pins a snapshot, the later ones are logged without
    /// one (a flood of freezes cannot fill the pins, M-30), an emergency rotation runs the KEK
    /// rotation of E7 first and is logged after it, a throttle is logged. A response whose effect
    /// the key holder does not apply (a revocation) is skipped and never logged, so no entry says
    /// what did not happen. Stops at the first failure.
    ///
    /// # Errors
    ///
    /// [`VaultError`] of the first response that failed; the ones before it landed.
    pub fn apply_responses(
        &mut self,
        now: u64,
        list: &[Response],
    ) -> Result<Vec<Responded>, VaultError> {
        let mut pin = true;
        let mut done = Vec::new();
        for what in list {
            let freeze = matches!(
                what.operation,
                crypthix_log::OP_RESPONSE_FREEZE_TREE | crypthix_log::OP_RESPONSE_FREEZE_VAULT
            );
            match what.operation {
                crypthix_log::OP_RESPONSE_ROTATE => {
                    self.rotate(now)?;
                }
                crypthix_log::OP_RESPONSE_THROTTLE => {}
                _ if freeze => {}
                _ => continue,
            }
            let responded = self.respond(now, what, freeze && pin)?;
            pin &= responded.pinned.is_none() && !responded.pin_refused;
            done.push(responded);
        }
        Ok(done)
    }

    /// The key holder's hourly work, see [`hourly`].
    ///
    /// # Errors
    ///
    /// As [`crate::held::HeldVault::snapshot_create`].
    pub fn snapshot_hourly(
        &mut self,
        now: u64,
        retention_now: u64,
    ) -> Result<Option<Hourly>, VaultError> {
        self.check_current()?;
        let result = hourly(
            &mut self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            now,
            retention_now,
        );
        if let Err(error) = &result {
            self.note(error);
        }
        result
    }

    /// The newest time the signed root holds, Unix seconds: what the key holder's retention
    /// clock starts from.
    #[must_use]
    pub fn newest_signed_at(&self) -> u64 {
        self.opened.root.verified().issued_at()
    }

    /// Takes a pinned snapshot, which retention never prunes: the snapshot of a freeze (E17).
    /// Nothing calls it yet. At most [`MAX_PINNED`] are held; the next is refused.
    ///
    /// # Errors
    ///
    /// As [`crate::held::HeldVault::snapshot_create`].
    pub fn snapshot_pin(&mut self, now: u64) -> Result<SnapshotInfo, VaultError> {
        self.snapshot_create(now, SnapshotOrigin::Pin)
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

#[cfg(test)]
#[path = "snapshot_tests.rs"]
pub(crate) mod tests;

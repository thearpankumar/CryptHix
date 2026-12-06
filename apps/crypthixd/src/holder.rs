//! The key-holder process (M-29, T-74).
//!
//! It is the only process that holds a key. It never reads a caller's bytes: its input is the
//! fixed binary messages of [`crypthix_api::internal`], from a front process that parsed and
//! admitted the caller, and descriptors the front checked; and, for a mounted vault, the fixed
//! binary messages of [`crypthix_api::vault_channel`] from the mount process, which parses the
//! kernel's file-system protocol (this process has no code path that does). It holds no
//! capability, never forks (so no key can reach a child without `exec`), and exits when its
//! control channel closes, so keys do not outlive the daemon.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crypthix_api::admin_channel::Answer;
use crypthix_api::admin_channel::{AdminAsk, AdminReply, ApiTouch, DAEMON_PROCESSES, ProcessCheck};
use crypthix_api::fds::{MAX_REQUEST_FDS, recv_frame, send_frame};
use crypthix_api::frame::FrameError;
use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME, MAX_TEXT};
use crypthix_api::presence::{Attempt, PolkitSubject, PresenceGate, run_attempt};
use crypthix_api::request::{ErrorCode, Field, Request, RollbackMode, RollbackScope, SnapshotAt};
use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_crypto::hash;
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::secure_mem;
use crypthix_crypto::wipe::{wipe, wipe_string};
use crypthix_keys::Credential;
use crypthix_log::TaintSet;
use crypthix_types::id::VaultId;
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::error::VaultError;
use crypthix_vault::held::{HeldVault, PutJob, Rotated, Summary};
use crypthix_vault::lock::RetentionClock;
use crypthix_vault::session::parse_hex16;
use crypthix_vault::snapshot::{At, RestoreScope, SnapshotInfo};

use crate::layout::{LayoutError, StoreRoot};
use crypthix_fs::vault_backend::SharedVault;
use crypthix_hardening::bpf::status::STATUS_FILE;
use crypthix_hardening::bpf::watch::{Look, Watch};

use crypthix_api::request::Offer as ApiOffer;

use crate::approve::{self, Decider, Offer, Who};
use crate::holder_admin::{self, AdminLink, Clocks, VaultLedger};
use crate::holder_incident;
use crate::holder_rollback;
use crate::holder_tpm;
use crate::mode::{GuardView, read_guard};
use crate::mount::{self, Mounted, Mounter};
use crate::startup;

/// The most puts one commit takes (the memory of a commit grows with its files).
pub const MAX_GROUP: usize = 64;

/// How long an open waits for the vault's writer lock.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// The newest entries of the genome log that an answer lists (a line is about 130 bytes and an
/// answer string holds 4,096); the whole chain is checked whatever this is.
const LOG_LINES: usize = 20;

/// What the front sends on the control channel with a session's socket.
pub const SESSION_MARKER: &[u8] = b"s";
/// What the front sends on the control channel, once, with the channel to the mount process.
pub const MOUNT_MARKER: &[u8] = b"m";

/// The front's one message that carries the channel to the notifier (M4).
pub const NOTIFY_MARKER: &[u8] = b"n";

/// The longest credential, in bytes, without the line ends a script adds after it.
pub const MAX_SECRET: usize = 1024;
/// The most bytes read from a credential pipe, line ends included.
const MAX_READ: usize = 4096;

enum Cmd {
    Put {
        path: String,
        job: PutJob,
        reply: Sender<HolderReply>,
    },
    Get {
        path: String,
        sink: File,
        reply: Sender<HolderReply>,
    },
    Verify(Sender<HolderReply>),
    // An answer to a prompt: a protected action the owner thread takes, since it holds the vault
    // that the passphrase is checked against and the log is written to (A3, A14).
    Approve(ApproveCmd),
    // A review of an agent's changes: presence, then a signed entry, then the taint is cleared
    // (M-24).
    Review(ApproveCmd),
    // `[[agent]]` tables for the policy: presence, a signed policy change, then the file (U1, A14).
    AgentAdd(ApproveCmd, Vec<u8>),
    // Lifts a freeze of the response playbook: presence, a signed entry, then the freeze ends
    // (A8, W29). The scope is a tree's hash, or none for the vault.
    GuardUnfreeze(ApproveCmd, Option<[u8; 32]>),
    // A new `guard.toml`: presence, a signed entry with its hash, then the file (A8).
    GuardConfig(ApproveCmd, Vec<u8>),
    // Takes back a standing approval: a signed policy change that needs no presence (A5, A14).
    Revoke(RevokeCmd),
    Log(Sender<HolderReply>),
    Rotate(Sender<HolderReply>),
    // A snapshot request (E11): list, create, or restore a file or folder.
    Snapshot(SnapshotJob, Sender<HolderReply>),
    // A restore of the whole vault, which needs presence (E11, A14).
    RestoreAll(RestoreAllCmd),
    // A rollback after an attack: a dry run needs no presence, the real one does (U3, A14).
    Rollback(holder_rollback::RollbackCmd),
    // The incident list, one incident, or a close with presence (A15).
    Incident(holder_incident::IncidentCmd),
    // A delete, an unpin or a retention change (E17): presence when it is a protected action.
    Protected(ProtectedCmd),
    // The vault's TPM slot: its state, or a protected change (O3).
    Tpm(holder_tpm::TpmCmd),
    // The list of notice destinations, a protected change of it, or a test notice (M4).
    #[cfg(feature = "webhooks")]
    Notify(crate::holder_notify::NotifyCmd),
    Lock(Sender<HolderReply>),
    // The vault itself, for the thread that serves a mount: the owner thread and that thread
    // take turns on it through the lock.
    Vault(Sender<SharedVault>),
}

/// What a snapshot request asks the owner thread to do. There is no pin and no prune here: they
/// are not requests (E11, A14, E17), and a whole-vault restore is [`RestoreAllCmd`].
enum SnapshotJob {
    List,
    Create,
    Restore { path: String, at: SnapshotAt },
    // The pending changes and the retention in force (E17).
    Pending,
    // A cancel needs no presence (E17).
    Cancel { id: u64 },
}

/// What a protected snapshot-lock request changes (E17).
#[derive(Clone, Copy)]
enum LockChange {
    Delete(u64),
    Unpin(u64),
    Retention {
        hourly: u64,
        daily: u64,
        weekly: u64,
    },
    /// An exception for the program with this hash (A16): the guard's, but the same gate.
    GuardException([u8; 32]),
}

/// A protected request of the snapshot lock with the presence that goes with it: the passphrase
/// from a pipe, or the calling process for polkit. A retention change that keeps more is
/// tightening and takes no presence.
struct ProtectedCmd {
    uid: u32,
    now_ms: u64,
    change: LockChange,
    polkit: Option<PolkitSubject>,
    credential: Option<Secret>,
    reply: Sender<HolderReply>,
}

/// A hash of `bytes` under a tag: the tag, a zero byte, the bytes. The key holder reaches no
/// policy code, so the tagged hash is made here, with the same shape as the others.
pub(crate) fn tagged_hash(tag: &str, bytes: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(tag.len() + 1 + bytes.len());
    input.extend_from_slice(tag.as_bytes());
    input.push(0);
    input.extend_from_slice(bytes);
    *hash::hash(HashLabel::File, &input).as_bytes()
}

/// The action hash of a protected change of the snapshot lock: the kind and the target (the
/// snapshot number or the three windows), so a verdict of polkit holds for that one change and
/// not for another of its kind (M-74, M-5: the approval names what it approves).
fn lock_action(change: LockChange) -> [u8; 32] {
    match change {
        LockChange::Delete(seq) => tagged_hash("lock-delete", &seq.to_be_bytes()),
        LockChange::Unpin(seq) => tagged_hash("lock-unpin", &seq.to_be_bytes()),
        LockChange::GuardException(program) => tagged_hash("guard-exception", &program),
        LockChange::Retention {
            hourly,
            daily,
            weekly,
        } => {
            let mut windows = Vec::with_capacity(24);
            for window in [hourly, daily, weekly] {
                windows.extend_from_slice(&window.to_be_bytes());
            }
            tagged_hash("lock-retention", &windows)
        }
    }
}

/// The key holder's clocks for the snapshot lock (M-32): one tick for each of its own monotonic
/// hours, from when it started (a restart gives no tick at once, and the wall clock never
/// counts), and the retention clock that automatic pruning decides by.
struct TickClock {
    started: Instant,
    last: u64,
    retention: Option<RetentionClock>,
}

impl TickClock {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last: 0,
            retention: None,
        }
    }

    /// Whether a tick is due now. It is counted only by [`TickClock::counted`], after the step
    /// that commits it succeeded, so a refused or failed step is tried again at the next poll.
    fn due(&self) -> bool {
        self.due_at(self.started.elapsed().as_secs())
    }

    fn due_at(&self, now: u64) -> bool {
        // Time since start counts from 0: no tick before a whole hour of uptime.
        crypthix_vault::lock::tick_due(self.last, now)
    }

    /// Records that the tick that was due has been taken.
    fn counted(&mut self) {
        self.counted_at(self.started.elapsed().as_secs());
    }

    fn counted_at(&mut self, now: u64) {
        self.last = now;
    }

    /// The time retention prunes by: started from the earlier of the wall clock and the newest
    /// time the root holds, then advanced by the boot clock alone.
    fn retention_now(&mut self, wall: u64, newest_signed: u64) -> u64 {
        let boot = boot_secs();
        self.retention
            .get_or_insert_with(|| RetentionClock::start(wall, newest_signed, boot))
            .now(wall, boot)
    }
}

/// Seconds of the boot clock (`CLOCK_BOOTTIME`: it counts a suspend and no one sets it).
fn boot_secs() -> u64 {
    rustix::time::clock_gettime(rustix::time::ClockId::Boottime)
        .tv_sec
        .try_into()
        .unwrap_or(0)
}

/// A whole-vault restore with the presence that goes with it (A14): the passphrase from a pipe,
/// or the calling process for polkit.
struct RestoreAllCmd {
    uid: u32,
    now_ms: u64,
    at: SnapshotAt,
    polkit: Option<PolkitSubject>,
    credential: Option<Secret>,
    reply: Sender<HolderReply>,
}

/// The one change polkit is asked about for a whole-vault restore: it names the action and
/// nothing else, since the process and its start time are what polkit judges.
const RESTORE_ALL_ACTION: [u8; 32] = *b"crypthix/snapshot/restore-all\0\0\0";

/// The least time between two snapshots made by hand through the API (p2: the key holder's own
/// timer fills the hourly, daily and weekly buckets, and a caller must not flood the set).
const HAND_GAP: Duration = Duration::from_secs(60);

/// The least time between two plans of a rollback: each reads both trees of the vault (U3).
const PLAN_GAP: Duration = Duration::from_secs(10);

/// Spaces what a caller may ask for again and again: the snapshots made by hand, the loosening
/// changes of the lock, the plans of a rollback.
pub(crate) struct HandLimit {
    last: Option<Instant>,
    gap: Duration,
}

impl Default for HandLimit {
    fn default() -> Self {
        Self::every(HAND_GAP)
    }
}

impl HandLimit {
    /// A limit that lets one through each `gap`.
    pub(crate) fn every(gap: Duration) -> Self {
        Self { last: None, gap }
    }

    /// Whether a create is allowed at `now`; the seconds to wait when it is not.
    pub(crate) fn check(&self, now: Instant) -> Result<(), u64> {
        let since = self.last.map(|last| now.saturating_duration_since(last));
        match since {
            Some(since) if since < self.gap => Err(self.gap.saturating_sub(since).as_secs() + 1),
            _ => Ok(()),
        }
    }

    /// Counts a create that landed.
    pub(crate) fn made(&mut self, now: Instant) {
        self.last = Some(now);
    }
}

pub(crate) type SharedSummary = Arc<Mutex<Option<Summary>>>;

struct Handle {
    // Tells one unlock from the next, so a stopped owner removes only its own entry.
    id: u64,
    tx: Sender<Cmd>,
    summary: Arc<Mutex<Option<Summary>>>,
}

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

enum Slot {
    Unlocking,
    Open(Handle),
}

pub(crate) struct Shared {
    root: StoreRoot,
    vaults: Mutex<HashMap<u32, Slot>>,
    guesses: Mutex<Backoff>,
    sessions: Mutex<HashMap<u32, usize>>,
    // The mount process, and where the root helper listens (A1).
    mounter: Mounter,
    helper: PathBuf,
    mounts: Mutex<HashMap<u32, MountSlot>>,
    // The decider's channel for prompts and protected changes, and the check of presence (A14).
    pub(crate) admin: AdminLink,
    pub(crate) presence: Mutex<PresenceGate>,
    started: Instant,
    /// The processes of the daemon the key holder is told at start: the front, the decider and
    /// the mount process (it is the fourth itself). Empty only in a test of the key holder
    /// alone: the real start refuses to run without them.
    peers: Vec<u32>,
    /// The newest look at the guard, which `status` reads and never refreshes.
    guard_look: Mutex<Option<GuardLook>>,
    // The TPM, where the build and the command line give one (O3).
    pub(crate) tpm: Option<holder_tpm::Device>,
    // What the listener for the machine's sleep is doing, for `status` (M-11).
    pub(crate) sleep_wipe: Mutex<&'static str>,
    /// How many times the key arenas were released (a lock, a sleep): `status` shows it.
    pub(crate) key_wipes: std::sync::atomic::AtomicU64,
    /// How many screen locks named a session whose user could not be found out, so that every
    /// user's vault was given up (fail closed, F-135): `status` shows it.
    pub(crate) lock_unresolved: std::sync::atomic::AtomicU64,
    /// How many key arenas the latest release had to leave mapped because a key still lives in
    /// them (`status` shows it: above zero, hibernation stays blocked, M-11).
    pub(crate) arenas_kept: std::sync::atomic::AtomicU64,
    /// Set from the sleep wipe until the resume: no vault opens meanwhile, and one that was
    /// opening is locked again when it finishes, so no key crosses the sleep (T-30).
    pub(crate) asleep: std::sync::atomic::AtomicBool,
    /// The link to the notifier: the notices and the keys that go to it (M4).
    pub(crate) notify: crate::notify::Notify,
}

#[cfg(test)]
impl Shared {
    /// A holder with no vault, no mount process and no helper, for the tests of the wiring of
    /// its duties (the notices' producers).
    pub(crate) fn bare(uid: u32) -> Arc<Self> {
        Arc::new(Self {
            root: StoreRoot::new(std::env::temp_dir(), uid),
            vaults: Mutex::new(HashMap::new()),
            guesses: Mutex::new(Backoff::default()),
            mounter: Mounter::default(),
            sessions: Mutex::new(HashMap::new()),
            helper: PathBuf::from("/nonexistent/helper.sock"),
            mounts: Mutex::new(HashMap::new()),
            admin: AdminLink::default(),
            presence: Mutex::new(PresenceGate::new()),
            started: Instant::now(),
            peers: Vec::new(),
            guard_look: Mutex::new(None),
            tpm: None,
            sleep_wipe: Mutex::new("off"),
            key_wipes: std::sync::atomic::AtomicU64::new(0),
            lock_unresolved: std::sync::atomic::AtomicU64::new(0),
            arenas_kept: std::sync::atomic::AtomicU64::new(0),
            asleep: std::sync::atomic::AtomicBool::new(false),
            notify: crate::notify::Notify::new(),
        })
    }
}

/// One look at the guard (O4, M-13, M-20): what the root helper says of it and, only while it
/// says whole, what the decider found of the daemon's own processes against their exec-time
/// records.
#[derive(Clone, Debug)]
struct GuardLook {
    /// The view the heartbeat is told from: the helper's, with a loss of a process's record in
    /// the place of "whole".
    view: GuardView,
    /// Whether the helper itself said whole: a guard that is down only because a process of the
    /// daemon has no record was whole a moment ago, and its loss is one to tell.
    helper_whole: bool,
    /// What is wrong with the daemon's own processes, or none (also when it was not asked).
    process_gap: Option<String>,
}

/// The field of the key holder's `status` that carries what is wrong with the daemon's own
/// processes; the front reads it for the mode and takes it out of the answer.
pub const DAEMON_RECORDS_FIELD: &str = "daemon_records";

/// How often the owner thread hands the decider's denial summaries to the log.
const DENIAL_EVERY: Duration = Duration::from_secs(60);

/// How often the root helper is asked whether its guard is whole (O4, M-28).
#[cfg(not(test))]
const GUARD_EVERY: Duration = Duration::from_secs(10);
#[cfg(test)]
const GUARD_EVERY: Duration = Duration::from_millis(100);

/// Whether the guard has been whole at any look since the daemon started: a guard that never was
/// (a machine with no BPF-LSM or no helper) is not one that was lost.
static GUARD_EVER_WHOLE: AtomicBool = AtomicBool::new(false);
/// How often the tainted projects an agent's writes made go to the log (M-24).
const TAINT_EVERY: Duration = Duration::from_secs(2);

/// The least time between two tries to place the canaries after a put.
const CANARY_SOON: Duration = Duration::from_secs(5);
/// How often the owner thread asks again to place the canaries of a vault that had too few
/// files, or whose placement failed.
const CANARY_RETRY: Duration = Duration::from_secs(300);

/// How often the owner thread asks whether the hourly snapshot is due (E11). The question reads
/// the snapshot set and nothing else; it is asked by the wall clock, not by a count of ticks, so
/// a suspend of days makes one snapshot when the machine wakes.
const SNAPSHOT_POLL: Duration = Duration::from_secs(300);

/// The lines of a `snapshot_list` answer: the newest snapshots whose lines fit one text of an
/// answer ([`MAX_TEXT`] bytes), oldest first. The count is by bytes, since a line with large
/// numbers is longer than one with small ones and an answer that does not encode is no answer.
fn list_lines(all: &[SnapshotInfo]) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut used = 0_usize;
    for info in all.iter().rev() {
        let line = info.to_string();
        let cost = line.len() + usize::from(!lines.is_empty());
        if used + cost > MAX_TEXT {
            break;
        }
        used += cost;
        lines.push(line);
    }
    lines.reverse();
    lines.join("\n")
}

/// A user's entry in the mounts table. An entry of either kind counts as mounted: a lock, a
/// second mount and another unmount are refused while it is there.
enum MountSlot {
    /// A mount or an unmount at this path is under way, outside the table's lock.
    Busy(String),
    /// Mounted and served.
    Ready(Mounted),
}

impl MountSlot {
    fn path(&self) -> &str {
        match self {
            Self::Busy(path) => path,
            Self::Ready(mounted) => &mounted.path,
        }
    }
}

/// Failed unlocks that cost nothing before the waiting starts.
const FREE_FAILURES: u32 = 3;
/// The longest wait after failed unlocks.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// What a user's failed unlocks cost (T-19, R-33): any process of the vault owner's user may ask
/// to unlock, and each wrong passphrase costs one Argon2id derivation, so after
/// [`FREE_FAILURES`] failures in a row the next try waits twice as long as the one before, up to
/// [`MAX_BACKOFF`]. A success clears it. The count is a number, never a passphrase.
#[derive(Default)]
struct Backoff {
    users: HashMap<u32, (u32, Instant)>,
}

impl Backoff {
    /// `Ok` when `uid` may try now, else how long it must wait.
    fn allow(&self, uid: u32, now: Instant) -> Result<(), Duration> {
        match self.users.get(&uid) {
            Some(&(_, until)) if until > now => Err(until - now),
            _ => Ok(()),
        }
    }

    /// Records a failed unlock and returns the user's count of failures in a row.
    fn failed(&mut self, uid: u32, now: Instant) -> u32 {
        let entry = self.users.entry(uid).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        let over = entry.0.saturating_sub(FREE_FAILURES);
        let wait = if over == 0 {
            Duration::ZERO
        } else {
            Duration::from_secs(1_u64 << (over - 1).min(6)).min(MAX_BACKOFF)
        };
        entry.1 = now + wait;
        entry.0
    }

    fn succeeded(&mut self, uid: u32) {
        self.users.remove(&uid);
    }
}

pub(crate) fn fail(code: ErrorCode, message: impl AsRef<str>) -> HolderReply {
    HolderReply::failure(code, message.as_ref())
}

pub(crate) fn success(fields: Vec<(String, Field)>) -> HolderReply {
    HolderReply {
        ok: true,
        code: None,
        message: String::new(),
        fields,
    }
}

/// Sends a reply. One that is over a limit is replaced by a short failure: the caller always
/// gets an answer that decodes, and nothing is written with a length that does not match.
fn send_reply(stream: &UnixStream, reply: &HolderReply) -> std::io::Result<()> {
    let body = reply
        .encode()
        .or_else(|_| fail(ErrorCode::Internal, "the reply was over a limit").encode());
    match body {
        Ok(body) => send_frame(stream, &body, &[]),
        Err(_) => Err(std::io::ErrorKind::InvalidData.into()),
    }
}

pub(crate) fn field(name: &str, value: Field) -> (String, Field) {
    (name.to_owned(), value)
}

pub(crate) fn from_vault_error(error: &VaultError) -> HolderReply {
    let code = match error {
        VaultError::Usage(_) => ErrorCode::Usage,
        VaultError::Damage(_) => ErrorCode::Damage,
        // `Failed` and `Behind`, and any kind a later version adds, are a failure of the work.
        _ => ErrorCode::Failed,
    };
    fail(code, error.to_string())
}

pub(crate) fn eprintln_note(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{text}");
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn summary_fields(summary: &Summary) -> Vec<(String, Field)> {
    vec![
        field("vault", Field::Str(summary.vault.clone())),
        field("root", Field::Int(summary.root_seq)),
        field("root_hash", Field::Str(summary.root_hash.clone())),
        field("epoch", Field::Int(u64::from(summary.epoch))),
        field("keyring_gen", Field::Int(u64::from(summary.keyring_gen))),
        field("epochs", Field::Int(summary.epochs as u64)),
        field("entries", Field::Int(summary.entries)),
        field("keys", Field::Int(summary.keys)),
        field("locations", Field::Int(summary.locations)),
        field("packs", Field::Int(summary.packs)),
    ]
}

/// What the notifier was given for one unlock, taken back when the owner thread ends.
struct NoticeKeys<'a> {
    duty: &'a Duty,
    token: u64,
}

impl Drop for NoticeKeys<'_> {
    fn drop(&mut self) {
        self.duty
            .shared
            .notify
            .vault_closed(self.duty.uid, self.token);
    }
}

impl Duty {
    /// Queues a notice for the event, for this user's destinations. Never waits.
    pub(crate) fn notice(&self, event: &crate::notify::Event) {
        self.shared.notify.event(self.uid, event, now());
    }
}

/// The owner of one open vault: it opens it, then does what the sessions ask, one thing at a
/// time. Puts that wait together are one commit (FS-59): the files share packs, and the commit
/// is read back and checked whole (FS-88) as any commit is.
#[allow(
    clippy::too_many_lines,
    reason = "one loop that answers each kind of request"
)]
fn owner_thread(
    duty: &Duty,
    path: &Path,
    vault_id: VaultId,
    credential: Secret,
    rx: &Receiver<Cmd>,
    summary: &Arc<Mutex<Option<Summary>>>,
    opened: &Sender<Result<Summary, VaultError>>,
) {
    let opened_vault = match HeldVault::open(path, &vault_id, &credential.credential(), LOCK_WAIT) {
        Ok(vault) => vault,
        Err(error) => {
            let _ = opened.send(Err(error));
            return;
        }
    };
    drop(credential);
    set_summary(summary, Some(opened_vault.summary()));
    let _ = opened.send(Ok(opened_vault.summary()));
    let vault: SharedVault = Arc::new(Mutex::new(Some(opened_vault)));
    // The notifier gets this user's destinations and keys now, and forgets them on every way out
    // of this function: a lock, a give-up and a disconnect alike.
    #[cfg_attr(
        not(feature = "webhooks"),
        expect(
            unused_mut,
            unused_variables,
            reason = "only a change of the list replaces the token, and a build without notices has none"
        )
    )]
    let mut notices = NoticeKeys {
        duty,
        token: duty.shared.notify.opened(duty.uid, &vault, path),
    };
    let (mut canaries, mut learned) = tell_decider(duty, &vault);
    refresh_summary(&vault, summary);
    // The canaries wait for enough real files to imitate; the owner thread asks again until
    // they are placed.
    let mut canary_tried = Instant::now();
    let mut canary_at = canary_tried + CANARY_RETRY;
    let mut pending: VecDeque<Cmd> = VecDeque::new();
    let mut flushes = Flushes::new();
    // The first snapshot question is asked at once: a vault unlocked after an hour or more gets
    // its snapshot of that moment.
    let mut snapshot_at = Instant::now();
    let mut hand = HandLimit::default();
    let mut tighten = HandLimit::default();
    let mut plans = HandLimit::every(PLAN_GAP);
    let mut ticks = TickClock::new();
    loop {
        flushes.when_due(duty, &vault, summary);
        if !poll_snapshot(&vault, summary, &mut snapshot_at, &mut ticks) {
            return give_up(summary, &vault);
        }
        if !(canaries && learned) && Instant::now() >= canary_at {
            if !learned {
                learned =
                    holder_admin::push_guard_state(&duty.shared.admin, duty.uid, &vault, now());
            }
            if !canaries {
                canaries = holder_admin::push_canaries(&duty.shared.admin, duty.uid, &vault, now());
            }
            refresh_summary(&vault, summary);
            canary_tried = Instant::now();
            canary_at = canary_tried + CANARY_RETRY;
        }
        let mut wake = flushes
            .wake()
            .min(snapshot_at.saturating_duration_since(Instant::now()));
        if !(canaries && learned) {
            wake = wake.min(canary_at.saturating_duration_since(Instant::now()));
        }
        let next = match pending.pop_front() {
            Some(cmd) => Ok(cmd),
            None => rx.recv_timeout(wake),
        };
        let cmd = match next {
            Ok(cmd) => cmd,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            // Every session and the map let go of this vault: the lock goes with `vault`.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // What is still counted gets one last try, and so do the projects an agent
                // wrote in since the last flush.
                flush_denials(duty, &vault, summary, &mut flushes.denials);
                flush_taint(duty, &vault, summary, &mut flushes.taint);
                set_summary(summary, None);
                return;
            }
        };
        match cmd {
            Cmd::Put { path, job, reply } => {
                let group = collect_group((path, job, reply), &mut pending, rx);
                if !serve_puts(&vault, summary, group) {
                    return give_up(summary, &vault);
                }
                // New files may be enough to imitate now: ask soon, but not at every put.
                canary_at = canary_at.min(canary_tried + CANARY_SOON);
            }
            Cmd::Get {
                path,
                mut sink,
                reply,
            } => {
                if !serve_get(&vault, &path, &mut sink, &reply) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Verify(reply) => {
                if !serve_verify(&vault, &reply) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Approve(given) => {
                if !serve_approve(duty, &vault, summary, given) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Review(given) => {
                if !serve_review(duty, &vault, summary, given) {
                    return give_up(summary, &vault);
                }
                flush_taint(duty, &vault, summary, &mut flushes.taint);
            }
            change @ (Cmd::Revoke(_)
            | Cmd::AgentAdd(..)
            | Cmd::GuardUnfreeze(..)
            | Cmd::GuardConfig(..)) => {
                if !serve_policy_change(duty, &vault, summary, change) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Log(reply) => {
                if !serve_log(&vault, &reply) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Rotate(reply) => {
                if !serve_rotate(duty, &vault, summary, &reply) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Snapshot(job, reply) => {
                if !serve_snapshot(&vault, summary, &mut hand, job, &reply) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::RestoreAll(given) => {
                if !serve_restore_all(duty, &vault, summary, given) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Rollback(given) => {
                if !holder_rollback::serve_rollback(duty, &vault, summary, &mut plans, given) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Incident(given) => {
                if !holder_incident::serve_incident(duty, &vault, summary, given) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Protected(given) => {
                if !serve_protected(duty, &vault, summary, &mut tighten, given) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Tpm(given) => {
                if !holder_tpm::serve_tpm(duty, &vault, summary, given) {
                    return give_up(summary, &vault);
                }
            }
            #[cfg(feature = "webhooks")]
            Cmd::Notify(given) => {
                // A change of the list gives the notifier the new one at once; the token of the
                // older unlock then closes nothing.
                let mut renew = || {
                    notices.token = duty.shared.notify.opened(duty.uid, &vault, path);
                };
                if !crate::holder_notify::serve_notify(
                    duty,
                    &vault,
                    summary,
                    &path.join("config"),
                    given,
                    &mut renew,
                ) {
                    return give_up(summary, &vault);
                }
            }
            Cmd::Vault(reply) => hand_over(&vault, &reply),
            Cmd::Lock(reply) => {
                flush_taint(duty, &vault, summary, &mut flushes.taint);
                give_up(summary, &vault);
                let _ = reply.send(success(Vec::new()));
                return;
            }
        }
    }
}

/// One commit of grouped puts, with a reply to each; false when the vault must be given up.
fn serve_puts(
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    group: Vec<(PutJob, Sender<HolderReply>)>,
) -> bool {
    let size = group.len() as u64;
    let (jobs, replies): (Vec<PutJob>, Vec<Sender<HolderReply>>) = group.into_iter().unzip();
    let Some((result, summed, behind)) = with_vault(vault, |v| {
        let result = v.commit_group(jobs, now());
        (result, v.summary(), v.is_behind())
    }) else {
        // The vault is gone or its lock was poisoned: nothing can be trusted.
        for reply in replies {
            let _ = reply.send(unusable());
        }
        return false;
    };
    set_summary(summary, Some(summed));
    for reply in replies {
        let _ = reply.send(match &result {
            Ok(seq) => success(vec![
                field("root", Field::Int(*seq)),
                field("group", Field::Int(size)),
            ]),
            Err(error) => from_vault_error(error),
        });
    }
    !behind
}

/// A rotation, with its reply; false when the vault must be given up.
pub(crate) fn serve_rotate(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    reply: &Sender<HolderReply>,
) -> bool {
    let Some((result, summed, behind)) = with_vault(vault, |v| {
        let result = v.rotate(now());
        (result, v.summary(), v.is_behind())
    }) else {
        let _ = reply.send(unusable());
        return false;
    };
    set_summary(summary, Some(summed));
    if result.is_ok() {
        duty.notice(&crate::notify::Event::KekRotation);
    }
    let _ = reply.send(rotate_reply(&result));
    !behind
}

/// Gives the thread that serves a mount the vault itself.
fn hand_over(vault: &SharedVault, reply: &Sender<SharedVault>) {
    let _ = reply.send(Arc::clone(vault));
}

/// A read of one file into `sink`, with its reply; false when the vault must be given up.
fn serve_get(
    vault: &SharedVault,
    path: &str,
    sink: &mut File,
    reply: &Sender<HolderReply>,
) -> bool {
    let Some(result) = with_vault(vault, |v| v.get_into(path, sink)) else {
        let _ = reply.send(unusable());
        return false;
    };
    let _ = reply.send(match result {
        Ok(bytes) => success(vec![field("bytes", Field::Int(bytes))]),
        Err(error) => from_vault_error(&error),
    });
    true
}

/// The complete verified walk, with its reply; false when the vault must be given up.
fn serve_verify(vault: &SharedVault, reply: &Sender<HolderReply>) -> bool {
    let Some(result) = with_vault(vault, |v| v.verify()) else {
        let _ = reply.send(unusable());
        return false;
    };
    let _ = reply.send(match result {
        Ok(text) => success(vec![field("summary", Field::Str(text))]),
        Err(error) => from_vault_error(&error),
    });
    true
}

/// Asks the hourly question when its time has come; false when the vault must be given up.
fn poll_snapshot(
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    next: &mut Instant,
    ticks: &mut TickClock,
) -> bool {
    if Instant::now() < *next {
        return true;
    }
    *next = Instant::now() + SNAPSHOT_POLL;
    serve_hourly(vault, summary, ticks)
}

/// The hourly snapshot, if it is due: one snapshot and the prune of the default policy, each a
/// commit with its log entry. A failure is noted on standard error and tried again at the next
/// question; false only when the vault must be given up.
fn serve_hourly(
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    ticks: &mut TickClock,
) -> bool {
    let tick = ticks.due();
    let Some((result, stepped, summed, behind)) = with_vault(vault, |v| {
        let wall = now();
        let retention_now = ticks.retention_now(wall, v.newest_signed_at());
        let result = v.snapshot_hourly(wall, retention_now);
        // The tick and the pending changes whose delay is over, after the hourly work (E17).
        let stepped = if v.is_behind() {
            Ok(crypthix_vault::lock::Step::default())
        } else {
            v.lock_timer_step(now(), tick)
        };
        (result, stepped, v.summary(), v.is_behind())
    }) else {
        return false;
    };
    if tick && stepped.is_ok() {
        ticks.counted();
    }
    set_summary(summary, Some(summed));
    if let Err(error) = result {
        eprintln_note(&format!("the hourly snapshot failed: {error}"));
    }
    if let Err(error) = stepped {
        eprintln_note(&format!("the snapshot lock step failed: {error}"));
    }
    !behind
}

/// A snapshot request, with its reply; false when the vault must be given up.
fn serve_snapshot(
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    hand: &mut HandLimit,
    job: SnapshotJob,
    reply: &Sender<HolderReply>,
) -> bool {
    if matches!(job, SnapshotJob::Create)
        && let Err(wait) = hand.check(Instant::now())
    {
        let _ = reply.send(fail(
            ErrorCode::Refused,
            format!("snapshots by hand are limited to one a minute; try again in {wait} seconds"),
        ));
        return true;
    }
    let Some((answer, summed, behind)) = with_vault(vault, |v| {
        let answer = match job {
            SnapshotJob::List => v.snapshot_list().map(|all| {
                success(vec![
                    field("count", Field::Int(all.len() as u64)),
                    field("lines", Field::Str(list_lines(&all))),
                ])
            }),
            SnapshotJob::Create => v.snapshot_create(now(), SnapshotOrigin::Hand).map(|made| {
                hand.made(Instant::now());
                success(vec![
                    field("snapshot", Field::Int(made.seq)),
                    field("root", Field::Int(made.root_seq)),
                ])
            }),
            SnapshotJob::Pending => v.lock_pending(now()).and_then(|all| {
                let policy = v.lock_policy()?;
                let lines: Vec<String> = all.iter().map(ToString::to_string).collect();
                Ok(success(vec![
                    field("count", Field::Int(all.len() as u64)),
                    field("lines", Field::Str(lines.join("\n"))),
                    field("hourly", Field::Int(policy.hourly_hours)),
                    field("daily", Field::Int(policy.daily_days)),
                    field("weekly", Field::Int(policy.weekly_weeks)),
                ]))
            }),
            SnapshotJob::Cancel { id } => v
                .lock_cancel(now(), id)
                .map(|()| success(vec![field("cancelled", Field::Int(id))])),
            SnapshotJob::Restore { path, at } => {
                let at = match at {
                    SnapshotAt::Seq(n) => At::Seq(n),
                    SnapshotAt::Time(t) => At::Time(t),
                };
                // The API has no delete (M-84): a path restore puts back what the snapshot has
                // and leaves what it lacks, and says how many entries it left.
                v.snapshot_restore(now(), at, RestoreScope::AddOnly(&path))
                    .map(|done| {
                        success(vec![
                            field("root", Field::Int(done.root_seq.unwrap_or(0))),
                            field("changes", Field::Int(done.changes)),
                            field("left", Field::Int(done.left)),
                        ])
                    })
            }
        };
        (answer, v.summary(), v.is_behind())
    }) else {
        let _ = reply.send(unusable());
        return false;
    };
    set_summary(summary, Some(summed));
    let _ = reply.send(answer.unwrap_or_else(|error| from_vault_error(&error)));
    !behind
}

/// A whole-vault restore (A14): presence first, by the passphrase from the caller's pipe or by
/// polkit, through the same gate and limiter as an approval; only then the restore, which keeps
/// the tree it replaces as a pinned snapshot in the same commit. A refusal of presence changes
/// nothing. No lock of the vault is held while polkit waits for the user.
fn serve_restore_all(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: RestoreAllCmd,
) -> bool {
    let RestoreAllCmd {
        uid,
        now_ms,
        at,
        polkit,
        credential,
        reply,
    } = given;
    let check = || {
        credential.as_ref().is_some_and(|secret| {
            with_vault(vault, |v| v.confirm(&secret.credential()).is_ok()).unwrap_or(false)
        })
    };
    let attempt = polkit.map_or(Attempt::Passphrase(&check), Attempt::Polkit);
    let gate = &duty.shared.presence;
    let shown = {
        let begun = gate
            .lock()
            .expect("the presence gate is not poisoned")
            .begin(now_ms, uid);
        if let Err(wait) = begun {
            Err(wait.to_string())
        } else {
            let method = run_attempt(
                &holder_admin::DeciderPolkit::new(&duty.shared.admin),
                uid,
                &attempt,
                &RESTORE_ALL_ACTION,
            );
            gate.lock()
                .expect("the presence gate is not poisoned")
                .finish(now_ms, uid, method)
                .map(|_| ())
                .map_err(|refused| refused.to_string())
        }
    };
    drop(credential);
    if let Err(why) = shown {
        let _ = reply.send(fail(ErrorCode::Refused, why));
        return true;
    }
    let at = match at {
        SnapshotAt::Seq(n) => At::Seq(n),
        SnapshotAt::Time(t) => At::Time(t),
    };
    let Some((answer, summed, behind)) = with_vault(vault, |v| {
        let answer = v
            .snapshot_restore(now(), at, RestoreScope::All)
            .map_or_else(
                |error| from_vault_error(&error),
                |done| {
                    success(vec![
                        field("root", Field::Int(done.root_seq.unwrap_or(0))),
                        field("changes", Field::Int(done.changes)),
                        field("kept", Field::Int(done.pre_snapshot.unwrap_or(0))),
                    ])
                },
            );
        (answer, v.summary(), v.is_behind())
    }) else {
        let _ = reply.send(unusable());
        return false;
    };
    set_summary(summary, Some(summed));
    let _ = reply.send(answer);
    !behind
}

/// Shows presence through the same gate and limiter as an approval: the passphrase from the
/// caller's pipe or polkit. No lock of the vault is held while polkit waits for the user.
pub(crate) fn show_presence(
    duty: &Duty,
    vault: &SharedVault,
    uid: u32,
    now_ms: u64,
    polkit: Option<PolkitSubject>,
    credential: Option<&Secret>,
    action: &[u8; 32],
) -> Result<crypthix_log::Presence, String> {
    let check = || {
        credential.is_some_and(|secret| {
            with_vault(vault, |v| v.confirm(&secret.credential()).is_ok()).unwrap_or(false)
        })
    };
    let attempt = polkit.map_or(Attempt::Passphrase(&check), Attempt::Polkit);
    let gate = &duty.shared.presence;
    let begun = gate
        .lock()
        .expect("the presence gate is not poisoned")
        .begin(now_ms, uid);
    if let Err(wait) = begun {
        return Err(wait.to_string());
    }
    let method = run_attempt(
        &holder_admin::DeciderPolkit::new(&duty.shared.admin),
        uid,
        &attempt,
        action,
    );
    let proof = gate
        .lock()
        .expect("the presence gate is not poisoned")
        .finish(now_ms, uid, method)
        .map_err(|refused| refused.to_string())?;
    Ok(match proof.method() {
        crypthix_api::presence::Method::Polkit => crypthix_log::Presence::Polkit,
        crypthix_api::presence::Method::Passphrase => crypthix_log::Presence::Passphrase,
    })
}

/// Whether a retention change keeps less than the one in force, and so needs presence. `Err`
/// with an answer is a refusal to send; `Err(None)` is a vault that cannot be used.
fn retention_needs_presence(
    vault: &SharedVault,
    windows: [u64; 3],
) -> Result<bool, Option<HolderReply>> {
    let wanted = match crypthix_vault::lock::Policy::new(windows[0], windows[1], windows[2]) {
        Ok(policy) => policy,
        Err(error) => return Err(Some(fail(ErrorCode::Usage, error.to_string()))),
    };
    let current = with_vault(vault, |v| v.lock_policy())
        .ok_or(None)?
        .map_err(|error| Some(from_vault_error(&error)))?;
    Ok(crypthix_vault::lock::classify_retention(current, wanted)
        == crypthix_vault::lock::RetentionChange::Loosening)
}

/// Makes the change in the vault: the owner thread's one commit.
fn apply_lock_change(
    v: &mut HeldVault,
    change: LockChange,
    who: Option<&crypthix_vault::lock::Approver>,
) -> Result<HolderReply, VaultError> {
    use crypthix_vault::lock::RetentionOutcome;
    match (change, who) {
        (LockChange::Delete(seq), Some(who)) => {
            v.lock_request_delete(now(), seq, who).map(|info| {
                success(vec![
                    field("pending", Field::Int(info.id)),
                    field("text", Field::Str(info.to_string())),
                ])
            })
        }
        (LockChange::GuardException(program), Some(who)) => {
            v.add_exception(now(), program, who).map(|state| {
                success(vec![field(
                    "exceptions",
                    Field::Int(state.exceptions.len() as u64),
                )])
            })
        }
        (LockChange::Unpin(seq), Some(who)) => v.lock_request_unpin(now(), seq, who).map(|info| {
            success(vec![
                field("pending", Field::Int(info.id)),
                field("text", Field::Str(info.to_string())),
            ])
        }),
        (
            LockChange::Retention {
                hourly,
                daily,
                weekly,
            },
            who,
        ) => crypthix_vault::lock::Policy::new(hourly, daily, weekly)
            .map_err(|error| VaultError::Usage(error.to_string()))
            .and_then(|policy| v.lock_set_retention(now(), policy, who))
            .map(|outcome| match outcome {
                RetentionOutcome::Unchanged => {
                    success(vec![field("text", Field::Str("unchanged".to_owned()))])
                }
                RetentionOutcome::Applied => {
                    success(vec![field("text", Field::Str("applied".to_owned()))])
                }
                RetentionOutcome::Pending(info) => success(vec![
                    field("pending", Field::Int(info.id)),
                    field("text", Field::Str(info.to_string())),
                ]),
            }),
        _ => Err(VaultError::Usage("no presence".to_owned())),
    }
}

/// A delete, an unpin or a retention change of the snapshot lock (E17). Presence first, for a
/// protected action; a retention change that keeps at least as much needs none and is applied
/// at once. A refusal of presence changes nothing.
fn serve_protected(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    tighten: &mut HandLimit,
    given: ProtectedCmd,
) -> bool {
    let ProtectedCmd {
        uid,
        now_ms,
        change,
        polkit,
        credential,
        reply,
    } = given;
    let action = lock_action(change);
    let needs = match change {
        LockChange::Delete(_) | LockChange::Unpin(_) | LockChange::GuardException(_) => true,
        LockChange::Retention {
            hourly,
            daily,
            weekly,
        } => match retention_needs_presence(vault, [hourly, daily, weekly]) {
            Ok(needs) => needs,
            Err(Some(answer)) => {
                let _ = reply.send(answer);
                return true;
            }
            Err(None) => {
                let _ = reply.send(unusable());
                return false;
            }
        },
    };
    // A change that keeps more needs no presence, so it is spaced like a snapshot by hand: each
    // is a root and a log entry of the ordinary quota, which no caller may spend without limit.
    let idle_tightening = !needs && matches!(change, LockChange::Retention { .. });
    if idle_tightening && let Err(wait) = tighten.check(Instant::now()) {
        drop(credential);
        let _ = reply.send(fail(
            ErrorCode::Refused,
            format!(
                "retention changes that keep more are limited to one a minute; try again in {wait} seconds"
            ),
        ));
        return true;
    }
    let who = if needs {
        match show_presence(
            duty,
            vault,
            uid,
            now_ms,
            polkit,
            credential.as_ref(),
            &action,
        ) {
            Ok(presence) => Some(crypthix_vault::lock::Approver {
                presence,
                uid,
                // The key holder does not hash the caller's program: the field is zero.
                program: [0; 32],
            }),
            Err(why) => {
                let _ = reply.send(fail(ErrorCode::Refused, why));
                return true;
            }
        }
    } else {
        drop(credential);
        None
    };
    let Some((answer, summed, behind)) = with_vault(vault, |v| {
        let answer = apply_lock_change(v, change, who.as_ref());
        (answer, v.summary(), v.is_behind())
    }) else {
        let _ = reply.send(unusable());
        return false;
    };
    set_summary(summary, Some(summed));
    if idle_tightening && answer.is_ok() {
        tighten.made(Instant::now());
    }
    if matches!(change, LockChange::GuardException(_)) && answer.is_ok() {
        // A failed push is told on standard error; the exception is in the log either way and
        // the guard has it at the next unlock.
        let _ = holder_admin::push_guard_state(&duty.shared.admin, uid, vault, now());
    }
    let _ = reply.send(answer.unwrap_or_else(|error| from_vault_error(&error)));
    !behind
}

/// The denial summaries of the last minutes, written to the log (A4).
pub(crate) fn flush_denials(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    backlog: &mut Vec<Vec<u8>>,
) {
    // What was dropped on the way to the notifier is an entry like any alert (M-31).
    duty.shared.notify.drop_summary(duty.uid, now(), backlog);
    let written = holder_admin::flush_denials(
        &duty.shared.admin,
        duty.uid,
        vault,
        now(),
        backlog,
        &mut |summary| duty.notice(&crate::notify::Event::Summary(summary.clone())),
    );
    // An incident opens from what the log shows now, a freeze applied just before included.
    let opened = holder_admin::open_incidents_numbered(vault, now());
    for incident in &opened {
        duty.notice(&crate::notify::Event::IncidentOpened(*incident));
    }
    if !written && opened.is_empty() {
        return;
    }
    if let Some(summed) = with_vault(vault, |v| v.summary()) {
        set_summary(summary, Some(summed));
    }
}

/// What the owner thread hands the log on a schedule: the denial summaries of the last minutes
/// (A4) and the tainted projects of an agent's writes (M-24), each with what the log refused.
struct Flushes {
    denials: Vec<Vec<u8>>,
    taint: Vec<Vec<u8>>,
    denials_at: Instant,
    taint_at: Instant,
    /// The watch on the helper's guard, and when it looks next.
    guard: Watch,
    guard_at: Instant,
    /// Whether the watch has been told that the helper said whole.
    guard_primed: bool,
}

impl Flushes {
    fn new() -> Self {
        Self::resumed(GUARD_EVER_WHOLE.load(Ordering::Relaxed))
    }

    /// Flushes of a session that starts knowing whether the guard was whole earlier.
    fn resumed(guard_was_whole: bool) -> Self {
        Self {
            denials: Vec::new(),
            taint: Vec::new(),
            denials_at: Instant::now() + DENIAL_EVERY,
            taint_at: Instant::now() + TAINT_EVERY,
            // A guard that was whole earlier in the daemon's life and is down when this vault
            // opens is a loss to tell in this vault's log too.
            guard: Watch::resumed(guard_was_whole),
            guard_at: Instant::now(),
            guard_primed: guard_was_whole,
        }
    }

    /// Runs what is due, whatever else arrives: a vault that is never idle must not hide denials,
    /// and a new tainted project goes to the log within seconds, since a crash must not forget
    /// what an agent wrote.
    fn when_due(&mut self, duty: &Duty, vault: &SharedVault, summary: &SharedSummary) {
        if Instant::now() >= self.taint_at {
            flush_taint(duty, vault, summary, &mut self.taint);
            self.taint_at = Instant::now() + TAINT_EVERY;
        }
        if Instant::now() >= self.guard_at {
            self.look_at_guard(duty, vault, summary);
            self.guard_at = Instant::now() + GUARD_EVERY;
        }
        if Instant::now() >= self.denials_at {
            flush_denials(duty, vault, summary, &mut self.denials);
            self.denials_at = Instant::now() + DENIAL_EVERY;
        }
    }

    /// One look at the helper's guard and at the daemon's own processes. The loss of a guard
    /// that was whole, or of the record of a process of the daemon, is an entry like any alert
    /// and goes out with them. The questions have short deadlines of their own and a helper that
    /// does not answer is a guard that is down, so the look never holds the owner thread for
    /// long and never stops service (M-28).
    fn look_at_guard(&mut self, duty: &Duty, vault: &SharedVault, summary: &SharedSummary) {
        let look = look_at(&duty.shared);
        let clocks = Clocks {
            monotonic: duty.shared.started.elapsed().as_secs(),
            wall: now(),
        };
        if look.helper_whole && !self.guard_primed {
            // A first look that finds a process of the daemon without its record: the helper's
            // guard was whole, so the watch knows it before it hears of the loss.
            self.guard_primed = true;
            self.guard.observe(Look::Whole, clocks.monotonic);
        }
        let before = self.denials.len();
        if holder_admin::guard_heartbeat(&mut self.guard, &look.view, clocks, &mut self.denials) {
            // The loss of the guard is told at once too (M-31).
            for bytes in &self.denials[before..] {
                if let Ok(lost) = crypthix_log::DenySummary::decode(bytes) {
                    duty.notice(&crate::notify::Event::Summary(lost));
                }
            }
            flush_denials(duty, vault, summary, &mut self.denials);
        }
    }

    /// How long until the next thing is due.
    fn wake(&self) -> Duration {
        self.denials_at
            .min(self.taint_at)
            .min(self.guard_at)
            .saturating_duration_since(Instant::now())
    }
}

/// What the root helper says of the guard, and, while it says whole, what the decider finds of
/// the daemon's own processes against their exec-time records (M-20, R-133). The look is kept
/// for `status`. Whole needs both: a process of the daemon that the kernel's programs did not
/// see start as the daemon's is a guard that is not whole, and the reason says which.
fn look_at(shared: &Shared) -> GuardLook {
    let helper = read_guard(&shared.helper, &shared.helper.with_file_name(STATUS_FILE));
    let whole = helper == GuardView::Whole;
    if whole {
        GUARD_EVER_WHOLE.store(true, Ordering::Relaxed);
    }
    let process_gap = if whole { process_gap(shared) } else { None };
    let view = match (&process_gap, helper) {
        (Some(gap), GuardView::Whole) => GuardView::Down(gap.clone()),
        (_, helper) => helper,
    };
    let look = GuardLook {
        view,
        helper_whole: whole,
        process_gap,
    };
    *shared
        .guard_look
        .lock()
        .expect("the guard look is never poisoned") = Some(look.clone());
    look
}

/// What is wrong with the daemon's own processes, one sentence, or none: the decider compares
/// each of the four with the helper's record (it reads `/proc`, which the key holder may not).
/// A decider that does not answer leaves the processes unchecked, which is said and is not
/// "fine". Nothing is checked before the channel to the decider is joined (the start), nor in
/// a test of the key holder alone, which has no peers.
fn process_gap(shared: &Shared) -> Option<String> {
    let [front, decider, mount] = shared.peers[..] else {
        return None;
    };
    if !shared.admin.attached() {
        return None;
    }
    let ask = AdminAsk::DaemonRecords {
        pids: [front, decider, mount, std::process::id()],
    };
    let Ok(AdminReply::Summaries(lines)) = shared.admin.call(&ask) else {
        return Some(
            "the daemon's own processes could not be checked against their exec-time records: \
             the decider did not answer"
                .to_owned(),
        );
    };
    if lines.len() != DAEMON_PROCESSES.len() {
        return Some("the decider's check of the daemon's processes was not understood".to_owned());
    }
    let told: Vec<String> = DAEMON_PROCESSES
        .iter()
        .zip(&lines)
        .filter_map(|(name, line)| match line.as_slice() {
            [code] => match ProcessCheck::from_code(*code) {
                Some(ProcessCheck::Verified) => None,
                Some(check) => Some(format!("{name} {}", check.describe())),
                None => Some(format!("{name} could not be checked")),
            },
            _ => Some(format!("{name} could not be checked")),
        })
        .collect();
    (!told.is_empty()).then(|| told.join("; "))
}

/// What `status` says of the daemon's own processes: the newest look's finding, empty for none
/// (and before the first look). It reads the look and never makes one, so a flood of `status`
/// requests costs the helper and the decider nothing.
fn process_gap_for_status(shared: &Shared) -> String {
    shared
        .guard_look
        .lock()
        .expect("the guard look is never poisoned")
        .as_ref()
        .and_then(|look| look.process_gap.clone())
        .unwrap_or_default()
}

/// What the decider is told when a vault opens: the hash of the policy the log names, which it
/// holds a policy file to before any mount can ask for it (M-7), and the projects that hold an
/// agent's unreviewed changes, which survive a restart in the log (M-24).
///
/// Returns whether the vault holds canaries now (A6), false for one with too few files, and
/// whether the decider has the learning state (A16), false when it could not be read or told.
fn tell_decider(duty: &Duty, vault: &SharedVault) -> (bool, bool) {
    holder_admin::push_expected(&duty.shared.admin, duty.uid, vault);
    holder_admin::push_leak_check(&duty.shared.admin, duty.uid);
    let learned = holder_admin::push_guard_state(&duty.shared.admin, duty.uid, vault, now());
    let canaries = holder_admin::push_canaries(&duty.shared.admin, duty.uid, vault, now());
    let read = with_vault(vault, |v| v.latest_taint());
    // A call that fails here means the channel to the decider is down, and then no mount can be
    // decided at all (R-36 (1)): there is nothing to restore into.
    holder_admin::push_taint(
        &duty.shared.admin,
        duty.uid,
        taint_to_restore(read).as_ref(),
    );
    (canaries, learned)
}

/// Shows the vault's current root to `status` after something the owner thread did on its own.
fn refresh_summary(vault: &SharedVault, summary: &Arc<Mutex<Option<Summary>>>) {
    if let Some(summed) = with_vault(vault, |v| v.summary()) {
        set_summary(summary, Some(summed));
    }
}

/// The set to restore from what reading the log said. A log that cannot be read, or a vault that
/// is gone, says nothing about which projects an agent wrote in, so the whole vault is tainted
/// (M-24 fails closed): the next secret read is asked about until the user reviews.
fn taint_to_restore(read: Option<Result<Option<TaintSet>, VaultError>>) -> Option<TaintSet> {
    match read {
        Some(Ok(set)) => set,
        Some(Err(_)) | None => Some(TaintSet {
            all: true,
            projects: Vec::new(),
        }),
    }
}

/// The tainted projects an agent's writes made, written to the log (M-24).
fn flush_taint(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    backlog: &mut Vec<Vec<u8>>,
) {
    if !holder_admin::flush_taint(&duty.shared.admin, duty.uid, vault, now(), backlog) {
        return;
    }
    if let Some(summed) = with_vault(vault, |v| v.summary()) {
        set_summary(summary, Some(summed));
    }
}

/// An answer to a prompt, with where its reply goes.
pub(crate) struct ApproveCmd {
    pub(crate) who: Who,
    pub(crate) polkit: Option<PolkitSubject>,
    pub(crate) credential: Option<Secret>,
    pub(crate) reply: Sender<HolderReply>,
}

/// A change of the policy that a person asked for (`[[agent]]` tables or taking back an approval).
fn serve_policy_change(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    change: Cmd,
) -> bool {
    match change {
        Cmd::AgentAdd(given, section) => serve_agent_add(duty, vault, summary, given, &section),
        Cmd::Revoke(given) => serve_revoke(duty, vault, summary, given),
        Cmd::GuardUnfreeze(given, scope) => serve_unfreeze(duty, vault, summary, given, scope),
        Cmd::GuardConfig(given, text) => serve_guard_config(duty, vault, summary, given, &text),
        _ => true,
    }
}

/// Sends the reply of a protected action and keeps the vault's summary current; false when the
/// vault is gone or fell behind its device state and must be given up.
pub(crate) fn finish_protected(
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    reply: &Sender<HolderReply>,
    answer: HolderReply,
) -> bool {
    let Some((summed, behind)) = with_vault(vault, |v| (v.summary(), v.is_behind())) else {
        let _ = reply.send(unusable());
        return false;
    };
    set_summary(summary, Some(summed));
    let _ = reply.send(answer);
    !behind
}

/// A revocation of a standing approval, with where its reply goes.
struct RevokeCmd {
    who: Who,
    rule: u32,
    policy: [u8; 32],
    reply: Sender<HolderReply>,
}

/// Takes the answer and replies; false when the vault must be given up.
fn serve_approve(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: ApproveCmd,
) -> bool {
    let ApproveCmd {
        who,
        polkit,
        credential,
        reply,
    } = given;
    // No lock of the vault is held while the answer is taken: the check of presence, the
    // decider and the log each take it for their own step, so a polkit dialog that nobody
    // answers stops no mount and no other request that needs the vault (A14).
    let answer = approve_answer(duty, vault, &who, polkit, credential.as_ref());
    drop(credential);
    finish_protected(vault, summary, &reply, answer)
}

/// Takes a review of an agent's changes and replies; false when the vault must be given up.
fn serve_review(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: ApproveCmd,
) -> bool {
    let ApproveCmd {
        who,
        polkit,
        credential,
        reply,
    } = given;
    let mut ledger = VaultLedger { vault, now: now() };
    let answer = {
        let check = passphrase_check(vault, credential.as_ref());
        let offer = Offer::proof(polkit, &check);
        match approve::review(
            &duty.shared.admin,
            &mut ledger,
            &duty.shared.presence,
            &holder_admin::DeciderPolkit::new(&duty.shared.admin),
            &who,
            &offer,
        ) {
            Ok(()) => success(Vec::new()),
            Err(failure) => fail(failure.code, failure.message),
        }
    };
    drop(credential);
    finish_protected(vault, summary, &reply, answer)
}

/// Takes `[[agent]]` tables for the policy and replies; false when the vault must be given up.
fn serve_agent_add(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: ApproveCmd,
    section: &[u8],
) -> bool {
    let ApproveCmd {
        who,
        polkit,
        credential,
        reply,
    } = given;
    let mut ledger = VaultLedger { vault, now: now() };
    let answer = {
        let check = passphrase_check(vault, credential.as_ref());
        let offer = Offer::proof(polkit, &check);
        match approve::add_agent_tables(
            &duty.shared.admin,
            &mut ledger,
            &duty.shared.presence,
            &holder_admin::DeciderPolkit::new(&duty.shared.admin),
            &who,
            &offer,
            section,
        ) {
            Ok(()) => success(Vec::new()),
            Err(failure) => fail(failure.code, failure.message),
        }
    };
    drop(credential);
    finish_protected(vault, summary, &reply, answer)
}

/// Lifts a freeze and replies; false when the vault must be given up. This runs in the key
/// holder, which sees presence and writes the log; the decider holds the freeze and lifts it only
/// after the entry is in the log (A8, W29).
fn serve_unfreeze(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: ApproveCmd,
    scope: Option<[u8; 32]>,
) -> bool {
    let ApproveCmd {
        who,
        polkit,
        credential,
        reply,
    } = given;
    let mut ledger = VaultLedger { vault, now: now() };
    let answer = {
        let check = passphrase_check(vault, credential.as_ref());
        let offer = Offer::proof(polkit, &check);
        match approve::unfreeze(
            &duty.shared.admin,
            &mut ledger,
            &duty.shared.presence,
            &holder_admin::DeciderPolkit::new(&duty.shared.admin),
            &who,
            &offer,
            scope,
        ) {
            Ok(()) => success(Vec::new()),
            Err(failure) => fail(failure.code, failure.message),
        }
    };
    drop(credential);
    finish_protected(vault, summary, &reply, answer)
}

/// Takes a new `guard.toml` and replies; false when the vault must be given up.
fn serve_guard_config(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: ApproveCmd,
    text: &[u8],
) -> bool {
    let ApproveCmd {
        who,
        polkit,
        credential,
        reply,
    } = given;
    let mut ledger = VaultLedger { vault, now: now() };
    let answer = {
        let check = passphrase_check(vault, credential.as_ref());
        let offer = Offer::proof(polkit, &check);
        match approve::change_guard_settings(
            &duty.shared.admin,
            &mut ledger,
            &duty.shared.presence,
            &holder_admin::DeciderPolkit::new(&duty.shared.admin),
            &who,
            &offer,
            text,
        ) {
            Ok(()) => success(Vec::new()),
            Err(failure) => fail(failure.code, failure.message),
        }
    };
    drop(credential);
    finish_protected(vault, summary, &reply, answer)
}

/// Takes back a standing approval and replies; false when the vault must be given up.
fn serve_revoke(
    duty: &Duty,
    vault: &SharedVault,
    summary: &Arc<Mutex<Option<Summary>>>,
    given: RevokeCmd,
) -> bool {
    let RevokeCmd {
        who,
        rule,
        policy,
        reply,
    } = given;
    let mut ledger = VaultLedger { vault, now: now() };
    let answer = match approve::revoke_standing_rule(
        &duty.shared.admin,
        &mut ledger,
        &duty.shared.presence,
        &who,
        rule,
        policy,
    ) {
        Ok(()) => success(Vec::new()),
        Err(failure) => fail(failure.code, failure.message),
    };
    finish_protected(vault, summary, &reply, answer)
}

/// What an owner thread needs to know about its place: whose vault it holds and the process's
/// shared state.
pub(crate) struct Duty {
    pub(crate) shared: Arc<Shared>,
    pub(crate) uid: u32,
}

/// The check of a passphrase against the vault, run only when the user may try.
pub(crate) fn passphrase_check<'a>(
    vault: &'a SharedVault,
    credential: Option<&'a Secret>,
) -> impl Fn() -> bool + 'a {
    move || {
        credential.is_some_and(|secret| {
            with_vault(vault, |v| v.confirm(&secret.credential()).is_ok()).unwrap_or(false)
        })
    }
}

/// Takes one answer to a prompt for the vault (A3, A14).
///
/// A passphrase is checked by the unlock path under the vault's lock, which costs one key
/// derivation (about a second) and is gated by the limiter; polkit runs with no lock at all.
fn approve_answer(
    duty: &Duty,
    vault: &SharedVault,
    who: &Who,
    polkit: Option<PolkitSubject>,
    credential: Option<&Secret>,
) -> HolderReply {
    let mut ledger = VaultLedger { vault, now: now() };
    let check = passphrase_check(vault, credential);
    let offer = if who.answer == crypthix_api::admin_channel::Answer::Always {
        Offer::proof(polkit, &check)
    } else {
        Offer::Nothing
    };
    match approve::approve(
        &duty.shared.admin,
        &mut ledger,
        &duty.shared.presence,
        &holder_admin::DeciderPolkit::new(&duty.shared.admin),
        who,
        &offer,
    ) {
        Ok(()) => success(Vec::new()),
        Err(failure) => fail(failure.code, failure.message),
    }
}

/// Runs `f` on the vault; `None` when it was given up already or a panic of another thread (the
/// one that serves a mount) poisoned its lock. Poison is a bug and is never reached into: the
/// caller gives the vault up.
pub(crate) fn with_vault<T>(vault: &SharedVault, f: impl FnOnce(&mut HeldVault) -> T) -> Option<T> {
    let mut guard = vault.lock().ok()?;
    guard.as_mut().map(f)
}

/// Answers a `log` request; false if the vault is gone.
fn serve_log(vault: &SharedVault, reply: &Sender<HolderReply>) -> bool {
    let Some(result) = with_vault(vault, |v| v.log(LOG_LINES)) else {
        let _ = reply.send(unusable());
        return false;
    };
    let _ = reply.send(log_reply(result));
    true
}

fn log_reply(
    result: Result<
        (
            Vec<crypthix_vault::log::LogLine>,
            crypthix_vault::log::LogReport,
        ),
        VaultError,
    >,
) -> HolderReply {
    match result {
        Ok((lines, report)) => {
            let text: Vec<String> = lines.iter().map(ToString::to_string).collect();
            success(vec![
                field("summary", Field::Str(report.summary())),
                field("lines", Field::Str(text.join("\n"))),
            ])
        }
        Err(error) => from_vault_error(&error),
    }
}

fn rotate_reply(result: &Result<Rotated, VaultError>) -> HolderReply {
    match result {
        Ok(done) => success(vec![
            field("epoch", Field::Int(u64::from(done.epoch))),
            field("root", Field::Int(done.root_seq)),
            field("nodes", Field::Int(done.nodes)),
        ]),
        Err(error) => from_vault_error(error),
    }
}

pub(crate) fn unusable() -> HolderReply {
    fail(
        ErrorCode::Locked,
        "the vault was locked because it can no longer be trusted: unlock it again",
    )
}

/// The vault is dropped, with its writer lock, whoever else holds the handle (the thread that
/// serves a mount sees an empty slot and answers every request with an error): for a lock, and
/// after a write that landed but that the vault could not follow, so that the user unlocks again
/// and the open catches the device state up (FS-81, FS-87). The senders of anything still queued
/// see the owner gone and answer `locked`.
fn give_up(summary: &Arc<Mutex<Option<Summary>>>, vault: &SharedVault) {
    set_summary(summary, None);
    // A poisoned lock still holds the vault: it is dropped all the same, which is the one
    // thing to do with it.
    let mut guard = vault
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    drop(guard.take());
}

/// The puts that go in one commit (FS-59), starting from `first`: those already queued, at most
/// [`MAX_GROUP`], one for each path (a commit makes a path once, FS-96). A second put of a path
/// and every other command waits, in order, for the next turn.
fn collect_group(
    first: (String, PutJob, Sender<HolderReply>),
    pending: &mut VecDeque<Cmd>,
    rx: &Receiver<Cmd>,
) -> Vec<(PutJob, Sender<HolderReply>)> {
    let mut paths: HashSet<String> = HashSet::from([first.0]);
    let mut group = vec![(first.1, first.2)];
    while group.len() < MAX_GROUP {
        let Some(next) = pending.pop_front().or_else(|| rx.try_recv().ok()) else {
            break;
        };
        match next {
            Cmd::Put { path, job, reply } if !paths.contains(&path) => {
                paths.insert(path);
                group.push((job, reply));
            }
            other => {
                pending.push_front(other);
                break;
            }
        }
    }
    group
}

pub(crate) fn set_summary(slot: &Arc<Mutex<Option<Summary>>>, value: Option<Summary>) {
    // A poisoned lock is a bug, as the style guide says.
    *slot.lock().expect("the summary lock is never poisoned") = value;
}

/// What opens the vault.
pub(crate) enum Secret {
    Passphrase(Passphrase),
    Recovery(String),
}

impl Secret {
    pub(crate) fn credential(&self) -> Credential<'_> {
        match self {
            Secret::Passphrase(p) => Credential::Passphrase(p),
            Secret::Recovery(text) => Credential::Recovery(text),
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        if let Secret::Recovery(text) = self {
            wipe_string(std::mem::take(text));
        }
    }
}

/// Reads the credential from the read end of a pipe the caller already filled and closed. The
/// descriptor is non-blocking, so a writer that still holds the pipe open is an error and not a
/// wait; the bytes are read into a fixed buffer that is wiped after.
fn read_credential(fd: OwnedFd, recovery: bool) -> Result<Secret, String> {
    rustix::fs::fcntl_setfl(&fd, rustix::fs::OFlags::NONBLOCK)
        .map_err(|e| format!("credential pipe: {e}"))?;
    let mut file = File::from(fd);
    let mut buffer = [0_u8; MAX_READ + 1];
    let mut length = 0;
    let outcome = loop {
        match file.read(&mut buffer[length..]) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                length += n;
                if length > MAX_READ {
                    break Err("the credential is longer than the limit".to_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                break Err("the credential pipe was not closed by its writer".to_owned());
            }
            Err(e) => break Err(format!("credential pipe: {}", e.kind())),
        }
    };
    let text = outcome.and_then(|()| {
        let mut end = length;
        while end > 0 && matches!(buffer[end - 1], b'\n' | b'\r') {
            end -= 1;
        }
        if end > MAX_SECRET {
            return Err("the credential is longer than the limit".to_owned());
        }
        let mut text = String::with_capacity(MAX_SECRET);
        text.push_str(
            std::str::from_utf8(&buffer[..end])
                .map_err(|_| "the credential is not text".to_owned())?,
        );
        Ok(text)
    });
    wipe(&mut buffer);
    let text = text?;
    if text.is_empty() {
        wipe_string(text);
        return Err("the credential is empty".to_owned());
    }
    if recovery {
        Ok(Secret::Recovery(text))
    } else {
        Passphrase::new_normalized(text)
            .map(Secret::Passphrase)
            .map_err(|e| format!("memory: {e}"))
    }
}

fn is_regular(fd: &OwnedFd) -> bool {
    rustix::fs::fstat(fd).is_ok_and(|s| {
        rustix::fs::FileType::from_raw_mode(s.st_mode) == rustix::fs::FileType::RegularFile
    })
}

/// Whether reads and writes on a file system of this magic number can be stalled by a program
/// that is not this daemon: a FUSE server the caller runs, a network share. A source or sink
/// there could hold the vault's one owner thread, and with it every later request of the user,
/// `lock` included, for as long as the caller likes (R-8, R-33).
const fn can_stall(magic: u64) -> bool {
    matches!(
        magic,
        0x6573_5546 // FUSE
        | 0x6969 // NFS
        | 0x517B // SMB
        | 0xFE53_4D42 // SMB2
        | 0xFF53_4D42 // CIFS
        | 0x0102_1997 // 9P
        | 0x00C3_6400 // Ceph
        | 0x5346_414F // AFS
    )
}

fn is_local(fd: &OwnedFd) -> bool {
    rustix::fs::fstatfs(fd).is_ok_and(|s| !can_stall(u64::try_from(s.f_type).unwrap_or(0)))
}

pub(crate) fn is_pipe(fd: &OwnedFd) -> bool {
    rustix::fs::fstat(fd)
        .is_ok_and(|s| rustix::fs::FileType::from_raw_mode(s.st_mode) == rustix::fs::FileType::Fifo)
}

fn open_handle(shared: &Shared, uid: u32) -> Option<(u64, Sender<Cmd>, SharedSummary)> {
    let map = shared
        .vaults
        .lock()
        .expect("the map lock is never poisoned");
    match map.get(&uid) {
        Some(Slot::Open(h)) => Some((h.id, h.tx.clone(), Arc::clone(&h.summary))),
        _ => None,
    }
}

fn ask(shared: &Shared, uid: u32, make: impl FnOnce(Sender<HolderReply>) -> Cmd) -> HolderReply {
    ask_as(shared, uid, make).1
}

/// As [`ask`], with the ID of the handle that was asked (none when the vault is locked), so that
/// a caller who removes the slot afterwards removes only that handle's.
fn ask_as(
    shared: &Shared,
    uid: u32,
    make: impl FnOnce(Sender<HolderReply>) -> Cmd,
) -> (Option<u64>, HolderReply) {
    let Some((id, tx, _)) = open_handle(shared, uid) else {
        return (
            None,
            fail(ErrorCode::Locked, "the vault is locked: unlock it first"),
        );
    };
    let (reply_tx, reply_rx) = mpsc::channel();
    let answer = if tx.send(make(reply_tx)).is_ok() {
        reply_rx.recv().ok()
    } else {
        None
    };
    let reply = answer.unwrap_or_else(|| {
        // The owner stopped (a write it could not follow, FS-81): the vault is locked now.
        remove_handle(shared, uid, id);
        fail(
            ErrorCode::Locked,
            "the vault was locked after a write it could not follow: unlock it again",
        )
    });
    (Some(id), reply)
}

/// Takes the user's slot out of the map if it still holds handle `id`: a vault unlocked again
/// meanwhile has another ID and stays.
fn remove_handle(shared: &Shared, uid: u32, id: u64) {
    let mut map = shared
        .vaults
        .lock()
        .expect("the map lock is never poisoned");
    if matches!(map.get(&uid), Some(Slot::Open(h)) if h.id == id) {
        map.remove(&uid);
    }
}

/// Locks the user's vault: the owner thread drops it, with its keys, before it answers, and the
/// slot goes. The one way to give a vault up, for a `lock` request and for the sleep wipe.
fn lock_user(shared: &Shared, uid: u32) -> HolderReply {
    let (id, reply) = ask_as(shared, uid, Cmd::Lock);
    if let (Some(id), true) = (id, reply.ok) {
        remove_handle(shared, uid, id);
    }
    reply
}

fn unlock(shared: &Arc<Shared>, uid: u32, recovery: bool, fd: OwnedFd) -> HolderReply {
    if !is_pipe(&fd) {
        return fail(ErrorCode::Usage, "the credential descriptor is not a pipe");
    }
    unlock_by(shared, uid, move |_, _| {
        read_credential(fd, recovery).map_err(|m| fail(ErrorCode::Usage, m))
    })
}

/// Unlocks through the vault's TPM slot (O3): the chip gives the root, which opens the vault as
/// the recovery text does. A wrong PIN counts as a failed try; nothing else the chip says does.
fn unlock_through_tpm(shared: &Arc<Shared>, uid: u32, fd: Option<OwnedFd>) -> HolderReply {
    unlock_by(shared, uid, move |path, vault_id| {
        let text = holder_tpm::unlock_text(shared.tpm.as_ref(), path, vault_id, fd)?;
        // The text is the one buffer's; the string the vault opens with is wiped by `Secret`.
        std::str::from_utf8(text.as_slice())
            .map(|words| Secret::Recovery(words.to_owned()))
            .map_err(|_| fail(ErrorCode::Failed, "the recovery text is not text"))
    })
}

/// The unlock, whatever supplies the secret: one at a time for a user, the failed tries counted,
/// the slot of the map held while the vault opens.
fn unlock_by(
    shared: &Arc<Shared>,
    uid: u32,
    secret: impl FnOnce(&Path, &VaultId) -> Result<Secret, HolderReply>,
) -> HolderReply {
    let wait = shared
        .guesses
        .lock()
        .expect("the guess lock is never poisoned")
        .allow(uid, Instant::now());
    if let Err(wait) = wait {
        return fail(
            ErrorCode::Busy,
            format!(
                "too many failed unlocks in a row: try again in {} seconds",
                wait.as_secs() + 1
            ),
        );
    }
    {
        let mut map = shared
            .vaults
            .lock()
            .expect("the map lock is never poisoned");
        if shared.asleep.load(std::sync::atomic::Ordering::SeqCst) {
            return fail(
                ErrorCode::Busy,
                "the machine is going to sleep: unlock again after it wakes",
            );
        }
        if map.contains_key(&uid) {
            return fail(ErrorCode::Usage, "the vault is already unlocked");
        }
        map.insert(uid, Slot::Unlocking);
    }
    let result = unlock_inner(shared, uid, secret);
    {
        // Only a failure to open the vault counts: a bad descriptor or an unusable folder is not
        // a guess. The log line holds the user and a count, never a credential.
        let mut guesses = shared
            .guesses
            .lock()
            .expect("the guess lock is never poisoned");
        match &result {
            Ok(_) => guesses.succeeded(uid),
            Err(reply) if matches!(reply.code, Some(ErrorCode::Failed | ErrorCode::Damage)) => {
                let count = guesses.failed(uid, Instant::now());
                eprintln_note(&format!(
                    "crypthixd: unlock failed for user {uid} ({count} in a row)"
                ));
            }
            Err(_) => {}
        }
    }
    let mut map = shared
        .vaults
        .lock()
        .expect("the map lock is never poisoned");
    match result {
        Ok((handle, summary)) => {
            // A sleep began while the vault was opening: the wipe found no open slot, so this
            // one gives the vault up again before the machine sleeps with its keys.
            let slept = shared.asleep.load(std::sync::atomic::Ordering::SeqCst);
            map.insert(uid, Slot::Open(handle));
            if slept {
                drop(map);
                let _ = lock_user(shared, uid);
                let _ = release_keys(shared);
                return fail(
                    ErrorCode::Busy,
                    "the machine is going to sleep: unlock again after it wakes",
                );
            }
            success(summary_fields(&summary))
        }
        Err(reply) => {
            map.remove(&uid);
            reply
        }
    }
}

fn unlock_inner(
    shared: &Arc<Shared>,
    uid: u32,
    secret: impl FnOnce(&Path, &VaultId) -> Result<Secret, HolderReply>,
) -> Result<(Handle, Summary), HolderReply> {
    let layout = |e: LayoutError| {
        fail(
            ErrorCode::Refused,
            format!("the store folder is not usable: {e:?}"),
        )
    };
    let user_dir = shared.root.user_dir(uid).map_err(layout)?;
    let (name, path) = shared.root.the_vault(&user_dir).map_err(layout)?;
    let bytes = parse_hex16(&name)
        .ok_or_else(|| fail(ErrorCode::Failed, "the vault folder name is not an ID"))?;
    let vault_id = VaultId::try_from_bytes(bytes)
        .map_err(|_| fail(ErrorCode::Failed, "the vault ID is not valid"))?;
    let secret = secret(&path, &vault_id)?;
    let (tx, rx) = mpsc::channel();
    let summary = Arc::new(Mutex::new(None));
    let (opened_tx, opened_rx) = mpsc::channel();
    let shared_summary = Arc::clone(&summary);
    let duty = Duty {
        shared: Arc::clone(shared),
        uid,
    };
    std::thread::Builder::new()
        .name("vault-owner".to_owned())
        .spawn(move || {
            owner_thread(
                &duty,
                &path,
                vault_id,
                secret,
                &rx,
                &shared_summary,
                &opened_tx,
            );
        })
        .map_err(|e| {
            fail(
                ErrorCode::Failed,
                format!("cannot start the vault's owner: {}", e.kind()),
            )
        })?;
    match opened_rx.recv() {
        Ok(Ok(first)) => Ok((
            Handle {
                id: NEXT_HANDLE.fetch_add(1, Ordering::Relaxed),
                tx,
                summary,
            },
            first,
        )),
        Ok(Err(error)) => Err(from_vault_error(&error)),
        Err(_) => Err(fail(
            ErrorCode::Failed,
            "the vault's owner stopped while opening",
        )),
    }
}

/// The wipe state of `status` as `key=value` words: where the listener is (its text comes last,
/// since it may hold spaces), how many times the key arenas were released, how many a live key
/// kept at the last release and how many screen locks could not be tied to a user (every vault
/// was given up for them).
fn sleep_wipe_text(listener: &str, wipes: u64, arenas_kept: u64, unresolved: u64) -> String {
    format!(
        "wipes={wipes} arenas_kept={arenas_kept} unresolved_locks={unresolved} listener={listener}"
    )
}

fn status(shared: &Shared, uid: u32) -> HolderReply {
    let memory = secure_mem::status();
    let level = |l: Option<secure_mem::Level>| l.map_or("none yet", secure_mem::Level::as_str);
    let dump = crypthix_hardening::process::dump_state();
    let mut fields = vec![
        field("keys_level", Field::Str(level(memory.key_level).to_owned())),
        field(
            "buffers_level",
            Field::Str(level(memory.buffer_level).to_owned()),
        ),
        field(
            "minimum_level",
            Field::Str(memory.minimum.as_str().to_owned()),
        ),
        field(
            "core_dumps",
            Field::Bool(dump.map_or(true, |d| d.dumpable || d.core_limit != Some(0))),
        ),
        // For the front, which decides the mode and passes no more of it on.
        field(
            DAEMON_RECORDS_FIELD,
            Field::Str(process_gap_for_status(shared)),
        ),
        // One field, since the answer is at its field limit: `key=value` words that a reader
        // splits on spaces (the listener's state is one word or none of them has a space).
        field(
            "sleep_wipe",
            Field::Str(sleep_wipe_text(
                &shared
                    .sleep_wipe
                    .lock()
                    .expect("the sleep state lock is never poisoned"),
                shared.key_wipes.load(std::sync::atomic::Ordering::Relaxed),
                shared
                    .arenas_kept
                    .load(std::sync::atomic::Ordering::Relaxed),
                shared
                    .lock_unresolved
                    .load(std::sync::atomic::Ordering::Relaxed),
            )),
        ),
    ];
    // What the mount process holds, which is no key: only the fields it is asked for are taken.
    if shared.mounter.present()
        && let Ok(reply) = shared.mounter.order(
            &HolderRequest {
                uid,
                gid: 0,
                pid: 0,
                start_ticks: 0,
                request: Request::Status,
            },
            &[],
        )
        && reply.ok
    {
        fields.extend(
            reply
                .fields
                .into_iter()
                .filter(|(name, _)| matches!(name.as_str(), "mount_key_slots" | "mount_core_dumps"))
                .take(2),
        );
    }
    match open_handle(shared, uid) {
        Some((_, _, summary)) => {
            let held = summary
                .lock()
                .expect("the summary lock is never poisoned")
                .clone();
            fields.push(field("unlocked", Field::Bool(held.is_some())));
            if let Some(s) = held {
                fields.extend(summary_fields(&s));
                fields.extend(shared.notify.status_fields(uid));
            }
        }
        None => fields.push(field("unlocked", Field::Bool(false))),
    }
    success(fields)
}

/// Gives up every open vault and releases the key arenas, for the sleep of the machine (M-11). A
/// mounted vault is given up as well: its mount then answers errors and is taken down at the
/// user's next request (`reap`). From here until [`resume`] no vault opens, and one that is
/// opening when this runs is locked again as soon as it has opened (`unlock_by`), so no key
/// crosses the sleep. The users are locked side by side: an owner thread busy with a long
/// commit delays only its own user, and logind waits for the lock only a few seconds (R-144).
pub(crate) fn wipe_all(shared: &Shared) -> secure_mem::Released {
    lock_all(shared, true)
}

/// A screen lock whose user cannot be found out (F-135): every user's vault is given up and the
/// arenas released, as for a sleep but with no sleep flag, so a user may unlock again at once. It
/// fails closed: a lock that names no user is more likely a lock of one of them than of nobody.
pub(crate) fn wipe_every_user(shared: &Shared) -> secure_mem::Released {
    shared
        .lock_unresolved
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    lock_all(shared, false)
}

fn lock_all(shared: &Shared, sleeping: bool) -> secure_mem::Released {
    let users: Vec<u32> = {
        // The flag is set with the map held, so an unlock that is about to begin either sees it
        // or has already put its slot in the map.
        let map = shared
            .vaults
            .lock()
            .expect("the map lock is never poisoned");
        if sleeping {
            shared
                .asleep
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        map.iter()
            .filter(|(_, slot)| matches!(slot, Slot::Open(_)))
            .map(|(uid, _)| *uid)
            .collect()
    };
    std::thread::scope(|scope| {
        for uid in users {
            scope.spawn(move || {
                let _ = lock_user(shared, uid);
            });
        }
    });
    release_keys(shared)
}

/// The screen of one of `uid`'s sessions was locked (M-11): that user's vault is given up and the
/// key arenas no live key uses are released. Other users' vaults stay, and a user may unlock
/// again at once (no sleep is coming). Returns what the release did, or `None` when the user had
/// no open vault.
pub(crate) fn wipe_user(shared: &Shared, uid: u32) -> Option<secure_mem::Released> {
    lock_user(shared, uid).ok.then(|| release_keys(shared))
}

/// The machine is awake again (or the sleep did not happen): vaults may be opened.
pub(crate) fn resume(shared: &Shared) {
    shared
        .asleep
        .store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Unmaps and wipes the key arenas no live key uses, after a lock or before a sleep (M-11).
fn release_keys(shared: &Shared) -> secure_mem::Released {
    shared
        .key_wipes
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let released = secure_mem::release_key_arenas();
    shared
        .arenas_kept
        .store(released.kept as u64, std::sync::atomic::Ordering::Relaxed);
    released
}

fn mounts(shared: &Shared) -> std::sync::MutexGuard<'_, HashMap<u32, MountSlot>> {
    shared
        .mounts
        .lock()
        .expect("the mount lock is never poisoned")
}

/// Mounts the caller's unlocked vault at `path`: only with a mount process to serve it, only
/// for a path the helper would take, and through the helper. The table's lock is not held while
/// the helper or the mount process is asked: the user's entry is reserved first, so a second
/// mount, an unmount or a lock of the same user meanwhile is refused.
fn mount_vault(shared: &Arc<Shared>, uid: u32, gid: u32, path: &str) -> HolderReply {
    if !shared.mounter.present() {
        return fail(ErrorCode::Unavailable, NO_MOUNT_PROCESS);
    }
    if !crypthix_fs::helper_proto::valid_path(path.as_bytes()) {
        return fail(
            ErrorCode::Usage,
            "the mount point must be an absolute path with no empty, . or .. component",
        );
    }
    {
        let mut table = mounts(shared);
        if table.contains_key(&uid) {
            return fail(ErrorCode::Usage, "the vault is already mounted");
        }
        table.insert(uid, MountSlot::Busy(path.to_owned()));
    }
    let started = start_mount(shared, uid, gid, path);
    let mut table = mounts(shared);
    match started {
        Ok(mounted) => {
            table.insert(uid, MountSlot::Ready(mounted));
            success(vec![field("path", Field::Str(path.to_owned()))])
        }
        Err(reply) => {
            table.remove(&uid);
            reply
        }
    }
}

/// The slow part of [`mount_vault`], with the user's entry reserved.
fn start_mount(
    shared: &Arc<Shared>,
    uid: u32,
    gid: u32,
    path: &str,
) -> Result<Mounted, HolderReply> {
    let Some((_, owner, _)) = open_handle(shared, uid) else {
        return Err(fail(
            ErrorCode::Locked,
            "the vault is locked: unlock it first",
        ));
    };
    let (tx, rx) = mpsc::channel();
    let vault = if owner.send(Cmd::Vault(tx)).is_ok() {
        rx.recv().ok()
    } else {
        None
    };
    let Some(vault) = vault else {
        return Err(fail(
            ErrorCode::Locked,
            "the vault is locked: unlock it first",
        ));
    };
    mount::start(&shared.helper, &shared.mounter, vault, (uid, gid), path)
}

fn unmount_vault(shared: &Arc<Shared>, uid: u32, gid: u32, path: &str) -> HolderReply {
    // The entry is marked busy before the slow part (a request to the helper, then the end of
    // the serving thread), so no other request of any user waits on the table meanwhile and the
    // user's own requests still see a mount; it goes back if the helper could not take the
    // mount down.
    let Some(mut mounted) = take_ready(shared, uid, |m| m.path == path) else {
        return fail(ErrorCode::Usage, "nothing is mounted there");
    };
    let stopped = mounted.stop(&shared.helper, (uid, gid));
    let mut table = mounts(shared);
    match stopped {
        Ok(()) => {
            table.remove(&uid);
            success(Vec::new())
        }
        Err(reply) => {
            table.insert(uid, MountSlot::Ready(mounted));
            reply
        }
    }
}

/// Takes `uid`'s mount out of its entry, which is left busy, when it is served and `which`
/// holds for it.
fn take_ready(shared: &Shared, uid: u32, which: impl FnOnce(&Mounted) -> bool) -> Option<Mounted> {
    let mut table = mounts(shared);
    let slot = table.get_mut(&uid)?;
    let MountSlot::Ready(mounted) = slot else {
        return None;
    };
    if !which(mounted) {
        return None;
    }
    let busy = MountSlot::Busy(mounted.path.clone());
    match std::mem::replace(slot, busy) {
        MountSlot::Ready(mounted) => Some(mounted),
        MountSlot::Busy(_) => None,
    }
}

/// Lets go of what a user's mount and vault left behind when the vault was given up (a lock, a
/// write the vault could not follow) or the serving thread ended (the kernel closed the
/// connection, the mount was taken down from outside): the mount is taken down through the
/// helper as far as it can be, and the entry goes, so that the vault can be locked, unlocked and
/// mounted again. Called before every request of the user (M-11: a mount must never keep a vault
/// from locking).
fn reap(shared: &Arc<Shared>, uid: u32, gid: u32) {
    let gone = {
        let mut map = shared
            .vaults
            .lock()
            .expect("the map lock is never poisoned");
        let given_up = match map.get(&uid) {
            Some(Slot::Open(h)) => h
                .summary
                .lock()
                .expect("the summary lock is never poisoned")
                .is_none(),
            Some(Slot::Unlocking) => false,
            None => true,
        };
        if given_up && matches!(map.get(&uid), Some(Slot::Open(_))) {
            // The owner gave the vault up: the slot is stale, and an unlock may take its place.
            map.remove(&uid);
        }
        given_up
    };
    if let Some(mut mounted) = take_ready(shared, uid, |m| gone || m.ended()) {
        // Whether the helper can still take it down or nothing is left of it, the entry is gone.
        let _ = mounted.stop(&shared.helper, (uid, gid));
        mounts(shared).remove(&uid);
    }
}

/// Why no vault can be mounted.
const NO_MOUNT_PROCESS: &str = "the mount process is not running, so no vault can be mounted";

fn mount_status(shared: &Arc<Shared>, uid: u32) -> HolderReply {
    let available = shared.mounter.present();
    let mut fields = vec![field("available", Field::Bool(available))];
    if !available {
        fields.push(field("why", Field::Str(NO_MOUNT_PROCESS.to_owned())));
    }
    match mounts(shared).get(&uid) {
        Some(slot) => {
            fields.push(field("mounted", Field::Bool(true)));
            fields.push(field("path", Field::Str(slot.path().to_owned())));
        }
        None => fields.push(field("mounted", Field::Bool(false))),
    }
    success(fields)
}

/// Tells the decider's guard that the process behind a get, a put or a restore of a path touched
/// it: the API reaches the vault without the mount, so this is the only way the guard sees it
/// (A6, A7). The path goes as a hash and the program is the decider's to read from the process
/// ID, with the start time the front saw, so a reused ID is no one else's touch. The touch is
/// sent and not waited for: a decider that is down, slow or flooded costs the request nothing,
/// and the touch is dropped when the channel is busy or full (the guard is a detector, not a
/// gate). It shares neither the owed answers nor the wait of the prompts, which it never reads.
fn note_touch(shared: &Arc<Shared>, request: &HolderRequest) {
    let (path, touch) = match &request.request {
        Request::Get { path } => (path, ApiTouch::Get),
        Request::Put { path, .. } => (path, ApiTouch::Put),
        Request::SnapshotRestore { path, .. } => (path, ApiTouch::Restore),
        _ => return,
    };
    shared.admin.notify(&AdminAsk::GuardApi {
        uid: request.uid,
        pid: request.pid,
        start_ticks: request.start_ticks,
        path: crypthix_guard::Guard::hash_of(path.as_bytes()),
        touch,
    });
}

#[expect(clippy::too_many_lines, reason = "a flat dispatch over every command")]
fn handle(shared: &Arc<Shared>, request: HolderRequest, mut fds: Vec<OwnedFd>) -> HolderReply {
    let uid = request.uid;
    if fds.len() != request.request.descriptors() {
        return fail(ErrorCode::Usage, "wrong number of descriptors");
    }
    reap(shared, uid, request.gid);
    note_touch(shared, &request);
    match request.request {
        Request::Status => status(shared, uid),
        Request::Unlock { recovery } => match fds.pop() {
            Some(fd) => unlock(shared, uid, recovery, fd),
            None => fail(ErrorCode::Usage, "wrong number of descriptors"),
        },
        Request::Lock => {
            if shared
                .mounts
                .lock()
                .expect("the mount lock is never poisoned")
                .contains_key(&uid)
            {
                return fail(ErrorCode::Usage, "the vault is mounted: unmount it first");
            }
            let reply = lock_user(shared, uid);
            if reply.ok {
                // The vault, with its keys, is gone: the arenas no key lives in are unmapped and
                // wiped, so no secret mapping stays behind a lock (M-11).
                let _ = release_keys(shared);
            }
            reply
        }
        Request::Put { path, secret } => {
            let Some(fd) = fds.pop() else {
                return fail(ErrorCode::Usage, "wrong number of descriptors");
            };
            if !is_regular(&fd) {
                return fail(ErrorCode::Usage, "the source is not a regular file");
            }
            if !is_local(&fd) {
                return fail(
                    ErrorCode::Usage,
                    "the source is on a file system that another program serves",
                );
            }
            let Ok(index_path) = IndexPath::try_new(path.as_bytes()) else {
                return fail(ErrorCode::Usage, "the vault path is refused");
            };
            let class = if secret {
                ObjectClass::Secret
            } else {
                ObjectClass::Ordinary
            };
            let job = PutJob {
                path: index_path,
                class,
                source: File::from(fd),
            };
            ask(shared, uid, |reply| Cmd::Put { path, job, reply })
        }
        Request::Get { path } => {
            let Some(fd) = fds.pop() else {
                return fail(ErrorCode::Usage, "wrong number of descriptors");
            };
            if !is_regular(&fd) {
                return fail(ErrorCode::Usage, "the target is not a regular file");
            }
            if !is_local(&fd) {
                return fail(
                    ErrorCode::Usage,
                    "the target is on a file system that another program serves",
                );
            }
            let sink = File::from(fd);
            ask(shared, uid, |reply| Cmd::Get { path, sink, reply })
        }
        Request::Verify => ask(shared, uid, Cmd::Verify),
        Request::Log => ask(shared, uid, Cmd::Log),
        Request::Rotate => ask(shared, uid, Cmd::Rotate),
        snapshot @ (Request::SnapshotList
        | Request::SnapshotCreate
        | Request::SnapshotPending
        | Request::SnapshotCancel { .. }
        | Request::SnapshotRestore { .. }) => snapshot_request(shared, uid, snapshot),
        Request::SnapshotDelete { seq, polkit } => protected_request(
            shared,
            &request,
            LockChange::Delete(seq),
            if polkit {
                ApiOffer::Polkit
            } else {
                ApiOffer::Passphrase
            },
            fds.pop(),
        ),
        Request::GuardExcept { program, polkit } => protected_request(
            shared,
            &request,
            LockChange::GuardException(program),
            if polkit {
                ApiOffer::Polkit
            } else {
                ApiOffer::Passphrase
            },
            fds.pop(),
        ),
        Request::GuardLearning => match shared.admin.call(&AdminAsk::GuardLearning { uid }) {
            Ok(reply) => holder_admin::learning_reply(&reply),
            Err(why) => fail(ErrorCode::Failed, why),
        },
        Request::SnapshotUnpin { seq, polkit } => protected_request(
            shared,
            &request,
            LockChange::Unpin(seq),
            if polkit {
                ApiOffer::Polkit
            } else {
                ApiOffer::Passphrase
            },
            fds.pop(),
        ),
        Request::RetentionSet {
            hourly,
            daily,
            weekly,
            presence,
        } => protected_request(
            shared,
            &request,
            LockChange::Retention {
                hourly,
                daily,
                weekly,
            },
            presence,
            fds.pop(),
        ),
        Request::SnapshotRestoreAll { at, polkit } => {
            restore_all_request(shared, &request, at, polkit, fds.pop())
        }
        Request::Rollback {
            offender,
            scope,
            mode,
            snapshot,
        } => rollback_request(
            shared,
            &request,
            (offender, scope, mode, snapshot),
            fds.pop(),
        ),
        Request::Mount { path } => mount_vault(shared, uid, request.gid, &path),
        Request::Unmount { path } => unmount_vault(shared, uid, request.gid, &path),
        Request::MountStatus => mount_status(shared, uid),
        Request::Prompts => match shared.admin.call(&AdminAsk::List { uid }) {
            Ok(reply) => holder_admin::prompts_reply(&reply),
            Err(why) => fail(ErrorCode::Failed, why),
        },
        Request::Approve {
            id,
            decision,
            polkit,
        } => approve_request(shared, &request, id, decision, polkit, fds.pop()),
        Request::AgentFeed { agent } => agent_feed(shared, uid, agent),
        Request::AgentScope { ref cgroup, id } => agent_scope(shared, &request, cgroup, id),
        Request::Review { polkit } => review_request(shared, &request, polkit, fds.pop()),
        Request::AgentAdd {
            ref section,
            polkit,
        } => agent_add_request(shared, &request, section.clone(), polkit, fds.pop()),
        Request::GuardUnfreeze { scope, polkit } => {
            let (who, polkit, credential) =
                match protected_parts(shared, &request, (0, Answer::Always, polkit), fds.pop()) {
                    Ok(parts) => parts,
                    Err(refusal) => return refusal,
                };
            ask(shared, uid, |reply| {
                Cmd::GuardUnfreeze(
                    ApproveCmd {
                        who,
                        polkit,
                        credential,
                        reply,
                    },
                    scope,
                )
            })
        }
        Request::GuardConfig { ref text, polkit } => {
            let (who, polkit, credential) =
                match protected_parts(shared, &request, (0, Answer::Always, polkit), fds.pop()) {
                    Ok(parts) => parts,
                    Err(refusal) => return refusal,
                };
            ask(shared, uid, |reply| {
                Cmd::GuardConfig(
                    ApproveCmd {
                        who,
                        polkit,
                        credential,
                        reply,
                    },
                    text.clone().into_bytes(),
                )
            })
        }
        Request::TpmStatus => ask(shared, uid, |reply| {
            Cmd::Tpm(holder_tpm::TpmCmd::Status(reply))
        }),
        Request::UnlockTpm { pin } => {
            unlock_through_tpm(shared, uid, if pin { fds.pop() } else { None })
        }
        Request::NotifyList
        | Request::NotifyAdd { .. }
        | Request::NotifyRemove { .. }
        | Request::NotifyKey { .. }
        | Request::NotifyTest { .. } => notify_request(shared, &request, fds),
        Request::TpmEnrol {
            ref pcrs,
            pin,
            consent,
            polkit,
        } => {
            // The descriptors are the presence passphrase, unless polkit, then the secrets.
            let Some(secrets_fd) = fds.pop() else {
                return fail(ErrorCode::Usage, "wrong number of descriptors");
            };
            let secrets = match holder_tpm::read_lines(secrets_fd, 1 + usize::from(pin)) {
                Ok(lines) => lines,
                Err(refusal) => return refusal,
            };
            tpm_command(
                shared,
                &request,
                polkit,
                fds.pop(),
                holder_tpm::Change::Enrol {
                    pcrs: pcrs.clone(),
                    consent,
                    has_pin: pin,
                    secrets,
                },
            )
        }
        Request::TpmRemove { polkit } => tpm_command(
            shared,
            &request,
            polkit,
            fds.pop(),
            holder_tpm::Change::Remove,
        ),
        Request::TpmReseal {
            ref states,
            pin,
            polkit,
        } => {
            let secrets = if pin {
                let Some(secrets_fd) = fds.pop() else {
                    return fail(ErrorCode::Usage, "wrong number of descriptors");
                };
                match holder_tpm::read_lines(secrets_fd, 1) {
                    Ok(lines) => lines,
                    Err(refusal) => return refusal,
                }
            } else {
                holder_tpm::Lines::empty()
            };
            tpm_command(
                shared,
                &request,
                polkit,
                fds.pop(),
                holder_tpm::Change::Reseal {
                    states: states.clone(),
                    has_pin: pin,
                    secrets,
                },
            )
        }
        Request::Rules => rules_request(shared, uid),
        Request::GuardStatus => match shared.admin.call(&AdminAsk::GuardStatus { uid }) {
            Ok(reply) => {
                let scopes = shared.admin.call(&AdminAsk::PlaybookStatus { uid });
                holder_admin::guard_reply_with_scopes(&reply, scopes.as_ref().ok())
            }
            Err(why) => fail(ErrorCode::Failed, why),
        },
        Request::Revoke { rule, policy } => revoke_request(shared, &request, rule, policy),
        Request::IncidentList => ask(shared, uid, |reply| {
            Cmd::Incident(holder_incident::IncidentCmd::List(reply))
        }),
        Request::IncidentShow { incident } => ask(shared, uid, |reply| {
            Cmd::Incident(holder_incident::IncidentCmd::Show { incident, reply })
        }),
        Request::IncidentClose { incident, polkit } => incident_act_request(
            shared,
            &request,
            (holder_incident::Act::Close, incident),
            polkit,
            fds.pop(),
        ),
        Request::IncidentRotate { incident, polkit } => incident_act_request(
            shared,
            &request,
            (holder_incident::Act::Rotate, incident),
            polkit,
            fds.pop(),
        ),
        Request::IncidentRevoke { incident, polkit } => incident_act_request(
            shared,
            &request,
            (holder_incident::Act::Revoke, incident),
            polkit,
            fds.pop(),
        ),
        _ => fail(ErrorCode::Usage, "unknown request"),
    }
}

/// The standing approvals of the policy.
fn rules_request(shared: &Arc<Shared>, uid: u32) -> HolderReply {
    match shared.admin.call(&AdminAsk::Rules { uid }) {
        Ok(reply) => holder_admin::rules_reply(&reply),
        Err(why) => fail(ErrorCode::Failed, why),
    }
}

/// Registers the launcher scope of an agent for the caller's user: the decider checks that the
/// caller is the installed command line and that the control group is the user's own.
fn agent_scope(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    cgroup: &str,
    id: u64,
) -> HolderReply {
    match shared.admin.call(&AdminAsk::RegisterScope {
        uid: request.uid,
        approver_pid: request.pid,
        cgroup: cgroup.as_bytes().to_vec(),
        id,
    }) {
        Ok(crypthix_api::admin_channel::AdminReply::Done) => success(Vec::new()),
        Ok(crypthix_api::admin_channel::AdminReply::Refused(why)) => fail(ErrorCode::Refused, why),
        Ok(_) => fail(ErrorCode::Failed, "the decider gave an unexpected answer"),
        Err(why) => fail(ErrorCode::Failed, why),
    }
}

/// The accesses of an agent, or the names of the agents that have any.
fn agent_feed(shared: &Arc<Shared>, uid: u32, agent: String) -> HolderReply {
    if agent.len() > crypthix_api::admin_channel::MAX_AGENT_NAME {
        return fail(ErrorCode::Usage, "the agent name is too long");
    }
    let names = agent.is_empty();
    match shared.admin.call(&AdminAsk::Feed { uid, agent }) {
        Ok(reply) => holder_admin::feed_reply(&reply, names),
        Err(why) => fail(ErrorCode::Failed, why),
    }
}

/// `[[agent]]` tables for the policy, from a caller the front admitted; the passphrase, if that
/// is how the user shows presence, is read from its pipe here, in the holder (A14).
fn agent_add_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    section: String,
    polkit: bool,
    fd: Option<OwnedFd>,
) -> HolderReply {
    let (who, polkit, credential) =
        match protected_parts(shared, request, (0, Answer::Always, polkit), fd) {
            Ok(parts) => parts,
            Err(refusal) => return refusal,
        };
    ask(shared, request.uid, |reply| {
        Cmd::AgentAdd(
            ApproveCmd {
                who,
                polkit,
                credential,
                reply,
            },
            section.into_bytes(),
        )
    })
}

/// Takes back one standing approval, from a caller the front admitted. It needs no presence: it
/// only removes a grant (A14), and the decider decides who may send it (M-26).
fn revoke_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    rule: u32,
    policy: [u8; 32],
) -> HolderReply {
    let (who, ..) = match protected_parts(shared, request, (0, Answer::Always, false), None) {
        Ok(parts) => parts,
        Err(refusal) => return refusal,
    };
    ask(shared, request.uid, |reply| {
        Cmd::Revoke(RevokeCmd {
            who,
            rule,
            policy,
            reply,
        })
    })
}

/// A review of an agent's changes, from a caller the front admitted; the passphrase, if that is
/// how the user shows presence, is read from its pipe here, in the holder (A14).
/// What a protected action's command needs from the request: who asks (the process the kernel
/// reported), the process polkit is asked about (with the start time the front read while its
/// pidfd showed the process alive; a caller whose start time is not known, zero, is never
/// authorised by polkit, CVE-2013-4288) and the passphrase, read here in the holder from the pipe
/// the caller filled, if that is how presence is shown (A14).
/// Sends one protected change of the TPM slot to the owner thread, with who asks and the
/// presence it shows (A14): the passphrase on `presence_fd`, or polkit.
fn tpm_command(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    polkit: bool,
    presence_fd: Option<OwnedFd>,
    change: holder_tpm::Change,
) -> HolderReply {
    let (who, polkit, credential) =
        match protected_parts(shared, request, (0, Answer::Always, polkit), presence_fd) {
            Ok(parts) => parts,
            Err(refusal) => return refusal,
        };
    ask(shared, request.uid, |reply| {
        Cmd::Tpm(holder_tpm::TpmCmd::Change(
            ApproveCmd {
                who,
                polkit,
                credential,
                reply,
            },
            change,
        ))
    })
}

/// A request about the notice destinations (M4): the list and the test go to the owner thread
/// as they are, and a change of the list is a protected action, like the TPM slot's.
#[cfg(feature = "webhooks")]
fn notify_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    mut fds: Vec<OwnedFd>,
) -> HolderReply {
    use crate::holder_notify::{Change, NotifyCmd};
    // The last descriptor of an addition and of a key request is the pipe the key is written to,
    // made non-blocking so that a caller who never reads cannot stall the owner thread (K-1).
    let sink = |fds: &mut Vec<OwnedFd>| -> Result<File, HolderReply> {
        let fd = fds
            .pop()
            .ok_or_else(|| fail(ErrorCode::Usage, "wrong number of descriptors"))?;
        let flags = rustix::fs::fcntl_getfl(&fd)
            .map_err(|_| fail(ErrorCode::Usage, "the key's descriptor is not usable"))?;
        rustix::fs::fcntl_setfl(&fd, flags | rustix::fs::OFlags::NONBLOCK)
            .map_err(|_| fail(ErrorCode::Usage, "the key's descriptor is not usable"))?;
        Ok(File::from(fd))
    };
    let (polkit, command) = match &request.request {
        Request::NotifyList => {
            return ask(shared, request.uid, |reply| {
                Cmd::Notify(NotifyCmd::List(reply))
            });
        }
        Request::NotifyTest { id } => {
            let id = *id;
            return ask(shared, request.uid, |reply| {
                Cmd::Notify(NotifyCmd::Test(id, reply))
            });
        }
        Request::NotifyAdd {
            format,
            url,
            polkit,
        } => {
            let key_sink = match sink(&mut fds) {
                Ok(file) => file,
                Err(refusal) => return refusal,
            };
            let change = Change::Add {
                format: format.clone(),
                url: url.clone(),
            };
            (*polkit, Err((change, Some(key_sink))))
        }
        Request::NotifyRemove { id, polkit } => (*polkit, Err((Change::Remove { id: *id }, None))),
        Request::NotifyKey { id, polkit } => match sink(&mut fds) {
            Ok(file) => (*polkit, Ok((*id, file))),
            Err(refusal) => return refusal,
        },
        _ => return fail(ErrorCode::Internal, "not a notice request"),
    };
    let (who, polkit, credential) =
        match protected_parts(shared, request, (0, Answer::Always, polkit), fds.pop()) {
            Ok(parts) => parts,
            Err(refusal) => return refusal,
        };
    ask(shared, request.uid, |reply| {
        let given = ApproveCmd {
            who,
            polkit,
            credential,
            reply,
        };
        Cmd::Notify(match command {
            Ok((id, file)) => NotifyCmd::Key(given, id, file),
            Err((change, sink)) => NotifyCmd::Change(given, change, sink),
        })
    })
}

/// A build without notices has no destinations to list or change.
#[cfg(not(feature = "webhooks"))]
fn notify_request(
    _shared: &Arc<Shared>,
    _request: &HolderRequest,
    _fds: Vec<OwnedFd>,
) -> HolderReply {
    fail(
        ErrorCode::Unavailable,
        "this build of the daemon sends no notices",
    )
}

fn protected_parts(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    (id, answer, polkit): (u64, Answer, bool),
    fd: Option<OwnedFd>,
) -> Result<(Who, Option<PolkitSubject>, Option<Secret>), HolderReply> {
    let (polkit, credential) = credential_and_polkit(request, fd, polkit)?;
    let who = Who {
        uid: request.uid,
        pid: request.pid,
        id,
        answer,
        now_ms: gate_ms(shared),
    };
    Ok((who, polkit, credential))
}

fn review_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    polkit: bool,
    fd: Option<OwnedFd>,
) -> HolderReply {
    let (who, polkit, credential) =
        match protected_parts(shared, request, (0, Answer::Always, polkit), fd) {
            Ok(parts) => parts,
            Err(refusal) => return refusal,
        };
    ask(shared, request.uid, |reply| {
        Cmd::Review(ApproveCmd {
            who,
            polkit,
            credential,
            reply,
        })
    })
}

/// A snapshot request of a caller the front admitted (E11).
fn snapshot_request(shared: &Arc<Shared>, uid: u32, request: Request) -> HolderReply {
    let job = match request {
        Request::SnapshotList => SnapshotJob::List,
        Request::SnapshotCreate => SnapshotJob::Create,
        Request::SnapshotPending => SnapshotJob::Pending,
        Request::SnapshotCancel { id } => SnapshotJob::Cancel { id },
        Request::SnapshotRestore { path, at } => {
            // The path is checked before the owner thread is asked: no root, no bad path.
            if IndexPath::try_new(path.as_bytes()).is_err() {
                return fail(ErrorCode::Usage, "the vault path is refused");
            }
            SnapshotJob::Restore { path, at }
        }
        _ => return fail(ErrorCode::Usage, "unknown request"),
    };
    ask(shared, uid, |reply| Cmd::Snapshot(job, reply))
}

/// The credential of a protected request and who polkit would judge: the passphrase is read
/// from the pipe the caller filled, here in the holder; polkit is for the calling process, whose
/// start time the front checked (a caller with none is never authorised, CVE-2013-4288).
fn credential_and_polkit(
    request: &HolderRequest,
    fd: Option<OwnedFd>,
    polkit: bool,
) -> Result<(Option<PolkitSubject>, Option<Secret>), HolderReply> {
    let credential = match fd {
        Some(fd) => {
            if !is_pipe(&fd) {
                return Err(fail(
                    ErrorCode::Usage,
                    "the credential descriptor is not a pipe",
                ));
            }
            match read_credential(fd, false) {
                Ok(secret) => Some(secret),
                Err(message) => return Err(fail(ErrorCode::Usage, message)),
            }
        }
        None => None,
    };
    let polkit = polkit.then_some(PolkitSubject {
        pid: request.pid,
        start_ticks: request.start_ticks,
        uid: request.uid,
    });
    Ok((polkit, credential))
}

/// Milliseconds since the daemon started: the clock of the presence gate.
fn gate_ms(shared: &Shared) -> u64 {
    u64::try_from(shared.started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// A whole-vault restore of a caller the front admitted: its presence is the passphrase from a
/// pipe, read here in the holder, or polkit for the calling process (A14).
fn restore_all_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    at: SnapshotAt,
    polkit: bool,
    fd: Option<OwnedFd>,
) -> HolderReply {
    let (polkit, credential) = match credential_and_polkit(request, fd, polkit) {
        Ok(parts) => parts,
        Err(refusal) => return refusal,
    };
    let now_ms = gate_ms(shared);
    ask(shared, request.uid, |reply| {
        Cmd::RestoreAll(RestoreAllCmd {
            uid: request.uid,
            now_ms,
            at,
            polkit,
            credential,
            reply,
        })
    })
}

/// A rollback of a caller the front admitted: a dry run needs no presence; the real one comes
/// with the passphrase from a pipe, read here in the holder, or polkit for the calling process.
fn rollback_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    (offender, scope, mode, snapshot): (Option<[u8; 32]>, RollbackScope, RollbackMode, Option<u64>),
    fd: Option<OwnedFd>,
) -> HolderReply {
    let (polkit, credential) =
        match credential_and_polkit(request, fd, mode == RollbackMode::Polkit) {
            Ok(parts) => parts,
            Err(refusal) => return refusal,
        };
    let now_ms = gate_ms(shared);
    ask(shared, request.uid, |reply| {
        Cmd::Rollback(holder_rollback::RollbackCmd {
            uid: request.uid,
            now_ms,
            offender,
            scope,
            mode,
            snapshot,
            polkit,
            credential,
            reply,
        })
    })
}

/// A protected act on an incident (close, rotate or revoke) from a caller the front admitted: its
/// presence is the passphrase from a pipe, read here in the holder, or polkit for the calling
/// process (A15, A14).
fn incident_act_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    (act, incident): (holder_incident::Act, u64),
    polkit: bool,
    fd: Option<OwnedFd>,
) -> HolderReply {
    let (polkit, credential) = match credential_and_polkit(request, fd, polkit) {
        Ok(parts) => parts,
        Err(refusal) => return refusal,
    };
    let now_ms = gate_ms(shared);
    ask(shared, request.uid, |reply| {
        Cmd::Incident(holder_incident::IncidentCmd::Act(holder_incident::ActCmd {
            act,
            uid: request.uid,
            now_ms,
            incident,
            polkit,
            credential,
            reply,
        }))
    })
}

/// A protected request of the snapshot lock from a caller the front admitted: its presence, if
/// it has any, is the passphrase from a pipe, read here in the holder, or polkit (E17, A14).
fn protected_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    change: LockChange,
    offer: ApiOffer,
    fd: Option<OwnedFd>,
) -> HolderReply {
    let (polkit, credential) = match credential_and_polkit(request, fd, offer == ApiOffer::Polkit) {
        Ok(parts) => parts,
        Err(refusal) => return refusal,
    };
    let now_ms = gate_ms(shared);
    ask(shared, request.uid, |reply| {
        Cmd::Protected(ProtectedCmd {
            uid: request.uid,
            now_ms,
            change,
            polkit,
            credential,
            reply,
        })
    })
}

/// An answer to a prompt, from a caller the front admitted: the passphrase, if that is how the
/// user shows presence, is read from its pipe here, in the holder (A14).
fn approve_request(
    shared: &Arc<Shared>,
    request: &HolderRequest,
    id: u64,
    answer: Answer,
    polkit: bool,
    fd: Option<OwnedFd>,
) -> HolderReply {
    let (who, polkit, credential) = match protected_parts(shared, request, (id, answer, polkit), fd)
    {
        Ok(parts) => parts,
        Err(refusal) => return refusal,
    };
    ask(shared, request.uid, |reply| {
        Cmd::Approve(ApproveCmd {
            who,
            polkit,
            credential,
            reply,
        })
    })
}

/// A session's place in its user's share, given back when the session ends.
struct Place<'a> {
    sessions: &'a Mutex<HashMap<u32, usize>>,
    uid: u32,
}

impl<'a> Place<'a> {
    /// One of `uid`'s places (R-8), as the front's share: the front bounds its connections, and
    /// this bounds the sessions that outlive them (a connection whose wait ran out leaves its
    /// session queued behind the vault's owner).
    fn take(sessions: &'a Mutex<HashMap<u32, usize>>, uid: u32) -> Option<Self> {
        let mut held = sessions.lock().expect("the session lock is never poisoned");
        let count = held.entry(uid).or_insert(0);
        if *count >= crate::front::MAX_PER_USER {
            return None;
        }
        *count += 1;
        Some(Self { sessions, uid })
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut held = self
            .sessions
            .lock()
            .expect("the session lock is never poisoned");
        if let Some(count) = held.get_mut(&self.uid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                held.remove(&self.uid);
            }
        }
    }
}

fn session(shared: &Arc<Shared>, stream: &UnixStream) {
    let mut place: Option<Place<'_>> = None;
    loop {
        let (body, fds) = match recv_frame(stream, MAX_FRAME, MAX_REQUEST_FDS) {
            Ok(frame) => frame,
            Err(FrameError::Closed | FrameError::TooLong | FrameError::Io(_)) => return,
        };
        let Ok(request) = HolderRequest::decode(&body) else {
            let _ = send_reply(
                stream,
                &fail(ErrorCode::Internal, "a message the holder refused"),
            );
            return;
        };
        // A session speaks for the one user it started with: the front opens one for each
        // connection, after it admitted that connection's user.
        let refusal = match &place {
            Some(p) if p.uid != request.uid => {
                Some(fail(ErrorCode::Refused, "a session serves one user"))
            }
            Some(_) => None,
            None => match Place::take(&shared.sessions, request.uid) {
                Some(p) => {
                    place = Some(p);
                    None
                }
                None => Some(fail(ErrorCode::Busy, "too many sessions for this user")),
            },
        };
        if let Some(refusal) = refusal {
            let _ = send_reply(stream, &refusal);
            return;
        }
        let reply = handle(shared, request, fds);
        if send_reply(stream, &reply).is_err() {
            return;
        }
    }
}

/// Looks at the guard and at the daemon's own processes from the start of the daemon and every
/// [`GUARD_EVERY`] after, with no vault open or with any, so that `status` shows a daemon process
/// the kernel did not see start as the daemon's, and a machine with no vault unlocked is looked
/// at as well. The owner thread of a vault tells what the look finds in that vault's log.
fn watch_guard(shared: &Arc<Shared>) -> Result<(), String> {
    let shared = Arc::clone(shared);
    std::thread::Builder::new()
        .name("guard-watch".to_owned())
        .spawn(move || {
            loop {
                // The channel to the decider is joined a moment after the start: until then
                // there is nothing to ask, and the first look comes as soon as there is.
                if shared.admin.attached() {
                    look_at(&shared);
                    std::thread::sleep(GUARD_EVERY);
                } else {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        })
        .map(|_| ())
        .map_err(|e| format!("cannot start the guard watch: {}", e.kind()))
}

/// The TPM of this process, opened before the sandbox is set (the context keeps its descriptor);
/// `None` without the `tpm-device` feature, without `--tpm-device`, or when the chip does not
/// answer, which is said on standard error.
#[cfg(feature = "tpm-device")]
fn open_tpm(tcti: Option<&str>) -> Option<holder_tpm::Device> {
    use crypthix_keys::tpm::{EsapiTpm, TctiNameConf};
    let name = tcti?;
    let Ok(tcti) = name.parse::<TctiNameConf>() else {
        eprintln_note("crypthixd: --tpm-device is not a TCTI name: no TPM slot is available");
        return None;
    };
    if let Ok(tpm) = EsapiTpm::open(tcti) {
        Some(Mutex::new(Box::new(tpm)))
    } else {
        eprintln_note("crypthixd: the TPM did not answer: no TPM slot is available");
        None
    }
}

#[cfg(not(feature = "tpm-device"))]
fn open_tpm(tcti: Option<&str>) -> Option<holder_tpm::Device> {
    if tcti.is_some() {
        eprintln_note("crypthixd: this build has no TPM support: --tpm-device is ignored");
    }
    None
}

/// The key holder's main. Its control channel is its standard input; it returns when that
/// closes.
///
/// # Errors
///
/// The reason the holder could not start, also sent to the front.
// The owned `Option<String>` is the shape of `ChildMain`, which the roles share.
#[allow(clippy::needless_pass_by_value)]
pub fn run(
    store_root: PathBuf,
    require: crate::sandbox::Require,
    peers: &[u32],
    tpm_device: Option<String>,
) -> Result<(), String> {
    run_with(
        store_root,
        PathBuf::from(HELPER_SOCKET),
        require,
        peers,
        tpm_device.as_deref(),
    )
}

/// Where the root helper listens.
pub const HELPER_SOCKET: &str = "/run/crypthix-helper/helper.sock";

/// [`run`] with the helper's socket given.
///
/// # Errors
///
/// As [`run`].
pub fn run_with(
    store_root: PathBuf,
    helper: PathBuf,
    require: crate::sandbox::Require,
    peers: &[u32],
    tpm_device: Option<&str>,
) -> Result<(), String> {
    use std::os::fd::AsFd;
    // Told by the front, which started the others: without them nothing says which processes
    // are the daemon's, and a check that is silently skipped is a check that fails open.
    if peers.len() != 3 || peers.contains(&0) {
        return Err(
            "the key holder is not told the processes of the daemon (--peers front,decider,mount)"
                .to_owned(),
        );
    }
    let control = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("no control channel: {}", e.kind()))?,
    );
    // The TPM first of all: its context keeps the descriptor the sandbox would not let it open.
    let tpm = open_tpm(tpm_device);
    // Secret memory first, then the sandbox: it refuses the calls and files that setup needs.
    let started = crypthix_hardening::process::drop_all_capabilities()
        .and_then(|()| startup::begin().map(|_| ()).map_err(|e| e.0))
        .and_then(|()| {
            crate::sandbox::settle(crate::sandbox::Role::KeyHolder, &store_root, require)
        });
    let ready = match &started {
        Ok(fields) => success(fields.clone()),
        Err(reason) => fail(ErrorCode::Startup, reason),
    };
    send_reply(&control, &ready).map_err(|e| format!("control channel: {}", e.kind()))?;
    started?;
    // The helper takes mounts from this process alone (R-36 (11)): the decider and the front run
    // as the same user from the same executable, so it is told now, before the decider reads
    // any input. No helper on the machine is no reason to stop (nothing can be mounted); a helper
    // that answers and refuses is (another process holds the place, or this one began before the
    // helper did), and the daemon does not run with a helper that trusts nobody.
    match crypthix_fs::helper_client::register_holder(&helper) {
        Ok(()) | Err(crypthix_fs::helper_client::ClientError::Io(_)) => {}
        Err(error) => {
            return Err(format!(
                "the root helper does not take the key holder: {error}"
            ));
        }
    }
    let daemon_uid = rustix::process::geteuid().as_raw();
    let shared = Arc::new(Shared {
        root: StoreRoot::new(store_root, daemon_uid),
        vaults: Mutex::new(HashMap::new()),
        guesses: Mutex::new(Backoff::default()),
        sessions: Mutex::new(HashMap::new()),
        mounter: Mounter::default(),
        helper,
        mounts: Mutex::new(HashMap::new()),
        admin: AdminLink::default(),
        presence: Mutex::new(PresenceGate::new()),
        started: Instant::now(),
        peers: peers.to_vec(),
        guard_look: Mutex::new(None),
        tpm,
        sleep_wipe: Mutex::new("starting"),
        key_wipes: std::sync::atomic::AtomicU64::new(0),
        lock_unresolved: std::sync::atomic::AtomicU64::new(0),
        arenas_kept: std::sync::atomic::AtomicU64::new(0),
        asleep: std::sync::atomic::AtomicBool::new(false),
        notify: crate::notify::Notify::new(),
    });
    watch_guard(&shared)?;
    crate::holder_sleep::start(&shared);
    loop {
        match recv_frame(&control, 64, 1) {
            Ok((body, mut fds)) => {
                // The front's messages: `m` and the channel to the mount process, once; `s`
                // and the holder's end of a new session.
                let Some(fd) = fds.pop() else { continue };
                if body == crate::decider::ADMIN_MARKER {
                    if !shared.admin.attach(UnixStream::from(fd)) {
                        return Err("the front sent a second admin channel".to_owned());
                    }
                    continue;
                }
                if body == MOUNT_MARKER {
                    if !shared.mounter.attach(UnixStream::from(fd)) {
                        return Err("the front sent a second mount process".to_owned());
                    }
                    continue;
                }
                #[cfg(feature = "webhooks")]
                if body == NOTIFY_MARKER {
                    if !shared.notify.attach(UnixStream::from(fd)) {
                        return Err("the front sent a second notifier".to_owned());
                    }
                    continue;
                }
                if body != SESSION_MARKER {
                    return Err("the front sent a control message that is not a session".to_owned());
                }
                let shared = Arc::clone(&shared);
                let stream = UnixStream::from(fd);
                std::thread::Builder::new()
                    .name("session".to_owned())
                    .spawn(move || session(&shared, &stream))
                    .map_err(|e| format!("cannot start a session: {}", e.kind()))?;
            }
            // The front is gone: leave, and the keys with the process.
            Err(_) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use crypthix_api::admin_channel::MAX_ADMIN;
    use crypthix_api::internal::MAX_FIELDS;
    use crypthix_fs::helper_proto::Status;

    use crate::mode::testing::helper_saying;

    use super::*;

    #[test]
    fn a_log_that_cannot_be_read_taints_the_whole_vault_at_unlock() {
        let all = Some(TaintSet {
            all: true,
            projects: Vec::new(),
        });
        let failed = Some(Err(VaultError::Damage(
            "the log does not verify".to_owned(),
        )));
        assert_eq!(taint_to_restore(failed), all);
        assert_eq!(taint_to_restore(None), all, "a vault that is gone");
        // A readable log is restored as it is, and one that never held a taint restores none.
        let set = TaintSet {
            all: false,
            projects: vec![vec![[7; 32]]],
        };
        assert_eq!(taint_to_restore(Some(Ok(Some(set.clone())))), Some(set));
        assert_eq!(taint_to_restore(Some(Ok(None))), None);
    }

    #[test]
    fn the_action_of_a_lock_change_names_its_kind_and_target() {
        let retention = |hourly, daily, weekly| {
            lock_action(LockChange::Retention {
                hourly,
                daily,
                weekly,
            })
        };
        let all = [
            lock_action(LockChange::Delete(3)),
            lock_action(LockChange::Delete(9)),
            lock_action(LockChange::Unpin(3)),
            retention(24, 7, 2),
            retention(24, 7, 3),
            retention(7, 24, 2),
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b, "one verdict must not hold for two changes");
            }
        }
        assert_eq!(
            lock_action(LockChange::Delete(3)),
            all[0],
            "and it is stable"
        );
    }

    /// A pipe that holds `bytes`, with its write end closed.
    fn filled(bytes: &[u8]) -> OwnedFd {
        let (r, w) = rustix::pipe::pipe().expect("pipe");
        let mut writer = File::from(w);
        writer.write_all(bytes).expect("fits the pipe");
        r
    }

    fn recovery(bytes: &[u8]) -> Result<String, String> {
        read_credential(filled(bytes), true).map(|secret| match &secret {
            Secret::Recovery(text) => text.clone(),
            Secret::Passphrase(_) => String::from("passphrase"),
        })
    }

    /// A holder with no vault open for anyone, for the requests that need none; with a
    /// stand-in for the mount process when `mount_process` says so, which answers a status and
    /// refuses every mount.
    fn shared_with(mount_process: bool) -> Arc<Shared> {
        shared_with_helper(mount_process, PathBuf::from("/nonexistent/helper.sock"))
    }

    /// As [`shared_with`], with the root helper at `helper`.
    fn shared_with_helper(mount_process: bool, helper: PathBuf) -> Arc<Shared> {
        shared_in(mount_process, helper, std::env::temp_dir())
    }

    /// As [`shared_with_helper`], with the store root at `root`.
    fn shared_in(mount_process: bool, helper: PathBuf, root: PathBuf) -> Arc<Shared> {
        let uid = rustix::process::geteuid().as_raw();
        let mounter = Mounter::default();
        if mount_process {
            let (ours, theirs) = UnixStream::pair().expect("pair");
            assert!(mounter.attach(ours));
            assert!(
                !mounter.attach(UnixStream::pair().expect("pair").0),
                "one only"
            );
            std::thread::spawn(move || {
                while let Ok((body, _)) = recv_frame(&theirs, MAX_FRAME, 2) {
                    let reply = match HolderRequest::decode(&body).map(|r| r.request) {
                        Ok(Request::Status) => {
                            success(vec![field("mount_key_slots", Field::Int(0))])
                        }
                        _ => fail(ErrorCode::Refused, "a stand-in"),
                    };
                    let _ = send_reply(&theirs, &reply);
                }
            });
        }
        Arc::new(Shared {
            root: StoreRoot::new(root, uid),
            vaults: Mutex::new(HashMap::new()),
            guesses: Mutex::new(Backoff::default()),
            mounter,
            sessions: Mutex::new(HashMap::new()),
            helper,
            mounts: Mutex::new(HashMap::new()),
            admin: AdminLink::default(),
            presence: Mutex::new(PresenceGate::new()),
            started: Instant::now(),
            peers: Vec::new(),
            guard_look: Mutex::new(None),
            tpm: None,
            sleep_wipe: Mutex::new("off"),
            key_wipes: std::sync::atomic::AtomicU64::new(0),
            lock_unresolved: std::sync::atomic::AtomicU64::new(0),
            arenas_kept: std::sync::atomic::AtomicU64::new(0),
            asleep: std::sync::atomic::AtomicBool::new(false),
            notify: crate::notify::Notify::new(),
        })
    }

    /// The loss of a guard that was whole, seen by the owner thread's look, is one entry for the
    /// log, once, and the look after it tells nothing more (M-28). The vault here is gone, so
    /// the append is refused and the entry stays in the backlog, which is where `crypthix log`'s
    /// entry starts: the append itself is the one every alert takes.
    #[test]
    fn the_owner_threads_look_tells_the_loss_of_a_whole_guard_once() {
        let (socket, helper) = helper_saying("loss", vec![true, false, false]);
        let shared = shared_with_helper(false, socket);
        let duty = Duty {
            shared: Arc::clone(&shared),
            uid: 1000,
        };
        let vault: SharedVault = Arc::new(Mutex::new(None));
        let summary: SharedSummary = Arc::new(Mutex::new(None));
        let mut flushes = Flushes::resumed(false);
        flushes.look_at_guard(&duty, &vault, &summary);
        assert!(flushes.denials.is_empty(), "a whole guard tells nothing");
        assert!(GUARD_EVER_WHOLE.load(Ordering::Relaxed));
        flushes.look_at_guard(&duty, &vault, &summary);
        assert_eq!(flushes.denials.len(), 1, "the loss is one entry");
        flushes.look_at_guard(&duty, &vault, &summary);
        assert_eq!(flushes.denials.len(), 1, "told once, not at each look");
        helper.join().expect("helper");
        // The daemon went on serving: nothing here stopped or refused anything.
    }

    /// A vault opened while the guard is down, after the guard was whole earlier in the daemon's
    /// life, writes its entry at once; one opened on a machine that never had a guard writes none.
    #[test]
    fn a_vault_opened_while_the_guard_is_down_tells_it_only_if_it_was_whole_before() {
        let (socket, helper) = helper_saying("open", vec![false, false]);
        let shared = shared_with_helper(false, socket);
        let duty = Duty {
            shared: Arc::clone(&shared),
            uid: 1000,
        };
        let vault: SharedVault = Arc::new(Mutex::new(None));
        let summary: SharedSummary = Arc::new(Mutex::new(None));
        let mut flushes = Flushes::resumed(true);
        flushes.look_at_guard(&duty, &vault, &summary);
        assert_eq!(flushes.denials.len(), 1);
        let mut never = Flushes::resumed(false);
        never.look_at_guard(&duty, &vault, &summary);
        assert!(
            never.denials.is_empty(),
            "no guard ever: a degraded machine, no loss"
        );
        helper.join().expect("helper");
    }

    /// The loss of the guard that the owner thread's own look finds is told to the notifier at
    /// once, as a notice with no program (M-28, M4).
    #[cfg(feature = "webhooks")]
    #[test]
    fn the_loss_the_owner_thread_finds_is_told_to_the_notifier_too() {
        use crypthix_bus::webhooks::notice::NoticeKind;
        use crypthix_bus::webhooks::wire::{
            FromNotifier, ToNotifier, decode_to_notifier, encode_from_notifier,
        };
        use crypthix_crypto::handout::WebhookKeys;
        let (socket, helper) = helper_saying("loss-notice", vec![false]);
        let shared = shared_with_helper(false, socket);
        let (mine, theirs) = UnixStream::pair().expect("pair");
        let (told, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            while let Ok(bytes) = crate::notifier::read_message(&theirs) {
                let Ok(message) = decode_to_notifier(bytes.as_slice()) else {
                    return;
                };
                let reply = encode_from_notifier(&FromNotifier::Done { took: 1 }).expect("encodes");
                if crate::notifier::write_message(&theirs, &reply).is_err()
                    || told.send(message).is_err()
                {
                    return;
                }
            }
        });
        assert!(shared.notify.attach(mine));
        let spec = crypthix_bus::webhooks::config::DestinationSpec {
            id: [1; 16],
            format: crypthix_bus::webhooks::body::Format::Generic,
            url: "https://siem.example/in".to_owned(),
        };
        let root = crypthix_crypto::key::KdfKey::random().expect("key");
        let id = crypthix_types::id::VaultId::try_from_bytes([3; 16]).expect("id");
        let _token = shared
            .notify
            .vault_opened(1000, [9; 16], &[spec], &mut |dest| {
                WebhookKeys::derive(&root, &id, dest).ok()
            });
        let duty = Duty {
            shared: Arc::clone(&shared),
            uid: 1000,
        };
        let vault: SharedVault = Arc::new(Mutex::new(None));
        let summary: SharedSummary = Arc::new(Mutex::new(None));
        let mut flushes = Flushes::resumed(true);
        flushes.look_at_guard(&duty, &vault, &summary);
        let kind = loop {
            if let ToNotifier::Notice { uid, notice, .. } = seen
                .recv_timeout(Duration::from_secs(5))
                .expect("a message")
            {
                assert_eq!(uid, 1000);
                break notice;
            }
        };
        assert_eq!(kind.kind, NoticeKind::GuardLost);
        assert_eq!(kind.programs.len(), 0);
        helper.join().expect("helper");
    }

    /// A decider that answers each of the daemon's processes with `codes`, once.
    fn decider_saying(shared: &Shared, codes: [u8; 4]) -> std::thread::JoinHandle<Vec<AdminAsk>> {
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(shared.admin.attach(ours));
        theirs
            .set_read_timeout(Some(Duration::from_millis(1500)))
            .expect("timeout");
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            while let Ok((body, _)) = recv_frame(&theirs, MAX_ADMIN, 0) {
                seen.push(AdminAsk::decode(&body).expect("an ask"));
                let reply = AdminReply::Summaries(codes.iter().map(|c| vec![*c]).collect());
                send_frame(&theirs, &reply.encode().expect("reply"), &[]).expect("sent");
            }
            seen
        })
    }

    /// A key holder that is told its peers and finds the helper whole, but is told by the
    /// decider that a process of the daemon has no record: the guard is not whole, the reason
    /// names the process, `status` shows it, and the heartbeat writes the loss once (M-20, M-28,
    /// R-133). A decider that says every process is verified leaves the guard whole.
    #[test]
    fn a_daemon_process_with_no_record_leaves_full_mode_with_its_reason_and_one_alert() {
        let (socket, helper) = helper_saying("proc", vec![true, true, true]);
        let shared = {
            let mut s = Arc::try_unwrap(shared_with_helper(false, socket))
                .unwrap_or_else(|_| panic!("one owner"));
            s.peers = vec![10, 11, 12];
            Arc::new(s)
        };
        let decider = decider_saying(&shared, [0, 0, 1, 0]);
        let duty = Duty {
            shared: Arc::clone(&shared),
            uid: 1000,
        };
        let vault: SharedVault = Arc::new(Mutex::new(None));
        let summary: SharedSummary = Arc::new(Mutex::new(None));
        let mut flushes = Flushes::resumed(false);
        assert_eq!(process_gap_for_status(&shared), "", "nothing seen yet");
        flushes.look_at_guard(&duty, &vault, &summary);
        let gap = process_gap_for_status(&shared);
        assert_eq!(gap, "the mount process has no exec-time record");
        assert_eq!(flushes.denials.len(), 1, "the loss is one entry");
        flushes.look_at_guard(&duty, &vault, &summary);
        assert_eq!(flushes.denials.len(), 1, "told once, not at each look");
        // The decider was asked about the four processes, the key holder's own last.
        flushes.look_at_guard(&duty, &vault, &summary);
        drop(duty);
        helper.join().expect("helper");
        drop(shared);
        let seen: Vec<AdminAsk> = decider
            .join()
            .expect("decider")
            .into_iter()
            .filter(|ask| matches!(ask, AdminAsk::DaemonRecords { .. }))
            .collect();
        assert_eq!(seen.len(), 3, "one check at each look");
        let AdminAsk::DaemonRecords { pids } = &seen[0] else {
            panic!("a check of the processes: {seen:?}");
        };
        assert_eq!(pids[..3], [10, 11, 12]);
        assert_eq!(pids[3], std::process::id());
    }

    #[test]
    fn a_decider_that_verifies_every_process_leaves_the_guard_whole_and_one_that_is_silent_does_not()
     {
        let (socket, helper) = helper_saying("ok", vec![true, true]);
        let mut s = Arc::try_unwrap(shared_with_helper(false, socket))
            .unwrap_or_else(|_| panic!("one owner"));
        s.peers = vec![10, 11, 12];
        let shared = Arc::new(s);
        let decider = decider_saying(&shared, [0, 0, 0, 0]);
        assert!(look_at(&shared).process_gap.is_none());
        assert_eq!(look_at(&shared).view, GuardView::Whole);
        helper.join().expect("helper");
        drop(decider);
        // No peers (a test of the holder alone) and no channel (the start) check nothing.
        let (socket, helper) = helper_saying("none", vec![true]);
        let bare = shared_with_helper(false, socket);
        assert_eq!(look_at(&bare).view, GuardView::Whole);
        helper.join().expect("helper");
        // Peers and a channel that nobody answers: the processes could not be checked.
        let (socket, helper) = helper_saying("mute", vec![true]);
        let mut s = Arc::try_unwrap(shared_with_helper(false, socket))
            .unwrap_or_else(|_| panic!("one owner"));
        s.peers = vec![10, 11, 12];
        let mute = Arc::new(s);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(mute.admin.attach(ours));
        drop(theirs);
        let look = look_at(&mute);
        let GuardView::Down(why) = &look.view else {
            panic!("not whole: {look:?}");
        };
        assert!(why.contains("could not be checked"), "{why}");
        helper.join().expect("helper");
    }

    /// Each unlock starts the leak notices of the decider afresh (A9, M-27).
    #[test]
    fn an_unlock_asks_the_decider_for_its_leak_check() {
        use crypthix_api::admin_channel::{AdminAsk, AdminReply, MAX_ADMIN};
        let shared = shared_with(false);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(shared.admin.attach(ours));
        theirs
            .set_read_timeout(Some(Duration::from_millis(400)))
            .expect("timeout");
        let decider = std::thread::spawn(move || {
            let mut seen = Vec::new();
            while let Ok((body, _)) = recv_frame(&theirs, MAX_ADMIN, 0) {
                seen.push(AdminAsk::decode(&body).expect("an ask"));
                send_frame(&theirs, &AdminReply::Done.encode().expect("reply"), &[]).expect("sent");
            }
            seen
        });
        let duty = Duty {
            shared: Arc::clone(&shared),
            uid: 1000,
        };
        let vault: SharedVault = Arc::new(Mutex::new(None));
        let _ = tell_decider(&duty, &vault);
        let seen = decider.join().expect("decider");
        let at = |ask: &AdminAsk| seen.iter().position(|s| s == ask);
        at(&AdminAsk::LeakCheck { uid: 1000 }).expect("a leak check was asked");
        assert_eq!(
            seen.iter()
                .filter(|s| matches!(s, AdminAsk::LeakCheck { .. }))
                .count(),
            1
        );
    }

    /// The key holder tells the decider that a get, a put or a restore touched a path, with the
    /// caller's process and the path as a hash, and says nothing for any other request (A6, A7).
    #[test]
    fn a_get_a_put_and_a_restore_are_told_to_the_decider_as_touches() {
        use crypthix_api::admin_channel::{AdminAsk, ApiTouch, MAX_ADMIN};
        let shared = shared_with(false);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(shared.admin.attach(ours));
        let asked = |request: Request| {
            note_touch(
                &shared,
                &HolderRequest {
                    uid: 1000,
                    gid: 100,
                    pid: 77,
                    start_ticks: 5,
                    request,
                },
            );
        };
        // A touch that is never sent fails the test after two seconds and does not hang it.
        theirs
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let told = || {
            let (body, _) = recv_frame(&theirs, MAX_ADMIN, 0).expect("a touch");
            AdminAsk::decode(&body).expect("an ask")
        };
        let path = crypthix_guard::Guard::hash_of(b"docs/a.txt");
        let expect = |touch| AdminAsk::GuardApi {
            uid: 1000,
            pid: 77,
            start_ticks: 5,
            path,
            touch,
        };
        asked(Request::Status);
        asked(Request::Get {
            path: "docs/a.txt".into(),
        });
        assert_eq!(told(), expect(ApiTouch::Get));
        asked(Request::Put {
            path: "docs/a.txt".into(),
            secret: false,
        });
        assert_eq!(told(), expect(ApiTouch::Put));
        asked(Request::SnapshotRestore {
            path: "docs/a.txt".into(),
            at: crypthix_api::request::SnapshotAt::Seq(1),
        });
        assert_eq!(told(), expect(ApiTouch::Restore));
        theirs
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("timeout");
        assert!(
            recv_frame(&theirs, MAX_ADMIN, 0).is_err(),
            "the status request told nothing"
        );
    }

    fn dummy_summary() -> Summary {
        Summary {
            vault: "V".into(),
            root_seq: 1,
            root_hash: String::new(),
            epoch: 1,
            keyring_gen: 1,
            epochs: 1,
            entries: 0,
            keys: 0,
            locations: 0,
            packs: 0,
        }
    }

    /// An unlocked slot for `uid` with nothing behind it: the receiver keeps the owner's end of
    /// the channel alive. `held` says whether the owner still holds a vault.
    fn open_slot(shared: &Arc<Shared>, uid: u32, held: bool) -> Receiver<Cmd> {
        let (tx, rx) = mpsc::channel();
        shared.vaults.lock().expect("lock").insert(
            uid,
            Slot::Open(Handle {
                id: 1,
                tx,
                summary: Arc::new(Mutex::new(held.then(dummy_summary))),
            }),
        );
        rx
    }

    /// The wipe for a sleep and the wipe for a lock, without a suspend: every open vault is given
    /// up (the owner answers, its keys are dropped), its slot leaves the table, and the arenas no
    /// key lives in are released (M-11). The key stands for the vault's: it is held by the owner
    /// thread and dropped when the owner is told to lock.
    #[test]
    fn a_wipe_gives_up_every_open_vault_and_releases_the_arenas_and_a_lock_does_the_same() {
        use crypthix_crypto::key::SealKey;
        let shared = shared_with(false);
        let owner = |uid: u32| {
            let rx = open_slot(&shared, uid, true);
            let key = SealKey::random().expect("a key");
            std::thread::spawn(move || {
                // The owner holds the key until it is told to lock, as it holds the vault's.
                if let Ok(Cmd::Lock(reply)) = rx.recv() {
                    drop(key);
                    let _ = reply.send(success(Vec::new()));
                    true
                } else {
                    false
                }
            })
        };
        let owners = [owner(1000), owner(1001)];
        let wipes = || shared.key_wipes.load(std::sync::atomic::Ordering::Relaxed);
        // A key of the test's own, alive through the wipe: its arena cannot be unmapped, so the
        // release has to look at it and report it kept, whatever other tests release meanwhile.
        let anchor = SealKey::random().expect("a key");
        let released = wipe_all(&shared);
        assert!(
            released.kept >= 1,
            "the release looked at the arenas and kept the one with a live key: {released:?}"
        );
        assert_eq!(
            shared
                .arenas_kept
                .load(std::sync::atomic::Ordering::Relaxed),
            released.kept as u64,
            "status shows what was kept"
        );
        drop(anchor);
        assert!(
            shared.asleep.load(std::sync::atomic::Ordering::SeqCst),
            "no vault opens until the resume"
        );
        resume(&shared);
        assert_eq!(wipes(), 1, "the arenas were released once");
        for owner in owners {
            assert!(
                owner.join().expect("the owner ends"),
                "the owner was told to lock"
            );
        }
        assert!(
            shared.vaults.lock().expect("lock").is_empty(),
            "no slot stays"
        );
        let reply = ask_holder(&shared, Request::Status);
        assert!(reply.ok, "{reply:?}");
        let again = ask(&shared, 1000, Cmd::Lock);
        assert_eq!(
            again.code,
            Some(ErrorCode::Locked),
            "the vault needs an unlock"
        );
        // That no secret mapping stays is checked in a process of its own (`crypthix-crypto`).
        // The lock request does the same for one vault.
        let one = owner(1000);
        let reply = ask_holder(&shared, Request::Lock);
        assert!(reply.ok, "{reply:?}");
        assert!(
            one.join().expect("the owner ends"),
            "the lock reached the owner"
        );
        assert_eq!(wipes(), 2, "a lock releases the arenas too");
        assert!(shared.vaults.lock().expect("lock").is_empty());
    }

    /// The wipe state of `status` is `key=value` words, the listener's text last.
    #[test]
    fn the_wipe_state_of_status_reads_as_key_value_words() {
        assert_eq!(
            sleep_wipe_text("no system bus: keys are not wiped before sleep", 3, 1, 2),
            "wipes=3 arenas_kept=1 unresolved_locks=2 listener=no system bus: keys are not wiped before sleep"
        );
    }

    /// A screen lock gives up the vault of the session's user and no other, releases the arenas,
    /// and sets no sleep: the user may unlock again at once (M-11). A user with no open vault
    /// costs nothing.
    #[test]
    fn a_screen_lock_gives_up_one_users_vault_only() {
        let shared = shared_with(false);
        let owner = |uid: u32| {
            let rx = open_slot(&shared, uid, true);
            std::thread::spawn(move || {
                if let Ok(Cmd::Lock(reply)) = rx.recv() {
                    let _ = reply.send(success(Vec::new()));
                    true
                } else {
                    false
                }
            })
        };
        let mine = owner(1000);
        let other = open_slot(&shared, 1001, true);
        let wipes = || shared.key_wipes.load(std::sync::atomic::Ordering::Relaxed);
        assert!(wipe_user(&shared, 1000).is_some(), "the vault was given up");
        assert!(
            mine.join().expect("the owner ends"),
            "the owner was told to lock"
        );
        assert_eq!(wipes(), 1, "the arenas were released");
        assert!(
            !shared.asleep.load(std::sync::atomic::Ordering::SeqCst),
            "a screen lock is no sleep"
        );
        let map = shared.vaults.lock().expect("lock");
        assert!(!map.contains_key(&1000), "that user's slot is gone");
        assert!(map.contains_key(&1001), "another user's vault stays");
        drop(map);
        assert!(other.try_recv().is_err(), "the other owner was not asked");
        assert!(
            wipe_user(&shared, 1000).is_none(),
            "nothing open, nothing wiped"
        );
        assert!(
            wipe_user(&shared, 4242).is_none(),
            "an unknown user, nothing wiped"
        );
        assert_eq!(wipes(), 1, "no release without a vault");
    }

    /// A screen lock that names no user gives up every user's vault, sets no sleep and is counted
    /// for `status` (F-135: the wipe fails closed).
    #[test]
    fn a_screen_lock_of_an_unknown_user_gives_up_every_vault() {
        let shared = shared_with(false);
        let owner = |uid: u32| {
            let rx = open_slot(&shared, uid, true);
            std::thread::spawn(
                move || matches!(rx.recv(), Ok(Cmd::Lock(reply)) if reply.send(success(Vec::new())).is_ok()),
            )
        };
        let owners = [owner(1000), owner(1001)];
        let _ = wipe_every_user(&shared);
        for one in owners {
            assert!(one.join().expect("the owner ends"), "told to lock");
        }
        assert!(shared.vaults.lock().expect("lock").is_empty());
        assert!(
            !shared.asleep.load(std::sync::atomic::Ordering::SeqCst),
            "a screen lock is no sleep"
        );
        assert_eq!(
            shared
                .lock_unresolved
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "status shows it"
        );
    }

    /// A store tree with one vault folder for the user, as `unlock_by` finds it.
    fn store_with_a_vault(name: &str) -> PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!("target/tmp-tests/h-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let uid = rustix::process::geteuid().as_raw();
        let user = root.join(uid.to_string());
        let vault = user.join("00112233445566778899aabbccddeeff");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(vault.join("store"))
            .expect("folders");
        for dir in [&root, &user, &vault, &vault.join("store")] {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("mode");
        }
        root
    }

    /// M-157, T-208, T-51: the unlock limiter counts a wrong PIN and nothing else the chip, the
    /// slot or the store says, so a flaky, cleared or locked-out chip never slows the passphrase.
    #[test]
    fn only_a_wrong_pin_counts_as_a_failed_unlock() {
        use crypthix_keys::KeysError;
        use crypthix_keys::tpm::TpmError;
        use crypthix_types::format_error::FormatError;
        let root = store_with_a_vault("limiter");
        let shared = shared_in(false, PathBuf::from("/nonexistent"), root);
        let uid = rustix::process::geteuid().as_raw();
        let count = || {
            shared
                .guesses
                .lock()
                .expect("lock")
                .users
                .get(&uid)
                .map_or(0, |entry| entry.0)
        };
        let uncounted = [
            TpmError::NotEnrolled,
            TpmError::Unavailable,
            TpmError::PinMismatch,
            TpmError::LockedOut,
            TpmError::PolicyFailed,
            TpmError::NoSignedPolicy,
            TpmError::PinTooShort,
            TpmError::RecoveryMismatch,
            TpmError::SignerInvalid,
            TpmError::SingleFactor,
            TpmError::AlreadyEnrolled,
            // The code a cleared chip answers with, and an unnamed one.
            TpmError::Device(u32::MAX),
            TpmError::Device(0x921),
            TpmError::Keys(KeysError::Format(FormatError::Schema)),
            TpmError::Keys(KeysError::AlreadyExists),
            TpmError::Keys(KeysError::ArgonMemory),
        ];
        for error in uncounted {
            let failure = holder_tpm::tpm_failure(&error);
            let reply = unlock_by(&shared, uid, |_, _| {
                Err(fail(failure.code, failure.message.clone()))
            });
            assert!(!reply.ok, "{error:?}");
            assert_eq!(reply.code, Some(failure.code), "{error:?}");
            assert_eq!(count(), 0, "{error:?} counted as a failed unlock");
            assert!(
                shared.vaults.lock().expect("lock").is_empty(),
                "a failed unlock leaves no slot"
            );
        }
        let wrong = holder_tpm::tpm_failure(&TpmError::PinWrong);
        let reply = unlock_by(&shared, uid, |_, _| {
            Err(fail(wrong.code, wrong.message.clone()))
        });
        assert!(!reply.ok);
        assert_eq!(count(), 1, "a wrong PIN is a failed try");
    }

    /// No vault opens between the sleep wipe and the resume; after it one opens again (T-30).
    #[test]
    fn no_vault_opens_while_the_machine_is_going_to_sleep() {
        let root = store_with_a_vault("asleep");
        let shared = shared_in(false, PathBuf::from("/nonexistent"), root);
        let uid = rustix::process::geteuid().as_raw();
        let _ = wipe_all(&shared);
        let mut asked = false;
        let reply = unlock_by(&shared, uid, |_, _| {
            asked = true;
            Err(fail(ErrorCode::Usage, "stand-in"))
        });
        assert_eq!(reply.code, Some(ErrorCode::Busy), "{reply:?}");
        assert!(!asked, "no secret is read for an unlock that is refused");
        resume(&shared);
        let reply = unlock_by(&shared, uid, |_, _| Err(fail(ErrorCode::Usage, "stand-in")));
        assert_eq!(
            reply.code,
            Some(ErrorCode::Usage),
            "it tries again after the resume"
        );
    }

    /// A vault unlocked again while the lock request is answered keeps its slot: only the slot of
    /// the handle that was asked is taken out (the owner may answer late).
    #[test]
    fn a_lock_takes_out_only_the_slot_of_the_handle_it_asked() {
        let shared = shared_with(false);
        let rx = open_slot(&shared, 1000, true);
        let again = Arc::clone(&shared);
        let owner = std::thread::spawn(move || {
            let Ok(Cmd::Lock(reply)) = rx.recv() else {
                return false;
            };
            // The user unlocks again before the lock is answered.
            let (tx, _keep) = mpsc::channel();
            again.vaults.lock().expect("lock").insert(
                1000,
                Slot::Open(Handle {
                    id: 2,
                    tx,
                    summary: Arc::new(Mutex::new(None)),
                }),
            );
            let _ = reply.send(success(Vec::new()));
            true
        });
        let reply = lock_user(&shared, 1000);
        assert!(reply.ok, "{reply:?}");
        assert!(owner.join().expect("the owner"));
        assert!(
            matches!(shared.vaults.lock().expect("lock").get(&1000), Some(Slot::Open(h)) if h.id == 2),
            "the newer vault stays"
        );
    }

    /// A status or a change of the slot of a locked vault is a locked vault, not a TPM error; the
    /// unlock through a daemon with no TPM is in `tests/tpm_flow.rs` (T-51).
    #[test]
    fn the_tpm_requests_of_a_locked_vault_say_locked_and_change_nothing() {
        let shared = shared_with(false);
        for request in [
            Request::TpmStatus,
            Request::TpmRemove { polkit: true },
            Request::TpmReseal {
                states: vec![vec![[0; 32]]],
                pin: false,
                polkit: true,
            },
        ] {
            let reply = ask_holder(&shared, request);
            assert_eq!(reply.code, Some(ErrorCode::Locked), "{reply:?}");
        }
    }

    fn ask_holder(shared: &Arc<Shared>, request: Request) -> HolderReply {
        handle(
            shared,
            HolderRequest {
                uid: 1000,
                gid: 100,
                pid: 0,
                start_ticks: 0,
                request,
            },
            Vec::new(),
        )
    }

    #[test]
    fn without_a_mount_process_a_mount_is_refused_with_the_reason_and_nothing_else_is_tried() {
        let shared = shared_with(false);
        let reply = ask_holder(
            &shared,
            Request::Mount {
                path: "/home/u/vault".into(),
            },
        );
        assert!(!reply.ok);
        assert_eq!(reply.code, Some(ErrorCode::Unavailable));
        assert!(
            reply.message.contains("mount process is not running"),
            "{}",
            reply.message
        );
        // Even for a user whose vault is unlocked: the mount process is asked about first.
        assert!(shared.mounts.lock().expect("lock").is_empty());
        // Nothing is mounted, so there is nothing to take down.
        let reply = ask_holder(
            &shared,
            Request::Unmount {
                path: "/home/u/vault".into(),
            },
        );
        assert_eq!((reply.ok, reply.code), (false, Some(ErrorCode::Usage)));
        assert!(
            reply.message.contains("nothing is mounted"),
            "{}",
            reply.message
        );
        // The status says why.
        let reply = ask_holder(&shared, Request::MountStatus);
        assert!(reply.ok);
        let field = |name: &str| {
            reply
                .fields
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(field("mounted"), Some(Field::Bool(false)));
        assert_eq!(field("available"), Some(Field::Bool(false)));
        let Some(Field::Str(why)) = field("why") else {
            panic!("a reason")
        };
        assert!(why.contains("mount process"), "{why}");
    }

    #[test]
    fn with_a_mount_process_a_mount_still_needs_an_unlocked_vault_and_a_helper() {
        let shared = shared_with(true);
        // Locked: the vault is asked for first.
        let reply = ask_holder(
            &shared,
            Request::Mount {
                path: "/home/u/vault".into(),
            },
        );
        assert_eq!((reply.ok, reply.code), (false, Some(ErrorCode::Locked)));
        let reply = ask_holder(&shared, Request::MountStatus);
        let field = |name: &str| {
            reply
                .fields
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(field("available"), Some(Field::Bool(true)));
        assert_eq!(field("mounted"), Some(Field::Bool(false)));
    }

    #[test]
    fn a_mounted_vault_is_not_locked_and_not_mounted_twice() {
        let shared = shared_with(true);
        let _owner = open_slot(&shared, 1000, true);
        mounts(&shared).insert(1000, mounted_entry("/home/u/vault", None));
        let reply = ask_holder(&shared, Request::Lock);
        assert_eq!((reply.ok, reply.code), (false, Some(ErrorCode::Usage)));
        assert!(
            reply.message.contains("unmount it first"),
            "{}",
            reply.message
        );
        let reply = ask_holder(
            &shared,
            Request::Mount {
                path: "/home/u/other".into(),
            },
        );
        assert_eq!((reply.ok, reply.code), (false, Some(ErrorCode::Usage)));
        assert!(
            reply.message.contains("already mounted"),
            "{}",
            reply.message
        );
        let reply = ask_holder(&shared, Request::MountStatus);
        let field = |name: &str| {
            reply
                .fields
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(field("mounted"), Some(Field::Bool(true)));
        assert_eq!(field("path"), Some(Field::Str("/home/u/vault".into())));
        // Another path of another user's is not this mount's.
        let reply = handle(
            &shared,
            HolderRequest {
                uid: 1001,
                gid: 100,
                pid: 0,
                start_ticks: 0,
                request: Request::Unmount {
                    path: "/home/u/vault".into(),
                },
            },
            Vec::new(),
        );
        assert_eq!((reply.ok, reply.code), (false, Some(ErrorCode::Usage)));
    }

    fn mounted_entry(path: &str, server: Option<std::thread::JoinHandle<()>>) -> MountSlot {
        MountSlot::Ready(Mounted {
            path: path.into(),
            server,
        })
    }

    #[test]
    fn a_vault_the_owner_gave_up_does_not_keep_its_mount_from_the_next_unlock() {
        // The owner dropped the vault (a write it could not follow): the summary is empty, the
        // slot is stale and the mount entry is of a vault that is gone.
        let shared = shared_with(true);
        let _owner = open_slot(&shared, 1000, false);
        mounts(&shared).insert(1000, mounted_entry("/home/u/vault", None));
        let reply = ask_holder(&shared, Request::Lock);
        assert_eq!((reply.ok, reply.code), (false, Some(ErrorCode::Locked)));
        assert!(mounts(&shared).is_empty(), "the mount entry is gone");
        assert!(
            shared.vaults.lock().expect("lock").is_empty(),
            "the stale slot is gone, so an unlock can take its place"
        );
    }

    #[test]
    fn a_mount_whose_serving_thread_ended_is_reaped_and_the_vault_can_lock() {
        let shared = shared_with(true);
        let _owner = open_slot(&shared, 1000, true);
        let ended = std::thread::spawn(|| ());
        while !ended.is_finished() {
            std::thread::yield_now();
        }
        mounts(&shared).insert(1000, mounted_entry("/home/u/vault", Some(ended)));
        let reply = ask_holder(&shared, Request::MountStatus);
        let mounted = reply
            .fields
            .iter()
            .find(|(k, _)| k == "mounted")
            .map(|(_, v)| v.clone());
        assert_eq!(mounted, Some(Field::Bool(false)));
        assert!(mounts(&shared).is_empty());
    }

    #[test]
    fn a_mount_that_cannot_be_taken_down_stays_in_the_table_and_no_lock_is_held_meanwhile() {
        let shared = shared_with(true);
        let _owner = open_slot(&shared, 1000, true);
        mounts(&shared).insert(1000, mounted_entry("/home/u/vault", None));
        // The helper is not there: the mount stays, and the reply says why.
        let reply = ask_holder(
            &shared,
            Request::Unmount {
                path: "/home/u/vault".into(),
            },
        );
        assert_eq!(
            (reply.ok, reply.code),
            (false, Some(ErrorCode::Unavailable))
        );
        assert!(mounts(&shared).contains_key(&1000));
    }

    /// One user's unmount that waits on a slow helper holds no lock of the table: another
    /// user's requests are answered meanwhile, and the wait for the helper is bounded by its
    /// client's timeout.
    #[test]
    fn a_slow_unmount_of_one_user_does_not_hold_the_table_for_the_others() {
        use std::os::unix::net::UnixListener;
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/slow-helper-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let socket = dir.join("h.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let helper = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let _ = recv_frame(&stream, 8192, 0).expect("a request");
            std::thread::sleep(Duration::from_millis(1500));
            let code = Status::NotMounted.code();
            send_frame(&stream, &[code], &[]).expect("answer");
        });
        let shared = Arc::new(Shared {
            root: StoreRoot::new(std::env::temp_dir(), 0),
            vaults: Mutex::new(HashMap::new()),
            guesses: Mutex::new(Backoff::default()),
            sessions: Mutex::new(HashMap::new()),
            mounter: Mounter::default(),
            helper: socket,
            mounts: Mutex::new(HashMap::new()),
            admin: AdminLink::default(),
            presence: Mutex::new(PresenceGate::new()),
            started: Instant::now(),
            peers: Vec::new(),
            guard_look: Mutex::new(None),
            tpm: None,
            sleep_wipe: Mutex::new("off"),
            key_wipes: std::sync::atomic::AtomicU64::new(0),
            lock_unresolved: std::sync::atomic::AtomicU64::new(0),
            arenas_kept: std::sync::atomic::AtomicU64::new(0),
            asleep: std::sync::atomic::AtomicBool::new(false),
            notify: crate::notify::Notify::new(),
        });
        let _owners = (
            open_slot(&shared, 1000, true),
            open_slot(&shared, 1001, true),
        );
        mounts(&shared).insert(1000, mounted_entry("/home/u/vault", None));
        mounts(&shared).insert(1001, mounted_entry("/home/v/vault", None));
        let unmounting = std::thread::spawn({
            let shared = Arc::clone(&shared);
            move || {
                ask_holder(
                    &shared,
                    Request::Unmount {
                        path: "/home/u/vault".into(),
                    },
                )
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        let other = handle(
            &shared,
            HolderRequest {
                uid: 1001,
                gid: 100,
                pid: 0,
                start_ticks: 0,
                request: Request::MountStatus,
            },
            Vec::new(),
        );
        assert!(other.ok);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "another user waited on the table: {:?}",
            started.elapsed()
        );
        assert!(mounts(&shared).contains_key(&1001));
        assert!(unmounting.join().expect("joins").ok, "taken down already");
        assert!(!mounts(&shared).contains_key(&1000));
        helper.join().expect("joins");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// While a user's unmount waits on the helper, the vault still counts as mounted for that
    /// user: a lock and a second mount are refused, and when the helper fails the unmount the
    /// mount is back in the table, never dropped behind the daemon's back.
    #[test]
    fn a_mount_being_taken_down_still_counts_as_mounted_until_the_helper_answers() {
        use std::os::unix::net::UnixListener;
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/failing-helper-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let socket = dir.join("h.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        let helper = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let _ = recv_frame(&stream, 8192, 0).expect("a request");
            std::thread::sleep(Duration::from_millis(1000));
            let code = Status::MountFailed.code();
            send_frame(&stream, &[code], &[]).expect("answer");
        });
        let shared = shared_with_helper(true, socket);
        // An owner that answers nothing: a request that reaches it fails instead of waiting.
        let owner = open_slot(&shared, 1000, true);
        std::thread::spawn(move || while owner.recv().is_ok() {});
        mounts(&shared).insert(1000, mounted_entry("/home/u/vault", None));
        let unmounting = std::thread::spawn({
            let shared = Arc::clone(&shared);
            move || {
                ask_holder(
                    &shared,
                    Request::Unmount {
                        path: "/home/u/vault".into(),
                    },
                )
            }
        });
        std::thread::sleep(Duration::from_millis(300));
        let reply = ask_holder(&shared, Request::Lock);
        assert!(!reply.ok, "a lock during the unmount was taken");
        assert!(
            reply.message.contains("unmount it first"),
            "{}",
            reply.message
        );
        let reply = ask_holder(
            &shared,
            Request::Mount {
                path: "/home/u/other".into(),
            },
        );
        assert!(!reply.ok, "a second mount during the unmount was taken");
        assert!(
            reply.message.contains("already mounted"),
            "{}",
            reply.message
        );
        let reply = ask_holder(&shared, Request::MountStatus);
        assert!(
            reply
                .fields
                .contains(&("mounted".to_owned(), Field::Bool(true))),
            "{:?}",
            reply.fields
        );
        let reply = unmounting.join().expect("joins");
        assert!(!reply.ok, "the helper failed the unmount");
        assert!(
            ask_holder(&shared, Request::MountStatus)
                .fields
                .contains(&("path".to_owned(), Field::Str("/home/u/vault".into()))),
            "the mount is back in the table"
        );
        helper.join().expect("joins");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_poisoned_or_given_up_vault_is_never_reached_into() {
        let slot: SharedVault = Arc::new(Mutex::new(None));
        assert!(with_vault(&slot, |_| ()).is_none(), "nothing to run on");
        let poisoned = Arc::clone(&slot);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.lock().expect("not yet poisoned");
            panic!("a thread of the mount fails while it holds the vault");
        })
        .join();
        assert!(slot.is_poisoned());
        assert!(
            with_vault(&slot, |_| ()).is_none(),
            "a poisoned lock is refused"
        );
        let summary = Arc::new(Mutex::new(Some(dummy_summary())));
        give_up(&summary, &slot);
        assert!(summary.lock().expect("lock").is_none());
    }

    #[test]
    fn a_mount_path_that_the_helper_would_refuse_is_refused_here_first() {
        let shared = shared_with(true);
        for path in ["relative", "/a/../b", "/a//b", "/", ""] {
            let reply = ask_holder(&shared, Request::Mount { path: path.into() });
            assert_eq!(
                (reply.ok, reply.code),
                (false, Some(ErrorCode::Usage)),
                "{path:?}"
            );
        }
    }

    #[test]
    fn a_credential_of_exactly_the_limit_is_read_and_one_byte_more_is_not() {
        assert_eq!(
            recovery(&[b'a'; MAX_SECRET]).map(|t| t.len()),
            Ok(MAX_SECRET)
        );
        let error = recovery(&[b'a'; MAX_SECRET + 1]).expect_err("over the limit");
        assert!(error.contains("longer than the limit"), "{error}");
        let mut over_with_newline = vec![b'a'; MAX_SECRET + 1];
        over_with_newline.push(b'\n');
        assert!(recovery(&over_with_newline).is_err());
        // The pipe read is bounded too: line ends do not make it unbounded.
        assert!(recovery(&vec![b'\n'; MAX_READ + 1]).is_err());
        // The newline a script adds is not counted against the limit.
        let mut with_newline = vec![b'a'; MAX_SECRET];
        with_newline.push(b'\n');
        assert_eq!(recovery(&with_newline).map(|t| t.len()), Ok(MAX_SECRET));
    }

    #[test]
    fn trailing_line_ends_are_cut_and_nothing_else() {
        assert_eq!(recovery(b"words here\r\n\n"), Ok("words here".to_owned()));
        assert_eq!(recovery(b" a b \n"), Ok(" a b ".to_owned()));
        assert_eq!(recovery(b"a\nb\n"), Ok("a\nb".to_owned()));
    }

    #[test]
    fn an_empty_or_unreadable_credential_is_refused() {
        assert!(recovery(b"").expect_err("empty").contains("empty"));
        assert!(
            recovery(b"\n\r\n")
                .expect_err("only line ends")
                .contains("empty")
        );
        assert!(
            recovery(&[0xff, 0xfe])
                .expect_err("bytes")
                .contains("not text")
        );
    }

    #[test]
    fn a_pipe_that_its_writer_still_holds_is_an_error_and_not_a_wait() {
        let (r, w) = rustix::pipe::pipe().expect("pipe");
        let mut writer = File::from(w);
        writer.write_all(b"abc").expect("writes");
        let error = read_credential(r, true)
            .map(|_| ())
            .expect_err("still open");
        assert!(error.contains("not closed by its writer"), "{error}");
    }

    fn put(path: &str) -> (Cmd, Receiver<HolderReply>) {
        let (reply, answers) = mpsc::channel();
        let source = File::open("/dev/null").expect("open");
        let job = PutJob {
            path: IndexPath::try_new(path.as_bytes()).expect("path"),
            class: ObjectClass::Ordinary,
            source,
        };
        (
            Cmd::Put {
                path: path.to_owned(),
                job,
                reply,
            },
            answers,
        )
    }

    fn first(cmd: Cmd) -> (String, PutJob, Sender<HolderReply>) {
        match cmd {
            Cmd::Put { path, job, reply } => (path, job, reply),
            _ => unreachable!("a put"),
        }
    }

    /// FS-59: the puts that wait together share a commit, at most `MAX_GROUP`, at exactly that
    /// value and one above.
    #[test]
    fn a_group_takes_up_to_max_group_puts_and_the_next_waits() {
        for (queued, group, left) in [
            (MAX_GROUP - 1, MAX_GROUP - 1, 0),
            (MAX_GROUP, MAX_GROUP, 0),
            (MAX_GROUP + 1, MAX_GROUP, 1),
        ] {
            let (tx, rx) = mpsc::channel();
            let mut keep = Vec::new();
            let (head, answers) = put("p0");
            keep.push(answers);
            for n in 1..queued {
                let (cmd, answers) = put(&format!("p{n}"));
                keep.push(answers);
                tx.send(cmd).expect("queued");
            }
            let mut pending = VecDeque::new();
            let taken = collect_group(first(head), &mut pending, &rx);
            assert_eq!(taken.len(), group, "{queued} queued");
            let waiting = pending.len() + rx.try_iter().count();
            assert_eq!(waiting, left, "{queued} queued");
        }
    }

    #[test]
    fn a_second_put_of_one_path_and_any_other_command_wait_their_turn_in_order() {
        let (tx, rx) = mpsc::channel();
        let (head, _a) = put("same");
        let (again, _b) = put("same");
        let (other, _c) = put("other");
        tx.send(again).expect("queued");
        tx.send(other).expect("queued");
        let mut pending = VecDeque::new();
        let taken = collect_group(first(head), &mut pending, &rx);
        assert_eq!(
            taken.len(),
            1,
            "the second put of a path starts the next commit"
        );
        // The put of another path behind it is not taken out of order either.
        assert_eq!(pending.len(), 1);
        assert_eq!(rx.try_iter().count(), 1);
        let (lock, _) = mpsc::channel();
        let (tx2, rx2) = mpsc::channel();
        tx2.send(Cmd::Lock(lock)).expect("queued");
        let (head, _d) = put("x");
        let mut pending = VecDeque::new();
        assert_eq!(collect_group(first(head), &mut pending, &rx2).len(), 1);
        assert!(matches!(pending.pop_front(), Some(Cmd::Lock(_))));
    }

    #[test]
    fn a_tick_comes_after_a_whole_hour_of_uptime_never_at_start_and_never_twice_in_a_gap() {
        let mut clock = TickClock::new();
        assert!(!clock.due_at(0), "a restart gives no tick at once");
        assert!(!clock.due_at(3539));
        assert!(clock.due_at(3540));
        // A tick that was not counted (the step failed or was skipped) is still due: it is
        // tried again at the next poll.
        assert!(clock.due_at(3541));
        clock.counted_at(3541);
        assert!(!clock.due_at(3541 + 3539));
        assert!(clock.due_at(3541 + 3540));
    }

    #[test]
    fn retention_starts_at_the_newest_signed_time_and_a_jumped_wall_clock_does_not_move_it() {
        let mut clock = TickClock::new();
        let signed = 1_800_000_000;
        let jumped = signed + 400 * 86_400;
        // The first call fixes the start: the earlier of the wall clock and the signed time,
        // then only the boot clock (a second or two of this test) moves it.
        let first = clock.retention_now(jumped, signed);
        assert!((signed..signed + 5).contains(&first), "{first}");
        let later = clock.retention_now(jumped + 400 * 86_400, signed + 999 * 86_400);
        assert!((first..first + 5).contains(&later), "{later}");
        // A wall clock behind it is the time.
        assert_eq!(clock.retention_now(signed - 7, signed), signed - 7);
    }

    #[test]
    fn failed_unlocks_cost_nothing_at_first_then_double_up_to_a_cap_and_a_success_clears_them() {
        let mut backoff = Backoff::default();
        let t0 = Instant::now();
        for n in 1..=FREE_FAILURES {
            assert_eq!(backoff.failed(7, t0), n);
            assert_eq!(backoff.allow(7, t0), Ok(()), "failure {n} is free");
        }
        backoff.failed(7, t0);
        assert_eq!(backoff.allow(7, t0), Err(Duration::from_secs(1)));
        assert_eq!(backoff.allow(7, t0 + Duration::from_secs(1)), Ok(()));
        backoff.failed(7, t0);
        assert_eq!(backoff.allow(7, t0), Err(Duration::from_secs(2)));
        for _ in 0..40 {
            backoff.failed(7, t0);
        }
        assert_eq!(backoff.allow(7, t0), Err(MAX_BACKOFF), "capped");
        assert_eq!(backoff.allow(8, t0), Ok(()), "another user is not slowed");
        backoff.succeeded(7);
        assert_eq!(backoff.allow(7, t0), Ok(()));
        assert_eq!(backoff.failed(7, t0), 1, "the count starts again");
    }

    #[test]
    fn file_systems_that_another_program_serves_are_told_from_local_ones() {
        for magic in [0x6573_5546, 0x6969, 0x517B, 0xFE53_4D42, 0xFF53_4D42] {
            assert!(can_stall(magic), "{magic:#x}");
        }
        // ext4, btrfs, xfs, tmpfs, overlayfs.
        for magic in [0xEF53, 0x9123_683E, 0x5846_5342, 0x0102_1994, 0x794C_7630] {
            assert!(!can_stall(magic), "{magic:#x}");
        }
        let file = File::open("/dev/null").expect("open");
        assert!(is_local(&OwnedFd::from(file)));
    }

    #[test]
    fn a_failure_that_is_too_long_still_goes_out_as_a_reply_that_decodes() {
        let long = "x".repeat(10 * MAX_FRAME);
        let (a, b) = UnixStream::pair().expect("pair");
        send_reply(&a, &fail(ErrorCode::Failed, &long)).expect("sent");
        let (body, _) = recv_frame(&b, MAX_FRAME, 0).expect("received");
        let reply = HolderReply::decode(&body).expect("decodes");
        assert_eq!(reply.code, Some(ErrorCode::Failed));
        // A success that is over the frame is replaced by a refusal.
        let big = success(
            (0..MAX_FIELDS)
                .map(|n| (format!("k{n}"), Field::Str("y".repeat(4096))))
                .collect(),
        );
        send_reply(&a, &big).expect("sent");
        let (body, _) = recv_frame(&b, MAX_FRAME, 0).expect("received");
        assert_eq!(
            HolderReply::decode(&body).expect("decodes").code,
            Some(ErrorCode::Internal)
        );
    }

    fn status_of(stream: &UnixStream, uid: u32) -> HolderReply {
        let body = HolderRequest {
            uid,
            gid: 100,
            pid: 0,
            start_ticks: 0,
            request: Request::Status,
        }
        .encode()
        .expect("encodes");
        send_frame(stream, &body, &[]).expect("sent");
        let (body, _) = recv_frame(stream, MAX_FRAME, 0).expect("an answer");
        HolderReply::decode(&body).expect("decodes")
    }

    /// R-8: the key holder bounds the sessions of each user itself, as the front does, so a
    /// session the front gave up on (its wait ran out while the vault's owner was busy) cannot
    /// pile up behind it; and a session speaks for the one user it started with.
    #[test]
    fn one_user_holds_at_most_its_share_of_sessions_and_a_session_keeps_its_user() {
        let shared = Arc::new(Shared {
            root: StoreRoot::new(PathBuf::from("/nonexistent"), 0),
            vaults: Mutex::new(HashMap::new()),
            guesses: Mutex::new(Backoff::default()),
            sessions: Mutex::new(HashMap::new()),
            mounter: Mounter::default(),
            helper: PathBuf::from("/nonexistent/helper.sock"),
            mounts: Mutex::new(HashMap::new()),
            admin: AdminLink::default(),
            presence: Mutex::new(PresenceGate::new()),
            started: Instant::now(),
            peers: Vec::new(),
            guard_look: Mutex::new(None),
            tpm: None,
            sleep_wipe: Mutex::new("off"),
            key_wipes: std::sync::atomic::AtomicU64::new(0),
            lock_unresolved: std::sync::atomic::AtomicU64::new(0),
            arenas_kept: std::sync::atomic::AtomicU64::new(0),
            asleep: std::sync::atomic::AtomicBool::new(false),
            notify: crate::notify::Notify::new(),
        });
        let start = || {
            let (mine, theirs) = UnixStream::pair().expect("pair");
            let shared = Arc::clone(&shared);
            std::thread::spawn(move || session(&shared, &theirs));
            mine
        };
        let held: Vec<UnixStream> = (0..crate::front::MAX_PER_USER)
            .map(|n| {
                let s = start();
                assert!(status_of(&s, 1000).ok, "session {n}");
                s
            })
            .collect();
        let over = start();
        assert_eq!(status_of(&over, 1000).code, Some(ErrorCode::Busy));
        assert!(status_of(&start(), 1001).ok, "another user still gets in");
        // A session that ends gives its user's place back.
        drop(held);
        let mut tries = 0;
        while !status_of(&start(), 1000).ok {
            tries += 1;
            assert!(tries < 1000, "the places were not given back");
            std::thread::sleep(Duration::from_millis(1));
        }
        let mixed = start();
        assert!(status_of(&mixed, 1002).ok);
        assert_eq!(status_of(&mixed, 1003).code, Some(ErrorCode::Refused));
    }
}

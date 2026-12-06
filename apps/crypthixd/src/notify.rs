//! The key holder's side of the notices (M4, M-164): what becomes a notice, the two lanes it
//! waits in, and the link to the notifier.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::Write as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crypthix_api::request::Field;
use crypthix_bus::webhooks::config::{DestinationSpec, MAX_LIST_LEN, parse_list};
use crypthix_bus::webhooks::notice::{Notice, NoticeKind, RawEvent, redact};
use crypthix_bus::webhooks::target::AddrPolicy;
use crypthix_bus::webhooks::wire::{
    FromNotifier, Handout, ToNotifier, UserStatus, decode_from_notifier, encode_to_notifier,
};
use crypthix_crypto::handout::WebhookKeys;
use crypthix_log::{DenySummary, OP_NOTIFY_DROPS};
use crypthix_log::{
    OP_GUARD_LOST, OP_RESPONSE_FREEZE_TREE, OP_RESPONSE_FREEZE_VAULT, OP_RESPONSE_REVOKE,
    OP_RESPONSE_ROTATE, OP_RESPONSE_THROTTLE,
};

use crate::holder::{tagged_hash, with_vault};
use crate::notifier::{read_message, write_message};
pub use crate::notify_event::Event;
use crypthix_fs::vault_backend::SharedVault;

/// A notice of at most this severity waits in the urgent lane (a freeze, an emergency, an
/// incident, a rollback, the loss of the guard).
pub const URGENT_MAX_SEVERITY: u8 = 2;
/// The most notices one lane holds.
pub const LANE_CAP: usize = 64;
/// The most notices of one user in one lane, so one user's flood leaves room for the others'.
pub const PER_USER_CAP: usize = 24;

/// The notices that wait for the notifier, in two bounded lanes. A push never waits and never
/// grows a lane past its bound: what does not fit is counted for its user (M-31).
#[derive(Default)]
pub struct Lanes {
    urgent: VecDeque<(u32, Notice)>,
    routine: VecDeque<(u32, Notice)>,
    dropped: HashMap<u32, u64>,
}

impl Lanes {
    /// Queues `notice` for `uid`; false, and counted, when its lane or the user's share of it is
    /// full.
    pub fn push(&mut self, uid: u32, notice: Notice) -> bool {
        let lane = if notice.kind.severity() <= URGENT_MAX_SEVERITY {
            &mut self.urgent
        } else {
            &mut self.routine
        };
        let mine = lane.iter().filter(|(owner, _)| *owner == uid).count();
        if lane.len() >= LANE_CAP || mine >= PER_USER_CAP {
            let count = self.dropped.entry(uid).or_default();
            *count = count.saturating_add(1);
            return false;
        }
        lane.push_back((uid, notice));
        true
    }

    /// The next notice: the urgent lane first.
    pub fn pop(&mut self) -> Option<(u32, Notice)> {
        self.urgent.pop_front().or_else(|| self.routine.pop_front())
    }

    /// The next notice of `uid`, urgent ones first: sent before the user's lock, so the last
    /// notices of a session are not lost to it.
    pub fn pop_for(&mut self, uid: u32) -> Option<Notice> {
        for lane in [&mut self.urgent, &mut self.routine] {
            if let Some(at) = lane.iter().position(|(owner, _)| *owner == uid) {
                return lane.remove(at).map(|(_, notice)| notice);
            }
        }
        None
    }

    /// How many of `uid`'s notices were dropped here.
    #[must_use]
    pub fn dropped(&self, uid: u32) -> u64 {
        self.dropped.get(&uid).copied().unwrap_or(0)
    }

    /// Notices waiting.
    #[must_use]
    pub fn len(&self) -> usize {
        self.urgent.len() + self.routine.len()
    }

    /// Whether none wait.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The notice for `event`, redacted, or none for an event that is no alert. The notice is
/// stamped with `now`, the time of telling, and holds the program's hash, a count and an
/// incident's number: never the path's hash, the tree or any text (T-59).
#[must_use]
pub fn notice_for(event: &Event, now: u64) -> Option<Notice> {
    let (kind, count, programs, incident): (NoticeKind, u64, Vec<[u8; 32]>, Option<u64>) =
        match event {
            Event::Summary(summary) => {
                let program = vec![summary.program];
                match summary.operation {
                    10..=20 => (NoticeKind::GuardAlert, summary.count, program, None),
                    OP_RESPONSE_THROTTLE => (NoticeKind::Throttle, 0, program, None),
                    OP_RESPONSE_FREEZE_TREE => (NoticeKind::FreezeTree, 0, program, None),
                    OP_RESPONSE_FREEZE_VAULT => (NoticeKind::FreezeVault, 0, program, None),
                    OP_RESPONSE_ROTATE => (NoticeKind::EmergencyRotation, 0, program, None),
                    OP_RESPONSE_REVOKE => (NoticeKind::Revoke, 0, program, None),
                    OP_GUARD_LOST => (NoticeKind::GuardLost, summary.count, Vec::new(), None),
                    _ => return None,
                }
            }
            Event::IncidentOpened(number) => {
                (NoticeKind::IncidentOpened, 0, Vec::new(), Some(*number))
            }
            Event::IncidentClosed(number) => {
                (NoticeKind::IncidentClosed, 0, Vec::new(), Some(*number))
            }
            Event::Rollback { files } => (NoticeKind::Rollback, *files, Vec::new(), None),
            Event::KekRotation => (NoticeKind::KekRotation, 0, Vec::new(), None),
            Event::Revoke => (NoticeKind::Revoke, 0, Vec::new(), None),
        };
    let mut raw = RawEvent::new(kind, now);
    raw.count = count;
    raw.programs = programs;
    raw.incident = incident;
    Some(redact(&raw))
}

/// The address policy of the daemon: the internet and private ranges, never loopback or the
/// metadata addresses. A build with the test feature also allows loopback, which the daemon's
/// own end-to-end tests need (never in a release build: `check-features`).
pub const POLICY: AddrPolicy = if cfg!(feature = "test-tls") {
    AddrPolicy::WithLoopback
} else {
    AddrPolicy::Internet
};

/// The file of a user's destinations in the vault's `config` folder.
pub const LIST_FILE: &str = "notify.list";

/// What a user's signed log holds for a list of destinations: the action's name over the hash of
/// the list's text, which is what the protected change of the list logs (M-163). The list is used
/// only while its text has this hash, so a file that a process of the same user wrote is no list.
#[must_use]
pub fn approved_hash(text: &[u8]) -> [u8; 32] {
    tagged_hash(
        crypthix_log::ProtectedAction::NotifyConfig.name(),
        &list_digest(text),
    )
}

/// What a user's signed log holds when a destination's key was shown (K-1): the action's name
/// over the hash of the destination's ID. The ID is no secret, so anyone who knows it can check
/// which key was shown; the key is in no entry.
#[must_use]
pub fn approved_key_hash(id: &[u8; 16]) -> [u8; 32] {
    tagged_hash(
        crypthix_log::ProtectedAction::NotifyKey.name(),
        &key_digest(id),
    )
}

/// The digest of a destination's ID that the protected key request shows presence for.
#[must_use]
pub fn key_digest(id: &[u8; 16]) -> [u8; 32] {
    tagged_hash("notify-key-id", id)
}

/// The digest of a list's text that the protected change shows presence for.
#[must_use]
pub fn list_digest(text: &[u8]) -> [u8; 32] {
    tagged_hash("notify-list", text)
}

/// Reads the destinations in `config_dir`, the one place the key holder takes them from, and only
/// while the log names the list: `approved` is the hash the newest approval holds ([`approved_hash`]
/// of the text), none when the user never approved a list. No approval and no file is no
/// destinations; a file without an approval, or one that does not have the approved hash, is an
/// error and no destination, and is not even read as a list. A file that is a link, has a second name, is owned by another user, can
/// be written by its group or others, is over the limit or is not a list that
/// [`parse_list`] accepts is an error and no destination (the owner's list is never half read).
///
/// # Errors
///
/// [`ListError`].
pub fn load_list(
    config_dir: &Path,
    approved: Option<[u8; 32]>,
) -> Result<Vec<DestinationSpec>, ListError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(flags.bits()).map_err(|_| ListError::File)?)
        .open(config_dir.join(LIST_FILE));
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // A list the log names and that is gone is damage, not an empty list.
            return if approved.is_none() {
                Ok(Vec::new())
            } else {
                Err(ListError::File)
            };
        }
        Err(_) => return Err(ListError::File),
    };
    // The list is read as the daemon's own file (M-15): a plain file with one name that only the
    // daemon's user owns and no one else can write. The list is unsigned until the protected
    // setting replaces it, so a file that another user, a group or a second name could change is
    // no list.
    let owned = file.metadata().is_ok_and(|meta| {
        use std::os::unix::fs::MetadataExt;
        meta.is_file()
            && meta.nlink() == 1
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o022 == 0
    });
    if !owned {
        return Err(ListError::File);
    }
    let mut bytes = Vec::new();
    // One byte past the limit tells a list that is too long from one that fits.
    file.take(MAX_LIST_LEN as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ListError::File)?;
    if bytes.len() > MAX_LIST_LEN {
        return Err(ListError::File);
    }
    if approved != Some(approved_hash(&bytes)) {
        return Err(ListError::Unapproved);
    }
    let text = String::from_utf8(bytes).map_err(|_| ListError::File)?;
    parse_list(&text, POLICY).map_err(|_| ListError::Form)
}

/// Why a list was not taken.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListError {
    /// The file is a link, not a plain file, too large, not text or not read.
    File,
    /// The text is not a list.
    Form,
    /// The log names no list, or names another: the file is not what the user approved.
    Unapproved,
}

/// What the link says of one user's destinations, from the notifier and from this side.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Counters {
    /// Whether the notifier has answered since this unlock: its own counters are 0 until it has.
    pub answered: bool,
    /// Destinations the notifier holds.
    pub destinations: u64,
    /// Notices queued at them.
    pub queued: u64,
    /// Notices delivered.
    pub delivered: u64,
    /// Failed tries to be repeated.
    pub retries: u64,
    /// Dropped because an outbox was full.
    pub full: u64,
    /// Dropped after the last try.
    pub attempts: u64,
    /// Dropped because unreadable.
    pub corrupt: u64,
    /// Dropped on this side: a lane was full, or the notifier had no sender to give the notice.
    pub waiting: u64,
}

impl Counters {
    /// Everything dropped. The numbers come from another process, so they are added without
    /// ever overflowing.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.notifier_dropped().saturating_add(self.waiting)
    }

    /// What the notifier itself dropped.
    #[must_use]
    pub const fn notifier_dropped(&self) -> u64 {
        self.full
            .saturating_add(self.attempts)
            .saturating_add(self.corrupt)
    }
}

/// What the key holder derives for a destination, or none when it cannot.
pub type Derive<'a> = dyn FnMut(&[u8; 16]) -> Option<WebhookKeys> + 'a;

/// The link from the key holder to the notifier.
pub struct Notify {
    inner: Arc<Inner>,
}

struct Inner {
    state: Mutex<State>,
    wake: Condvar,
}

/// How a user's last list went, for `status`.
#[derive(Clone, Copy, Default)]
struct Setup {
    /// The notifier refused the list, so the user has no sender.
    refused: bool,
    /// Destinations of the list that could not be given keys and were left out.
    unkeyed: u64,
}

#[derive(Default)]
struct State {
    attached: bool,
    lanes: Lanes,
    /// The newest list of each user, which replaces an older one that was not sent yet.
    lists: HashMap<u32, ToNotifier>,
    /// Users whose vault is open and has destinations, with the vault: only they get notices.
    served: HashMap<u32, ([u8; 16], u64)>,
    /// The last token given: a lock of an older unlock must not close a newer one.
    tokens: u64,
    /// What each user's drops were when the log was last told.
    told: HashMap<u32, (u64, u64)>,
    /// The notifier's counters as of its newest answer, which the link asks for about once a
    /// second: `status` and the log read this and never wait for the notifier.
    seen: HashMap<u32, UserStatus>,
    /// When the counters were asked for last; none makes the next ask due at once.
    refreshed: Option<Instant>,
    /// Notices the notifier refused for lack of a sender, for each user: counted as dropped.
    refused: HashMap<u32, u64>,
    /// How each user's last list went.
    setup: HashMap<u32, Setup>,
    /// Test notices that wait to be sent, in the order they were asked: at most [`MAX_TESTS`],
    /// and at most [`MAX_TESTS_PER_USER`] of one user. They are sent only when no real notice
    /// waits.
    tests: VecDeque<(u32, Option<[u8; 16]>, Notice)>,
    /// When each user last asked for a test: one in [`TEST_EVERY`].
    last_test: HashMap<u32, Instant>,
}

/// The most test notices that wait at once, over all users.
const MAX_TESTS: usize = 8;
/// The most test notices of one user that wait at once, so one user cannot fill the queue and
/// refuse the others.
const MAX_TESTS_PER_USER: usize = 2;
/// The least time between two tests of one user: a test needs no presence, so a loop of them
/// must not be a load on the destination, the link or the outbox.
#[cfg(not(test))]
const TEST_EVERY: Duration = Duration::from_secs(10);
#[cfg(test)]
const TEST_EVERY: Duration = Duration::from_millis(300);

/// How long a notifier may take to answer one message.
const ANSWER_WAIT: Duration = Duration::from_secs(20);
/// How often the counters of the notifier are asked for.
#[cfg(not(test))]
const REFRESH_EVERY: Duration = Duration::from_secs(1);
#[cfg(test)]
const REFRESH_EVERY: Duration = Duration::from_millis(50);

impl Default for Notify {
    fn default() -> Self {
        Self::new()
    }
}

impl Notify {
    /// A link with no notifier yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State::default()),
                wake: Condvar::new(),
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // A poisoned lock is a bug, as the style guide says.
        self.inner
            .state
            .lock()
            .expect("the notice state is never poisoned")
    }

    /// Starts the writer on the channel to the notifier; false for a second channel.
    #[must_use]
    pub fn attach(&self, stream: UnixStream) -> bool {
        {
            let mut state = self.state();
            if state.attached {
                return false;
            }
            state.attached = true;
        }
        if stream.set_write_timeout(Some(ANSWER_WAIT)).is_err()
            || stream.set_read_timeout(Some(ANSWER_WAIT)).is_err()
        {
            self.state().attached = false;
            return false;
        }
        let inner = Arc::clone(&self.inner);
        let started = std::thread::Builder::new()
            .name("notify-link".to_owned())
            .spawn(move || write_loop(&inner, &stream));
        if started.is_err() {
            self.state().attached = false;
        }
        started.is_ok()
    }

    /// Whether a notifier is attached.
    #[must_use]
    pub fn attached(&self) -> bool {
        self.state().attached
    }

    /// The key holder's call at an unlock: reads the destinations in the vault's `config` folder
    /// and hands the notifier each destination's keys, made from the vault's root key, which
    /// never leaves the closure. A list that cannot be read gives no destination and is told on
    /// standard error. Returns the token for [`Notify::vault_closed`].
    pub fn opened(&self, uid: u32, vault: &SharedVault, path: &Path) -> u64 {
        if !self.attached() {
            return 0;
        }
        // The newest approval of the list, from the signed log: with none, there is no list.
        let approved = with_vault(vault, |v| v.latest_notify_settings())
            .and_then(Result::ok)
            .flatten()
            .flatten();
        let list = load_list(&path.join("config"), approved).unwrap_or_else(|why| {
            say(&format!(
                "the notice destinations of user {uid} were not read ({why:?}); none are used"
            ));
            Vec::new()
        });
        let Some(Ok(id)) = with_vault(vault, |v| {
            v.with_root_key(|_, vault_id| *vault_id.as_bytes())
        }) else {
            return 0;
        };
        let mut derive = |dest: &[u8; 16]| {
            with_vault(vault, |v| {
                v.with_root_key(|root, vault_id| WebhookKeys::derive(root, vault_id, dest).ok())
                    .ok()
                    .flatten()
            })
            .flatten()
        };
        self.vault_opened(uid, id, &list, &mut derive)
    }

    /// `uid`'s vault is open: gives the notifier its destinations, each with the keys `derive`
    /// makes for it. A destination `derive` cannot make keys for is left out, told on standard
    /// error and shown by `status`. Returns the token of this unlock, 0 when there is no
    /// notifier.
    pub fn vault_opened(
        &self,
        uid: u32,
        vault: [u8; 16],
        list: &[DestinationSpec],
        derive: &mut Derive<'_>,
    ) -> u64 {
        if !self.attached() {
            return 0;
        }
        let handouts: Vec<Handout> = list
            .iter()
            .filter_map(|spec| {
                Some(Handout {
                    spec: spec.clone(),
                    keys: derive(&spec.id)?,
                })
            })
            .collect();
        let unkeyed = (list.len() - handouts.len()) as u64;
        if unkeyed > 0 {
            say(&format!(
                "{unkeyed} notice destination(s) of user {uid} could not be given keys and are left out"
            ));
        }
        let mut state = self.state();
        state.tokens += 1;
        let token = state.tokens;
        if handouts.is_empty() {
            state.served.remove(&uid);
        } else {
            state.served.insert(uid, (vault, token));
        }
        state.setup.insert(
            uid,
            Setup {
                refused: false,
                unkeyed,
            },
        );
        state.lists.insert(
            uid,
            ToNotifier::Destinations {
                uid,
                vault,
                list: handouts,
            },
        );
        self.inner.wake.notify_one();
        token
    }

    /// The unlock that `token` was given for is over: the notifier forgets its keys, unless a
    /// newer unlock of the user has already replaced them. The user's notices that are still
    /// waiting are sent before the notifier is told, so the last ones of a session (a freeze at
    /// the final flush) are not lost to the lock.
    pub fn vault_closed(&self, uid: u32, token: u64) {
        let mut state = self.state();
        let current = state.served.get(&uid).copied();
        if let Some((vault, held)) = current
            && held == token
        {
            state.served.remove(&uid);
            // A test that waits for a user whose vault closed is not sent: it would be refused
            // and counted as a drop.
            state.tests.retain(|(owner, ..)| *owner != uid);
            state.lists.insert(
                uid,
                ToNotifier::Destinations {
                    uid,
                    vault,
                    list: Vec::new(),
                },
            );
            self.inner.wake.notify_one();
        }
    }

    /// Queues the notice for `event` for `uid`, if it is one and the user has destinations. Never
    /// waits.
    pub fn event(&self, uid: u32, event: &Event, now: u64) {
        let Some(notice) = notice_for(event, now) else {
            return;
        };
        let mut state = self.state();
        if state.served.contains_key(&uid) {
            state.lanes.push(uid, notice);
            self.inner.wake.notify_one();
        }
    }

    /// Queues one test notice for `uid`: for the destination with that ID, or for all of the
    /// user's when none is named. A notice of kind test holds no data of the vault. False when the
    /// user has no destination that is served, when the user asked for another less than
    /// 10 seconds ago, or when the user's share or the whole queue of waiting tests is full.
    /// A test is sent after every real notice that waits and, at the destination, only into the
    /// few places an outbox keeps for tests.
    #[must_use]
    pub fn test(&self, uid: u32, only: Option<[u8; 16]>, now: u64) -> bool {
        let notice = redact(&RawEvent::new(NoticeKind::Test, now));
        let mut state = self.state();
        let mine = state
            .tests
            .iter()
            .filter(|(owner, ..)| *owner == uid)
            .count();
        let too_soon = state
            .last_test
            .get(&uid)
            .is_some_and(|at| at.elapsed() < TEST_EVERY);
        if !state.served.contains_key(&uid)
            || state.tests.len() >= MAX_TESTS
            || mine >= MAX_TESTS_PER_USER
            || too_soon
        {
            return false;
        }
        state.last_test.insert(uid, Instant::now());
        state.tests.push_back((uid, only, notice));
        self.inner.wake.notify_one();
        true
    }

    /// The notifier's counters for `uid` and the drops on this side; none for a user with no
    /// destinations. They are the newest the link has, at most about a second old, and never a
    /// wait: until the notifier has answered after an unlock, its own are 0 and `answered` is
    /// false.
    #[must_use]
    pub fn counters(&self, uid: u32) -> Option<Counters> {
        let state = self.state();
        if !state.served.contains_key(&uid) {
            return None;
        }
        let mut counters = Counters {
            waiting: state
                .lanes
                .dropped(uid)
                .saturating_add(state.refused.get(&uid).copied().unwrap_or(0)),
            ..Counters::default()
        };
        if let Some(user) = state.seen.get(&uid) {
            counters.answered = true;
            for (_, stats) in &user.destinations {
                counters.destinations = counters.destinations.saturating_add(1);
                counters.queued = counters.queued.saturating_add(stats.queued);
                counters.delivered = counters.delivered.saturating_add(stats.delivered);
                counters.retries = counters.retries.saturating_add(stats.retries);
                counters.full = counters.full.saturating_add(stats.dropped.full);
                counters.attempts = counters.attempts.saturating_add(stats.dropped.attempts);
                counters.corrupt = counters.corrupt.saturating_add(stats.dropped.corrupt);
            }
        }
        Some(counters)
    }

    /// The fields of `status` for `uid`: none when the user has no destinations.
    #[must_use]
    pub fn status_fields(&self, uid: u32) -> Vec<(String, Field)> {
        let Some(c) = self.counters(uid) else {
            return Vec::new();
        };
        let setup = self.state().setup.get(&uid).copied().unwrap_or_default();
        let mut text = format!(
            "{} destination{}, {} queued, {} delivered, {} retries, {} dropped (full {}, tries {}, unreadable {}, waiting {})",
            c.destinations,
            if c.destinations == 1 { "" } else { "s" },
            c.queued,
            c.delivered,
            c.retries,
            c.dropped(),
            c.full,
            c.attempts,
            c.corrupt,
            c.waiting
        );
        if setup.refused {
            text.push_str("; the notifier refused the destinations, so none is used");
        }
        if setup.unkeyed > 0 {
            let _ = write!(text, "; {} left out for lack of keys", setup.unkeyed);
        }
        // One field, since an answer holds at most 32 and the daemon's own status is near it.
        vec![("notify".to_owned(), Field::Str(text))]
    }

    /// Adds to `backlog` one summary of operation 27 for the notices dropped since the last one,
    /// which the key holder writes to the log with the other alerts at each flush: a drop is
    /// never silent. A notifier that has not answered since the unlock tells nothing of its own
    /// side, and what it told before stays counted as told.
    pub fn drop_summary(&self, uid: u32, now: u64, backlog: &mut Vec<Vec<u8>>) {
        let Some(counters) = self.counters(uid) else {
            return;
        };
        let notifier = counters.notifier_dropped();
        let delta = {
            let mut state = self.state();
            let (told_notifier, told_waiting) = state.told.get(&uid).copied().unwrap_or((0, 0));
            let (from_notifier, now_told) = if !counters.answered {
                (0, told_notifier)
            } else if notifier >= told_notifier {
                (notifier - told_notifier, notifier)
            } else {
                // A notifier that began again (a new unlock) counts from 0: those drops are new.
                (notifier, notifier)
            };
            let from_lanes = counters.waiting.saturating_sub(told_waiting);
            state.told.insert(uid, (now_told, counters.waiting));
            from_notifier.saturating_add(from_lanes)
        };
        if delta == 0 {
            return;
        }
        // `since` and `until` are the time of the summary: the link keeps no clock of its own
        // drops, and the entry is written at the flush that found them.
        let summary = DenySummary {
            program: [0; 32],
            path: [0; 32],
            operation: OP_NOTIFY_DROPS,
            count: delta,
            since: now,
            until: now,
            tree: Vec::new(),
        };
        if let Ok(bytes) = summary.encode() {
            backlog.push(bytes);
        }
    }
}

/// A line on standard error, never with a path, a key or a URL.
fn say(text: &str) {
    let _ = writeln!(std::io::stderr(), "crypthixd: {text}");
}

impl State {
    /// The next thing to send: a user's destinations first (so a lock is never held back by a
    /// flood, but a lock waits for its user's own waiting notices, which are at most a lane's
    /// share), then the notices, urgent ones first, and the counters when they are due.
    fn next_job(&mut self) -> Option<ToNotifier> {
        if let Some(uid) = self.lists.keys().next().copied() {
            let locking = matches!(
                self.lists.get(&uid),
                Some(ToNotifier::Destinations { list, .. }) if list.is_empty()
            );
            if locking && let Some(notice) = self.lanes.pop_for(uid) {
                return Some(ToNotifier::Notice {
                    uid,
                    only: None,
                    notice,
                });
            }
            return self.lists.remove(&uid);
        }
        let due = self
            .refreshed
            .is_none_or(|at| at.elapsed() >= REFRESH_EVERY);
        if due && !self.served.is_empty() {
            self.refreshed = Some(Instant::now());
            return Some(ToNotifier::Status);
        }
        // A real notice always goes before a test: a test is a command of the user and waits.
        if let Some((uid, notice)) = self.lanes.pop() {
            return Some(ToNotifier::Notice {
                uid,
                only: None,
                notice,
            });
        }
        let (uid, only, notice) = self.tests.pop_front()?;
        Some(ToNotifier::Notice { uid, only, notice })
    }

    /// What an answer of the notifier changes here.
    fn answered(&mut self, message: &ToNotifier, answer: Option<FromNotifier>) {
        match (message, answer) {
            (ToNotifier::Status, Some(FromNotifier::Status(users))) => {
                self.seen = users.into_iter().map(|user| (user.uid, user)).collect();
            }
            (ToNotifier::Notice { uid, .. }, answer) => {
                // Anything but "taken" is a notice that did not go: counted, never silent.
                if !matches!(answer, Some(FromNotifier::Done { .. })) {
                    let count = self.refused.entry(*uid).or_default();
                    *count = count.saturating_add(1);
                }
            }
            (ToNotifier::Destinations { uid, list, .. }, answer) => {
                self.seen.remove(uid);
                self.refreshed = None;
                if !list.is_empty() && !matches!(answer, Some(FromNotifier::Done { .. })) {
                    self.setup.entry(*uid).or_default().refused = true;
                    say(&format!(
                        "the notifier refused the notice destinations of user {uid}; none is used"
                    ));
                }
            }
            _ => {}
        }
    }

    /// A message that could not be written down: told as the notifier's refusal would be.
    fn unsent(&mut self, message: &ToNotifier) {
        self.answered(message, None);
    }
}

/// Sends what is queued, one message at a time, each answered before the next, and asks for the
/// counters about once a second; ends when the notifier's channel does. A channel that fails
/// half way is closed, since its framing is then out of step: the notifier ends, and the front
/// stops the daemon as it does for a notifier that died (M-56).
fn write_loop(inner: &Inner, stream: &UnixStream) {
    loop {
        let message = {
            let mut state = inner
                .state
                .lock()
                .expect("the notice state is never poisoned");
            loop {
                if let Some(message) = state.next_job() {
                    break message;
                }
                state = inner
                    .wake
                    .wait_timeout(state, REFRESH_EVERY)
                    .expect("the notice state is never poisoned")
                    .0;
            }
        };
        let Ok(bytes) = encode_to_notifier(&message) else {
            // No protected buffer for it: the notice is counted, and the link goes on.
            inner
                .state
                .lock()
                .expect("the notice state is never poisoned")
                .unsent(&message);
            continue;
        };
        let answer = write_message(stream, &bytes)
            .and_then(|()| read_message(stream))
            .map(|reply| decode_from_notifier(reply.as_slice()).ok());
        drop(bytes);
        let Ok(answer) = answer else {
            hang_up(inner, stream, &message);
            return;
        };
        if answer.is_none() {
            hang_up(inner, stream, &message);
            return;
        }
        inner
            .state
            .lock()
            .expect("the notice state is never poisoned")
            .answered(&message, answer);
    }
}

/// Closes the channel of a notifier that cannot be talked to any more.
fn hang_up(inner: &Inner, stream: &UnixStream, message: &ToNotifier) {
    say("the channel to the notifier failed; closing it");
    let _ = stream.shutdown(std::net::Shutdown::Both);
    let mut state = inner
        .state
        .lock()
        .expect("the notice state is never poisoned");
    state.unsent(message);
    state.served.clear();
}

#[cfg(test)]
mod tests {
    use crypthix_log::DenySummary;

    use std::io::Write;
    use std::sync::mpsc::{self, Receiver};

    use crypthix_bus::webhooks::body::Format;
    use crypthix_bus::webhooks::config::render_list;
    use crypthix_bus::webhooks::outbox::{DropCounts, OutboxStats};
    use crypthix_bus::webhooks::wire::{decode_to_notifier, encode_from_notifier};
    use crypthix_crypto::key::KdfKey;
    use crypthix_types::id::VaultId;

    use super::*;

    fn summary(operation: u8, count: u64) -> Event {
        Event::Summary(DenySummary {
            program: [5; 32],
            path: [6; 32],
            operation,
            count,
            since: 10,
            until: 20,
            tree: vec![[7; 32]],
        })
    }

    fn routine() -> Notice {
        notice_for(&summary(21, 1), 100).expect("a throttle is a notice")
    }

    fn urgent() -> Notice {
        notice_for(&summary(23, 0), 100).expect("a freeze is a notice")
    }

    #[test]
    fn a_flood_of_one_user_fills_its_share_and_is_counted_and_nothing_more() {
        let mut lanes = Lanes::default();
        let taken = (0..10_000).filter(|_| lanes.push(1000, routine())).count();
        assert_eq!(taken, PER_USER_CAP);
        assert_eq!(lanes.dropped(1000), 10_000 - PER_USER_CAP as u64);
        assert_eq!(
            lanes.len(),
            PER_USER_CAP,
            "the lane never grows past its bound"
        );
    }

    #[test]
    fn a_flood_leaves_room_for_an_urgent_notice_and_for_another_user() {
        let mut lanes = Lanes::default();
        for _ in 0..10_000 {
            lanes.push(1000, routine());
        }
        assert!(
            lanes.push(1000, urgent()),
            "an urgent notice has a lane of its own"
        );
        assert!(
            lanes.push(2000, routine()),
            "another user's share is its own"
        );
        assert_eq!(lanes.dropped(2000), 0);
        // The urgent one is sent first, the flood after it.
        let (_, first) = lanes.pop().expect("one");
        assert_eq!(first.kind, NoticeKind::FreezeVault);
    }

    #[test]
    fn many_users_cannot_make_a_lane_longer_than_its_cap() {
        let mut lanes = Lanes::default();
        for uid in 0..1_000_u32 {
            for _ in 0..PER_USER_CAP {
                lanes.push(uid, routine());
                lanes.push(uid, urgent());
            }
        }
        assert_eq!(lanes.len(), 2 * LANE_CAP);
        let mut seen = 0;
        while lanes.pop().is_some() {
            seen += 1;
        }
        assert_eq!(seen, 2 * LANE_CAP);
        assert_eq!(lanes.len(), 0);
    }

    #[test]
    fn what_the_decider_counts_becomes_a_notice_by_its_operation() {
        let kinds = [
            (10, Some(NoticeKind::GuardAlert)),
            (20, Some(NoticeKind::GuardAlert)),
            (21, Some(NoticeKind::Throttle)),
            (22, Some(NoticeKind::FreezeTree)),
            (23, Some(NoticeKind::FreezeVault)),
            (24, Some(NoticeKind::EmergencyRotation)),
            (25, Some(NoticeKind::Revoke)),
            (26, Some(NoticeKind::GuardLost)),
            // Denials, an agent tree's writes, the empty summary and the drop count itself
            // are no alerts.
            (0, None),
            (1, None),
            (7, None),
            (9, None),
            (27, None),
            (28, None),
        ];
        for (operation, kind) in kinds {
            let found = notice_for(&summary(operation, 4), 100).map(|notice| notice.kind);
            assert_eq!(found, kind, "operation {operation}");
        }
    }

    #[test]
    fn a_notice_names_the_program_by_hash_and_never_the_path_or_the_tree() {
        let notice = notice_for(&summary(13, 9), 100).expect("an alert");
        assert_eq!(notice.programs, vec![[5; 32]]);
        assert_eq!(notice.count, 9);
        assert_eq!(
            notice.time, 100,
            "the notice is stamped with the time of telling"
        );
        // The path hash is [6; 32] and the tree [7; 32]: neither is in the notice.
        assert!(!notice.programs.contains(&[6; 32]) && !notice.programs.contains(&[7; 32]));
        // The loss of the guard has no program.
        let lost = notice_for(&summary(26, 1), 100).expect("a loss");
        assert_eq!(lost.programs.len(), 0);
    }

    #[test]
    fn incidents_rollbacks_and_rotations_become_notices_with_numbers_only() {
        let opened = notice_for(&Event::IncidentOpened(41), 5).expect("opened");
        assert_eq!(
            (opened.kind, opened.incident),
            (NoticeKind::IncidentOpened, Some(41))
        );
        let closed = notice_for(&Event::IncidentClosed(41), 5).expect("closed");
        assert_eq!(
            (closed.kind, closed.incident),
            (NoticeKind::IncidentClosed, Some(41))
        );
        let rolled = notice_for(&Event::Rollback { files: 12 }, 5).expect("rollback");
        assert_eq!(
            (rolled.kind, rolled.count, rolled.incident),
            (NoticeKind::Rollback, 12, None)
        );
        let rotated = notice_for(&Event::KekRotation, 5).expect("rotation");
        assert_eq!(rotated.kind, NoticeKind::KekRotation);
    }

    fn specs(n: u8) -> Vec<DestinationSpec> {
        (1..=n)
            .map(|tag| DestinationSpec {
                id: [tag; 16],
                format: Format::Generic,
                url: format!("https://siem{tag}.example/in"),
            })
            .collect()
    }

    /// A notifier that records what it is sent and answers with `reply`.
    fn fake(
        reply: impl Fn(&ToNotifier) -> FromNotifier + Send + 'static,
    ) -> (UnixStream, Receiver<ToNotifier>) {
        let (mine, theirs) = UnixStream::pair().expect("pair");
        let (send, seen) = mpsc::channel();
        std::thread::spawn(move || {
            while let Ok(bytes) = read_message(&theirs) {
                let Ok(message) = decode_to_notifier(bytes.as_slice()) else {
                    return;
                };
                let answer = encode_from_notifier(&reply(&message)).expect("encodes");
                if write_message(&theirs, &answer).is_err() {
                    return;
                }
                if send.send(message).is_err() {
                    return;
                }
            }
        });
        (mine, seen)
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "it stands for a derive that may fail"
    )]
    fn keys(destination: &[u8; 16]) -> Option<WebhookKeys> {
        let root = KdfKey::random().expect("key");
        let vault = VaultId::try_from_bytes([3; 16]).expect("vault");
        Some(WebhookKeys::derive(&root, &vault, destination).expect("derives"))
    }

    fn done(_: &ToNotifier) -> FromNotifier {
        FromNotifier::Done { took: 1 }
    }

    /// The next message that is not a question for the counters.
    fn next(seen: &Receiver<ToNotifier>) -> ToNotifier {
        loop {
            let message = seen
                .recv_timeout(Duration::from_secs(5))
                .expect("a message");
            if !matches!(message, ToNotifier::Status) {
                return message;
            }
        }
    }

    /// The counters once the notifier has answered a question for them.
    fn answered(notify: &Notify, uid: u32) -> Counters {
        for _ in 0..200 {
            let counters = notify.counters(uid).expect("counters");
            if counters.answered {
                return counters;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("the notifier never answered a question for its counters");
    }

    #[test]
    fn an_open_vault_hands_the_notifier_its_destinations_with_keys_that_were_derived_for_each() {
        let (stream, seen) = fake(done);
        let notify = Notify::new();
        assert!(notify.attach(stream));
        assert!(
            !notify.attach(UnixStream::pair().expect("pair").0),
            "a second channel"
        );
        let mut made: Vec<WebhookKeys> = Vec::new();
        let mut derive = |dest: &[u8; 16]| {
            let pair = keys(dest)?;
            made.push(pair.try_clone().ok()?);
            Some(pair)
        };
        notify.vault_opened(1000, [9; 16], &specs(2), &mut derive);
        let ToNotifier::Destinations { uid, vault, list } = next(&seen) else {
            panic!("destinations first");
        };
        assert_eq!((uid, vault, list.len()), (1000, [9; 16], 2));
        for (handout, made) in list.iter().zip(&made) {
            assert!(handout.keys.signing().ct_eq(made.signing()));
            assert!(handout.keys.outbox().ct_eq(made.outbox()));
            assert!(
                !handout.keys.signing().ct_eq(handout.keys.outbox()),
                "two keys, not one"
            );
        }
        assert_eq!(list[0].spec, specs(2)[0]);
        let _: &Handout = &list[0];
    }

    #[test]
    fn a_test_notice_goes_to_one_destination_or_to_all_and_only_to_a_user_who_has_them() {
        let (stream, seen) = fake(done);
        let notify = Notify::new();
        assert!(notify.attach(stream));
        assert!(
            !notify.test(1000, None, 9),
            "a user with no destinations has nothing to test"
        );
        notify.vault_opened(1000, [9; 16], &specs(2), &mut keys);
        assert!(matches!(next(&seen), ToNotifier::Destinations { .. }));
        assert!(notify.test(1000, Some([2; 16]), 11));
        let ToNotifier::Notice { uid, only, notice } = next(&seen) else {
            panic!("a notice");
        };
        assert_eq!((uid, only), (1000, Some([2; 16])));
        assert_eq!((notice.kind, notice.time), (NoticeKind::Test, 11));
        assert!(notice.programs.is_empty() && notice.incident.is_none() && notice.count == 0);
        assert!(
            !notify.test(1000, None, 12),
            "a second test at once is refused"
        );
        std::thread::sleep(TEST_EVERY + Duration::from_millis(50));
        assert!(notify.test(1000, None, 12));
        let ToNotifier::Notice { only, .. } = next(&seen) else {
            panic!("a notice");
        };
        assert_eq!(only, None);
        assert!(
            !notify.test(2000, None, 13),
            "another user has no destination here"
        );
    }

    #[test]
    fn the_waiting_test_notices_are_bounded_for_each_user_and_go_after_the_real_notices() {
        // A notifier that answers nothing until the test lets it, so everything waits.
        let (mine, theirs) = UnixStream::pair().expect("pair");
        let notify = Notify::new();
        assert!(notify.attach(mine));
        notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        notify.vault_opened(2000, [8; 16], &specs(1), &mut keys);
        // The first message is on the wire, and the writer waits for its answer.
        let first = {
            let bytes = read_message(&theirs).expect("the destinations");
            decode_to_notifier(bytes.as_slice()).expect("decodes")
        };
        assert!(matches!(first, ToNotifier::Destinations { .. }));
        notify.event(1000, &Event::KekRotation, 1);
        // One user's flood is one test, then a refusal: a test every few seconds, never a queue.
        let taken = (0..1000).filter(|_| notify.test(1000, None, 2)).count();
        assert_eq!(taken, 1, "a loop of tests gets one in the time of one");
        // The other user's test is still taken: one user's tests do not refuse another's.
        assert!(
            notify.test(2000, None, 3),
            "another user's test is not refused"
        );
        // A user's own share of the waiting tests is a few, and after the time another is taken.
        std::thread::sleep(TEST_EVERY + Duration::from_millis(50));
        assert!(
            notify.test(1000, None, 4),
            "a second test after the interval"
        );
        std::thread::sleep(TEST_EVERY + Duration::from_millis(50));
        assert!(
            !notify.test(1000, None, 5),
            "a third waits for the others: the user's share is {MAX_TESTS_PER_USER}"
        );
        let answer = encode_from_notifier(&FromNotifier::Done { took: 1 }).expect("encodes");
        write_message(&theirs, &answer).expect("answers");
        let next_kind = |theirs: &UnixStream| loop {
            let bytes = read_message(theirs).expect("a message");
            match decode_to_notifier(bytes.as_slice()).expect("decodes") {
                ToNotifier::Notice { notice, .. } => return notice.kind,
                _ => {
                    write_message(theirs, &answer).expect("answers");
                }
            }
        };
        assert_eq!(
            next_kind(&theirs),
            NoticeKind::KekRotation,
            "a real notice goes before every test that waits"
        );
        write_message(&theirs, &answer).expect("answers");
        assert_eq!(next_kind(&theirs), NoticeKind::Test, "then the tests");
    }

    #[test]
    fn a_test_waiting_for_a_user_whose_vault_closed_is_not_sent() {
        let (mine, theirs) = UnixStream::pair().expect("pair");
        let notify = Notify::new();
        assert!(notify.attach(mine));
        let token = notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        let _ = read_message(&theirs).expect("the destinations");
        assert!(notify.test(1000, None, 2));
        notify.vault_closed(1000, token);
        assert!(
            notify.state().tests.is_empty(),
            "the closed user's test is dropped, not counted as a drop"
        );
    }

    /// The rule of a release build (`AddrPolicy::Internet`), whatever feature the tests are built
    /// with: a list that names this machine or a metadata address is not a list (T-210). A private network address is allowed, since a SIEM often sits on one.
    #[test]
    fn the_production_address_rule_refuses_a_loopback_or_metadata_destination_in_a_list() {
        use crypthix_bus::webhooks::config::parse_list;
        use crypthix_bus::webhooks::target::AddrPolicy;
        let line = |url: &str| format!("{} generic {url}\n", "ab".repeat(16));
        for url in [
            "https://127.0.0.1/in",
            "https://[::1]/in",
            "https://127.9.9.9:8443/in",
            "https://169.254.169.254/latest",
            "https://[64:ff9b::7f00:1]/in",
        ] {
            assert!(
                parse_list(&line(url), AddrPolicy::Internet).is_err(),
                "{url} must be refused"
            );
        }
        assert!(parse_list(&line("https://hooks.example.org/in"), AddrPolicy::Internet).is_ok());
        assert!(parse_list(&line("https://10.1.2.3/in"), AddrPolicy::Internet).is_ok());
        // The tests' own rule lets loopback through, which is why this test names the other.
        assert!(parse_list(&line("https://127.0.0.1/in"), AddrPolicy::WithLoopback).is_ok());
    }

    #[test]
    fn a_user_with_no_destinations_gets_no_notices_and_no_drop_count() {
        let (stream, seen) = fake(done);
        let notify = Notify::new();
        assert!(notify.attach(stream));
        for _ in 0..200 {
            notify.event(1000, &Event::KekRotation, 5);
        }
        assert!(seen.recv_timeout(Duration::from_millis(200)).is_err());
        assert_eq!(notify.status_fields(1000).len(), 0);
        let mut backlog = Vec::new();
        notify.drop_summary(1000, 5, &mut backlog);
        assert_eq!(backlog.len(), 0);
    }

    #[test]
    fn a_notice_follows_its_destinations_and_a_lock_makes_the_notifier_forget_the_user() {
        let (stream, seen) = fake(done);
        let notify = Notify::new();
        assert!(notify.attach(stream));
        let token = notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        assert!(matches!(next(&seen), ToNotifier::Destinations { .. }));
        notify.event(1000, &Event::KekRotation, 7);
        let ToNotifier::Notice { uid, only, notice } = next(&seen) else {
            panic!("a notice");
        };
        assert_eq!((uid, only), (1000, None));
        assert_eq!((notice.kind, notice.time), (NoticeKind::KekRotation, 7));
        notify.vault_closed(1000, token);
        let ToNotifier::Destinations { uid, list, .. } = next(&seen) else {
            panic!("a lock");
        };
        assert_eq!((uid, list.len()), (1000, 0));
        // After the lock the user is not served: an event is not even counted.
        notify.event(1000, &Event::KekRotation, 8);
        assert!(
            !matches!(
                seen.recv_timeout(Duration::from_millis(200)),
                Ok(ToNotifier::Notice { .. })
            ),
            "no notice after the lock"
        );
    }

    #[test]
    fn the_notices_waiting_at_a_lock_are_sent_before_the_notifier_forgets_the_user() {
        // The notifier is held at its first message while the lock and the notices queue up, so
        // all of them wait together, as they do behind a flood.
        let gate = Arc::new(Mutex::new(()));
        let held = gate.lock().expect("lock");
        let wait = Arc::clone(&gate);
        let (stream, seen) = fake(move |_| {
            drop(wait.lock().expect("lock"));
            FromNotifier::Done { took: 1 }
        });
        let notify = Notify::new();
        assert!(notify.attach(stream));
        let token = notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        std::thread::sleep(Duration::from_millis(100));
        // The destinations are with the notifier, behind the gate; these three wait here.
        notify.event(1000, &summary_event(23), 7);
        notify.event(1000, &Event::KekRotation, 8);
        notify.event(2000, &Event::KekRotation, 8);
        notify.vault_closed(1000, token);
        drop(held);
        let mut order = Vec::new();
        while order.len() < 3 {
            match next(&seen) {
                ToNotifier::Notice {
                    uid: 1000, notice, ..
                } => order.push(notice.kind),
                ToNotifier::Destinations { list, .. } if list.is_empty() => {
                    order.push(NoticeKind::Test);
                }
                _ => {}
            }
        }
        assert_eq!(
            order,
            vec![
                NoticeKind::FreezeVault,
                NoticeKind::KekRotation,
                NoticeKind::Test
            ],
            "the user's two waiting notices, urgent first, then the lock"
        );
    }

    fn summary_event(operation: u8) -> Event {
        summary(operation, 0)
    }

    #[test]
    fn a_notifier_that_never_answers_never_holds_a_producer_and_the_drops_are_counted() {
        // It reads nothing and answers nothing: the writer is stuck at the first message.
        let (mine, theirs) = UnixStream::pair().expect("pair");
        let notify = Notify::new();
        assert!(notify.attach(mine));
        notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        let started = Instant::now();
        for _ in 0..1_000 {
            notify.event(1000, &Event::KekRotation, 5);
        }
        // The first went to the stuck writer; the lane holds its share; the rest were counted.
        let counters = notify.counters(1000).expect("counters");
        assert!(
            counters.waiting >= 1_000 - PER_USER_CAP as u64 - 1,
            "{counters:?}"
        );
        assert!(
            !counters.answered,
            "a notifier that never answered tells nothing"
        );
        // Neither the producers, the counters nor the entry for the log wait for it.
        let mut backlog = Vec::new();
        notify.drop_summary(1000, 100, &mut backlog);
        let _ = notify.status_fields(1000);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "no call waits for a notifier"
        );
        assert_eq!(
            backlog.len(),
            1,
            "what was dropped here is in the log entry"
        );
        drop(theirs);
    }

    #[test]
    fn the_status_text_says_what_the_notifier_counted_and_what_was_dropped_here() {
        let stats = OutboxStats {
            queued: 5,
            delivered: 3,
            retries: 1,
            dropped: DropCounts {
                full: 2,
                attempts: 1,
                corrupt: 0,
            },
        };
        let (stream, seen) = fake(move |message| match message {
            ToNotifier::Status => FromNotifier::Status(vec![UserStatus {
                uid: 1000,
                destinations: vec![([1; 16], stats), ([2; 16], stats)],
            }]),
            _ => FromNotifier::Done { took: 2 },
        });
        let notify = Notify::new();
        assert!(notify.attach(stream));
        notify.vault_opened(1000, [9; 16], &specs(2), &mut keys);
        let _ = next(&seen);
        let counters = answered(&notify, 1000);
        assert_eq!(
            (
                counters.destinations,
                counters.queued,
                counters.delivered,
                counters.retries
            ),
            (2, 10, 6, 2)
        );
        assert_eq!(
            (counters.full, counters.attempts, counters.corrupt),
            (4, 2, 0)
        );
        let fields = notify.status_fields(1000);
        let text = fields.iter().find_map(|(name, value)| match value {
            Field::Str(text) if name == "notify" => Some(text.clone()),
            _ => None,
        });
        assert_eq!(
            text.as_deref(),
            Some(
                "2 destinations, 10 queued, 6 delivered, 2 retries, 6 dropped (full 4, tries 2, unreadable 0, waiting 0)"
            )
        );
        // The other user's counters are not this user's.
        assert_eq!(notify.status_fields(2000).len(), 0);
    }

    #[test]
    fn a_numbers_from_the_notifier_that_would_overflow_are_added_without_a_panic_or_a_wrap() {
        let huge = OutboxStats {
            queued: u64::MAX,
            delivered: u64::MAX,
            retries: u64::MAX,
            dropped: DropCounts {
                full: u64::MAX,
                attempts: u64::MAX,
                corrupt: u64::MAX,
            },
        };
        let (stream, seen) = fake(move |message| match message {
            ToNotifier::Status => FromNotifier::Status(vec![UserStatus {
                uid: 1000,
                destinations: vec![([1; 16], huge), ([2; 16], huge)],
            }]),
            _ => FromNotifier::Done { took: 2 },
        });
        let notify = Notify::new();
        assert!(notify.attach(stream));
        notify.vault_opened(1000, [9; 16], &specs(2), &mut keys);
        let _ = next(&seen);
        let counters = answered(&notify, 1000);
        assert_eq!(counters.dropped(), u64::MAX);
        assert_eq!(counters.queued, u64::MAX);
        let mut backlog = Vec::new();
        notify.drop_summary(1000, 100, &mut backlog);
        assert_eq!(backlog.len(), 1);
        assert_ne!(notify.status_fields(1000).len(), 0);
    }

    #[test]
    fn a_notice_the_notifier_refuses_and_a_list_it_refuses_are_counted_and_shown() {
        // It has no sender for anyone: every notice is refused, and so is the list.
        let (stream, seen) = fake(|message| match message {
            ToNotifier::Status => FromNotifier::Status(Vec::new()),
            _ => FromNotifier::Refused,
        });
        let notify = Notify::new();
        assert!(notify.attach(stream));
        notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        assert!(matches!(next(&seen), ToNotifier::Destinations { .. }));
        for _ in 0..3 {
            notify.event(1000, &Event::KekRotation, 5);
            assert!(matches!(next(&seen), ToNotifier::Notice { .. }));
        }
        let counters = {
            let mut found = None;
            for _ in 0..200 {
                let counters = notify.counters(1000).expect("counters");
                if counters.waiting == 3 {
                    found = Some(counters);
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            found.expect("the three refused notices are counted as dropped")
        };
        assert_eq!(counters.dropped(), 3);
        let text = notify
            .status_fields(1000)
            .into_iter()
            .find_map(|(_, value)| match value {
                Field::Str(text) => Some(text),
                _ => None,
            })
            .expect("a line");
        assert!(text.contains("waiting 3"), "{text}");
        assert!(
            text.contains("the notifier refused the destinations"),
            "{text}"
        );
        let mut backlog = Vec::new();
        notify.drop_summary(1000, 100, &mut backlog);
        let summary = crypthix_log::DenySummary::decode(&backlog[0]).expect("a summary");
        assert_eq!((summary.operation, summary.count), (OP_NOTIFY_DROPS, 3));
    }

    #[test]
    fn a_destination_that_cannot_be_given_keys_is_left_out_and_shown() {
        let (stream, seen) = fake(done);
        let notify = Notify::new();
        assert!(notify.attach(stream));
        let mut derive = |dest: &[u8; 16]| if dest[0] == 2 { None } else { keys(dest) };
        notify.vault_opened(1000, [9; 16], &specs(2), &mut derive);
        let ToNotifier::Destinations { list, .. } = next(&seen) else {
            panic!("destinations");
        };
        assert_eq!(list.len(), 1);
        let text = notify
            .status_fields(1000)
            .into_iter()
            .find_map(|(_, value)| match value {
                Field::Str(text) => Some(text),
                _ => None,
            })
            .expect("a line");
        assert!(text.contains("1 left out for lack of keys"), "{text}");
    }

    #[test]
    fn a_notifier_that_answers_late_or_not_at_all_does_not_make_the_log_tell_a_drop_twice() {
        let stats = |full| OutboxStats {
            dropped: DropCounts {
                full,
                attempts: 0,
                corrupt: 0,
            },
            ..OutboxStats::default()
        };
        let silent = Arc::new(Mutex::new(false));
        let mute = Arc::clone(&silent);
        let (stream, seen) = fake(move |message| match message {
            ToNotifier::Status if !*mute.lock().expect("lock") => {
                FromNotifier::Status(vec![UserStatus {
                    uid: 1000,
                    destinations: vec![([1; 16], stats(5))],
                }])
            }
            ToNotifier::Status => FromNotifier::Status(Vec::new()),
            _ => FromNotifier::Done { took: 1 },
        });
        let notify = Notify::new();
        assert!(notify.attach(stream));
        notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        let _ = next(&seen);
        assert_eq!(answered(&notify, 1000).full, 5);
        let mut backlog = Vec::new();
        notify.drop_summary(1000, 100, &mut backlog);
        assert_eq!(backlog.len(), 1, "five told");
        // The notifier now answers with nothing for the user, as a notifier that has not got
        // to it yet does: the counters read 0 and that is not a restart.
        *silent.lock().expect("lock") = true;
        for _ in 0..200 {
            if !notify.counters(1000).expect("counters").answered {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        backlog.clear();
        notify.drop_summary(1000, 160, &mut backlog);
        assert_eq!(
            backlog.len(),
            0,
            "an answer that says nothing tells no new drop"
        );
        *silent.lock().expect("lock") = false;
        let _ = answered(&notify, 1000);
        notify.drop_summary(1000, 220, &mut backlog);
        assert_eq!(
            backlog.len(),
            0,
            "the five that were told are not told again when the notifier answers again"
        );
    }

    #[test]
    fn the_log_is_told_each_drop_once() {
        let stats = |full| OutboxStats {
            dropped: DropCounts {
                full,
                attempts: 0,
                corrupt: 0,
            },
            ..OutboxStats::default()
        };
        let total = Arc::new(Mutex::new(7_u64));
        let seen_total = Arc::clone(&total);
        let (stream, seen) = fake(move |message| match message {
            ToNotifier::Status => FromNotifier::Status(vec![UserStatus {
                uid: 1000,
                destinations: vec![([1; 16], stats(*seen_total.lock().expect("lock")))],
            }]),
            _ => FromNotifier::Done { took: 1 },
        });
        let notify = Notify::new();
        assert!(notify.attach(stream));
        notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        let _ = next(&seen);
        let _ = answered(&notify, 1000);
        let count = |backlog: &Vec<Vec<u8>>| -> Vec<(u8, u64)> {
            backlog
                .iter()
                .map(|bytes| {
                    let summary = crypthix_log::DenySummary::decode(bytes).expect("a summary");
                    assert_eq!((summary.program, summary.path), ([0; 32], [0; 32]));
                    (summary.operation, summary.count)
                })
                .collect()
        };
        // Waits until the link has asked again and the answer is what the test set.
        let settle = |want: u64| {
            for _ in 0..200 {
                if notify.counters(1000).expect("counters").full == want {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            panic!("the counters never reached {want}");
        };
        let mut backlog = Vec::new();
        notify.drop_summary(1000, 100, &mut backlog);
        assert_eq!(count(&backlog), vec![(crypthix_log::OP_NOTIFY_DROPS, 7)]);
        backlog.clear();
        notify.drop_summary(1000, 160, &mut backlog);
        assert_eq!(backlog.len(), 0, "nothing new to tell");
        *total.lock().expect("lock") = 10;
        settle(10);
        notify.drop_summary(1000, 220, &mut backlog);
        assert_eq!(count(&backlog), vec![(crypthix_log::OP_NOTIFY_DROPS, 3)]);
        // A notifier that began again (a new unlock) counts from 0: the drops are new.
        backlog.clear();
        *total.lock().expect("lock") = 2;
        settle(2);
        notify.drop_summary(1000, 280, &mut backlog);
        assert_eq!(count(&backlog), vec![(crypthix_log::OP_NOTIFY_DROPS, 2)]);
        let _ = std::io::stderr().flush();
    }

    fn config(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crypthixd-list-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("folder");
        dir
    }

    /// The list as the log would name it: the hash of the file's own bytes, when it reads.
    fn load_approved(dir: &std::path::Path) -> Result<Vec<DestinationSpec>, ListError> {
        let named = std::fs::read(dir.join(LIST_FILE))
            .ok()
            .map(|bytes| approved_hash(&bytes));
        load_list(dir, named)
    }

    #[test]
    fn a_list_is_used_only_while_the_log_names_its_hash() {
        let dir = config("approved");
        let file = dir.join(LIST_FILE);
        let text = render_list(&specs(2));
        std::fs::write(&file, &text).expect("writes");
        let named = approved_hash(text.as_bytes());
        assert_eq!(load_list(&dir, Some(named)), Ok(specs(2)));
        // No approval, whatever the file says: no destination, and the file is not even parsed.
        assert_eq!(load_list(&dir, None), Err(ListError::Unapproved));
        // Another hash: the file was changed, or it is for another list.
        let other = approved_hash(render_list(&specs(1)).as_bytes());
        assert_eq!(load_list(&dir, Some(other)), Err(ListError::Unapproved));
        // One byte changed is another hash.
        let mut changed = text.clone().into_bytes();
        changed[40] ^= 1;
        std::fs::write(&file, &changed).expect("writes");
        assert_eq!(load_list(&dir, Some(named)), Err(ListError::Unapproved));
        // The hash of the list is not the hash of the text alone: it names the action.
        assert_ne!(named, tagged_hash("notify-list", text.as_bytes()));
        assert_ne!(named, tagged_hash("", text.as_bytes()));
        // A list that was approved and is gone is no list; none approved and none there is none.
        std::fs::remove_file(&file).expect("removes");
        assert_eq!(load_list(&dir, Some(named)), Err(ListError::File));
        assert_eq!(load_list(&dir, None), Ok(Vec::new()));
    }

    #[test]
    fn no_file_is_no_destinations_and_a_list_is_read_as_written() {
        let dir = config("plain");
        assert_eq!(load_approved(&dir), Ok(Vec::new()));
        std::fs::write(dir.join(LIST_FILE), render_list(&specs(2))).expect("writes");
        assert_eq!(load_approved(&dir), Ok(specs(2)));
    }

    #[test]
    fn a_list_that_is_a_link_too_large_or_not_a_list_gives_no_destination_at_all() {
        let dir = config("bad");
        let file = dir.join(LIST_FILE);
        std::fs::write(&file, "not a list\n").expect("writes");
        assert_eq!(load_approved(&dir), Err(ListError::Form));
        std::fs::write(
            &file,
            render_list(&specs(2)).replace(" generic ", " Generic "),
        )
        .expect("writes");
        assert_eq!(load_approved(&dir), Err(ListError::Form));
        std::fs::write(&file, vec![b'a'; MAX_LIST_LEN + 1]).expect("writes");
        assert_eq!(
            load_approved(&dir),
            Err(ListError::File),
            "one byte over the limit"
        );
        std::fs::remove_file(&file).expect("removes");
        let real = dir.join("real");
        std::fs::write(&real, render_list(&specs(1))).expect("writes");
        std::os::unix::fs::symlink(&real, &file).expect("links");
        assert_eq!(
            load_approved(&dir),
            Err(ListError::File),
            "a link is never followed"
        );
        std::fs::remove_file(&file).expect("removes");
        std::fs::create_dir(&file).expect("folder");
        assert_eq!(
            load_approved(&dir),
            Err(ListError::File),
            "a folder is not a list"
        );
    }

    #[test]
    fn a_list_of_exactly_the_limit_is_read() {
        let dir = config("limit");
        let text = render_list(&specs(8));
        assert!(text.len() <= MAX_LIST_LEN);
        std::fs::write(dir.join(LIST_FILE), &text).expect("writes");
        assert_eq!(load_approved(&dir).expect("read").len(), 8);
    }

    #[test]
    fn a_list_another_user_or_group_could_write_or_that_has_a_second_name_is_no_list() {
        use std::os::unix::fs::PermissionsExt;
        let dir = config("owner");
        let file = dir.join(LIST_FILE);
        std::fs::write(&file, render_list(&specs(1))).expect("writes");
        for (mode, taken) in [
            (0o600, true),
            (0o644, true),
            (0o664, false),
            (0o666, false),
            (0o620, false),
            (0o602, false),
        ] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("mode");
            assert_eq!(load_approved(&dir).is_ok(), taken, "mode {mode:o}");
        }
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("mode");
        std::fs::hard_link(&file, dir.join("second")).expect("links");
        assert_eq!(
            load_approved(&dir),
            Err(ListError::File),
            "a second name could be written through"
        );
    }
}

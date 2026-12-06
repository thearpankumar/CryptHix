//! The key holder's side of the notices (M4, M-164): what becomes a notice, the two lanes it
//! waits in, and the link to the notifier.

use std::collections::{HashMap, VecDeque};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crypthix_api::request::Field;
use crypthix_bus::webhooks::config::{DestinationSpec, MAX_LIST_LEN, parse_list};
use crypthix_bus::webhooks::notice::{Notice, NoticeKind, RawEvent, redact};
use crypthix_bus::webhooks::target::AddrPolicy;
use crypthix_bus::webhooks::wire::{
    FromNotifier, Handout, ToNotifier, UserStatus, decode_from_notifier, encode_to_notifier,
};
use crypthix_crypto::key::MacKey;
use crypthix_log::{DenySummary, OP_NOTIFY_DROPS};
use crypthix_log::{
    OP_GUARD_LOST, OP_RESPONSE_FREEZE_TREE, OP_RESPONSE_FREEZE_VAULT, OP_RESPONSE_REVOKE,
    OP_RESPONSE_ROTATE, OP_RESPONSE_THROTTLE,
};

use crate::holder::with_vault;
use crate::notifier::{read_message, write_message};
pub use crate::notify_event::Event;
use crypthix_bus::queue_key;
use crypthix_bus::webhooks::key::webhook_key;
use crypthix_fs::vault_backend::SharedVault;
use crypthix_types::id::DeviceId;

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
            Event::Rollback { incident, files } => {
                (NoticeKind::Rollback, *files, Vec::new(), *incident)
            }
            Event::KekRotation => (NoticeKind::KekRotation, 0, Vec::new(), None),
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

/// Reads the destinations in `config_dir`, the one place the key holder takes them from. No file
/// is no destinations. A file that is a link, is over the limit or is not a list that
/// [`parse_list`] accepts is an error and no destination (the owner's list is never half read).
///
/// # Errors
///
/// [`ListError`].
pub fn load_list(config_dir: &Path) -> Result<Vec<DestinationSpec>, ListError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(flags.bits()).map_err(|_| ListError::File)?)
        .open(config_dir.join(LIST_FILE));
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(ListError::File),
    };
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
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
}

/// What the link says of one user's destinations, from the notifier and from the lanes.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Counters {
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
    /// Dropped here before the notifier saw them.
    pub waiting: u64,
}

impl Counters {
    /// Everything dropped.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.full + self.attempts + self.corrupt + self.waiting
    }
}

/// What makes the signing key and the queue key of a destination, or none when it cannot.
pub type Derive<'a> = dyn FnMut(&[u8; 16]) -> Option<(MacKey, MacKey)> + 'a;

/// The link from the key holder to the notifier.
pub struct Notify {
    inner: Arc<Inner>,
}

struct Inner {
    state: Mutex<State>,
    wake: Condvar,
}

#[derive(Default)]
struct State {
    attached: bool,
    lanes: Lanes,
    /// The newest list of each user, which replaces an older one that was not sent yet.
    lists: HashMap<u32, ToNotifier>,
    asks: Vec<Sender<Vec<UserStatus>>>,
    /// Users whose vault is open and has destinations, with the vault: only they get notices.
    served: HashMap<u32, ([u8; 16], u64)>,
    /// The last token given: a lock of an older unlock must not close a newer one.
    tokens: u64,
    /// What each user's drops were when the log was last told.
    told: HashMap<u32, (u64, u64)>,
}

/// Most status questions waiting at once.
const MAX_ASKS: usize = 8;
/// How long the notifier may take to answer one message.
const ANSWER_WAIT: Duration = Duration::from_secs(20);
/// How long a status call waits for the answer.
#[cfg(not(test))]
const STATUS_WAIT: Duration = Duration::from_secs(1);
#[cfg(test)]
const STATUS_WAIT: Duration = Duration::from_millis(200);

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
        let list = load_list(&path.join("config")).unwrap_or_else(|why| {
            use std::io::Write;
            let _ = writeln!(
                std::io::stderr(),
                "crypthixd: the notice destinations of user {uid} were not read ({why:?}); none are used"
            );
            Vec::new()
        });
        let Some(Ok(id)) = with_vault(vault, |v| {
            v.with_root_key(|_, vault_id| *vault_id.as_bytes())
        }) else {
            return 0;
        };
        let mut derive = |dest: &[u8; 16]| {
            with_vault(vault, |v| {
                v.with_root_key(|root, vault_id| {
                    Some((
                        webhook_key(root, vault_id, dest).ok()?,
                        queue_key(root, vault_id, &DeviceId::try_from_bytes(*dest).ok()?).ok()?,
                    ))
                })
                .ok()
                .flatten()
            })
            .flatten()
        };
        self.vault_opened(uid, id, &list, &mut derive)
    }

    /// `uid`'s vault is open: gives the notifier its destinations, each with the keys `derive`
    /// makes for it. A destination `derive` cannot make keys for is left out. Returns the token
    /// of this unlock, 0 when there is no notifier.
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
                let (signing, queue) = derive(&spec.id)?;
                Some(Handout {
                    spec: spec.clone(),
                    signing,
                    queue,
                })
            })
            .collect();
        let mut state = self.state();
        state.tokens += 1;
        let token = state.tokens;
        if handouts.is_empty() {
            state.served.remove(&uid);
        } else {
            state.served.insert(uid, (vault, token));
        }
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
    /// newer unlock of the user has already replaced them.
    pub fn vault_closed(&self, uid: u32, token: u64) {
        let mut state = self.state();
        let current = state.served.get(&uid).copied();
        if let Some((vault, held)) = current
            && held == token
        {
            state.served.remove(&uid);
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

    /// The notifier's counters for `uid` and the drops here; none for a user with no
    /// destinations. A notifier that does not answer in time leaves its own counters at 0.
    #[must_use]
    pub fn counters(&self, uid: u32) -> Option<Counters> {
        let (answer, waiting) = {
            let mut state = self.state();
            if !state.served.contains_key(&uid) {
                return None;
            }
            let waiting = state.lanes.dropped(uid);
            if state.asks.len() >= MAX_ASKS {
                (None, waiting)
            } else {
                let (send, receive) = mpsc::channel();
                state.asks.push(send);
                self.inner.wake.notify_one();
                (Some(receive), waiting)
            }
        };
        let mut counters = Counters {
            waiting,
            ..Counters::default()
        };
        let users = answer.and_then(|receive| receive.recv_timeout(STATUS_WAIT).ok());
        for user in users.iter().flatten().filter(|user| user.uid == uid) {
            for (_, stats) in &user.destinations {
                counters.destinations += 1;
                counters.queued += stats.queued;
                counters.delivered += stats.delivered;
                counters.retries += stats.retries;
                counters.full += stats.dropped.full;
                counters.attempts += stats.dropped.attempts;
                counters.corrupt += stats.dropped.corrupt;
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
        let text = format!(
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
        // One field, since an answer holds at most 32 and the daemon's own status is near it.
        vec![("notify".to_owned(), Field::Str(text))]
    }

    /// Adds to `backlog` one summary of operation 27 for the notices dropped since the last one,
    /// which the key holder writes to the log with the other alerts: a drop is never silent.
    pub fn drop_summary(&self, uid: u32, now: u64, backlog: &mut Vec<Vec<u8>>) {
        let Some(counters) = self.counters(uid) else {
            return;
        };
        let notifier = counters.full + counters.attempts + counters.corrupt;
        let delta = {
            let mut state = self.state();
            let (told_notifier, told_waiting) = state.told.get(&uid).copied().unwrap_or((0, 0));
            // A notifier that began again (a new unlock) counts from 0: those drops are new.
            let from_notifier = if notifier >= told_notifier {
                notifier - told_notifier
            } else {
                notifier
            };
            let from_lanes = counters.waiting.saturating_sub(told_waiting);
            state.told.insert(uid, (notifier, counters.waiting));
            from_notifier + from_lanes
        };
        if delta == 0 {
            return;
        }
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

enum Job {
    Message(ToNotifier),
    Ask(Sender<Vec<UserStatus>>),
}

impl State {
    /// The next thing to send: a user's destinations first (so a lock is never held back by a
    /// flood), then a question, then the notices, urgent ones first.
    fn next_job(&mut self) -> Option<Job> {
        if let Some(uid) = self.lists.keys().next().copied() {
            return self.lists.remove(&uid).map(Job::Message);
        }
        if let Some(ask) = self.asks.pop() {
            return Some(Job::Ask(ask));
        }
        let (uid, notice) = self.lanes.pop()?;
        Some(Job::Message(ToNotifier::Notice {
            uid,
            only: None,
            notice,
        }))
    }
}

/// Sends what is queued, one message at a time, each answered before the next; ends when the
/// notifier's channel does.
fn write_loop(inner: &Inner, stream: &UnixStream) {
    loop {
        let job = {
            let mut state = inner
                .state
                .lock()
                .expect("the notice state is never poisoned");
            loop {
                if let Some(job) = state.next_job() {
                    break job;
                }
                state = inner
                    .wake
                    .wait(state)
                    .expect("the notice state is never poisoned");
            }
        };
        let (message, ask) = match job {
            Job::Message(message) => (message, None),
            Job::Ask(ask) => (ToNotifier::Status, Some(ask)),
        };
        let Ok(bytes) = encode_to_notifier(&message) else {
            continue;
        };
        if write_message(stream, &bytes).is_err() {
            return;
        }
        let Ok(reply) = read_message(stream) else {
            return;
        };
        if let (Some(ask), Ok(FromNotifier::Status(users))) =
            (ask, decode_from_notifier(reply.as_slice()))
        {
            let _ = ask.send(users);
        }
    }
}

#[cfg(test)]
mod tests {
    use crypthix_log::DenySummary;

    use std::io::Write;
    use std::sync::mpsc::Receiver;

    use crypthix_bus::webhooks::body::Format;
    use crypthix_bus::webhooks::config::render_list;
    use crypthix_bus::webhooks::outbox::{DropCounts, OutboxStats};
    use crypthix_bus::webhooks::wire::{decode_to_notifier, encode_from_notifier};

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
        let rolled = notice_for(
            &Event::Rollback {
                incident: Some(41),
                files: 12,
            },
            5,
        )
        .expect("rollback");
        assert_eq!(
            (rolled.kind, rolled.count, rolled.incident),
            (NoticeKind::Rollback, 12, Some(41))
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
    fn keys(_: &[u8; 16]) -> Option<(MacKey, MacKey)> {
        Some((
            MacKey::random().expect("key"),
            MacKey::random().expect("key"),
        ))
    }

    fn done(_: &ToNotifier) -> FromNotifier {
        FromNotifier::Done { took: 1 }
    }

    fn next(seen: &Receiver<ToNotifier>) -> ToNotifier {
        seen.recv_timeout(Duration::from_secs(5))
            .expect("a message")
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
        let mut made: Vec<(MacKey, MacKey)> = Vec::new();
        let mut derive = |_: &[u8; 16]| {
            let pair = keys(&[0; 16])?;
            made.push((pair.0.duplicate().ok()?, pair.1.duplicate().ok()?));
            Some(pair)
        };
        notify.vault_opened(1000, [9; 16], &specs(2), &mut derive);
        let ToNotifier::Destinations { uid, vault, list } = next(&seen) else {
            panic!("destinations first");
        };
        assert_eq!((uid, vault, list.len()), (1000, [9; 16], 2));
        for (handout, (signing, queue)) in list.iter().zip(&made) {
            assert!(handout.signing.ct_eq(signing) && handout.queue.ct_eq(queue));
            assert!(!handout.signing.ct_eq(&handout.queue), "two keys, not one");
        }
        assert_eq!(list[0].spec, specs(2)[0]);
        let _: &Handout = &list[0];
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
        assert!(seen.recv_timeout(Duration::from_millis(200)).is_err());
    }

    #[test]
    fn a_notifier_that_never_answers_never_holds_a_producer_and_the_drops_are_counted() {
        // It reads nothing and answers nothing: the writer is stuck at the first message.
        let (mine, theirs) = UnixStream::pair().expect("pair");
        let notify = Notify::new();
        assert!(notify.attach(mine));
        notify.vault_opened(1000, [9; 16], &specs(1), &mut keys);
        for _ in 0..1_000 {
            notify.event(1000, &Event::KekRotation, 5);
        }
        // The first went to the stuck writer; the lane holds its share; the rest were counted.
        let counters = notify.counters(1000).expect("counters");
        assert!(
            counters.waiting >= 1_000 - PER_USER_CAP as u64 - 1,
            "{counters:?}"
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
        let counters = notify.counters(1000).expect("counters");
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
        let mut backlog = Vec::new();
        notify.drop_summary(1000, 100, &mut backlog);
        assert_eq!(count(&backlog), vec![(crypthix_log::OP_NOTIFY_DROPS, 7)]);
        backlog.clear();
        notify.drop_summary(1000, 160, &mut backlog);
        assert_eq!(backlog.len(), 0, "nothing new to tell");
        *total.lock().expect("lock") = 10;
        notify.drop_summary(1000, 220, &mut backlog);
        assert_eq!(count(&backlog), vec![(crypthix_log::OP_NOTIFY_DROPS, 3)]);
        // A notifier that began again (a new unlock) counts from 0: the drops are new.
        backlog.clear();
        *total.lock().expect("lock") = 2;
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

    #[test]
    fn no_file_is_no_destinations_and_a_list_is_read_as_written() {
        let dir = config("plain");
        assert_eq!(load_list(&dir), Ok(Vec::new()));
        std::fs::write(dir.join(LIST_FILE), render_list(&specs(2))).expect("writes");
        assert_eq!(load_list(&dir), Ok(specs(2)));
    }

    #[test]
    fn a_list_that_is_a_link_too_large_or_not_a_list_gives_no_destination_at_all() {
        let dir = config("bad");
        let file = dir.join(LIST_FILE);
        std::fs::write(&file, "not a list\n").expect("writes");
        assert_eq!(load_list(&dir), Err(ListError::Form));
        std::fs::write(
            &file,
            render_list(&specs(2)).replace(" generic ", " Generic "),
        )
        .expect("writes");
        assert_eq!(load_list(&dir), Err(ListError::Form));
        std::fs::write(&file, vec![b'a'; MAX_LIST_LEN + 1]).expect("writes");
        assert_eq!(
            load_list(&dir),
            Err(ListError::File),
            "one byte over the limit"
        );
        std::fs::remove_file(&file).expect("removes");
        let real = dir.join("real");
        std::fs::write(&real, render_list(&specs(1))).expect("writes");
        std::os::unix::fs::symlink(&real, &file).expect("links");
        assert_eq!(
            load_list(&dir),
            Err(ListError::File),
            "a link is never followed"
        );
        std::fs::remove_file(&file).expect("removes");
        std::fs::create_dir(&file).expect("folder");
        assert_eq!(
            load_list(&dir),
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
        assert_eq!(load_list(&dir).expect("read").len(), 8);
    }
}

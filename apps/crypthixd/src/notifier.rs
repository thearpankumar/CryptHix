//! The notifier: the one process of the daemon with the network, and with no key but the
//! destinations' own, no store and no vault (M4, M-164).
//!
//! The key holder tells it, for a user whose vault is unlocked, where that user's destinations
//! are and the two keys of each (the signing key and the key of its queue), and then which
//! redacted notices to send. It keeps one sender for each user, so a notice reaches the
//! destinations of the user it is for and no one else's. It never sees the root key, a key file
//! or a path of a vault, and it makes no answer a server could steer: it reads a status line.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crypthix_bus::webhooks::body::hex;
use crypthix_bus::webhooks::notice::{Notice, RawEvent};
use crypthix_bus::webhooks::outbox::{Outbox, RetryPolicy, Route};
use crypthix_bus::webhooks::sender::{Destination, DestinationConfig, Sender, TickReport};
use crypthix_bus::webhooks::target::{AddrPolicy, parse_https_url};
use crypthix_bus::webhooks::transport::{Limits, TlsTrust};
use crypthix_bus::webhooks::wire::{FromNotifier, Handout, ToNotifier, UserStatus};
use crypthix_bus::{EmbeddedQueue, QueueIdentity, QueueLimits, RealQueueFs, SystemClock};
use crypthix_types::id::{Epoch, SenderId, VaultId};

/// The jobs, bytes and senders of one destination's queue: a notice is at most about a kilobyte,
/// so the folder of one destination never holds more than a few megabytes (M-31).
const QUEUE_JOBS: usize = 1_024;
const QUEUE_BYTES: u64 = 4 << 20;
const QUEUE_SENDERS: usize = 4;
/// The one who takes notices off a queue: a fixed name, since the queue's identity is its vault.
const RECIPIENT: [u8; 16] = [0x4e; 16];

/// What the notifier is set up with.
pub struct Settings {
    /// The folder of the queues, one folder for each user and destination below it.
    pub dir: PathBuf,
    /// The roots the certificates are checked against.
    pub trust: TlsTrust,
    /// The limits of a send.
    pub limits: Limits,
    /// Which addresses a destination may name.
    pub policy: AddrPolicy,
}

/// The notifier's state: one sender for each user.
pub struct Notifier {
    settings: Settings,
    users: Mutex<HashMap<u32, Arc<Sender>>>,
}

impl Notifier {
    /// A notifier with no users.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            users: Mutex::new(HashMap::new()),
        }
    }

    fn users(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Arc<Sender>>> {
        // A poisoned lock is a bug, as the style guide says.
        self.users.lock().expect("the user table is never poisoned")
    }

    /// Takes one message and answers it. A message that cannot be carried out is refused whole
    /// and changes nothing.
    #[must_use]
    pub fn handle(&self, message: ToNotifier) -> FromNotifier {
        match message {
            ToNotifier::Destinations { uid, vault, list } => self.destinations(uid, &vault, list),
            ToNotifier::Notice {
                uid,
                only: None,
                notice,
            } => {
                let sender = self.users().get(&uid).cloned();
                let took = sender.map_or(0, |sender| sender.notify(&raw_of(&notice)));
                FromNotifier::Done {
                    took: u8::try_from(took).unwrap_or(u8::MAX),
                }
            }
            ToNotifier::Status => {
                let mut users: Vec<UserStatus> = self
                    .users()
                    .iter()
                    .map(|(uid, sender)| UserStatus {
                        uid: *uid,
                        destinations: sender
                            .status()
                            .into_iter()
                            .map(|status| (status.id, status.stats))
                            .collect(),
                    })
                    .collect();
                users.sort_by_key(|user| user.uid);
                FromNotifier::Status(users)
            }
            // A notice for one destination only is for `crypthix notify test`, which a later
            // part brings; until then it and anything unknown is refused.
            _ => FromNotifier::Refused,
        }
    }

    /// Replaces the destinations of `uid`: the old sender goes first, which frees its queues'
    /// locks for the new one.
    fn destinations(&self, uid: u32, vault: &[u8; 16], list: Vec<Handout>) -> FromNotifier {
        let old = self.users().remove(&uid);
        drop(old);
        if list.is_empty() {
            return FromNotifier::Done { took: 0 };
        }
        match self.build(uid, vault, list) {
            Some(sender) => {
                let took = u8::try_from(sender.status().len()).unwrap_or(u8::MAX);
                self.users().insert(uid, Arc::new(sender));
                FromNotifier::Done { took }
            }
            None => FromNotifier::Refused,
        }
    }

    fn build(&self, uid: u32, vault: &[u8; 16], list: Vec<Handout>) -> Option<Sender> {
        let vault = VaultId::try_from_bytes(*vault).ok()?;
        let recipient = SenderId::try_from_bytes(RECIPIENT).ok()?;
        let user_dir = self.settings.dir.join(uid.to_string());
        let mut destinations = Vec::new();
        for handout in list {
            let target = parse_https_url(&handout.spec.url, self.settings.policy).ok()?;
            let folder = user_dir.join(hex(&handout.spec.id));
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&folder)
                .ok()?;
            let (queue, _) = EmbeddedQueue::open(
                RealQueueFs::new(&folder).ok()?,
                SystemClock,
                QueueIdentity::new(vault, recipient, handout.queue),
                QueueLimits::new(QUEUE_JOBS, QUEUE_BYTES, QUEUE_SENDERS),
            )
            .ok()?;
            let outbox = Outbox::new(
                Box::new(queue),
                Route {
                    sender: SenderId::try_from_bytes(handout.spec.id).ok()?,
                    recipient,
                    epoch: Epoch::try_new(1).ok()?,
                },
                RetryPolicy::default(),
            );
            destinations.push(Destination::new(
                DestinationConfig {
                    id: handout.spec.id,
                    target,
                    format: handout.spec.format,
                },
                handout.signing,
                self.settings.trust.clone(),
                outbox,
            ));
        }
        Some(Sender::new(destinations, self.settings.limits))
    }

    /// Tries the due notices of every user at `now`. The user table is not held while a send
    /// waits on the network, so a message is never kept waiting by a slow server.
    #[must_use]
    pub fn tick(&self, now: u64) -> TickReport {
        let senders: Vec<Arc<Sender>> = self.users().values().cloned().collect();
        let mut total = TickReport::default();
        for sender in senders {
            let report = sender.tick(now);
            total.delivered += report.delivered;
            total.retried += report.retried;
            total.dropped += report.dropped;
            total.queue_errors += report.queue_errors;
        }
        total
    }
}

/// The event a notice came from, with only what the notice holds: redacting it again changes
/// nothing, and nothing but those fields exists to be copied.
fn raw_of(notice: &Notice) -> RawEvent {
    let mut raw = RawEvent::new(notice.kind, notice.time);
    raw.count = notice.count;
    raw.programs.clone_from(&notice.programs);
    raw.incident = notice.incident;
    raw
}

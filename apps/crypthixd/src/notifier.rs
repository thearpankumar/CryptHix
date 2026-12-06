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
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crypthix_api::fds::send_frame;
use crypthix_api::internal::HolderReply;
use crypthix_api::request::ErrorCode;
use crypthix_bus::webhooks::body::hex;
use crypthix_bus::webhooks::notice::{Notice, RawEvent};
use crypthix_bus::webhooks::outbox::{Outbox, RetryPolicy, Route};
use crypthix_bus::webhooks::sender::{Destination, DestinationConfig, Sender, TickReport};
use crypthix_bus::webhooks::target::{AddrPolicy, parse_https_url};
use crypthix_bus::webhooks::transport::{Limits, Timeouts, TlsTrust};
use crypthix_bus::webhooks::wire::{
    FromNotifier, Handout, MAX_USERS, ToNotifier, UserStatus, decode_to_notifier,
    encode_from_notifier, read_frame, write_frame,
};
use crypthix_bus::{
    BusError, Clock, EmbeddedQueue, QueueIdentity, QueueLimits, RealQueueFs, SystemClock,
};
use crypthix_crypto::secure_mem::SecretBuf;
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

/// One user's sender, and whether its threads have been started.
struct Slot {
    sender: Arc<Sender>,
    driven: bool,
}

/// What a user last asked for, when it could not be built yet because the old sender still
/// holds the queues' folders (a send that began before a lock is still on the wire).
struct Wanted {
    vault: [u8; 16],
    list: Vec<Handout>,
}

/// Why a sender was not built.
enum Unbuilt {
    /// A folder is still held by the sender it replaces: try again.
    Locked,
    /// A destination or a folder is not acceptable: no sender.
    Refused,
}

/// The notifier's state: one sender for each user.
pub struct Notifier {
    settings: Settings,
    users: Mutex<HashMap<u32, Slot>>,
    wanted: Mutex<HashMap<u32, Wanted>>,
}

impl Notifier {
    /// A notifier with no users.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            settings,
            users: Mutex::new(HashMap::new()),
            wanted: Mutex::new(HashMap::new()),
        }
    }

    fn users(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Slot>> {
        // A poisoned lock is a bug, as the style guide says.
        self.users.lock().expect("the user table is never poisoned")
    }

    fn wanted(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Wanted>> {
        self.wanted
            .lock()
            .expect("the waiting table is never poisoned")
    }

    /// Takes one message and answers it. A destination list that cannot be carried out is
    /// refused, and the user is left with no sender (never with the old one: its keys were
    /// handed for the unlock that sent the list); a notice for a user with no sender is refused,
    /// so the key holder counts it as dropped.
    #[must_use]
    pub fn handle(&self, message: ToNotifier) -> FromNotifier {
        match message {
            ToNotifier::Destinations { uid, vault, list } => self.destinations(uid, &vault, list),
            ToNotifier::Notice {
                uid,
                only: None,
                notice,
            } => {
                let sender = self.users().get(&uid).map(|slot| Arc::clone(&slot.sender));
                sender.map_or(FromNotifier::Refused, |sender| {
                    let took = sender.notify(&raw_of(&notice));
                    FromNotifier::Done {
                        took: u8::try_from(took).unwrap_or(u8::MAX),
                    }
                })
            }
            ToNotifier::Status => {
                let mut users: Vec<UserStatus> = self
                    .users()
                    .iter()
                    .map(|(uid, slot)| UserStatus {
                        uid: *uid,
                        destinations: slot
                            .sender
                            .status()
                            .into_iter()
                            .map(|status| (status.id, status.stats))
                            .collect(),
                    })
                    .collect();
                users.sort_by_key(|user| user.uid);
                FromNotifier::Status(users)
            }
            // A notice for one destination only is `crypthix notify test`'s: sent to that one
            // destination of that user, or refused when the user or the destination is not there.
            ToNotifier::Notice {
                uid,
                only: Some(destination),
                notice,
            } => {
                let sender = self.users().get(&uid).map(|slot| Arc::clone(&slot.sender));
                match sender.map(|sender| sender.notify_to(&destination, &raw_of(&notice))) {
                    Some(took @ 1..) => FromNotifier::Done {
                        took: u8::try_from(took).unwrap_or(u8::MAX),
                    },
                    _ => FromNotifier::Refused,
                }
            }
            // Anything unknown is refused.
            _ => FromNotifier::Refused,
        }
    }

    /// Replaces the destinations of `uid`. The old sender is closed first: it sends nothing more
    /// and frees its queues' locks as soon as a send on the wire ends, and the new one is built
    /// then (at once when nothing was in flight, else by [`Notifier::retry_wanted`]). The old
    /// list is never kept when the new one is refused.
    fn destinations(&self, uid: u32, vault: &[u8; 16], list: Vec<Handout>) -> FromNotifier {
        let old = self.users().remove(&uid);
        if let Some(old) = &old {
            old.sender.close();
        }
        drop(old);
        self.wanted().remove(&uid);
        if list.is_empty() {
            return FromNotifier::Done { took: 0 };
        }
        // The answer of a status holds this many users and no more (`MAX_USERS`).
        if self.users().len() >= MAX_USERS {
            return FromNotifier::Refused;
        }
        let count = u8::try_from(list.len()).unwrap_or(u8::MAX);
        match self.build(uid, vault, &list) {
            Ok(sender) => {
                self.users().insert(
                    uid,
                    Slot {
                        sender: Arc::new(sender),
                        driven: false,
                    },
                );
                FromNotifier::Done { took: count }
            }
            Err(Unbuilt::Locked) => {
                self.wanted().insert(
                    uid,
                    Wanted {
                        vault: *vault,
                        list,
                    },
                );
                FromNotifier::Done { took: count }
            }
            Err(Unbuilt::Refused) => FromNotifier::Refused,
        }
    }

    /// Builds what a user waits for once the sender it replaced has let go of the queues. A
    /// request that is refused now is dropped and said on standard error: the notices for the
    /// user are refused from then on, which the key holder counts.
    pub fn retry_wanted(&self) {
        let waiting: Vec<u32> = self.wanted().keys().copied().collect();
        for uid in waiting {
            let Some(wanted) = self.wanted().remove(&uid) else {
                continue;
            };
            match self.build(uid, &wanted.vault, &wanted.list) {
                Ok(sender) => {
                    self.users().insert(
                        uid,
                        Slot {
                            sender: Arc::new(sender),
                            driven: false,
                        },
                    );
                }
                Err(Unbuilt::Locked) => {
                    self.wanted().insert(uid, wanted);
                }
                Err(Unbuilt::Refused) => {
                    use std::io::Write;
                    let _ = writeln!(
                        std::io::stderr(),
                        "crypthixd: the notifier could not set up the destinations of user {uid}"
                    );
                }
            }
        }
    }

    /// Whether `uid` waits for a sender to be built.
    #[must_use]
    pub fn is_waiting(&self, uid: u32) -> bool {
        self.wanted().contains_key(&uid)
    }

    fn build(&self, uid: u32, vault: &[u8; 16], list: &[Handout]) -> Result<Sender, Unbuilt> {
        let vault = VaultId::try_from_bytes(*vault).map_err(|_| Unbuilt::Refused)?;
        let recipient = SenderId::try_from_bytes(RECIPIENT).map_err(|_| Unbuilt::Refused)?;
        let user_dir = self.settings.dir.join(uid.to_string());
        let mut destinations = Vec::new();
        for handout in list {
            let target = parse_https_url(&handout.spec.url, self.settings.policy)
                .map_err(|_| Unbuilt::Refused)?;
            let folder = user_dir.join(hex(&handout.spec.id));
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&folder)
                .map_err(|_| Unbuilt::Refused)?;
            let (signing, outbox_key) = handout
                .keys
                .try_clone()
                .map_err(|_| Unbuilt::Refused)?
                .into_keys();
            let (queue, _) = EmbeddedQueue::open(
                RealQueueFs::new(&folder).map_err(|_| Unbuilt::Refused)?,
                SystemClock,
                QueueIdentity::new(vault, recipient, outbox_key),
                QueueLimits::new(QUEUE_JOBS, QUEUE_BYTES, QUEUE_SENDERS),
            )
            .map_err(|error| match error {
                BusError::Locked => Unbuilt::Locked,
                _ => Unbuilt::Refused,
            })?;
            let outbox = Outbox::new(
                Box::new(queue),
                Route {
                    sender: SenderId::try_from_bytes(handout.spec.id)
                        .map_err(|_| Unbuilt::Refused)?,
                    recipient,
                    epoch: Epoch::try_new(1).map_err(|_| Unbuilt::Refused)?,
                },
                RetryPolicy::default(),
            );
            destinations.push(Destination::new(
                DestinationConfig {
                    id: handout.spec.id,
                    target,
                    format: handout.spec.format,
                },
                signing,
                self.settings.trust.clone(),
                outbox,
            ));
        }
        Ok(Sender::new(destinations, self.settings.limits))
    }

    /// Tries the due notices of every user at `now`, one destination after the other. The user
    /// table is not held while a send waits on the network, so a message is never kept waiting
    /// by a slow server. The process drives its senders with [`Notifier::drive`] instead, a
    /// thread for each destination, so a destination that stalls delays no other; this is the
    /// one-thread form that the tests use with a clock they set.
    #[must_use]
    pub fn tick(&self, now: u64) -> TickReport {
        let senders: Vec<Arc<Sender>> = self
            .users()
            .values()
            .map(|slot| Arc::clone(&slot.sender))
            .collect();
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

    /// Starts a thread for each destination of each sender that has none yet. A thread sends
    /// for its destination about once a second and ends when its sender is closed, which lets go
    /// of the sender's keys and queue locks.
    ///
    /// # Errors
    ///
    /// The kind of the error when a thread cannot be started.
    pub fn drive(&self) -> Result<(), io::ErrorKind> {
        let mut starts: Vec<(Arc<Sender>, usize)> = Vec::new();
        for slot in self.users().values_mut().filter(|slot| !slot.driven) {
            slot.driven = true;
            starts.extend((0..slot.sender.destination_count()).map(|n| (slot.sender.clone(), n)));
        }
        for (sender, index) in starts {
            std::thread::Builder::new()
                .name("notify-send".to_owned())
                .spawn(move || {
                    while !sender.is_closed() {
                        let _ = sender.tick_destination(index, SystemClock.now());
                        sleep_unless_closed(&sender, TICK_EVERY);
                    }
                })
                .map_err(|e| e.kind())?;
        }
        Ok(())
    }
}

/// Sleeps for `total`, in steps, and ends the sleep early when `sender` is closed.
fn sleep_unless_closed(sender: &Sender, total: Duration) {
    const STEP: Duration = Duration::from_millis(100);
    let mut left = total;
    while !left.is_zero() && !sender.is_closed() {
        let step = left.min(STEP);
        std::thread::sleep(step);
        left -= step;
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

/// The roots the notifier trusts: the web's, and in a test build the CA in `test_ca`.
fn trust_for(test_ca: Option<&Path>) -> Result<TlsTrust, String> {
    #[cfg(feature = "test-tls")]
    if let Some(path) = test_ca {
        let der = fs::read(path).map_err(|e| format!("the test CA: {}", e.kind()))?;
        return TlsTrust::with_roots(&[der])
            .map_err(|_| "the test CA is not a certificate".to_owned());
    }
    match test_ca {
        None => Ok(TlsTrust::web_pki()),
        Some(_) => Err("a test CA is given to a build that has no test feature".to_owned()),
    }
}

/// How often due notices are tried again with no message to wake the sender.
const TICK_EVERY: Duration = Duration::from_secs(1);

/// The notifier's main. Its channel to the key holder is its standard input; it returns when
/// that closes.
///
/// The order is the property (M-75): no capability and no dump, protected memory for the keys it
/// is handed, the roots it trusts (the one file it reads), then the sandbox, and only then the
/// first message or thread.
///
/// # Errors
///
/// The reason it could not start, also sent on the channel.
pub fn run(
    store_root: &Path,
    require: crate::sandbox::Require,
    test_ca: Option<&Path>,
) -> Result<(), String> {
    use std::os::fd::AsFd;
    let control = UnixStream::from(
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|e| format!("no control channel: {}", e.kind()))?,
    );
    let started = crypthix_hardening::process::drop_all_capabilities()
        .and_then(|()| crate::startup::begin().map(|_| ()).map_err(|e| e.0))
        .and_then(|()| trust_for(test_ca))
        .and_then(|trust| {
            crate::sandbox::settle(crate::sandbox::Role::Notifier, store_root, require)
                .map(|fields| (fields, trust))
        });
    let ready = match &started {
        Ok((fields, _)) => HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: fields.clone(),
        },
        Err(reason) => HolderReply::failure(ErrorCode::Startup, reason),
    };
    let body = ready
        .encode()
        .map_err(|_| "the start reply is over a limit".to_owned())?;
    send_frame(&control, &body, &[]).map_err(|e| format!("channel: {}", e.kind()))?;
    let (_, trust) = started?;
    let notifier = Arc::new(Notifier::new(Settings {
        dir: crate::sandbox::outbox_dir(store_root),
        trust,
        limits: Limits {
            policy: crate::notify::POLICY,
            timeouts: Timeouts::default(),
        },
        policy: crate::notify::POLICY,
    }));
    let wake = Arc::new((Mutex::new(()), Condvar::new()));
    let (keeper, signal) = (Arc::clone(&notifier), Arc::clone(&wake));
    std::thread::Builder::new()
        .name("notify-keep".to_owned())
        .spawn(move || {
            let (lock, condvar) = &*signal;
            loop {
                keeper.retry_wanted();
                if let Err(kind) = keeper.drive() {
                    use std::io::Write;
                    let _ = writeln!(
                        std::io::stderr(),
                        "crypthixd: the notifier could not start a sender ({kind})"
                    );
                }
                let guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                drop(condvar.wait_timeout(guard, TICK_EVERY));
            }
        })
        .map_err(|e| format!("cannot start the sender: {}", e.kind()))?;
    loop {
        // The key holder is gone: leave, and the keys with the process.
        let Ok(bytes) = read_message(&control) else {
            return Ok(());
        };
        let answer = match decode_to_notifier(bytes.as_slice()) {
            Ok(message) => notifier.handle(message),
            Err(_) => FromNotifier::Refused,
        };
        drop(bytes);
        // An answer that cannot be written is a refusal: the process never ends for the size of
        // an answer (the bound of a status reply is `MAX_USERS`, which the table keeps).
        let reply = encode_from_notifier(&answer)
            .or_else(|_| encode_from_notifier(&FromNotifier::Refused))
            .map_err(|_| "no buffer for an answer".to_owned())?;
        write_message(&control, &reply).map_err(|e| format!("channel: {}", e.kind()))?;
        wake.1.notify_one();
    }
}

/// Writes one message to the channel: four bytes of length and the body. The framing is
/// `crypthix_bus::webhooks::wire::write_frame`, which the fuzz target `notifier_link` reaches.
///
/// # Errors
///
/// The channel's error, or `InvalidInput` for a body over [`MAX_MESSAGE`](crypthix_bus::webhooks::wire::MAX_MESSAGE).
pub fn write_message(stream: &UnixStream, body: &SecretBuf) -> io::Result<()> {
    let mut out = stream;
    write_frame(&mut out, body.as_slice())
}

/// Reads one message into protected memory, since keys cross in it.
///
/// # Errors
///
/// The channel's error, `InvalidData` for a length over [`MAX_MESSAGE`](crypthix_bus::webhooks::wire::MAX_MESSAGE) (nothing is allocated
/// for it) or `OutOfMemory` when no protected buffer is free.
pub fn read_message(stream: &UnixStream) -> io::Result<SecretBuf> {
    let mut input = stream;
    read_frame(&mut input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_bus::webhooks::wire::MAX_MESSAGE;

    #[test]
    fn a_message_crosses_the_channel_whole_and_in_protected_memory() {
        let (a, b) = UnixStream::pair().expect("pair");
        let body = SecretBuf::try_copy_from(&[9; 1_000]).expect("buffer");
        write_message(&a, &body).expect("writes");
        let got = read_message(&b).expect("reads");
        assert_eq!(got.as_slice(), body.as_slice());
    }

    #[test]
    fn a_length_over_the_limit_is_refused_before_anything_is_allocated_or_read() {
        use std::io::Write;
        let (a, b) = UnixStream::pair().expect("pair");
        let too_long = u32::try_from(MAX_MESSAGE + 1).expect("fits");
        (&a).write_all(&too_long.to_be_bytes()).expect("writes");
        let error = read_message(&b).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        // And exactly the limit is taken.
        let (c, d) = UnixStream::pair().expect("pair");
        let body = SecretBuf::try_zeroed(MAX_MESSAGE).expect("buffer");
        let writer = std::thread::spawn(move || write_message(&c, &body));
        assert_eq!(
            read_message(&d).expect("reads").as_slice().len(),
            MAX_MESSAGE
        );
        writer.join().expect("joins").expect("writes");
        let over = SecretBuf::try_zeroed(MAX_MESSAGE + 1).expect("buffer");
        assert!(write_message(&a, &over).is_err(), "a writer refuses too");
    }

    #[test]
    fn a_channel_that_ends_mid_message_is_an_error_and_not_a_short_message() {
        use std::io::Write;
        let (a, b) = UnixStream::pair().expect("pair");
        (&a).write_all(&[0, 0, 0, 10, 1, 2, 3]).expect("writes");
        drop(a);
        assert!(read_message(&b).is_err());
    }
}

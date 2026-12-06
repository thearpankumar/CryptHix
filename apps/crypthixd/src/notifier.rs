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
    FromNotifier, Handout, MAX_MESSAGE, ToNotifier, UserStatus, decode_to_notifier,
    encode_from_notifier,
};
use crypthix_bus::{Clock, EmbeddedQueue, QueueIdentity, QueueLimits, RealQueueFs, SystemClock};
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
    let (ticker, signal) = (Arc::clone(&notifier), Arc::clone(&wake));
    std::thread::Builder::new()
        .name("notify-tick".to_owned())
        .spawn(move || {
            let (lock, condvar) = &*signal;
            loop {
                let guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                drop(condvar.wait_timeout(guard, TICK_EVERY));
                let _ = ticker.tick(SystemClock.now());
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
        let reply = encode_from_notifier(&answer)
            .map_err(|_| "an answer over its limit; this is a bug".to_owned())?;
        write_message(&control, &reply).map_err(|e| format!("channel: {}", e.kind()))?;
        wake.1.notify_one();
    }
}

/// Writes one message to the channel: four bytes of length and the body.
///
/// # Errors
///
/// The channel's error, or `InvalidInput` for a body over [`MAX_MESSAGE`].
pub fn write_message(stream: &UnixStream, body: &SecretBuf) -> io::Result<()> {
    use std::io::Write;
    let bytes = body.as_slice();
    let length = u32::try_from(bytes.len())
        .ok()
        .filter(|_| bytes.len() <= MAX_MESSAGE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "message over the limit"))?;
    let mut out = stream;
    out.write_all(&length.to_be_bytes())?;
    out.write_all(bytes)
}

/// Reads one message into protected memory, since keys cross in it.
///
/// # Errors
///
/// The channel's error, `InvalidData` for a length over [`MAX_MESSAGE`] (nothing is allocated
/// for it) or `OutOfMemory` when no protected buffer is free.
pub fn read_message(stream: &UnixStream) -> io::Result<SecretBuf> {
    use std::io::Read;
    let mut input = stream;
    let mut head = [0_u8; 4];
    input.read_exact(&mut head)?;
    let length = usize::try_from(u32::from_be_bytes(head))
        .ok()
        .filter(|length| *length <= MAX_MESSAGE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "message over the limit"))?;
    let mut buffer = SecretBuf::try_zeroed(length)
        .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "no protected buffer"))?;
    input.read_exact(buffer.as_mut_slice())?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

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

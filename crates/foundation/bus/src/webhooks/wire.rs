//! The messages between the key holder and the notifier, the one process with the network
//! (M-164).
//!
//! The key holder hands the notifier, for each destination of an unlocked vault, the HMAC key
//! that signs its bodies and the key that authenticates its queue, and nothing else of the
//! vault; it hands it the redacted notices to send. The notifier answers each message with one
//! reply. Both ends read and write a message in protected memory, since keys cross in it, and a
//! parser here takes only what [`encode_to_notifier`] or [`encode_from_notifier`] writes, at most
//! [`MAX_MESSAGE`] bytes.

use std::fmt;
use std::io::{self, Read, Write};

use crypthix_crypto::handout::{HANDOUT_LEN, WebhookKeys};
use crypthix_crypto::secure_mem::{MemError, SecretBuf};

use super::body::Format;
use super::config::{DestinationSpec, MAX_DESTINATIONS};
use super::notice::{MAX_PROGRAMS, Notice};
use super::outbox::{DropCounts, OutboxStats, decode_notice, encode_notice};
use super::target::MAX_URL_LEN;

/// The most bytes of one message, which is also the size of the buffer it is made in.
pub const MAX_MESSAGE: usize = 24 * 1024;
/// The most bytes of an encoded notice in a message: eight program hashes and a few numbers.
pub const MAX_NOTICE: usize = 1024;
/// The most users a status reply names, and so the most users the notifier holds senders for:
/// a user with all [`MAX_DESTINATIONS`] destinations takes 517 bytes of an answer, and 47 of them
/// are the most that fit [`MAX_MESSAGE`].
pub const MAX_USERS: usize = 47;

/// One destination as the notifier receives it: where it is and the two keys it needs.
pub struct Handout {
    /// Where it is, its format and its ID.
    pub spec: DestinationSpec,
    /// `K_webhook`, which signs each body, and the key that authenticates the destination's
    /// outbox: the destination's own keys and no other (M-164).
    pub keys: WebhookKeys,
}

impl fmt::Debug for Handout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handout")
            .field("id", &self.spec.id)
            .finish_non_exhaustive()
    }
}

/// What the key holder tells the notifier.
#[non_exhaustive]
#[derive(Debug)]
pub enum ToNotifier {
    /// The destinations of `uid`'s unlocked vault, and the vault's ID; an empty list makes the
    /// notifier forget the user's keys (a lock).
    Destinations {
        /// The user.
        uid: u32,
        /// The vault, for its queues' identity.
        vault: [u8; 16],
        /// At most [`MAX_DESTINATIONS`].
        list: Vec<Handout>,
    },
    /// A redacted notice for `uid`'s destinations, or for `only` of them.
    Notice {
        /// The user: a notice goes to this user's destinations and no one else's.
        uid: u32,
        /// One destination, for a test.
        only: Option<[u8; 16]>,
        /// The notice.
        notice: Notice,
    },
    /// Asks for every user's counters.
    Status,
}

/// What the notifier answers.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FromNotifier {
    /// Done; `took` is how many destinations were set up or took the notice.
    Done {
        /// The count.
        took: u8,
    },
    /// The counters of every user's destinations.
    Status(Vec<UserStatus>),
    /// The message was refused and nothing was done.
    Refused,
}

/// The counters of one user's destinations.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserStatus {
    /// The user.
    pub uid: u32,
    /// At most [`MAX_DESTINATIONS`].
    pub destinations: Vec<([u8; 16], OutboxStats)>,
}

/// Why a message was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadMessage;

struct Writer {
    buffer: SecretBuf,
    at: usize,
}

impl Writer {
    fn new() -> Result<Self, MemError> {
        Ok(Self {
            buffer: SecretBuf::try_zeroed(MAX_MESSAGE)?,
            at: 0,
        })
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), BadMessage> {
        let end = self.at.checked_add(bytes.len()).ok_or(BadMessage)?;
        self.buffer
            .as_mut_slice()
            .get_mut(self.at..end)
            .ok_or(BadMessage)?
            .copy_from_slice(bytes);
        self.at = end;
        Ok(())
    }

    fn finish(self) -> Result<SecretBuf, WriteError> {
        SecretBuf::try_copy_from(&self.buffer.as_slice()[..self.at]).map_err(WriteError::Memory)
    }
}

/// Why a message could not be made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WriteError {
    /// A field over its bound.
    Bound,
    /// No protected memory.
    Memory(MemError),
}

impl From<BadMessage> for WriteError {
    fn from(_: BadMessage) -> Self {
        WriteError::Bound
    }
}

impl From<MemError> for WriteError {
    fn from(error: MemError) -> Self {
        WriteError::Memory(error)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], BadMessage> {
        if self.0.len() < n {
            return Err(BadMessage);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, BadMessage> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, BadMessage> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| BadMessage)?,
        ))
    }

    fn u32(&mut self) -> Result<u32, BadMessage> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| BadMessage)?,
        ))
    }

    fn u64(&mut self) -> Result<u64, BadMessage> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| BadMessage)?,
        ))
    }

    fn id(&mut self) -> Result<[u8; 16], BadMessage> {
        self.take(16)?.try_into().map_err(|_| BadMessage)
    }

    fn end(&self) -> Result<(), BadMessage> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(BadMessage)
        }
    }
}

const TAG_DESTINATIONS: u8 = 1;
const TAG_NOTICE: u8 = 2;
const TAG_STATUS: u8 = 3;
const TAG_DONE: u8 = 1;
const TAG_STATUS_REPLY: u8 = 2;
const TAG_REFUSED: u8 = 3;

/// The bytes of a message to the notifier, in protected memory.
///
/// # Errors
///
/// [`WriteError::Bound`] for a field over its bound, [`WriteError::Memory`] for no buffer.
pub fn encode_to_notifier(message: &ToNotifier) -> Result<SecretBuf, WriteError> {
    let mut out = Writer::new()?;
    match message {
        ToNotifier::Destinations { uid, vault, list } => {
            if list.len() > MAX_DESTINATIONS {
                return Err(WriteError::Bound);
            }
            out.put(&[TAG_DESTINATIONS])?;
            out.put(&uid.to_be_bytes())?;
            out.put(vault)?;
            out.put(&[u8::try_from(list.len()).map_err(|_| WriteError::Bound)?])?;
            for handout in list {
                if handout.spec.url.len() > MAX_URL_LEN {
                    return Err(WriteError::Bound);
                }
                out.put(&handout.spec.id)?;
                out.put(&[handout.spec.format.code()])?;
                let url_len =
                    u16::try_from(handout.spec.url.len()).map_err(|_| WriteError::Bound)?;
                out.put(&url_len.to_be_bytes())?;
                out.put(handout.spec.url.as_bytes())?;
                let bytes = handout.keys.export()?;
                out.put(bytes.as_slice())?;
            }
        }
        ToNotifier::Notice { uid, only, notice } => {
            let bytes = encode_notice(notice).map_err(|_| WriteError::Bound)?;
            if bytes.len() > MAX_NOTICE {
                return Err(WriteError::Bound);
            }
            out.put(&[TAG_NOTICE])?;
            out.put(&uid.to_be_bytes())?;
            match only {
                Some(id) => {
                    out.put(&[1])?;
                    out.put(id)?;
                }
                None => out.put(&[0])?,
            }
            let length = u16::try_from(bytes.len()).map_err(|_| WriteError::Bound)?;
            out.put(&length.to_be_bytes())?;
            out.put(&bytes)?;
        }
        ToNotifier::Status => out.put(&[TAG_STATUS])?,
    }
    out.finish()
}

/// Reads a message to the notifier.
///
/// # Errors
///
/// [`BadMessage`] for anything that [`encode_to_notifier`] does not write: a tag, a format or a
/// length out of range, a zero key or ID, a truncated message or bytes left over.
pub fn decode_to_notifier(bytes: &[u8]) -> Result<ToNotifier, BadMessage> {
    if bytes.len() > MAX_MESSAGE {
        return Err(BadMessage);
    }
    let mut r = Reader(bytes);
    let message = match r.u8()? {
        TAG_DESTINATIONS => {
            let uid = r.u32()?;
            let vault = r.id()?;
            if vault == [0; 16] {
                return Err(BadMessage);
            }
            let count = usize::from(r.u8()?);
            if count > MAX_DESTINATIONS {
                return Err(BadMessage);
            }
            let mut list: Vec<Handout> = Vec::new();
            for _ in 0..count {
                let id = r.id()?;
                if id == [0; 16] || list.iter().any(|h| h.spec.id == id) {
                    return Err(BadMessage);
                }
                let format = Format::from_code(r.u8()?).ok_or(BadMessage)?;
                let url_len = usize::from(r.u16()?);
                if url_len > MAX_URL_LEN {
                    return Err(BadMessage);
                }
                let url = std::str::from_utf8(r.take(url_len)?)
                    .map_err(|_| BadMessage)?
                    .to_owned();
                let keys = WebhookKeys::import(r.take(HANDOUT_LEN)?).map_err(|_| BadMessage)?;
                list.push(Handout {
                    spec: DestinationSpec { id, format, url },
                    keys,
                });
            }
            ToNotifier::Destinations { uid, vault, list }
        }
        TAG_NOTICE => {
            let uid = r.u32()?;
            let only = match r.u8()? {
                0 => None,
                1 => Some(r.id()?),
                _ => return Err(BadMessage),
            };
            let length = usize::from(r.u16()?);
            if length > MAX_NOTICE {
                return Err(BadMessage);
            }
            let notice = decode_notice(r.take(length)?).map_err(|_| BadMessage)?;
            if notice.programs.len() > MAX_PROGRAMS {
                return Err(BadMessage);
            }
            ToNotifier::Notice { uid, only, notice }
        }
        TAG_STATUS => ToNotifier::Status,
        _ => return Err(BadMessage),
    };
    r.end()?;
    Ok(message)
}

/// The bytes of an answer.
///
/// # Errors
///
/// [`WriteError`].
pub fn encode_from_notifier(message: &FromNotifier) -> Result<SecretBuf, WriteError> {
    let mut out = Writer::new()?;
    match message {
        FromNotifier::Done { took } => out.put(&[TAG_DONE, *took])?,
        FromNotifier::Refused => out.put(&[TAG_REFUSED])?,
        FromNotifier::Status(users) => {
            if users.len() > MAX_USERS {
                return Err(WriteError::Bound);
            }
            out.put(&[
                TAG_STATUS_REPLY,
                u8::try_from(users.len()).map_err(|_| WriteError::Bound)?,
            ])?;
            for user in users {
                if user.destinations.len() > MAX_DESTINATIONS {
                    return Err(WriteError::Bound);
                }
                out.put(&user.uid.to_be_bytes())?;
                out.put(&[u8::try_from(user.destinations.len()).map_err(|_| WriteError::Bound)?])?;
                for (id, stats) in &user.destinations {
                    out.put(id)?;
                    for number in [
                        stats.queued,
                        stats.delivered,
                        stats.retries,
                        stats.dropped.full,
                        stats.dropped.attempts,
                        stats.dropped.corrupt,
                    ] {
                        out.put(&number.to_be_bytes())?;
                    }
                }
            }
        }
    }
    out.finish()
}

/// Reads an answer.
///
/// # Errors
///
/// [`BadMessage`] for anything that [`encode_from_notifier`] does not write.
pub fn decode_from_notifier(bytes: &[u8]) -> Result<FromNotifier, BadMessage> {
    if bytes.len() > MAX_MESSAGE {
        return Err(BadMessage);
    }
    let mut r = Reader(bytes);
    let message = match r.u8()? {
        TAG_DONE => FromNotifier::Done { took: r.u8()? },
        TAG_REFUSED => FromNotifier::Refused,
        TAG_STATUS_REPLY => {
            let users = usize::from(r.u8()?);
            if users > MAX_USERS {
                return Err(BadMessage);
            }
            let mut list = Vec::new();
            for _ in 0..users {
                let uid = r.u32()?;
                let count = usize::from(r.u8()?);
                if count > MAX_DESTINATIONS {
                    return Err(BadMessage);
                }
                let mut destinations = Vec::new();
                for _ in 0..count {
                    let id = r.id()?;
                    let stats = OutboxStats {
                        queued: r.u64()?,
                        delivered: r.u64()?,
                        retries: r.u64()?,
                        dropped: DropCounts {
                            full: r.u64()?,
                            attempts: r.u64()?,
                            corrupt: r.u64()?,
                        },
                    };
                    destinations.push((id, stats));
                }
                list.push(UserStatus { uid, destinations });
            }
            FromNotifier::Status(list)
        }
        _ => return Err(BadMessage),
    };
    r.end()?;
    Ok(message)
}

/// Writes one message to a channel: four bytes of length and the body.
///
/// # Errors
///
/// The channel's error, or `InvalidInput` for a body over [`MAX_MESSAGE`].
pub fn write_frame(out: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let length = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_MESSAGE)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "message over the limit"))?;
    out.write_all(&length.to_be_bytes())?;
    out.write_all(body)
}

/// Reads one message into protected memory, since keys cross in it.
///
/// # Errors
///
/// The channel's error, `InvalidData` for a length over [`MAX_MESSAGE`] (nothing is allocated
/// for it) or `OutOfMemory` when no protected buffer is free.
pub fn read_frame(input: &mut impl Read) -> io::Result<SecretBuf> {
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
    use super::super::notice::{NoticeKind, RawEvent, redact};
    use super::*;

    #[test]
    fn a_frame_crosses_whole_and_in_protected_memory() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &[9; 1_000]).expect("writes");
        assert_eq!(wire.len(), 1_004);
        assert_eq!(&wire[..4], &1_000_u32.to_be_bytes());
        let got = read_frame(&mut wire.as_slice()).expect("reads");
        assert_eq!(got.as_slice(), &[9; 1_000][..]);
    }

    #[test]
    fn a_length_over_the_limit_is_refused_before_a_buffer_is_made_and_the_limit_itself_is_taken() {
        let mut over = (u32::try_from(MAX_MESSAGE).expect("fits") + 1)
            .to_be_bytes()
            .to_vec();
        // No body follows: a reader that tried to take one would fail with a short read, not
        // with InvalidData.
        let error = read_frame(&mut over.as_slice()).expect_err("refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        over = u32::MAX.to_be_bytes().to_vec();
        assert_eq!(
            read_frame(&mut over.as_slice())
                .expect_err("refused")
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut exact = Vec::new();
        write_frame(&mut exact, &vec![1; MAX_MESSAGE]).expect("the limit is written");
        assert_eq!(
            read_frame(&mut exact.as_slice())
                .expect("the limit is read")
                .as_slice()
                .len(),
            MAX_MESSAGE
        );
        let mut sink = Vec::new();
        let refused = write_frame(&mut sink, &vec![1; MAX_MESSAGE + 1]).expect_err("refused");
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput);
        assert!(sink.is_empty(), "nothing of a refused body is written");
    }

    #[test]
    fn a_frame_that_ends_early_or_has_no_length_is_an_error_and_never_a_short_message() {
        assert!(read_frame(&mut [0_u8, 0, 0].as_slice()).is_err());
        assert!(read_frame(&mut [0_u8, 0, 0, 10, 1, 2, 3].as_slice()).is_err());
        let empty = read_frame(&mut [0_u8, 0, 0, 0].as_slice()).expect("an empty body");
        assert_eq!(empty.as_slice(), &[] as &[u8]);
        // Bytes after one frame are the next frame's.
        let mut two = Vec::new();
        write_frame(&mut two, &[1, 2]).expect("writes");
        write_frame(&mut two, &[3]).expect("writes");
        let mut input = two.as_slice();
        assert_eq!(read_frame(&mut input).expect("first").as_slice(), &[1, 2]);
        assert_eq!(read_frame(&mut input).expect("second").as_slice(), &[3]);
    }

    fn keys(byte: u8) -> WebhookKeys {
        let mut bytes = [byte; HANDOUT_LEN];
        bytes[HANDOUT_LEN / 2..].fill(byte.wrapping_add(100));
        WebhookKeys::import(&bytes).expect("keys")
    }

    fn handout(n: u8, url: &str) -> Handout {
        Handout {
            spec: DestinationSpec {
                id: [n; 16],
                format: Format::Slack,
                url: url.to_owned(),
            },
            keys: keys(n),
        }
    }

    fn destinations(list: Vec<Handout>) -> ToNotifier {
        ToNotifier::Destinations {
            uid: 1000,
            vault: [7; 16],
            list,
        }
    }

    fn notice_message(only: Option<[u8; 16]>) -> ToNotifier {
        let mut raw = RawEvent::new(NoticeKind::FreezeTree, 1_700_000_000);
        raw.count = 3;
        raw.programs = vec![[5; 32], [6; 32]];
        raw.incident = Some(9);
        ToNotifier::Notice {
            uid: 1000,
            only,
            notice: redact(&raw),
        }
    }

    #[test]
    fn every_message_to_the_notifier_reads_back_as_the_same_bytes() {
        for message in [
            destinations(vec![
                handout(1, "https://a.example.org/x"),
                handout(2, "https://b.example.org/"),
            ]),
            destinations(Vec::new()),
            notice_message(None),
            notice_message(Some([3; 16])),
            ToNotifier::Status,
        ] {
            let bytes = encode_to_notifier(&message).expect("encodes");
            let back = decode_to_notifier(bytes.as_slice()).expect("decodes");
            let again = encode_to_notifier(&back).expect("encodes");
            assert_eq!(bytes.as_slice(), again.as_slice());
        }
    }

    #[test]
    fn the_keys_arrive_as_sent_and_sign_the_same() {
        let bytes = encode_to_notifier(&destinations(vec![handout(4, "https://a.example.org/")]))
            .expect("encodes");
        let ToNotifier::Destinations { uid, vault, list } =
            decode_to_notifier(bytes.as_slice()).expect("decodes")
        else {
            panic!("not destinations");
        };
        assert_eq!((uid, vault), (1000, [7; 16]));
        let expected = keys(4);
        assert!(list[0].keys.signing().ct_eq(expected.signing()));
        assert!(list[0].keys.outbox().ct_eq(expected.outbox()));
        assert!(!list[0].keys.signing().ct_eq(list[0].keys.outbox()));
    }

    #[test]
    fn a_status_answer_reads_back_with_every_counter() {
        let stats = OutboxStats {
            queued: 1,
            delivered: 2,
            retries: 3,
            dropped: DropCounts {
                full: 4,
                attempts: 5,
                corrupt: 6,
            },
        };
        for message in [
            FromNotifier::Done { took: 3 },
            FromNotifier::Refused,
            FromNotifier::Status(vec![UserStatus {
                uid: 1000,
                destinations: vec![([1; 16], stats), ([2; 16], stats)],
            }]),
            FromNotifier::Status(Vec::new()),
        ] {
            let bytes = encode_from_notifier(&message).expect("encodes");
            assert_eq!(decode_from_notifier(bytes.as_slice()), Ok(message));
        }
    }

    #[test]
    fn no_prefix_and_no_extension_of_a_message_reads() {
        for message in [
            destinations(vec![handout(1, "https://a.example.org/x")]),
            notice_message(Some([3; 16])),
        ] {
            let bytes = encode_to_notifier(&message).expect("encodes");
            let whole = bytes.as_slice();
            for cut in 0..whole.len() {
                assert!(decode_to_notifier(&whole[..cut]).is_err(), "cut at {cut}");
            }
            let mut longer = whole.to_vec();
            longer.push(0);
            assert!(decode_to_notifier(&longer).is_err());
        }
        assert!(decode_to_notifier(&[]).is_err());
        assert!(decode_to_notifier(&[0]).is_err());
        assert!(decode_to_notifier(&[9, 0, 0]).is_err());
    }

    #[test]
    fn the_bounds_hold_at_exactly_their_values() {
        let url = |extra: usize| {
            format!(
                "https://example.org/{}",
                "a".repeat(MAX_URL_LEN - 20 + extra)
            )
        };
        let exact = destinations(vec![handout(1, &url(0))]);
        let bytes = encode_to_notifier(&exact).expect("a URL at its bound");
        assert!(decode_to_notifier(bytes.as_slice()).is_ok());
        assert_eq!(
            encode_to_notifier(&destinations(vec![handout(1, &url(1))])).err(),
            Some(WriteError::Bound)
        );
        let eight: Vec<Handout> = (1..=8).map(|n| handout(n, &url(0))).collect();
        assert!(encode_to_notifier(&destinations(eight)).is_ok());
        let nine: Vec<Handout> = (1..=9).map(|n| handout(n, "https://a.org/")).collect();
        assert_eq!(
            encode_to_notifier(&destinations(nine)).err(),
            Some(WriteError::Bound)
        );
        // Nine destinations written by hand are refused on the way in, too.
        let mut forged = encode_to_notifier(&destinations(Vec::new()))
            .expect("encodes")
            .as_slice()
            .to_vec();
        *forged.last_mut().expect("count") = 9;
        assert!(decode_to_notifier(&forged).is_err());
    }

    #[test]
    fn a_zero_id_a_zero_key_a_repeated_id_and_a_bad_format_are_refused() {
        let good =
            encode_to_notifier(&destinations(vec![handout(1, "https://a.org/")])).expect("encodes");
        let bytes = good.as_slice().to_vec();
        // tag, uid, vault, count, then the destination: id, format, length, url, two keys.
        let id_at = 1 + 4 + 16 + 1;
        let mut zero_id = bytes.clone();
        zero_id[id_at..id_at + 16].fill(0);
        assert!(decode_to_notifier(&zero_id).is_err());
        let mut bad_format = bytes.clone();
        bad_format[id_at + 16] = 9;
        assert!(decode_to_notifier(&bad_format).is_err());
        let mut zero_key = bytes.clone();
        let key_at = bytes.len() - 64;
        zero_key[key_at..key_at + 32].fill(0);
        assert!(decode_to_notifier(&zero_key).is_err());
        let mut zero_vault = bytes;
        zero_vault[5..21].fill(0);
        assert!(decode_to_notifier(&zero_vault).is_err());
        let twice = encode_to_notifier(&destinations(vec![
            handout(1, "https://a.org/"),
            handout(1, "https://b.org/"),
        ]))
        .expect("the writer does not look");
        assert!(decode_to_notifier(twice.as_slice()).is_err());
    }

    #[test]
    fn a_status_answer_of_the_most_users_with_the_most_destinations_fits_the_message_limit() {
        let stats = OutboxStats {
            queued: u64::MAX,
            delivered: u64::MAX,
            retries: u64::MAX,
            dropped: DropCounts {
                full: u64::MAX,
                attempts: u64::MAX,
                corrupt: u64::MAX,
            },
        };
        let user = |uid: u32| UserStatus {
            uid,
            destinations: (1..=8).map(|n| ([n; 16], stats)).collect(),
        };
        let users = |count: u32| FromNotifier::Status((0..count).map(user).collect());
        let exact = users(u32::try_from(MAX_USERS).expect("fits"));
        let bytes = encode_from_notifier(&exact).expect("the most users fit one message");
        assert!(bytes.as_slice().len() <= MAX_MESSAGE);
        assert_eq!(decode_from_notifier(bytes.as_slice()), Ok(exact));
        let over = users(u32::try_from(MAX_USERS + 1).expect("fits"));
        assert_eq!(encode_from_notifier(&over).err(), Some(WriteError::Bound));
        // One more user would not fit the message either, so the bound is not slack.
        assert!(bytes.as_slice().len() + 517 > MAX_MESSAGE);
        let mut forged = bytes.as_slice().to_vec();
        forged[1] += 1;
        assert!(decode_from_notifier(&forged).is_err());
    }

    #[test]
    fn a_notice_over_the_program_bound_never_gets_in() {
        let mut raw = RawEvent::new(NoticeKind::Test, 1);
        raw.programs = (0..9).map(|n| [n; 32]).collect();
        // `redact` cuts at the bound, so a notice built by hand is the only way past it.
        let mut notice = redact(&raw);
        assert_eq!(notice.programs.len(), MAX_PROGRAMS);
        notice.programs.push([1; 32]);
        let message = ToNotifier::Notice {
            uid: 1,
            only: None,
            notice,
        };
        assert_eq!(encode_to_notifier(&message).err(), Some(WriteError::Bound));
    }
}

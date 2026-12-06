//! The suspend and screen-lock signals of systemd-logind, read from the system bus with a delay
//! lock (M-11, T-30).
//!
//! The daemon wipes its keys before the machine sleeps. logind announces a sleep with the
//! `PrepareForSleep(true)` signal and waits only for processes that hold a **delay** inhibitor
//! lock, so a watcher without one is racy (systemd's inhibitor-locks document). [`watch`] takes
//! the lock, calls the wipe on `true`, releases the lock after it, and takes it again on `false`.
//!
//! A screen lock is the `Lock` signal of a session object (what `loginctl lock-session` sends)
//! or a change of its `LockedHint` property to true (what a screen locker sets). The signal names
//! a session, not a user, so [`watch`] asks logind's `ListSessions` for the session's user and
//! calls `locked` with that user's ID only: one user's lock never wipes another user's vault.
//!
//! This is a small client of the D-Bus wire protocol: the SASL `EXTERNAL` handshake, `Hello`,
//! `AddMatch` (for the signal, from the sender `org.freedesktop.login1`), `GetNameOwner` and
//! `NameOwnerChanged` (the unique name that owns logind's name now) and `Inhibit`. A match rule
//! filters only broadcasts: a signal that another program addresses to this connection is
//! delivered whatever the rules say. So an event counts only when the `SENDER` the bus put on
//! the message (a program cannot choose it) is the unique name that owns `org.freedesktop.login1`
//! at that moment, and another program on the bus cannot make the daemon wipe (T-207, M-158). It reads messages with
//! every length checked before anything is allocated ([`MAX_MESSAGE`]) and ignores what it does
//! not understand, so a fuzz target runs [`parse`] on arbitrary bytes. No new privilege: it makes
//! one Unix connection, which the process that calls it may already make.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{self, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

/// The most bytes of one message this client reads. The bus allows 128 MiB; the messages that
/// matter here are a few hundred bytes, and a larger one is refused rather than allocated.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// The most bytes of header fields.
const MAX_FIELDS: usize = 4096;
/// The most descriptors one read may bring.
const MAX_FDS: usize = 4;
/// The longest line of the authentication handshake.
const MAX_LINE: usize = 256;

/// The well-known name of logind.
pub const LOGIN1: &str = "org.freedesktop.login1";
const LOGIN1_PATH: &str = "/org/freedesktop/login1";
const LOGIN1_MANAGER: &str = "org.freedesktop.login1.Manager";
const LOGIN1_SESSION: &str = "org.freedesktop.login1.Session";
const SESSION_PREFIX: &str = "/org/freedesktop/login1/session/";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
/// The most sessions whose user this client remembers (a session's user never changes).
const MAX_SESSIONS: usize = 1024;
/// The longest object path of a session this client accepts.
const MAX_SESSION_PATH: usize = 128;
const BUS: &str = "org.freedesktop.DBus";
const BUS_PATH: &str = "/org/freedesktop/DBus";
/// The system bus.
pub const SYSTEM_BUS: &str = "/run/dbus/system_bus_socket";

/// Why a message was not read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ParseError {
    /// Fewer bytes than the header says.
    Truncated,
    /// A length over a limit of this reader.
    Limit,
    /// Not a message of protocol version 1 with fields of the kinds the spec gives them.
    Malformed,
}

/// The kinds of message.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Kind {
    /// A call.
    MethodCall,
    /// A reply.
    MethodReturn,
    /// An error reply.
    Error,
    /// A signal.
    Signal,
}

/// A message of the bus, with the header fields this client uses.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Message {
    /// The kind.
    pub kind: Kind,
    /// The serial, never zero.
    pub serial: u32,
    /// `PATH`.
    pub path: Option<String>,
    /// `INTERFACE`.
    pub interface: Option<String>,
    /// `MEMBER`.
    pub member: Option<String>,
    /// `SENDER`.
    pub sender: Option<String>,
    /// `REPLY_SERIAL`.
    pub reply_serial: Option<u32>,
    /// `SIGNATURE` of the body.
    pub signature: String,
    /// `UNIX_FDS`: the descriptors that travel with the message.
    pub unix_fds: u32,
    /// The body, as bytes.
    pub body: Vec<u8>,
    /// Whether the message was little-endian.
    pub little: bool,
}

/// What the bus told that matters here.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Event {
    /// `PrepareForSleep`: `true` before the machine sleeps, `false` after it resumes (or when the
    /// sleep failed).
    Sleep(bool),
    /// The screen of a session was locked: the object path of the session, from its `Lock`
    /// signal or a `LockedHint` that became true.
    Locked(String),
    /// Some session was locked and which one is not known any more (too many were pending): the
    /// reader must treat it as a lock of every user.
    LockedAny,
    /// Anything else.
    Other,
}

fn align(pos: usize, to: usize) -> usize {
    pos.div_ceil(to) * to
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    little: bool,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], ParseError> {
        let end = self.pos.checked_add(len).ok_or(ParseError::Limit)?;
        let bytes = self.data.get(self.pos..end).ok_or(ParseError::Truncated)?;
        self.pos = end;
        Ok(bytes)
    }

    fn align(&mut self, to: usize) -> Result<(), ParseError> {
        let next = align(self.pos, to);
        let pad = self.take(next - self.pos)?;
        // Padding is zero (the spec: "nul bytes"); a non-zero byte is not a message.
        if pad.iter().any(|b| *b != 0) {
            return Err(ParseError::Malformed);
        }
        Ok(())
    }

    fn u32(&mut self) -> Result<u32, ParseError> {
        self.align(4)?;
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| ParseError::Truncated)?;
        Ok(if self.little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    }

    fn byte(&mut self) -> Result<u8, ParseError> {
        Ok(self.take(1)?[0])
    }

    /// A string or object path: `u32` length, the bytes, a NUL.
    fn string(&mut self) -> Result<String, ParseError> {
        let len = self.u32()? as usize;
        if len > MAX_FIELDS {
            return Err(ParseError::Limit);
        }
        let bytes = self.take(len)?.to_vec();
        if self.byte()? != 0 {
            return Err(ParseError::Malformed);
        }
        String::from_utf8(bytes).map_err(|_| ParseError::Malformed)
    }

    /// A signature: one length byte, the bytes, a NUL.
    fn signature(&mut self) -> Result<String, ParseError> {
        let len = usize::from(self.byte()?);
        let bytes = self.take(len)?.to_vec();
        if self.byte()? != 0 {
            return Err(ParseError::Malformed);
        }
        String::from_utf8(bytes).map_err(|_| ParseError::Malformed)
    }
}

/// How long the whole message is, from its first 16 bytes, so a reader knows how much to read.
///
/// # Errors
///
/// [`ParseError::Malformed`] for a bad endian byte or version, [`ParseError::Limit`] past
/// [`MAX_MESSAGE`] or `MAX_FIELDS`.
pub fn message_len(head: &[u8; 16]) -> Result<usize, ParseError> {
    let little = match head[0] {
        b'l' => true,
        b'B' => false,
        _ => return Err(ParseError::Malformed),
    };
    if head[3] != 1 {
        return Err(ParseError::Malformed);
    }
    let read = |at: usize| {
        let bytes: [u8; 4] = [head[at], head[at + 1], head[at + 2], head[at + 3]];
        if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        }
    };
    let (body, fields) = (read(4) as usize, read(12) as usize);
    if fields > MAX_FIELDS {
        return Err(ParseError::Limit);
    }
    let total = align(16 + fields, 8)
        .checked_add(body)
        .ok_or(ParseError::Limit)?;
    if total > MAX_MESSAGE {
        return Err(ParseError::Limit);
    }
    Ok(total)
}

/// Reads one whole message.
///
/// The limits come first: no length is trusted past [`MAX_MESSAGE`] and `MAX_FIELDS`. Header
/// fields of a kind this client does not use are skipped when their type is one of the simple
/// ones the spec gives them; a known field with the wrong type, a serial of zero, a second copy
/// of a field and non-zero padding are `Malformed`.
///
/// # Errors
///
/// [`ParseError`].
pub fn parse(bytes: &[u8]) -> Result<Message, ParseError> {
    let head: &[u8; 16] = bytes
        .get(..16)
        .and_then(|h| h.try_into().ok())
        .ok_or(ParseError::Truncated)?;
    let total = message_len(head)?;
    if bytes.len() < total {
        return Err(ParseError::Truncated);
    }
    if bytes.len() > total {
        return Err(ParseError::Malformed);
    }
    let little = head[0] == b'l';
    let kind = match head[1] {
        1 => Kind::MethodCall,
        2 => Kind::MethodReturn,
        3 => Kind::Error,
        4 => Kind::Signal,
        _ => return Err(ParseError::Malformed),
    };
    let mut cursor = Cursor {
        data: &bytes[..total],
        pos: 4,
        little,
    };
    let body_len = cursor.u32()? as usize;
    let serial = cursor.u32()?;
    if serial == 0 {
        return Err(ParseError::Malformed);
    }
    let fields_len = cursor.u32()? as usize;
    let fields_end = 16 + fields_len;
    let mut message = Message {
        kind,
        serial,
        path: None,
        interface: None,
        member: None,
        sender: None,
        reply_serial: None,
        signature: String::new(),
        unix_fds: 0,
        body: Vec::new(),
        little,
    };
    let mut seen = [false; 10];
    while cursor.pos < fields_end {
        cursor.align(8)?;
        if cursor.pos >= fields_end {
            return Err(ParseError::Malformed);
        }
        let code = cursor.byte()?;
        let kind_of_value = cursor.signature()?;
        if let Some(slot) = seen.get_mut(usize::from(code)) {
            if *slot {
                return Err(ParseError::Malformed);
            }
            *slot = true;
        }
        match (code, kind_of_value.as_str()) {
            (1, "o") => message.path = Some(cursor.string()?),
            (2, "s") => message.interface = Some(cursor.string()?),
            (3, "s") => message.member = Some(cursor.string()?),
            (7, "s") => message.sender = Some(cursor.string()?),
            (5, "u") => message.reply_serial = Some(cursor.u32()?),
            (8, "g") => message.signature = cursor.signature()?,
            (9, "u") => message.unix_fds = cursor.u32()?,
            (1..=3 | 5 | 7..=9, _) => return Err(ParseError::Malformed),
            (_, "s" | "o") => {
                cursor.string()?;
            }
            (_, "g") => {
                cursor.signature()?;
            }
            (_, "u") => {
                cursor.u32()?;
            }
            _ => return Err(ParseError::Malformed),
        }
    }
    if cursor.pos != fields_end {
        return Err(ParseError::Malformed);
    }
    cursor.pos = align(fields_end, 8);
    if cursor.pos + body_len != total {
        return Err(ParseError::Malformed);
    }
    // The padding after the fields is zero too.
    if bytes[fields_end..cursor.pos].iter().any(|b| *b != 0) {
        return Err(ParseError::Malformed);
    }
    message.body = bytes[cursor.pos..].to_vec();
    Ok(message)
}

/// Whether `path` is the object path of one session of logind: the prefix and then the
/// characters an object path element may have.
fn is_session_path(path: &str) -> bool {
    path.len() <= MAX_SESSION_PATH
        && path.strip_prefix(SESSION_PREFIX).is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// What a message means: the `PrepareForSleep` signal of logind's manager, with one boolean, a
/// session's `Lock` signal or a session's `LockedHint` that became true, or nothing this client
/// acts on. The sender is not looked at here (the connection checks it against logind's owner).
#[must_use]
pub fn classify(message: &Message) -> Event {
    if message.kind != Kind::Signal {
        return Event::Other;
    }
    let (Some(path), Some(interface), Some(member)) = (
        message.path.as_deref(),
        message.interface.as_deref(),
        message.member.as_deref(),
    ) else {
        return Event::Other;
    };
    if path == LOGIN1_PATH && interface == LOGIN1_MANAGER && member == "PrepareForSleep" {
        return sleep_of(message);
    }
    if !is_session_path(path) {
        return Event::Other;
    }
    let locked = match (interface, member) {
        (LOGIN1_SESSION, "Lock") => message.signature.is_empty() && message.body.is_empty(),
        (PROPERTIES, "PropertiesChanged") => locked_hint(message) == Some(true),
        _ => false,
    };
    if locked {
        Event::Locked(path.to_owned())
    } else {
        Event::Other
    }
}

fn sleep_of(message: &Message) -> Event {
    if message.signature != "b" || message.body.len() != 4 {
        return Event::Other;
    }
    let bytes: [u8; 4] = [
        message.body[0],
        message.body[1],
        message.body[2],
        message.body[3],
    ];
    let value = if message.little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    };
    match value {
        0 => Event::Sleep(false),
        1 => Event::Sleep(true),
        _ => Event::Other,
    }
}

/// The `LockedHint` of a `PropertiesChanged` body `(s a{sv} as)` for the session interface, when
/// it is among the changed properties and the whole body reads. A property of a type this reader
/// does not skip makes the body unread: nothing is guessed past it.
fn locked_hint(message: &Message) -> Option<bool> {
    if message.signature != "sa{sv}as" {
        return None;
    }
    let mut cursor = Cursor {
        data: &message.body,
        pos: 0,
        little: message.little,
    };
    if cursor.string().ok()? != LOGIN1_SESSION {
        return None;
    }
    let len = cursor.u32().ok()? as usize;
    cursor.align(8).ok()?;
    let end = cursor.pos.checked_add(len)?;
    if end > message.body.len() {
        return None;
    }
    let mut hint = None;
    while cursor.pos < end {
        cursor.align(8).ok()?;
        let key = cursor.string().ok()?;
        let kind = cursor.signature().ok()?;
        let value = match kind.as_str() {
            "b" => Some(cursor.u32().ok()?),
            "s" | "o" => {
                cursor.string().ok()?;
                None
            }
            "g" => {
                cursor.signature().ok()?;
                None
            }
            "u" | "i" => {
                cursor.u32().ok()?;
                None
            }
            "t" | "x" | "d" => {
                cursor.align(8).ok()?;
                cursor.take(8).ok()?;
                None
            }
            _ => return None,
        };
        if key == "LockedHint" && kind == "b" {
            hint = value.map(|v| v == 1);
        }
    }
    if cursor.pos != end {
        return None;
    }
    // The invalidated names, `as`, and nothing after them.
    let names = cursor.u32().ok()? as usize;
    let names_end = cursor.pos.checked_add(names)?;
    while cursor.pos < names_end {
        cursor.string().ok()?;
    }
    (cursor.pos == names_end && names_end == message.body.len())
        .then_some(hint)
        .flatten()
}

/// The sessions of a `ListSessions` answer, `a(susso)`, as (user ID, object path).
fn session_list(message: &Message) -> Option<Vec<(u32, String)>> {
    if message.signature != "a(susso)" {
        return None;
    }
    let mut cursor = Cursor {
        data: &message.body,
        pos: 0,
        little: message.little,
    };
    let len = cursor.u32().ok()? as usize;
    cursor.align(8).ok()?;
    let end = cursor.pos.checked_add(len)?;
    let mut sessions = Vec::new();
    while cursor.pos < end {
        cursor.align(8).ok()?;
        cursor.string().ok()?;
        let uid = cursor.u32().ok()?;
        cursor.string().ok()?;
        cursor.string().ok()?;
        let path = cursor.string().ok()?;
        // No count limit here: the answer is at most `MAX_MESSAGE` bytes, and a list that is cut
        // or refused would leave a locked session's user unknown (the lock would be missed).
        sessions.push((uid, path));
    }
    (cursor.pos == end && end == message.body.len()).then_some(sessions)
}

struct Writer(Vec<u8>);

impl Writer {
    fn align(&mut self, to: usize) {
        while !self.0.len().is_multiple_of(to) {
            self.0.push(0);
        }
    }

    fn u32(&mut self, value: u32) {
        self.align(4);
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn string(&mut self, text: &str) {
        self.u32(u32::try_from(text.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(text.as_bytes());
        self.0.push(0);
    }

    fn signature(&mut self, text: &str) {
        self.0.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
        self.0.extend_from_slice(text.as_bytes());
        self.0.push(0);
    }

    fn field(&mut self, code: u8, kind: &str, text: &str) {
        self.align(8);
        self.0.push(code);
        self.signature(kind);
        if kind == "g" {
            self.signature(text);
        } else {
            self.string(text);
        }
    }
}

/// A method call, little-endian: its fields and a body of strings.
fn call(
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    strings: &[&str],
) -> Vec<u8> {
    let mut fields = Writer(Vec::new());
    // The array starts at offset 16 of the message, which is 8-aligned like `fields` starts.
    fields.field(1, "o", path);
    fields.field(2, "s", interface);
    fields.field(3, "s", member);
    fields.field(6, "s", destination);
    let mut body = Writer(Vec::new());
    if !strings.is_empty() {
        fields.field(8, "g", &"s".repeat(strings.len()));
        for text in strings {
            body.string(text);
        }
    }
    let mut message = vec![b'l', 1, 0, 1];
    message.extend_from_slice(&u32::try_from(body.0.len()).unwrap_or(0).to_le_bytes());
    message.extend_from_slice(&serial.to_le_bytes());
    message.extend_from_slice(&u32::try_from(fields.0.len()).unwrap_or(0).to_le_bytes());
    message.extend_from_slice(&fields.0);
    while message.len() % 8 != 0 {
        message.push(0);
    }
    message.extend_from_slice(&body.0);
    message
}

/// `org.freedesktop.DBus.Hello`.
#[must_use]
pub fn hello(serial: u32) -> Vec<u8> {
    call(serial, BUS, BUS_PATH, BUS, "Hello", &[])
}

/// `AddMatch` for the sleep signal, from logind only.
#[must_use]
pub fn add_match(serial: u32) -> Vec<u8> {
    let rule = format!(
        "type='signal',sender='{LOGIN1}',interface='{LOGIN1_MANAGER}',member='PrepareForSleep',path='{LOGIN1_PATH}'"
    );
    call(serial, BUS, BUS_PATH, BUS, "AddMatch", &[&rule])
}

/// `AddMatch` for the `Lock` signal of every session, from logind only.
#[must_use]
pub fn add_lock_match(serial: u32) -> Vec<u8> {
    let rule = format!(
        "type='signal',sender='{LOGIN1}',interface='{LOGIN1_SESSION}',member='Lock',path_namespace='/org/freedesktop/login1/session'"
    );
    call(serial, BUS, BUS_PATH, BUS, "AddMatch", &[&rule])
}

/// `AddMatch` for the property changes of every session, from logind only (`LockedHint`).
#[must_use]
pub fn add_hint_match(serial: u32) -> Vec<u8> {
    let rule = format!(
        "type='signal',sender='{LOGIN1}',interface='{PROPERTIES}',member='PropertiesChanged',arg0='{LOGIN1_SESSION}',path_namespace='/org/freedesktop/login1/session'"
    );
    call(serial, BUS, BUS_PATH, BUS, "AddMatch", &[&rule])
}

/// `ListSessions`, which answers with each session's user and object path.
#[must_use]
pub fn list_sessions(serial: u32) -> Vec<u8> {
    call(
        serial,
        LOGIN1,
        LOGIN1_PATH,
        LOGIN1_MANAGER,
        "ListSessions",
        &[],
    )
}

/// `Inhibit("sleep", who, why, "delay")`, which answers with the lock as a descriptor.
#[must_use]
pub fn inhibit(serial: u32, who: &str, why: &str) -> Vec<u8> {
    call(
        serial,
        LOGIN1,
        LOGIN1_PATH,
        LOGIN1_MANAGER,
        "Inhibit",
        &["sleep", who, why, "delay"],
    )
}

/// The authentication lines a client sends: the NUL, `AUTH EXTERNAL` with the user ID in hex
/// ASCII, and later `NEGOTIATE_UNIX_FD` and `BEGIN`.
#[must_use]
pub fn auth_line(uid: u32) -> Vec<u8> {
    let hex: String = uid.to_string().bytes().fold(String::new(), |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    });
    format!("\0AUTH EXTERNAL {hex}\r\n").into_bytes()
}

/// `AddMatch` for the changes of the owner of logind's name.
#[must_use]
pub fn add_owner_match(serial: u32) -> Vec<u8> {
    let rule = format!(
        "type='signal',sender='{BUS}',interface='{BUS}',member='NameOwnerChanged',arg0='{LOGIN1}'"
    );
    call(serial, BUS, BUS_PATH, BUS, "AddMatch", &[&rule])
}

/// `GetNameOwner` of logind's name: the unique name that holds it.
#[must_use]
pub fn get_name_owner(serial: u32) -> Vec<u8> {
    call(serial, BUS, BUS_PATH, BUS, "GetNameOwner", &[LOGIN1])
}

/// Whether the message is the bus daemon's own `NameOwnerChanged` signal (its sender is the
/// bus's name, which no other connection can send as).
fn is_owner_change(message: &Message) -> bool {
    message.kind == Kind::Signal
        && message.sender.as_deref() == Some(BUS)
        && message.path.as_deref() == Some(BUS_PATH)
        && message.interface.as_deref() == Some(BUS)
        && message.member.as_deref() == Some("NameOwnerChanged")
}

/// The body of `message` as `count` strings, and nothing else.
fn body_strings(message: &Message, count: usize) -> Option<Vec<String>> {
    if message.signature != "s".repeat(count) {
        return None;
    }
    let mut cursor = Cursor {
        data: &message.body,
        pos: 0,
        little: message.little,
    };
    let strings: Vec<String> = (0..count)
        .map(|_| cursor.string().ok())
        .collect::<Option<_>>()?;
    (cursor.pos == message.body.len()).then_some(strings)
}

/// A connection to the bus, authenticated and said hello.
pub struct Bus {
    stream: UnixStream,
    serial: u32,
    fds: VecDeque<OwnedFd>,
    pending: Vec<u8>,
    /// The unique name that owns [`LOGIN1`] now; no sleep signal counts without it.
    owner: Option<String>,
    /// Sleep signals that came while a reply was awaited, in order. Never evicted: a lost sleep
    /// is a sleep with the keys in memory (a sleep announced during the `Inhibit` call counts).
    sleeps: VecDeque<bool>,
    /// Sessions whose lock came while a reply was awaited, each once, oldest first.
    locks: Vec<String>,
    /// More sessions than [`MAX_EVENTS`] were pending: which ones is lost, so every user counts.
    lock_overflow: bool,
    /// The user of each session already looked up, so a flood of lock signals of one session
    /// asks logind once.
    sessions: HashMap<String, u32>,
    /// How long a call waits for its reply. A reply that does not come ends the connection.
    reply_timeout: Duration,
}

/// The most distinct locked sessions kept while a reply is awaited; beyond this the next event is
/// [`Event::LockedAny`]. Sleep signals have no such limit (see `Bus::sleeps`).
const MAX_EVENTS: usize = 16;
/// How long a lookup of a session's user waits: well under logind's delay for sleep (5 seconds by
/// default), so a slow answer cannot hold a sleep signal back past it.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a call to the bus or logind waits for its answer.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

fn bad(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text.to_owned())
}

impl Bus {
    /// Connects to the bus at `path` as the user `uid`.
    ///
    /// # Errors
    ///
    /// The system's error, or `InvalidData` for an answer that is not the handshake.
    pub fn connect(path: &Path, uid: u32) -> io::Result<Self> {
        Self::over(UnixStream::connect(path)?, uid)
    }

    /// Authenticates over `stream` (the other end is a bus, or a test's).
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect).
    pub fn over(mut stream: UnixStream, uid: u32) -> io::Result<Self> {
        stream.set_read_timeout(Some(REPLY_TIMEOUT))?;
        stream.write_all(&auth_line(uid))?;
        if !line(&mut stream)?.starts_with("OK ") {
            return Err(bad("the bus refused the authentication"));
        }
        stream.write_all(b"NEGOTIATE_UNIX_FD\r\n")?;
        if line(&mut stream)? != "AGREE_UNIX_FD" {
            return Err(bad("the bus does not pass descriptors"));
        }
        stream.write_all(b"BEGIN\r\n")?;
        let mut bus = Self::new(stream);
        let serial = bus.next_serial();
        bus.stream.write_all(&hello(serial))?;
        bus.wait_for_reply(serial)?;
        Ok(bus)
    }

    fn new(stream: UnixStream) -> Self {
        Self {
            stream,
            serial: 0,
            fds: VecDeque::new(),
            pending: Vec::new(),
            owner: None,
            sleeps: VecDeque::new(),
            locks: Vec::new(),
            lock_overflow: false,
            sessions: HashMap::new(),
            reply_timeout: REPLY_TIMEOUT,
        }
    }

    fn next_serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1).max(1);
        self.serial
    }

    /// Asks for the sleep signal, the lock signals of the sessions and the changes of logind's
    /// owner, then learns who owns logind's name now (the matches come first, so a change between
    /// the two is not missed). Where logind has no owner yet, no signal counts until one appears.
    ///
    /// # Errors
    ///
    /// The system's error, or `InvalidData` for an error reply to a match.
    pub fn watch_events(&mut self) -> io::Result<()> {
        for rule in [add_match, add_lock_match, add_hint_match, add_owner_match] {
            let serial = self.next_serial();
            self.stream.write_all(&rule(serial))?;
            self.wait_for_reply(serial)?;
        }
        let serial = self.next_serial();
        self.stream.write_all(&get_name_owner(serial))?;
        // An error reply is a name nobody owns: the owner stays unset.
        self.owner = match self.wait_for_reply(serial) {
            Ok(reply) => body_strings(&reply, 1).and_then(|mut names| names.pop()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => None,
            Err(error) => return Err(error),
        };
        Ok(())
    }

    /// Takes the delay lock for sleep; dropping the descriptor releases it.
    ///
    /// # Errors
    ///
    /// The system's error, or `InvalidData` for an error reply or one with no descriptor.
    pub fn take_sleep_lock(&mut self) -> io::Result<OwnedFd> {
        let serial = self.next_serial();
        self.stream
            .write_all(&inhibit(serial, "CryptHix", "wipe the keys before sleep"))?;
        let reply = self.wait_for_reply(serial)?;
        if reply.unix_fds != 1 || reply.signature != "h" {
            return Err(bad("the lock came with no descriptor"));
        }
        self.fds
            .pop_front()
            .ok_or_else(|| bad("the descriptor did not arrive"))
    }

    /// The next event, blocking: one that came while a reply was awaited first.
    ///
    /// # Errors
    ///
    /// The system's error (a closed bus is `UnexpectedEof`), or `InvalidData`.
    pub fn next_event(&mut self) -> io::Result<Event> {
        // A sleep always comes before a lock: the lookup of a lock's user takes time.
        if let Some(value) = self.sleeps.pop_front() {
            return Ok(Event::Sleep(value));
        }
        if std::mem::take(&mut self.lock_overflow) {
            self.locks.clear();
            return Ok(Event::LockedAny);
        }
        if !self.locks.is_empty() {
            return Ok(Event::Locked(self.locks.remove(0)));
        }
        self.stream.set_read_timeout(None)?;
        let message = self.read_message()?;
        Ok(self.event_of(&message))
    }

    /// What a message means, given who owns logind's name: a change of owner updates it, and a
    /// sleep signal counts only from that owner (a directed signal from another program has
    /// another sender).
    fn event_of(&mut self, message: &Message) -> Event {
        if is_owner_change(message) {
            if let Some([name, _, new]) = body_strings(message, 3).as_deref()
                && name == LOGIN1
            {
                self.owner = (!new.is_empty()).then(|| new.clone());
            }
            return Event::Other;
        }
        match classify(message) {
            Event::Other => Event::Other,
            event => match (&self.owner, &message.sender) {
                (Some(owner), Some(sender)) if owner == sender => event,
                _ => Event::Other,
            },
        }
    }

    /// The user of a session of logind, from `ListSessions` (asked once for each session, then
    /// remembered): `None` for a session that is not listed.
    ///
    /// # Errors
    ///
    /// The system's error (a late answer is `WouldBlock` or `TimedOut`), or `InvalidData` for an
    /// error reply or an answer that is not a list.
    pub fn session_user(&mut self, session: &str) -> io::Result<Option<u32>> {
        if let Some(uid) = self.sessions.get(session) {
            return Ok(Some(*uid));
        }
        let serial = self.next_serial();
        self.stream.write_all(&list_sessions(serial))?;
        let reply = self.wait_for_reply_within(serial, self.reply_timeout.min(LOOKUP_TIMEOUT))?;
        let list = session_list(&reply).ok_or_else(|| bad("not a list of sessions"))?;
        let uid = list
            .into_iter()
            .find_map(|(uid, path)| (path == session).then_some(uid));
        if let Some(uid) = uid {
            if self.sessions.len() >= MAX_SESSIONS {
                self.sessions.clear();
            }
            self.sessions.insert(session.to_owned(), uid);
        }
        Ok(uid)
    }

    /// Keeps an event that came while a reply was awaited: a sleep is never dropped (the same
    /// value twice in a row is one), a session's lock is kept once, and a flood of sessions past
    /// [`MAX_EVENTS`] is one `LockedAny`.
    fn keep(&mut self, event: Event) {
        match event {
            Event::Sleep(value) => {
                if self.sleeps.back() != Some(&value) {
                    self.sleeps.push_back(value);
                }
            }
            Event::Locked(session) => {
                if !self.locks.contains(&session) {
                    if self.locks.len() >= MAX_EVENTS {
                        self.lock_overflow = true;
                    } else {
                        self.locks.push(session);
                    }
                }
            }
            Event::LockedAny => self.lock_overflow = true,
            Event::Other => {}
        }
    }

    fn wait_for_reply(&mut self, serial: u32) -> io::Result<Message> {
        self.wait_for_reply_within(serial, self.reply_timeout)
    }

    fn wait_for_reply_within(&mut self, serial: u32, timeout: Duration) -> io::Result<Message> {
        self.stream.set_read_timeout(Some(timeout))?;
        loop {
            let message = self.read_message()?;
            if message.reply_serial == Some(serial) {
                return match message.kind {
                    Kind::MethodReturn => Ok(message),
                    _ => Err(bad("the bus answered with an error")),
                };
            }
            // Not the reply: a signal that matters waits for `next_event`.
            let event = self.event_of(&message);
            self.keep(event);
        }
    }

    fn read_message(&mut self) -> io::Result<Message> {
        self.fill(16)?;
        let head: [u8; 16] = self.pending[..16].try_into().map_err(|_| bad("short"))?;
        let total = message_len(&head).map_err(|_| bad("a message past the limits"))?;
        self.fill(total)?;
        let rest = self.pending.split_off(total);
        let bytes = std::mem::replace(&mut self.pending, rest);
        parse(&bytes).map_err(|_| bad("not a message"))
    }

    /// Reads until `pending` has `len` bytes, keeping every descriptor that arrives.
    fn fill(&mut self, len: usize) -> io::Result<()> {
        while self.pending.len() < len {
            let mut chunk = vec![0_u8; len - self.pending.len()];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let got = match recvmsg(
                &self.stream,
                &mut [IoSliceMut::new(&mut chunk)],
                &mut control,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => return Err(error.into()),
                Ok(received) => received.bytes,
            };
            for message in control.drain() {
                if let RecvAncillaryMessage::ScmRights(rights) = message {
                    self.fds.extend(rights);
                }
            }
            if got == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.pending.extend_from_slice(&chunk[..got]);
        }
        Ok(())
    }
}

/// One line of the handshake, without its `\r\n`, read byte by byte so that the first message
/// after `BEGIN` stays in the stream.
fn line(stream: &mut UnixStream) -> io::Result<String> {
    let mut text = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        stream.read_exact(&mut byte)?;
        text.push(byte[0]);
        if text.len() > MAX_LINE {
            return Err(bad("an authentication line too long"));
        }
        if text.ends_with(b"\r\n") {
            text.truncate(text.len() - 2);
            return String::from_utf8(text).map_err(|_| bad("not text"));
        }
    }
}

/// Holds the sleep lock and calls `wipe` when the machine is about to sleep, until the bus
/// closes. On `PrepareForSleep(true)` the order is: `wipe`, then the lock is released (so logind
/// sleeps only after the keys are gone); on `false` `resumed` is called and the lock is taken
/// again. When a session's screen is locked `locked` is called with the session's user; when
/// the user cannot be found out (the session is not listed, the answer is refused or late, or
/// too many locks were pending) it is called with `None`, which means every user: the wipe fails
/// closed. A sleep signal is never held behind more than one lookup of at most one second.
///
/// # Errors
///
/// What ended the loop: the bus closed, or a call failed.
pub fn watch(
    bus: &mut Bus,
    mut wipe: impl FnMut(),
    mut resumed: impl FnMut(),
    mut locked: impl FnMut(Option<u32>),
) -> io::Error {
    let mut lock: Option<OwnedFd> = match bus.take_sleep_lock() {
        Ok(fd) => Some(fd),
        Err(error) => return error,
    };
    loop {
        match bus.next_event() {
            Ok(Event::Sleep(true)) => {
                wipe();
                lock = None;
            }
            Ok(Event::Sleep(false)) => {
                resumed();
                if lock.is_none() {
                    match bus.take_sleep_lock() {
                        Ok(fd) => lock = Some(fd),
                        Err(error) => return error,
                    }
                }
            }
            // A user that cannot be found out is every user: the wipe fails closed. A broken bus
            // ends the loop at the next read.
            Ok(Event::Locked(session)) => match bus.session_user(&session) {
                Ok(Some(uid)) => locked(Some(uid)),
                Ok(None) | Err(_) => locked(None),
            },
            Ok(Event::LockedAny) => locked(None),
            Ok(Event::Other) => {}
            Err(error) => {
                drop(lock);
                return error;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;

    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};

    use super::*;

    /// The signal as logind's bus would send it, laid out byte by byte from the spec and not with
    /// this module's writer: header `l 4 1 1`, body 4, serial 7, fields of 0x6e bytes.
    fn signal(value: u32) -> Vec<u8> {
        signal_from(value, None)
    }

    /// The same signal with the `SENDER` the bus would put on it.
    fn signal_from(value: u32, sender: Option<&str>) -> Vec<u8> {
        let mut m = vec![b'l', 4, 1, 1];
        m.extend_from_slice(&4_u32.to_le_bytes());
        m.extend_from_slice(&7_u32.to_le_bytes());
        let mut fields = Vec::new();
        // PATH o
        fields.extend_from_slice(&[1, 1, b'o', 0]);
        fields.extend_from_slice(&23_u32.to_le_bytes());
        fields.extend_from_slice(b"/org/freedesktop/login1\0");
        // INTERFACE s: 30 bytes + NUL; the field starts at 16 + 40 = 56, 8-aligned
        while fields.len() % 8 != 0 {
            fields.push(0);
        }
        fields.extend_from_slice(&[2, 1, b's', 0]);
        fields.extend_from_slice(&30_u32.to_le_bytes());
        fields.extend_from_slice(b"org.freedesktop.login1.Manager\0");
        while fields.len() % 8 != 0 {
            fields.push(0);
        }
        fields.extend_from_slice(&[3, 1, b's', 0]);
        fields.extend_from_slice(&15_u32.to_le_bytes());
        fields.extend_from_slice(b"PrepareForSleep\0");
        if let Some(sender) = sender {
            while fields.len() % 8 != 0 {
                fields.push(0);
            }
            fields.extend_from_slice(&[7, 1, b's', 0]);
            fields.extend_from_slice(&u32::try_from(sender.len()).expect("small").to_le_bytes());
            fields.extend_from_slice(sender.as_bytes());
            fields.push(0);
        }
        while fields.len() % 8 != 0 {
            fields.push(0);
        }
        fields.extend_from_slice(&[8, 1, b'g', 0, 1, b'b', 0]);
        m.extend_from_slice(&u32::try_from(fields.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&fields);
        while m.len() % 8 != 0 {
            m.push(0);
        }
        m.extend_from_slice(&value.to_le_bytes());
        m
    }

    #[test]
    fn the_sleep_signal_reads_as_a_sleep_with_its_boolean() {
        for (value, event) in [(1, Event::Sleep(true)), (0, Event::Sleep(false))] {
            let message = parse(&signal(value)).expect("reads");
            assert_eq!(message.kind, Kind::Signal);
            assert_eq!(message.member.as_deref(), Some("PrepareForSleep"));
            assert_eq!(classify(&message), event);
        }
        assert_eq!(
            classify(&parse(&signal(2)).expect("reads")),
            Event::Other,
            "a boolean is 0 or 1"
        );
    }

    #[test]
    fn a_signal_of_another_name_or_a_method_call_is_nothing() {
        let mut other = parse(&signal(1)).expect("reads");
        other.member = Some("PrepareForShutdown".to_owned());
        assert_eq!(classify(&other), Event::Other);
        let mut call = parse(&signal(1)).expect("reads");
        call.kind = Kind::MethodCall;
        assert_eq!(classify(&call), Event::Other);
        let mut path = parse(&signal(1)).expect("reads");
        path.path = Some("/org/example".to_owned());
        assert_eq!(classify(&path), Event::Other);
    }

    #[test]
    fn every_limit_holds_at_its_value_and_one_past() {
        let mut head = [0_u8; 16];
        head[0] = b'l';
        head[3] = 1;
        let set = |head: &mut [u8; 16], body: u32, fields: u32| {
            head[4..8].copy_from_slice(&body.to_le_bytes());
            head[12..16].copy_from_slice(&fields.to_le_bytes());
        };
        set(&mut head, 0, 4096);
        assert_eq!(message_len(&head), Ok(16 + 4096));
        set(&mut head, 0, 4097);
        assert_eq!(message_len(&head), Err(ParseError::Limit));
        let body_room = u32::try_from(MAX_MESSAGE - 16).expect("small");
        set(&mut head, body_room, 0);
        assert_eq!(message_len(&head), Ok(MAX_MESSAGE));
        set(&mut head, body_room + 1, 0);
        assert_eq!(message_len(&head), Err(ParseError::Limit));
        set(&mut head, u32::MAX, 0);
        assert_eq!(message_len(&head), Err(ParseError::Limit));
        head[3] = 2;
        assert_eq!(message_len(&head), Err(ParseError::Malformed));
    }

    #[test]
    fn damage_is_refused_and_never_panics() {
        let good = signal(1);
        assert!(parse(&good[..good.len() - 1]).is_err(), "cut short");
        let mut longer = good.clone();
        longer.push(0);
        assert_eq!(parse(&longer), Err(ParseError::Malformed), "extra byte");
        let mut zero_serial = good.clone();
        zero_serial[8..12].fill(0);
        assert_eq!(parse(&zero_serial), Err(ParseError::Malformed));
        let mut padding = good.clone();
        padding[good.len() - 5] = 9;
        assert!(parse(&padding).is_err(), "padding before the body is zero");
        for at in 0..good.len() {
            let mut flipped = good.clone();
            flipped[at] ^= 0xff;
            let _ = parse(&flipped);
        }
    }

    #[test]
    fn what_this_module_writes_reads_back_as_the_call_it_is() {
        let message = parse(&inhibit(5, "CryptHix", "why")).expect("reads");
        assert_eq!(message.kind, Kind::MethodCall);
        assert_eq!(message.member.as_deref(), Some("Inhibit"));
        assert_eq!(message.signature, "ssss");
        assert_eq!(message.serial, 5);
        let rule = parse(&add_match(6)).expect("reads");
        let text = String::from_utf8_lossy(&rule.body).into_owned();
        assert!(text.contains("sender='org.freedesktop.login1'"), "{text}");
        assert_eq!(parse(&hello(1)).expect("reads").body.len(), 0);
        assert_eq!(auth_line(1000), b"\0AUTH EXTERNAL 31303030\r\n");
    }

    /// A method return to `to`, with the descriptor or the string answer if there is one.
    fn reply(server: &mut UnixStream, to: u32, fd: Option<&OwnedFd>) {
        reply_with(server, to, fd, None);
    }

    fn reply_with(server: &mut UnixStream, to: u32, fd: Option<&OwnedFd>, text: Option<&str>) {
        let mut fields = Writer(Vec::new());
        fields.align(8);
        fields.0.extend_from_slice(&[5, 1, b'u', 0]);
        fields.0.extend_from_slice(&to.to_le_bytes());
        let mut body = Writer(Vec::new());
        if fd.is_some() {
            fields.align(8);
            fields.0.extend_from_slice(&[9, 1, b'u', 0]);
            fields.0.extend_from_slice(&1_u32.to_le_bytes());
            fields.align(8);
            fields.0.extend_from_slice(&[8, 1, b'g', 0, 1, b'h', 0]);
            body.u32(0);
        }
        if let Some(text) = text {
            fields.align(8);
            fields.0.extend_from_slice(&[8, 1, b'g', 0, 1, b's', 0]);
            body.string(text);
        }
        let mut m = vec![b'l', 2, 0, 1];
        m.extend_from_slice(&u32::try_from(body.0.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&99_u32.to_le_bytes());
        m.extend_from_slice(&u32::try_from(fields.0.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&fields.0);
        while m.len() % 8 != 0 {
            m.push(0);
        }
        m.extend_from_slice(&body.0);
        match fd {
            Some(fd) => {
                let borrowed = [fd.as_fd()];
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
                let mut control = SendAncillaryBuffer::new(&mut space);
                assert!(control.push(SendAncillaryMessage::ScmRights(&borrowed)));
                sendmsg(
                    &*server,
                    &[std::io::IoSlice::new(&m)],
                    &mut control,
                    SendFlags::empty(),
                )
                .expect("send with fd");
            }
            None => server.write_all(&m).expect("send"),
        }
    }

    /// The next call the client made, read from the fake bus's end.
    fn next_call(server: &mut UnixStream) -> Message {
        let mut head = [0_u8; 16];
        server.read_exact(&mut head).expect("head");
        let total = message_len(&head).expect("len");
        let mut all = head.to_vec();
        all.resize(total, 0);
        server.read_exact(&mut all[16..]).expect("rest");
        parse(&all).expect("a call")
    }

    /// The bus's side of the handshake, `Hello` and the five calls of `watch_events`, with
    /// logind owned by `owner`.
    fn greet(server: &mut UnixStream, owner: Option<&str>) {
        let mut first = [0_u8; 1];
        server.read_exact(&mut first).expect("nul");
        assert_eq!(line(server).expect("auth"), "AUTH EXTERNAL 31303030");
        server.write_all(b"OK 00112233\r\n").expect("ok");
        assert_eq!(line(server).expect("neg"), "NEGOTIATE_UNIX_FD");
        server.write_all(b"AGREE_UNIX_FD\r\n").expect("agree");
        assert_eq!(line(server).expect("begin"), "BEGIN");
        let hello = next_call(server);
        assert_eq!(hello.member.as_deref(), Some("Hello"));
        reply_with(server, hello.serial, None, Some(":1.1"));
        for member in ["AddMatch", "AddMatch", "AddMatch", "AddMatch"] {
            let add = next_call(server);
            assert_eq!(add.member.as_deref(), Some(member));
            reply(server, add.serial, None);
        }
        let get = next_call(server);
        assert_eq!(get.member.as_deref(), Some("GetNameOwner"));
        match owner {
            Some(owner) => reply_with(server, get.serial, None, Some(owner)),
            None => reply_error(server, get.serial),
        }
    }

    fn reply_error(server: &mut UnixStream, to: u32) {
        let mut fields = Writer(Vec::new());
        fields.align(8);
        fields.0.extend_from_slice(&[5, 1, b'u', 0]);
        fields.0.extend_from_slice(&to.to_le_bytes());
        let mut m = vec![b'l', 3, 0, 1, 0, 0, 0, 0];
        m.extend_from_slice(&99_u32.to_le_bytes());
        m.extend_from_slice(&u32::try_from(fields.0.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&fields.0);
        while m.len() % 8 != 0 {
            m.push(0);
        }
        server.write_all(&m).expect("send");
    }

    /// A bus on the other end of a socket pair: the handshake, `Hello`, the matches, the owner,
    /// an `Inhibit` that returns the write end of a pipe, the sleep signal from the owner, and a
    /// check that the lock is still held when the wipe runs and released only after it.
    #[test]
    fn the_wipe_runs_before_the_lock_is_released_and_the_lock_comes_back_after_resume() {
        let (client, server) = UnixStream::pair().expect("pair");
        let wiped = Arc::new(AtomicBool::new(false));
        let released_after_wipe = Arc::new(AtomicBool::new(false));
        let locks = Arc::new(AtomicUsize::new(0));
        let flags = (
            Arc::clone(&wiped),
            Arc::clone(&released_after_wipe),
            Arc::clone(&locks),
        );
        let bus = thread::spawn(move || {
            let (wiped, released_after_wipe, locks) = flags;
            let mut server = server;
            greet(&mut server, Some(":1.5"));
            let mut watched = None;
            for round in 0..2 {
                let inhibit = next_call(&mut server);
                assert_eq!(inhibit.member.as_deref(), Some("Inhibit"));
                locks.fetch_add(1, Ordering::SeqCst);
                let (mut read_end, held) = UnixStream::pair().expect("pair");
                let write_end = OwnedFd::from(held);
                reply(&mut server, inhibit.serial, Some(&write_end));
                drop(write_end);
                if round == 0 {
                    server
                        .write_all(&signal_from(1, Some(":1.5")))
                        .expect("sleep");
                    // Held until the client lets go: end of file on the read end.
                    let mut byte = [0_u8; 1];
                    let n = read_end.read(&mut byte).expect("read");
                    assert_eq!(n, 0, "the lock is released");
                    released_after_wipe.store(wiped.load(Ordering::SeqCst), Ordering::SeqCst);
                    server
                        .write_all(&signal_from(0, Some(":1.5")))
                        .expect("resume");
                } else {
                    watched = Some(read_end);
                }
            }
            drop(server);
            watched
        });
        let mut bus_client = Bus::over(client, 1000).expect("handshake");
        bus_client.watch_events().expect("match");
        let sleeps = std::cell::Cell::new(0);
        let resumes = std::cell::Cell::new(0);
        let error = watch(
            &mut bus_client,
            || {
                sleeps.set(sleeps.get() + 1);
                wiped.store(true, Ordering::SeqCst);
            },
            || resumes.set(resumes.get() + 1),
            |_| {},
        );
        assert_eq!(resumes.get(), 1, "the resume was told");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "the bus closed");
        assert_eq!(sleeps.get(), 1);
        assert!(
            released_after_wipe.load(Ordering::SeqCst),
            "the lock was released before the keys were wiped"
        );
        assert_eq!(locks.load(Ordering::SeqCst), 2, "taken again after resume");
        let _ = bus.join().expect("the bus thread");
    }

    /// A match rule filters broadcasts only: a signal that another program addresses to the
    /// daemon has that program's name as its sender, and must wipe nothing (M-158).
    #[test]
    fn a_sleep_signal_from_another_sender_or_before_an_owner_is_known_is_nothing() {
        let (client, _server) = UnixStream::pair().expect("pair");
        let mut bus = Bus::new(client);
        let from =
            |value: u32, sender: Option<&str>| parse(&signal_from(value, sender)).expect("reads");
        // No owner known yet: nothing counts, whoever sends.
        assert_eq!(bus.event_of(&from(1, Some(":1.5"))), Event::Other);
        bus.owner = Some(":1.5".to_owned());
        assert_eq!(bus.event_of(&from(1, Some(":1.5"))), Event::Sleep(true));
        assert_eq!(bus.event_of(&from(0, Some(":1.5"))), Event::Sleep(false));
        assert_eq!(
            bus.event_of(&from(1, Some(":1.9"))),
            Event::Other,
            "another program"
        );
        assert_eq!(
            bus.event_of(&from(1, Some(":1.50"))),
            Event::Other,
            "a longer name"
        );
        assert_eq!(bus.event_of(&from(1, None)), Event::Other, "no sender");
        assert_eq!(
            bus.event_of(&from(1, Some("org.freedesktop.login1"))),
            Event::Other,
            "only the unique name of the owner"
        );
    }

    /// The owner changes when logind restarts: the bus daemon says so, and only the bus daemon.
    #[test]
    fn a_change_of_logind_s_owner_is_followed_and_only_the_bus_daemon_may_tell_it() {
        let (client, _server) = UnixStream::pair().expect("pair");
        let mut bus = Bus::new(client);
        bus.owner = Some(":1.5".to_owned());
        let change = |sender: &str, name: &str, new: &str| {
            let mut fields = Writer(Vec::new());
            fields.field(1, "o", BUS_PATH);
            fields.field(2, "s", BUS);
            fields.field(3, "s", "NameOwnerChanged");
            fields.field(7, "s", sender);
            fields.field(8, "g", "sss");
            let mut body = Writer(Vec::new());
            for text in [name, ":1.5", new] {
                body.string(text);
            }
            let mut m = vec![b'l', 4, 1, 1];
            m.extend_from_slice(&u32::try_from(body.0.len()).expect("small").to_le_bytes());
            m.extend_from_slice(&3_u32.to_le_bytes());
            m.extend_from_slice(&u32::try_from(fields.0.len()).expect("small").to_le_bytes());
            m.extend_from_slice(&fields.0);
            while m.len() % 8 != 0 {
                m.push(0);
            }
            m.extend_from_slice(&body.0);
            parse(&m).expect("reads")
        };
        let from =
            |value: u32, sender: &str| parse(&signal_from(value, Some(sender))).expect("reads");
        // A program that is not the bus daemon cannot name an owner.
        assert_eq!(bus.event_of(&change(":1.9", LOGIN1, ":1.9")), Event::Other);
        assert_eq!(bus.event_of(&from(1, ":1.9")), Event::Other);
        // Another name's change is not logind's.
        assert_eq!(
            bus.event_of(&change(BUS, "org.example", ":1.9")),
            Event::Other
        );
        assert_eq!(bus.event_of(&from(1, ":1.9")), Event::Other);
        // The bus daemon's word: logind moved to :1.9, then went away.
        assert_eq!(bus.event_of(&change(BUS, LOGIN1, ":1.9")), Event::Other);
        assert_eq!(bus.event_of(&from(1, ":1.9")), Event::Sleep(true));
        assert_eq!(
            bus.event_of(&from(1, ":1.5")),
            Event::Other,
            "the old owner"
        );
        assert_eq!(bus.event_of(&change(BUS, LOGIN1, "")), Event::Other);
        assert_eq!(bus.event_of(&from(1, ":1.9")), Event::Other, "no owner");
    }

    /// A sleep announced while the `Inhibit` reply is awaited (after a resume, or before the first
    /// lock) is kept for `next_event`: logind does not wait for a lock not yet held, so a lost
    /// signal is a sleep with the keys in memory (T-30).
    #[test]
    fn a_sleep_that_comes_before_the_lock_reply_is_not_lost() {
        let (client, server) = UnixStream::pair().expect("pair");
        let bus_thread = thread::spawn(move || {
            let mut server = server;
            greet(&mut server, Some(":1.5"));
            let inhibit = next_call(&mut server);
            // The sleep first, from the owner, then a stranger's, then the reply.
            server
                .write_all(&signal_from(1, Some(":1.5")))
                .expect("sleep");
            server
                .write_all(&signal_from(1, Some(":1.9")))
                .expect("stranger");
            let (_read_end, held) = UnixStream::pair().expect("pair");
            let write_end = OwnedFd::from(held);
            reply(&mut server, inhibit.serial, Some(&write_end));
            server
        });
        let mut bus = Bus::over(client, 1000).expect("handshake");
        bus.watch_events().expect("match");
        let lock = bus.take_sleep_lock().expect("the lock");
        assert_eq!(bus.next_event().expect("queued"), Event::Sleep(true));
        assert!(bus.sleeps.is_empty(), "the stranger's was not kept");
        drop(lock);
        drop(bus_thread.join().expect("the bus thread"));
    }

    /// A signal as logind's bus would put it on the wire, with the body given by the caller.
    fn signal_on(
        path: &str,
        interface: &str,
        member: &str,
        sender: &str,
        signature: &str,
        body: &[u8],
    ) -> Vec<u8> {
        let mut fields = Writer(Vec::new());
        fields.field(1, "o", path);
        fields.field(2, "s", interface);
        fields.field(3, "s", member);
        fields.field(7, "s", sender);
        if !signature.is_empty() {
            fields.field(8, "g", signature);
        }
        let mut m = vec![b'l', 4, 1, 1];
        m.extend_from_slice(&u32::try_from(body.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&5_u32.to_le_bytes());
        m.extend_from_slice(&u32::try_from(fields.0.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&fields.0);
        while m.len() % 8 != 0 {
            m.push(0);
        }
        m.extend_from_slice(body);
        m
    }

    /// The body of a `PropertiesChanged` of the session interface with these changed properties
    /// (key, type, value: a boolean or an unsigned number), and nothing invalidated.
    fn properties_body(entries: &[(&str, &str, u32)]) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.string(LOGIN1_SESSION);
        w.u32(0);
        let len_at = w.0.len() - 4;
        w.align(8);
        let start = w.0.len();
        for (key, kind, value) in entries {
            w.align(8);
            w.string(key);
            w.signature(kind);
            match *kind {
                "b" | "u" => w.u32(*value),
                _ => w.string("text"),
            }
        }
        let len = u32::try_from(w.0.len() - start).expect("small");
        w.0[len_at..len_at + 4].copy_from_slice(&len.to_le_bytes());
        w.u32(0);
        w.0
    }

    const SESSION_1: &str = "/org/freedesktop/login1/session/_31";
    const SESSION_2: &str = "/org/freedesktop/login1/session/c2";

    fn lock_signal(path: &str, sender: &str) -> Vec<u8> {
        signal_on(path, LOGIN1_SESSION, "Lock", sender, "", &[])
    }

    fn hint_signal(path: &str, sender: &str, hint: bool) -> Vec<u8> {
        signal_on(
            path,
            PROPERTIES,
            "PropertiesChanged",
            sender,
            "sa{sv}as",
            &properties_body(&[
                ("Name", "s", 0),
                ("IdleHint", "b", 1),
                ("LockedHint", "b", u32::from(hint)),
            ]),
        )
    }

    /// M-11: a session's `Lock` signal and a `LockedHint` that becomes true read as a screen lock
    /// of that session; nothing else of a session does.
    #[test]
    fn a_session_s_lock_and_a_locked_hint_read_as_a_screen_lock_and_nothing_else_does() {
        let read = |bytes: Vec<u8>| classify(&parse(&bytes).expect("reads"));
        assert_eq!(
            read(lock_signal(SESSION_1, ":1.5")),
            Event::Locked(SESSION_1.to_owned())
        );
        assert_eq!(
            read(hint_signal(SESSION_2, ":1.5", true)),
            Event::Locked(SESSION_2.to_owned())
        );
        assert_eq!(read(hint_signal(SESSION_2, ":1.5", false)), Event::Other);
        // The `Unlock` signal, a lock on the manager's path, a path outside the sessions, an
        // empty or odd session name and a lock with a body are no screen lock.
        assert_eq!(
            read(signal_on(
                SESSION_1,
                LOGIN1_SESSION,
                "Unlock",
                ":1.5",
                "",
                &[]
            )),
            Event::Other
        );
        for path in [
            "/org/freedesktop/login1",
            "/org/freedesktop/login1/session/",
            "/org/freedesktop/login1/session/a/b",
            "/org/freedesktop/login1/session/a-b",
            "/org/freedesktop/login1/user/_1000",
        ] {
            assert_eq!(read(lock_signal(path, ":1.5")), Event::Other, "{path}");
        }
        let long = format!(
            "{SESSION_PREFIX}{}",
            "a".repeat(MAX_SESSION_PATH - SESSION_PREFIX.len())
        );
        assert_eq!(
            read(lock_signal(&long, ":1.5")),
            Event::Locked(long.clone())
        );
        let too_long = format!("{long}a");
        assert_eq!(read(lock_signal(&too_long, ":1.5")), Event::Other);
        assert_eq!(
            read(signal_on(
                SESSION_1,
                LOGIN1_SESSION,
                "Lock",
                ":1.5",
                "s",
                &{
                    let mut w = Writer(Vec::new());
                    w.string("x");
                    w.0
                }
            )),
            Event::Other
        );
        // A property change of another interface, or with a hint of another type, is nothing.
        let mut other = properties_body(&[("LockedHint", "b", 1)]);
        other[4] = b'X';
        assert_eq!(
            read(signal_on(
                SESSION_1,
                PROPERTIES,
                "PropertiesChanged",
                ":1.5",
                "sa{sv}as",
                &other
            )),
            Event::Other
        );
        let wrong_type = properties_body(&[("LockedHint", "u", 1)]);
        assert_eq!(
            read(signal_on(
                SESSION_1,
                PROPERTIES,
                "PropertiesChanged",
                ":1.5",
                "sa{sv}as",
                &wrong_type
            )),
            Event::Other
        );
        // Every cut of a property change is refused or nothing, and never a panic.
        let body = properties_body(&[("LockedHint", "b", 1)]);
        for cut in 0..body.len() {
            let message = parse(&signal_on(
                SESSION_1,
                PROPERTIES,
                "PropertiesChanged",
                ":1.5",
                "sa{sv}as",
                &body[..cut],
            ))
            .expect("reads");
            assert_eq!(classify(&message), Event::Other, "cut at {cut}");
        }
    }

    /// A method return with the given body, for the `ListSessions` answer.
    fn reply_body(server: &mut UnixStream, to: u32, signature: &str, body: &[u8]) {
        let mut fields = Writer(Vec::new());
        fields.align(8);
        fields.0.extend_from_slice(&[5, 1, b'u', 0]);
        fields.0.extend_from_slice(&to.to_le_bytes());
        fields.field(8, "g", signature);
        let mut m = vec![b'l', 2, 0, 1];
        m.extend_from_slice(&u32::try_from(body.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&99_u32.to_le_bytes());
        m.extend_from_slice(&u32::try_from(fields.0.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&fields.0);
        while m.len() % 8 != 0 {
            m.push(0);
        }
        m.extend_from_slice(body);
        server.write_all(&m).expect("send");
    }

    /// What `ListSessions` answers: (user, session object path) for each session.
    fn sessions_body(sessions: &[(u32, &str)]) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.u32(0);
        w.align(8);
        let start = w.0.len();
        for (uid, path) in sessions {
            w.align(8);
            w.string("c1");
            w.u32(*uid);
            w.string("someone");
            w.string("seat0");
            w.string(path);
        }
        let len = u32::try_from(w.0.len() - start).expect("small");
        w.0[0..4].copy_from_slice(&len.to_le_bytes());
        w.0
    }

    /// A screen lock wipes the user of that session and nobody else, and only when logind's own
    /// connection says so: a lock from another sender and a hint that is false call nothing, and
    /// a session that logind does not list wipes every user (M-11, M-158).
    #[test]
    fn a_screen_lock_wipes_the_user_of_that_session_only() {
        let (client, server) = UnixStream::pair().expect("pair");
        let bus_thread = thread::spawn(move || {
            let mut server = server;
            greet(&mut server, Some(":1.5"));
            let inhibit = next_call(&mut server);
            let (_read_end, held) = UnixStream::pair().expect("pair");
            let write_end = OwnedFd::from(held);
            reply(&mut server, inhibit.serial, Some(&write_end));
            let answer = |server: &mut UnixStream| {
                let ask = next_call(server);
                assert_eq!(ask.member.as_deref(), Some("ListSessions"));
                reply_body(
                    server,
                    ask.serial,
                    "a(susso)",
                    &sessions_body(&[(1000, SESSION_1), (1001, SESSION_2)]),
                );
            };
            // A stranger's lock: no question is asked.
            server
                .write_all(&lock_signal(SESSION_1, ":1.9"))
                .expect("stranger");
            // Logind's lock of the first session, then a hint that is false (nothing), then a
            // hint that is true for the second, then a session that is not listed.
            server
                .write_all(&lock_signal(SESSION_1, ":1.5"))
                .expect("lock");
            answer(&mut server);
            server
                .write_all(&hint_signal(SESSION_2, ":1.5", false))
                .expect("hint off");
            server
                .write_all(&hint_signal(SESSION_2, ":1.5", true))
                .expect("hint on");
            answer(&mut server);
            server
                .write_all(&lock_signal("/org/freedesktop/login1/session/_99", ":1.5"))
                .expect("gone");
            answer(&mut server);
            drop(write_end);
        });
        let mut bus = Bus::over(client, 1000).expect("handshake");
        bus.watch_events().expect("matches");
        let locked = std::cell::RefCell::new(Vec::new());
        let error = watch(
            &mut bus,
            || panic!("no sleep"),
            || {},
            |uid| locked.borrow_mut().push(uid),
        );
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "the bus closed");
        assert_eq!(
            *locked.borrow(),
            [Some(1000), Some(1001), None],
            "each user of a locked session, and every user for a session logind does not list"
        );
        bus_thread.join().expect("the bus thread");
    }

    /// F-134: a flood of locks of many sessions, and of one session many times, evicts no sleep
    /// that is pending, and the sleep comes out before any lock.
    #[test]
    fn a_flood_of_lock_signals_never_loses_a_pending_sleep() {
        let (client, server) = UnixStream::pair().expect("pair");
        let bus_thread = thread::spawn(move || {
            let mut server = server;
            greet(&mut server, Some(":1.5"));
            let inhibit = next_call(&mut server);
            server
                .write_all(&signal_from(1, Some(":1.5")))
                .expect("sleep");
            for n in 0..200 {
                let path = format!("/org/freedesktop/login1/session/_{n}");
                server.write_all(&lock_signal(&path, ":1.5")).expect("lock");
            }
            for _ in 0..200 {
                server
                    .write_all(&lock_signal(SESSION_1, ":1.5"))
                    .expect("same");
            }
            let (_read_end, held) = UnixStream::pair().expect("pair");
            let write_end = OwnedFd::from(held);
            reply(&mut server, inhibit.serial, Some(&write_end));
            server
        });
        let mut bus = Bus::over(client, 1000).expect("handshake");
        bus.watch_events().expect("match");
        let lock = bus.take_sleep_lock().expect("the lock");
        assert_eq!(bus.next_event().expect("queued"), Event::Sleep(true));
        assert!(bus.locks.len() <= MAX_EVENTS, "the lock queue is bounded");
        assert_eq!(
            bus.next_event().expect("queued"),
            Event::LockedAny,
            "the sessions past the bound are one wipe of all"
        );
        assert!(bus.sleeps.is_empty() && bus.locks.is_empty());
        drop(lock);
        drop(bus_thread.join().expect("the bus thread"));
    }

    /// F-134: many locks of one session ask logind once, and a sleep that comes meanwhile is
    /// called before the next lock is looked at.
    #[test]
    fn a_flood_of_locks_of_one_session_asks_logind_once() {
        let (client, server) = UnixStream::pair().expect("pair");
        let bus_thread = thread::spawn(move || {
            let mut server = server;
            greet(&mut server, Some(":1.5"));
            let inhibit = next_call(&mut server);
            let (_read_end, held) = UnixStream::pair().expect("pair");
            let write_end = OwnedFd::from(held);
            reply(&mut server, inhibit.serial, Some(&write_end));
            for _ in 0..50 {
                server
                    .write_all(&lock_signal(SESSION_1, ":1.5"))
                    .expect("lock");
            }
            let mut asked = 0;
            let ask = next_call(&mut server);
            assert_eq!(ask.member.as_deref(), Some("ListSessions"));
            asked += 1;
            reply_body(
                &mut server,
                ask.serial,
                "a(susso)",
                &sessions_body(&[(1000, SESSION_1)]),
            );
            for _ in 0..50 {
                server
                    .write_all(&lock_signal(SESSION_1, ":1.5"))
                    .expect("lock");
            }
            drop(write_end);
            asked
        });
        let mut bus = Bus::over(client, 1000).expect("handshake");
        bus.watch_events().expect("matches");
        let locked = std::cell::RefCell::new(Vec::new());
        let error = watch(&mut bus, || {}, || {}, |uid| locked.borrow_mut().push(uid));
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            bus_thread.join().expect("the bus thread"),
            1,
            "one question for a hundred locks"
        );
        assert!(locked.borrow().iter().all(|uid| *uid == Some(1000)));
        assert!(!locked.borrow().is_empty());
    }

    /// F-135: a session in an answer of more than `MAX_SESSIONS` entries is still found.
    #[test]
    fn a_session_past_the_thousandth_entry_is_found() {
        // Short strings, so that more than `MAX_SESSIONS` entries fit one message.
        let mut w = Writer(Vec::new());
        w.u32(0);
        w.align(8);
        let start = w.0.len();
        for n in 0..1100_u32 {
            w.align(8);
            w.string("");
            w.u32(2000 + n);
            w.string("");
            w.string("");
            w.string("/x");
        }
        w.align(8);
        w.string("");
        w.u32(1000);
        w.string("");
        w.string("");
        w.string(SESSION_1);
        let len = u32::try_from(w.0.len() - start).expect("small");
        w.0[0..4].copy_from_slice(&len.to_le_bytes());
        let body = w.0;
        assert!(body.len() < MAX_MESSAGE, "the answer fits one message");
        let message = Message {
            kind: Kind::MethodReturn,
            serial: 1,
            path: None,
            interface: None,
            member: None,
            sender: None,
            reply_serial: Some(1),
            signature: "a(susso)".to_owned(),
            unix_fds: 0,
            body,
            little: true,
        };
        let read = session_list(&message).expect("the whole list reads");
        assert_eq!(read.len(), 1101);
        assert_eq!(read.last().map(|(u, _)| *u), Some(1000));
    }

    /// F-135: an answer that is an error, one that is not a list and one that never comes each
    /// wipe every user, and the session is not remembered.
    #[test]
    fn a_lookup_that_fails_wipes_every_user() {
        let (client, server) = UnixStream::pair().expect("pair");
        let bus_thread = thread::spawn(move || {
            let mut server = server;
            greet(&mut server, Some(":1.5"));
            let inhibit = next_call(&mut server);
            let (_read_end, held) = UnixStream::pair().expect("pair");
            let write_end = OwnedFd::from(held);
            reply(&mut server, inhibit.serial, Some(&write_end));
            server
                .write_all(&lock_signal(SESSION_1, ":1.5"))
                .expect("lock");
            let ask = next_call(&mut server);
            reply_error(&mut server, ask.serial);
            server
                .write_all(&lock_signal(SESSION_2, ":1.5"))
                .expect("lock");
            let ask = next_call(&mut server);
            reply_body(&mut server, ask.serial, "s", &[1, 0, 0, 0, b'x', 0, 0, 0]);
            drop(write_end);
        });
        let mut bus = Bus::over(client, 1000).expect("handshake");
        bus.watch_events().expect("matches");
        let locked = std::cell::RefCell::new(Vec::new());
        let error = watch(&mut bus, || {}, || {}, |uid| locked.borrow_mut().push(uid));
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(*locked.borrow(), [None, None], "no user guessed, all wiped");
        bus_thread.join().expect("the bus thread");
    }

    /// A bus that never answers ends the call instead of hanging the listener for good.
    #[test]
    fn a_reply_that_never_comes_ends_the_call() {
        let (client, mut server) = UnixStream::pair().expect("pair");
        let silent = thread::spawn(move || {
            let mut byte = [0_u8; 1];
            server.read_exact(&mut byte).expect("nul");
            // Say nothing for longer than the client waits.
            thread::sleep(Duration::from_millis(600));
            server
        });
        let mut bus = Bus::new(client);
        bus.reply_timeout = Duration::from_millis(100);
        let serial = bus.next_serial();
        bus.stream.write_all(&hello(serial)).expect("sent");
        let error = bus.wait_for_reply(serial).expect_err("no reply");
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{error:?}"
        );
        drop(silent.join().expect("the thread"));
    }
}

//! The suspend signal of systemd-logind, read from the system bus with a delay lock (M-11, T-30).
//!
//! The daemon wipes its keys before the machine sleeps. logind announces a sleep with the
//! `PrepareForSleep(true)` signal and waits only for processes that hold a **delay** inhibitor
//! lock, so a watcher without one is racy (systemd's inhibitor-locks document). [`watch`] takes
//! the lock, calls the wipe on `true`, releases the lock after it, and takes it again on `false`.
//!
//! This is a small client of the D-Bus wire protocol: the SASL `EXTERNAL` handshake, `Hello`,
//! `AddMatch` (for the signal, from the sender `org.freedesktop.login1` only, so another program
//! on the bus cannot make the daemon wipe), `Inhibit` and the signal. It reads messages with
//! every length checked before anything is allocated ([`MAX_MESSAGE`]) and ignores what it does
//! not understand, so a fuzz target runs [`parse`] on arbitrary bytes. No new privilege: it makes
//! one Unix connection, which the process that calls it may already make.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{self, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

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
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Event {
    /// `PrepareForSleep`: `true` before the machine sleeps, `false` after it resumes (or when the
    /// sleep failed).
    Sleep(bool),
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
/// [`MAX_MESSAGE`] or [`MAX_FIELDS`].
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
/// The limits come first: no length is trusted past [`MAX_MESSAGE`] and [`MAX_FIELDS`]. Header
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

/// What a message means: the `PrepareForSleep` signal of logind's manager, with one boolean, or
/// nothing this client acts on.
#[must_use]
pub fn classify(message: &Message) -> Event {
    let is_signal = message.kind == Kind::Signal
        && message.path.as_deref() == Some(LOGIN1_PATH)
        && message.interface.as_deref() == Some(LOGIN1_MANAGER)
        && message.member.as_deref() == Some("PrepareForSleep")
        && message.signature == "b"
        && message.body.len() == 4;
    if !is_signal {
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

/// A connection to the bus, authenticated and said hello.
pub struct Bus {
    stream: UnixStream,
    serial: u32,
    fds: VecDeque<OwnedFd>,
    pending: Vec<u8>,
}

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
        stream.write_all(&auth_line(uid))?;
        if !line(&mut stream)?.starts_with("OK ") {
            return Err(bad("the bus refused the authentication"));
        }
        stream.write_all(b"NEGOTIATE_UNIX_FD\r\n")?;
        if line(&mut stream)? != "AGREE_UNIX_FD" {
            return Err(bad("the bus does not pass descriptors"));
        }
        stream.write_all(b"BEGIN\r\n")?;
        let mut bus = Self {
            stream,
            serial: 0,
            fds: VecDeque::new(),
            pending: Vec::new(),
        };
        let serial = bus.next_serial();
        bus.stream.write_all(&hello(serial))?;
        bus.wait_for_reply(serial)?;
        Ok(bus)
    }

    fn next_serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1).max(1);
        self.serial
    }

    /// Asks for the sleep signal.
    ///
    /// # Errors
    ///
    /// The system's error, or `InvalidData` for an error reply.
    pub fn watch_sleep(&mut self) -> io::Result<()> {
        let serial = self.next_serial();
        self.stream.write_all(&add_match(serial))?;
        self.wait_for_reply(serial).map(|_| ())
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

    /// The next message that is not a reply, blocking.
    ///
    /// # Errors
    ///
    /// The system's error (a closed bus is `UnexpectedEof`), or `InvalidData`.
    pub fn next_event(&mut self) -> io::Result<Event> {
        let message = self.read_message()?;
        Ok(classify(&message))
    }

    fn wait_for_reply(&mut self, serial: u32) -> io::Result<Message> {
        loop {
            let message = self.read_message()?;
            if message.reply_serial == Some(serial) {
                return match message.kind {
                    Kind::MethodReturn => Ok(message),
                    _ => Err(bad("the bus answered with an error")),
                };
            }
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
/// sleeps only after the keys are gone); on `false` the lock is taken again.
///
/// # Errors
///
/// What ended the loop: the bus closed, or a call failed.
pub fn watch(bus: &mut Bus, mut wipe: impl FnMut()) -> io::Error {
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
                if lock.is_none() {
                    match bus.take_sleep_lock() {
                        Ok(fd) => lock = Some(fd),
                        Err(error) => return error,
                    }
                }
            }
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

    /// A method return to `to`, with the descriptor if there is one.
    fn reply(server: &mut UnixStream, to: u32, fd: Option<&OwnedFd>) {
        let mut fields = Writer(Vec::new());
        fields.align(8);
        fields.0.extend_from_slice(&[5, 1, b'u', 0]);
        fields.0.extend_from_slice(&to.to_le_bytes());
        if fd.is_some() {
            fields.align(8);
            fields.0.extend_from_slice(&[9, 1, b'u', 0]);
            fields.0.extend_from_slice(&1_u32.to_le_bytes());
            fields.align(8);
            fields.0.extend_from_slice(&[8, 1, b'g', 0, 1, b'h', 0]);
        }
        let mut m = vec![b'l', 2, 0, 1];
        m.extend_from_slice(&u32::from(fd.is_some()).wrapping_mul(4).to_le_bytes());
        m.extend_from_slice(&99_u32.to_le_bytes());
        m.extend_from_slice(&u32::try_from(fields.0.len()).expect("small").to_le_bytes());
        m.extend_from_slice(&fields.0);
        while m.len() % 8 != 0 {
            m.push(0);
        }
        if fd.is_some() {
            m.extend_from_slice(&0_u32.to_le_bytes());
        }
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

    /// A bus on the other end of a socket pair: the handshake, `Hello`, `AddMatch`, an `Inhibit`
    /// that returns the write end of a pipe, the sleep signal, and a check that the lock is still
    /// held when the wipe runs and released only after it.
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
            let mut first = [0_u8; 1];
            server.read_exact(&mut first).expect("nul");
            assert_eq!(line(&mut server).expect("auth"), "AUTH EXTERNAL 31303030");
            server.write_all(b"OK 00112233\r\n").expect("ok");
            assert_eq!(line(&mut server).expect("neg"), "NEGOTIATE_UNIX_FD");
            server.write_all(b"AGREE_UNIX_FD\r\n").expect("agree");
            assert_eq!(line(&mut server).expect("begin"), "BEGIN");
            let next_call = |server: &mut UnixStream| -> Message {
                let mut head = [0_u8; 16];
                server.read_exact(&mut head).expect("head");
                let total = message_len(&head).expect("len");
                let mut all = head.to_vec();
                all.resize(total, 0);
                server.read_exact(&mut all[16..]).expect("rest");
                parse(&all).expect("a call")
            };
            let hello = next_call(&mut server);
            assert_eq!(hello.member.as_deref(), Some("Hello"));
            reply(&mut server, hello.serial, None);
            let add = next_call(&mut server);
            assert_eq!(add.member.as_deref(), Some("AddMatch"));
            reply(&mut server, add.serial, None);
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
                    server.write_all(&signal(1)).expect("sleep");
                    // Held until the client lets go: end of file on the read end.
                    let mut byte = [0_u8; 1];
                    let n = read_end.read(&mut byte).expect("read");
                    assert_eq!(n, 0, "the lock is released");
                    released_after_wipe.store(wiped.load(Ordering::SeqCst), Ordering::SeqCst);
                    server.write_all(&signal(0)).expect("resume");
                } else {
                    watched = Some(read_end);
                }
            }
            drop(server);
            watched
        });
        let mut bus_client = Bus::over(client, 1000).expect("handshake");
        bus_client.watch_sleep().expect("match");
        let sleeps = std::cell::Cell::new(0);
        let error = watch(&mut bus_client, || {
            sleeps.set(sleeps.get() + 1);
            wiped.store(true, Ordering::SeqCst);
        });
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "the bus closed");
        assert_eq!(sleeps.get(), 1);
        assert!(
            released_after_wipe.load(Ordering::SeqCst),
            "the lock was released before the keys were wiped"
        );
        assert_eq!(locks.load(Ordering::SeqCst), 2, "taken again after resume");
        let _ = bus.join().expect("the bus thread");
    }
}

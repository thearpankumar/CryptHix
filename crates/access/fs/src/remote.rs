//! The vault across a process boundary: the mount process, which parses the kernel's protocol
//! and holds no key, reaches the vault through [`RemoteBackend`], and the key holder answers it
//! with [`serve`] over the vault's own backend (M-29, M-56, TB-13).
//!
//! The messages are those of [`crypthix_api::vault_channel`]: fixed, bounded and checked before
//! anything is allocated for what they bound. The bytes of a read and of a file being committed
//! travel as data frames and are read straight into protected memory (the mount process's
//! [`SecretBuf`]) or into the vault's own buffer (the key holder), never into a heap buffer here.
//!
//! The key holder trusts nothing the mount process sends: every path is the vault's to check, a
//! read and a listing are bounded by the message limits, and a commit is bounded by its
//! [`Limits`]: each read of it waits at most `pull_wait`, the whole commit (its change heads
//! included) ends by `commit_wait`, the heads take at most [`MAX_HEADS_BYTES`], and the content
//! pulled is at most `max_file` per file and `max_total` in all. A mount process that stops
//! answering, dribbles, or sends more fails the commit instead of holding the vault. The mount
//! process takes the key holder's answers as the vault's. A message that breaks the protocol, on
//! either side, closes the channel: nothing tries to find the next frame, and the mount then
//! answers every request with an input/output error.

use std::cell::Cell;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crypthix_api::vault_channel::{
    self as wire, Answer, Ask, DATA, Kind, MAX_ANSWER, MAX_ASK, MAX_CHANGES, MAX_CHILDREN, MAX_DATA,
};
use crypthix_crypto::secure_mem::SecretBuf;

use crate::backend::{Change, Child, FsBackend, NodeKind, Stat};
use crate::errno::Errno;

/// How long the key holder waits for the mount process to send a piece of a file it commits.
pub const PULL_WAIT: Duration = Duration::from_secs(30);
/// How long a whole commit may take, from its first change head to its last byte.
pub const COMMIT_WAIT: Duration = Duration::from_mins(10);
/// The most bytes of the change heads of one commit, as encoded: the mount process does not
/// send a commit over it, and the key holder refuses one.
pub const MAX_HEADS_BYTES: usize = 32 << 20;

/// What bounds one commit on the key holder's side.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest wait for one read of the channel.
    pub pull_wait: Duration,
    /// The longest a whole commit may take.
    pub commit_wait: Duration,
    /// The most bytes of one file.
    pub max_file: u64,
    /// The most bytes of all the files of one commit.
    pub max_total: u64,
}

/// The channel during a commit: every read waits at most `each` and ends by `deadline`.
#[derive(Clone, Copy)]
struct Timed<'s> {
    stream: &'s UnixStream,
    deadline: Instant,
    each: Duration,
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(self.each.min(left)))?;
        let mut stream = self.stream;
        stream.read(buf)
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Sends one message.
fn send(mut stream: &UnixStream, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| invalid())?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(body);
    stream.write_all(&frame)
}

/// Sends `bytes` as a data frame, from where they are.
fn send_data(mut stream: &UnixStream, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_DATA {
        return Err(invalid());
    }
    let len = u32::try_from(bytes.len() + 1).map_err(|_| invalid())?;
    let mut head = [0_u8; 5];
    head[..4].copy_from_slice(&len.to_be_bytes());
    head[4] = DATA;
    stream.write_all(&head)?;
    stream.write_all(bytes)
}

/// Reads a frame's length and tag: the tag and the length of the body after it.
fn recv_head(mut stream: impl Read) -> io::Result<(u8, usize)> {
    let mut head = [0_u8; 5];
    stream.read_exact(&mut head)?;
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    if len == 0 {
        return Err(invalid());
    }
    Ok((head[4], len - 1))
}

/// Reads the rest of a message whose head was read: the tag and the body, at most `max` bytes.
fn recv_body(mut stream: impl Read, tag: u8, len: usize, max: usize) -> io::Result<Vec<u8>> {
    if tag == DATA || len >= max {
        return Err(invalid());
    }
    let mut body = vec![0_u8; len + 1];
    body[0] = tag;
    stream.read_exact(&mut body[1..])?;
    Ok(body)
}

fn errno_of(code: i32) -> Errno {
    if (1..=4095).contains(&code) {
        Errno(code)
    } else {
        Errno::EIO
    }
}

const fn kind_to_wire(kind: NodeKind) -> Kind {
    match kind {
        NodeKind::Dir => Kind::Dir,
        NodeKind::Symlink => Kind::Symlink,
        NodeKind::File => Kind::File,
    }
}

const fn kind_from_wire(kind: Kind) -> NodeKind {
    match kind {
        Kind::Dir => NodeKind::Dir,
        Kind::Symlink => NodeKind::Symlink,
        Kind::File => NodeKind::File,
    }
}

/// The vault, as the mount process reaches it: every call is one exchange on the channel to the
/// key holder, one at a time.
pub struct RemoteBackend {
    // `None` once the channel broke: every later call is an input/output error.
    stream: Mutex<Option<UnixStream>>,
}

impl RemoteBackend {
    /// The vault behind `stream`, the mount process's end of the channel.
    #[must_use]
    pub const fn new(stream: UnixStream) -> Self {
        Self {
            stream: Mutex::new(Some(stream)),
        }
    }

    /// Runs one exchange. An error of the channel or of the protocol closes it for good.
    fn exchange<T>(
        &self,
        f: impl FnOnce(&UnixStream) -> Result<Result<T, Errno>, io::Error>,
    ) -> Result<T, Errno> {
        let mut guard = self.stream.lock().map_err(|_| Errno::EIO)?;
        let stream = guard.as_ref().ok_or(Errno::EIO)?;
        f(stream).unwrap_or_else(|_| {
            *guard = None;
            Err(Errno::EIO)
        })
    }

    fn ask(stream: &UnixStream, ask: &Ask) -> io::Result<Answer> {
        send(stream, &ask.encode().map_err(|_| invalid())?)?;
        let (tag, len) = recv_head(stream)?;
        Answer::decode(&recv_body(stream, tag, len, MAX_ANSWER)?).map_err(|_| invalid())
    }
}

/// An answer that is not the one asked for breaks the protocol, except a failure.
fn expect<T>(
    answer: Answer,
    pick: impl FnOnce(Answer) -> Option<T>,
) -> io::Result<Result<T, Errno>> {
    if let Answer::Failed(code) = answer {
        return Ok(Err(errno_of(code)));
    }
    pick(answer).map(Ok).ok_or_else(invalid)
}

impl FsBackend for RemoteBackend {
    fn generation(&self) -> Option<u64> {
        self.exchange(|s| {
            expect(Self::ask(s, &Ask::Generation)?, |a| match a {
                Answer::Generation(g) => Some(g),
                _ => None,
            })
        })
        .ok()
        .flatten()
    }

    fn stat(&self, path: &[u8]) -> Result<Option<Stat>, Errno> {
        let ask = Ask::Stat(path.to_vec());
        self.exchange(|s| {
            expect(Self::ask(s, &ask)?, |a| match a {
                Answer::Stat(stat) => Some(stat.map(|w| Stat {
                    kind: kind_from_wire(w.kind),
                    size: w.size,
                    secret: w.secret,
                    mode: w.mode,
                    mtime_ns: w.mtime_ns,
                })),
                _ => None,
            })
        })
    }

    fn children(&self, dir: &[u8], after: Option<&[u8]>, max: usize) -> Result<Vec<Child>, Errno> {
        // One answer carries at most `MAX_CHILDREN`: pages are asked for until `max` or the end.
        let mut all: Vec<Child> = Vec::new();
        let mut from = after.map(<[u8]>::to_vec);
        while all.len() < max {
            let want = (max - all.len()).min(MAX_CHILDREN);
            let ask = Ask::Children {
                dir: dir.to_vec(),
                after: from.clone(),
                max: u16::try_from(want).map_err(|_| Errno::EIO)?,
            };
            let page = self.exchange(|s| {
                expect(Self::ask(s, &ask)?, |a| match a {
                    Answer::Children(page) if page.len() <= want => Some(page),
                    _ => None,
                })
            })?;
            let done = page.len() < want;
            from = page.last().map(|(name, _)| name.clone());
            all.extend(page.into_iter().map(|(name, kind)| Child {
                name,
                kind: kind_from_wire(kind),
            }));
            if done {
                break;
            }
        }
        Ok(all)
    }

    fn read(&self, path: &[u8], offset: u64, len: usize) -> Result<SecretBuf, Errno> {
        let want = len.min(MAX_DATA);
        let ask = Ask::Read {
            path: path.to_vec(),
            offset,
            len: u32::try_from(want).map_err(|_| Errno::EINVAL)?,
        };
        self.exchange(|s| {
            send(s, &ask.encode().map_err(|_| invalid())?)?;
            let (tag, n) = recv_head(s)?;
            if tag != DATA {
                return expect(
                    Answer::decode(&recv_body(s, tag, n, MAX_ANSWER)?).map_err(|_| invalid())?,
                    |_| None,
                );
            }
            if n > want {
                return Err(invalid());
            }
            let Ok(mut buf) = SecretBuf::try_zeroed(n) else {
                // The bytes are still on the channel: it cannot be used again.
                return Err(io::ErrorKind::OutOfMemory.into());
            };
            let mut reader = s;
            reader.read_exact(buf.as_mut_slice())?;
            Ok(Ok(buf))
        })
    }

    fn readlink(&self, path: &[u8]) -> Result<Vec<u8>, Errno> {
        let ask = Ask::Readlink(path.to_vec());
        self.exchange(|s| {
            expect(Self::ask(s, &ask)?, |a| match a {
                Answer::Link(target) => Some(target),
                _ => None,
            })
        })
    }

    fn commit(&self, changes: Vec<Change<'_>>) -> Result<(), Errno> {
        if changes.len() > MAX_CHANGES {
            return Err(Errno::EIO);
        }
        let mut heads = Vec::with_capacity(changes.len());
        let mut contents: Vec<Option<Box<dyn Read + '_>>> = Vec::with_capacity(changes.len());
        for change in changes {
            let (head, content) = match change {
                Change::Put {
                    path,
                    secret,
                    mode,
                    mtime_ns,
                    content,
                } => (
                    wire::Change::Put {
                        path,
                        secret,
                        mode,
                        mtime_ns,
                    },
                    Some(content),
                ),
                Change::Retag {
                    path,
                    mode,
                    mtime_ns,
                } => (
                    wire::Change::Retag {
                        path,
                        mode,
                        mtime_ns,
                    },
                    None,
                ),
                Change::Mkdir(path) => (wire::Change::Mkdir(path), None),
                Change::Symlink { path, target } => (wire::Change::Symlink { path, target }, None),
                Change::Remove(path) => (wire::Change::Remove(path), None),
                Change::Rename { from, to } => (wire::Change::Rename { from, to }, None),
            };
            heads.push(head);
            contents.push(content);
        }
        let count = u32::try_from(heads.len()).map_err(|_| Errno::EIO)?;
        let heads = heads
            .into_iter()
            .map(|head| Ask::Change(head).encode())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Errno::EIO)?;
        // The key holder refuses heads over the limit by closing the channel: such a commit is
        // not sent, and the mount stays usable.
        if heads.iter().map(Vec::len).sum::<usize>() > MAX_HEADS_BYTES {
            return Err(Errno::EIO);
        }
        self.exchange(|s| {
            send(s, &Ask::Commit(count).encode().map_err(|_| invalid())?)?;
            for head in heads {
                send(s, &head)?;
            }
            let mut scratch: Option<SecretBuf> = None;
            loop {
                let (tag, n) = recv_head(s)?;
                match Answer::decode(&recv_body(s, tag, n, MAX_ANSWER)?).map_err(|_| invalid())? {
                    Answer::Done => return Ok(Ok(())),
                    Answer::Failed(code) => return Ok(Err(errno_of(code))),
                    Answer::Pull { index, len } => {
                        let source = usize::try_from(index)
                            .ok()
                            .and_then(|i| contents.get_mut(i))
                            .and_then(Option::as_mut)
                            .ok_or_else(invalid)?;
                        if scratch.is_none() {
                            scratch = Some(
                                SecretBuf::try_zeroed(MAX_DATA)
                                    .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?,
                            );
                        }
                        let buf = scratch.as_mut().ok_or_else(invalid)?.as_mut_slice();
                        let piece = &mut buf[..len as usize];
                        // A content that cannot be read cannot be sent: the channel closes and
                        // nothing of the commit lands.
                        let got = loop {
                            match source.read(piece) {
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                                other => break other?,
                            }
                        };
                        send_data(s, &piece[..got])?;
                    }
                    _ => return Err(invalid()),
                }
            }
        })
    }
}

/// A file's content as the vault reads it in the key holder: each read asks the mount process
/// for the next piece, with a bounded wait.
struct Pull<'s> {
    timed: Timed<'s>,
    index: u32,
    ended: bool,
    broken: &'s Cell<bool>,
    /// The bytes of this file so far, and the most it may have.
    file: u64,
    max_file: u64,
    /// The bytes of the commit's files so far, and the most they may have.
    total: &'s Cell<u64>,
    max_total: u64,
}

impl Read for Pull<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.ended || buf.is_empty() {
            return Ok(0);
        }
        if self.broken.get() {
            return Err(invalid());
        }
        let want = buf.len().min(MAX_DATA);
        let result = (|| {
            let ask = Answer::Pull {
                index: self.index,
                len: u32::try_from(want).map_err(|_| invalid())?,
            };
            send(self.timed.stream, &ask.encode().map_err(|_| invalid())?)?;
            let (tag, n) = recv_head(self.timed)?;
            if tag != DATA || n > want {
                return Err(invalid());
            }
            self.timed.read_exact(&mut buf[..n])?;
            self.file += n as u64;
            self.total.set(self.total.get() + n as u64);
            if self.file > self.max_file || self.total.get() > self.max_total {
                return Err(invalid());
            }
            Ok(n)
        })();
        match result {
            Ok(0) => {
                self.ended = true;
                Ok(0)
            }
            Ok(n) => Ok(n),
            Err(error) => {
                self.broken.set(true);
                Err(error)
            }
        }
    }
}

fn answer_of<T>(result: Result<T, Errno>, ok: impl FnOnce(T) -> Answer) -> Answer {
    match result {
        Ok(value) => ok(value),
        Err(errno) => Answer::Failed(errno_of(errno.0).0),
    }
}

/// Answers the mount process on `stream` from `backend` until the channel closes: the key
/// holder's side. A message that is not exactly one of the protocol ends it, and a commit is
/// bounded by `limits`.
///
/// # Errors
///
/// The channel's error, `TimedOut` for a commit past its wait, or `InvalidData` for a message
/// that breaks the protocol or a commit over a limit.
pub fn serve<B: FsBackend>(stream: &UnixStream, backend: &B, limits: &Limits) -> io::Result<()> {
    loop {
        let (tag, len) = match recv_head(stream) {
            Ok(head) => head,
            // The mount process let go between messages: the mount is over.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let ask = Ask::decode(&recv_body(stream, tag, len, MAX_ASK)?).map_err(|_| invalid())?;
        let answer = match ask {
            Ask::Generation => Answer::Generation(backend.generation()),
            Ask::Stat(path) => answer_of(backend.stat(&path), |stat| {
                Answer::Stat(stat.map(|s| wire::Stat {
                    kind: kind_to_wire(s.kind),
                    size: s.size,
                    secret: s.secret,
                    mode: s.mode,
                    mtime_ns: s.mtime_ns,
                }))
            }),
            Ask::Children { dir, after, max } => answer_of(
                backend.children(&dir, after.as_deref(), usize::from(max)),
                |page| {
                    Answer::Children(
                        page.into_iter()
                            .map(|c| (c.name, kind_to_wire(c.kind)))
                            .collect(),
                    )
                },
            ),
            Ask::Read { path, offset, len } => match backend.read(&path, offset, len as usize) {
                Ok(buf) if buf.len() <= len as usize => {
                    send_data(stream, buf.as_slice())?;
                    continue;
                }
                Ok(_) => Answer::Failed(Errno::EIO.0),
                Err(errno) => Answer::Failed(errno_of(errno.0).0),
            },
            Ask::Readlink(path) => answer_of(backend.readlink(&path), Answer::Link),
            Ask::Commit(count) => commit(stream, backend, count, limits)?,
            // A change outside a commit.
            Ask::Change(_) => return Err(invalid()),
        };
        let body = answer
            .encode()
            .or_else(|_| Answer::Failed(Errno::EIO.0).encode())
            .map_err(|_| invalid())?;
        send(stream, &body)?;
    }
}

/// Reads the `count` changes of a commit and commits them, pulling each file's content, all
/// within `limits`.
fn commit<B: FsBackend>(
    stream: &UnixStream,
    backend: &B,
    count: u32,
    limits: &Limits,
) -> io::Result<Answer> {
    let result = commit_within(stream, backend, count, limits);
    // Between messages the channel waits as long as the mount lasts.
    stream.set_read_timeout(None)?;
    result
}

fn commit_within<B: FsBackend>(
    stream: &UnixStream,
    backend: &B,
    count: u32,
    limits: &Limits,
) -> io::Result<Answer> {
    let timed = Timed {
        stream,
        deadline: Instant::now() + limits.commit_wait,
        each: limits.pull_wait,
    };
    let mut heads = Vec::new();
    let mut head_bytes = 0_usize;
    for _ in 0..count {
        let (tag, len) = recv_head(timed)?;
        head_bytes += len + 1;
        if head_bytes > MAX_HEADS_BYTES {
            return Err(invalid());
        }
        match Ask::decode(&recv_body(timed, tag, len, MAX_ASK)?).map_err(|_| invalid())? {
            Ask::Change(change) => heads.push(change),
            _ => return Err(invalid()),
        }
    }
    let broken = Cell::new(false);
    let total = Cell::new(0_u64);
    let mut changes = Vec::with_capacity(heads.len());
    for (index, head) in (0_u32..).zip(heads) {
        changes.push(match head {
            wire::Change::Put {
                path,
                secret,
                mode,
                mtime_ns,
            } => Change::Put {
                path,
                secret,
                mode,
                mtime_ns,
                content: Box::new(Pull {
                    timed,
                    index,
                    ended: false,
                    broken: &broken,
                    file: 0,
                    max_file: limits.max_file,
                    total: &total,
                    max_total: limits.max_total,
                }),
            },
            wire::Change::Retag {
                path,
                mode,
                mtime_ns,
            } => Change::Retag {
                path,
                mode,
                mtime_ns,
            },
            wire::Change::Mkdir(path) => Change::Mkdir(path),
            wire::Change::Symlink { path, target } => Change::Symlink { path, target },
            wire::Change::Remove(path) => Change::Remove(path),
            wire::Change::Rename { from, to } => Change::Rename { from, to },
        });
    }
    let result = backend.commit(changes);
    if broken.get() {
        // The channel is out of step: whatever the vault made of it, nothing more is said.
        return Err(invalid());
    }
    Ok(answer_of(result, |()| Answer::Done))
}

//! The messages between the mount process and the key holder (M-29, M-56, TB-13).
//!
//! The mount process parses the kernel's file-system protocol and holds no key; for every
//! `stat`, listing, ranged read, link and commit it asks the key holder in this fixed binary
//! form, on a socket pair of its own for each mount. The key holder never sees a request of the
//! kernel. Both directions are bounded and exact: a length that does not match, an unknown tag,
//! a flag that is not 0 or 1, or more than a limit is refused, and every limit is checked before
//! anything is allocated for what it bounds.
//!
//! A frame is a 4-byte big-endian length, a tag byte and the body; the length counts the tag.
//! The bytes of a read and of a file being committed travel as [`DATA`] frames, whose body is the
//! bytes themselves: the receiver reads them straight into protected memory, so they are never
//! decoded here.

use crate::internal::InternalError;

/// The longest path, in bytes (FS-71).
pub const MAX_PATH: usize = 4096;
/// The longest name of one entry, in bytes (FS-71).
pub const MAX_NAME: usize = 255;
/// The longest target of a link, in bytes (FS-73).
pub const MAX_TARGET: usize = 4096;
/// The most bytes of one [`DATA`] frame, and of one read.
pub const MAX_DATA: usize = 1 << 20;
/// The most children one listing answer carries.
pub const MAX_CHILDREN: usize = 4096;
/// The most changes of one commit.
pub const MAX_CHANGES: usize = 1 << 16;
/// The most bytes of a message the mount process sends, tag included ([`DATA`] excepted).
pub const MAX_ASK: usize = 16 * 1024;
/// The most bytes of a message the key holder sends, tag included ([`DATA`] excepted): a full
/// listing of names of the longest length fits.
pub const MAX_ANSWER: usize = 1 + 2 + MAX_CHILDREN * (1 + 1 + MAX_NAME);
/// The tag of a frame whose body is file bytes.
pub const DATA: u8 = 8;

/// What an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A regular file.
    File,
    /// A directory.
    Dir,
    /// A symbolic link.
    Symlink,
}

impl Kind {
    const fn code(self) -> u8 {
        match self {
            Kind::File => 0,
            Kind::Dir => 1,
            Kind::Symlink => 2,
        }
    }

    const fn from_code(code: u8) -> Result<Self, InternalError> {
        match code {
            0 => Ok(Kind::File),
            1 => Ok(Kind::Dir),
            2 => Ok(Kind::Symlink),
            _ => Err(InternalError),
        }
    }
}

/// What the vault says about one entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    /// What it is.
    pub kind: Kind,
    /// Its length.
    pub size: u64,
    /// Whether it is of the secret class.
    pub secret: bool,
    /// The stored mode, if any.
    pub mode: Option<u16>,
    /// The stored modification time in nanoseconds, if any.
    pub mtime_ns: Option<u64>,
}

/// One change of a commit, without the content of a file: that is pulled by the key holder as
/// [`DATA`] frames while the vault reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// A file; its content is pulled.
    Put {
        /// Its path.
        path: Vec<u8>,
        /// Whether it is of the secret class.
        secret: bool,
        /// The mode to store.
        mode: u16,
        /// The modification time to store.
        mtime_ns: u64,
    },
    /// The same content with another mode and time.
    Retag {
        /// Its path.
        path: Vec<u8>,
        /// The mode to store.
        mode: u16,
        /// The modification time to store.
        mtime_ns: u64,
    },
    /// A directory.
    Mkdir(Vec<u8>),
    /// A link.
    Symlink {
        /// Its path.
        path: Vec<u8>,
        /// Where it points.
        target: Vec<u8>,
    },
    /// A removal.
    Remove(Vec<u8>),
    /// A move.
    Rename {
        /// The old path.
        from: Vec<u8>,
        /// The new path.
        to: Vec<u8>,
    },
}

/// What the mount process asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// The vault's generation.
    Generation,
    /// The entry at a path.
    Stat(Vec<u8>),
    /// Up to `max` children of `dir` after `after`.
    Children {
        /// The directory.
        dir: Vec<u8>,
        /// The name to start after.
        after: Option<Vec<u8>>,
        /// At most [`MAX_CHILDREN`].
        max: u16,
    },
    /// Up to `len` bytes of a file at `offset`.
    Read {
        /// The file.
        path: Vec<u8>,
        /// Where.
        offset: u64,
        /// At most [`MAX_DATA`].
        len: u32,
    },
    /// Where a link points.
    Readlink(Vec<u8>),
    /// A commit of `count` changes, each sent next as a [`Ask::Change`].
    Commit(u32),
    /// One change of a commit.
    Change(Change),
}

/// What the key holder answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The vault's generation, if it has one.
    Generation(Option<u64>),
    /// The entry, if there is one.
    Stat(Option<Stat>),
    /// Children, in name order.
    Children(Vec<(Vec<u8>, Kind)>),
    /// A link's target.
    Link(Vec<u8>),
    /// The commit landed.
    Done,
    /// The error number of a failure (1 to 4095).
    Failed(i32),
    /// During a commit: up to `len` more bytes of the content of change `index`.
    Pull {
        /// The change.
        index: u32,
        /// At most [`MAX_DATA`].
        len: u32,
    },
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], InternalError> {
        if self.0.len() < n {
            return Err(InternalError);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, InternalError> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn flag(&mut self) -> Result<bool, InternalError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(InternalError),
        }
    }

    pub(crate) fn u16(&mut self) -> Result<u16, InternalError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| InternalError)?,
        ))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, InternalError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| InternalError)?,
        ))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, InternalError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| InternalError)?,
        ))
    }

    // The length is read and checked before the bytes are taken or copied.
    pub(crate) fn bytes(&mut self, max: usize) -> Result<Vec<u8>, InternalError> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(InternalError);
        }
        Ok(self.take(len)?.to_vec())
    }

    pub(crate) fn end(&self) -> Result<(), InternalError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(InternalError)
        }
    }
}

pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8], max: usize) -> Result<(), InternalError> {
    if bytes.len() > max {
        return Err(InternalError);
    }
    let len = u16::try_from(bytes.len()).map_err(|_| InternalError)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn finish(out: Vec<u8>, max: usize) -> Result<Vec<u8>, InternalError> {
    if out.len() > max {
        return Err(InternalError);
    }
    Ok(out)
}

impl Ask {
    /// The tag and the body.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for a value over a limit: nothing is written that the key holder would
    /// refuse.
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        let mut out = Vec::new();
        match self {
            Ask::Generation => out.push(1),
            Ask::Stat(path) => {
                out.push(2);
                put_bytes(&mut out, path, MAX_PATH)?;
            }
            Ask::Children { dir, after, max } => {
                if usize::from(*max) > MAX_CHILDREN {
                    return Err(InternalError);
                }
                out.push(3);
                put_bytes(&mut out, dir, MAX_PATH)?;
                out.push(u8::from(after.is_some()));
                if let Some(after) = after {
                    put_bytes(&mut out, after, MAX_NAME)?;
                }
                out.extend_from_slice(&max.to_be_bytes());
            }
            Ask::Read { path, offset, len } => {
                if *len as usize > MAX_DATA {
                    return Err(InternalError);
                }
                out.push(4);
                put_bytes(&mut out, path, MAX_PATH)?;
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&len.to_be_bytes());
            }
            Ask::Readlink(path) => {
                out.push(5);
                put_bytes(&mut out, path, MAX_PATH)?;
            }
            Ask::Commit(count) => {
                if *count as usize > MAX_CHANGES {
                    return Err(InternalError);
                }
                out.push(6);
                out.extend_from_slice(&count.to_be_bytes());
            }
            Ask::Change(change) => {
                out.push(7);
                encode_change(&mut out, change)?;
            }
        }
        finish(out, MAX_ASK)
    }

    /// Reads a message back.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for anything that is not exactly what [`encode`](Self::encode) writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        if bytes.len() > MAX_ASK {
            return Err(InternalError);
        }
        let mut r = Reader(bytes);
        let ask = match r.u8()? {
            1 => Ask::Generation,
            2 => Ask::Stat(r.bytes(MAX_PATH)?),
            3 => {
                let dir = r.bytes(MAX_PATH)?;
                let after = if r.flag()? {
                    Some(r.bytes(MAX_NAME)?)
                } else {
                    None
                };
                let max = r.u16()?;
                if usize::from(max) > MAX_CHILDREN {
                    return Err(InternalError);
                }
                Ask::Children { dir, after, max }
            }
            4 => {
                let path = r.bytes(MAX_PATH)?;
                let offset = r.u64()?;
                let len = r.u32()?;
                if len as usize > MAX_DATA {
                    return Err(InternalError);
                }
                Ask::Read { path, offset, len }
            }
            5 => Ask::Readlink(r.bytes(MAX_PATH)?),
            6 => {
                let count = r.u32()?;
                if count as usize > MAX_CHANGES {
                    return Err(InternalError);
                }
                Ask::Commit(count)
            }
            7 => Ask::Change(decode_change(&mut r)?),
            _ => return Err(InternalError),
        };
        r.end()?;
        Ok(ask)
    }
}

fn encode_change(out: &mut Vec<u8>, change: &Change) -> Result<(), InternalError> {
    match change {
        Change::Put {
            path,
            secret,
            mode,
            mtime_ns,
        } => {
            out.push(1);
            put_bytes(out, path, MAX_PATH)?;
            out.push(u8::from(*secret));
            out.extend_from_slice(&mode.to_be_bytes());
            out.extend_from_slice(&mtime_ns.to_be_bytes());
        }
        Change::Retag {
            path,
            mode,
            mtime_ns,
        } => {
            out.push(2);
            put_bytes(out, path, MAX_PATH)?;
            out.extend_from_slice(&mode.to_be_bytes());
            out.extend_from_slice(&mtime_ns.to_be_bytes());
        }
        Change::Mkdir(path) => {
            out.push(3);
            put_bytes(out, path, MAX_PATH)?;
        }
        Change::Symlink { path, target } => {
            out.push(4);
            put_bytes(out, path, MAX_PATH)?;
            put_bytes(out, target, MAX_TARGET)?;
        }
        Change::Remove(path) => {
            out.push(5);
            put_bytes(out, path, MAX_PATH)?;
        }
        Change::Rename { from, to } => {
            out.push(6);
            put_bytes(out, from, MAX_PATH)?;
            put_bytes(out, to, MAX_PATH)?;
        }
    }
    Ok(())
}

fn decode_change(r: &mut Reader<'_>) -> Result<Change, InternalError> {
    Ok(match r.u8()? {
        1 => Change::Put {
            path: r.bytes(MAX_PATH)?,
            secret: r.flag()?,
            mode: r.u16()?,
            mtime_ns: r.u64()?,
        },
        2 => Change::Retag {
            path: r.bytes(MAX_PATH)?,
            mode: r.u16()?,
            mtime_ns: r.u64()?,
        },
        3 => Change::Mkdir(r.bytes(MAX_PATH)?),
        4 => Change::Symlink {
            path: r.bytes(MAX_PATH)?,
            target: r.bytes(MAX_TARGET)?,
        },
        5 => Change::Remove(r.bytes(MAX_PATH)?),
        6 => Change::Rename {
            from: r.bytes(MAX_PATH)?,
            to: r.bytes(MAX_PATH)?,
        },
        _ => return Err(InternalError),
    })
}

fn put_option(out: &mut Vec<u8>, value: Option<&[u8]>) {
    out.push(u8::from(value.is_some()));
    if let Some(bytes) = value {
        out.extend_from_slice(bytes);
    }
}

impl Answer {
    /// The tag and the body.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for a value over a limit.
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        let mut out = Vec::new();
        match self {
            Answer::Generation(generation) => {
                out.push(1);
                put_option(
                    &mut out,
                    generation.map(u64::to_be_bytes).as_ref().map(|b| &b[..]),
                );
            }
            Answer::Stat(stat) => {
                out.push(2);
                out.push(u8::from(stat.is_some()));
                if let Some(stat) = stat {
                    out.push(stat.kind.code());
                    out.extend_from_slice(&stat.size.to_be_bytes());
                    out.push(u8::from(stat.secret));
                    put_option(
                        &mut out,
                        stat.mode.map(u16::to_be_bytes).as_ref().map(|b| &b[..]),
                    );
                    put_option(
                        &mut out,
                        stat.mtime_ns.map(u64::to_be_bytes).as_ref().map(|b| &b[..]),
                    );
                }
            }
            Answer::Children(children) => {
                if children.len() > MAX_CHILDREN {
                    return Err(InternalError);
                }
                out.push(3);
                let count = u16::try_from(children.len()).map_err(|_| InternalError)?;
                out.extend_from_slice(&count.to_be_bytes());
                for (name, kind) in children {
                    if name.is_empty() || name.len() > MAX_NAME {
                        return Err(InternalError);
                    }
                    out.push(kind.code());
                    out.push(u8::try_from(name.len()).map_err(|_| InternalError)?);
                    out.extend_from_slice(name);
                }
            }
            Answer::Link(target) => {
                out.push(4);
                put_bytes(&mut out, target, MAX_TARGET)?;
            }
            Answer::Done => out.push(5),
            Answer::Failed(errno) => {
                if !(1..=4095).contains(errno) {
                    return Err(InternalError);
                }
                out.push(6);
                out.extend_from_slice(&errno.to_be_bytes());
            }
            Answer::Pull { index, len } => {
                if *len as usize > MAX_DATA {
                    return Err(InternalError);
                }
                out.push(7);
                out.extend_from_slice(&index.to_be_bytes());
                out.extend_from_slice(&len.to_be_bytes());
            }
        }
        finish(out, MAX_ANSWER)
    }

    /// Reads a message back.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for anything that is not exactly what [`encode`](Self::encode) writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        if bytes.len() > MAX_ANSWER {
            return Err(InternalError);
        }
        let mut r = Reader(bytes);
        let answer = match r.u8()? {
            1 => Answer::Generation(if r.flag()? { Some(r.u64()?) } else { None }),
            2 => Answer::Stat(if r.flag()? {
                Some(Stat {
                    kind: Kind::from_code(r.u8()?)?,
                    size: r.u64()?,
                    secret: r.flag()?,
                    mode: if r.flag()? { Some(r.u16()?) } else { None },
                    mtime_ns: if r.flag()? { Some(r.u64()?) } else { None },
                })
            } else {
                None
            }),
            3 => {
                let count = usize::from(r.u16()?);
                if count > MAX_CHILDREN {
                    return Err(InternalError);
                }
                let mut children = Vec::with_capacity(count);
                for _ in 0..count {
                    let kind = Kind::from_code(r.u8()?)?;
                    let len = usize::from(r.u8()?);
                    if len == 0 {
                        return Err(InternalError);
                    }
                    children.push((r.take(len)?.to_vec(), kind));
                }
                Answer::Children(children)
            }
            4 => Answer::Link(r.bytes(MAX_TARGET)?),
            5 => Answer::Done,
            6 => {
                let errno = i32::from_be_bytes(r.take(4)?.try_into().map_err(|_| InternalError)?);
                if !(1..=4095).contains(&errno) {
                    return Err(InternalError);
                }
                Answer::Failed(errno)
            }
            7 => {
                let index = r.u32()?;
                let len = r.u32()?;
                if len as usize > MAX_DATA {
                    return Err(InternalError);
                }
                Answer::Pull { index, len }
            }
            _ => return Err(InternalError),
        };
        r.end()?;
        Ok(answer)
    }
}

/// The most bytes of a [`Question`].
pub const MAX_QUESTION: usize = 1 + 4 + 4 + 4 + 4 + 4 + 1 + 2 + MAX_PATH;
/// The most bytes of the reason in a [`Ruling::Refused`].
pub const MAX_REASON: usize = 1024;
/// The most bytes of a [`Ruling`].
pub const MAX_RULING: usize = 1 + 2 + MAX_REASON;
/// The highest operation code of a [`Question::Decide`].
pub const MAX_OP: u8 = 9;

/// What the mount process asks the decider, the one process that reads a caller's identity
/// from `/proc` (it holds no capability, the inspector opens the files that need one, and it
/// parses nothing of the kernel's protocol). A mount has a channel of its own to the decider, opened with
/// [`Question::Load`]; the other two questions are asked on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Question {
    /// Load the policy of `owner`'s vault for the channel that comes with this message.
    Load {
        /// The vault's owner.
        owner: u32,
    },
    /// May the process `pid`, of file-system user `uid` and group `gid`, do `op` to `path`?
    Decide {
        /// The calling process (thread) ID the kernel named.
        pid: u32,
        /// The user the kernel named.
        uid: u32,
        /// The group the kernel named.
        gid: u32,
        /// The operation, at most [`MAX_OP`].
        op: u8,
        /// The path in the vault.
        path: Vec<u8>,
        /// Whether the asker holds the request open for the user's answer: only then does an
        /// `ask` verdict open a prompt (A3). A request that cannot wait gets the answers that
        /// exist and opens nothing.
        wait: bool,
    },
    /// The class of `path`.
    Classify(Vec<u8>),
    /// What the mount saw in a write the process `pid` made to `path`: how many blocks of it
    /// there were, how many of those looked encrypted or compressed, and whether it replaced a
    /// known file format with none (A7). Numbers only, never a byte of the file. Only a write
    /// with something to report is sent.
    Observe {
        /// The writing process (thread) ID the kernel named.
        pid: u32,
        /// The user the kernel named.
        uid: u32,
        /// The group the kernel named.
        gid: u32,
        /// The blocks the write was cut into.
        blocks: u32,
        /// The blocks of high entropy, at most `blocks`.
        high: u32,
        /// Whether the write replaced a known format at the start of the file.
        format_changed: bool,
        /// The path in the vault.
        path: Vec<u8>,
    },
}

/// The decider's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ruling {
    /// The policy is loaded.
    Loaded,
    /// The policy cannot be loaded, and why.
    Refused(String),
    /// Allowed.
    Allow,
    /// To be asked about.
    Ask,
    /// Denied.
    Deny,
    /// An ordinary path.
    Ordinary,
    /// A secret path.
    Secret,
    /// An observation was taken in.
    Noted,
}

impl Question {
    /// The tag and the body.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for a value over a limit.
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        let mut out = Vec::new();
        match self {
            Question::Load { owner } => {
                out.push(1);
                out.extend_from_slice(&owner.to_be_bytes());
            }
            Question::Decide {
                pid,
                uid,
                gid,
                op,
                path,
                wait,
            } => {
                if *op > MAX_OP {
                    return Err(InternalError);
                }
                out.push(if *wait { 4 } else { 2 });
                out.extend_from_slice(&pid.to_be_bytes());
                out.extend_from_slice(&uid.to_be_bytes());
                out.extend_from_slice(&gid.to_be_bytes());
                out.push(*op);
                put_bytes(&mut out, path, MAX_PATH)?;
            }
            Question::Classify(path) => {
                out.push(3);
                put_bytes(&mut out, path, MAX_PATH)?;
            }
            Question::Observe {
                pid,
                uid,
                gid,
                blocks,
                high,
                format_changed,
                path,
            } => {
                if high > blocks {
                    return Err(InternalError);
                }
                out.push(5);
                for number in [pid, uid, gid, blocks, high] {
                    out.extend_from_slice(&number.to_be_bytes());
                }
                out.push(u8::from(*format_changed));
                put_bytes(&mut out, path, MAX_PATH)?;
            }
        }
        finish(out, MAX_QUESTION)
    }

    /// Reads a message back.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for anything that is not exactly what [`encode`](Self::encode) writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        if bytes.len() > MAX_QUESTION {
            return Err(InternalError);
        }
        let mut r = Reader(bytes);
        let question = match r.u8()? {
            1 => Question::Load { owner: r.u32()? },
            tag @ (2 | 4) => {
                let pid = r.u32()?;
                let uid = r.u32()?;
                let gid = r.u32()?;
                let op = r.u8()?;
                if op > MAX_OP {
                    return Err(InternalError);
                }
                Question::Decide {
                    pid,
                    uid,
                    gid,
                    op,
                    path: r.bytes(MAX_PATH)?,
                    wait: tag == 4,
                }
            }
            3 => Question::Classify(r.bytes(MAX_PATH)?),
            5 => {
                let (pid, uid, gid, blocks, high) =
                    (r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?);
                if high > blocks {
                    return Err(InternalError);
                }
                Question::Observe {
                    pid,
                    uid,
                    gid,
                    blocks,
                    high,
                    format_changed: r.flag()?,
                    path: r.bytes(MAX_PATH)?,
                }
            }
            _ => return Err(InternalError),
        };
        r.end()?;
        Ok(question)
    }
}

impl Ruling {
    /// The tag and the body.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for a reason over [`MAX_REASON`].
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        let mut out = Vec::new();
        match self {
            Ruling::Loaded => out.push(1),
            Ruling::Refused(why) => {
                out.push(2);
                put_bytes(&mut out, why.as_bytes(), MAX_REASON)?;
            }
            Ruling::Allow => out.push(3),
            Ruling::Ask => out.push(4),
            Ruling::Deny => out.push(5),
            Ruling::Ordinary => out.push(6),
            Ruling::Secret => out.push(7),
            Ruling::Noted => out.push(8),
        }
        finish(out, MAX_RULING)
    }

    /// Reads a message back.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for anything that is not exactly what [`encode`](Self::encode) writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        if bytes.len() > MAX_RULING {
            return Err(InternalError);
        }
        let mut r = Reader(bytes);
        let ruling = match r.u8()? {
            1 => Ruling::Loaded,
            2 => {
                Ruling::Refused(String::from_utf8(r.bytes(MAX_REASON)?).map_err(|_| InternalError)?)
            }
            3 => Ruling::Allow,
            4 => Ruling::Ask,
            5 => Ruling::Deny,
            6 => Ruling::Ordinary,
            7 => Ruling::Secret,
            8 => Ruling::Noted,
            _ => return Err(InternalError),
        };
        r.end()?;
        Ok(ruling)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asks() -> Vec<Ask> {
        vec![
            Ask::Generation,
            Ask::Stat(b"a/b".to_vec()),
            Ask::Stat(Vec::new()),
            Ask::Children {
                dir: b"d".to_vec(),
                after: Some(b"n".to_vec()),
                max: 4096,
            },
            Ask::Children {
                dir: Vec::new(),
                after: None,
                max: 0,
            },
            Ask::Read {
                path: b"f".to_vec(),
                offset: u64::MAX,
                len: 1 << 20,
            },
            Ask::Readlink(b"l".to_vec()),
            Ask::Commit(3),
            Ask::Change(Change::Put {
                path: b"f".to_vec(),
                secret: true,
                mode: 0o600,
                mtime_ns: 9,
            }),
            Ask::Change(Change::Retag {
                path: b"f".to_vec(),
                mode: 0o644,
                mtime_ns: 1,
            }),
            Ask::Change(Change::Mkdir(b"d".to_vec())),
            Ask::Change(Change::Symlink {
                path: vec![b'p'; MAX_PATH],
                target: vec![b't'; MAX_TARGET],
            }),
            Ask::Change(Change::Remove(b"r".to_vec())),
            Ask::Change(Change::Rename {
                from: vec![b'a'; MAX_PATH],
                to: vec![b'b'; MAX_PATH],
            }),
        ]
    }

    fn answers() -> Vec<Answer> {
        vec![
            Answer::Generation(Some(7)),
            Answer::Generation(None),
            Answer::Stat(None),
            Answer::Stat(Some(Stat {
                kind: Kind::Symlink,
                size: 3,
                secret: true,
                mode: Some(0o644),
                mtime_ns: None,
            })),
            Answer::Children(vec![
                (b"a".to_vec(), Kind::Dir),
                (b"b".to_vec(), Kind::File),
            ]),
            Answer::Children(
                (0..MAX_CHILDREN)
                    .map(|_| (vec![b'n'; MAX_NAME], Kind::File))
                    .collect(),
            ),
            Answer::Link(b"target".to_vec()),
            Answer::Done,
            Answer::Failed(2),
            Answer::Failed(4095),
            Answer::Pull {
                index: 1,
                len: 1 << 20,
            },
        ]
    }

    #[test]
    fn every_message_round_trips_and_fits_its_frame() {
        for ask in asks() {
            let bytes = ask.encode().expect("within the limits");
            assert!(bytes.len() <= MAX_ASK);
            assert_eq!(Ask::decode(&bytes), Ok(ask));
        }
        for answer in answers() {
            let bytes = answer.encode().expect("within the limits");
            assert!(bytes.len() <= MAX_ANSWER);
            assert_eq!(Answer::decode(&bytes), Ok(answer));
        }
    }

    #[test]
    fn a_message_of_any_other_shape_is_refused() {
        for ask in asks() {
            let good = ask.encode().expect("fits");
            for n in 0..good.len() {
                assert!(Ask::decode(&good[..n]).is_err(), "{ask:?} prefix {n}");
            }
            let mut long = good.clone();
            long.push(0);
            assert!(Ask::decode(&long).is_err(), "{ask:?} trailing byte");
        }
        for answer in answers() {
            let good = answer.encode().expect("fits");
            for n in 0..good.len().min(64) {
                assert!(Answer::decode(&good[..n]).is_err(), "{answer:?} prefix {n}");
            }
            let mut long = good.clone();
            long.push(0);
            assert!(Answer::decode(&long).is_err(), "{answer:?} trailing byte");
        }
        // The data tag is the transport's, never a message.
        assert!(Ask::decode(&[DATA]).is_err());
        assert!(Answer::decode(&[DATA]).is_err());
        assert!(Ask::decode(&[0]).is_err() && Answer::decode(&[0]).is_err());
    }

    #[test]
    fn every_limit_is_taken_at_its_value_and_refused_one_above() {
        let read = |len: u32| Ask::Read {
            path: b"f".to_vec(),
            offset: 0,
            len,
        };
        assert!(read(1 << 20).encode().is_ok());
        assert_eq!(read((1 << 20) + 1).encode(), Err(InternalError));
        let mut over = read(1 << 20).encode().expect("fits");
        let at = over.len() - 4;
        over[at..].copy_from_slice(&((1_u32 << 20) + 1).to_be_bytes());
        assert!(Ask::decode(&over).is_err());

        let children = |max: u16| Ask::Children {
            dir: Vec::new(),
            after: None,
            max,
        };
        assert!(children(4096).encode().is_ok());
        assert_eq!(children(4097).encode(), Err(InternalError));
        assert_eq!(Ask::Commit(1 << 16).encode().map(|b| b.len()), Ok(5));
        assert_eq!(Ask::Commit((1 << 16) + 1).encode(), Err(InternalError));
        assert_eq!(
            Ask::Stat(vec![b'a'; MAX_PATH + 1]).encode(),
            Err(InternalError)
        );
        let mut path = Ask::Stat(vec![b'a'; MAX_PATH]).encode().expect("fits");
        path[1..3].copy_from_slice(&u16::try_from(MAX_PATH + 1).expect("fits").to_be_bytes());
        path.push(b'a');
        assert!(Ask::decode(&path).is_err(), "a path one over the limit");

        let names = |count: usize| {
            Answer::Children((0..count).map(|_| (b"n".to_vec(), Kind::File)).collect())
        };
        assert!(names(MAX_CHILDREN).encode().is_ok());
        assert_eq!(names(MAX_CHILDREN + 1).encode(), Err(InternalError));
        let long_name = Answer::Children(vec![(vec![b'n'; MAX_NAME + 1], Kind::File)]);
        assert_eq!(long_name.encode(), Err(InternalError));
        assert_eq!(
            Answer::Children(vec![(Vec::new(), Kind::File)]).encode(),
            Err(InternalError)
        );
        for errno in [0, -1, 4096] {
            assert_eq!(Answer::Failed(errno).encode(), Err(InternalError));
        }
        let mut failed = Answer::Failed(4095).encode().expect("fits");
        failed[1..].copy_from_slice(&4096_i32.to_be_bytes());
        assert!(Answer::decode(&failed).is_err());
        assert_eq!(
            Answer::Pull {
                index: 0,
                len: (1 << 20) + 1
            }
            .encode(),
            Err(InternalError)
        );
    }

    #[test]
    fn a_flag_that_is_not_zero_or_one_and_an_unknown_kind_are_refused() {
        let mut put = Ask::Change(Change::Put {
            path: b"f".to_vec(),
            secret: false,
            mode: 0,
            mtime_ns: 0,
        })
        .encode()
        .expect("fits");
        put[5] = 2; // the secret flag, after the tags and the path
        assert!(Ask::decode(&put).is_err());
        let mut stat = Answer::Stat(Some(Stat {
            kind: Kind::File,
            size: 0,
            secret: false,
            mode: None,
            mtime_ns: None,
        }))
        .encode()
        .expect("fits");
        stat[2] = 3;
        assert!(Answer::decode(&stat).is_err());
    }

    #[test]
    fn an_observation_of_a_write_has_one_reading_and_its_limits() {
        let seen = Question::Observe {
            pid: 7,
            uid: 1000,
            gid: 100,
            blocks: u32::MAX,
            high: 3,
            format_changed: true,
            path: vec![b'a'; MAX_PATH],
        };
        let good = seen.encode().expect("fits");
        assert!(good.len() <= MAX_QUESTION);
        assert_eq!(Question::decode(&good).as_ref(), Ok(&seen));
        for n in 0..good.len().min(64) {
            assert!(Question::decode(&good[..n]).is_err(), "cut at {n}");
        }
        let mut long = good.clone();
        long.push(0);
        assert!(Question::decode(&long).is_err());
        // More high blocks than blocks cannot be true, and the flag is 0 or 1.
        let mut lie = Question::Observe {
            pid: 1,
            uid: 1,
            gid: 1,
            blocks: 2,
            high: 3,
            format_changed: false,
            path: Vec::new(),
        }
        .encode();
        assert!(lie.is_err(), "high over blocks is refused when written");
        let ok = Question::Observe {
            pid: 1,
            uid: 1,
            gid: 1,
            blocks: 3,
            high: 3,
            format_changed: false,
            path: Vec::new(),
        };
        lie = ok.encode();
        let mut bytes = lie.expect("fits");
        bytes[21] = 2;
        assert!(Question::decode(&bytes).is_err(), "a flag of 2");
        let mut bytes = ok.encode().expect("fits");
        bytes[13..17].copy_from_slice(&1_u32.to_be_bytes());
        assert!(
            Question::decode(&bytes).is_err(),
            "high over blocks is refused when read"
        );
        assert_eq!(
            Ruling::decode(&Ruling::Noted.encode().expect("fits")),
            Ok(Ruling::Noted)
        );
        assert!(Ruling::decode(&[8, 0]).is_err());
    }

    #[test]
    fn the_decider_messages_have_one_reading_and_their_limits() {
        let questions = [
            Question::Load { owner: 1000 },
            Question::Decide {
                pid: 7,
                uid: 1000,
                gid: 100,
                op: MAX_OP,
                path: vec![b'a'; MAX_PATH],
                wait: false,
            },
            Question::Decide {
                pid: 7,
                uid: 1000,
                gid: 100,
                op: 3,
                path: b"a".to_vec(),
                wait: true,
            },
            Question::Classify(Vec::new()),
        ];
        for question in questions {
            let good = question.encode().expect("fits");
            assert_eq!(Question::decode(&good).as_ref(), Ok(&question));
            for n in 0..good.len().min(64) {
                assert!(
                    Question::decode(&good[..n]).is_err(),
                    "{question:?} prefix {n}"
                );
            }
            let mut long = good.clone();
            long.push(0);
            assert!(
                Question::decode(&long).is_err(),
                "{question:?} trailing byte"
            );
        }
        let rulings = [
            Ruling::Loaded,
            Ruling::Refused("x".repeat(MAX_REASON)),
            Ruling::Allow,
            Ruling::Ask,
            Ruling::Deny,
            Ruling::Ordinary,
            Ruling::Secret,
        ];
        for ruling in rulings {
            let good = ruling.encode().expect("fits");
            assert_eq!(Ruling::decode(&good).as_ref(), Ok(&ruling));
            let mut long = good.clone();
            long.push(0);
            assert!(Ruling::decode(&long).is_err(), "{ruling:?} trailing byte");
        }
        let decide = |op| Question::Decide {
            pid: 1,
            uid: 1,
            gid: 1,
            op,
            path: Vec::new(),
            wait: false,
        };
        assert_eq!(decide(MAX_OP + 1).encode(), Err(InternalError));
        let mut over = decide(0).encode().expect("fits");
        over[13] = MAX_OP + 1;
        assert!(Question::decode(&over).is_err());
        assert_eq!(
            Question::Classify(vec![b'a'; MAX_PATH + 1]).encode(),
            Err(InternalError)
        );
        assert_eq!(
            Ruling::Refused("x".repeat(MAX_REASON + 1)).encode(),
            Err(InternalError)
        );
        assert!(
            Ruling::decode(&[2, 0, 1, 0xff]).is_err(),
            "a reason that is not UTF-8"
        );
        assert!(Ruling::decode(&[0]).is_err() && Ruling::decode(&[9]).is_err());
        assert!(Question::decode(&[0]).is_err() && Question::decode(&[4]).is_err());
    }
}

//! The question the mount asks about every request: may this caller do this to this path?
//!
//! The per-program policy engine (A2) answers it. The mount calls it on every request that
//! names a path, lookups, listings and attribute reads included (M-23), so a program that may
//! not read a secret file does not learn that it exists. This crate ships no implementation:
//! one that allows everything would turn the mount into a plain folder for every program of the
//! owner. The daemon's mount process implements it with `crypthix-policy`, and tests bring their
//! own.

/// Who is asking, as the kernel reported it for this request.
///
/// The process ID is the calling thread's ID, and can name a process that is gone or has
/// executed another program by the time it is looked at; resolving it to a program is the
/// identity item's work (T-03).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caller {
    /// The process (thread) ID.
    pub pid: u32,
    /// The user.
    pub uid: u32,
    /// The group.
    pub gid: u32,
}

impl Caller {
    /// The user ID the kernel puts in a request that no process asked for, when it puts one.
    pub const KERNEL_UID: u32 = u32::MAX;

    /// The caller of a request the kernel makes on its own: write-back of a mapped page and
    /// read-ahead carry no credentials, which the kernel reports as user 0 (measured in a
    /// kernel, with the process that called `msync` as the process) or as no user (T-03).
    /// It is served only on a handle that an allowed caller opened, as that caller (M-1: a
    /// handle stays bound to the identity that opened it).
    #[must_use]
    pub const fn kernel() -> Self {
        Self {
            pid: 0,
            uid: 0,
            gid: 0,
        }
    }

    /// Whether this is a request the kernel made on its own: user 0 or no user, with any
    /// process. The kernel keeps root and every user but the mount's owner out of the mount (no
    /// `allow_other`), so no program of any user sends such a request.
    #[must_use]
    pub fn is_kernel(&self) -> bool {
        self.uid == 0 || self.uid == Self::KERNEL_UID
    }
}

/// What the caller wants to do.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operation {
    /// Look the path up in its directory.
    Lookup,
    /// Read its attributes (`stat`).
    GetAttr,
    /// List the directory, or see this entry in the listing of its directory.
    List,
    /// Open or read the file.
    Read,
    /// Write, truncate or change the attributes of the file.
    Write,
    /// Make a file, directory or link at the path.
    Create,
    /// Remove the file, directory or link.
    Remove,
    /// Move an entry from or to the path.
    Rename,
    /// Read where a link points.
    ReadLink,
    /// Read an extended attribute, or the list of them.
    GetXattr,
}

/// The answer.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    /// Go ahead.
    Allow,
    /// Refuse.
    Deny,
    /// Ask the user. Only an open waits for the answer ([`Decision::decide_waiting`]); every
    /// other request of the kernel treats this as a refusal.
    Ask,
}

/// The class of a path that has no file yet.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PathClass {
    /// Ordinary: cached, mappable, compressed.
    Ordinary,
    /// Secret: direct I/O, no page cache, no shared mapping, cut in fixed steps, never reused
    /// (M-1, T-09).
    Secret,
}

/// The fewest bytes of a write the policy is told about (one entropy block at the least).
pub const OBSERVE_MIN: usize = 512;

/// How many bytes of a file's start [`Decision::format_of`] is given.
pub const OBSERVE_HEAD: usize = 16;

/// The policy, as the mount sees it.
pub trait Decision: Send + Sync {
    /// May `caller` do `operation` to `path` (relative to the vault root, `b""` for the root)?
    fn decide(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict;

    /// As [`decide`](Self::decide), for a request the mount holds open while the user answers a
    /// prompt (A3): an implementation that prompts waits here, for a bounded time, and returns
    /// `Ask` when none came. It is called with no lock of the mount held, so other requests are
    /// served meanwhile. The default does not wait.
    fn decide_waiting(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        self.decide(caller, path, operation)
    }

    /// A small code for what the first [`OBSERVE_HEAD`] bytes of a file are, so that the mount
    /// keeps the code of a file's start before it was changed and never the bytes (A7). 0 means
    /// nothing the policy knows. The default knows nothing.
    fn format_of(&self, _head: &[u8]) -> u8 {
        0
    }

    /// Tells the policy that `caller` wrote `data` at `offset` of the file at `path`, after the
    /// write was allowed and staged. `old_format` is the [`format_of`](Self::format_of) the
    /// file's start had before its first change since it was last committed, so a change of
    /// format shows even when the file was truncated first. Writes under [`OBSERVE_MIN`] bytes
    /// that follow one another are told together, as one run, when they reach it or the file is
    /// flushed or closed. It runs with no lock of the mount held and changes no verdict: the
    /// guard behind it only counts (A7). The default ignores it.
    fn observe_write(
        &self,
        _caller: &Caller,
        _path: &[u8],
        _offset: u64,
        _data: &[u8],
        _old_format: u8,
    ) {
    }

    /// What the mount saw in a write the caller made to `path`: how many blocks of it there
    /// were, how many looked encrypted or compressed and whether it replaced a known file format
    /// (A7). Numbers only. It is called on the policy's side of the mount, never on the mount's
    /// handler thread, and changes no verdict. The default ignores it.
    fn observe_content(
        &self,
        _caller: &Caller,
        _path: &[u8],
        _blocks: u32,
        _high: u32,
        _format_changed: bool,
    ) {
    }

    /// The class a new file at `path` gets. A file that exists keeps its stored class: it stays
    /// secret if it is, whatever this says.
    fn class_of(&self, path: &[u8]) -> PathClass;
}

impl<D: Decision + ?Sized> Decision for Box<D> {
    fn decide(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        (**self).decide(caller, path, operation)
    }

    fn decide_waiting(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        (**self).decide_waiting(caller, path, operation)
    }

    fn format_of(&self, head: &[u8]) -> u8 {
        (**self).format_of(head)
    }

    fn observe_write(
        &self,
        caller: &Caller,
        path: &[u8],
        offset: u64,
        data: &[u8],
        old_format: u8,
    ) {
        (**self).observe_write(caller, path, offset, data, old_format);
    }

    fn observe_content(
        &self,
        caller: &Caller,
        path: &[u8],
        blocks: u32,
        high: u32,
        format_changed: bool,
    ) {
        (**self).observe_content(caller, path, blocks, high, format_changed);
    }

    fn class_of(&self, path: &[u8]) -> PathClass {
        (**self).class_of(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Deny;

    impl Decision for Deny {
        fn decide(&self, _: &Caller, _: &[u8], _: Operation) -> Verdict {
            Verdict::Deny
        }

        fn class_of(&self, _: &[u8]) -> PathClass {
            PathClass::Secret
        }
    }

    #[test]
    fn a_boxed_decision_answers_as_the_one_inside_it() {
        let boxed: Box<dyn Decision> = Box::new(Deny);
        let who = Caller {
            pid: 1,
            uid: 2,
            gid: 3,
        };
        assert_eq!(boxed.decide(&who, b"a", Operation::Read), Verdict::Deny);
        assert_eq!(boxed.class_of(b"a"), PathClass::Secret);
    }
}

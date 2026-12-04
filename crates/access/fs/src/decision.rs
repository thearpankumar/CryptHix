//! The question the mount asks about every request: may this caller do this to this path?
//!
//! The per-program policy engine (A2) answers it. The mount calls it on every request that
//! names a path, lookups, listings and attribute reads included (M-23), so a program that may
//! not read a secret file does not learn that it exists. This crate ships no implementation:
//! one that allows everything would turn the mount into a plain folder for every program of the
//! owner. The daemon refuses to mount until the policy engine is wired in, and tests bring their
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
    /// Ask the user. A request of the kernel cannot wait for an answer, so the mount treats
    /// this as a refusal until prompts exist (A3).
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

/// The policy, as the mount sees it.
pub trait Decision: Send + Sync {
    /// May `caller` do `operation` to `path` (relative to the vault root, `b""` for the root)?
    fn decide(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict;

    /// The class a new file at `path` gets. A file that exists keeps its stored class: it stays
    /// secret if it is, whatever this says.
    fn class_of(&self, path: &[u8]) -> PathClass;
}

impl<D: Decision + ?Sized> Decision for Box<D> {
    fn decide(&self, caller: &Caller, path: &[u8], operation: Operation) -> Verdict {
        (**self).decide(caller, path, operation)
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

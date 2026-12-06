//! What a commit tells the genome log before its root is put (format spec 15, FS-87).

use crypthix_types::id::{Epoch, LogHead, ObjectId, RootSeq};

use crate::error::WriteError;

/// One version of an object that a commit made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MadeObject {
    /// The object, never a path (FS-84).
    pub object_id: ObjectId,
    /// The version the commit made.
    pub object_version: u64,
}

/// A rotation of the epoch KEK: the epoch before and the one after.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rotation {
    /// The epoch that was active.
    pub from: Epoch,
    /// The epoch that is active in the new root.
    pub to: Epoch,
}

/// What a commit did, as the log needs it.
#[derive(Clone, Copy, Debug)]
pub struct CommitFacts<'a> {
    /// The root the commit is about to put, which the entries belong to.
    pub root_seq: RootSeq,
    /// The versions the commit made, in the order its changes made them.
    pub objects: &'a [MadeObject],
    /// How many changes the caller gave (a rotation gives none).
    pub changes: u64,
    /// The rotation, if the commit is one.
    pub rotation: Option<Rotation>,
}

/// The genome log, as the writer sees it. It is called once, after every shard of the commit is
/// written and checked and before the root is put, so an append that fails leaves the old root
/// current and an append whose root is then lost leaves a segment no root names (FS-87).
pub trait CommitLog {
    /// Appends the entries for `facts` and returns the head of the log, which the root commits
    /// to (FS-85). The head must be beyond the base root's.
    ///
    /// # Errors
    ///
    /// [`WriteError::Log`] if the log refused or could not store the entries, or another
    /// [`WriteError`] to say why.
    fn append(&self, facts: &CommitFacts<'_>) -> Result<LogHead, WriteError>;
}

//! The result of resolving a caller.

use crate::identity::{LaunchFlags, Placement, ProgramId};

/// How much the daemon can vouch for an identity (M-13, M-20).
///
/// `Full` needs the root helper's exec-time record, which does not exist yet, so nothing in this
/// crate returns it: every identity is `Degraded`, read from `/proc` with the daemon's own rights
/// and best effort against a process that rewrites its environment after it started.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HardeningMode {
    /// BPF-LSM exec records are available.
    Full,
    /// Only `/proc` is read.
    Degraded,
}

/// A process in the chain above the caller.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ancestor {
    /// Its PID.
    pub pid: u32,
    /// Its start time in clock ticks.
    pub start_ticks: u64,
    /// Its program.
    pub program: ProgramId,
}

/// Whether the chain of ancestors reaches the top.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ancestry {
    /// The chain ends at PID 1 or a process with no parent.
    Complete,
    /// The chain was cut at the depth bound; a rule that looks for an ancestor must treat the
    /// rest as unknown.
    TooDeep,
    /// An ancestor could not be inspected; the rest is unknown.
    Unreadable,
}

/// Who is calling: everything the policy decides on.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProcessIdentity {
    /// The PID that was resolved.
    pub pid: u32,
    /// Its start time in clock ticks since boot; with the PID it names one process.
    pub start_ticks: u64,
    /// The executable's file and content hash.
    pub program: ProgramId,
    /// The executable's path as the kernel gives it, for display and for rules by path. Never an
    /// identity alone.
    pub exe_path: Vec<u8>,
    /// Whether the executable is owned by root and writable by no one else, which a rule by path
    /// needs (M-3: a binary in a user-writable place can be replaced).
    pub exe_protected: bool,
    /// Real, effective, saved and file-system user IDs.
    pub uids: [u32; 4],
    /// The cgroup (v2) path, if the process has one.
    pub cgroup: Option<String>,
    /// The parents, nearest first.
    pub ancestors: Vec<Ancestor>,
    /// Whether `ancestors` reaches the top.
    pub ancestry: Ancestry,
    /// The launch-environment check (M-17).
    pub launch: LaunchFlags,
    /// Whether it has a controlling terminal: a command typed in a shell has one, a program that
    /// an editor task or a package manager starts usually has none.
    pub has_tty: bool,
    /// Whether it lives in the daemon's namespaces.
    pub placement: Placement,
    /// How much the identity can be trusted.
    pub mode: HardeningMode,
}

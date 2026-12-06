//! The result of resolving a caller.

use crypthix_hardening::bpf::exec_check::RecordVerdict;

use crate::identity::{AgentEvidence, BinaryIntegrity, LaunchFlags, Placement, ProgramId};

/// How much the daemon can vouch for an identity (M-13, M-20).
///
/// `Full` needs the root helper's exec-time record of the process (M-20): made after the process
/// started, for the file its pinned executable is. The resolver gives it only when it is wired to a
/// helper and the record verifies; with no helper, no record, a stale record or a record for
/// another file, the identity is `Degraded`, read from `/proc` with the daemon's own rights and
/// best effort against a process that rewrites its environment after it started.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HardeningMode {
    /// BPF-LSM exec records are available.
    Full,
    /// Only `/proc` is read.
    Degraded,
}

/// A process in the chain above the caller, checked as the caller is: its launch and its
/// namespaces are read and read again at the end. A rule that matches through an ancestor must
/// refuse one whose launch is untrusted or that is not in the daemon's namespaces, as it refuses
/// such a caller, and treat the chain above it as unknown.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ancestor {
    /// Its PID.
    pub pid: u32,
    /// Its start time in clock ticks.
    pub start_ticks: u64,
    /// Its program.
    pub program: ProgramId,
    /// Its executable's path as the kernel gives it (agent matching reads it, M-4; never an
    /// identity alone).
    pub exe_path: Vec<u8>,
    /// Its launch-environment check (M-17).
    pub launch: LaunchFlags,
    /// Whether it lives in the daemon's namespaces.
    pub placement: Placement,
    /// What agent matching reads of it (M-4).
    pub evidence: AgentEvidence,
}

impl Ancestor {
    /// An ancestor of `program` at `exe_path`, in the host namespaces, with no launch flags and
    /// no agent evidence beyond its executable.
    #[must_use]
    pub fn new(pid: u32, start_ticks: u64, program: ProgramId, exe_path: Vec<u8>) -> Self {
        Self {
            pid,
            start_ticks,
            program,
            exe_path,
            launch: LaunchFlags::default(),
            placement: Placement::Host,
            evidence: AgentEvidence::default(),
        }
    }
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
///
/// The [`Resolver`](crate::identity::Resolver) is the only thing that should make one for a real
/// caller. [`ProcessIdentity::new`] exists for tests, benchmarks and fuzz targets of the rules,
/// which set the fields they need.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProcessIdentity {
    /// The process that was resolved: the thread group's PID, also when the caller was named by
    /// the TID of one of its threads.
    pub pid: u32,
    /// Its start time in clock ticks since boot; with the PID it names one process.
    pub start_ticks: u64,
    /// The executable's file and content hash.
    pub program: ProgramId,
    /// The executable's path as the kernel gives it, for display and for rules by path. Never an
    /// identity alone.
    pub exe_path: Vec<u8>,
    /// Whether the executable is owned by root and writable by no one else, on a file system the
    /// kernel keeps itself, which a rule by path needs (M-3: a binary in a user-writable place can
    /// be replaced, and a FUSE or network file system can show any owner).
    pub exe_protected: bool,
    /// What the kernel says about the executable's file: fs-verity and IMA (O5). No evidence
    /// for a file on a file system the kernel does not keep itself.
    pub integrity: BinaryIntegrity,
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
    /// What the root helper's exec-time record of the process showed (M-20): the reason for
    /// `mode`.
    pub exec_record: RecordVerdict,
    /// What agent matching reads of the caller itself (M-4); `cgroup` above is its `cgroup`.
    pub evidence: AgentEvidence,
}

impl ProcessIdentity {
    /// An identity of `program` at `exe_path`, in the host namespaces, from a terminal, with no
    /// ancestors, no launch flags and an executable that is not protected: the strictest
    /// starting point for a rule that asks for protection.
    #[must_use]
    pub fn new(program: ProgramId, exe_path: Vec<u8>) -> Self {
        Self {
            pid: 1,
            start_ticks: 1,
            program,
            exe_path,
            exe_protected: false,
            integrity: BinaryIntegrity::NONE,
            uids: [1000; 4],
            cgroup: None,
            ancestors: Vec::new(),
            ancestry: Ancestry::Complete,
            launch: LaunchFlags::none(),
            has_tty: true,
            placement: Placement::Host,
            mode: HardeningMode::Degraded,
            exec_record: RecordVerdict::Missing,
            evidence: AgentEvidence::default(),
        }
    }
}

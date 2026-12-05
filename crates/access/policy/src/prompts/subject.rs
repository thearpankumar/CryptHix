//! What a prompt is about: the resolved program, its process tree, the path and the operation.

/// The most ancestors a prompt shows: the limit of the log's deny summary, which names them.
pub use crypthix_log::MAX_TREE;
/// The longest path a prompt holds; a longer one is refused before it is kept.
pub const MAX_PROMPT_PATH: usize = 4096;

/// One ancestor of the asking program.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TreeMember {
    /// Hash of its executable.
    pub program: [u8; 32],
    /// Its process ID.
    pub pid: u32,
    /// Its start time in clock ticks, which with the PID names one process (a reused PID is
    /// another process): the decider compares it with the answerer's own family (R-51).
    pub start_ticks: u64,
}

/// The program, process tree, path and operation a prompt is about (A3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Subject {
    /// The human's user ID (the file-system user of the request).
    pub uid: u32,
    /// The process that asked.
    pub pid: u32,
    /// Its start time in clock ticks, which with the PID names one process.
    pub start_ticks: u64,
    /// Hash of its executable (`HashLabel::File`).
    pub program: [u8; 32],
    /// Its executable path as the kernel names it, for display.
    pub exe_path: Vec<u8>,
    /// Its ancestors, nearest first, at most [`MAX_TREE`].
    pub tree: Vec<TreeMember>,
    /// The path in the vault, normalised, as the decider received it.
    pub path: Vec<u8>,
    /// The operation's code on the decider's channel.
    pub operation: u8,
    /// For a secret read in a project that holds an agent's unreviewed changes (M-24), the
    /// changed files as one line for the prompt; empty otherwise. Not part of what names a prompt.
    pub changed: Vec<u8>,
}

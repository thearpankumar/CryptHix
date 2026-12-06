//! One place a copy may be, and the way to close it (A9).

/// The kind of leak a finding is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Category {
    /// Pages written to a swap area that is not encrypted.
    Swap,
    /// An editor set up to keep its swap, backup or undo files outside the vault.
    EditorSettings,
    /// A coding agent's transcripts and history outside the vault.
    AgentStore,
    /// Bytecode or build output of vault sources kept outside the vault.
    BuildCache,
    /// Copies in `/tmp` and the like.
    TempCopies,
}

/// One place a copy may be, and the way to close it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Finding {
    /// What kind of leak.
    pub category: Category,
    /// The place or tool, with no path inside a vault.
    pub subject: String,
    /// What is there: a size or a count.
    pub detail: String,
    /// What to do.
    pub fix: String,
}

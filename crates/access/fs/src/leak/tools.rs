//! For each tool that writes next to a file or outside the mount: what CryptHix does and why
//! (A9, M-27).

/// What is done about a tool's copies.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    /// The copy is made through the mount, so it is encrypted and has its file's class.
    InVault,
    /// The launcher points the tool at a place of its own.
    Redirect,
    /// Nothing can be done without breaking the tool; the user is told.
    Warn,
    /// The write is refused.
    Block,
}

/// One tool.
#[derive(Clone, Copy, Debug)]
pub struct Tool {
    /// The tool.
    pub name: &'static str,
    /// What it writes.
    pub writes: &'static str,
    /// What is done.
    pub action: Action,
    /// Why.
    pub why: &'static str,
}

/// The tools, in a fixed order.
pub const TOOLS: [Tool; 13] = [
    Tool {
        name: "Vim and Neovim",
        writes: "swap `.name.swp`, backup `name~`, undo `.name.un~` next to the file",
        action: Action::InVault,
        why: "the editor writes them through the mount, so they are encrypted and take the class of the file; refusing them would stop the editor from saving",
    },
    Tool {
        name: "Emacs",
        writes: "auto-save `#name#`, lock `.#name`, backup `name~` next to the file",
        action: Action::InVault,
        why: "written through the mount like the file; a lock is a link and a link is no copy of the contents",
    },
    Tool {
        name: "JetBrains IDEs",
        writes: "safe-write files `name___jb_tmp___`, `___jb_old___`, `___jb_bak___`",
        action: Action::InVault,
        why: "the IDE saves by writing a new file beside the old one; blocking them would break saving",
    },
    Tool {
        name: "LibreOffice and Kate",
        writes: "lock `.~lock.name#` and swap `.name.kate-swp`",
        action: Action::InVault,
        why: "they hold the document's name or content; inside the vault they are encrypted and take its class",
    },
    Tool {
        name: "patch, merge and diff tools",
        writes: "`name.orig`, `name.rej`, `name.bak`, `name.save`",
        action: Action::InVault,
        why: "a plain copy of the file; the copy takes the class of the file",
    },
    Tool {
        name: "Python",
        writes: "`__pycache__/name.cpython-XY.pyc` next to the source",
        action: Action::InVault,
        why: "bytecode holds the constants of the source; kept in the vault it is encrypted and takes the class of the source",
    },
    Tool {
        name: "a program with no right to a secret file",
        writes: "the swap or backup of that file",
        action: Action::Block,
        why: "the copy is judged by the rules of the file as well as its own, so a program refused the file is refused its copies",
    },
    Tool {
        name: "any tool that honours TMPDIR, started by `crypthix agent run`",
        writes: "temporary files",
        action: Action::Redirect,
        why: "the launcher gives the agent's tree a folder of its own that only the user can enter, when there is room for it; a path outside the vault is never rewritten for the tool itself",
    },
    Tool {
        name: "Python started with PYTHONPYCACHEPREFIX set outside the vault",
        writes: "bytecode of vault sources in a mirror tree",
        action: Action::Redirect,
        why: "`crypthix agent run` unsets it for the agent's tree and says so; outside an agent only `crypthix doctor leaks` reports it (python -I and -E ignore the variable)",
    },
    Tool {
        name: "Neovim with its default folders",
        writes: "swap, backup and undo files in the user's state folder, not next to the file",
        action: Action::Warn,
        why: "the files leave the vault; moving them is a setting of the editor (`directory`, `backupdir`, `undodir`), and the user decides",
    },
    Tool {
        name: "Visual Studio Code and JetBrains",
        writes: "hot-exit backups and local history in the editor's own folders",
        action: Action::Warn,
        why: "the editor's own folders are outside the vault and CryptHix does not rewrite them; turn the features off",
    },
    Tool {
        name: "coding agents (Claude Code, Codex)",
        writes: "transcripts, prompt history and tool results under the user's home",
        action: Action::Warn,
        why: "they are the agent's own files; an agent that sends content to its provider is out of reach, and a transcript outside the vault is plain text",
    },
    Tool {
        name: "anything that writes to /tmp",
        writes: "copies of files it was given",
        action: Action::Warn,
        why: "CryptHix cannot see a write outside the mount; `crypthix doctor leaks` counts what looks like a copy",
    },
];

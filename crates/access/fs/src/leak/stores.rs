//! Editors' and agents' own folders (A9, M-27, T-31, T-51).

use std::fs::{self, DirEntry};
use std::path::{Path, PathBuf};

use super::{Category, Finding, Scan, inside, read_text};

/// A coding agent's folders under the home.
#[derive(Clone, Copy, Debug)]
pub struct AgentStore {
    /// The name `crypthix agent run` knows the agent by.
    pub id: &'static str,
    /// The agent.
    pub agent: &'static str,
    /// The folders and files, relative to the home.
    pub places: &'static [&'static str],
    /// The fix.
    pub fix: &'static str,
}

/// The agents' stores.
pub const AGENT_STORES: [AgentStore; 4] = [
    AgentStore {
        id: "claude-code",
        agent: "Claude Code",
        places: &[
            ".claude/projects",
            ".claude/file-history",
            ".claude/history.jsonl",
            ".claude/paste-cache",
        ],
        fix: "Start it with `crypthix agent run claude-code` (it asks for the shortest clean-up \
              period), or delete the folder when a session ends: a transcript holds what the \
              agent read, tool results included.",
    },
    AgentStore {
        id: "codex",
        agent: "Codex",
        places: &[".codex/history.jsonl", ".codex/sessions"],
        fix: "Start it with `crypthix agent run codex` (history persistence off), or delete the \
              files when a session ends.",
    },
    AgentStore {
        id: "gemini",
        agent: "Gemini CLI",
        places: &[".gemini/tmp", ".gemini/history"],
        fix: "Delete the folders when a session ends, and start the tool with `crypthix agent run`.",
    },
    AgentStore {
        id: "continue",
        agent: "Continue",
        places: &[".continue/sessions"],
        fix: "Delete the folder when a session ends, and start the tool with `crypthix agent run`.",
    },
];

/// The most entries one measurement looks at.
pub const MEASURE_LIMIT: usize = 50_000;

/// What a measurement found.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Measured {
    /// The bytes of the files counted.
    pub bytes: u64,
    /// The files counted.
    pub files: usize,
    /// Whether the entry limit stopped the walk, so there is at least this much.
    pub truncated: bool,
}

impl Measured {
    /// The sum of two measurements.
    #[must_use]
    pub fn plus(self, other: Self) -> Self {
        Self {
            bytes: self.bytes.saturating_add(other.bytes),
            files: self.files.saturating_add(other.files),
            truncated: self.truncated || other.truncated,
        }
    }

    /// `3 files, 24 bytes`, or `at least 50000 files, 9 bytes` when the walk was cut short.
    #[must_use]
    pub fn text(&self) -> String {
        let more = if self.truncated { "at least " } else { "" };
        format!("{more}{}, {} bytes", files_text(self.files), self.bytes)
    }
}

/// The bytes and files under `path`, never following a link, looking at most `limit` entries:
/// what was counted before the limit is kept and the result says it was cut short.
#[must_use]
pub fn measure(path: &Path, limit: usize) -> Measured {
    let mut found = Measured::default();
    let Ok(meta) = fs::symlink_metadata(path) else {
        return found;
    };
    if meta.is_file() {
        found.files = 1;
        found.bytes = meta.len();
        return found;
    }
    let mut stack = vec![path.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if seen >= limit {
                found.truncated = true;
                return found;
            }
            seen += 1;
            count(&entry, &mut found, &mut stack);
        }
    }
    found
}

fn count(entry: &DirEntry, found: &mut Measured, stack: &mut Vec<PathBuf>) {
    // `DirEntry::metadata` does not follow a link.
    let Ok(meta) = entry.metadata() else {
        return;
    };
    if meta.is_dir() {
        stack.push(entry.path());
    } else if meta.is_file() {
        found.files += 1;
        found.bytes = found.bytes.saturating_add(meta.len());
    }
}

/// The measurements of every path, added.
#[must_use]
pub fn measure_all<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Measured {
    paths
        .into_iter()
        .map(|path| measure(path, MEASURE_LIMIT))
        .fold(Measured::default(), Measured::plus)
}

/// `1 file` or `3 files`.
#[must_use]
pub fn files_text(count: usize) -> String {
    if count == 1 {
        "1 file".to_owned()
    } else {
        format!("{count} files")
    }
}

/// The findings about editors.
#[must_use]
pub fn editor_findings(scan: &Scan<'_>) -> Vec<Finding> {
    let mut found = Vec::new();
    let home = scan.home;
    if !home.is_absolute() {
        return found;
    }
    for file in [
        ".vimrc",
        ".vim/vimrc",
        ".config/nvim/init.vim",
        ".config/nvim/init.lua",
    ] {
        let Some(text) = read_text(&home.join(file)) else {
            continue;
        };
        for option in vim_options_outside(&text) {
            found.push(Finding {
                category: Category::EditorSettings,
                subject: format!("Vim setting `{option}`"),
                detail: "points the editor's copies away from the file's own folder".to_owned(),
                fix: format!(
                    "Set `{option}` to `.` so the copies stay beside the file, inside the vault, \
                     or turn the feature off (`noswapfile`, `nobackup`, `noundofile`)."
                ),
            });
        }
    }
    let state = home.join(".local/state/nvim");
    let folders = ["swap", "backup", "undo"].map(|name| state.join(name));
    let neovim = measure_all(folders.iter().map(PathBuf::as_path));
    if neovim.files > 0 {
        found.push(Finding {
            category: Category::EditorSettings,
            subject: "Neovim swap, backup and undo folders".to_owned(),
            detail: format!("{}, outside the vault", neovim.text()),
            fix:
                "Set `directory`, `backupdir` and `undodir` to `.` (or turn them off), then delete \
                  the folders."
                    .to_owned(),
        });
    }
    for file in [".emacs", ".emacs.d/init.el", ".config/emacs/init.el"] {
        let Some(text) = read_text(&home.join(file)) else {
            continue;
        };
        for option in emacs_options_outside(&text) {
            found.push(Finding {
                category: Category::EditorSettings,
                subject: format!("Emacs setting `{option}`"),
                detail: "moves backups or auto-save files out of the file's folder".to_owned(),
                fix: format!(
                    "Remove `{option}` so Emacs keeps them beside the file, inside the vault."
                ),
            });
        }
    }
    let code = [
        ".config/Code/Backups",
        ".config/Code/User/History",
        ".config/Code - OSS/Backups",
    ]
    .map(|place| home.join(place));
    let code = measure_all(code.iter().map(PathBuf::as_path));
    if code.files > 0 {
        found.push(Finding {
            category: Category::EditorSettings,
            subject: "Visual Studio Code hot-exit backups and local history".to_owned(),
            detail: format!("{}, outside the vault", code.text()),
            fix: "Turn off `files.hotExit` and `workbench.localHistory.enabled`, then delete the \
                  folders."
                .to_owned(),
        });
    }
    let products: Vec<_> = fs::read_dir(home.join(".cache/JetBrains"))
        .into_iter()
        .flatten()
        .flatten()
        .take(64)
        .map(|product| product.path().join("LocalHistory"))
        .collect();
    let jetbrains = measure_all(products.iter().map(PathBuf::as_path));
    if jetbrains.files > 0 {
        found.push(Finding {
            category: Category::EditorSettings,
            subject: "JetBrains local history".to_owned(),
            detail: format!("{}, outside the vault", jetbrains.text()),
            fix:
                "Delete the `LocalHistory` folders of the IDEs; local history cannot be moved into \
                  a vault."
                    .to_owned(),
        });
    }
    found
}

/// The Emacs options that move backups or auto-save files, set on a line that is not a comment.
#[must_use]
pub fn emacs_options_outside(text: &str) -> Vec<&'static str> {
    ["backup-directory-alist", "auto-save-file-name-transforms"]
        .into_iter()
        .filter(|option| {
            text.lines()
                .any(|line| !line.trim_start().starts_with(';') && line.contains(option))
        })
        .collect()
}

/// The options among `directory`, `backupdir` and `undodir` that a vim script sets to a place
/// that is not the file's own folder.
#[must_use]
pub fn vim_options_outside(text: &str) -> Vec<&'static str> {
    const OPTIONS: [(&str, &str); 3] = [
        ("directory", "dir"),
        ("backupdir", "bdir"),
        ("undodir", "udir"),
    ];
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('"') || line.starts_with("--") {
            continue;
        }
        for (long, short) in OPTIONS {
            if found.contains(&long) {
                continue;
            }
            for name in [long, short] {
                let mut from = 0;
                while let Some(at) = line.get(from..).and_then(|rest| rest.find(name)) {
                    let start = from + at;
                    from = start + name.len();
                    let before = line.get(..start).and_then(|head| head.chars().next_back());
                    if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_') {
                        continue;
                    }
                    let rest = line.get(from..).unwrap_or_default().trim_start();
                    let rest = rest.trim_start_matches(['+', '^', '-']);
                    let Some(value) = rest.strip_prefix('=') else {
                        continue;
                    };
                    let value = value
                        .trim_start()
                        .trim_start_matches(['"', '\''])
                        .split(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                        .next()
                        .unwrap_or_default();
                    let own = value == "." || value.starts_with("./");
                    if !own && !found.contains(&long) {
                        found.push(long);
                    }
                }
            }
        }
    }
    found
}

/// The findings about agents.
#[must_use]
pub fn agent_findings(scan: &Scan<'_>) -> Vec<Finding> {
    let mut found = Vec::new();
    if !scan.home.is_absolute() {
        return found;
    }
    for store in AGENT_STORES {
        let measured = store_measure(store, scan.home, scan.vaults);
        if measured.files > 0 {
            found.push(Finding {
                category: Category::AgentStore,
                subject: format!("{} transcripts and history", store.agent),
                detail: format!("{}, outside the vault", measured.text()),
                fix: store.fix.to_owned(),
            });
        }
    }
    found
}

/// What an agent's store holds under `home`, leaving out the places inside a vault.
#[must_use]
pub fn store_measure(store: AgentStore, home: &Path, vaults: &[PathBuf]) -> Measured {
    let places: Vec<_> = store
        .places
        .iter()
        .map(|place| home.join(place))
        .filter(|path| !inside(vaults, path))
        .collect();
    measure_all(places.iter().map(PathBuf::as_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leak::test_tree::Tree;

    fn of(found: &[Finding], category: Category) -> Vec<&Finding> {
        found.iter().filter(|f| f.category == category).collect()
    }

    #[test]
    fn agent_transcripts_outside_the_vault_are_reported_with_size_and_a_fix() {
        let tree = Tree::new("agents");
        tree.file("home/.claude/projects/p/s.jsonl", 1000);
        tree.file("home/.claude/projects/p/t.jsonl", 24);
        tree.file("home/.codex/history.jsonl", 10);
        let found = tree.scan(&[], None);
        let stores = of(&found, Category::AgentStore);
        assert_eq!(stores.len(), 2, "{stores:?}");
        let claude = stores
            .iter()
            .find(|f| f.subject.contains("Claude"))
            .expect("claude");
        assert!(
            claude.detail.contains("1024 bytes") && claude.detail.contains("2 files"),
            "{}",
            claude.detail
        );
        assert!(claude.fix.contains("crypthix agent run"), "{}", claude.fix);
        // A home inside a vault keeps them inside.
        let inside_vault = tree.scan(&[tree.0.join("home")], None);
        assert_eq!(of(&inside_vault, Category::AgentStore).len(), 0);
    }

    #[test]
    fn editors_that_keep_copies_outside_the_vault_are_reported_and_the_safe_settings_are_not() {
        let tree = Tree::new("editors");
        tree.text(
            "home/.vimrc",
            "set directory=~/.vim/swap//\nset backupdir=.\n\" set undodir=/tmp\n",
        );
        tree.file("home/.local/state/nvim/swap/a.swp", 5);
        tree.text(
            "home/.emacs.d/init.el",
            "(setq backup-directory-alist '((\".\" . \"~/.bk\")))\n",
        );
        tree.file("home/.config/Code/Backups/w/f", 7);
        let found = tree.scan(&[], None);
        let editors = of(&found, Category::EditorSettings);
        let subjects: Vec<&str> = editors.iter().map(|f| f.subject.as_str()).collect();
        assert!(
            subjects
                .iter()
                .any(|s| s.contains("Vim") && s.contains("directory")),
            "{subjects:?}"
        );
        assert!(
            !subjects
                .iter()
                .any(|s| s.contains("backupdir") || s.contains("undodir")),
            "{subjects:?}"
        );
        assert!(
            subjects.iter().any(|s| s.contains("Neovim")),
            "{subjects:?}"
        );
        assert!(subjects.iter().any(|s| s.contains("Emacs")), "{subjects:?}");
        assert!(
            subjects.iter().any(|s| s.contains("Visual Studio Code")),
            "{subjects:?}"
        );
        assert!(editors.iter().all(|f| !f.fix.is_empty()));
        let calm = Tree::new("calm");
        calm.text(
            "home/.vimrc",
            "set noswapfile\nset nobackup\nset directory=.\nset undodir=./.undo\n",
        );
        assert_eq!(of(&calm.scan(&[], None), Category::EditorSettings).len(), 0);
    }

    #[test]
    fn a_vimrc_that_is_a_fifo_or_huge_never_hangs_or_fills_memory() {
        let tree = Tree::new("fifo");
        fs::create_dir_all(tree.0.join("home")).expect("home");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            tree.0.join("home/.vimrc"),
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("fifo");
        assert_eq!(tree.scan(&[], None).len(), 0);
        // A setting past the read bound is not seen, and one inside it is.
        let mut text = "\"".repeat(usize::try_from(super::super::MAX_TEXT).expect("fits"));
        text.push_str("\nset directory=/tmp\n");
        tree.text("home2/.vimrc", &text);
        assert!(vim_options_outside(&text).contains(&"directory"));
        assert_eq!(
            read_text(&tree.0.join("home2/.vimrc")).map(|t| t.len()),
            Some(1 << 20)
        );
    }

    #[test]
    fn the_scan_of_a_folder_counts_what_it_saw_and_says_when_the_bound_cut_it() {
        let tree = Tree::new("bound");
        for n in 0..40 {
            tree.file(&format!("home/.claude/projects/p/{n}.jsonl"), 1);
        }
        let folder = tree.0.join("home/.claude");
        // The folder holds 42 entries: `projects`, `p` and the 40 files. At the bound exactly
        // nothing is cut; one below it, the walk stops and says so.
        let exact = measure(&folder, 42);
        assert_eq!((exact.files, exact.bytes, exact.truncated), (40, 40, false));
        let cut = measure(&folder, 41);
        assert!(cut.truncated, "{cut:?}");
        assert!(cut.files > 0 && cut.files < 40, "{cut:?}");
        assert!(cut.text().starts_with("at least "), "{}", cut.text());
        let tiny = measure(&folder, 3);
        assert!(tiny.truncated && tiny.files <= 3);
        assert_eq!(measure(&tree.0.join("missing"), 10), Measured::default());
    }

    #[test]
    fn a_folder_of_exactly_the_bound_in_one_level_is_whole_and_one_more_is_cut() {
        let tree = Tree::new("flat");
        for n in 0..10 {
            tree.file(&format!("flat/{n}"), 2);
        }
        let flat = tree.0.join("flat");
        let whole = measure(&flat, 10);
        assert_eq!((whole.files, whole.bytes, whole.truncated), (10, 20, false));
        let cut = measure(&flat, 9);
        assert_eq!((cut.files, cut.bytes, cut.truncated), (9, 18, true));
        assert_eq!(measure(&flat, 0).files, 0);
        assert!(measure(&flat, 0).truncated);
    }

    #[test]
    fn a_huge_folder_is_reported_as_at_least_and_never_as_clean() {
        let tree = Tree::new("huge");
        for n in 0..30 {
            tree.file(&format!("home/.claude/projects/p/{n}.jsonl"), 1);
        }
        let store = AGENT_STORES[0];
        let measured = measure(&tree.0.join("home/.claude/projects"), 20);
        assert!(measured.truncated && measured.files > 0);
        // The same folder through the finding path, with the real bound, is whole.
        let whole = store_measure(store, &tree.0.join("home"), &[]);
        assert_eq!((whole.files, whole.truncated), (30, false));
        let vaults: Vec<PathBuf> = vec![tree.0.join("home")];
        assert_eq!(store_measure(store, &tree.0.join("home"), &vaults).files, 0);
    }
}

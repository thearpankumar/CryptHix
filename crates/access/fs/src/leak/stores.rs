//! Editors' and agents' own folders (A9, M-27, T-31, T-51).

use std::path::Path;

use super::{Category, Finding, Scan, inside};

/// A coding agent's folders under the home.
#[derive(Clone, Copy, Debug)]
pub struct AgentStore {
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
        agent: "Codex",
        places: &[".codex/history.jsonl", ".codex/sessions"],
        fix: "Start it with `crypthix agent run codex` (history persistence off), or delete the \
              files when a session ends.",
    },
    AgentStore {
        agent: "Gemini CLI",
        places: &[".gemini/tmp", ".gemini/history"],
        fix: "Delete the folders when a session ends, and start the tool with `crypthix agent run`.",
    },
    AgentStore {
        agent: "Continue",
        places: &[".continue/sessions"],
        fix: "Delete the folder when a session ends, and start the tool with `crypthix agent run`.",
    },
];

/// The most entries one measurement looks at.
pub const MEASURE_LIMIT: usize = 50_000;

/// The bytes and files under `path`, never following a link, at most `limit` entries.
#[must_use]
pub fn measure(path: &Path, limit: usize) -> (u64, usize) {
    let mut stack = vec![path.to_path_buf()];
    let (mut bytes, mut files) = (0u64, 0usize);
    let mut seen = 0usize;
    while let Some(next) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&next) else {
            continue;
        };
        if meta.is_dir() {
            let Ok(entries) = std::fs::read_dir(&next) else {
                continue;
            };
            for entry in entries.flatten() {
                seen += 1;
                if seen > limit {
                    return (bytes, files);
                }
                stack.push(entry.path());
            }
        } else if meta.is_file() {
            if files >= limit {
                return (bytes, files);
            }
            files += 1;
            bytes = bytes.saturating_add(meta.len());
        }
    }
    (bytes, files)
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
    for file in [
        ".vimrc",
        ".vim/vimrc",
        ".config/nvim/init.vim",
        ".config/nvim/init.lua",
    ] {
        let Ok(text) = std::fs::read_to_string(home.join(file)) else {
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
    let (bytes, files) = ["swap", "backup", "undo"]
        .iter()
        .map(|name| measure(&state.join(name), MEASURE_LIMIT))
        .fold((0u64, 0usize), |a, b| (a.0 + b.0, a.1 + b.1));
    if files > 0 {
        found.push(Finding {
            category: Category::EditorSettings,
            subject: "Neovim swap, backup and undo folders".to_owned(),
            detail: format!("{}, {bytes} bytes, outside the vault", files_text(files)),
            fix:
                "Set `directory`, `backupdir` and `undodir` to `.` (or turn them off), then delete \
                  the folders."
                    .to_owned(),
        });
    }
    for file in [".emacs", ".emacs.d/init.el", ".config/emacs/init.el"] {
        let Ok(text) = std::fs::read_to_string(home.join(file)) else {
            continue;
        };
        for option in ["backup-directory-alist", "auto-save-file-name-transforms"] {
            let live = text
                .lines()
                .any(|line| !line.trim_start().starts_with(';') && line.contains(option));
            if live {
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
    }
    let code = [
        ".config/Code/Backups",
        ".config/Code/User/History",
        ".config/Code - OSS/Backups",
    ];
    let (bytes, files) = code
        .iter()
        .map(|place| measure(&home.join(place), MEASURE_LIMIT))
        .fold((0u64, 0usize), |a, b| (a.0 + b.0, a.1 + b.1));
    if files > 0 {
        found.push(Finding {
            category: Category::EditorSettings,
            subject: "Visual Studio Code hot-exit backups and local history".to_owned(),
            detail: format!("{}, {bytes} bytes, outside the vault", files_text(files)),
            fix: "Turn off `files.hotExit` and `workbench.localHistory.enabled`, then delete the \
                  folders."
                .to_owned(),
        });
    }
    let (bytes, files) = std::fs::read_dir(home.join(".cache/JetBrains"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|product| measure(&product.path().join("LocalHistory"), MEASURE_LIMIT))
        .fold((0u64, 0usize), |a, b| (a.0 + b.0, a.1 + b.1));
    if files > 0 {
        found.push(Finding {
            category: Category::EditorSettings,
            subject: "JetBrains local history".to_owned(),
            detail: format!("{}, {bytes} bytes, outside the vault", files_text(files)),
            fix:
                "Delete the `LocalHistory` folders of the IDEs; local history cannot be moved into \
                  a vault."
                    .to_owned(),
        });
    }
    found
}

/// The options among `directory`, `backupdir` and `undodir` that a vim script sets to a place
/// that is not the file's own folder.
fn vim_options_outside(text: &str) -> Vec<&'static str> {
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
    for store in AGENT_STORES {
        let (mut bytes, mut files) = (0u64, 0usize);
        for place in store.places {
            let path = scan.home.join(place);
            if inside(scan.vaults, &path) {
                continue;
            }
            let (more_bytes, more_files) = measure(&path, MEASURE_LIMIT);
            bytes += more_bytes;
            files += more_files;
        }
        if files > 0 {
            found.push(Finding {
                category: Category::AgentStore,
                subject: format!("{} transcripts and history", store.agent),
                detail: format!("{}, {bytes} bytes, outside the vault", files_text(files)),
                fix: store.fix.to_owned(),
            });
        }
    }
    found
}

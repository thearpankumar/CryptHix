//! Where copies of protected files leak outside the vault, and what to do about each (A9, M-27).
//!
//! Everything here runs in the process of the user who asks (the command line) or in the
//! decider (a fixed set of questions about the machine, never about the user's home); nothing
//! here holds a key, reads the vault or opens a protected path. Each function takes the root of
//! the tree it inspects, so a test builds a small fake `/sys` and `/proc` and needs no device.
//!
//! A [`Finding`] names a place and a fix. It never carries a name or a byte of what the places
//! hold, and never a path inside a vault: a place that is counted (a `/tmp` with swap files in
//! it) is counted, not listed.

pub mod caches;
pub mod stores;
pub mod swap;
pub mod tools;

use std::path::{Path, PathBuf};

/// The kind of leak a finding is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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

/// What to look at.
pub struct Scan<'a> {
    /// The root of the tree that holds `proc` and `sys` (`/` on a machine).
    pub root: &'a Path,
    /// The user's home.
    pub home: &'a Path,
    /// Where the vaults are mounted.
    pub vaults: &'a [PathBuf],
    /// The folders that hold temporary files.
    pub tmp_dirs: &'a [PathBuf],
    /// `PYTHONPYCACHEPREFIX`, if set.
    pub pycache_prefix: Option<&'a Path>,
    /// Whether a file name is one a tool makes next to a protected file.
    pub is_shadow_name: &'a dyn Fn(&str) -> bool,
}

/// Whether `path` lies inside one of `vaults`.
#[must_use]
pub fn inside(vaults: &[PathBuf], path: &Path) -> bool {
    vaults.iter().any(|vault| path.starts_with(vault))
}

/// Every finding, in a fixed order.
#[must_use]
pub fn scan(scan: &Scan<'_>) -> Vec<Finding> {
    let mut found = swap::findings(scan.root);
    found.extend(stores::editor_findings(scan));
    found.extend(stores::agent_findings(scan));
    found.extend(caches::findings(scan));
    found
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    struct Tree(PathBuf);

    impl Tree {
        fn new(name: &str) -> Self {
            let base = std::env::var_os("CARGO_TARGET_TMPDIR")
                .map_or_else(std::env::temp_dir, PathBuf::from);
            let dir = base.join(format!("leak-scan-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("dir");
            Self(dir)
        }

        fn file(&self, relative: &str, bytes: usize) {
            let path = self.0.join(relative);
            fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
            fs::write(path, vec![b'x'; bytes]).expect("file");
        }

        fn text(&self, relative: &str, text: &str) {
            let path = self.0.join(relative);
            fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
            fs::write(path, text).expect("file");
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn shadow(name: &str) -> bool {
        name.contains(".sw") || name.contains('~') || name.contains(".bak")
    }

    fn run(tree: &Tree, vaults: &[PathBuf], prefix: Option<&Path>) -> Vec<Finding> {
        let home = tree.0.join("home");
        let tmp = vec![tree.0.join("tmp")];
        let scan_args = Scan {
            root: &tree.0,
            home: &home,
            vaults,
            tmp_dirs: &tmp,
            pycache_prefix: prefix,
            is_shadow_name: &shadow,
        };
        scan(&scan_args)
    }

    fn of(found: &[Finding], category: Category) -> Vec<&Finding> {
        found.iter().filter(|f| f.category == category).collect()
    }

    #[test]
    fn a_swap_area_that_is_not_encrypted_is_a_finding_with_a_fix() {
        let tree = Tree::new("swap");
        tree.text(
            "proc/swaps",
            "Filename Type Size Used Priority\n/dev/dm-1 partition 100 0 -2\n/dev/sda2 partition 200 0 -3\n/dev/dm-7 partition 300 0 -4\n/dev/zram0 partition 400 0 100\n",
        );
        tree.text("sys/block/dm-1/dm/uuid", "CRYPT-LUKS2-aa-swap\n");
        tree.text("sys/block/dm-7/dm/uuid", "mystery\n");
        let found = run(&tree, &[], None);
        let swaps = of(&found, Category::Swap);
        assert_eq!(swaps.len(), 2, "{swaps:?}");
        assert!(swaps[0].subject.contains("/dev/sda2"));
        assert!(swaps[0].fix.contains("encrypt"), "{}", swaps[0].fix);
        assert!(swaps[1].subject.contains("/dev/dm-7"));
        assert!(
            swaps[1].detail.contains("could not tell"),
            "{}",
            swaps[1].detail
        );
        assert_eq!(run(&Tree::new("noswaps"), &[], None).len(), 0);
    }

    #[test]
    fn agent_transcripts_outside_the_vault_are_reported_with_size_and_a_fix() {
        let tree = Tree::new("agents");
        tree.file("home/.claude/projects/p/s.jsonl", 1000);
        tree.file("home/.claude/projects/p/t.jsonl", 24);
        tree.file("home/.codex/history.jsonl", 10);
        let found = run(&tree, &[], None);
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
        let inside_vault = run(&tree, &[tree.0.join("home")], None);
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
        let found = run(&tree, &[], None);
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
        assert_eq!(
            of(&run(&calm, &[], None), Category::EditorSettings).len(),
            0
        );
    }

    #[test]
    fn bytecode_and_temp_copies_of_vault_files_are_counted_and_never_named() {
        let tree = Tree::new("caches");
        let vault = tree.0.join("mnt/vault");
        let mirrored = vault.strip_prefix("/").expect("absolute");
        tree.file(
            &format!(
                "pyc/{}/app/__pycache__/m.cpython-312.pyc",
                mirrored.display()
            ),
            30,
        );
        tree.file("pycother/elsewhere/m.pyc", 30);
        tree.file("tmp/.secret-name.txt.swp", 11);
        tree.file("tmp/passwords.bak", 4);
        tree.file("tmp/plain.txt", 99);
        let vaults = [vault.clone()];
        let prefix = tree.0.join("pyc");
        let found = run(&tree, &vaults, Some(&prefix));
        let cache = of(&found, Category::BuildCache);
        assert_eq!(cache.len(), 1, "{cache:?}");
        assert!(cache[0].detail.contains("1 file"), "{}", cache[0].detail);
        assert!(cache[0].fix.contains("PYTHONPYCACHEPREFIX"));
        let temp = of(&found, Category::TempCopies);
        assert_eq!(temp.len(), 1, "{temp:?}");
        assert!(
            temp[0].detail.contains("2 files") && temp[0].detail.contains("15 bytes"),
            "{}",
            temp[0].detail
        );
        let other = tree.0.join("pycother");
        let none = run(&tree, &vaults, Some(&other));
        assert_eq!(of(&none, Category::BuildCache).len(), 0);
        // Nothing a finding says holds a name from the temp folder or a vault path.
        for finding in &found {
            let text = format!("{} {} {}", finding.subject, finding.detail, finding.fix);
            for secret in ["secret-name", "passwords", "mnt/vault", "plain.txt"] {
                assert!(!text.contains(secret), "{text}");
            }
        }
    }

    #[test]
    fn the_scan_of_a_huge_folder_stops_at_its_bound() {
        let tree = Tree::new("bound");
        for n in 0..40 {
            tree.file(&format!("home/.claude/projects/p/{n}.jsonl"), 1);
        }
        let (bytes, files) = stores::measure(&tree.0.join("home/.claude"), 10);
        assert!(files <= 10 && bytes <= 10, "{files} {bytes}");
        let (_, none) = stores::measure(&tree.0.join("missing"), 10);
        assert_eq!(none, 0);
    }

    #[test]
    fn every_tool_row_has_a_reason_and_the_table_names_each_kind_of_action() {
        assert!(tools::TOOLS.len() >= 8);
        for tool in tools::TOOLS {
            assert!(
                !tool.why.is_empty() && !tool.writes.is_empty(),
                "{}",
                tool.name
            );
        }
        for action in [
            tools::Action::InVault,
            tools::Action::Redirect,
            tools::Action::Warn,
        ] {
            assert!(
                tools::TOOLS.iter().any(|t| t.action == action),
                "{action:?}"
            );
        }
    }
}

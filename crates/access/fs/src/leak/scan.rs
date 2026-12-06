//! The whole scan: every finding of every kind, in a fixed order (A9).

use std::path::{Component, Path, PathBuf};

use super::{Finding, caches, stores, swap};

/// What to look at.
pub struct Scan<'a> {
    /// The root of the tree that holds `proc` and `sys` (`/` on a machine).
    pub root: &'a Path,
    /// The user's home. A home that is empty or not absolute is not scanned.
    pub home: &'a Path,
    /// Where the vaults are mounted.
    pub vaults: &'a [PathBuf],
    /// The folders that hold temporary files.
    pub tmp_dirs: &'a [PathBuf],
    /// `PYTHONPYCACHEPREFIX`, if set.
    pub pycache_prefix: Option<&'a Path>,
    /// The folders the user's environment names for build output and compiler caches
    /// (`CARGO_TARGET_DIR`, `CCACHE_DIR`). Only absolute ones are looked at.
    pub build_dirs: &'a [PathBuf],
    /// Whether a file name is one a tool makes next to a protected file.
    pub is_shadow_name: &'a dyn Fn(&str) -> bool,
}

/// Whether `path` lies inside one of `vaults`. A path that is not absolute, or that has a `..`
/// in it, is never inside: it is read as the safe answer, "outside", since a path that climbs out
/// of a vault and back is not told apart from one that stays (T-190).
#[must_use]
pub fn inside(vaults: &[PathBuf], path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
        && vaults.iter().any(|vault| path.starts_with(vault))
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
    use std::path::Path;

    use super::*;
    use crate::leak::Category;
    use crate::leak::test_tree::Tree;

    fn of(found: &[Finding], category: Category) -> Vec<&Finding> {
        found.iter().filter(|f| f.category == category).collect()
    }

    #[test]
    fn a_path_inside_a_vault_is_told_by_its_whole_name_and_a_climbing_or_relative_one_is_outside() {
        let vaults = [PathBuf::from("/mnt/vault")];
        assert!(inside(&vaults, Path::new("/mnt/vault")));
        assert!(inside(&vaults, Path::new("/mnt/vault/a/b")));
        assert!(!inside(&vaults, Path::new("/mnt/vault2/a")));
        assert!(!inside(&vaults, Path::new("/mnt/vault/../out")));
        assert!(!inside(&vaults, Path::new("/mnt/vault/a/../../out")));
        assert!(!inside(&vaults, Path::new("mnt/vault/a")));
        assert!(!inside(&vaults, Path::new("")));
        assert!(!inside(&[], Path::new("/mnt/vault")));
    }

    #[test]
    fn a_finding_never_holds_a_name_from_a_temp_folder_or_a_vault_path() {
        let tree = Tree::new("names");
        let vault = tree.0.join("mnt/vault");
        tree.file("tmp/.secret-name.txt.swp", 11);
        tree.file("tmp/passwords.bak", 4);
        tree.file("home/.claude/projects/p/s.jsonl", 10);
        let found = tree.scan(&[vault], None);
        assert_eq!(of(&found, Category::TempCopies).len(), 1);
        for finding in &found {
            let text = format!("{} {} {}", finding.subject, finding.detail, finding.fix);
            for marker in ["secret-name", "passwords", "mnt/vault"] {
                assert!(!text.contains(marker), "{text}");
            }
        }
    }
}

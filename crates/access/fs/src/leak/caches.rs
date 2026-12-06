//! Bytecode, build output and temporary copies outside the vault (A9, M-27, T-70).

use super::stores::{MEASURE_LIMIT, Measured, measure, measure_all};
use std::path::PathBuf;

use super::{Category, Finding, Scan, inside};

/// The most names one temporary folder is read for.
pub const TMP_LIMIT: usize = 10_000;

/// The findings about caches and temporary folders.
#[must_use]
pub fn findings(scan: &Scan<'_>) -> Vec<Finding> {
    findings_bounded(scan, TMP_LIMIT)
}

fn findings_bounded(scan: &Scan<'_>, tmp_limit: usize) -> Vec<Finding> {
    let mut found = Vec::new();
    if let Some(prefix) = scan.pycache_prefix
        && !inside(scan.vaults, prefix)
        && prefix.is_absolute()
    {
        // The mirror tree holds each directory under its full path.
        let measured = scan
            .vaults
            .iter()
            .map(|vault| {
                let relative = vault.strip_prefix("/").unwrap_or(vault);
                measure(&prefix.join(relative), MEASURE_LIMIT)
            })
            .fold(Measured::default(), Measured::plus);
        if measured.files > 0 {
            found.push(Finding {
                category: Category::BuildCache,
                subject: "Python bytecode mirror outside the vault".to_owned(),
                detail: format!("{}, of sources in a vault", measured.text()),
                fix: "Unset PYTHONPYCACHEPREFIX for work in a vault (the default keeps \
                      `__pycache__` beside the source, inside the vault) and delete the mirror \
                      folder of the vault."
                    .to_owned(),
            });
        }
    }
    found.extend(build_output(scan));
    let (mut bytes, mut files) = (0u64, 0usize);
    for dir in scan.tmp_dirs.iter().filter(|dir| !inside(scan.vaults, dir)) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(tmp_limit) {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.is_file() && (scan.is_shadow_name)(name) {
                files += 1;
                bytes += meta.len();
            }
        }
    }
    if files > 0 {
        found.push(Finding {
            category: Category::TempCopies,
            subject: "temporary folders".to_owned(),
            detail: format!(
                "{}, {bytes} bytes, named like a tool's copy of a file",
                super::stores::files_text(files)
            ),
            fix: "Delete them. Start agents with `crypthix agent run`, which gives the tree a \
                  temporary folder of its own, and keep editors' temporary folders off /tmp."
                .to_owned(),
        });
    }
    found
}

/// Build output and compiler caches outside the vault, looked at only when a vault is mounted:
/// what the environment names (`CARGO_TARGET_DIR`, `CCACHE_DIR`) and the default folder of
/// `ccache`. Compiled output holds the strings and paths of the code it was built from, and a
/// compiler cache holds the preprocessed source itself. Which of it came from a vault is not
/// told, so the finding says "may hold"; what is inside the vault is encrypted and not looked at
/// (A9, M-27, T-70).
fn build_output(scan: &Scan<'_>) -> Option<Finding> {
    if scan.vaults.is_empty() {
        return None;
    }
    let mut places: Vec<PathBuf> = scan
        .build_dirs
        .iter()
        .filter(|dir| dir.is_absolute() && !inside(scan.vaults, dir))
        .cloned()
        .collect();
    if scan.home.is_absolute() {
        places.extend([scan.home.join(".cache/ccache"), scan.home.join(".ccache")]);
    }
    places.retain(|dir| !inside(scan.vaults, dir));
    let measured = measure_all(places.iter().map(PathBuf::as_path));
    (measured.files > 0).then(|| Finding {
        category: Category::BuildCache,
        subject: "build output or compiler cache outside the vault".to_owned(),
        detail: format!("{}, may hold code built from a vault", measured.text()),
        fix: "Point CARGO_TARGET_DIR and the like at a folder inside the vault, and empty \
              CCACHE_DIR or turn ccache off for work in a vault; delete the folders when the \
              work is done."
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::leak::test_tree::Tree;

    fn of(found: &[Finding], category: Category) -> Vec<&Finding> {
        found.iter().filter(|f| f.category == category).collect()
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
        let found = tree.scan(&vaults, Some(&prefix));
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
        let none = tree.scan(&vaults, Some(&other));
        assert_eq!(of(&none, Category::BuildCache).len(), 0);
        // A prefix that climbs out of the vault and back is outside it, so its bytecode shows.
        tree.file("mnt/vault/keep", 1);
        let climbing = vault.join("..").join("..").join("pyc");
        let seen = tree.scan(&vaults, Some(&climbing));
        assert_eq!(of(&seen, Category::BuildCache).len(), 1, "{seen:?}");
    }

    #[test]
    fn build_output_outside_a_mounted_vault_is_reported_and_counted_and_never_named() {
        let tree = Tree::new("builds");
        tree.file("out/target/debug/app", 40);
        tree.file("home/.cache/ccache/0/1", 8);
        let vault = tree.0.join("mnt/vault");
        tree.file("mnt/vault/target/debug/app", 1);
        let home = tree.0.join("home");
        let dirs = vec![
            tree.0.join("out/target"),
            vault.join("target"),
            PathBuf::from("relative/target"),
        ];
        let scan = Scan {
            root: &tree.0,
            home: &home,
            vaults: std::slice::from_ref(&vault),
            tmp_dirs: &[],
            pycache_prefix: None,
            build_dirs: &dirs,
            is_shadow_name: &|_| false,
        };
        let found = findings(&scan);
        let build = of(&found, Category::BuildCache);
        assert_eq!(build.len(), 1, "{build:?}");
        assert!(
            build[0].detail.contains("2 files, 48 bytes"),
            "{}",
            build[0].detail
        );
        assert!(!build[0].detail.contains("out/target"));
        // No vault mounted: no leak to speak of, so nothing is said.
        let none = Scan {
            vaults: &[],
            ..scan
        };
        assert_eq!(of(&findings(&none), Category::BuildCache).len(), 0);
        // A folder inside the vault is not a finding.
        let inside_only = [vault.join("target")];
        let calm = Scan {
            build_dirs: &inside_only,
            home: &tree.0.join("nohome"),
            ..none
        };
        let calm = Scan {
            vaults: std::slice::from_ref(&vault),
            ..calm
        };
        assert_eq!(of(&findings(&calm), Category::BuildCache).len(), 0);
    }

    #[test]
    fn a_temporary_folder_is_read_for_at_most_its_bound_of_names() {
        let tree = Tree::new("tmpbound");
        for n in 0..6 {
            tree.file(&format!("tmp/a{n}~"), 1);
        }
        let home = tree.0.join("home");
        let tmp = vec![tree.0.join("tmp")];
        let scan = Scan {
            root: &tree.0,
            home: &home,
            vaults: &[],
            tmp_dirs: &tmp,
            pycache_prefix: None,
            build_dirs: &[],
            is_shadow_name: &|name| name.contains('~'),
        };
        let count = |limit| {
            findings_bounded(&scan, limit)
                .first()
                .map_or_else(String::new, |f| f.detail.clone())
        };
        assert!(count(6).contains("6 files"), "{}", count(6));
        assert!(count(5).contains("5 files"), "{}", count(5));
        assert_eq!(count(0), "");
    }
}

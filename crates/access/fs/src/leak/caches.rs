//! Bytecode, build output and temporary copies outside the vault (A9, M-27, T-70).

use super::stores::{MEASURE_LIMIT, files_text, measure};
use super::{Category, Finding, Scan, inside};

/// The most names one temporary folder is read for.
const TMP_LIMIT: usize = 10_000;

/// The findings about caches and temporary folders.
#[must_use]
pub fn findings(scan: &Scan<'_>) -> Vec<Finding> {
    let mut found = Vec::new();
    if let Some(prefix) = scan.pycache_prefix
        && !inside(scan.vaults, prefix)
    {
        // The mirror tree holds each directory under its full path.
        let (mut bytes, mut files) = (0u64, 0usize);
        for vault in scan.vaults {
            let relative = vault.strip_prefix("/").unwrap_or(vault);
            let (more_bytes, more_files) = measure(&prefix.join(relative), MEASURE_LIMIT);
            bytes += more_bytes;
            files += more_files;
        }
        if files > 0 {
            found.push(Finding {
                category: Category::BuildCache,
                subject: "Python bytecode mirror outside the vault".to_owned(),
                detail: format!(
                    "{}, {bytes} bytes, of sources in a vault",
                    files_text(files)
                ),
                fix: "Unset PYTHONPYCACHEPREFIX for work in a vault (the default keeps \
                      `__pycache__` beside the source, inside the vault) and delete the mirror \
                      folder of the vault."
                    .to_owned(),
            });
        }
    }
    let (mut bytes, mut files) = (0u64, 0usize);
    for dir in scan.tmp_dirs.iter().filter(|dir| !inside(scan.vaults, dir)) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten().take(TMP_LIMIT) {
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
                files_text(files)
            ),
            fix: "Delete them. Start agents with `crypthix agent run`, which gives the tree a \
                  temporary folder of its own, and keep editors' temporary folders off /tmp."
                .to_owned(),
        });
    }
    found
}

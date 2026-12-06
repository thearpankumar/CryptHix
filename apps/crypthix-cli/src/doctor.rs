//! `crypthix doctor leaks`: the places a copy of a protected file can reach outside the vault
//! (A9, M-27).
//!
//! It runs in the user's own process, reads the machine (`/proc/swaps`, the user's editor and
//! agent folders, the temporary folders) and opens no protected path. What it prints names a
//! place, a size or a count and a fix; never the name or content of a file, and never a path
//! inside a vault.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crypthix_fs::leak::{Finding, Scan, scan as scan_all};
use crypthix_fs::mounts;
use crypthix_policy::rules::{NormalPath, ShadowSet};

use crate::error::CliError;

/// The mount table of this process.
const MOUNTINFO: &str = "/proc/self/mountinfo";

/// Prints the findings of this machine.
///
/// # Errors
///
/// [`CliError`] if the output fails.
pub fn leaks(out: &mut dyn Write) -> Result<(), CliError> {
    let home = std::env::var_os("HOME").map_or_else(PathBuf::new, PathBuf::from);
    let vaults = vault_mounts();
    let mut tmp_dirs = vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")];
    tmp_dirs.extend(std::env::var_os("TMPDIR").map(PathBuf::from));
    let prefix = std::env::var_os("PYTHONPYCACHEPREFIX").map(PathBuf::from);
    let scan = Scan {
        root: Path::new("/"),
        home: &home,
        vaults: &vaults,
        tmp_dirs: &tmp_dirs,
        pycache_prefix: prefix.as_deref(),
        is_shadow_name: &shadow_name,
    };
    leaks_of(&scan, out)
}

/// Where the vaults of this machine are mounted, from the mount table of this process.
pub(crate) fn vault_mounts() -> Vec<PathBuf> {
    let Ok(text) = std::fs::read(MOUNTINFO) else {
        return Vec::new();
    };
    mounts::parse_mountinfo(&text)
        .into_iter()
        .filter(|mount| mount.fstype == mounts::MOUNT_FSTYPE)
        .map(|mount| PathBuf::from(OsStr::from_bytes(&mount.mount_point)))
        .collect()
}

/// Whether `name` is one a tool makes next to a file, by the shipped list and its patterns.
pub(crate) fn shadow_name(name: &str) -> bool {
    static SET: OnceLock<ShadowSet> = OnceLock::new();
    let set = SET.get_or_init(ShadowSet::default);
    NormalPath::parse(name.as_bytes()).is_ok_and(|path| !set.originals(&path).is_empty())
}

/// Prints what `scan` finds.
pub(crate) fn leaks_of(scan: &Scan<'_>, out: &mut dyn Write) -> Result<(), CliError> {
    report(&scan_all(scan), out)
}

/// Prints `findings`, each with its fix, and a closing line.
///
/// # Errors
///
/// [`CliError`] if the output fails.
pub fn report(findings: &[Finding], out: &mut dyn Write) -> Result<(), CliError> {
    let mut text = String::new();
    for finding in findings {
        let _ = write!(
            text,
            "{}: {}\n  fix: {}\n",
            finding.subject, finding.detail, finding.fix
        );
    }
    if findings.is_empty() {
        text.push_str("no leak path found in the places this command looks at\n");
    } else {
        let _ = writeln!(text, "{} place(s) found", findings.len());
    }
    text.push_str(
        "limits: a write outside the mount is out of reach of the mount; an agent that sends \
         content to its provider is out of reach of this check\n",
    );
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| CliError::failed("output", &e.kind()))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crypthix_fs::leak::Category;

    use super::*;

    fn text(findings: &[Finding]) -> String {
        let mut out = Vec::new();
        report(findings, &mut out).expect("report");
        String::from_utf8(out).expect("utf8")
    }

    #[test]
    fn each_finding_is_printed_with_its_fix_and_a_clean_machine_says_so() {
        let one = Finding {
            category: Category::Swap,
            subject: "swap area /dev/sda2".to_owned(),
            detail: "not encrypted, 100 KiB".to_owned(),
            fix: "Put swap on an encrypted device".to_owned(),
        };
        let shown = text(&[one]);
        assert!(shown.contains("swap area /dev/sda2"), "{shown}");
        assert!(shown.contains("not encrypted, 100 KiB"), "{shown}");
        assert!(
            shown.contains("fix: Put swap on an encrypted device"),
            "{shown}"
        );
        assert!(shown.contains("1 place"), "{shown}");
        let none = text(&[]);
        assert!(none.contains("no leak path found"), "{none}");
        assert!(
            none.contains("outside the mount"),
            "the limit is stated: {none}"
        );
    }

    #[test]
    fn the_scan_of_a_machine_uses_the_shipped_list_for_names_in_temporary_folders() {
        let base =
            std::env::var_os("CARGO_TARGET_TMPDIR").map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("doctor-tmp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tmp")).expect("dir");
        for name in [".a.txt.swp", "b.txt~", "c.txt", "d.pem.bak"] {
            std::fs::write(dir.join("tmp").join(name), b"12345").expect("file");
        }
        let home = dir.join("home");
        let tmp = [dir.join("tmp")];
        let scan = Scan {
            root: &dir,
            home: &home,
            vaults: &[],
            tmp_dirs: &tmp,
            pycache_prefix: None,
            is_shadow_name: &super::shadow_name,
        };
        let mut out = Vec::new();
        super::leaks_of(&scan, &mut out).expect("scan");
        let shown = String::from_utf8(out).expect("utf8");
        assert!(shown.contains("3 files, 15 bytes"), "{shown}");
        for name in ["a.txt", "b.txt", "c.txt", "d.pem"] {
            assert!(!shown.contains(name), "{shown}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

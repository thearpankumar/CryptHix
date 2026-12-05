//! The check a daemon makes of its own executables at start (O5, M-13, M-20): who owns the file,
//! who can write it, and whether it has fs-verity.
//!
//! Every check reads through a descriptor: the running image through `/proc/self/exe`, which
//! names the file the kernel is executing and not whatever a path names now, and any other
//! program through one descriptor opened once, so the owner, the mode, the verity digest and the
//! IMA attribute all describe the same file.

use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;

use crate::verity::{self, ImaXattr, VerityState};

/// What was found about one executable.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExecutableCheck {
    /// Whether root owns the file.
    pub owner_root: bool,
    /// Whether the group or others can write it.
    pub writable_by_others: bool,
    /// Its fs-verity state.
    pub verity: VerityState,
    /// Its `security.ima` attribute.
    pub ima: Option<ImaXattr>,
    /// Whether it carries an IMA signature and the kernel is known to appraise programs.
    pub ima_appraised: bool,
}

/// Owner and mode of a file: whether root owns it and whether anyone else can write it.
#[must_use]
pub const fn assess(uid: u32, mode: u32) -> (bool, bool) {
    (uid == 0, mode & 0o022 != 0)
}

impl ExecutableCheck {
    /// Root owns it and nobody else can write it.
    #[must_use]
    pub fn protected(&self) -> bool {
        self.owner_root && !self.writable_by_others
    }

    /// What is wrong, as sentences naming `name`: not owned by root, writable by others, and
    /// when `need_evidence`, neither fs-verity nor an IMA signature the kernel enforces.
    #[must_use]
    pub fn problems(&self, name: &str, need_evidence: bool) -> Vec<String> {
        let mut problems = Vec::new();
        if !self.owner_root {
            problems.push(format!("{name} is not owned by root"));
        }
        if self.writable_by_others {
            problems.push(format!("{name} can be written by someone else"));
        }
        if need_evidence && !self.verity.protected() && !self.ima_appraised {
            problems.push(format!(
                "{name} has neither fs-verity nor an IMA signature that the kernel enforces"
            ));
        }
        problems
    }

    /// A sentence for `status`.
    #[must_use]
    pub fn describe(&self) -> String {
        let verity = match &self.verity {
            VerityState::Enabled(_) => "fs-verity on",
            VerityState::NotEnabled => "no fs-verity",
            VerityState::Unsupported => "fs-verity unsupported here",
        };
        let ima = match (self.ima, self.ima_appraised) {
            (_, true) => "IMA signature enforced",
            (Some(ImaXattr::Signature), false) => "IMA signature, appraisal not known to be on",
            (Some(ImaXattr::Digest), false) => "IMA digest only",
            (Some(_), false) => "IMA attribute of no use",
            (None, false) => "no IMA attribute",
        };
        format!(
            "{}, {}, {verity}, {ima}",
            if self.owner_root {
                "owned by root"
            } else {
                "not owned by root"
            },
            if self.writable_by_others {
                "writable by others"
            } else {
                "not writable by others"
            },
        )
    }
}

/// Checks the file `fd` names.
///
/// # Errors
///
/// The system's error text.
pub fn check_descriptor(fd: BorrowedFd<'_>) -> Result<ExecutableCheck, String> {
    let stat = rustix::fs::fstat(fd).map_err(|e| format!("cannot stat the executable: {e}"))?;
    let (owner_root, writable_by_others) = assess(stat.st_uid, stat.st_mode);
    let ima = verity::read_ima_xattr(fd)?;
    Ok(ExecutableCheck {
        owner_root,
        writable_by_others,
        verity: verity::measure(fd)?,
        ima,
        ima_appraised: verity::appraised(ima, &verity::system_ima()),
    })
}

/// Checks the executable this process is running.
///
/// # Errors
///
/// The system's error text.
pub fn check_running() -> Result<ExecutableCheck, String> {
    let file = std::fs::File::open("/proc/self/exe")
        .map_err(|e| format!("cannot open the running executable: {}", e.kind()))?;
    check_descriptor(file.as_fd())
}

/// Checks the program at `path`, opened once without following a link at its last name: `None`
/// where there is no such file.
///
/// # Errors
///
/// The system's error text.
pub fn check_path(path: &Path) -> Result<Option<ExecutableCheck>, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open {}: {e}", path.display())),
    };
    check_descriptor(file.as_fd()).map(Some)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn owner_and_mode_are_judged_by_root_and_the_write_bits_of_group_and_others() {
        assert_eq!(assess(0, 0o100_755), (true, false));
        assert_eq!(
            assess(0, 0o104_755),
            (true, false),
            "set-user-ID does not matter"
        );
        assert_eq!(assess(0, 0o100_775), (true, true), "group write");
        assert_eq!(assess(0, 0o100_757), (true, true), "other write");
        assert_eq!(assess(0, 0o100_777), (true, true));
        assert_eq!(assess(1000, 0o100_755), (false, false));
        assert_eq!(assess(1000, 0o100_777), (false, true));
    }

    #[test]
    fn problems_name_each_failing_check_and_verity_only_when_needed() {
        let good = ExecutableCheck {
            owner_root: true,
            writable_by_others: false,
            verity: VerityState::NotEnabled,
            ima: None,
            ima_appraised: false,
        };
        assert!(good.protected());
        assert_eq!(good.problems("the front", false), Vec::<String>::new());
        let neither = good.problems("the front", true);
        assert_eq!(neither.len(), 1, "{neither:?}");
        assert!(neither[0].contains("neither fs-verity nor an IMA signature"));
        // An IMA signature the kernel enforces stands in for verity; a signature alone does not.
        let signed = ExecutableCheck {
            ima: Some(ImaXattr::Signature),
            ..good.clone()
        };
        assert_eq!(signed.problems("the front", true).len(), 1);
        assert!(signed.describe().contains("appraisal not known"));
        let enforced = ExecutableCheck {
            ima_appraised: true,
            ..signed
        };
        assert_eq!(enforced.problems("the front", true), Vec::<String>::new());
        assert!(enforced.describe().contains("IMA signature enforced"));
        let bad = ExecutableCheck {
            owner_root: false,
            writable_by_others: true,
            ..good.clone()
        };
        assert!(!bad.protected());
        let all = bad.problems("the helper", true);
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all[0].contains("not owned by root") && all[1].contains("written by someone"));
        assert!(
            bad.describe().contains("not owned by root")
                && bad.describe().contains("writable by others")
        );
        assert!(good.describe().contains("no fs-verity") && good.describe().contains("no IMA"));
    }

    #[test]
    fn the_running_executable_is_read_through_its_descriptor() {
        let check = check_running().expect("checks");
        // The test binary is built by the user that runs the tests: root or not, what the check
        // says must match what the file system says about the same file.
        let meta = std::fs::metadata("/proc/self/exe").expect("meta");
        assert_eq!(check.owner_root, meta.uid() == 0);
        assert_eq!(check.writable_by_others, meta.mode() & 0o022 != 0);
        assert!(
            !check.verity.protected(),
            "a build directory has no fs-verity"
        );
    }

    #[test]
    fn a_missing_program_is_none_and_a_link_at_the_last_name_is_not_followed() {
        assert_eq!(
            check_path(Path::new("/nonexistent/crypthix-helper")).expect("none"),
            None
        );
        let dir = std::env::temp_dir().join(format!("crypthix-integrity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let target = dir.join("program");
        std::fs::write(&target, b"x").expect("file");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        assert!(check_path(&target).expect("checks").is_some());
        assert!(check_path(&link).is_err(), "a link was followed");
        // A file that anyone can write is reported as such.
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o666))
            .expect("chmod");
        assert!(
            check_path(&target)
                .expect("checks")
                .expect("a file")
                .writable_by_others
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

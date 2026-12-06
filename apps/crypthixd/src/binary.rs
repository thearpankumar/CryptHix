//! The check each daemon process makes of its own executable at start, and of the helper's
//! (O5, M-13, M-20): owner root, not writable by anyone else, fs-verity.
//!
//! The result is shown in `status` and, when something is wrong, in the hardening mode's
//! reason. By default a finding is reported and the daemon runs on, as it does without Landlock
//! or BPF-LSM (decided 2026-12-05, taken from the Landlock decision); the unit or command line
//! can require a sound binary (`--require-binary-integrity`: root-owned, not writable by others,
//! and fs-verity enabled), and then the process refuses to start.

use std::path::Path;

use crypthix_api::request::Field;
use crypthix_hardening::integrity::{self, ExecutableCheck};

/// The setting that makes a finding fatal.
pub const REQUIRE_BINARY_ARGUMENT: &str = "--require-binary-integrity";

/// Where the unit installs the helper.
pub const HELPER_EXE: &str = "/usr/bin/crypthix-helper";

/// What was found about one executable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// A sentence for `status`.
    pub what: String,
    /// What is wrong: empty when nothing is. Verity missing is a problem only when required.
    pub problems: Vec<String>,
}

/// Judges a check of `name`: with `require`, any problem (fs-verity included) is an error.
///
/// # Errors
///
/// The problems, joined, when `require` is set and there are any.
pub fn judge(name: &str, check: &ExecutableCheck, require: bool) -> Result<Finding, String> {
    let problems = check.problems(name, require);
    if require && !problems.is_empty() {
        return Err(problems.join("; "));
    }
    Ok(Finding {
        what: check.describe(),
        problems,
    })
}

/// Checks the executable this process runs, through `/proc/self/exe`.
///
/// # Errors
///
/// The system's error text, or the problems when they are required to be none.
pub fn own(name: &str, require: bool) -> Result<Finding, String> {
    judge(name, &integrity::check_running()?, require)
}

/// Checks the helper's executable at `path`: not being there is a finding, not an error, since
/// a machine without a mount has no helper.
///
/// # Errors
///
/// The system's error text, or the problems when they are required to be none.
pub fn helper(path: &Path, require: bool) -> Result<Finding, String> {
    match integrity::check_path(path)? {
        Some(check) => judge("the helper", &check, require),
        None => Ok(Finding {
            what: "not installed".to_owned(),
            problems: Vec::new(),
        }),
    }
}

/// The two fields a process puts in its start reply: what its binary is, and what is wrong.
#[must_use]
pub fn ready_fields(finding: &Finding) -> Vec<(String, Field)> {
    vec![
        ("binary".to_owned(), Field::Str(finding.what.clone())),
        (
            "binary_gap".to_owned(),
            Field::Str(finding.problems.join("; ")),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use crypthix_hardening::verity::{Algorithm, Digest, VerityState};

    use super::*;

    fn check(owner_root: bool, writable: bool, verity: bool) -> ExecutableCheck {
        ExecutableCheck {
            owner_root,
            writable_by_others: writable,
            verity: if verity {
                VerityState::Enabled(Digest {
                    algorithm: Algorithm::Sha256,
                    bytes: vec![0; 32],
                })
            } else {
                VerityState::NotEnabled
            },
            ima: None,
            ima_appraised: false,
        }
    }

    #[test]
    fn without_the_requirement_findings_are_reported_and_verity_is_not_one() {
        let sound = judge("the front", &check(true, false, false), false).expect("reports");
        assert_eq!(
            sound.problems,
            Vec::<String>::new(),
            "no verity is no finding unless required"
        );
        assert!(sound.what.contains("no fs-verity"), "{}", sound.what);
        let bad = judge("the front", &check(false, true, false), false).expect("reports");
        assert_eq!(bad.problems.len(), 2, "{:?}", bad.problems);
        assert!(bad.what.contains("not owned by root") && bad.what.contains("writable by others"));
    }

    #[test]
    fn with_the_requirement_each_finding_refuses_and_only_a_sound_verity_binary_passes() {
        for (name, found) in [
            ("a user's file", check(false, false, true)),
            ("a writable file", check(true, true, true)),
            ("no verity", check(true, false, false)),
        ] {
            let error = judge("the decider", &found, true).expect_err(name);
            assert!(error.contains("the decider"), "{name}: {error}");
        }
        let ok = judge("the decider", &check(true, false, true), true).expect("passes");
        assert_eq!(ok.problems, Vec::<String>::new());
        assert!(ok.what.contains("fs-verity on"));
    }

    /// O5: the daemon's IMA check. A signature the kernel enforces satisfies the requirement
    /// where fs-verity is not there; a signature alone, with appraisal unknown, does not.
    #[test]
    fn an_ima_signature_the_kernel_enforces_satisfies_the_requirement_and_one_alone_does_not() {
        use crypthix_hardening::verity::ImaXattr;
        let mut signed = check(true, false, false);
        signed.ima = Some(ImaXattr::Signature);
        let error = judge("the decider", &signed, true).expect_err("not known to be enforced");
        assert!(
            error.contains("neither fs-verity nor an IMA signature"),
            "{error}"
        );
        signed.ima_appraised = true;
        let ok = judge("the decider", &signed, true).expect("passes");
        assert!(ok.what.contains("IMA signature enforced"), "{}", ok.what);
        assert_eq!(ok.problems, Vec::<String>::new());
    }

    #[test]
    fn a_missing_helper_is_a_finding_and_a_helper_a_user_owns_is_a_problem() {
        let missing =
            helper(Path::new("/nonexistent/crypthix-helper"), true).expect("not an error");
        assert_eq!(missing.what, "not installed");
        assert_eq!(missing.problems, Vec::<String>::new());
        // The test binary is the user's own file: it stands in for a helper nobody should trust.
        let me = std::env::current_exe().expect("exe");
        let found = helper(&me, false).expect("reports");
        let owned_by_root = rustix::process::geteuid().is_root();
        if !owned_by_root {
            assert!(
                !found.problems.is_empty(),
                "a binary the user built passed: {found:?}"
            );
            assert!(helper(&me, true).is_err());
        }
    }

    #[test]
    fn the_start_reply_carries_what_and_the_problems() {
        let fields = ready_fields(&Finding {
            what: "w".to_owned(),
            problems: vec!["a".to_owned(), "b".to_owned()],
        });
        assert_eq!(fields[0], ("binary".to_owned(), Field::Str("w".to_owned())));
        assert_eq!(
            fields[1],
            ("binary_gap".to_owned(), Field::Str("a; b".to_owned()))
        );
    }
}

//! What the kernel says about the executable's file beyond its hash: fs-verity and IMA (O5,
//! M-3, M-20).
//!
//! Read once through the descriptor the resolver already holds for the executable, never by
//! path, and only for a file on a file system the kernel keeps itself: a FUSE or network file
//! system can answer any `ioctl` and any attribute.

use std::os::fd::BorrowedFd;

use crypthix_hardening::verity::{self, Digest, Ima, ImaXattr, VerityState};

/// What a rule can ask of the program's file: `integrity = "verity"` or `"ima"` in `policy.toml`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Requirement {
    /// The file has fs-verity enabled: its bytes cannot change, and the kernel measured them.
    Verity,
    /// The file carries an IMA signature and the kernel enforces appraisal.
    Ima,
}

/// The evidence about one executable's file.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BinaryIntegrity {
    /// The fs-verity digest the kernel measured, if verity is enabled on the file.
    pub verity: Option<Digest>,
    /// Whether the file is IMA-appraised: a signature in `security.ima` and an enforcing kernel.
    pub ima_appraised: bool,
}

impl BinaryIntegrity {
    /// No evidence: what a file on an untrusted file system, or one that cannot be read, has.
    pub const NONE: Self = Self {
        verity: None,
        ima_appraised: false,
    };

    /// Whether the file is verity-protected.
    #[must_use]
    pub fn verity_protected(&self) -> bool {
        self.verity.is_some()
    }

    /// Whether the evidence meets `requirement`.
    #[must_use]
    pub fn satisfies(&self, requirement: Requirement) -> bool {
        match requirement {
            Requirement::Verity => self.verity_protected(),
            Requirement::Ima => self.ima_appraised,
        }
    }

    /// Reads the evidence through `fd`, the descriptor of the executable. An error from the
    /// kernel is no evidence (fail closed), never a pass.
    #[must_use]
    pub fn read(fd: BorrowedFd<'_>, ima: &Ima) -> Self {
        let verity = match verity::measure(fd) {
            Ok(VerityState::Enabled(digest)) => Some(digest),
            _ => None,
        };
        let xattr: Option<ImaXattr> = verity::read_ima_xattr(fd).unwrap_or(None);
        Self {
            verity,
            ima_appraised: verity::appraised(xattr, ima),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypthix_hardening::verity::Algorithm;

    fn digest() -> Digest {
        Digest {
            algorithm: Algorithm::Sha256,
            bytes: vec![1; 32],
        }
    }

    #[test]
    fn a_requirement_is_met_only_by_its_own_evidence() {
        let none = BinaryIntegrity::NONE;
        assert!(!none.satisfies(Requirement::Verity) && !none.satisfies(Requirement::Ima));
        let verity = BinaryIntegrity {
            verity: Some(digest()),
            ima_appraised: false,
        };
        assert!(verity.satisfies(Requirement::Verity));
        assert!(!verity.satisfies(Requirement::Ima), "verity is not IMA");
        let ima = BinaryIntegrity {
            verity: None,
            ima_appraised: true,
        };
        assert!(ima.satisfies(Requirement::Ima));
        assert!(!ima.satisfies(Requirement::Verity), "IMA is not verity");
        assert!(verity.verity_protected() && !ima.verity_protected());
    }

    #[test]
    fn a_file_that_is_not_verity_reads_as_no_evidence() {
        use std::os::fd::AsFd;
        let file = std::fs::File::open("/proc/self/exe").expect("opens");
        let ima = Ima {
            active: false,
            appraising: None,
        };
        assert_eq!(
            BinaryIntegrity::read(file.as_fd(), &ima),
            BinaryIntegrity::NONE
        );
    }
}

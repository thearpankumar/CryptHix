//! The target of a symbolic link, stored and never followed (FS-73).

use std::fmt;

use crypthix_types::format_error::FormatError;

/// The longest symlink target, in bytes (FS-73).
pub const MAX_TARGET_LEN: usize = 4096;

/// What a symlink entry stores: a byte string of at most 4,096 bytes. It is data only. Nothing in
/// this crate resolves it, joins it to a path or opens it, and it is not a path: no rule of
/// FS-71 applies to it (it may be absolute, hold `..`, or be empty, since format 0 says only
/// "byte string ≤ 4,096"). A consumer that creates a link from it owes the checks that a restore
/// needs, as for any archive (the Borg and restic extraction bugs).
///
/// A target is as private as a path: it never shows in [`Debug`](fmt::Debug).
#[derive(Clone, PartialEq, Eq)]
pub struct SymlinkTarget(Vec<u8>);

impl SymlinkTarget {
    /// Copies `target`.
    ///
    /// # Errors
    ///
    /// [`FormatError::Schema`] if it is over 4,096 bytes (a wrong size, FS-10).
    pub fn try_new(target: &[u8]) -> Result<Self, FormatError> {
        if target.len() > MAX_TARGET_LEN {
            return Err(FormatError::Schema);
        }
        Ok(Self(target.to_vec()))
    }

    /// The target's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SymlinkTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymlinkTarget(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_bytes_up_to_the_limit_are_kept_as_they_are() {
        for target in [
            &b""[..],
            b"../../etc/passwd",
            b"/abs",
            b"a\0b",
            &[0xff; 4096],
        ] {
            assert_eq!(
                SymlinkTarget::try_new(target).expect("kept").as_bytes(),
                target
            );
        }
        assert_eq!(
            SymlinkTarget::try_new(&[b'a'; MAX_TARGET_LEN + 1]),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn debug_never_shows_the_target() {
        let target = SymlinkTarget::try_new(b"SECRET/target").expect("kept");
        for text in [format!("{target:?}"), format!("{target:#?}")] {
            assert!(!text.contains("SECRET"), "{text}");
        }
    }
}

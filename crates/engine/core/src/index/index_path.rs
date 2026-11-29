//! A path in the index, kept apart from output (FS-71).

use std::fmt;

use crypthix_types::format_error::FormatError;

use crate::index::validate_path;

/// A path that passed the rules of FS-71: relative, `/`-separated, no empty, `.` or `..`
/// component, no NUL, at most 4,096 bytes and components of at most 255.
///
/// Paths are private (M-39): a path never shows in [`Debug`](fmt::Debug), and there is no
/// `Display`. The bytes sit in ordinary heap memory, as a manifest's body does: they are hidden
/// from a backend, not from a dump of the daemon's memory (see the threat model, 2026-11-29,
/// fourth part).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IndexPath(Vec<u8>);

impl IndexPath {
    /// Checks and copies `path`.
    ///
    /// # Errors
    ///
    /// [`FormatError::Path`] if it breaks a rule of FS-71.
    pub fn try_new(path: &[u8]) -> Result<Self, FormatError> {
        validate_path(path)?;
        Ok(Self(path.to_vec()))
    }

    /// The path's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for IndexPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IndexPath(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_valid_path_is_kept_and_a_bad_one_is_refused() {
        let path = IndexPath::try_new(b"docs/plan.txt").expect("valid");
        assert_eq!(path.as_bytes(), b"docs/plan.txt");
        for bad in [
            &b""[..],
            b"/a",
            b"a/",
            b"a//b",
            b"a/./b",
            b"a/../b",
            b"a\0b",
        ] {
            assert_eq!(IndexPath::try_new(bad), Err(FormatError::Path), "{bad:?}");
        }
    }

    #[test]
    fn debug_never_shows_the_path() {
        let path = IndexPath::try_new(b"SECRET-name/inside").expect("valid");
        for text in [format!("{path:?}"), format!("{path:#?}")] {
            assert!(
                !text.contains("SECRET") && !text.contains("inside"),
                "{text}"
            );
        }
    }
}

//! A path as the policy sees it, checked once (T-09).

use crypthix_core::index::{MAX_COMPONENT_LEN, MAX_PATH_LEN, validate_path};

use crate::rules::PathError;

/// The most components a path may have.
pub const MAX_SEGMENTS: usize = 128;

/// A vault-relative path that passed every check: no empty, `.` or `..` component, no NUL or
/// control character, within the format's lengths (FS-71). Nothing is rewritten: a path that
/// would need normalising (`a//b`, `./a`, `a/../b`) is refused, so the string that was decided
/// on is the string that is stored, and no rule can be bypassed by how a path is spelled.
///
/// A case-folded copy is kept for matching: patterns match ASCII letters without regard to
/// case, so `.ENV` is as secret as `.env`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NormalPath {
    bytes: Vec<u8>,
    folded: Vec<u8>,
    /// The end offset of each component.
    ends: Vec<u16>,
}

impl NormalPath {
    /// Checks `path`.
    ///
    /// # Errors
    ///
    /// The first rule the path breaks.
    pub fn parse(path: &[u8]) -> Result<Self, PathError> {
        if path.is_empty() {
            return Err(PathError::Empty);
        }
        if path.first().is_some_and(|byte| matches!(byte, b'/' | b'~')) {
            return Err(PathError::Absolute);
        }
        if path.len() > MAX_PATH_LEN {
            return Err(PathError::TooLong);
        }
        let mut ends = Vec::new();
        let mut start = 0usize;
        for (index, byte) in path
            .iter()
            .copied()
            .chain(std::iter::once(b'/'))
            .enumerate()
        {
            match byte {
                0 => return Err(PathError::Nul),
                1..=0x1f | 0x7f => return Err(PathError::Control),
                b'/' => {
                    let component = path.get(start..index).unwrap_or_default();
                    match component {
                        b"" => return Err(PathError::EmptyComponent),
                        b"." => return Err(PathError::Dot),
                        b".." => return Err(PathError::DotDot),
                        _ if component.len() > MAX_COMPONENT_LEN => return Err(PathError::TooLong),
                        _ => {}
                    }
                    if ends.len() == MAX_SEGMENTS {
                        return Err(PathError::TooDeep);
                    }
                    ends.push(u16::try_from(index).map_err(|_| PathError::TooLong)?);
                    start = index + 1;
                }
                _ => {}
            }
        }
        // The storage layer's own rule (FS-71) is the last word, so a path decided on is a path
        // that can be stored.
        validate_path(path).map_err(|_| PathError::Storage)?;
        Ok(Self {
            bytes: path.to_vec(),
            folded: path.to_ascii_lowercase(),
            ends,
        })
    }

    /// The path as given.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The path with ASCII letters lower-cased.
    #[must_use]
    pub fn folded(&self) -> &[u8] {
        &self.folded
    }

    /// How many components it has.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.ends.len()
    }

    /// The case-folded component `index`, or empty past the end.
    #[must_use]
    pub fn segment(&self, index: usize) -> &[u8] {
        let end = self.ends.get(index).map_or(0, |end| usize::from(*end));
        let start = match index
            .checked_sub(1)
            .and_then(|before| self.ends.get(before))
        {
            Some(before) => usize::from(*before) + 1,
            None => 0,
        };
        self.folded.get(start..end).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn ordinary_paths_pass_and_split() {
        let path = NormalPath::parse(b"Projects/App/.ENV.local").expect("valid");
        assert_eq!(path.as_bytes(), b"Projects/App/.ENV.local");
        assert_eq!(path.folded(), b"projects/app/.env.local");
        assert_eq!(path.segment_count(), 3);
        assert_eq!(path.segment(0), b"projects");
        assert_eq!(path.segment(2), b".env.local");
        assert_eq!(path.segment(3), b"");
        for ok in [
            &b"a"[..],
            b"..a",
            b"a..",
            b"...",
            b".hidden/.b",
            "ü/é".as_bytes(),
            b"a b",
        ] {
            assert!(NormalPath::parse(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn every_trick_is_refused_with_its_reason() {
        let cases: [(&[u8], PathError); 14] = [
            (b"", PathError::Empty),
            (b"/etc/passwd", PathError::Absolute),
            (b"~/vault/x", PathError::Absolute),
            (b"a//b", PathError::EmptyComponent),
            (b"a/", PathError::EmptyComponent),
            (b"./a", PathError::Dot),
            (b"a/./b", PathError::Dot),
            (b"a/..", PathError::DotDot),
            (b"../a", PathError::DotDot),
            (b"a/../b", PathError::DotDot),
            (b"a\0b", PathError::Nul),
            (b"a\nb", PathError::Control),
            (b"a\x7fb", PathError::Control),
            (b"a/\x1b[2Jb", PathError::Control),
        ];
        for (path, error) in cases {
            assert_eq!(NormalPath::parse(path), Err(error), "{path:?}");
        }
    }

    #[test]
    fn the_lengths_of_the_format_are_exact() {
        let component = |len: usize| vec![b'a'; len];
        assert!(NormalPath::parse(&component(255)).is_ok());
        assert_eq!(NormalPath::parse(&component(256)), Err(PathError::TooLong));
        let mut longest = Vec::new();
        while longest.len() + 2 <= 4096 {
            longest.extend_from_slice(b"a/");
        }
        longest.truncate(4095);
        assert!(
            NormalPath::parse(&longest).is_err(),
            "more than 128 components"
        );
        let flat = vec![b'a'; 4096];
        assert_eq!(
            NormalPath::parse(&flat),
            Err(PathError::TooLong),
            "one 4096-byte component"
        );
        let many = vec!["a"; MAX_SEGMENTS].join("/");
        assert!(NormalPath::parse(many.as_bytes()).is_ok());
        let too_many = vec!["a"; MAX_SEGMENTS + 1].join("/");
        assert_eq!(
            NormalPath::parse(too_many.as_bytes()),
            Err(PathError::TooDeep)
        );
        let part = "b".repeat(240);
        let exact = vec![part.as_str(); 17].join("/");
        assert_eq!(exact.len(), MAX_PATH_LEN);
        assert!(NormalPath::parse(exact.as_bytes()).is_ok());
        assert_eq!(
            NormalPath::parse(format!("{exact}b").as_bytes()),
            Err(PathError::TooLong)
        );
        let long_path = vec![std::str::from_utf8(&component(200)).expect("ascii"); 21].join("/");
        assert_eq!(
            NormalPath::parse(long_path.as_bytes()),
            Err(PathError::TooLong)
        );
    }

    proptest! {
        #[test]
        fn no_accepted_path_has_a_dot_component_a_nul_or_a_control(path in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Ok(parsed) = NormalPath::parse(&path) {
                prop_assert!(!path.contains(&0));
                prop_assert!(path.iter().all(|byte| *byte >= 0x20 && *byte != 0x7f));
                prop_assert!(path.split(|byte| *byte == b'/').all(|part| !part.is_empty() && part != b"." && part != b".."));
                prop_assert_eq!(crypthix_core::index::validate_path(&path), Ok(()));
                prop_assert_eq!(parsed.as_bytes(), path.as_slice());
            }
        }

        #[test]
        fn a_dot_dot_component_is_always_refused(prefix in "[a-z/]{0,8}", suffix in "[a-z/]{0,8}") {
            let path = format!("{prefix}/../{suffix}");
            prop_assert!(NormalPath::parse(path.as_bytes()).is_err());
        }
    }
}

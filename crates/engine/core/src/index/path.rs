//! Path normalisation (FS-71).

use crypthix_types::format_error::FormatError;

/// The longest path, in bytes (FS-71).
pub const MAX_PATH_LEN: usize = 4096;
/// The longest path component, in bytes (FS-71).
pub const MAX_COMPONENT_LEN: usize = 255;

/// Checks a path as bytes: relative to the vault root, `/`-separated, no empty, `.` or `..`
/// component, no NUL, no trailing `/`, at most 4,096 bytes and components of at most 255. No
/// Unicode normalisation is applied: two byte strings are two paths. Writers and readers both
/// run this (FS-71).
///
/// # Errors
///
/// [`FormatError::Path`] for any path that breaks a rule.
pub fn validate_path(path: &[u8]) -> Result<(), FormatError> {
    let valid = path.len() <= MAX_PATH_LEN
        && !path.contains(&0)
        && path.split(|byte| *byte == b'/').all(|part| {
            !part.is_empty() && part != b"." && part != b".." && part.len() <= MAX_COMPONENT_LEN
        });
    if valid {
        Ok(())
    } else {
        Err(FormatError::Path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_paths_pass() {
        for path in [
            &b"a"[..],
            b"a/b/c.txt",
            b"..a",
            b"a..",
            b".hidden/.b",
            b"...",
            "ü/é".as_bytes(),
            b"a b/c\xff",
        ] {
            assert_eq!(validate_path(path), Ok(()), "{path:?}");
        }
        let longest_component = vec![b'a'; MAX_COMPONENT_LEN];
        assert_eq!(validate_path(&longest_component), Ok(()));
    }

    #[test]
    fn every_broken_rule_is_a_path_error() {
        let long_component = vec![b'a'; MAX_COMPONENT_LEN + 1];
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("absolute", b"/a".to_vec()),
            ("trailing slash", b"a/".to_vec()),
            ("only a slash", b"/".to_vec()),
            ("empty component", b"a//b".to_vec()),
            ("dot", b".".to_vec()),
            ("dot component", b"a/./b".to_vec()),
            ("dot dot", b"..".to_vec()),
            ("dot dot component", b"a/../b".to_vec()),
            ("trailing dot dot", b"a/..".to_vec()),
            ("nul", b"a\0b".to_vec()),
            ("nul alone", vec![0]),
            ("component too long", long_component),
        ];
        for (name, path) in cases {
            assert_eq!(validate_path(&path), Err(FormatError::Path), "{name}");
        }
    }

    #[test]
    fn the_total_length_is_capped() {
        // 4,096 bytes of 255-byte components and separators is allowed; one more is not.
        let mut path = Vec::new();
        for _ in 0..15 {
            path.extend_from_slice(&[b'a'; MAX_COMPONENT_LEN]);
            path.push(b'/');
        }
        path.extend_from_slice(&[b'b'; 200]);
        path.push(b'/');
        path.extend_from_slice(&[b'b'; 55]);
        assert_eq!(path.len(), MAX_PATH_LEN);
        assert_eq!(validate_path(&path), Ok(()));
        path.push(b'b');
        assert_eq!(validate_path(&path), Err(FormatError::Path));
    }
}

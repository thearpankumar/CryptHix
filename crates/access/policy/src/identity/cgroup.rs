//! `/proc/<pid>/cgroup`.

use crate::identity::IdentityError;

/// The longest `cgroup` text read, in bytes.
pub const MAX_CGROUP_LEN: usize = 16 * 1024;

/// The unified (cgroup v2) path of a process, from the `0::<path>` line, or `None` when the
/// process has none (a v1-only system), which agent matching must treat as unknown.
///
/// # Errors
///
/// [`IdentityError::Limit`] over [`MAX_CGROUP_LEN`]; [`IdentityError::Malformed`] for text that
/// is not UTF-8, a path that does not start with `/` or one with a control character.
pub fn parse_cgroup(text: &[u8]) -> Result<Option<String>, IdentityError> {
    if text.len() > MAX_CGROUP_LEN {
        return Err(IdentityError::Limit);
    }
    let text = std::str::from_utf8(text).map_err(|_| IdentityError::Malformed)?;
    let mut found = None;
    for line in text.lines() {
        let Some(path) = line.strip_prefix("0::") else {
            continue;
        };
        if found.is_some() || !path.starts_with('/') || path.chars().any(char::is_control) {
            return Err(IdentityError::Malformed);
        }
        found = Some(path.to_owned());
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unified_line_is_the_path() {
        let text = b"12:cpu:/legacy\n0::/user.slice/user-1000.slice/session-3.scope\n";
        assert_eq!(
            parse_cgroup(text),
            Ok(Some(
                "/user.slice/user-1000.slice/session-3.scope".to_owned()
            ))
        );
        assert_eq!(parse_cgroup(b"0::/\n"), Ok(Some("/".to_owned())));
    }

    #[test]
    fn no_unified_line_is_none() {
        assert_eq!(parse_cgroup(b"1:name=systemd:/a\n"), Ok(None));
        assert_eq!(parse_cgroup(b""), Ok(None));
    }

    #[test]
    fn broken_lines_are_malformed() {
        for text in [
            &b"0::relative\n"[..],
            b"0::/a\x01b\n",
            b"0::/\xff\n",
            b"0::/a\n0::/b\n",
        ] {
            assert_eq!(
                parse_cgroup(text),
                Err(IdentityError::Malformed),
                "{text:?}"
            );
        }
        assert_eq!(
            parse_cgroup(&vec![b'a'; MAX_CGROUP_LEN + 1]),
            Err(IdentityError::Limit)
        );
    }

    #[test]
    fn the_bound_is_exact() {
        let mut text = b"0::/".to_vec();
        text.resize(MAX_CGROUP_LEN, b'a');
        assert!(matches!(parse_cgroup(&text), Ok(Some(_))));
        text.push(b'a');
        assert_eq!(parse_cgroup(&text), Err(IdentityError::Limit));
    }
}

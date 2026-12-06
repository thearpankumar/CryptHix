//! Path checks and glob matching never panic and agree with each other.

use crypthix_core::index::validate_path;
use crypthix_policy::rules::{NormalPath, Pattern, PatternIndex};

/// Splits `data` at its first `0xFF` byte into a pattern and a path.
///
/// # Panics
///
/// If a path that passes the check has a `.` or `..` component, a NUL or a control byte, or is
/// refused by the storage layer's own rule; if a literal pattern does not match its own path; or
/// if the index skips a pattern that matches.
pub fn policy_path(data: &[u8]) {
    let (pattern, path) = match data.iter().position(|byte| *byte == 0xff) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (&data[..0], data),
    };
    let parsed_path = NormalPath::parse(path);
    if let Ok(normal) = &parsed_path {
        assert_eq!(normal.as_bytes(), path, "a path is never rewritten");
        assert!(
            path.split(|byte| *byte == b'/')
                .all(|part| !part.is_empty() && part != b"." && part != b".."),
            "a dot component got through"
        );
        assert!(
            path.iter().all(|byte| *byte >= 0x20 && *byte != 0x7f),
            "a control byte"
        );
        assert_eq!(
            validate_path(path),
            Ok(()),
            "storage refuses what policy accepts"
        );
        // A pattern with no escapes matches itself, whatever wildcards it holds.
        if let Ok(text) = std::str::from_utf8(path)
            && let Ok(own) = Pattern::parse(text)
        {
            assert!(own.matches(normal), "a pattern does not match its own path");
        }
        assert!(
            Pattern::parse("**").is_ok_and(|any| any.matches(normal)),
            "** matches a path"
        );
    }
    let (Ok(text), Ok(normal)) = (std::str::from_utf8(pattern), parsed_path) else {
        return;
    };
    if let Ok(compiled) = Pattern::parse(text) {
        let matched = compiled.matches(&normal);
        let list = [compiled];
        let index = PatternIndex::new(&list);
        let mut visited = false;
        index.candidates(&normal, |_| visited = true);
        assert!(
            !matched || visited,
            "the index skipped a pattern that matches"
        );
    }
}

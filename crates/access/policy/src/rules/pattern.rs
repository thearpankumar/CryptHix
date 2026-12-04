//! Glob patterns over vault-relative paths (A2).

use crypthix_core::index::MAX_COMPONENT_LEN;

use crate::rules::{NormalPath, PathError};

/// The longest pattern, in bytes.
pub const MAX_PATTERN_LEN: usize = 512;

/// The most components a pattern may have.
pub const MAX_PATTERN_SEGMENTS: usize = 32;

/// A compiled pattern. The syntax is small on purpose:
///
/// - `*` matches any run of characters inside one component, never a `/`;
/// - `?` matches one character inside one component;
/// - `**` as a whole component matches any number of components, including none, so
///   `.ssh/**` matches `.ssh` itself and everything below it;
/// - anything else is literal; letters match without regard to ASCII case.
///
/// There are no classes, braces or escapes, and `**` inside a component is refused: a syntax
/// that is not there cannot be misread. A pattern is relative to the vault and refused when it
/// is absolute, starts with `~`, has an empty, `.` or `..` component or a control character.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Pattern {
    segments: Vec<Segment>,
    literal_bytes: usize,
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Segment {
    /// `**`.
    AnyDepth,
    /// A component with `*` and `?` in it, lower-cased.
    Text(Vec<u8>),
}

impl Pattern {
    /// Compiles `text`.
    ///
    /// # Errors
    ///
    /// The first rule the pattern breaks.
    pub fn parse(text: &str) -> Result<Self, PathError> {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            return Err(PathError::Empty);
        }
        if bytes
            .first()
            .is_some_and(|byte| matches!(byte, b'/' | b'~'))
        {
            return Err(PathError::Absolute);
        }
        if bytes.len() > MAX_PATTERN_LEN {
            return Err(PathError::TooLong);
        }
        let mut segments = Vec::new();
        let mut literal_bytes = 0usize;
        for part in bytes.split(|byte| *byte == b'/') {
            if segments.len() == MAX_PATTERN_SEGMENTS {
                return Err(PathError::TooDeep);
            }
            if part.contains(&0) {
                return Err(PathError::Nul);
            }
            if part.iter().any(u8::is_ascii_control) {
                return Err(PathError::Control);
            }
            match part {
                b"" => return Err(PathError::EmptyComponent),
                b"." => return Err(PathError::Dot),
                b".." => return Err(PathError::DotDot),
                b"**" => segments.push(Segment::AnyDepth),
                _ => {
                    if part.len() > MAX_COMPONENT_LEN {
                        return Err(PathError::TooLong);
                    }
                    let unsupported = part.windows(2).any(|pair| pair == b"**")
                        || part
                            .iter()
                            .any(|byte| matches!(byte, b'[' | b']' | b'{' | b'}' | b'\\'));
                    if unsupported {
                        return Err(PathError::Unsupported);
                    }
                    literal_bytes += part
                        .iter()
                        .filter(|byte| !matches!(byte, b'*' | b'?'))
                        .count();
                    segments.push(Segment::Text(part.to_ascii_lowercase()));
                }
            }
        }
        Ok(Self {
            segments,
            literal_bytes,
        })
    }

    /// Whether `path` matches.
    #[must_use]
    pub fn matches(&self, path: &NormalPath) -> bool {
        let count = path.segment_count();
        let (mut at, mut from) = (0usize, 0usize);
        // The last `**` seen and the component it is currently made to stop before.
        let mut star: Option<(usize, usize)> = None;
        while from < count {
            match self.segments.get(at) {
                Some(Segment::AnyDepth) => {
                    star = Some((at, from));
                    at += 1;
                }
                Some(Segment::Text(text)) if component_matches(text, path.segment(from)) => {
                    at += 1;
                    from += 1;
                }
                _ => match star {
                    Some((star_at, star_from)) => {
                        at = star_at + 1;
                        from = star_from + 1;
                        star = Some((star_at, star_from + 1));
                    }
                    None => return false,
                },
            }
        }
        self.segments
            .get(at..)
            .is_some_and(|rest| rest.iter().all(|s| *s == Segment::AnyDepth))
    }

    /// How many bytes of the pattern are not wildcards: more of them is more specific.
    #[must_use]
    pub const fn literal_bytes(&self) -> usize {
        self.literal_bytes
    }

    /// How many components it has.
    #[must_use]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Whether it has a `**` component.
    #[must_use]
    pub fn has_any_depth(&self) -> bool {
        self.segments.contains(&Segment::AnyDepth)
    }

    /// The last component that has no wildcard: every path the pattern matches has it somewhere.
    #[must_use]
    pub fn anchor(&self) -> Option<&[u8]> {
        self.segments.iter().rev().find_map(Segment::literal)
    }

    /// The first component, if it has no wildcard.
    #[must_use]
    pub fn first_literal(&self) -> Option<&[u8]> {
        self.segments.first().and_then(Segment::literal)
    }

    /// The last component, if it has no wildcard.
    #[must_use]
    pub fn last_literal(&self) -> Option<&[u8]> {
        self.segments.last().and_then(Segment::literal)
    }
}

/// Whether the lower-cased `text` matches the component pattern `pattern` (`*`, `?`, literals).
fn component_matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut at, mut from) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while from < text.len() {
        match pattern.get(at) {
            Some(b'*') => {
                star = Some((at, from));
                at += 1;
            }
            Some(b'?') => {
                at += 1;
                from += 1;
            }
            Some(byte) if text.get(from) == Some(byte) => {
                at += 1;
                from += 1;
            }
            _ => match star {
                Some((star_at, star_from)) => {
                    at = star_at + 1;
                    from = star_from + 1;
                    star = Some((star_at, star_from + 1));
                }
                None => return false,
            },
        }
    }
    pattern
        .get(at..)
        .is_some_and(|rest| rest.iter().all(|byte| *byte == b'*'))
}

impl Segment {
    fn literal(&self) -> Option<&[u8]> {
        match self {
            Segment::Text(text) if !text.iter().any(|byte| matches!(byte, b'*' | b'?')) => {
                Some(text)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn matches(pattern: &str, path: &str) -> bool {
        let pattern = Pattern::parse(pattern).expect("valid pattern");
        pattern.matches(&NormalPath::parse(path.as_bytes()).expect("valid path"))
    }

    #[test]
    fn a_star_never_crosses_a_slash() {
        assert!(matches("a/*", "a/b"));
        assert!(!matches("a/*", "a/b/c"));
        assert!(!matches("a/*", "a"));
        assert!(matches("*", "a"));
        assert!(!matches("*", "a/b"));
        assert!(matches("*.pem", "key.pem"));
        assert!(!matches("*.pem", "dir/key.pem"));
        assert!(matches("a*c", "abbbc") && matches("a*c", "ac") && !matches("a*c", "ab/c"));
    }

    #[test]
    fn a_double_star_component_matches_any_depth_including_none() {
        assert!(matches(".ssh/**", ".ssh"));
        assert!(matches(".ssh/**", ".ssh/id_rsa"));
        assert!(matches(".ssh/**", ".ssh/a/b/c"));
        assert!(!matches(".ssh/**", "x/.ssh/id_rsa"));
        assert!(matches("**/.ssh/**", "x/y/.ssh/id_rsa"));
        assert!(matches("**/.env*", ".env"));
        assert!(matches("**/.env*", "a/b/.env.local"));
        assert!(!matches("**/.env*", "a/.env.d/x"));
        assert!(matches("**", "anything/at/all"));
        assert!(
            matches("a/**/b", "a/b") && matches("a/**/b", "a/x/y/b") && !matches("a/**/b", "a/x")
        );
    }

    #[test]
    fn a_question_mark_is_one_character_of_one_component() {
        assert!(matches("a?c", "abc"));
        assert!(!matches("a?c", "ac") && !matches("a?c", "abbc"));
        assert!(matches("id_??a", "id_rsa"));
    }

    #[test]
    fn letters_match_without_regard_to_case_and_dots_are_ordinary() {
        assert!(matches("**/.env*", "A/.ENV.Local"));
        assert!(matches("Projects/**", "projects/x"));
        assert!(matches("*", ".hidden"), "a star matches a leading dot");
        assert!(matches("?env", ".env"));
    }

    #[test]
    fn a_pattern_is_refused_with_its_reason() {
        let cases: [(&str, PathError); 15] = [
            ("", PathError::Empty),
            ("/a", PathError::Absolute),
            ("~/vault/a", PathError::Absolute),
            ("a//b", PathError::EmptyComponent),
            ("a/", PathError::EmptyComponent),
            ("./a", PathError::Dot),
            ("a/../b", PathError::DotDot),
            ("a\0b", PathError::Nul),
            ("a\nb", PathError::Control),
            ("a**", PathError::Unsupported),
            ("**a", PathError::Unsupported),
            ("a/***", PathError::Unsupported),
            ("[ab]", PathError::Unsupported),
            ("{a,b}", PathError::Unsupported),
            ("a\\b", PathError::Unsupported),
        ];
        for (text, error) in cases {
            assert_eq!(Pattern::parse(text).map(|_| ()), Err(error), "{text:?}");
        }
    }

    #[test]
    fn the_bounds_are_exact() {
        let at_limit = "a".repeat(255);
        assert!(Pattern::parse(&at_limit).is_ok());
        assert_eq!(
            Pattern::parse(&"a".repeat(256)).map(|_| ()),
            Err(PathError::TooLong)
        );
        // Five components of 100 bytes and four slashes are 504 bytes; the rest of the 512 is a
        // sixth.
        let sized = |len: usize| {
            let last = len - 504 - 1;
            format!(
                "{}/{}",
                vec!["a".repeat(100); 5].join("/"),
                "b".repeat(last)
            )
        };
        assert_eq!(sized(MAX_PATTERN_LEN).len(), MAX_PATTERN_LEN);
        assert!(Pattern::parse(&sized(MAX_PATTERN_LEN)).is_ok());
        assert_eq!(sized(MAX_PATTERN_LEN + 1).len(), MAX_PATTERN_LEN + 1);
        assert_eq!(
            Pattern::parse(&sized(MAX_PATTERN_LEN + 1)).map(|_| ()),
            Err(PathError::TooLong)
        );
        let deep = vec!["a"; MAX_PATTERN_SEGMENTS].join("/");
        assert!(Pattern::parse(&deep).is_ok());
        let deeper = vec!["a"; MAX_PATTERN_SEGMENTS + 1].join("/");
        assert_eq!(Pattern::parse(&deeper).map(|_| ()), Err(PathError::TooDeep));
    }

    #[test]
    fn the_parts_a_rule_is_ranked_and_indexed_by() {
        let pattern = Pattern::parse("projects/*/.env*").expect("valid");
        assert_eq!(pattern.literal_bytes(), "projects".len() + ".env".len());
        assert_eq!(pattern.segment_count(), 3);
        assert!(!pattern.has_any_depth());
        assert_eq!(pattern.first_literal(), Some(&b"projects"[..]));
        assert_eq!(pattern.last_literal(), None);
        let rooted = Pattern::parse("a/**/B").expect("valid");
        assert!(rooted.has_any_depth());
        assert_eq!(rooted.last_literal(), Some(&b"b"[..]));
        assert_eq!(Pattern::parse("**/x").expect("valid").first_literal(), None);
    }

    #[test]
    fn a_hostile_pattern_does_not_take_exponential_time() {
        let pattern = Pattern::parse("**/*a*a*a*a*a*a*a*a*a*b").expect("valid");
        let long = format!("{}/{}", "a".repeat(120), "a".repeat(120));
        let path = NormalPath::parse(long.as_bytes()).expect("valid");
        assert!(!pattern.matches(&path));
        let many = Pattern::parse(&vec!["**"; 16].join("/")).expect("valid");
        assert!(many.matches(&path));
    }

    /// A slow reference: recursion over components and characters with no shortcuts.
    fn reference(pattern: &[&str], path: &[&str]) -> bool {
        match pattern.split_first() {
            None => path.is_empty(),
            Some((&"**", rest)) => (0..=path.len()).any(|skip| reference(rest, &path[skip..])),
            Some((first, rest)) => match path.split_first() {
                Some((head, tail)) => {
                    component(first.as_bytes(), head.as_bytes()) && reference(rest, tail)
                }
                None => false,
            },
        }
    }

    fn component(pattern: &[u8], text: &[u8]) -> bool {
        match pattern.split_first() {
            None => text.is_empty(),
            Some((b'*', rest)) => (0..=text.len()).any(|skip| component(rest, &text[skip..])),
            Some((b'?', rest)) => !text.is_empty() && component(rest, &text[1..]),
            Some((byte, rest)) => {
                text.first()
                    .is_some_and(|other| other.eq_ignore_ascii_case(byte))
                    && component(rest, &text[1..])
            }
        }
    }

    proptest! {
        #[test]
        fn it_agrees_with_the_slow_reference(
            pattern in proptest::collection::vec(proptest::sample::select(vec!["a", "b", "A", "*", "?", "**", "a*", "*b", "?a", ".e*"]), 1..6),
            path in proptest::collection::vec(proptest::sample::select(vec!["a", "b", "ab", "ba", "aab", ".env", "B", "A"]), 1..6),
        ) {
            let pattern_text = pattern.join("/");
            let path_text = path.join("/");
            let compiled = Pattern::parse(&pattern_text).expect("valid");
            let normal = NormalPath::parse(path_text.as_bytes()).expect("valid");
            let (p, q) = (pattern.clone(), path.clone());
            prop_assert_eq!(compiled.matches(&normal), reference(&p, &q), "{} vs {}", pattern_text, path_text);
        }
    }
}

//! Finding the patterns that can match a path without trying them all.

use std::collections::HashMap;

use crate::rules::{NormalPath, Pattern};

/// An index over a list of patterns. Every pattern that has a component without a wildcard can
/// match only a path that has that component somewhere, so it is filed under its last such
/// component; the others (`**/*.pem`, `*`) are tried for every path. A lookup then costs one
/// hash per component of the path plus the patterns that are tried for every path, not one
/// match per pattern.
#[derive(Debug, Default)]
pub struct PatternIndex {
    by_component: HashMap<Vec<u8>, Vec<u32>>,
    always: Vec<u32>,
}

impl PatternIndex {
    /// Files the patterns in order; a pattern's number is its place in `patterns`.
    pub fn new<'p>(patterns: impl IntoIterator<Item = &'p Pattern>) -> Self {
        let mut index = Self::default();
        for (number, pattern) in patterns.into_iter().enumerate() {
            let Ok(number) = u32::try_from(number) else {
                break;
            };
            match pattern.anchor() {
                Some(component) => {
                    index
                        .by_component
                        .entry(component.to_vec())
                        .or_default()
                        .push(number);
                }
                None => index.always.push(number),
            }
        }
        index
    }

    /// Calls `visit` with the number of each pattern that may match `path`. A number can come
    /// more than once, when the path repeats a component; every pattern that matches is
    /// visited at least once.
    pub fn candidates(&self, path: &NormalPath, mut visit: impl FnMut(u32)) {
        for at in 0..path.segment_count() {
            if let Some(numbers) = self.by_component.get(path.segment(at)) {
                numbers.iter().copied().for_each(&mut visit);
            }
        }
        self.always.iter().copied().for_each(visit);
    }

    /// How many patterns are tried for every path.
    #[must_use]
    pub fn always_len(&self) -> usize {
        self.always.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn patterns(texts: &[&str]) -> Vec<Pattern> {
        texts
            .iter()
            .map(|text| Pattern::parse(text).expect("valid"))
            .collect()
    }

    fn visited(index: &PatternIndex, path: &str) -> Vec<u32> {
        let path = NormalPath::parse(path.as_bytes()).expect("valid");
        let mut numbers = Vec::new();
        index.candidates(&path, |number| numbers.push(number));
        numbers.sort_unstable();
        numbers.dedup();
        numbers
    }

    #[test]
    fn a_pattern_is_tried_only_for_paths_with_its_component() {
        let list = patterns(&[
            "projects/web/**",
            ".ssh/**",
            "**/*.pem",
            "**/.env*",
            "docs/readme",
        ]);
        let index = PatternIndex::new(&list);
        assert_eq!(index.always_len(), 2);
        assert_eq!(visited(&index, "projects/web/a"), vec![0, 2, 3]);
        assert_eq!(visited(&index, ".ssh/id_rsa"), vec![1, 2, 3]);
        assert_eq!(visited(&index, "other/file"), vec![2, 3]);
        assert_eq!(visited(&index, "DOCS/README"), vec![2, 3, 4]);
    }

    proptest! {
        #[test]
        fn every_pattern_that_matches_is_visited(
            texts in proptest::collection::vec(proptest::sample::select(vec!["a", "a/**", "**/b", "a/*/b", "**/*.x", "*", "b/**/a", "**", "?", "a?/b"]), 1..8),
            path in proptest::collection::vec(proptest::sample::select(vec!["a", "b", "ab", "a1", "q.x"]), 1..5),
        ) {
            let list: Vec<Pattern> = texts.iter().map(|text| Pattern::parse(text).expect("valid")).collect();
            let index = PatternIndex::new(&list);
            let normal = NormalPath::parse(path.join("/").as_bytes()).expect("valid");
            let seen = visited(&index, &path.join("/"));
            for (number, pattern) in list.iter().enumerate() {
                if pattern.matches(&normal) {
                    prop_assert!(seen.contains(&u32::try_from(number).expect("small")), "{} vs {}", texts[number], path.join("/"));
                }
            }
        }
    }
}

//! What the guard knows of the canaries: path hashes only, never a path (A-14).

use std::collections::HashMap;

use crypthix_crypto::hash;
use crypthix_crypto::label::HashLabel;

use crate::canary::CanaryKind;

/// The hash of a path as the deny log names it: the tag `path`, a zero byte and the bytes. A
/// path is never kept or logged in the clear (FS-84).
#[must_use]
pub fn path_hash(path: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(path.len() + 5);
    input.extend_from_slice(b"path\0");
    input.extend_from_slice(path);
    *hash::hash(HashLabel::File, &input).as_bytes()
}

/// The most canaries the guard watches: the most a record of the log names (`crypthix-log`'s
/// `MAX_CANARIES`, which the vault's tests compare).
pub const MAX_WATCHED: usize = 32;

/// The canaries of one vault by the hash of their path.
#[derive(Default, Debug)]
pub struct CanaryRegistry {
    by_hash: HashMap<[u8; 32], CanaryKind>,
}

impl CanaryRegistry {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the canary at `path` (an exact path without a leading slash).
    pub fn insert(&mut self, path: &[u8], kind: CanaryKind) {
        self.insert_hash(path_hash(path), kind);
    }

    /// Adds a canary by the hash of its path, as the log keeps it.
    pub fn insert_hash(&mut self, hash: [u8; 32], kind: CanaryKind) {
        if self.by_hash.len() < MAX_WATCHED || self.by_hash.contains_key(&hash) {
            self.by_hash.insert(hash, kind);
        }
    }

    /// The kind of the canary at `path`, if it is one, or of a directory entry below a canary
    /// folder is never a canary: only exact paths match.
    #[must_use]
    pub fn kind_of(&self, path: &[u8]) -> Option<CanaryKind> {
        self.by_hash.get(&path_hash(path)).copied()
    }

    /// Whether `hash` is the hash of a canary's path.
    #[must_use]
    pub fn contains_hash(&self, hash: &[u8; 32]) -> bool {
        self.by_hash.contains_key(hash)
    }

    /// How many canaries there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// The hashes, sorted, for the log's record of the set.
    #[must_use]
    pub fn hashes(&self) -> Vec<[u8; 32]> {
        let mut all: Vec<[u8; 32]> = self.by_hash.keys().copied().collect();
        all.sort_unstable();
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_hash_is_the_deny_logs_tagged_hash_and_differs_by_path() {
        // The deny log of the policy crate computes the same thing: tag, 0, bytes under
        // `HashLabel::File`; this pins the layout (the daemon's test compares both).
        let mut input = b"path\0".to_vec();
        input.extend_from_slice(b"a/.env");
        assert_eq!(
            path_hash(b"a/.env"),
            *hash::hash(HashLabel::File, &input).as_bytes()
        );
        assert_ne!(path_hash(b"a/.env"), path_hash(b"a/.env2"));
    }

    #[test]
    fn only_an_exact_path_is_a_canary_and_the_hashes_are_sorted() {
        let mut registry = CanaryRegistry::new();
        registry.insert(b"proj/.env", CanaryKind::Env);
        registry.insert(b"proj/.ssh/id_ed25519", CanaryKind::SshKey);
        assert_eq!(registry.len(), 2);
        assert_eq!(registry.kind_of(b"proj/.env"), Some(CanaryKind::Env));
        assert_eq!(registry.kind_of(b"proj/.env/x"), None);
        assert_eq!(registry.kind_of(b"proj"), None);
        assert_eq!(registry.kind_of(b"proj/.ssh"), None);
        let hashes = registry.hashes();
        assert!(hashes.windows(2).all(|w| w[0] < w[1]));
        let mut again = CanaryRegistry::new();
        for h in hashes {
            again.insert_hash(h, CanaryKind::Document);
        }
        assert_eq!(again.kind_of(b"proj/.env"), Some(CanaryKind::Document));
    }

    #[test]
    fn a_registry_is_bounded() {
        let mut registry = CanaryRegistry::new();
        for i in 0..1000_u32 {
            registry.insert(format!("d/{i}").as_bytes(), CanaryKind::Document);
        }
        assert_eq!(registry.len(), MAX_WATCHED);
        // The cap is exact: one more is not watched, one already watched can be set again.
        let extra = path_hash(b"d/extra");
        registry.insert_hash(extra, CanaryKind::Document);
        assert!(!registry.contains_hash(&extra));
        registry.insert(b"d/0", CanaryKind::Env);
        assert_eq!(registry.len(), MAX_WATCHED);
        assert_eq!(registry.kind_of(b"d/0"), Some(CanaryKind::Env));
    }
}

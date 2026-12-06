//! The key that decides where the nodes of one tree are cut (format spec 10.5, FS-95).

use std::fmt;

use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_crypto::label::MacKeyLabel;
use crypthix_crypto::mac;
use crypthix_crypto::secure_mem::MemError;

use crate::blob::{MetaContext, MetaKind};

/// `K_split_e` of one kind of tree in one epoch of one vault: a MAC key, used for nothing but
/// the keyed word of an item. A writer asks it for one word per item, and the item is a candidate to
/// end its node if the word has its top bits zero (FS-95). A reader never uses it: it checks no
/// cut. A holder of an epoch's keys derives it with the others all the same, a slot of the key
/// pool and about 0.4 µs a tree (`measure_tests`), so a pure reader pays that and no mapping.
pub struct SplitKey {
    key: MacKey,
    kind: MetaKind,
    #[cfg(test)]
    force: Option<Force>,
}

/// The words a test seam gives in place of the keyed ones, to show that no bound of the tree
/// depends on luck.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum Force {
    /// Every item is a natural boundary.
    Always,
    /// No item is.
    Never,
}

impl SplitKey {
    /// `K_split_e = KDF(KEK_e, -, kdf/tree-split-key, vault_id ‖ u32be(e) ‖ u8 kind)` for the
    /// context's kind and epoch (FS-38).
    ///
    /// # Errors
    ///
    /// [`MemError`] if protected memory cannot be allocated for the key.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after `kek` was made.
    pub fn derive(kek: &KdfKey, context: &MetaContext) -> Result<Self, MemError> {
        let kdf_context = KdfContext::new()
            .field(context.vault_id().as_bytes())
            .u32be(context.epoch().get())
            .field(&[context.kind().code()]);
        let key: MacKey = kdf::kdf(kek, None, MacKeyLabel::TreeSplitKey, &kdf_context)?;
        Ok(Self {
            key,
            kind: context.kind(),
            #[cfg(test)]
            force: None,
        })
    }

    /// The kind of tree this key cuts.
    #[must_use]
    pub const fn kind(&self) -> MetaKind {
        self.kind
    }

    /// The word of the item with sort key `key` at `level`: the first 8 bytes, big-endian, of
    /// `MAC(K_split_e, u8 level ‖ key)`.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after the key was made.
    #[must_use]
    pub(crate) fn word(&self, level: u8, key: &[u8]) -> u64 {
        #[cfg(test)]
        match self.force {
            Some(Force::Always) => return 0,
            Some(Force::Never) => return u64::MAX,
            None => {}
        }
        // The level byte and then the key, fed to the MAC in parts: no copy of the key.
        let mut word = mac::Mac::new(&self.key);
        word.update(&[level]).update(key);
        u64::from_be_bytes(word.finalize().prefix::<8>())
    }

    /// A key that forces every word, for tests of the bounds.
    #[cfg(test)]
    pub(crate) fn with_force(mut self, force: Force) -> Self {
        self.force = Some(force);
        self
    }
}

/// Prints the kind, never the key.
impl fmt::Debug for SplitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SplitKey")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use crypthix_types::id::{Epoch, VaultId};

    use super::*;

    fn context(kind: MetaKind, epoch: u32, vault: u8) -> MetaContext {
        MetaContext::new(
            VaultId::try_from_bytes([vault; 16]).expect("non-zero"),
            kind,
            Epoch::try_new(epoch).expect("non-zero"),
        )
    }

    fn kek() -> KdfKey {
        KdfKey::from_bytes([5; 32]).expect("non-zero")
    }

    #[test]
    fn the_word_is_the_mac_under_the_registered_label_and_context() {
        // Every tree of FS-95 item 6 has its own kind byte in the context: 0x03 index, 0x04 key
        // table, 0x05 location, 0x06 pack table and 0x08 GC candidates.
        let kinds = [
            (MetaKind::Index, 0x03u8),
            (MetaKind::KeyTable, 0x04),
            (MetaKind::Location, 0x05),
            (MetaKind::PackTable, 0x06),
            (MetaKind::GcCandidate, 0x08),
            (MetaKind::Snapshot, 0x07),
        ];
        for (kind, code) in kinds {
            let split = SplitKey::derive(&kek(), &context(kind, 2, 1)).expect("derives");
            let mut ctx = vec![1u8; 16];
            ctx.extend_from_slice(&2u32.to_be_bytes());
            ctx.push(code);
            let key: MacKey = kdf::kdf(
                &kek(),
                None,
                MacKeyLabel::TreeSplitKey,
                &KdfContext::from_bytes(ctx),
            )
            .expect("derives");
            let mut input = vec![4u8];
            input.extend_from_slice(b"some/path");
            let expected = u64::from_be_bytes(mac::mac(&key, &input).prefix::<8>());
            assert_eq!(split.word(4, b"some/path"), expected, "{kind:?}");
            assert_ne!(expected, 0);
        }
    }

    #[test]
    fn kind_epoch_vault_level_and_key_each_change_the_word() {
        let base = SplitKey::derive(&kek(), &context(MetaKind::Index, 2, 1)).expect("derives");
        let word = base.word(0, b"k");
        assert_eq!(base.word(0, b"k"), word, "deterministic");
        assert_ne!(base.word(1, b"k"), word, "level");
        assert_ne!(base.word(0, b"l"), word, "key");
        for other in [
            context(MetaKind::KeyTable, 2, 1),
            context(MetaKind::Index, 3, 1),
            context(MetaKind::Index, 2, 2),
        ] {
            let split = SplitKey::derive(&kek(), &other).expect("derives");
            assert_ne!(split.word(0, b"k"), word, "{other:?}");
        }
        let other_kek = KdfKey::from_bytes([6; 32]).expect("non-zero");
        let split = SplitKey::derive(&other_kek, &context(MetaKind::Index, 2, 1)).expect("derives");
        assert_ne!(split.word(0, b"k"), word, "kek");
    }

    #[test]
    fn debug_never_shows_the_key() {
        let split = SplitKey::derive(&kek(), &context(MetaKind::Index, 2, 1)).expect("derives");
        assert_eq!(format!("{split:?}"), "SplitKey { kind: Index, .. }");
    }
}

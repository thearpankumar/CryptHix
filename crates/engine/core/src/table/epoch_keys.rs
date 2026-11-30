//! The keys an epoch's KEK gives, and the keyring of epochs a reader holds (FS-38).

use std::fmt;

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::{AadLabel, SealKeyLabel};
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DekId, Epoch, ObjectId, PackId, VaultId};

use crate::blob::{MetaContext, MetaKey, MetaKind};
use crate::error::{ReadError, WriteError};
use crate::table::KeyEntry;

/// `K_idx_e`, `K_kt_e`, `K_loc_e`, `K_pt_e`, `K_dekwrap_e` and `K_pkwrap_e` of one epoch of one
/// vault (FS-38), made from that epoch's KEK. The KEK comes in as a typed key; where it comes
/// from is the key hierarchy's work (E6).
pub struct EpochKeys {
    vault_id: VaultId,
    epoch: Epoch,
    index: MetaKey,
    key_table: MetaKey,
    location: MetaKey,
    pack_table: MetaKey,
    gc_candidate: MetaKey,
    dek_wrap: SealKey,
    pack_key_wrap: SealKey,
}

impl EpochKeys {
    /// Derives the six keys of `epoch` from its KEK.
    ///
    /// # Errors
    ///
    /// [`MemError`] if protected memory cannot be allocated for a key.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after `kek` was made.
    pub fn derive(kek: &KdfKey, vault_id: VaultId, epoch: Epoch) -> Result<Self, MemError> {
        let meta = |kind| MetaKey::derive(kek, MetaContext::new(vault_id, kind, epoch));
        let context = KdfContext::new()
            .field(vault_id.as_bytes())
            .u32be(epoch.get());
        Ok(Self {
            vault_id,
            epoch,
            index: meta(MetaKind::Index)?,
            key_table: meta(MetaKind::KeyTable)?,
            location: meta(MetaKind::Location)?,
            pack_table: meta(MetaKind::PackTable)?,
            gc_candidate: meta(MetaKind::GcCandidate)?,
            dek_wrap: kdf::kdf(kek, None, SealKeyLabel::DekWrap, &context)?,
            pack_key_wrap: kdf::kdf(kek, None, SealKeyLabel::PackKeyWrap, &context)?,
        })
    }

    /// The vault.
    #[must_use]
    pub const fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// The epoch.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// The key that seals nodes of `kind`: the index, key table, location tree, pack table or
    /// GC-candidate tree (whose seal key is the location tree's, 10.4).
    ///
    /// # Errors
    ///
    /// [`FormatError::MissingKey`] for any other kind (a snapshot node, a manifest and anything unknown have no key here),
    /// never a stand-in key (FS-30).
    pub fn meta_key(&self, kind: MetaKind) -> Result<&MetaKey, FormatError> {
        match kind {
            MetaKind::Index => Ok(&self.index),
            MetaKind::KeyTable => Ok(&self.key_table),
            MetaKind::Location => Ok(&self.location),
            MetaKind::PackTable => Ok(&self.pack_table),
            MetaKind::GcCandidate => Ok(&self.gc_candidate),
        }
    }

    /// Wraps a DEK for the key table, with the AAD of section 9.7: vault, object, DEK ID, salt
    /// and this epoch.
    ///
    /// # Errors
    ///
    /// [`WriteError::Format`] with `ZeroValue` for an all-zero salt (FS-03); [`WriteError::Random`]
    /// or [`WriteError::Seal`] as for any seal.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn wrap_dek(
        &self,
        object_id: ObjectId,
        dek_id: DekId,
        dek_salt: [u8; 32],
        dek: &KdfKey,
    ) -> Result<KeyEntry, WriteError> {
        if dek_salt == [0; 32] {
            return Err(FormatError::ZeroValue.into());
        }
        let wrap = cx_aead::seal_key(
            &self.dek_wrap,
            &self.dek_aad(&object_id, &dek_id, &dek_salt, self.epoch),
            dek,
        )?;
        Ok(KeyEntry {
            object_id,
            dek_id,
            dek_salt,
            wrap_epoch: self.epoch,
            wrap: wrap.try_into().map_err(|_| FormatError::Layout)?,
        })
    }

    /// Opens the DEK of `entry`.
    ///
    /// # Errors
    ///
    /// [`FormatError::MissingKey`] if the entry is wrapped under another epoch; `Decrypt` if the
    /// wrap does not open for this object, DEK ID, salt and epoch (FS-50); `ZeroValue`
    /// for an all-zero key.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn unwrap_dek(&self, entry: &KeyEntry) -> Result<KdfKey, ReadError> {
        if entry.wrap_epoch != self.epoch {
            return Err(FormatError::MissingKey.into());
        }
        let aad = self.dek_aad(
            &entry.object_id,
            &entry.dek_id,
            &entry.dek_salt,
            entry.wrap_epoch,
        );
        Ok(cx_aead::open_key(&self.dek_wrap, &aad, &entry.wrap)?)
    }

    /// Wraps a pack key for the pack table, with the AAD of section 9.7: vault, pack and this
    /// epoch.
    ///
    /// # Errors
    ///
    /// [`WriteError::Random`] or [`WriteError::Seal`] as for any seal.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn wrap_pack_key(
        &self,
        pack_id: &PackId,
        pack_key: &KdfKey,
    ) -> Result<[u8; 104], WriteError> {
        let wrap = cx_aead::seal_key(&self.pack_key_wrap, &self.pack_aad(pack_id), pack_key)?;
        Ok(wrap.try_into().map_err(|_| FormatError::Layout)?)
    }

    /// Opens a pack key from a pack record's wrap.
    ///
    /// # Errors
    ///
    /// `Decrypt` if the wrap does not open for this pack and epoch (FS-50), `ZeroValue` for an
    /// all-zero key.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn unwrap_pack_key(&self, pack_id: &PackId, wrap: &[u8; 104]) -> Result<KdfKey, ReadError> {
        Ok(cx_aead::open_key(
            &self.pack_key_wrap,
            &self.pack_aad(pack_id),
            wrap,
        )?)
    }

    /// `aad/dek-wrap ‖ fmt ‖ suite ‖ vault_id ‖ object_id ‖ dek_id ‖ dek_salt ‖ u32be(epoch)`.
    fn dek_aad(
        &self,
        object_id: &ObjectId,
        dek_id: &DekId,
        dek_salt: &[u8; 32],
        epoch: Epoch,
    ) -> Aad {
        Aad::new(AadLabel::DekWrap)
            .field(self.vault_id.as_bytes())
            .field(object_id.as_bytes())
            .field(dek_id.as_bytes())
            .field(dek_salt)
            .u32be(epoch.get())
    }

    /// `aad/pack-key-wrap ‖ fmt ‖ suite ‖ vault_id ‖ pack_id ‖ u32be(epoch)`.
    fn pack_aad(&self, pack_id: &PackId) -> Aad {
        Aad::new(AadLabel::PackKeyWrap)
            .field(self.vault_id.as_bytes())
            .field(pack_id.as_bytes())
            .u32be(self.epoch.get())
    }
}

/// Prints the vault and epoch, never a key.
impl fmt::Debug for EpochKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochKeys")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// The epochs a reader can open, for one vault. A lookup that misses is
/// [`FormatError::MissingKey`] and never a default key (FS-30).
#[derive(Debug)]
pub struct EpochKeyring {
    vault_id: VaultId,
    epochs: Vec<EpochKeys>,
}

impl EpochKeyring {
    /// An empty keyring for a vault.
    #[must_use]
    pub const fn new(vault_id: VaultId) -> Self {
        Self {
            vault_id,
            epochs: Vec::new(),
        }
    }

    /// The vault the keys are for.
    #[must_use]
    pub const fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// Adds an epoch.
    ///
    /// # Errors
    ///
    /// [`FormatError::Binding`] if the keys are of another vault or the epoch is already held.
    pub fn insert(&mut self, keys: EpochKeys) -> Result<(), FormatError> {
        if keys.vault_id != self.vault_id || self.get(keys.epoch).is_ok() {
            return Err(FormatError::Binding);
        }
        self.epochs.push(keys);
        Ok(())
    }

    /// The keys of `epoch`.
    ///
    /// # Errors
    ///
    /// [`FormatError::MissingKey`] if the keyring holds no such epoch.
    pub fn get(&self, epoch: Epoch) -> Result<&EpochKeys, FormatError> {
        self.epochs
            .iter()
            .find(|keys| keys.epoch == epoch)
            .ok_or(FormatError::MissingKey)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::table::test_support::epoch;

    pub(crate) fn kek(n: u8) -> KdfKey {
        KdfKey::from_bytes([n; 32]).expect("non-zero")
    }

    pub(crate) fn vault() -> VaultId {
        VaultId::try_from_bytes([1; 16]).expect("non-zero")
    }

    pub(crate) fn keys(n: u8, e: u32) -> EpochKeys {
        EpochKeys::derive(&kek(n), vault(), epoch(e)).expect("derives")
    }

    fn ids() -> (ObjectId, DekId) {
        (
            ObjectId::try_from_bytes([3; 16]).expect("non-zero"),
            DekId::try_from_bytes([4; 16]).expect("non-zero"),
        )
    }

    #[test]
    fn meta_keys_are_those_of_fs_38_and_other_kinds_are_missing() {
        let keys = keys(5, 2);
        for kind in [
            MetaKind::Index,
            MetaKind::KeyTable,
            MetaKind::Location,
            MetaKind::PackTable,
            MetaKind::GcCandidate,
        ] {
            let derived = MetaKey::derive(&kek(5), MetaContext::new(vault(), kind, epoch(2)))
                .expect("derives");
            let got = keys.meta_key(kind).expect("held");
            assert_eq!(got.context(), derived.context());
            assert_eq!(got.seal_key().to_bytes(), derived.seal_key().to_bytes());
        }
        // 10.4: kind 0x08 is sealed under K_loc_e, the location tree's key; what keeps a
        // candidate node from a location node is the kind byte of the AAD (and the split key,
        // which is of the kind).
        let location = keys.meta_key(MetaKind::Location).expect("held");
        let candidate = keys.meta_key(MetaKind::GcCandidate).expect("held");
        assert_eq!(
            candidate.seal_key().to_bytes(),
            location.seal_key().to_bytes()
        );
        assert_eq!(candidate.context().kind(), MetaKind::GcCandidate);
        assert_eq!(candidate.split_key().kind(), MetaKind::GcCandidate);
        assert_ne!(candidate.split_key().kind(), location.split_key().kind());
    }

    #[test]
    fn a_dek_wrap_is_bound_to_object_dek_salt_and_epoch() {
        let (object, dek_id) = ids();
        let dek = KdfKey::from_bytes([9; 32]).expect("non-zero");
        let keys = keys(5, 2);
        let entry = keys.wrap_dek(object, dek_id, [6; 32], &dek).expect("wraps");
        assert_eq!(
            (entry.object_id, entry.dek_id, entry.dek_salt),
            (object, dek_id, [6; 32])
        );
        assert_eq!(entry.wrap_epoch.get(), 2);
        let opened = keys.unwrap_dek(&entry).expect("opens");
        assert_eq!(opened.to_bytes(), dek.to_bytes());
        let decrypt = Err(ReadError::Format(FormatError::Decrypt));
        let open = |changed: KeyEntry| keys.unwrap_dek(&changed).map(|_| ());
        let other_object = ObjectId::try_from_bytes([8; 16]).expect("non-zero");
        let other_dek = DekId::try_from_bytes([8; 16]).expect("non-zero");
        assert_eq!(
            open(KeyEntry {
                object_id: other_object,
                ..entry
            }),
            decrypt,
            "object"
        );
        assert_eq!(
            open(KeyEntry {
                dek_id: other_dek,
                ..entry
            }),
            decrypt,
            "dek id"
        );
        assert_eq!(
            open(KeyEntry {
                dek_salt: [7; 32],
                ..entry
            }),
            decrypt,
            "salt"
        );
        let mut flipped = entry;
        flipped.wrap[103] ^= 1;
        assert_eq!(open(flipped), decrypt, "tag");
        // Another epoch's key never opens it, and an entry of another epoch is a missed key.
        let later = self::keys(5, 3);
        assert_eq!(
            later.unwrap_dek(&entry).map(|_| ()),
            Err(ReadError::Format(FormatError::MissingKey))
        );
        let forged = KeyEntry {
            wrap_epoch: epoch(3),
            ..entry
        };
        assert_eq!(
            later.unwrap_dek(&forged).map(|_| ()),
            decrypt,
            "epoch in the AAD"
        );
        assert_eq!(
            self::keys(6, 2).unwrap_dek(&entry).map(|_| ()),
            decrypt,
            "other KEK"
        );
    }

    #[test]
    fn a_zero_salt_is_refused_when_wrapping() {
        let (object, dek_id) = ids();
        let dek = KdfKey::from_bytes([9; 32]).expect("non-zero");
        assert_eq!(
            keys(5, 2)
                .wrap_dek(object, dek_id, [0; 32], &dek)
                .map(|_| ()),
            Err(WriteError::Format(FormatError::ZeroValue))
        );
    }

    #[test]
    fn a_pack_key_wrap_is_bound_to_pack_and_epoch() {
        let pack = PackId::try_from_bytes([2; 16]).expect("non-zero");
        let other = PackId::try_from_bytes([3; 16]).expect("non-zero");
        let key = KdfKey::from_bytes([9; 32]).expect("non-zero");
        let keys = keys(5, 2);
        let wrap = keys.wrap_pack_key(&pack, &key).expect("wraps");
        assert_eq!(
            keys.unwrap_pack_key(&pack, &wrap)
                .expect("opens")
                .to_bytes(),
            key.to_bytes()
        );
        let decrypt = Err(ReadError::Format(FormatError::Decrypt));
        assert_eq!(keys.unwrap_pack_key(&other, &wrap).map(|_| ()), decrypt);
        assert_eq!(
            self::keys(5, 3).unwrap_pack_key(&pack, &wrap).map(|_| ()),
            decrypt
        );
        // A DEK wrap never opens as a pack-key wrap: the labels differ.
        let (object, dek_id) = ids();
        let entry = keys.wrap_dek(object, dek_id, [6; 32], &key).expect("wraps");
        assert_eq!(
            keys.unwrap_pack_key(&pack, &entry.wrap).map(|_| ()),
            decrypt
        );
    }

    #[test]
    fn the_keyring_misses_with_missing_key_and_refuses_duplicates() {
        let mut ring = EpochKeyring::new(vault());
        assert_eq!(ring.get(epoch(2)).map(|_| ()), Err(FormatError::MissingKey));
        ring.insert(keys(5, 2)).expect("inserts");
        ring.insert(keys(5, 4)).expect("inserts");
        assert_eq!(ring.get(epoch(2)).map(|k| k.epoch().get()), Ok(2));
        assert_eq!(ring.get(epoch(4)).map(|k| k.epoch().get()), Ok(4));
        assert_eq!(ring.get(epoch(3)).map(|_| ()), Err(FormatError::MissingKey));
        assert_eq!(ring.insert(keys(6, 2)), Err(FormatError::Binding));
        let other_vault = EpochKeys::derive(
            &kek(5),
            VaultId::try_from_bytes([9; 16]).expect("non-zero"),
            epoch(7),
        )
        .expect("derives");
        assert_eq!(ring.insert(other_vault), Err(FormatError::Binding));
        let printed = format!("{:?}", keys(5, 2));
        assert!(printed.starts_with("EpochKeys { epoch: "), "{printed}");
    }
}

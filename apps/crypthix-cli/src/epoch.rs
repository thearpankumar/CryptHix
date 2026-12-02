//! The typed path from an opened epoch key file to the active epoch of a root.
//!
//! `ActiveEpoch::from_verified` of `crypthix-core` trusts its caller. This is the one place in
//! the CLI that calls it, and only with an epoch number, key file hash and KEK that
//! `crypthix_keys::unlock` produced by opening that very file (F-072).

use crypthix_core::root::ActiveEpoch;
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_keys::Unlocked;
use crypthix_types::id::Epoch;

use crate::error::CliError;

/// An epoch whose key file was opened and whose KEK is held.
#[derive(Debug)]
pub struct CheckedEpoch {
    epoch: Epoch,
    file_hash: Hash32,
    kek: KdfKey,
}

impl CheckedEpoch {
    /// The epoch `epoch` of `unlocked`, if the store showed its file (and so its hash) and its
    /// KEK opened.
    ///
    /// # Errors
    ///
    /// `MissingKey` if `unlocked` holds no file or no KEK of that epoch.
    pub fn from_unlocked(unlocked: &Unlocked, epoch: Epoch) -> Result<Self, CliError> {
        let file_hash = *unlocked
            .epoch_file_hashes
            .get(&epoch)
            .ok_or_else(|| CliError::Failed("MissingKey: no key file for the epoch".to_owned()))?;
        let kek = unlocked
            .keys
            .epoch_kek(epoch)
            .map_err(|error| CliError::failed("epoch key", &error))?;
        Ok(Self {
            epoch,
            file_hash,
            kek,
        })
    }

    /// An epoch just made by `crypthix_keys::new_epoch`, whose file was sealed there.
    #[must_use]
    pub const fn from_new(epoch: Epoch, file_hash: Hash32, kek: KdfKey) -> Self {
        Self {
            epoch,
            file_hash,
            kek,
        }
    }

    /// The epoch number.
    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// The hash of the epoch's key file.
    #[must_use]
    pub const fn file_hash(&self) -> &Hash32 {
        &self.file_hash
    }

    /// The KEK, for the epoch keyring.
    #[must_use]
    pub const fn kek(&self) -> &KdfKey {
        &self.kek
    }

    /// The root's input.
    #[must_use]
    pub fn active(&self) -> ActiveEpoch<'_> {
        ActiveEpoch::from_verified(self.epoch, self.file_hash, &self.kek)
    }
}

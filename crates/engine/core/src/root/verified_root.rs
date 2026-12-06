//! A root that passed steps 1 to 5 of FS-79.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead;
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::{AadLabel, SealKeyLabel};
use crypthix_crypto::secure_mem::MemError;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, DeviceSetSeq, Epoch, RootSeq, VaultId};
use crypthix_types::registry::Features;

use crate::error::ReadError;
use crate::root::fields::RootFields;
use crate::root::{ActiveEpoch, Chain, EpochState, LastAccepted, OpenedRoot, RootContent};

/// A root whose signature, binding to the config, device set and certificate, and monotonicity
/// were checked (FS-79 steps 1 to 5). Its clear fields can be trusted; its sealed part is still
/// sealed and nothing of it is reachable until [`open`](Self::open).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerifiedRoot {
    pub(crate) fields: RootFields,
    pub(crate) root_hash: Hash32,
    pub(crate) chain: Chain,
    /// The state this root was checked against, which step 6 needs for the keyring generation
    /// (FS-80): a reader cannot reach the sealed part without it.
    pub(crate) last: LastAccepted,
}

impl VerifiedRoot {
    /// Step 6: opens the sealed part under `K_root_s`, then checks its `keyring_gen` against the
    /// last accepted root's, so no reader reaches the content without it (FS-80).
    ///
    /// # Errors
    ///
    /// `MissingKey` for another epoch than the root's active one, `Binding` for another epoch
    /// file hash; `Truncated`, `Decrypt`, then the checks of the plaintext (`Padding`, `Schema`
    /// ...), `Binding` for an epoch set that does not agree with the clear fields and `Rollback`
    /// for a keyring generation below the last accepted root's, when that is known.
    pub fn open(self, active_epoch: &ActiveEpoch<'_>) -> Result<OpenedRoot, ReadError> {
        let fields = &self.fields;
        if active_epoch.epoch() != fields.active_epoch {
            return Err(FormatError::MissingKey.into());
        }
        if *active_epoch.file_hash() != fields.active_epoch_file_hash {
            return Err(FormatError::Binding.into());
        }
        let key = root_seal_key(active_epoch.kek(), &fields.vault_id, fields.root_seq)?;
        let aad = root_seal_aad(&fields.vault_id, fields.root_seq);
        let plain = cx_aead::open(&key, &aad, &fields.sealed)?;
        let content = RootContent::from_plaintext(plain.as_slice(), fields.features)?;
        check_epoch_set(&content, fields)?;
        if let LastAccepted::Root(last) = self.last {
            last.check_keyring_gen(content.keyring_gen)?;
            last.check_snapshot_lock(&content.snapshot_lock)?;
        }
        Ok(OpenedRoot {
            verified: self,
            content,
        })
    }

    /// Checks that the root was read from the name it has: `roots/<seq>` holds the root of that
    /// sequence (FS-92). A backend that serves an older root under a newer name would otherwise
    /// show a device its newest root.
    ///
    /// # Errors
    ///
    /// `NameMismatch` if the root's sequence is not `name`.
    pub fn check_name(&self, name: RootSeq) -> Result<(), FormatError> {
        if self.fields.root_seq == name {
            Ok(())
        } else {
            Err(FormatError::NameMismatch)
        }
    }

    /// The root's sequence number.
    #[must_use]
    pub const fn root_seq(&self) -> RootSeq {
        self.fields.root_seq
    }

    /// `H(hash/root-chain, root file)`, which the next root's `prev_root_hash` is.
    #[must_use]
    pub const fn root_hash(&self) -> &Hash32 {
        &self.root_hash
    }

    /// `prev_root_hash`, `None` at sequence 1.
    #[must_use]
    pub const fn prev_root_hash(&self) -> Option<&Hash32> {
        self.fields.prev_root_hash.as_ref()
    }

    /// How the root links to the last accepted one.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.chain
    }

    /// The vault.
    #[must_use]
    pub const fn vault_id(&self) -> &VaultId {
        &self.fields.vault_id
    }

    /// The feature bits.
    #[must_use]
    pub const fn features(&self) -> Features {
        self.fields.features
    }

    /// `min_format_version`.
    #[must_use]
    pub const fn min_format_version(&self) -> u16 {
        self.fields.min_format_version
    }

    /// The active epoch.
    #[must_use]
    pub const fn active_epoch(&self) -> Epoch {
        self.fields.active_epoch
    }

    /// The device set sequence.
    #[must_use]
    pub const fn device_set_seq(&self) -> DeviceSetSeq {
        self.fields.device_set_seq
    }

    /// The signing device.
    #[must_use]
    pub const fn signer_device_id(&self) -> &DeviceId {
        &self.fields.signer_device_id
    }

    /// When the root was issued, in Unix seconds, as the signer says.
    #[must_use]
    pub const fn issued_at(&self) -> u64 {
        self.fields.issued_at
    }
}

/// `K_root_s = KDF(KEK_active, -, kdf/root-seal, vault_id ‖ u64be(root_seq))` (FS-38): one key
/// per root, so a sealed part cannot be used under another sequence number.
pub(crate) fn root_seal_key(
    kek: &KdfKey,
    vault_id: &VaultId,
    root_seq: RootSeq,
) -> Result<SealKey, MemError> {
    let context = KdfContext::new()
        .field(vault_id.as_bytes())
        .u64be(root_seq.get());
    kdf::kdf(kek, None, SealKeyLabel::RootSeal, &context)
}

/// `aad/root-seal ‖ fmt ‖ suite ‖ vault_id ‖ u64be(root_seq)` (14.1).
pub(crate) fn root_seal_aad(vault_id: &VaultId, root_seq: RootSeq) -> Aad {
    Aad::new(AadLabel::RootSeal)
        .field(vault_id.as_bytes())
        .u64be(root_seq.get())
}

/// The epoch set must list the active epoch, in state 1 and with the file hash the clear fields
/// name, and no other epoch in state 1 (FS-78: the root commits to the active epoch file).
fn check_epoch_set(content: &RootContent, fields: &RootFields) -> Result<(), FormatError> {
    let mut found = false;
    for entry in &content.epochs {
        if entry.epoch == fields.active_epoch {
            if entry.state != EpochState::Active || entry.file_hash != fields.active_epoch_file_hash
            {
                return Err(FormatError::Binding);
            }
            found = true;
        } else if entry.state == EpochState::Active {
            return Err(FormatError::Binding);
        }
    }
    if found {
        Ok(())
    } else {
        Err(FormatError::Binding)
    }
}

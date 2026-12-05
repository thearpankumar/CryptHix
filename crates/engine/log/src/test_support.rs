//! A log over a memory backend, with one device that may sign.

use crypthix_crypto::key::SealKey;
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_testkit::MemoryBackend;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, VaultId};

use crate::{Draft, EntrySigner, Log, LogKeys, SignerLookup, Stamp, details};
use crypthix_crypto::sign::CertifiedSigner;

pub(crate) struct Fixture {
    pub(crate) backend: MemoryBackend,
    pub(crate) key: SealKey,
    pub(crate) signer: SigningKey,
    pub(crate) device: DeviceId,
    pub(crate) vault: VaultId,
}

/// Knows one device: `device` with the key `key`.
pub(crate) struct OneDevice {
    pub(crate) key: VerifyingKey,
    pub(crate) device: DeviceId,
    pub(crate) allowed: bool,
    pub(crate) revoked_at: Option<crypthix_types::id::RootSeq>,
}

impl SignerLookup for OneDevice {
    fn signer(&self, signer: &KeyId) -> Result<CertifiedSigner, FormatError> {
        if !self.allowed || *signer != self.key.key_id() {
            return Err(FormatError::CertChain);
        }
        Ok(CertifiedSigner {
            key: self.key,
            device_id: self.device,
        })
    }

    fn revoked_at(&self, device: &DeviceId) -> Option<crypthix_types::id::RootSeq> {
        self.revoked_at.filter(|_| *device == self.device)
    }
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self {
            backend: MemoryBackend::new(),
            key: SealKey::random().expect("key"),
            signer: SigningKey::random().expect("key"),
            device: DeviceId::try_from_bytes([4; 16]).expect("id"),
            vault: VaultId::try_from_bytes([9; 16]).expect("id"),
        }
    }

    pub(crate) fn lookup(&self) -> OneDevice {
        OneDevice {
            key: self.signer.verifying_key(),
            device: self.device,
            allowed: true,
            revoked_at: None,
        }
    }

    pub(crate) fn keys(&self) -> LogKeys<'_> {
        LogKeys {
            vault_id: self.vault,
            key: &self.key,
        }
    }

    pub(crate) fn entry_signer(&self) -> EntrySigner<'_> {
        EntrySigner {
            key: &self.signer,
            device_id: self.device,
        }
    }

    pub(crate) fn log<'a>(&'a self, lookup: &'a dyn SignerLookup) -> Log<'a> {
        Log::new(&self.backend, self.keys(), lookup)
    }
}

pub(crate) fn stamp(root_seq: u64) -> Stamp {
    Stamp {
        time: 1_700_000_000 + root_seq,
        root_seq: crypthix_types::id::RootSeq::try_new(root_seq).expect("seq"),
    }
}

pub(crate) fn put(n: u8) -> Draft {
    Draft {
        kind: crate::KIND_PUT,
        details: details::put_details(
            &crypthix_types::id::ObjectId::try_from_bytes([n; 16]).expect("id"),
            1,
        )
        .expect("details"),
    }
}

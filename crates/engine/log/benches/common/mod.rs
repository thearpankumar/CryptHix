//! A log of many entries built straight through the production append in a few large segments
//! (setup, never measured), with keys that are the same in every process so that a second
//! process can verify what the first wrote.

use crypthix_crypto::key::SealKey;
use crypthix_crypto::sign::{CertifiedSigner, SigningKey, VerifyingKey};
use crypthix_log::{
    Draft, EntrySigner, KIND_PUT, Log, LogKeys, SignerLookup, Stamp, Tail, put_details,
};
use crypthix_types::backend::Backend;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, LogHead, ObjectId, RootSeq, VaultId};

/// Entries of the log the targets name.
pub(crate) const ENTRIES: u64 = 100_000;
/// Entries in each segment of the setup.
const PER_SEGMENT: usize = 4_000;

pub(crate) struct OneDevice {
    key: VerifyingKey,
    device: DeviceId,
}

impl SignerLookup for OneDevice {
    fn signer(&self, signer: &KeyId) -> Result<CertifiedSigner, FormatError> {
        if *signer != self.key.key_id() {
            return Err(FormatError::CertChain);
        }
        Ok(CertifiedSigner {
            key: self.key,
            device_id: self.device,
        })
    }
}

/// The keys, device and vault of the bench log: fixed values, so any process has them.
pub(crate) struct Material {
    key: SealKey,
    signer: SigningKey,
    device: DeviceId,
    vault: VaultId,
}

impl Material {
    pub(crate) fn new() -> Self {
        Self {
            key: SealKey::from_bytes([5; 32]).expect("key"),
            signer: SigningKey::from_seed(&[3; 32]).expect("seed"),
            device: DeviceId::try_from_bytes([4; 16]).expect("id"),
            vault: VaultId::try_from_bytes([9; 16]).expect("id"),
        }
    }

    pub(crate) fn lookup(&self) -> OneDevice {
        OneDevice {
            key: self.signer.verifying_key(),
            device: self.device,
        }
    }

    pub(crate) fn log<'a>(&'a self, backend: &'a dyn Backend, lookup: &'a OneDevice) -> Log<'a> {
        Log::new(
            backend,
            LogKeys {
                vault_id: self.vault,
                key: &self.key,
            },
            lookup,
        )
    }

    /// Appends [`ENTRIES`] entries to `backend`, each segment through the production append,
    /// and returns the head.
    pub(crate) fn build(&self, backend: &dyn Backend) -> LogHead {
        let lookup = self.lookup();
        let log = self.log(backend, &lookup);
        let object = ObjectId::try_from_bytes([7; 16]).expect("id");
        let entry_signer = EntrySigner {
            key: &self.signer,
            device_id: self.device,
        };
        let mut tail = Tail::empty();
        let (mut done, mut root) = (0_u64, 1_u64);
        let mut head = None;
        while done < ENTRIES {
            let drafts: Vec<Draft> = (0..PER_SEGMENT)
                .map(|n| Draft {
                    kind: KIND_PUT,
                    details: put_details(&object, done + n as u64 + 1).expect("details"),
                })
                .collect();
            let stamp = Stamp {
                time: 1_700_000_000 + root,
                root_seq: RootSeq::try_new(root).expect("seq"),
            };
            let appended = log
                .append(&entry_signer, &tail, stamp, &drafts)
                .expect("append");
            tail = appended.tail;
            head = Some(appended.head);
            done += PER_SEGMENT as u64;
            root += 1;
        }
        head.expect("a head")
    }
}

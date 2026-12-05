//! A log of many entries over a memory backend, built straight through the production append in
//! a few large segments (setup, never measured).

use crypthix_crypto::key::SealKey;
use crypthix_crypto::sign::{SigningKey, VerifyingKey};
use crypthix_log::{
    CertifiedSigner, Draft, EntrySigner, KIND_PUT, Log, LogKeys, SignerLookup, Stamp, Tail,
    put_details,
};
use crypthix_testkit::MemoryBackend;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, KeyId, LogEntryId, LogHead, ObjectId, RootSeq, VaultId};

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

pub(crate) struct Built {
    pub(crate) backend: MemoryBackend,
    pub(crate) key: SealKey,
    pub(crate) vault: VaultId,
    pub(crate) lookup: OneDevice,
    pub(crate) head: LogHead,
}

impl Built {
    pub(crate) fn log(&self) -> Log<'_> {
        Log::new(
            &self.backend,
            LogKeys {
                vault_id: self.vault,
                key: &self.key,
            },
            &self.lookup,
        )
    }
}

pub(crate) fn build() -> Built {
    let backend = MemoryBackend::new();
    let key = SealKey::random().expect("key");
    let signer = SigningKey::random().expect("key");
    let device = DeviceId::try_from_bytes([4; 16]).expect("id");
    let vault = VaultId::try_from_bytes([9; 16]).expect("id");
    let lookup = OneDevice {
        key: signer.verifying_key(),
        device,
    };
    let mut built = Built {
        backend,
        key,
        vault,
        lookup,
        head: LogHead {
            seq: crypthix_types::id::LogSeq::try_new(1).expect("seq"),
            hash: LogEntryId::try_from_bytes([1; 32]).expect("hash"),
        },
    };
    let object = ObjectId::try_from_bytes([7; 16]).expect("id");
    let entry_signer = EntrySigner {
        key: &signer,
        device_id: device,
    };
    let mut tail = Tail::empty();
    let mut done = 0_u64;
    let mut root = 1_u64;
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
        let appended = built
            .log()
            .append(&entry_signer, &tail, stamp, &drafts)
            .expect("append");
        tail = appended.tail;
        built.head = appended.head;
        done += PER_SEGMENT as u64;
        root += 1;
    }
    built
}

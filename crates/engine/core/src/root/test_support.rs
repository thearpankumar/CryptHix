//! A vault the tests of the root share: one device, one epoch, and a way to forge roots as a
//! signer who broke one rule would.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::{AadLabel, SealKeyLabel, SigLabel};
use crypthix_crypto::sign::SigningKey;
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::id::{DeviceId, DeviceSetSeq, Epoch, KeyId, VaultId};
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{Features, FileType, FormatVersion, SuiteId};

use crate::error::{ReadError, WriteError};
use crate::root::fields::RootFields;
use crate::root::root_content::tests::content;
use crate::root::{
    AcceptedRoot, ActiveEpoch, ConfigFacts, DeviceSetEntry, DeviceSetFacts, DeviceStatus,
    LastAccepted, OpenedRoot, ParsedRoot, Predecessor, RootDraft, RootInputs, SealedRoot,
    VerifiedCertificate, VerifiedConfig, VerifiedDeviceSet, VerifiedRoot, seal_root,
};
use crate::table::test_support::hash;

pub(crate) fn vault() -> VaultId {
    VaultId::try_from_bytes([1; 16]).expect("non-zero")
}

pub(crate) fn device() -> DeviceId {
    DeviceId::try_from_bytes([8; 16]).expect("non-zero")
}

pub(crate) fn signing_key() -> SigningKey {
    SigningKey::from_seed(&[8; 32]).expect("seed")
}

pub(crate) struct Fixture {
    pub(crate) signer: SigningKey,
    pub(crate) kek: KdfKey,
    pub(crate) config: ConfigFacts,
    pub(crate) set: DeviceSetFacts,
    pub(crate) certs: Vec<VerifiedCertificate>,
    pub(crate) epoch: Epoch,
    pub(crate) epoch_hash: Hash32,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let signer = signing_key();
        Self {
            certs: vec![VerifiedCertificate::from_verified(
                signer.verifying_key(),
                vault(),
                device(),
                hash(9),
                0b11,
            )],
            signer,
            kek: KdfKey::from_bytes([5; 32]).expect("non-zero"),
            config: ConfigFacts {
                vault_id: vault(),
                config_hash: hash(5),
                format_version: FormatVersion::V0,
                min_format_version: 0,
                suite_id: SuiteId::SUITE_0001,
                features: Features::EMPTY,
                min_device_set_seq: DeviceSetSeq::try_new(1).expect("non-zero"),
                min_device_set_hash: hash(0x31),
            },
            set: DeviceSetFacts {
                vault_id: vault(),
                seq: DeviceSetSeq::try_new(6).expect("non-zero"),
                hash: hash(7),
                devices: vec![DeviceSetEntry {
                    device_id: device(),
                    cert_hash: hash(9),
                    status: DeviceStatus::Active,
                    revoked_at: None,
                }],
            },
            epoch: Epoch::try_new(2).expect("non-zero"),
            epoch_hash: hash(12),
        }
    }

    pub(crate) fn with_inputs<T>(&self, run: impl FnOnce(&RootInputs<'_>) -> T) -> T {
        let config = VerifiedConfig::from_verified(self.config);
        let set = VerifiedDeviceSet::from_verified(self.set.clone());
        let epoch = ActiveEpoch::from_verified(self.epoch, self.epoch_hash, &self.kek);
        run(&RootInputs {
            config: &config,
            device_set: &set,
            certificates: &self.certs,
            active_epoch: &epoch,
        })
    }

    pub(crate) fn draft() -> RootDraft {
        RootDraft {
            min_format_version: 0,
            features: Features::EMPTY,
            issued_at: 1_700_000_000,
            content: content(),
        }
    }

    pub(crate) fn try_seal(
        &self,
        previous: Option<&AcceptedRoot>,
        draft: &RootDraft,
    ) -> Result<SealedRoot, WriteError> {
        let previous = previous.map_or(Predecessor::First, Predecessor::After);
        self.with_inputs(|inputs| seal_root(inputs, &self.signer, previous, draft))
    }

    pub(crate) fn seal(&self, previous: Option<&AcceptedRoot>) -> SealedRoot {
        self.try_seal(previous, &Self::draft()).expect("seals")
    }

    pub(crate) fn verify(
        &self,
        file: &[u8],
        last: &LastAccepted,
    ) -> Result<VerifiedRoot, ReadError> {
        self.with_inputs(|inputs| ParsedRoot::parse(file, inputs.config)?.verify(inputs, last))
    }

    pub(crate) fn open(&self, file: &[u8], last: &LastAccepted) -> Result<OpenedRoot, ReadError> {
        self.verify(file, last)?.open(&ActiveEpoch::from_verified(
            self.epoch,
            self.epoch_hash,
            &self.kek,
        ))
    }

    /// The root `file` as a device that accepted it remembers it.
    pub(crate) fn accepted(&self, file: &[u8]) -> AcceptedRoot {
        self.open(file, &LastAccepted::Nothing)
            .expect("opens")
            .accepted()
    }

    /// `plain` sealed as the sealed part of root `seq`, with `K_root_s` and the AAD of FS-78,
    /// derived here from the format spec and not through the code under test.
    pub(crate) fn seal_plain(&self, seq: u64, plain: &[u8]) -> Vec<u8> {
        let context = KdfContext::new().field(vault().as_bytes()).u64be(seq);
        let key: SealKey =
            kdf::kdf(&self.kek, None, SealKeyLabel::RootSeal, &context).expect("derives");
        let aad = Aad::new(AadLabel::RootSeal)
            .field(vault().as_bytes())
            .u64be(seq);
        cx_aead::seal(&key, &aad, plain, NonceKind::Hedged).expect("seals")
    }

    /// The clear fields of a root file, decoded without any check.
    pub(crate) fn forge_fields(file: &[u8]) -> RootFields {
        let mut fields = None;
        Self::forge(file, |forge| fields = Some(forge.fields.clone()));
        fields.expect("fields")
    }

    /// Rebuilds `file` with `edit` applied and signs it again, unless `edit` says otherwise.
    pub(crate) fn forge(file: &[u8], edit: impl FnOnce(&mut Forge)) -> Vec<u8> {
        let (_, body) = Preamble::parse(file).expect("a root file");
        let document = Document::parse(body, &Limits::FORMAT_0).expect("envelope");
        let mut items = document.root().array().expect("array");
        let inner = items
            .next()
            .expect("body")
            .expect("item")
            .bytes()
            .expect("bytes");
        let mut forge = Forge {
            fields: RootFields::decode(inner).expect("fields"),
            signer: signing_key(),
            label: SigLabel::Root,
            context: Preamble::new(FileType::VaultRoot, 0)
                .expect("cap")
                .context(),
            file_type: FileType::VaultRoot,
            signature: None,
            envelope_signer: None,
            raw_body: None,
            body_len: None,
        };
        edit(&mut forge);
        forge.build()
    }
}

/// Changes the honest signature of a forged root.
pub(crate) type Resign = Box<dyn FnOnce([u8; 64]) -> [u8; 64]>;

pub(crate) struct Forge {
    pub(crate) fields: RootFields,
    pub(crate) signer: SigningKey,
    pub(crate) label: SigLabel,
    pub(crate) context: [u8; 16],
    pub(crate) file_type: FileType,
    /// Replaces the signature, given the honest one.
    pub(crate) signature: Option<Resign>,
    pub(crate) envelope_signer: Option<KeyId>,
    /// Replaces the body that is signed.
    pub(crate) raw_body: Option<Vec<u8>>,
    /// Replaces the `body_len` of the preamble.
    pub(crate) body_len: Option<u32>,
}

impl Forge {
    fn build(self) -> Vec<u8> {
        let body = self
            .raw_body
            .unwrap_or_else(|| self.fields.encode().expect("encodes"));
        let honest = *self
            .signer
            .sign(self.label, &self.context, &body)
            .expect("signs")
            .as_bytes();
        let signature = self.signature.map_or(honest, |change| change(honest));
        let signer = self
            .envelope_signer
            .unwrap_or_else(|| self.signer.verifying_key().key_id());
        let mut encoder = Encoder::new();
        encoder
            .array(|e| {
                e.bytes(&body);
                e.bytes(signer.as_bytes());
                e.bytes(&signature);
                Ok(())
            })
            .expect("array");
        let envelope = encoder.finish(&Limits::FORMAT_0).expect("one item");
        let mut head = Preamble::new(self.file_type, 0).expect("cap").to_bytes();
        let len = self
            .body_len
            .unwrap_or_else(|| u32::try_from(envelope.len()).expect("fits"));
        head[16..20].copy_from_slice(&len.to_be_bytes());
        [head.as_slice(), &envelope].concat()
    }
}

/// The padded plaintext of `content`, as a writer seals it.
pub(crate) fn plain_of(content: &crate::root::RootContent) -> Vec<u8> {
    content.to_plaintext(Features::EMPTY).expect("writes")
}

/// `bytes`, one CBOR map (possibly followed by zero padding), with one more entry; unpadded.
pub(crate) fn map_with_extra(bytes: &[u8], key: i64, value: Vec<u8>) -> Vec<u8> {
    let (document, _) = Document::parse_prefix(bytes, &Limits::FORMAT_0).expect("a map");
    let mut entries: Vec<(i64, Vec<u8>)> = document
        .root()
        .map()
        .expect("a map")
        .iter()
        .map(|(key, item)| (i64::from(key), item.raw().as_bytes().to_vec()))
        .collect();
    entries.push((key, value));
    crate::table::test_support::map(&entries)
}

/// `bytes` padded with zeros to a Padmé length.
pub(crate) fn pad(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let len = crate::pad::padme(bytes.len() as u64).expect("fits");
    out.resize(usize::try_from(len).expect("fits"), 0);
    out
}

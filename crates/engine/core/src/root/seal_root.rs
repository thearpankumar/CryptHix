//! Writing a root (FS-78, FS-79, FS-80).

use crypthix_crypto::cx_aead::{self, NonceKind};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::label::SigLabel;
use crypthix_crypto::sign::SigningKey;
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::RootSeq;
use crypthix_types::preamble::Preamble;
use crypthix_types::registry::{Features, FileType};

use crate::error::{ReadError, WriteError};
use crate::root::fields::RootFields;
use crate::root::verified_root::{root_seal_aad, root_seal_key};
use crate::root::{AcceptedRoot, Chain, LastAccepted, ParsedRoot, RootContent, RootInputs};

/// What a root follows. A writer says it outright, so a caller that lost its state cannot start
/// a second chain by passing "none" (the missing-state confusion of FS-81).
#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub enum Predecessor<'previous> {
    /// The first root of a vault, sequence 1 with no `prev_root_hash`: for `init` only. The
    /// compare-and-swap of FS-87 still refuses it where a root exists.
    First,
    /// The root this device accepted last.
    After(&'previous AcceptedRoot),
}

/// What a writer chooses for a root; everything else comes from the inputs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RootDraft {
    /// `min_format_version`: not below the config's or the previous root's.
    pub min_format_version: u16,
    /// The feature bits: every bit of the config and of the previous root.
    pub features: Features,
    /// `issued_at`, in Unix seconds.
    pub issued_at: u64,
    /// The sealed part.
    pub content: RootContent,
}

/// A signed root file and its chain hash.
#[must_use]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SealedRoot {
    bytes: Vec<u8>,
    root_hash: Hash32,
    root_seq: RootSeq,
}

impl SealedRoot {
    /// The file.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `H(hash/root-chain, file)`.
    #[must_use]
    pub const fn root_hash(&self) -> &Hash32 {
        &self.root_hash
    }

    /// The sequence number.
    #[must_use]
    pub const fn root_seq(&self) -> RootSeq {
        self.root_seq
    }
}

/// Signs and seals the root that follows `previous`, under the inputs.
///
/// The sequence number and `prev_root_hash` come from `previous`; the config, device set,
/// signer and active epoch from `inputs`. The file is then read back with every check of FS-79
/// against the same inputs and the previous root, so a writer refuses what a reader rejects:
/// nothing is returned that [`ParsedRoot::parse`], [`ParsedRoot::verify`] and
/// [`VerifiedRoot::open`](crate::root::VerifiedRoot::open) would not accept as the direct
/// successor of `previous`.
///
/// # Errors
///
/// - [`WriteError::Format`] with `Feature` for an unknown `ro_compat` or `incompat` bit in the
///   config or the draft, `CertChain` for a signing key that no certificate, or two, name, and for
///   anything else the error a reader gives (`Downgrade`, `Revoked`, `Binding`, `Rollback`,
///   `Schema`...); `Limit` for a sequence number that would wrap and for a root over 1 MiB.
/// - [`WriteError::Memory`], [`WriteError::Random`] and [`WriteError::Seal`] as for any seal.
///
/// # Panics
///
/// On Linux, in a child forked without `exec` after a key was made.
pub fn seal_root(
    inputs: &RootInputs<'_>,
    signer: &SigningKey,
    previous: Predecessor<'_>,
    draft: &RootDraft,
) -> Result<SealedRoot, WriteError> {
    let config = inputs.config.facts();
    config.features.check_write(Features::KNOWN)?;
    draft.features.check_write(Features::KNOWN)?;
    let signer_key = signer.verifying_key();
    let certificate = inputs.certificate(|certificate| *certificate.key() == signer_key)?;
    let (root_seq, prev_root_hash) = match previous {
        Predecessor::First => (RootSeq::FIRST, None),
        Predecessor::After(previous) => (
            previous
                .root_seq()
                .checked_next()
                .ok_or(FormatError::Limit)?,
            Some(*previous.root_hash()),
        ),
    };
    if let Predecessor::After(previous) = previous {
        previous.check_keyring_gen(draft.content.keyring_gen)?;
        previous.check_snapshot_lock(&draft.content.snapshot_lock)?;
    }
    let epoch = inputs.active_epoch;
    let vault_id = config.vault_id;
    let key = root_seal_key(epoch.kek(), &vault_id, root_seq)?;
    let plain = draft.content.to_plaintext(draft.features)?;
    let sealed = cx_aead::seal(
        &key,
        &root_seal_aad(&vault_id, root_seq),
        &plain,
        NonceKind::Hedged,
    )?;
    let set = inputs.device_set.facts();
    let fields = RootFields {
        vault_id,
        root_seq,
        prev_root_hash,
        format_version: config.format_version.code(),
        min_format_version: draft.min_format_version,
        suite_id: config.suite_id.code(),
        features: draft.features,
        active_epoch: epoch.epoch(),
        active_epoch_file_hash: *epoch.file_hash(),
        config_hash: config.config_hash,
        device_set_seq: set.seq,
        device_set_hash: set.hash,
        signer_device_id: *certificate.device_id(),
        signer_cert_hash: *certificate.cert_hash(),
        issued_at: draft.issued_at,
        sealed,
    };
    let body = fields.encode()?;
    let signature = signer.sign(
        SigLabel::Root,
        &Preamble::new(FileType::VaultRoot, 0)?.context(),
        &body,
    )?;
    let mut encoder = Encoder::new();
    encoder.array(|e| {
        e.bytes(&body);
        e.bytes(signer_key.key_id().as_bytes());
        e.bytes(signature.as_bytes());
        Ok(())
    })?;
    let envelope = encoder.finish(&Limits::FORMAT_0)?;
    let body_len = u32::try_from(envelope.len()).map_err(|_| FormatError::Limit)?;
    let mut bytes = Preamble::new(FileType::VaultRoot, body_len)?
        .to_bytes()
        .to_vec();
    bytes.extend_from_slice(&envelope);
    // Read it back as a reader would.
    let last = match previous {
        Predecessor::First => LastAccepted::Nothing,
        Predecessor::After(previous) => LastAccepted::Root(*previous),
    };
    let verified = ParsedRoot::parse(&bytes, inputs.config)?
        .verify(inputs, &last)
        .map_err(to_write_error)?;
    if !matches!(verified.chain(), Chain::Start | Chain::Direct) {
        return Err(FormatError::Rollback.into());
    }
    let root_hash = *verified.root_hash();
    verified.open(epoch).map_err(to_write_error)?;
    Ok(SealedRoot {
        bytes,
        root_hash,
        root_seq,
    })
}

fn to_write_error(error: ReadError) -> WriteError {
    match error {
        ReadError::Format(error) => WriteError::Format(error),
        ReadError::Memory(error) => WriteError::Memory(error),
        ReadError::Key(error) => WriteError::Key(error),
        // A root read cannot reach a source or zstd; a reader would not accept it either way.
        _ => WriteError::Format(FormatError::Binding),
    }
}

//! The TPM share slot `keys/slot-<slot_id>.chx` of kind 3 (format spec 9.1, M-19).
//!
//! The clear fields are those of a passphrase slot without `kdf`, plus the `tpm` map at key -9.
//! `wrap` is the share sealed with CX-AEAD under `K`, the 32 bytes the TPM holds, with the AAD of
//! 9.1 over every clear field, the `tpm` map included (FS-40): changing the signer, the PCRs or a
//! signed policy fails the wrap.

use std::num::NonZeroU8;

use crypthix_crypto::aad::Aad;
use crypthix_crypto::key::{KdfKey, SealKey};
use crypthix_crypto::label::AadLabel;
use crypthix_crypto::root_secret::{OpenedShare, RootSecret};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ShareSetId, ShareSetVersion, SlotId, VaultId};
use crypthix_types::registry::FileType;

use crate::KeysError;
use crate::frame::{document, frame, unframe};
use crate::slot_file::clear_map;
use crate::tpm::object::{enrol_object, fresh_id, resign_object, unseal_object};
use crate::tpm::{PcrSelection, Pin, RecoveryProof, TpmBlob, TpmDevice, TpmError};

/// `slot_kind` of a TPM slot.
pub const SLOT_KIND_TPM: u8 = 3;

/// The clear fields of a TPM slot, checked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TpmSlotInfo {
    /// `slot_id`.
    pub slot_id: SlotId,
    /// The share set the slot belongs to.
    pub share_set_id: ShareSetId,
    /// Its version.
    pub share_set_version: ShareSetVersion,
    /// `t`, 1 in Phase 3.
    pub threshold: u8,
    /// `n`.
    pub share_count: u8,
    /// The `tpm` map.
    pub blob: TpmBlob,
}

/// What a new TPM slot is made of.
pub struct TpmSlotParams<'a> {
    /// The vault.
    pub vault_id: &'a VaultId,
    /// The share set and its version.
    pub share_set_id: ShareSetId,
    /// The version.
    pub share_set_version: ShareSetVersion,
    /// The index of the slot's share.
    pub x: NonZeroU8,
    /// `n` of the share set.
    pub share_count: u8,
    /// The root secret, which for t = 1 is every share's `y`.
    pub secret: &'a RootSecret,
    /// The root key, which the policy signer is derived from.
    pub root_key: &'a KdfKey,
    /// The PCRs to seal to.
    pub pcrs: &'a PcrSelection,
    /// The PIN, if the slot has one.
    pub pin: Option<&'a Pin>,
    /// Proof that the recovery text is in the user's hands (M-16).
    pub proof: &'a RecoveryProof,
    /// The user's consent to a slot with no PIN, which at t = 1 is the whole root (FS-97).
    /// Without it a slot with no PIN is refused; with a PIN it is not needed.
    pub consent: Option<SingleFactorConsent>,
}

/// The user's explicit consent that a TPM slot with no PIN opens the whole vault to anyone who
/// can run the TPM in an approved boot state: at t = 1 every share is the root secret (FS-42), so
/// without a PIN the TPM is the only factor of that slot (security finding, R-4, T-28). Only a
/// caller that has shown the user that and been told yes makes one; there is no `Default`.
#[derive(Clone, Copy, Debug)]
pub struct SingleFactorConsent(());

impl SingleFactorConsent {
    /// Records that the user was told the TPM alone opens the vault and agreed.
    #[must_use]
    pub fn user_agreed_the_tpm_alone_opens_the_vault() -> Self {
        Self(())
    }
}

/// `slot_kind` is part of the AAD, with every clear field (FS-40).
fn aad(vault_id: &VaultId, info: &TpmSlotInfo, clear: &[u8]) -> Aad {
    Aad::new(AadLabel::ShareSlot)
        .field(vault_id.as_bytes())
        .field(info.slot_id.as_bytes())
        .u8(SLOT_KIND_TPM)
        .field(info.share_set_id.as_bytes())
        .u32be(info.share_set_version.get())
        .u8(info.threshold)
        .u8(info.share_count)
        .hashed_part(clear)
}

fn encode(info: &TpmSlotInfo, wrap: &[u8; 106]) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(info.slot_id.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(u64::from(SLOT_KIND_TPM));
            Ok(())
        })?;
        map.entry(-3, |e| {
            e.bytes(info.share_set_id.as_bytes());
            Ok(())
        })?;
        map.entry(-4, |e| {
            e.uint(u64::from(info.share_set_version.get()));
            Ok(())
        })?;
        map.entry(-5, |e| {
            e.uint(u64::from(info.threshold));
            Ok(())
        })?;
        map.entry(-6, |e| {
            e.uint(u64::from(info.share_count));
            Ok(())
        })?;
        map.entry(-8, |e| {
            e.bytes(wrap);
            Ok(())
        })?;
        map.entry(-9, |e| info.blob.write(e))
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    frame(FileType::ShareSlot, &body)
}

/// The slot with `blob` as its map and `wrap`, for tests that forge a field.
#[cfg(test)]
pub(crate) fn encode_for_tests(info: &TpmSlotInfo, wrap: &[u8; 106], blob: &TpmBlob) -> Vec<u8> {
    let forged = TpmSlotInfo {
        blob: blob.clone(),
        ..info.clone()
    };
    encode(&forged, wrap).expect("encodes")
}

/// Reads the clear fields of a kind 3 slot and checks them.
///
/// # Errors
///
/// In the order of FS-93: the preamble and CBOR errors, `Schema`, `ZeroValue`, `Feature` for a
/// threshold above 1, `Limit`; `Binding` for a `policyRef` that is not the `slot_id`.
pub fn parse_tpm_slot(file: &[u8]) -> Result<(TpmSlotInfo, [u8; 106]), FormatError> {
    let document = document(unframe(file, FileType::ShareSlot)?)?;
    let mut map = document.root().map()?;
    let slot_id = SlotId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
    let kind = map.required(-2)?.uint()?;
    let share_set_id = ShareSetId::try_from_bytes(map.required(-3)?.bytes_exact()?)?;
    let version = u32::try_from(map.required(-4)?.uint()?).map_err(|_| FormatError::Schema)?;
    let share_set_version = ShareSetVersion::try_new(version)?;
    let small = |value: u64| u8::try_from(value).ok().filter(|v| (1..=16).contains(v));
    let threshold = small(map.required(-5)?.uint()?).ok_or(FormatError::Schema)?;
    let share_count = small(map.required(-6)?.uint()?).ok_or(FormatError::Schema)?;
    let kdf = map.optional(-7)?;
    let wrap: [u8; 106] = map.required(-8)?.bytes_exact()?;
    let blob = TpmBlob::read(&map.required(-9)?)?;
    map.finish()?;
    // A TPM slot has no KDF block: a passphrase's parameters on it are another slot's.
    if kind != u64::from(SLOT_KIND_TPM) || kdf.is_some() || threshold > share_count {
        return Err(FormatError::Schema);
    }
    if threshold > 1 {
        return Err(FormatError::Feature);
    }
    // The policy reference is the slot's own ID (9.1): a signature made for one slot is no good
    // for another.
    if blob.policy_ref != *slot_id.as_bytes() {
        return Err(FormatError::Binding);
    }
    Ok((
        TpmSlotInfo {
            slot_id,
            share_set_id,
            share_set_version,
            threshold,
            share_count,
            blob,
        },
        wrap,
    ))
}

fn wrap_of(bytes: Vec<u8>) -> Result<[u8; 106], TpmError> {
    bytes.try_into().map_err(|_| FormatError::Schema.into())
}

/// Writes a TPM slot: a fresh `slot_id`, a fresh `K` sealed under the policy signed for the
/// boot state the TPM is in, and the share sealed under `K`. The slot is opened once before it is
/// returned, so a slot that would not unseal on this boot is never written.
///
/// # Errors
///
/// [`TpmError`]: the TPM's, [`TpmError::RecoveryMismatch`] if the proof is for another vault or
/// another secret, and [`TpmError::SingleFactor`] for a slot with no PIN and no consent.
pub fn seal_tpm_slot(
    tpm: &mut impl TpmDevice,
    params: &TpmSlotParams<'_>,
) -> Result<(SlotId, Vec<u8>), TpmError> {
    // M-16: the recovery text must have been shown back, for this vault.
    if params.proof.vault_id() != params.vault_id {
        return Err(TpmError::RecoveryMismatch);
    }
    // At t = 1 the share is the root: without a PIN the TPM alone is the whole vault (FS-97).
    if params.pin.is_none() && params.consent.is_none() {
        return Err(TpmError::SingleFactor);
    }
    // ... and for the secret that is sealed, not another one of the same vault.
    params
        .secret
        .check_commit(params.vault_id, params.proof.root_commit())
        .map_err(|_| TpmError::RecoveryMismatch)?;
    let id = fresh_id(params.root_key, params.vault_id)?;
    let (key, blob) = enrol_object(
        tpm,
        params.root_key,
        params.vault_id,
        &id,
        params.pcrs,
        params.pin,
    )?;
    let slot_id = SlotId::try_from_bytes(id)?;
    let info = TpmSlotInfo {
        slot_id,
        share_set_id: params.share_set_id,
        share_set_version: params.share_set_version,
        threshold: 1,
        share_count: params.share_count,
        blob,
    };
    let file = rewrap(&info, &key, params.vault_id, params.x, params.secret)?;
    // A slot that does not open on the boot it was made in is no slot (T-51).
    let (_, opened) = open_tpm_slot(tpm, &file, params.vault_id, params.pin)?;
    let same = opened.secret.root_commit(params.vault_id)?
        == params.secret.root_commit(params.vault_id)?;
    if !same {
        return Err(FormatError::Binding.into());
    }
    Ok((slot_id, file))
}

/// The file for `info` with the share sealed under `key` and an AAD over the whole map.
fn rewrap(
    info: &TpmSlotInfo,
    key: &SealKey,
    vault_id: &VaultId,
    x: NonZeroU8,
    secret: &RootSecret,
) -> Result<Vec<u8>, TpmError> {
    let placeholder = encode(info, &[0; 106])?;
    let clear = clear_map(unframe(&placeholder, FileType::ShareSlot)?, true)?;
    let wrap = secret
        .seal_share(key, &aad(vault_id, info, &clear), x, SLOT_KIND_TPM)
        .map_err(KeysError::from)?;
    Ok(encode(info, &wrap_of(wrap)?)?)
}

struct Opened {
    info: TpmSlotInfo,
    key: SealKey,
    share: OpenedShare,
}

fn open_inner(
    tpm: &mut impl TpmDevice,
    file: &[u8],
    vault_id: &VaultId,
    pin: Option<&Pin>,
) -> Result<Opened, TpmError> {
    let (info, wrap) = parse_tpm_slot(file)?;
    let key = unseal_object(tpm, &info.blob, pin)?;
    let clear = clear_map(unframe(file, FileType::ShareSlot)?, true)?;
    let share = RootSecret::open_share(&key, &aad(vault_id, &info, &clear), &wrap)?;
    if share.slot_kind != SLOT_KIND_TPM {
        return Err(FormatError::Binding.into());
    }
    if share.x.get() > info.share_count {
        return Err(FormatError::ShareInvalid.into());
    }
    Ok(Opened { info, key, share })
}

/// Opens a TPM slot: its fields, the signed policy for this boot state, the TPM, then the share.
///
/// # Errors
///
/// The errors of [`parse_tpm_slot`]; [`TpmError::NoSignedPolicy`] before the TPM is asked when no
/// signed policy covers the PCRs; the TPM's; `Decrypt` for a changed field.
pub fn open_tpm_slot(
    tpm: &mut impl TpmDevice,
    file: &[u8],
    vault_id: &VaultId,
    pin: Option<&Pin>,
) -> Result<(TpmSlotInfo, OpenedShare), TpmError> {
    let opened = open_inner(tpm, file, vault_id, pin)?;
    Ok((opened.info, opened.share))
}

/// Signs the policies for the boot states in `next` (the PCR values a kernel or firmware update
/// is about to give) and writes the slot again with them and the current boot state, so the next
/// boot unseals with no new seal (T-29, M-19). The vault is unlocked (`root_key`), the TPM in a
/// state the slot already opens in.
///
/// # Errors
///
/// As [`open_tpm_slot`], `Schema` for values that do not fit the selection and `Limit` when the
/// current boot state and the new states in `next` are more than
/// [`MAX_SIGNED_POLICIES`](crate::tpm::MAX_SIGNED_POLICIES). The file is opened once on this boot
/// before it is returned.
pub fn reseal_tpm_slot(
    tpm: &mut impl TpmDevice,
    file: &[u8],
    vault_id: &VaultId,
    root_key: &KdfKey,
    pin: Option<&Pin>,
    next: &[Vec<[u8; 32]>],
) -> Result<Vec<u8>, TpmError> {
    let Opened {
        mut info,
        key,
        share,
    } = open_inner(tpm, file, vault_id, pin)?;
    resign_object(tpm, &mut info.blob, root_key, vault_id, next)?;
    let file = rewrap(&info, &key, vault_id, share.x, &share.secret)?;
    // As at enrolment, a file that does not open on this boot is never returned (T-51).
    open_inner(tpm, &file, vault_id, pin)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slot_file::parse_slot;
    use crate::tpm::fake::{FakeTpm, MAX_TRIES};
    use crypthix_crypto::recovery::{self, RecoveryMeta};
    use crypthix_types::cbor::{Document, Encoder, Limits};
    use crypthix_types::registry::FileType;

    struct World {
        vault: VaultId,
        secret: RootSecret,
        root_key: KdfKey,
        set: ShareSetId,
        text: String,
    }

    fn world() -> World {
        let vault = VaultId::try_from_bytes([7; 16]).expect("id");
        let secret = RootSecret::random().expect("secret");
        let set = ShareSetId::try_from_bytes([3; 16]).expect("id");
        let meta = RecoveryMeta {
            share_set_id: set,
            version: ShareSetVersion::try_new(1).expect("version"),
            x: NonZeroU8::new(2).expect("x"),
            t: NonZeroU8::MIN,
            n: NonZeroU8::new(3).expect("n"),
        };
        let text = recovery::encode(&secret, &meta, &vault).expect("text");
        let text = String::from_utf8(text.as_slice().to_vec()).expect("words");
        let root_key = secret.root_key(&vault).expect("key");
        World {
            vault,
            secret,
            root_key,
            set,
            text,
        }
    }

    fn enrol(world: &World, tpm: &mut FakeTpm, pin: Option<&Pin>) -> (SlotId, Vec<u8>) {
        let proof =
            RecoveryProof::confirm(&world.text, &world.vault, &world.secret).expect("proof");
        let pcrs = PcrSelection::new(&[4, 7]).expect("pcrs");
        seal_tpm_slot(
            tpm,
            &TpmSlotParams {
                vault_id: &world.vault,
                share_set_id: world.set,
                share_set_version: ShareSetVersion::try_new(1).expect("version"),
                x: NonZeroU8::new(3).expect("x"),
                share_count: 3,
                secret: &world.secret,
                root_key: &world.root_key,
                pcrs: &pcrs,
                pin,
                proof: &proof,
                consent: Some(SingleFactorConsent::user_agreed_the_tpm_alone_opens_the_vault()),
            },
        )
        .expect("enrols")
    }

    fn same_secret(world: &World, opened: &OpenedShare) -> bool {
        opened.secret.root_commit(&world.vault).expect("commit")
            == world.secret.root_commit(&world.vault).expect("commit")
    }

    fn pin(world: &World, text: &str) -> Pin {
        Pin::new(text.to_owned(), &world.vault).expect("pin")
    }

    #[test]
    fn an_enrolled_slot_opens_to_the_share_and_is_not_a_passphrase_slot() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let (slot_id, file) = enrol(&world, &mut tpm, None);
        let (info, opened) = open_tpm_slot(&mut tpm, &file, &world.vault, None).expect("opens");
        assert_eq!(info.slot_id, slot_id);
        assert_eq!((info.threshold, info.share_count), (1, 3));
        assert_eq!(opened.slot_kind, SLOT_KIND_TPM);
        assert_eq!(opened.x.get(), 3);
        assert!(same_secret(&world, &opened));
        assert!(
            parse_slot(&file).is_err(),
            "the passphrase parser takes kind 1 only"
        );
        let other_vault = VaultId::try_from_bytes([8; 16]).expect("id");
        assert_eq!(
            open_tpm_slot(&mut tpm, &file, &other_vault, None).map(|_| ()),
            Err(TpmError::Keys(crate::KeysError::Format(
                FormatError::Decrypt
            )))
        );
    }

    #[test]
    fn a_boot_change_is_refused_before_the_tpm_is_asked_and_a_reseal_follows_it() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let (_, file) = enrol(&world, &mut tpm, None);
        // A kernel update: PCR 4 will change at the next boot.
        let mut after = FakeTpm::new();
        after.extend(4);
        let next: Vec<[u8; 32]> = vec![after.pcrs[&4], after.pcrs[&7]];
        let resealed = reseal_tpm_slot(
            &mut tpm,
            &file,
            &world.vault,
            &world.root_key,
            None,
            &[next],
        )
        .expect("reseals");
        assert_ne!(resealed, file);
        // The old boot state still opens until the next reseal, the new one now does too.
        assert!(open_tpm_slot(&mut tpm, &resealed, &world.vault, None).is_ok());
        tpm.extend(4);
        let (_, opened) = open_tpm_slot(&mut tpm, &resealed, &world.vault, None).expect("new boot");
        assert!(same_secret(&world, &opened));
        // The old file does not know the new state.
        assert_eq!(
            open_tpm_slot(&mut tpm, &file, &world.vault, None).map(|_| ()),
            Err(TpmError::NoSignedPolicy)
        );
        // A state that was never signed.
        tpm.extend(7);
        assert_eq!(
            open_tpm_slot(&mut tpm, &resealed, &world.vault, None).map(|_| ()),
            Err(TpmError::NoSignedPolicy)
        );
    }

    #[test]
    fn a_policy_signed_by_another_key_or_for_another_slot_does_not_open() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let (_, file) = enrol(&world, &mut tpm, None);
        let (info, wrap) = parse_tpm_slot(&file).expect("parses");
        // An attacker signs the boot state with a signer of his own and swaps the signer in.
        let other_root = KdfKey::random().expect("key");
        let other_slot = SlotId::try_from_bytes([9; 16]).expect("id");
        let signer = crypthix_crypto::tpm_bridge::PolicySigner::derive(
            &other_root,
            &world.vault,
            other_slot.as_bytes(),
        )
        .expect("signer");
        let mut forged = info.blob.clone();
        forged.signer = signer.public_point().expect("point");
        let digest = info.blob.signed[0].pcr_digest;
        forged.signed[0].signature = signer
            .sign_digest(&crate::tpm::signing_hash(&digest, &forged.policy_ref))
            .expect("signs");
        let signed_by_another = encode_for_tests(&info, &wrap, &forged);
        assert_eq!(
            open_tpm_slot(&mut tpm, &signed_by_another, &world.vault, None).map(|_| ()),
            Err(TpmError::PolicyFailed),
            "the object was sealed to the first signer's name"
        );
        // A reference swapped in, with the slot ID that must equal it: the TPM computes another
        // policy digest from the original file's object and signature.
        let mut moved = info.clone();
        moved.slot_id = SlotId::try_from_bytes([0x55; 16]).expect("id");
        moved.blob.policy_ref = [0x55; 16];
        let swapped = encode_for_tests(&moved, &wrap, &moved.blob);
        assert_eq!(
            open_tpm_slot(&mut tpm, &swapped, &world.vault, None).map(|_| ()),
            Err(TpmError::PolicyFailed),
            "the reference is part of the policy"
        );
        // A reference that is not the slot's ID is refused before the TPM is asked.
        let mut not_the_id = info.clone();
        not_the_id.blob.policy_ref = [0x55; 16];
        let bad = encode_for_tests(&not_the_id, &wrap, &not_the_id.blob);
        assert_eq!(parse_tpm_slot(&bad).map(|_| ()), Err(FormatError::Binding));
        assert_eq!(
            open_tpm_slot(&mut tpm, &bad, &world.vault, None).map(|_| ()),
            Err(TpmError::Keys(crate::KeysError::Format(
                FormatError::Binding
            )))
        );
    }

    #[test]
    fn a_reseal_keeps_up_to_eight_states_and_refuses_more_with_none_dropped_silently() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let (_, file) = enrol(&world, &mut tpm, None);
        // The current state is kept, so seven new ones fill the map and eight overflow it.
        let states =
            |n: u8| -> Vec<Vec<[u8; 32]>> { (1..=n).map(|i| vec![[i; 32], [i; 32]]).collect() };
        let reseal = |tpm: &mut FakeTpm, n: u8| {
            reseal_tpm_slot(tpm, &file, &world.vault, &world.root_key, None, &states(n))
        };
        let six = reseal(&mut tpm, 6).expect("7 states");
        assert_eq!(parse_tpm_slot(&six).expect("parses").0.blob.signed.len(), 7);
        let seven = reseal(&mut tpm, 7).expect("8 states, the most");
        assert_eq!(
            parse_tpm_slot(&seven).expect("parses").0.blob.signed.len(),
            8
        );
        assert_eq!(
            reseal(&mut tpm, 8).map(|_| ()),
            Err(TpmError::Keys(crate::KeysError::Format(FormatError::Limit))),
            "nine would not fit"
        );
        // The same state twice is one state.
        let mut twice = states(7);
        twice.push(twice[0].clone());
        assert!(
            reseal_tpm_slot(&mut tpm, &file, &world.vault, &world.root_key, None, &twice).is_ok()
        );
    }

    #[test]
    fn a_resealed_file_opens_on_the_boot_it_was_made_on() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let (_, file) = enrol(&world, &mut tpm, None);
        let resealed = reseal_tpm_slot(&mut tpm, &file, &world.vault, &world.root_key, None, &[])
            .expect("reseals");
        let (_, opened) = open_tpm_slot(&mut tpm, &resealed, &world.vault, None).expect("opens");
        assert!(same_secret(&world, &opened));
    }

    #[test]
    fn a_changed_clear_field_fails_the_wrap_though_the_tpm_would_open() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let (_, file) = enrol(&world, &mut tpm, None);
        // An unknown non-critical key in the tpm map is ignored by the TPM and covered by the AAD.
        let body = &file[20..];
        let document = Document::parse(body, &Limits::FORMAT_0).expect("doc");
        let map = document.root().map().expect("map");
        let mut encoder = Encoder::new();
        encoder
            .map(|out| {
                for (key, value) in map.iter() {
                    if key == -9 {
                        let inner = value.map().expect("tpm map");
                        out.entry(-9, |e| {
                            e.map(|tpm| {
                                for (k, v) in inner.iter() {
                                    tpm.raw_entry(k, v.raw());
                                }
                                tpm.entry(9, |e| {
                                    e.uint(1);
                                    Ok(())
                                })
                            })
                        })?;
                    } else {
                        out.raw_entry(key, value.raw());
                    }
                }
                Ok(())
            })
            .expect("encodes");
        let body = encoder.finish(&Limits::FORMAT_0).expect("body");
        let changed = crate::frame::frame(FileType::ShareSlot, &body).expect("frames");
        assert_eq!(
            open_tpm_slot(&mut tpm, &changed, &world.vault, None).map(|_| ()),
            Err(TpmError::Keys(crate::KeysError::Format(
                FormatError::Decrypt
            )))
        );
    }

    #[test]
    fn a_pin_is_needed_counted_and_locks_out_without_loss_of_the_other_ways_in() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let right = pin(&world, "271828");
        let (_, file) = enrol(&world, &mut tpm, Some(&right));
        assert_eq!(
            open_tpm_slot(&mut tpm, &file, &world.vault, None).map(|_| ()),
            Err(TpmError::PinMismatch),
            "a slot with a PIN, opened without one"
        );
        let wrong = pin(&world, "314159");
        for _ in 0..MAX_TRIES {
            assert_eq!(
                open_tpm_slot(&mut tpm, &file, &world.vault, Some(&wrong)).map(|_| ()),
                Err(TpmError::PinWrong)
            );
        }
        assert_eq!(
            open_tpm_slot(&mut tpm, &file, &world.vault, Some(&right)).map(|_| ()),
            Err(TpmError::LockedOut),
            "the right PIN is refused too while the TPM is locked out"
        );
        // The recovery text still gives the root, so the vault is not lost (T-51, M-16).
        let (_, typed) = recovery::decode(&world.text, &world.vault).expect("decodes");
        assert_eq!(
            typed.root_commit(&world.vault).expect("commit"),
            world.secret.root_commit(&world.vault).expect("commit")
        );
        let mut fresh = FakeTpm::new();
        let (_, file) = enrol(&world, &mut fresh, Some(&right));
        assert!(open_tpm_slot(&mut fresh, &file, &world.vault, Some(&right)).is_ok());
        assert_eq!(
            open_tpm_slot(&mut fresh, &file, &world.vault, None).map(|_| ()),
            Err(TpmError::PinMismatch)
        );
        assert_eq!(
            enrol_pinless_open_with_pin(&world),
            Err(TpmError::PinMismatch),
            "a PIN given to a slot that has none"
        );
        assert_eq!(
            Pin::new("12345".to_owned(), &world.vault).map(|_| ()),
            Err(TpmError::PinTooShort)
        );
    }

    fn enrol_pinless_open_with_pin(world: &World) -> Result<(), TpmError> {
        let mut tpm = FakeTpm::new();
        let (_, file) = enrol(world, &mut tpm, None);
        let some = pin(world, "271828");
        open_tpm_slot(&mut tpm, &file, &world.vault, Some(&some)).map(|_| ())
    }

    #[test]
    fn enrolment_needs_the_recovery_text_of_this_vault_and_this_secret() {
        let world = world();
        let other = RootSecret::random().expect("secret");
        let other_text = {
            let meta = RecoveryMeta {
                share_set_id: world.set,
                version: ShareSetVersion::try_new(1).expect("version"),
                x: NonZeroU8::new(2).expect("x"),
                t: NonZeroU8::MIN,
                n: NonZeroU8::new(3).expect("n"),
            };
            let text = recovery::encode(&other, &meta, &world.vault).expect("text");
            String::from_utf8(text.as_slice().to_vec()).expect("words")
        };
        assert_eq!(
            RecoveryProof::confirm(&other_text, &world.vault, &world.secret).map(|_| ()),
            Err(TpmError::RecoveryMismatch),
            "another secret's text"
        );
        let other_vault = VaultId::try_from_bytes([8; 16]).expect("id");
        assert!(
            RecoveryProof::confirm(&world.text, &other_vault, &world.secret).is_err(),
            "checksum"
        );
        let mut mistyped = world.text.clone();
        mistyped.push_str(" abandon");
        assert!(RecoveryProof::confirm(&mistyped, &world.vault, &world.secret).is_err());
        assert!(RecoveryProof::confirm("", &world.vault, &world.secret).is_err());
        // A proof for one vault is no proof for another.
        let proof =
            RecoveryProof::confirm(&world.text, &world.vault, &world.secret).expect("proof");
        let mut tpm = FakeTpm::new();
        let pcrs = PcrSelection::new(&[7]).expect("pcrs");
        let elsewhere = seal_tpm_slot(
            &mut tpm,
            &TpmSlotParams {
                vault_id: &other_vault,
                share_set_id: world.set,
                share_set_version: ShareSetVersion::try_new(1).expect("version"),
                x: NonZeroU8::new(3).expect("x"),
                share_count: 3,
                secret: &world.secret,
                root_key: &world.root_key,
                pcrs: &pcrs,
                pin: None,
                proof: &proof,
                consent: Some(SingleFactorConsent::user_agreed_the_tpm_alone_opens_the_vault()),
            },
        );
        assert_eq!(elsewhere.map(|_| ()), Err(TpmError::RecoveryMismatch));
        // A proof for the typed text of one secret does not admit sealing another secret.
        let another = RootSecret::random().expect("secret");
        let proof_of_another = {
            let proof_text = {
                let meta = RecoveryMeta {
                    share_set_id: world.set,
                    version: ShareSetVersion::try_new(1).expect("version"),
                    x: NonZeroU8::new(2).expect("x"),
                    t: NonZeroU8::MIN,
                    n: NonZeroU8::new(3).expect("n"),
                };
                let text = recovery::encode(&another, &meta, &world.vault).expect("text");
                String::from_utf8(text.as_slice().to_vec()).expect("words")
            };
            RecoveryProof::confirm(&proof_text, &world.vault, &another).expect("proof")
        };
        let mut tpm = FakeTpm::new();
        let wrong_secret = seal_tpm_slot(
            &mut tpm,
            &TpmSlotParams {
                vault_id: &world.vault,
                share_set_id: world.set,
                share_set_version: ShareSetVersion::try_new(1).expect("version"),
                x: NonZeroU8::new(3).expect("x"),
                share_count: 3,
                secret: &world.secret,
                root_key: &world.root_key,
                pcrs: &pcrs,
                pin: None,
                proof: &proof_of_another,
                consent: Some(SingleFactorConsent::user_agreed_the_tpm_alone_opens_the_vault()),
            },
        );
        assert_eq!(wrong_secret.map(|_| ()), Err(TpmError::RecoveryMismatch));
    }

    #[test]
    fn a_slot_with_no_pin_is_the_whole_root_and_needs_the_users_consent() {
        let world = world();
        let proof =
            RecoveryProof::confirm(&world.text, &world.vault, &world.secret).expect("proof");
        let pcrs = PcrSelection::new(&[4, 7]).expect("pcrs");
        let seal = |tpm: &mut FakeTpm, pin: Option<&Pin>, consent: bool| {
            seal_tpm_slot(
                tpm,
                &TpmSlotParams {
                    vault_id: &world.vault,
                    share_set_id: world.set,
                    share_set_version: ShareSetVersion::try_new(1).expect("version"),
                    x: NonZeroU8::new(3).expect("x"),
                    share_count: 3,
                    secret: &world.secret,
                    root_key: &world.root_key,
                    pcrs: &pcrs,
                    pin,
                    proof: &proof,
                    consent: consent
                        .then(SingleFactorConsent::user_agreed_the_tpm_alone_opens_the_vault),
                },
            )
        };
        let mut tpm = FakeTpm::new();
        assert_eq!(
            seal(&mut tpm, None, false).map(|_| ()),
            Err(TpmError::SingleFactor),
            "no PIN and no consent"
        );
        assert!(tpm.bus.is_empty(), "refused before the TPM is asked");
        assert!(seal(&mut tpm, None, true).is_ok(), "no PIN, with consent");
        let pin = pin(&world, "271828");
        assert!(
            seal(&mut tpm, Some(&pin), false).is_ok(),
            "a PIN needs none"
        );
    }

    #[test]
    fn a_lost_or_cleared_tpm_leaves_the_slot_dead_and_the_failure_clean() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let (_, file) = enrol(&world, &mut tpm, None);
        let mut cleared = tpm.cleared();
        let error = open_tpm_slot(&mut cleared, &file, &world.vault, None).map(|_| ());
        assert!(matches!(error, Err(TpmError::Device(_))), "{error:?}");
    }

    #[test]
    fn the_parser_refuses_what_a_writer_never_makes() {
        let world = world();
        let mut tpm = FakeTpm::new();
        let (_, file) = enrol(&world, &mut tpm, None);
        assert!(parse_tpm_slot(&file).is_ok());
        assert!(
            parse_tpm_slot(&file[..file.len() - 1]).is_err(),
            "truncated"
        );
        let mut trailing = file.clone();
        trailing.push(0);
        assert!(parse_tpm_slot(&trailing).is_err());
    }
}

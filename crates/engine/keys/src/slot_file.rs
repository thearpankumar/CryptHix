//! The passphrase share slot `keys/slot-<slot_id>.chx` (section 9.1, FS-40, FS-41, M-10).
//!
//! A slot holds one share of the root secret, sealed under `Argon2id(passphrase, salt, m, t, p)`
//! with an AAD that covers every clear field, so a changed parameter, salt, threshold or set ID
//! fails the wrap (`Decrypt`, FS-40). The parameters are checked against the floors and
//! ceilings before the KDF runs (`KdfBelowFloor`, `KdfAboveCeiling`, FS-41). Phase 1 reads and
//! writes only a passphrase slot of a 1-of-2 set: a slot of another kind, or of a threshold
//! above 1, is refused.

use std::num::NonZeroU8;

use crypthix_crypto::aad::Aad;
use crypthix_crypto::argon2id::{self, KdfParams};
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::label::AadLabel;
use crypthix_crypto::random;
use crypthix_crypto::root_secret::{OpenedShare, RootSecret};
use crypthix_types::cbor::{Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{ShareSetId, ShareSetVersion, SlotId, VaultId};
use crypthix_types::registry::FileType;

use crate::KeysError;
use crate::frame::{document, frame, unframe};

/// `slot_kind` of a passphrase slot (Argon2id).
pub const SLOT_KIND_PASSPHRASE: u8 = 1;
/// `n` of the Phase 1 share set: the passphrase slot and the printed recovery share (FS-44).
pub const SHARE_COUNT: u8 = 2;

/// The clear fields of a passphrase slot, checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotInfo {
    /// `slot_id`.
    pub slot_id: SlotId,
    /// The share set the slot belongs to.
    pub share_set_id: ShareSetId,
    /// Its version.
    pub share_set_version: ShareSetVersion,
    /// `t`, 1 in Phase 1.
    pub threshold: u8,
    /// `n`.
    pub share_count: u8,
    /// The Argon2id parameters, inside the floors and ceilings of FS-41.
    pub params: KdfParams,
    salt: [u8; 32],
}

/// What a new passphrase slot is made of.
#[derive(Debug)]
pub struct NewSlot<'a> {
    /// The vault.
    pub vault_id: &'a VaultId,
    /// The share set and its version.
    pub share_set_id: ShareSetId,
    /// The version.
    pub share_set_version: ShareSetVersion,
    /// The index of the slot's share: 1 for the passphrase slot.
    pub x: NonZeroU8,
    /// Parameters from the device's own calibration, never from an existing slot (FS-41).
    pub params: KdfParams,
    /// The passphrase, already normalized with [`Passphrase::new_normalized`].
    pub passphrase: &'a Passphrase,
    /// The root secret, which for t = 1 is every share's `y`.
    pub secret: &'a RootSecret,
}

pub(crate) fn clear_map(body: &[u8], skip_wrap: bool) -> Result<Vec<u8>, FormatError> {
    let document = document(body)?;
    let map = document.root().map()?;
    let mut encoder = Encoder::new();
    encoder.map(|out| {
        for (key, value) in map.iter() {
            if !(skip_wrap && key == -8) {
                out.raw_entry(key, value.raw());
            }
        }
        Ok(())
    })?;
    encoder.finish(&Limits::FORMAT_0)
}

fn aad(vault_id: &VaultId, info: &SlotInfo, clear: &[u8]) -> Aad {
    Aad::new(AadLabel::ShareSlot)
        .field(vault_id.as_bytes())
        .field(info.slot_id.as_bytes())
        .u8(SLOT_KIND_PASSPHRASE)
        .field(info.share_set_id.as_bytes())
        .u32be(info.share_set_version.get())
        .u8(info.threshold)
        .u8(info.share_count)
        .hashed_part(clear)
}

/// Reads the clear fields of a slot file and checks them, the KDF parameters among them,
/// without running the KDF.
///
/// # Errors
///
/// In the order of FS-93: the preamble and CBOR errors, `Schema` for a missing, extra critical
/// or mistyped field, a kind other than 1, a `kdf_id` other than 1, an Argon2 version other than
/// 19 or a threshold above the count, `ZeroValue` for a zero ID, version or salt,
/// `Feature` for a threshold above 1, then `KdfBelowFloor` or `KdfAboveCeiling` (FS-41).
pub fn parse_slot(file: &[u8]) -> Result<(SlotInfo, [u8; 106]), FormatError> {
    parse_slot_with(file, KdfParams::new)
}

/// How the Argon2id parameters of a file are turned into [`KdfParams`]: [`KdfParams::new`] always
/// outside the tests of this crate, which may use parameters below the floor to run fast.
pub(crate) type ParamCheck = fn(u32, u32, u8) -> Result<KdfParams, FormatError>;

/// The `slot_kind` of a slot file if its first two entries read, else `None`, so that a caller
/// can tell another kind's file from a damaged one without a full parse (a TPM slot, kind 3, has
/// a `tpm` map this parser does not read).
pub(crate) fn peek_slot_kind(file: &[u8]) -> Option<u64> {
    let document = document(unframe(file, FileType::ShareSlot).ok()?).ok()?;
    let mut map = document.root().map().ok()?;
    map.required(-1).ok()?;
    map.required(-2).ok()?.uint().ok()
}

/// The share set, its version and `n` of a slot file whose clear fields read, with none of the
/// checks of a parse: enough to say which set a new slot joins, not to trust a slot.
#[cfg(feature = "tpm")]
pub(crate) fn peek_share_set(file: &[u8]) -> Option<(ShareSetId, ShareSetVersion, u8)> {
    let document = document(unframe(file, FileType::ShareSlot).ok()?).ok()?;
    let mut map = document.root().map().ok()?;
    map.required(-1).ok()?;
    map.required(-2).ok()?;
    let set = ShareSetId::try_from_bytes(map.required(-3).ok()?.bytes_exact().ok()?).ok()?;
    let version = u32::try_from(map.required(-4).ok()?.uint().ok()?).ok()?;
    map.required(-5).ok()?;
    let n = u8::try_from(map.required(-6).ok()?.uint().ok()?).ok()?;
    Some((set, ShareSetVersion::try_new(version).ok()?, n))
}

pub(crate) fn parse_slot_with(
    file: &[u8],
    check: ParamCheck,
) -> Result<(SlotInfo, [u8; 106]), FormatError> {
    let body = unframe(file, FileType::ShareSlot)?;
    let document = document(body)?;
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
    map.finish()?;
    if !(1..=5).contains(&kind) || threshold > share_count {
        return Err(FormatError::Schema);
    }
    let (true, Some(kdf)) = (kind == u64::from(SLOT_KIND_PASSPHRASE), kdf) else {
        return Err(FormatError::Schema);
    };
    let mut kdf = kdf.map()?;
    let kdf_id = kdf.required(-1)?.uint()?;
    let argon_version = kdf.required(-2)?.uint()?;
    let m_cost = kdf.required(-3)?.uint()?;
    let t_cost = kdf.required(-4)?.uint()?;
    let parallelism = kdf.required(-5)?.uint()?;
    let salt: [u8; 32] = kdf.required(-6)?.bytes_exact()?;
    kdf.finish()?;
    if kdf_id != 1 || argon_version != 19 {
        return Err(FormatError::Schema);
    }
    if threshold > 1 {
        return Err(FormatError::Feature);
    }
    if salt == [0; 32] {
        return Err(FormatError::ZeroValue);
    }
    // A value too large for its field is above every ceiling.
    let params = check(
        u32::try_from(m_cost).unwrap_or(u32::MAX),
        u32::try_from(t_cost).unwrap_or(u32::MAX),
        u8::try_from(parallelism).unwrap_or(u8::MAX),
    )?;
    Ok((
        SlotInfo {
            slot_id,
            share_set_id,
            share_set_version,
            threshold,
            share_count,
            params,
            salt,
        },
        wrap,
    ))
}

/// Writes a passphrase slot: a fresh `slot_id` and salt from the kernel, the share sealed under
/// the Argon2id key.
///
/// # Errors
///
/// [`KeysError`] if randomness, protected memory or the KDF fails.
pub fn seal_slot(new: &NewSlot<'_>) -> Result<(SlotId, Vec<u8>), KeysError> {
    let slot_id = SlotId::try_from_bytes(random::bytes::<16>()?)?;
    let salt = random::bytes::<32>()?;
    let info = SlotInfo {
        slot_id,
        share_set_id: new.share_set_id,
        share_set_version: new.share_set_version,
        threshold: 1,
        share_count: SHARE_COUNT,
        params: new.params,
        salt,
    };
    let placeholder = encode(&info, &[0; 106])?;
    let clear = clear_map(unframe(&placeholder, FileType::ShareSlot)?, true)?;
    let key = argon2id::derive(new.passphrase, &salt, &new.params).map_err(derive_error)?;
    let wrap = new.secret.seal_share(
        &key,
        &aad(new.vault_id, &info, &clear),
        new.x,
        SLOT_KIND_PASSPHRASE,
    )?;
    let mut sealed = [0u8; 106];
    sealed.copy_from_slice(&wrap);
    let file = encode(&info, &sealed)?;
    Ok((slot_id, file))
}

fn encode(info: &SlotInfo, wrap: &[u8; 106]) -> Result<Vec<u8>, FormatError> {
    let mut encoder = Encoder::new();
    encoder.map(|map| {
        map.entry(-1, |e| {
            e.bytes(info.slot_id.as_bytes());
            Ok(())
        })?;
        map.entry(-2, |e| {
            e.uint(u64::from(SLOT_KIND_PASSPHRASE));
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
        map.entry(-7, |e| {
            e.map(|kdf| {
                kdf.entry(-1, |e| {
                    e.uint(1);
                    Ok(())
                })?;
                kdf.entry(-2, |e| {
                    e.uint(19);
                    Ok(())
                })?;
                kdf.entry(-3, |e| {
                    e.uint(u64::from(info.params.m_cost()));
                    Ok(())
                })?;
                kdf.entry(-4, |e| {
                    e.uint(u64::from(info.params.t_cost()));
                    Ok(())
                })?;
                kdf.entry(-5, |e| {
                    e.uint(u64::from(info.params.parallelism()));
                    Ok(())
                })?;
                kdf.entry(-6, |e| {
                    e.bytes(&info.salt);
                    Ok(())
                })
            })
        })?;
        map.entry(-8, |e| {
            e.bytes(wrap);
            Ok(())
        })
    })?;
    let body = encoder.finish(&Limits::FORMAT_0)?;
    frame(FileType::ShareSlot, &body)
}

fn derive_error(error: argon2id::DeriveError) -> KeysError {
    match error {
        argon2id::DeriveError::KeyMemory(memory) => KeysError::Memory(memory),
        argon2id::DeriveError::ArgonMemory => KeysError::ArgonMemory,
        argon2id::DeriveError::ZeroSalt => KeysError::Format(FormatError::ZeroValue),
        // A cause added later is not the file's zero salt; `Schema` names no wrong thing.
        _ => KeysError::Format(FormatError::Schema),
    }
}

/// Opens a passphrase slot: its fields, then the KDF, then the share, checked (FS-43).
///
/// # Errors
///
/// The errors of [`parse_slot`] first, before the KDF runs; then `Decrypt` for a wrong
/// passphrase, a changed field or any other failed wrap; `Binding` if the plaintext names
/// another slot kind; `ShareInvalid` for an index above `n`, or a bad scalar; and the memory
/// errors of [`KeysError`].
pub fn open_slot(
    file: &[u8],
    vault_id: &VaultId,
    passphrase: &Passphrase,
) -> Result<(SlotInfo, OpenedShare), KeysError> {
    open_slot_with(file, vault_id, passphrase, KdfParams::new)
}

pub(crate) fn open_slot_with(
    file: &[u8],
    vault_id: &VaultId,
    passphrase: &Passphrase,
    check: ParamCheck,
) -> Result<(SlotInfo, OpenedShare), KeysError> {
    let (info, wrap) = parse_slot_with(file, check)?;
    let clear = clear_map(unframe(file, FileType::ShareSlot)?, true)?;
    let key = argon2id::derive(passphrase, &info.salt, &info.params).map_err(derive_error)?;
    let opened = RootSecret::open_share(&key, &aad(vault_id, &info, &clear), &wrap)?;
    if opened.slot_kind != SLOT_KIND_PASSPHRASE {
        return Err(FormatError::Binding.into());
    }
    if opened.x.get() > info.share_count {
        return Err(FormatError::ShareInvalid.into());
    }
    Ok((info, opened))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: [u8; 16] = [0x21; 16];

    /// A slot file with arbitrary clear fields, so the checks that come before the KDF can be
    /// reached with values `KdfParams` would never let a writer make.
    #[derive(Clone)]
    struct Raw {
        kind: u64,
        threshold: u64,
        count: u64,
        kdf_id: u64,
        version: u64,
        m: u64,
        t: u64,
        p: u64,
        salt: [u8; 32],
        with_kdf: bool,
        extra: Vec<i32>,
    }

    impl Raw {
        fn valid() -> Self {
            Self {
                kind: 1,
                threshold: 1,
                count: 2,
                kdf_id: 1,
                version: 19,
                m: 262_144,
                t: 3,
                p: 1,
                salt: [9; 32],
                with_kdf: true,
                extra: Vec::new(),
            }
        }

        fn file(&self) -> Vec<u8> {
            let mut encoder = Encoder::new();
            encoder
                .map(|map| {
                    map.entry(-1, |e| {
                        e.bytes(&ID);
                        Ok(())
                    })?;
                    map.entry(-2, |e| {
                        e.uint(self.kind);
                        Ok(())
                    })?;
                    map.entry(-3, |e| {
                        e.bytes(&[0x31; 16]);
                        Ok(())
                    })?;
                    map.entry(-4, |e| {
                        e.uint(1);
                        Ok(())
                    })?;
                    map.entry(-5, |e| {
                        e.uint(self.threshold);
                        Ok(())
                    })?;
                    map.entry(-6, |e| {
                        e.uint(self.count);
                        Ok(())
                    })?;
                    if self.with_kdf {
                        map.entry(-7, |e| {
                            e.map(|kdf| {
                                kdf.entry(-1, |e| {
                                    e.uint(self.kdf_id);
                                    Ok(())
                                })?;
                                kdf.entry(-2, |e| {
                                    e.uint(self.version);
                                    Ok(())
                                })?;
                                kdf.entry(-3, |e| {
                                    e.uint(self.m);
                                    Ok(())
                                })?;
                                kdf.entry(-4, |e| {
                                    e.uint(self.t);
                                    Ok(())
                                })?;
                                kdf.entry(-5, |e| {
                                    e.uint(self.p);
                                    Ok(())
                                })?;
                                kdf.entry(-6, |e| {
                                    e.bytes(&self.salt);
                                    Ok(())
                                })
                            })
                        })?;
                    }
                    map.entry(-8, |e| {
                        e.bytes(&[5; 106]);
                        Ok(())
                    })?;
                    for key in &self.extra {
                        map.entry(*key, |e| {
                            e.uint(1);
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
                .expect("map");
            let body = encoder.finish(&Limits::FORMAT_0).expect("body");
            frame(FileType::ShareSlot, &body).expect("framed")
        }

        fn parse(&self) -> Result<SlotInfo, FormatError> {
            parse_slot(&self.file()).map(|(info, _)| info)
        }
    }

    #[test]
    fn a_valid_slot_parses_and_the_floors_and_ceilings_hold_at_their_value() {
        let info = Raw::valid().parse().expect("parses");
        assert_eq!((info.threshold, info.share_count), (1, 2));
        let with = |m, t, p| {
            Raw {
                m,
                t,
                p,
                ..Raw::valid()
            }
            .parse()
            .map(|_| ())
        };
        assert_eq!(with(262_144, 3, 1), Ok(()));
        assert_eq!(with(262_143, 3, 1), Err(FormatError::KdfBelowFloor));
        assert_eq!(with(262_144, 2, 1), Err(FormatError::KdfBelowFloor));
        assert_eq!(with(262_144, 3, 0), Err(FormatError::KdfBelowFloor));
        assert_eq!(with(4_194_304, 4, 4), Ok(()));
        assert_eq!(with(4_194_305, 3, 1), Err(FormatError::KdfAboveCeiling));
        assert_eq!(with(262_144, 33, 1), Err(FormatError::KdfAboveCeiling));
        assert_eq!(with(262_144, 3, 5), Err(FormatError::KdfAboveCeiling));
        assert_eq!(with(524_289, 32, 1), Err(FormatError::KdfAboveCeiling));
        assert_eq!(
            with(u64::MAX, 3, 1),
            Err(FormatError::KdfAboveCeiling),
            "wider than the field"
        );
        assert_eq!(
            with(262_144, u64::from(u32::MAX) + 1, 1),
            Err(FormatError::KdfAboveCeiling)
        );
        assert_eq!(with(262_144, 3, 256), Err(FormatError::KdfAboveCeiling));
        assert_eq!(
            with(1, 33, 1),
            Err(FormatError::KdfBelowFloor),
            "the floor is checked first"
        );
    }

    #[test]
    fn every_other_clear_field_is_checked_before_the_kdf() {
        let error = |raw: Raw| raw.parse().expect_err("refused");
        assert_eq!(
            error(Raw {
                kdf_id: 2,
                ..Raw::valid()
            }),
            FormatError::Schema
        );
        assert_eq!(
            error(Raw {
                version: 16,
                ..Raw::valid()
            }),
            FormatError::Schema
        );
        for kind in [0, 2, 3, 4, 5, 6] {
            assert_eq!(
                error(Raw {
                    kind,
                    ..Raw::valid()
                }),
                FormatError::Schema,
                "kind {kind}"
            );
        }
        assert_eq!(
            error(Raw {
                with_kdf: false,
                ..Raw::valid()
            }),
            FormatError::Schema
        );
        assert_eq!(
            error(Raw {
                threshold: 2,
                ..Raw::valid()
            }),
            FormatError::Feature,
            "t above 1"
        );
        assert_eq!(
            error(Raw {
                threshold: 3,
                count: 2,
                ..Raw::valid()
            }),
            FormatError::Schema
        );
        assert_eq!(
            error(Raw {
                threshold: 0,
                ..Raw::valid()
            }),
            FormatError::Schema
        );
        assert_eq!(
            error(Raw {
                count: 17,
                ..Raw::valid()
            }),
            FormatError::Schema
        );
        assert_eq!(
            error(Raw {
                salt: [0; 32],
                ..Raw::valid()
            }),
            FormatError::ZeroValue
        );
        assert_eq!(
            error(Raw {
                extra: vec![-9],
                ..Raw::valid()
            }),
            FormatError::UnknownCritical,
            "the reserved TPM field is not read in Phase 1"
        );
        assert!(
            Raw {
                extra: vec![7, 5000],
                ..Raw::valid()
            }
            .parse()
            .is_ok(),
            "non-critical keys are kept"
        );
    }

    #[test]
    fn a_damaged_file_is_its_own_error() {
        let file = Raw::valid().file();
        assert_eq!(
            parse_slot(&file[..30]).expect_err("cut"),
            FormatError::Truncated
        );
        let mut other = file.clone();
        other[12] = 0x03;
        assert_eq!(
            parse_slot(&other).expect_err("type"),
            FormatError::NameMismatch
        );
        let mut trailing = file;
        trailing.push(0);
        assert_eq!(
            parse_slot(&trailing).expect_err("trailing"),
            FormatError::TrailingBytes
        );
    }

    fn vault() -> VaultId {
        VaultId::try_from_bytes([7; 16]).expect("id")
    }

    fn new_slot<'a>(
        vault_id: &'a VaultId,
        passphrase: &'a Passphrase,
        secret: &'a RootSecret,
    ) -> NewSlot<'a> {
        NewSlot {
            vault_id,
            share_set_id: ShareSetId::try_from_bytes([0x31; 16]).expect("id"),
            share_set_version: ShareSetVersion::try_new(1).expect("version"),
            x: NonZeroU8::MIN,
            params: KdfParams::new(262_144, 3, 1).expect("floor"),
            passphrase,
            secret,
        }
    }

    #[test]
    #[ignore = "slow: Argon2id at its 256 MiB floor, several times"]
    fn a_slot_opens_with_its_passphrase_in_any_normalization_and_no_other_way() {
        let vault_id = vault();
        let secret = RootSecret::random().expect("secret");
        let typed = Passphrase::new_normalized("x\u{e9}y \u{fb01}x".to_owned()).expect("buffer");
        let (_, file) = seal_slot(&new_slot(&vault_id, &typed, &secret)).expect("seals");
        let decomposed = Passphrase::new_normalized("xe\u{301}y fix".to_owned()).expect("buffer");
        let (info, opened) = open_slot(&file, &vault_id, &decomposed).expect("opens");
        assert_eq!(
            (info.threshold, opened.x.get(), opened.slot_kind),
            (1, 1, 1)
        );
        assert_eq!(
            opened.secret.root_commit(&vault_id).expect("commit"),
            secret.root_commit(&vault_id).expect("commit")
        );
        let wrong = Passphrase::new_normalized("x\u{e9}y fiy".to_owned()).expect("buffer");
        let decrypt = Err(KeysError::Format(FormatError::Decrypt));
        assert_eq!(open_slot(&file, &vault_id, &wrong).map(|_| ()), decrypt);
        let other_vault = VaultId::try_from_bytes([8; 16]).expect("id");
        assert_eq!(open_slot(&file, &other_vault, &typed).map(|_| ()), decrypt);
    }

    #[test]
    #[ignore = "slow: Argon2id at its 256 MiB floor, several times"]
    fn every_clear_field_is_authenticated_by_the_wrap() {
        let vault_id = vault();
        let secret = RootSecret::random().expect("secret");
        let passphrase = Passphrase::new_normalized("hunter2 hunter2".to_owned()).expect("buffer");
        let (_, file) = seal_slot(&new_slot(&vault_id, &passphrase, &secret)).expect("seals");
        let (info, wrap) = parse_slot(&file).expect("parses");
        let decrypt = Err(KeysError::Format(FormatError::Decrypt));
        let open = |bytes: &[u8]| open_slot(bytes, &vault_id, &passphrase).map(|_| ());
        let mut changed = vec![];
        let mut salt = info;
        salt.salt[0] ^= 1;
        changed.push(("salt", salt));
        let mut memory = info;
        memory.params = KdfParams::new(262_145, 3, 1).expect("params");
        changed.push(("m_cost", memory));
        let mut passes = info;
        passes.params = KdfParams::new(262_144, 4, 1).expect("params");
        changed.push(("t_cost", passes));
        let mut lanes = info;
        lanes.params = KdfParams::new(262_144, 3, 2).expect("params");
        changed.push(("parallelism", lanes));
        let mut set = info;
        set.share_set_id = ShareSetId::try_from_bytes([0x32; 16]).expect("id");
        changed.push(("share_set_id", set));
        let mut version = info;
        version.share_set_version = ShareSetVersion::try_new(2).expect("version");
        changed.push(("share_set_version", version));
        let mut count = info;
        count.share_count = 3;
        changed.push(("share_count", count));
        let mut slot = info;
        slot.slot_id = SlotId::try_from_bytes([0x22; 16]).expect("id");
        changed.push(("slot_id", slot));
        for (name, info) in changed {
            assert_eq!(
                open(&encode(&info, &wrap).expect("encodes")),
                decrypt,
                "{name}"
            );
        }
        // An unknown non-critical key added to the clear map (M-10, FS-40).
        let body = unframe(&file, FileType::ShareSlot).expect("body");
        let document = document(body).expect("document");
        let map = document.root().map().expect("map");
        let mut encoder = Encoder::new();
        encoder
            .map(|out| {
                for (key, value) in map.iter() {
                    out.raw_entry(key, value.raw());
                }
                out.entry(7, |e| {
                    e.uint(1);
                    Ok(())
                })
            })
            .expect("map");
        let body = encoder.finish(&Limits::FORMAT_0).expect("body");
        assert_eq!(
            open(&frame(FileType::ShareSlot, &body).expect("framed")),
            decrypt,
            "unknown key"
        );
        assert!(open(&file).is_ok(), "the unchanged file opens");
    }
}

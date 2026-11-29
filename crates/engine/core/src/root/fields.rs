//! The clear, signed fields of a vault root (format spec 14.1).

use crypthix_crypto::hash::Hash32;
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DeviceId, DeviceSetSeq, Epoch, RootSeq, VaultId};
use crypthix_types::registry::Features;

/// The map of keys -1 to -13 of a root's body. Key 1 (`expires_at`, reserved for Phase 4) and
/// every other unknown non-critical key is ignored and stays authenticated by the signature,
/// which covers the raw body (FS-20, FS-83).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct RootFields {
    pub(crate) vault_id: VaultId,
    pub(crate) root_seq: RootSeq,
    pub(crate) prev_root_hash: Option<Hash32>,
    pub(crate) format_version: u16,
    pub(crate) min_format_version: u16,
    pub(crate) suite_id: u16,
    pub(crate) features: Features,
    pub(crate) active_epoch: Epoch,
    pub(crate) active_epoch_file_hash: Hash32,
    pub(crate) config_hash: Hash32,
    pub(crate) device_set_seq: DeviceSetSeq,
    pub(crate) device_set_hash: Hash32,
    pub(crate) signer_device_id: DeviceId,
    pub(crate) signer_cert_hash: Hash32,
    pub(crate) issued_at: u64,
    pub(crate) sealed: Vec<u8>,
}

impl RootFields {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.bytes(self.vault_id.as_bytes());
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.uint(self.root_seq.get());
                Ok(())
            })?;
            map.entry(-3, |e| {
                match &self.prev_root_hash {
                    Some(hash) => e.bytes(hash.as_bytes()),
                    None => e.null(),
                }
                Ok(())
            })?;
            map.entry(-4, |e| {
                e.uint(u64::from(self.format_version));
                Ok(())
            })?;
            map.entry(-5, |e| {
                e.uint(u64::from(self.min_format_version));
                Ok(())
            })?;
            map.entry(-6, |e| {
                e.uint(u64::from(self.suite_id));
                Ok(())
            })?;
            map.entry(-7, |e| write_features(e, self.features))?;
            map.entry(-8, |e| {
                e.array(|e| {
                    e.uint(u64::from(self.active_epoch.get()));
                    e.bytes(self.active_epoch_file_hash.as_bytes());
                    Ok(())
                })
            })?;
            map.entry(-9, |e| {
                e.bytes(self.config_hash.as_bytes());
                Ok(())
            })?;
            map.entry(-10, |e| {
                e.array(|e| {
                    e.uint(self.device_set_seq.get());
                    e.bytes(self.device_set_hash.as_bytes());
                    Ok(())
                })
            })?;
            map.entry(-11, |e| {
                e.array(|e| {
                    e.bytes(self.signer_device_id.as_bytes());
                    e.bytes(self.signer_cert_hash.as_bytes());
                    Ok(())
                })
            })?;
            map.entry(-12, |e| {
                e.uint(self.issued_at);
                Ok(())
            })?;
            map.entry(-13, |e| {
                e.bytes(&self.sealed);
                Ok(())
            })
        })?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// Reads the map, the first failing key in key order deciding (FS-93): `Schema` for a
    /// missing key, wrong type or size, `ZeroValue` for a zero ID, hash or counter (FS-03,
    /// FS-04), `UnknownCritical` for an unknown negative key that is not GREASE.
    pub(crate) fn decode(body: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(body, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        let vault_id = VaultId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let root_seq = RootSeq::try_new(map.required(-2)?.uint()?)?;
        let prev_root_hash = match map.required(-3)?.nullable() {
            Some(item) => Some(Hash32::try_from_bytes(item.bytes_exact()?)?),
            None => None,
        };
        // Null only at sequence 1 (14.1); a hash at sequence 1 names a root that cannot exist.
        if prev_root_hash.is_none() != (root_seq == RootSeq::FIRST) {
            return Err(FormatError::Schema);
        }
        let format_version = u16_of(map.required(-4)?)?;
        let min_format_version = u16_of(map.required(-5)?)?;
        let suite_id = u16_of(map.required(-6)?)?;
        let features = read_features(map.required(-7)?)?;
        let (epoch, active_epoch_file_hash) = pair(map.required(-8)?)?;
        let active_epoch =
            Epoch::try_new(u32::try_from(epoch.uint()?).map_err(|_| FormatError::Schema)?)?;
        let active_epoch_file_hash = Hash32::try_from_bytes(active_epoch_file_hash.bytes_exact()?)?;
        let config_hash = Hash32::try_from_bytes(map.required(-9)?.bytes_exact()?)?;
        let (seq, set_hash) = pair(map.required(-10)?)?;
        let device_set_seq = DeviceSetSeq::try_new(seq.uint()?)?;
        let device_set_hash = Hash32::try_from_bytes(set_hash.bytes_exact()?)?;
        let (device, cert_hash) = pair(map.required(-11)?)?;
        let signer_device_id = DeviceId::try_from_bytes(device.bytes_exact()?)?;
        let signer_cert_hash = Hash32::try_from_bytes(cert_hash.bytes_exact()?)?;
        let issued_at = map.required(-12)?.uint()?;
        let sealed = map.required(-13)?.bytes()?.to_vec();
        // Key 1 (`expires_at`, Phase 4) and other unknown non-critical keys are ignored.
        map.finish()?;
        Ok(Self {
            vault_id,
            root_seq,
            prev_root_hash,
            format_version,
            min_format_version,
            suite_id,
            features,
            active_epoch,
            active_epoch_file_hash,
            config_hash,
            device_set_seq,
            device_set_hash,
            signer_device_id,
            signer_cert_hash,
            issued_at,
            sealed,
        })
    }
}

fn u16_of(item: Decoder<'_>) -> Result<u16, FormatError> {
    u16::try_from(item.uint()?).map_err(|_| FormatError::Schema)
}

/// The two items of a 2-element array.
fn pair(item: Decoder<'_>) -> Result<(Decoder<'_>, Decoder<'_>), FormatError> {
    let mut items = item.array()?;
    match (items.next(), items.next(), items.next()) {
        (Some(first), Some(second), None) => Ok((first?, second?)),
        _ => Err(FormatError::Schema),
    }
}

/// `{-1 compat, -2 ro_compat, -3 incompat}`, all three always present (FS-21).
pub(crate) fn write_features(encoder: &mut Encoder, features: Features) -> Result<(), FormatError> {
    encoder.map(|map| {
        for (key, bits) in [
            (-1, features.compat()),
            (-2, features.ro_compat()),
            (-3, features.incompat()),
        ] {
            map.entry(key, |e| {
                e.uint(bits);
                Ok(())
            })?;
        }
        Ok(())
    })
}

pub(crate) fn read_features(item: Decoder<'_>) -> Result<Features, FormatError> {
    let mut map = item.map()?;
    let compat = map.required(-1)?.uint()?;
    let ro_compat = map.required(-2)?.uint()?;
    let incompat = map.required(-3)?.uint()?;
    map.finish()?;
    Ok(Features::new(compat, ro_compat, incompat))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::table::test_support::{array, bstr, hash, map, uint, with, without};

    const NULL: [u8; 1] = [0xf6];

    fn entries(seq: u64) -> Vec<(i64, Vec<u8>)> {
        let features = map(&[(-1, uint(0)), (-2, uint(0)), (-3, uint(0))]);
        vec![
            (-1, bstr(&[1; 16])),
            (-2, uint(seq)),
            (
                -3,
                if seq == 1 {
                    NULL.to_vec()
                } else {
                    bstr(&[3; 32])
                },
            ),
            (-4, uint(0)),
            (-5, uint(0)),
            (-6, uint(1)),
            (-7, features),
            (-8, array(&[uint(2), bstr(&[4; 32])])),
            (-9, bstr(&[5; 32])),
            (-10, array(&[uint(6), bstr(&[7; 32])])),
            (-11, array(&[bstr(&[8; 16]), bstr(&[9; 32])])),
            (-12, uint(1_700_000_000)),
            (-13, bstr(&[10; 100])),
        ]
    }

    pub(crate) fn fields(seq: u64) -> RootFields {
        RootFields {
            vault_id: VaultId::try_from_bytes([1; 16]).expect("non-zero"),
            root_seq: RootSeq::try_new(seq).expect("non-zero"),
            prev_root_hash: (seq != 1).then(|| hash(3)),
            format_version: 0,
            min_format_version: 0,
            suite_id: 1,
            features: Features::EMPTY,
            active_epoch: Epoch::try_new(2).expect("non-zero"),
            active_epoch_file_hash: hash(4),
            config_hash: hash(5),
            device_set_seq: DeviceSetSeq::try_new(6).expect("non-zero"),
            device_set_hash: hash(7),
            signer_device_id: DeviceId::try_from_bytes([8; 16]).expect("non-zero"),
            signer_cert_hash: hash(9),
            issued_at: 1_700_000_000,
            sealed: vec![10; 100],
        }
    }

    fn decode(entries: &[(i64, Vec<u8>)]) -> Result<RootFields, FormatError> {
        RootFields::decode(&map(entries))
    }

    #[test]
    fn fields_encode_to_the_map_and_decode_back() {
        for seq in [1, 2] {
            assert_eq!(fields(seq).encode(), Ok(map(&entries(seq))), "seq {seq}");
            assert_eq!(decode(&entries(seq)), Ok(fields(seq)), "seq {seq}");
        }
    }

    #[test]
    fn a_missing_key_is_a_schema_error() {
        for key in -13..=-1 {
            assert_eq!(
                decode(&without(&entries(2), key)),
                Err(FormatError::Schema),
                "{key}"
            );
        }
    }

    #[test]
    fn zero_values_are_refused() {
        let zero = |n: usize| bstr(&vec![0; n]);
        let cases: Vec<(i64, Vec<u8>)> = vec![
            (-1, zero(16)),
            (-2, uint(0)),
            (-3, zero(32)),
            (-8, array(&[uint(0), bstr(&[4; 32])])),
            (-8, array(&[uint(2), zero(32)])),
            (-9, zero(32)),
            (-10, array(&[uint(0), bstr(&[7; 32])])),
            (-10, array(&[uint(6), zero(32)])),
            (-11, array(&[zero(16), bstr(&[9; 32])])),
            (-11, array(&[bstr(&[8; 16]), zero(32)])),
        ];
        for (key, value) in cases {
            let bytes = with(&entries(2), key, value.clone());
            assert_eq!(
                decode(&bytes),
                Err(FormatError::ZeroValue),
                "{key} {value:?}"
            );
        }
        assert_eq!(
            decode(&with(&entries(2), -12, uint(0))).map(|f| f.issued_at),
            Ok(0)
        );
        assert_eq!(
            decode(&with(&entries(2), -12, uint(u64::MAX))).map(|f| f.issued_at),
            Ok(u64::MAX)
        );
    }

    #[test]
    fn sizes_ranges_and_types_are_checked() {
        let schema = Err(FormatError::Schema);
        for (key, value) in [
            (-1, bstr(&[1; 15])),
            (-1, bstr(&[1; 17])),
            (-2, bstr(b"1")),
            (-3, bstr(&[3; 31])),
            (-3, bstr(&[3; 33])),
            (-4, uint(65_536)),
            (-5, uint(65_536)),
            (-6, uint(65_536)),
            (-7, uint(0)),
            (-8, array(&[uint(1u64 << 32), bstr(&[4; 32])])),
            (-8, array(&[uint(2)])),
            (-8, array(&[uint(2), bstr(&[4; 32]), uint(1)])),
            (-8, uint(2)),
            (-9, bstr(&[5; 31])),
            (-10, array(&[uint(6)])),
            (-11, array(&[bstr(&[8; 16])])),
            (-12, bstr(b"1")),
            (-13, uint(1)),
            (-13, NULL.to_vec()),
        ] {
            let bytes = with(&entries(2), key, value.clone());
            assert_eq!(decode(&bytes), schema, "{key} {value:?}");
        }
        for value in [65_535, 0] {
            assert_eq!(
                decode(&with(&entries(2), -4, uint(value))).map(|f| f.format_version),
                Ok(u16::try_from(value).expect("fits"))
            );
        }
    }

    #[test]
    fn prev_root_hash_is_null_only_at_sequence_one() {
        assert_eq!(
            decode(&with(&entries(2), -3, NULL.to_vec())),
            Err(FormatError::Schema)
        );
        assert_eq!(
            decode(&with(&entries(1), -3, bstr(&[3; 32]))),
            Err(FormatError::Schema)
        );
        assert_eq!(decode(&entries(1)).map(|f| f.prev_root_hash), Ok(None));
    }

    #[test]
    fn features_need_all_three_sets_and_know_no_others() {
        let set = |pairs: &[(i64, Vec<u8>)]| with(&entries(2), -7, map(pairs));
        let all = [(-1, uint(1)), (-2, uint(2)), (-3, uint(3))];
        assert_eq!(
            decode(&set(&all)).map(|f| f.features),
            Ok(Features::new(1, 2, 3))
        );
        for skip in [-1, -2, -3] {
            assert_eq!(
                decode(&set(&without(&all, skip))),
                Err(FormatError::Schema),
                "{skip}"
            );
        }
        assert_eq!(
            decode(&set(&with(&all, -4, uint(1)))),
            Err(FormatError::UnknownCritical)
        );
        assert_eq!(decode(&set(&with(&all, 1, uint(1)))).map(|_| ()), Ok(()));
        assert_eq!(
            decode(&set(&with(&all, -1, bstr(b"1")))),
            Err(FormatError::Schema)
        );
    }

    #[test]
    fn unknown_keys_follow_fs_20_and_fs_22() {
        assert_eq!(
            decode(&with(&entries(2), -14, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        for key in [1, 2, 4095, 4096, 0x0A0A, -0x0A0A] {
            let bytes = with(&entries(2), key, bstr(b"anything"));
            assert_eq!(decode(&bytes), Ok(fields(2)), "{key}");
        }
    }

    #[test]
    fn the_first_failing_key_in_key_order_decides() {
        let both =
            |first: Vec<u8>, second: Vec<u8>| with(&with(&entries(2), -1, first), -2, second);
        assert_eq!(
            decode(&both(bstr(&[1; 15]), uint(0))),
            Err(FormatError::Schema)
        );
        assert_eq!(
            decode(&both(bstr(&[0; 16]), bstr(b"1"))),
            Err(FormatError::ZeroValue)
        );
    }

    #[test]
    fn bytes_that_are_not_one_deterministic_map_are_refused() {
        assert_eq!(RootFields::decode(&uint(1)), Err(FormatError::Schema));
        assert_eq!(RootFields::decode(&[]), Err(FormatError::Truncated));
        let mut padded = map(&entries(2));
        padded.push(0);
        assert_eq!(RootFields::decode(&padded), Err(FormatError::TrailingBytes));
        // Keys out of order: -2 before -1.
        let swapped = [vec![0xa2, 0x21], uint(1), vec![0x20], uint(1)].concat();
        assert_eq!(RootFields::decode(&swapped), Err(FormatError::NonCanonical));
    }
}

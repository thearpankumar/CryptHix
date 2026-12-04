//! A pack record of the pack table (FS-58, `pack-record` of section 10.5).

use std::borrow::Cow;

use crypthix_crypto::hash::Hash32;
use crypthix_types::cbor::{Decoder, Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, PackId, ShardId};

use crate::blob::MetaKind;
use crate::pack::{MAX_SIZE_CLASS, MIN_SIZE_CLASS, PackKind};
use crate::table::blob_ref::read_epoch;
use crate::tree::TreeEntry;

/// Everything the pack table knows about one pack: its ID and insertion order, its size class,
/// the erasure parameters, the shards that hold it, the hash of the whole pack, and the pack key
/// wrapped under an epoch (section 9.7).
///
/// A reader keeps only the keys it knows: unknown non-critical keys are ignored and are not
/// written back, since FS-90 lets a writer drop them from tree nodes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PackRecord {
    /// The pack's random ID, unique in the pack table.
    pub pack_id: PackId,
    /// Insertion order, from 1; the table's sort key.
    pub pack_seq: u64,
    /// `log2` of the pack length, 18 to 24.
    pub size_class: u8,
    /// Data shards, 1 to 255.
    pub k: u8,
    /// Parity shards, 0 to 254, with `k + m <= 255`.
    pub m: u8,
    /// The shard IDs, in shard index order; `k + m` of them.
    pub shard_ids: Vec<ShardId>,
    /// `H(hash/pack, pack)`.
    pub pack_hash: Hash32,
    /// The epoch whose `K_pkwrap_e` wraps the pack key.
    pub wrap_epoch: Epoch,
    /// The 104-byte pack-key wrap (section 9.7).
    pub wrap: [u8; 104],
    /// Data or meta blobs.
    pub pack_kind: PackKind,
}

impl PackRecord {
    /// The bytes of the record as a writer writes it (deterministic CBOR, FS-08, without unknown
    /// keys): what the limit on a pack table's size counts (FS-87). Worked out from the widths
    /// ([`computed_len`](Self::computed_len)), not by writing the record, which took a microsecond
    /// for each record of a table that a reader scans; a test checks it against the bytes written.
    ///
    /// # Errors
    ///
    /// None today; the signature is that of the length of a written item.
    pub fn encoded_len(&self) -> Result<usize, FormatError> {
        Ok(self.computed_len())
    }

    /// The bytes of [`encoded`](Self::encoded), worked out from the widths of the numbers and the
    /// counts alone: the map head, the ten keys (one byte each) and the ten values.
    #[must_use]
    pub fn computed_len(&self) -> usize {
        // The bytes of a head and its argument: one byte up to 23, then one more for each width.
        const fn head(argument: u64) -> usize {
            match argument {
                0..=23 => 1,
                24..=255 => 2,
                256..=65_535 => 3,
                65_536..=4_294_967_295 => 5,
                _ => 9,
            }
        }
        // A byte string: its head and its bytes.
        const fn bytes(len: usize) -> usize {
            head(len as u64) + len
        }
        let ids = head(self.shard_ids.len() as u64) + self.shard_ids.len() * bytes(32);
        // The map head (ten entries), the ten keys of one byte each, and the values in key order.
        head(10)
            + 10
            + bytes(16)
            + head(self.pack_seq)
            + head(u64::from(self.size_class))
            + head(u64::from(self.k))
            + head(u64::from(self.m))
            + ids
            + bytes(32)
            + head(u64::from(self.wrap_epoch.get()))
            + bytes(self.wrap.len())
            + head(u64::from(self.pack_kind.code()))
    }

    /// The bytes of the record as a writer writes it, which equal for two records exactly when
    /// the records are equal.
    ///
    /// # Errors
    ///
    /// As [`write`](Self::write).
    pub fn encoded(&self) -> Result<Vec<u8>, FormatError> {
        let mut encoder = Encoder::new();
        self.write(&mut encoder)?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// Writes the map.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if it nests deeper than format 0 allows.
    pub fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        encoder.map(|map| {
            map.entry(-1, |e| {
                e.bytes(self.pack_id.as_bytes());
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.uint(self.pack_seq);
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.uint(u64::from(self.size_class));
                Ok(())
            })?;
            map.entry(-4, |e| {
                e.uint(u64::from(self.k));
                Ok(())
            })?;
            map.entry(-5, |e| {
                e.uint(u64::from(self.m));
                Ok(())
            })?;
            map.entry(-6, |e| {
                e.array(|e| {
                    for id in &self.shard_ids {
                        e.bytes(id.as_bytes());
                    }
                    Ok(())
                })
            })?;
            map.entry(-7, |e| {
                e.bytes(self.pack_hash.as_bytes());
                Ok(())
            })?;
            map.entry(-8, |e| {
                e.uint(u64::from(self.wrap_epoch.get()));
                Ok(())
            })?;
            map.entry(-9, |e| {
                e.bytes(&self.wrap);
                Ok(())
            })?;
            map.entry(-10, |e| {
                e.uint(u64::from(self.pack_kind.code()));
                Ok(())
            })
        })
    }

    /// Reads the map. The checks run in key order and the first failure is the error (FS-93).
    ///
    /// # Errors
    ///
    /// `Schema` for a missing key, a wrong type or size, or a value outside its range
    /// (`size_class` 18 to 24, `k` 1 to 255, `m` 0 to 254, `pack_kind` 1 or 2, epochs of 32
    /// bits); `ZeroValue` for an all-zero ID or hash, a `pack_seq` or epoch of 0 (FS-03,
    /// FS-04); `Layout` if `k + m` is over 255 or `shard_ids` does not hold `k + m` IDs,
    /// decided before any ID is read; `UnknownCritical` (FS-20).
    pub fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        let mut map = item.map()?;
        let pack_id = PackId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let pack_seq = map.required(-2)?.uint()?;
        if pack_seq == 0 {
            return Err(FormatError::ZeroValue);
        }
        let size_class = ranged(map.required(-3)?, MIN_SIZE_CLASS, MAX_SIZE_CLASS)?;
        let k = ranged(map.required(-4)?, 1, 255)?;
        let m = ranged(map.required(-5)?, 0, 254)?;
        let ids = map.required(-6)?.array()?;
        // `k + m` IDs, decided from the head of the array before one is read or stored.
        if u16::from(k) + u16::from(m) > 255 || ids.len() != usize::from(k) + usize::from(m) {
            return Err(FormatError::Layout);
        }
        let shard_ids = ids
            .map(|id| ShardId::try_from_bytes(id?.bytes_exact()?))
            .collect::<Result<Vec<ShardId>, FormatError>>()?;
        let pack_hash = Hash32::try_from_bytes(map.required(-7)?.bytes_exact()?)?;
        let wrap_epoch = read_epoch(map.required(-8)?)?;
        let wrap = map.required(-9)?.bytes_exact()?;
        let pack_kind = u8::try_from(map.required(-10)?.uint()?)
            .ok()
            .and_then(PackKind::from_code)
            .ok_or(FormatError::Schema)?;
        map.finish()?;
        Ok(Self {
            pack_id,
            pack_seq,
            size_class,
            k,
            m,
            shard_ids,
            pack_hash,
            wrap_epoch,
            wrap,
            pack_kind,
        })
    }

    /// The record in a document of its own.
    ///
    /// # Errors
    ///
    /// Any error of [`Document::parse`] or [`PackRecord::read`].
    pub fn decode(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::read(Document::parse(bytes, &Limits::FORMAT_0)?.root())
    }
}

impl TreeEntry for PackRecord {
    const KIND: MetaKind = MetaKind::PackTable;

    #[cfg(test)]
    fn alter_kept(entries: &mut [Self]) {
        crate::tree::fault::alter_kept(entries);
    }

    fn key(&self) -> Cow<'_, [u8]> {
        Cow::Owned(self.pack_seq.to_be_bytes().to_vec())
    }

    fn write(&self, encoder: &mut Encoder) -> Result<(), FormatError> {
        PackRecord::write(self, encoder)
    }

    fn read(item: Decoder<'_>) -> Result<Self, FormatError> {
        PackRecord::read(item)
    }
}

/// A `u8` in `low..=high`; anything else is `Schema`.
fn ranged(item: Decoder<'_>, low: u8, high: u8) -> Result<u8, FormatError> {
    u8::try_from(item.uint()?)
        .ok()
        .filter(|value| (low..=high).contains(value))
        .ok_or(FormatError::Schema)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::test_support::{
        array, bstr, map, record, record_entries, uint, with, without,
    };

    fn decode(entries: &[(i64, Vec<u8>)]) -> Result<PackRecord, FormatError> {
        PackRecord::decode(&map(entries))
    }

    fn ok(entries: &[(i64, Vec<u8>)]) -> bool {
        decode(entries).is_ok()
    }

    fn ids(n: usize) -> Vec<u8> {
        array(
            &(0..n)
                .map(|i| bstr(&[u8::try_from(i % 250).expect("small") + 1; 32]))
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn a_record_round_trips_and_the_key_is_the_sequence() {
        let original = record(7, 300);
        let mut encoder = Encoder::new();
        original.write(&mut encoder).expect("writes");
        let bytes = encoder.finish(&Limits::FORMAT_0).expect("one item");
        assert_eq!(PackRecord::decode(&bytes), Ok(original.clone()));
        assert_eq!(&*TreeEntry::key(&original), &[0, 0, 0, 0, 0, 0, 1, 44]);
        let parsed = decode(&record_entries()).expect("the sample entries are valid");
        assert_eq!((parsed.k, parsed.m, parsed.size_class), (1, 0, 18));
        assert_eq!(parsed.pack_kind, PackKind::Meta);
        assert_eq!(parsed.pack_seq, 1);
    }

    /// The weight of a record is the length of its bytes as written, for any number of shard
    /// IDs and any widths of its numbers, and the figures of the spec are right: 221 bytes with
    /// one shard ID in the widest widths and 8,860 for the widest record of 255 IDs, as FS-95 item 1 says.
    #[test]
    fn the_encoded_length_is_the_length_of_the_bytes_written() {
        let bytes = |record: &PackRecord| {
            let mut encoder = Encoder::new();
            record.write(&mut encoder).expect("writes");
            encoder.finish(&Limits::FORMAT_0).expect("one item").len()
        };
        let with_ids = |ids: usize, seq: u64, epoch_number: u32| PackRecord {
            k: u8::try_from(ids).expect("at most 255"),
            m: 0,
            shard_ids: (0..ids)
                .map(|i| {
                    crypthix_types::id::ShardId::try_from_bytes(
                        [u8::try_from(i % 250).expect("small") + 1; 32],
                    )
                    .expect("non-zero")
                })
                .collect(),
            pack_seq: seq,
            wrap_epoch: crypthix_types::id::Epoch::try_new(epoch_number).expect("non-zero"),
            ..record(7, 1)
        };
        for (ids, seq, epoch_number) in [
            (1, 1, 2),
            (1, 300, 2),
            (1, u64::MAX, u32::MAX),
            (2, 70_000, 9),
            (23, 1, 1),
            (24, 1, 1),
            (255, 1, 1),
            (255, u64::MAX, u32::MAX),
        ] {
            let record = with_ids(ids, seq, epoch_number);
            assert_eq!(
                record.encoded_len(),
                Ok(bytes(&record)),
                "{ids} IDs, sequence {seq}, epoch {epoch_number}"
            );
        }
        // 209 bytes with one shard ID and small numbers, 221 with the widest numbers; every
        // further ID takes 34 bytes, and from 24 IDs the array head takes one byte more, as `k`
        // and `m` do from 24 each.
        assert_eq!(with_ids(1, 1, 2).encoded_len(), Ok(209));
        assert_eq!(with_ids(1, u64::MAX, u32::MAX).encoded_len(), Ok(221));
        assert_eq!(with_ids(23, 1, 2).encoded_len(), Ok(209 + 22 * 34));
        assert_eq!(with_ids(24, 1, 2).encoded_len(), Ok(209 + 23 * 34 + 2));
        assert_eq!(
            with_ids(255, u64::MAX, u32::MAX).encoded_len(),
            Ok(221 + 254 * 34 + 2)
        );
        // The widest record of the format (FS-95 item 1): k and m both from 24 on.
        let widest = PackRecord {
            k: 128,
            m: 127,
            ..with_ids(255, u64::MAX, u32::MAX)
        };
        assert_eq!(widest.encoded_len(), Ok(8_860));
    }

    #[test]
    fn every_range_is_checked_at_its_edges() {
        let schema = Err(FormatError::Schema);
        let at = |key: i64, value: u64| decode(&with(&record_entries(), key, uint(value)));
        assert_eq!(at(-3, 17), schema);
        assert!(at(-3, 18).is_ok() && at(-3, 24).is_ok());
        assert_eq!(at(-3, 25), schema);
        assert_eq!(at(-4, 0), schema);
        assert_eq!(at(-4, 256), schema);
        assert_eq!(at(-5, 255), schema);
        assert_eq!(at(-10, 0), schema);
        assert_eq!(at(-10, 3), schema);
        assert_eq!(at(-2, 0), Err(FormatError::ZeroValue));
        assert!(at(-2, u64::MAX).is_ok());
        assert_eq!(at(-8, 0), Err(FormatError::ZeroValue));
        assert_eq!(at(-8, 1 << 32), schema);
        assert!(at(-8, u64::from(u32::MAX)).is_ok());
        assert_eq!(decode(&with(&record_entries(), -3, bstr(&[18]))), schema);
    }

    #[test]
    fn k_plus_m_and_the_shard_list_are_consistent() {
        let layout = Err(FormatError::Layout);
        let shape = |k: u64, m: u64, shards: usize| {
            let mut entries = with(&record_entries(), -4, uint(k));
            entries = with(&entries, -5, uint(m));
            decode(&with(&entries, -6, ids(shards)))
        };
        assert!(shape(1, 0, 1).is_ok());
        assert!(shape(2, 1, 3).is_ok());
        assert!(shape(255, 0, 255).is_ok());
        assert!(shape(1, 254, 255).is_ok());
        assert_eq!(shape(255, 1, 256), layout);
        assert_eq!(shape(2, 254, 256), layout);
        assert_eq!(shape(1, 0, 0), layout);
        assert_eq!(shape(1, 0, 2), layout);
        assert_eq!(shape(2, 1, 2), layout);
        // A list far over 255 is refused from its head, before any ID is read.
        assert_eq!(shape(1, 0, 1000), layout);
    }

    #[test]
    fn sizes_and_zero_values_are_checked() {
        let schema = Err(FormatError::Schema);
        let zero = Err(FormatError::ZeroValue);
        assert!(ok(&record_entries()));
        for key in [-1, -2, -3, -4, -5, -6, -7, -8, -9, -10] {
            assert_eq!(
                decode(&without(&record_entries(), key)),
                schema,
                "missing {key}"
            );
        }
        assert_eq!(decode(&with(&record_entries(), -1, bstr(&[7; 15]))), schema);
        assert_eq!(decode(&with(&record_entries(), -1, bstr(&[0; 16]))), zero);
        assert_eq!(decode(&with(&record_entries(), -7, bstr(&[0; 32]))), zero);
        assert_eq!(decode(&with(&record_entries(), -7, bstr(&[1; 31]))), schema);
        assert_eq!(
            decode(&with(&record_entries(), -6, array(&[bstr(&[0; 32])]))),
            zero
        );
        assert_eq!(
            decode(&with(&record_entries(), -6, array(&[bstr(&[1; 31])]))),
            schema
        );
        assert_eq!(decode(&with(&record_entries(), -6, bstr(&[1; 32]))), schema);
        assert_eq!(
            decode(&with(&record_entries(), -9, bstr(&[1; 103]))),
            schema
        );
        assert_eq!(
            decode(&with(&record_entries(), -9, bstr(&[1; 105]))),
            schema
        );
    }

    #[test]
    fn the_first_failing_key_decides() {
        let mut entries = with(&record_entries(), -3, uint(99));
        entries = with(&entries, -2, uint(0));
        assert_eq!(
            decode(&entries),
            Err(FormatError::ZeroValue),
            "-2 comes before -3"
        );
        entries = with(&entries, -2, uint(5));
        assert_eq!(decode(&entries), Err(FormatError::Schema));
    }

    #[test]
    fn unknown_keys_follow_fs_20() {
        assert_eq!(
            decode(&with(&record_entries(), -11, uint(1))),
            Err(FormatError::UnknownCritical)
        );
        assert!(ok(&with(&record_entries(), 1, uint(1))));
        assert!(ok(&with(&record_entries(), 4096, bstr(b"x"))));
        assert!(ok(&with(&record_entries(), 0x2a2a, uint(1))));
        // A dropped unknown key does not come back: the rewrite is the known fields only.
        let parsed = decode(&with(&record_entries(), 1, uint(1))).expect("valid");
        let mut encoder = Encoder::new();
        parsed.write(&mut encoder).expect("writes");
        assert_eq!(
            encoder.finish(&Limits::FORMAT_0),
            Ok(map(&record_entries()))
        );
    }

    /// The length that is worked out from the widths equals the length of the bytes written, for
    /// every width of every number the record holds and for the counts of shard IDs at the edges
    /// of the array head.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_computed_length_is_the_length_of_the_bytes_written_at_every_width() {
        let numbers: [u64; 11] = [
            0,
            1,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            u64::MAX,
        ];
        let ids = |count: usize| -> Vec<crypthix_types::id::ShardId> {
            (0..count)
                .map(|i| {
                    crypthix_types::id::ShardId::try_from_bytes(
                        [u8::try_from(i % 250).expect("small") + 1; 32],
                    )
                    .expect("non-zero")
                })
                .collect()
        };
        for seq in numbers {
            for count in [0, 1, 23, 24, 255, 256] {
                for small in [0_u8, 1, 23, 24, 255] {
                    let epoch = u32::try_from(seq.min(u64::from(u32::MAX)))
                        .expect("fits")
                        .max(1);
                    let record = PackRecord {
                        pack_seq: seq,
                        k: small,
                        m: small,
                        size_class: small,
                        shard_ids: ids(count),
                        wrap_epoch: crypthix_types::id::Epoch::try_new(epoch).expect("non-zero"),
                        ..record(3, 1)
                    };
                    assert_eq!(
                        record.computed_len(),
                        record.encoded().expect("encodes").len(),
                        "seq {seq}, {count} IDs, small {small}"
                    );
                }
            }
        }
    }
}

//! Reading one blob out of a pack, with every cross-check of FS-58.

use crypthix_types::format_error::FormatError;

use crate::error::ReadError;
use crate::pack::{LocKey, PackEntry, PackKeys, open_pack_header};
use crate::shard::{ShardExpect, open_shard};
use crate::table::{EpochKeyring, PackRecord, ShardSource};

/// Opens packs through their records: the pack key from the record's wrap, the shard against
/// its ID and the record, the pack against `pack_hash`, the header against the record, and the
/// blob's entry against the reference (FS-58, FS-62 to FS-64, T-47). A pack is fetched, hashed
/// and opened for every blob read, and nothing is kept: caching opened packs changes this API
/// and is part 7's work (the write and read path), where the cache has an owner and a size.
pub struct PackReader<'keys, S> {
    keys: &'keys EpochKeyring,
    shards: S,
}

impl<'keys, S: ShardSource> PackReader<'keys, S> {
    /// A reader that finds the pack keys' epochs in `keys` and the shards in `shards`.
    pub const fn new(keys: &'keys EpochKeyring, shards: S) -> Self {
        Self { keys, shards }
    }

    /// The sealed blob `loc_key` in the pack `record` names.
    ///
    /// `at` is the `(offset, length)` a located ref gives; it must equal the header's entry.
    ///
    /// # Errors
    ///
    /// - `MissingKey` if the record's wrap epoch is not held (nothing is fetched then).
    /// - `Decrypt` or `ZeroValue` if the pack-key wrap does not open for this pack and epoch.
    /// - [`ReadError::NotFound`] if the source has no such shard.
    /// - `ShardHash`, `Layout`, `NameMismatch`, `Truncated` and the errors of
    ///   [`open_shard`](crate::shard::open_shard) in its order; `Layout` also for a record with
    ///   erasure parameters other than k = 1 and m = 0 (Phase 4).
    /// - The errors of [`open_pack_header`](crate::pack::open_pack_header); `Binding` if the
    ///   header names another pack or kind than the record, if it has no entry for `loc_key`
    ///   or more than one, or if the entry is not at `at`.
    ///
    /// # Panics
    ///
    /// On Linux, in a child forked without `exec` after a key was made.
    pub fn blob(
        &self,
        record: &PackRecord,
        loc_key: &LocKey,
        at: Option<(u64, u64)>,
    ) -> Result<Vec<u8>, ReadError> {
        // Phase 1 reads k = 1 and m = 0 only: the one shard holds the pack (FS-61).
        let [shard_id] = record.shard_ids[..] else {
            return Err(FormatError::Layout.into());
        };
        if (record.k, record.m) != (1, 0) {
            return Err(FormatError::Layout.into());
        }
        // The key first: a pack nobody can open is not fetched.
        let epoch_keys = self.keys.get(record.wrap_epoch)?;
        let pack_key = epoch_keys.unwrap_pack_key(&record.pack_id, &record.wrap)?;
        let keys = PackKeys::derive(&pack_key, *epoch_keys.vault_id(), record.pack_id)?;
        let file = self.shards.shard(&shard_id)?;
        let expect = ShardExpect::new(
            shard_id,
            0,
            record.k,
            record.m,
            record.size_class,
            record.pack_hash,
        );
        let pack = open_shard(&keys, &expect, &file)?;
        let mut found: Option<PackEntry> = None;
        for entry in open_pack_header(&keys, record.pack_kind, &pack)? {
            // A key listed twice is ambiguous: neither entry is trusted.
            if entry.loc_key() == loc_key && found.replace(entry).is_some() {
                return Err(FormatError::Binding.into());
            }
        }
        let entry = found.ok_or(FormatError::Binding)?;
        if at.is_some_and(|at| at != (entry.offset(), entry.length())) {
            return Err(FormatError::Binding.into());
        }
        Ok(pack.blob(&entry)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::hash;
    use crypthix_crypto::key::KdfKey;
    use crypthix_crypto::label::HashLabel;
    use crypthix_types::cbor::{Encoder, Limits};

    use super::*;
    use crate::pack::test_support::seal_pack_header;
    use crate::pack::{BuiltPack, PackKind};
    use crate::shard::build_shard;
    use crate::table::epoch_keys_tests::vault;
    use crate::table::test_support::{PackFix, Shards, blob_id, make_pack, pack_id};
    use crate::tree::test_support::ring;

    fn meta_key(n: u8) -> LocKey {
        LocKey::meta(0x05, &blob_id(n)).expect("kind")
    }

    fn blobs() -> Vec<(LocKey, Vec<u8>)> {
        vec![
            (meta_key(1), vec![0xa1; 100]),
            (meta_key(2), vec![0xa2; 300]),
            (meta_key(3), vec![0xa3; 72]),
        ]
    }

    fn read(
        pack: &PackFix,
        record: &PackRecord,
        key: &LocKey,
        at: Option<(u64, u64)>,
    ) -> Result<Vec<u8>, ReadError> {
        let ring = ring();
        let shards = Shards::new(&[pack]);
        PackReader::new(&ring, shards.source()).blob(record, key, at)
    }

    const fn format(error: FormatError) -> Result<Vec<u8>, ReadError> {
        Err(ReadError::Format(error))
    }

    #[test]
    fn a_blob_is_read_by_its_location_key_and_checked_against_the_reference() {
        let pack = make_pack(3, 1, PackKind::Meta, &blobs());
        let key = |n| meta_key(n);
        assert_eq!(
            read(&pack, &pack.record, &key(2), None),
            Ok(vec![0xa2; 300])
        );
        assert_eq!(
            read(&pack, &pack.record, &key(3), Some((400, 72))),
            Ok(vec![0xa3; 72])
        );
        assert_eq!(
            read(&pack, &pack.record, &key(2), Some((100, 300))),
            Ok(vec![0xa2; 300])
        );
        for wrong in [(101, 300), (99, 300), (100, 299), (100, 301), (0, 0)] {
            assert_eq!(
                read(&pack, &pack.record, &key(2), Some(wrong)),
                format(FormatError::Binding),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn a_blob_the_header_does_not_list_is_binding() {
        let pack = make_pack(3, 1, PackKind::Meta, &blobs());
        assert_eq!(
            read(&pack, &pack.record, &meta_key(9), None),
            format(FormatError::Binding)
        );
        // The location tree names another pack: that pack's header has no such blob.
        let other = make_pack(4, 2, PackKind::Meta, &[(meta_key(7), vec![1; 100])]);
        assert_eq!(
            read(&other, &other.record, &meta_key(2), None),
            format(FormatError::Binding)
        );
        let twice = make_pack(
            5,
            3,
            PackKind::Meta,
            &[(meta_key(1), vec![1; 100]), (meta_key(1), vec![2; 100])],
        );
        assert_eq!(
            read(&twice, &twice.record, &meta_key(1), None),
            format(FormatError::Binding)
        );
    }

    #[test]
    fn a_header_of_another_pack_or_kind_is_binding() {
        // The record names pack 3, and a header sealed under pack 3's keys says pack 9, or says
        // it holds data blobs.
        let real = make_pack(3, 1, PackKind::Meta, &blobs());
        let pack_key = KdfKey::from_bytes([3; 32]).expect("non-zero");
        let keys = PackKeys::derive(&pack_key, vault(), pack_id(3)).expect("derives");
        let header_cbor = |id: [u8; 16], kind: u64| {
            let mut encoder = Encoder::new();
            encoder
                .map(|map| {
                    map.entry(-1, |e| {
                        e.bytes(&id);
                        Ok(())
                    })?;
                    map.entry(-2, |e| {
                        e.uint(kind);
                        Ok(())
                    })?;
                    map.entry(-3, |e| e.array(|_| Ok(())))
                })
                .expect("encodes");
            encoder.finish(&Limits::FORMAT_0).expect("one item")
        };
        for (id, kind, comment) in [([9u8; 16], 2, "pack"), ([3; 16], 1, "kind")] {
            let bytes = seal_pack_header(&keys, 2, 18, header_cbor(id, kind));
            let pack = BuiltPack::from_parts(bytes, 18, Vec::new());
            let shard = build_shard(&keys, &pack).expect("builds");
            let mut record = real.record.clone();
            record.shard_ids = vec![*shard.shard_id()];
            record.pack_hash = hash::hash(HashLabel::Pack, pack.bytes());
            let fake = PackFix {
                record: record.clone(),
                shard: shard.bytes().to_vec(),
            };
            assert_eq!(
                read(&fake, &record, &meta_key(1), None),
                format(FormatError::Binding),
                "{comment}"
            );
        }
    }

    #[test]
    fn the_record_is_checked_against_the_pack_in_fs_93_order() {
        let pack = make_pack(3, 1, PackKind::Meta, &blobs());
        let key = meta_key(1);
        let with = |change: &dyn Fn(&mut PackRecord)| {
            let mut record = pack.record.clone();
            change(&mut record);
            read(&pack, &record, &key, None)
        };
        assert_eq!(
            with(&|r| r.wrap[103] ^= 1),
            format(FormatError::Decrypt),
            "pack key wrap"
        );
        assert_eq!(
            with(&|r| r.pack_id = pack_id(4)),
            format(FormatError::Decrypt),
            "pack ID in the wrap AAD"
        );
        assert_eq!(
            with(&|r| r.wrap_epoch = crate::table::test_support::epoch(9)),
            format(FormatError::MissingKey)
        );
        assert_eq!(
            with(&|r| r.shard_ids =
                vec![crypthix_types::id::ShardId::try_from_bytes([8; 32]).expect("non-zero")]),
            Err(ReadError::NotFound)
        );
        assert_eq!(
            with(&|r| r.pack_hash = crate::table::test_support::hash(1)),
            format(FormatError::ShardHash)
        );
        assert_eq!(
            with(&|r| r.size_class = 19),
            format(FormatError::Layout),
            "class"
        );
        assert_eq!(
            with(&|r| r.pack_kind = PackKind::Data),
            format(FormatError::Decrypt),
            "kind is in the header AAD"
        );
        // Erasure coding is Phase 4.
        assert_eq!(
            with(&|r| {
                r.k = 2;
                r.m = 1;
            }),
            format(FormatError::Layout)
        );
        let mut damaged = pack.shard.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        let flipped = PackFix {
            record: pack.record.clone(),
            shard: damaged,
        };
        assert_eq!(
            read(&flipped, &flipped.record, &key, None),
            format(FormatError::ShardHash)
        );
    }

    #[test]
    fn an_unheld_epoch_is_refused_before_the_shard_is_fetched() {
        let pack = make_pack(3, 1, PackKind::Meta, &blobs());
        let ring = ring();
        let shards = Shards::new(&[&pack]);
        let mut record = pack.record.clone();
        record.wrap_epoch = crate::table::test_support::epoch(9);
        let result = PackReader::new(&ring, shards.source()).blob(&record, &meta_key(1), None);
        assert_eq!(result, format(FormatError::MissingKey));
        assert_eq!(shards.reads.get(), 0);
    }
}

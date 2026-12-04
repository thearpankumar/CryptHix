//! Reading one blob out of a pack, with every cross-check of FS-58.

use crypthix_crypto::key::KdfKey;
use crypthix_types::format_error::FormatError;

use crate::error::ReadError;
use crate::pack::{LocKey, PackEntry, PackKeys, VerifiedPack, open_pack_header};
use crate::shard::{ShardExpect, open_shard};
use crate::table::shard_source::ByRef;
use crate::table::{
    CachedPack, EpochKeyring, EpochKeys, PackCache, PackCacheKey, PackRecord, ShardSource,
};

/// Opens packs through their records: the pack key from the record's wrap, the shard against
/// its ID and the record, the pack against `pack_hash`, the header against the record, and the
/// blob's entry against the reference (FS-58, FS-62 to FS-64, T-47). Without a cache a pack is
/// fetched, hashed and opened for every blob read; with one ([`with_cache`](Self::with_cache))
/// a pack that passed every check is kept, within the cache's byte bound, and later reads of it
/// repeat only the pack-key unwrap, so a keyring that cannot open the pack gets nothing from the
/// cache.
pub struct PackReader<'keys, S> {
    keys: &'keys EpochKeyring,
    shards: S,
    cache: Option<&'keys PackCache>,
}

impl<'keys, S: ShardSource> PackReader<'keys, S> {
    /// A reader that finds the pack keys' epochs in `keys` and the shards in `shards`.
    pub const fn new(keys: &'keys EpochKeyring, shards: S) -> Self {
        Self {
            keys,
            shards,
            cache: None,
        }
    }

    /// A reader that keeps the packs it verified in `cache` and answers later reads of them
    /// from it. A cache is only ever offered by a caller that may be answered from one:
    /// the read-back of FS-88 never gets it.
    pub const fn with_cache(keys: &'keys EpochKeyring, shards: S, cache: &'keys PackCache) -> Self {
        Self {
            keys,
            shards,
            cache: Some(cache),
        }
    }

    /// A reader over the same keys, source and cache that borrows this one.
    pub(crate) fn by_ref(&self) -> PackReader<'keys, ByRef<'_>> {
        PackReader {
            keys: self.keys,
            shards: ByRef(&self.shards),
            cache: self.cache,
        }
    }

    /// The keyring this reader opens packs with.
    pub(crate) const fn keys(&self) -> &'keys EpochKeyring {
        self.keys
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
        self.fetch(record, loc_key, at, None)
    }

    /// Like [`blob`](Self::blob), for a blob whose sealed length the caller knows from a signed
    /// list: an entry of another length is `Binding` before any byte of it is copied.
    ///
    /// # Errors
    ///
    /// Those of [`blob`](Self::blob).
    pub fn blob_of_len(
        &self,
        record: &PackRecord,
        loc_key: &LocKey,
        len: u64,
    ) -> Result<Vec<u8>, ReadError> {
        self.fetch(record, loc_key, None, Some(len))
    }

    /// The checks of a read that need no byte of the pack: the record's shape, the pack-key
    /// wrap's epoch held and the wrap opening for this pack. A cache hit repeats them, so a
    /// keyring that cannot open the pack is answered as an uncached read would answer.
    ///
    /// # Errors
    ///
    /// `Layout`, `MissingKey`, `Decrypt` or `ZeroValue`, in the order a read finds them.
    pub fn check_openable(&self, record: &PackRecord) -> Result<(), ReadError> {
        self.pack_key(record).map(drop)
    }

    /// The record's shape, the epoch's keys and the unwrapped pack key, in the order of a read.
    fn pack_key(&self, record: &PackRecord) -> Result<(&'keys EpochKeys, KdfKey), ReadError> {
        // Phase 1 reads k = 1 and m = 0 only: the one shard holds the pack (FS-61).
        if record.shard_ids.len() != 1 || (record.k, record.m) != (1, 0) {
            return Err(FormatError::Layout.into());
        }
        // The key first: a pack nobody can open is not fetched.
        let epoch_keys = self.keys.get(record.wrap_epoch)?;
        let pack_key = epoch_keys.unwrap_pack_key(&record.pack_id, &record.wrap)?;
        Ok((epoch_keys, pack_key))
    }

    fn fetch(
        &self,
        record: &PackRecord,
        loc_key: &LocKey,
        at: Option<(u64, u64)>,
        len: Option<u64>,
    ) -> Result<Vec<u8>, ReadError> {
        let (epoch_keys, pack_key) = self.pack_key(record)?;
        let [shard_id] = record.shard_ids[..] else {
            return Err(FormatError::Layout.into());
        };
        let keys = PackKeys::derive(&pack_key, *epoch_keys.vault_id(), record.pack_id)?;
        let cache_key = PackCacheKey::new(epoch_keys.vault_id(), record);
        // The unwrap above ran for this keyring whatever the cache holds, so a pack kept under
        // one keyring is never handed to another.
        if let Some(hit) = self.cache.and_then(|cache| {
            cache.with(&cache_key, |kept| {
                let entry = pick(&kept.entries, loc_key, at, len)?;
                let pack = VerifiedPack::new(&kept.file[kept.pack_start..], kept.size_class);
                Ok(pack.blob(&entry)?.to_vec())
            })
        }) {
            return hit;
        }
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
        let entries: Vec<PackEntry> = open_pack_header(&keys, record.pack_kind, &pack)?.collect();
        let found = pick(&entries, loc_key, at, len).and_then(|entry| {
            pack.blob(&entry)
                .map(<[u8]>::to_vec)
                .map_err(ReadError::from)
        });
        // Every check of the pack passed, whether or not the blob asked for is in it.
        if let Some(cache) = self.cache {
            let size_class = pack.size_class();
            let pack_start = file.len() - pack.as_bytes().len();
            cache.insert(
                cache_key,
                CachedPack {
                    file,
                    pack_start,
                    size_class,
                    entries,
                },
            );
        }
        found
    }
}

/// The one entry for `loc_key`, which must be at `at` if that is given. A key listed twice is
/// ambiguous: neither entry is trusted.
fn pick(
    entries: &[PackEntry],
    loc_key: &LocKey,
    at: Option<(u64, u64)>,
    len: Option<u64>,
) -> Result<PackEntry, ReadError> {
    let mut found: Option<&PackEntry> = None;
    for entry in entries {
        if entry.loc_key() == loc_key && found.replace(entry).is_some() {
            return Err(FormatError::Binding.into());
        }
    }
    let entry = found.ok_or(FormatError::Binding)?;
    if at.is_some_and(|at| at != (entry.offset(), entry.length()))
        || len.is_some_and(|len| len != entry.length())
    {
        return Err(FormatError::Binding.into());
    }
    Ok(entry.clone())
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_signed_length_that_is_not_the_entry_is_binding_before_the_blob_is_copied() {
        // FS-67: the entry of key 2 is 300 bytes. Every other length, from the
        // uncached path and from a warm cache, is `Binding`; the right one reads.
        let pack = make_pack(3, 1, PackKind::Meta, &blobs());
        let ring = ring();
        let shards = Shards::new(&[&pack]);
        let cache = crate::table::PackCache::default();
        for reader in [
            PackReader::new(&ring, shards.source()),
            PackReader::with_cache(&ring, shards.source(), &cache),
            PackReader::with_cache(&ring, shards.source(), &cache),
        ] {
            for wrong in [0, 72, 299, 301, u64::MAX] {
                assert_eq!(
                    reader.blob_of_len(&pack.record, &meta_key(2), wrong),
                    format(FormatError::Binding),
                    "length {wrong}"
                );
            }
            assert_eq!(
                reader.blob_of_len(&pack.record, &meta_key(2), 300),
                Ok(vec![0xa2; 300])
            );
        }
    }

    mod cached {
        use super::*;
        use crate::table::test_support::{epoch, pack_id};

        fn setup() -> (PackFix, EpochKeyring) {
            (make_pack(3, 1, PackKind::Meta, &blobs()), ring())
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_verified_pack_is_fetched_and_hashed_once() {
            let (pack, ring) = setup();
            let shards = Shards::new(&[&pack]);
            let cache = PackCache::default();
            let reader = PackReader::with_cache(&ring, shards.source(), &cache);
            for n in [1, 2, 3, 2, 1] {
                let wanted = [
                    (1, vec![0xa1; 100]),
                    (2, vec![0xa2; 300]),
                    (3, vec![0xa3; 72]),
                ];
                assert_eq!(
                    reader.blob(&pack.record, &meta_key(n), None),
                    Ok(wanted[usize::from(n) - 1].1.clone())
                );
            }
            assert_eq!(shards.reads.get(), 1);
            assert_eq!((cache.stats().hits, cache.stats().misses), (4, 1));
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_reader_without_a_cache_fetches_every_time() {
            let (pack, ring) = setup();
            let shards = Shards::new(&[&pack]);
            let reader = PackReader::new(&ring, shards.source());
            for _ in 0..3 {
                reader
                    .blob(&pack.record, &meta_key(1), None)
                    .expect("reads");
            }
            assert_eq!(shards.reads.get(), 3);
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_warm_cache_is_not_answered_to_a_keyring_that_cannot_open_the_pack() {
            let (pack, ring) = setup();
            let shards = Shards::new(&[&pack]);
            let cache = PackCache::default();
            PackReader::with_cache(&ring, shards.source(), &cache)
                .blob(&pack.record, &meta_key(1), None)
                .expect("reads");
            // A keyring that holds epoch 2 under another KEK cannot unwrap the pack key.
            let mut other = EpochKeyring::new(crate::table::epoch_keys_tests::vault());
            other
                .insert(
                    crate::table::EpochKeys::derive(
                        &KdfKey::from_bytes([0x77; 32]).expect("non-zero"),
                        crate::table::epoch_keys_tests::vault(),
                        epoch(2),
                    )
                    .expect("derives"),
                )
                .expect("inserts");
            let result = PackReader::with_cache(&other, shards.source(), &cache).blob(
                &pack.record,
                &meta_key(1),
                None,
            );
            assert!(matches!(result, Err(ReadError::Format(_))), "{result:?}");
            let empty = EpochKeyring::new(crate::table::epoch_keys_tests::vault());
            assert_eq!(
                PackReader::with_cache(&empty, shards.source(), &cache).blob(
                    &pack.record,
                    &meta_key(1),
                    None
                ),
                format(FormatError::MissingKey)
            );
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_pack_that_failed_a_check_is_never_kept() {
            let (pack, ring) = setup();
            let mut broken = PackFix {
                record: pack.record.clone(),
                shard: pack.shard.clone(),
            };
            let last = broken.shard.len() - 1;
            broken.shard[last] ^= 1;
            let cache = PackCache::default();
            let shards = Shards::new(&[&broken]);
            let reader = PackReader::with_cache(&ring, shards.source(), &cache);
            assert_eq!(
                reader.blob(&pack.record, &meta_key(1), None),
                format(FormatError::ShardHash)
            );
            assert!(cache.is_empty());
            // A header that names the wrong blob is a check too: Binding, nothing kept.
            let good = Shards::new(&[&pack]);
            let reader = PackReader::with_cache(&ring, good.source(), &cache);
            assert_eq!(
                reader.blob(&pack.record, &meta_key(9), None),
                format(FormatError::Binding)
            );
            // The pack itself verified, so it is kept; a wrong entry is still Binding from it.
            assert_eq!(cache.len(), 1);
            assert_eq!(
                reader.blob(&pack.record, &meta_key(9), None),
                format(FormatError::Binding)
            );
            assert_eq!(
                reader.blob(&pack.record, &meta_key(2), Some((99, 300))),
                format(FormatError::Binding)
            );
            assert_eq!(good.reads.get(), 1);
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_changed_record_is_not_answered_from_a_pack_kept_for_another() {
            let (pack, ring) = setup();
            let shards = Shards::new(&[&pack]);
            let cache = PackCache::default();
            let reader = PackReader::with_cache(&ring, shards.source(), &cache);
            reader
                .blob(&pack.record, &meta_key(1), None)
                .expect("reads");
            let mut other = pack.record.clone();
            other.pack_hash = crate::table::test_support::hash(5);
            assert_eq!(
                reader.blob(&other, &meta_key(1), None),
                format(FormatError::ShardHash)
            );
            let mut moved = pack.record.clone();
            moved.pack_id = pack_id(4);
            assert!(reader.blob(&moved, &meta_key(1), None).is_err());
            assert_eq!(cache.len(), 1);
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_pack_over_the_bound_is_read_and_not_kept() {
            let (pack, ring) = setup();
            let shards = Shards::new(&[&pack]);
            let cache = PackCache::new(1000);
            let reader = PackReader::with_cache(&ring, shards.source(), &cache);
            for _ in 0..2 {
                assert_eq!(
                    reader.blob(&pack.record, &meta_key(3), None),
                    Ok(vec![0xa3; 72])
                );
            }
            assert!(cache.is_empty());
            assert_eq!(shards.reads.get(), 2);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

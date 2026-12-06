//! The manifest body (FS-65 to FS-68).

use std::fmt;

use crypthix_crypto::hash::Hash32;
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, DeviceId, ObjectId, VaultId};

use crate::blob::ObjectClass;
use crate::manifest::fs_attrs::FsAttrs;
use crate::manifest::merkle::{ChunkLeaf, merkle_root};

/// A body that passed the CBOR and schema rules, with the count and root it declares.
pub(crate) struct ParsedManifest {
    pub(crate) manifest: Manifest,
    pub(crate) chunk_count: u64,
    pub(crate) merkle_root: Hash32,
}

/// One chunk of a version: `[blob_id, ct_len, plain_len, ct_hash]`. The four fields are the
/// chunk-ref of FS-65 and change only with a new struct version, so it is built with a struct
/// literal.
///
/// Its `Debug` shows only the lengths: a keyed blob ID is a MAC of the chunk's content (FS-55),
/// so it is kept out of logs and test output, as [`ChunkEntry`](crate::blob::ChunkEntry) does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ManifestChunk {
    /// The chunk's blob ID.
    pub blob_id: BlobId,
    /// Length of the sealed blob.
    pub ct_len: u64,
    /// Chunk length before compression and padding.
    pub plain_len: u64,
    /// `H(hash/blob, sealed blob)`.
    pub ct_hash: Hash32,
}

/// The signed fields of a manifest (FS-65 table). `chunk_count` and `merkle_root` follow from
/// `chunks` when it is written and are checked against it when it is read. The reserved key
/// `merge_parents` is not a field yet, and a format 0 reader drops it; a new
/// field comes with a new struct version, so a struct literal builds a manifest.
///
/// Its `Debug` leaves out the chunks' blob IDs and `plaintext_mac`, which are MACs of file
/// content.
#[derive(Clone, PartialEq, Eq)]
pub struct Manifest {
    /// The vault.
    pub vault_id: VaultId,
    /// The object.
    pub object_id: ObjectId,
    /// From 1, plus 1 per version.
    pub object_version: u64,
    /// `blob_hash` of the previous version's manifest; `None` only at version 1.
    pub prev_manifest_hash: Option<Hash32>,
    /// Ordinary or secret.
    pub class: ObjectClass,
    /// The DEK the chunks are sealed under.
    pub dek_id: DekId,
    /// Length of the whole plaintext.
    pub plaintext_len: u64,
    /// `MAC(K_ptmac, whole plaintext)` (M-45).
    pub plaintext_mac: Hash32,
    /// The chunks, in order.
    pub chunks: Vec<ManifestChunk>,
    /// The device that wrote it; the envelope's signer.
    pub author_device_id: DeviceId,
    /// Unix seconds.
    pub created_at: u64,
    /// Mode and modification time (`fs_attrs`, key 1), written by the mount; `None` for a file
    /// the command line stored.
    pub fs_attrs: Option<FsAttrs>,
}

impl fmt::Debug for ManifestChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestChunk")
            .field("ct_len", &self.ct_len)
            .field("plain_len", &self.plain_len)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("vault_id", &self.vault_id)
            .field("object_id", &self.object_id)
            .field("object_version", &self.object_version)
            .field("class", &self.class)
            .field("dek_id", &self.dek_id)
            .field("plaintext_len", &self.plaintext_len)
            .field("chunks", &self.chunks.len())
            .field("author_device_id", &self.author_device_id)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl Manifest {
    /// The deterministic CBOR of the body, with `chunk_count` and `merkle_root` from `chunks`.
    ///
    /// A writer refuses what [`decode`](Self::decode) would: the body is checked as a reader
    /// checks it, before any bytes are made.
    ///
    /// # Errors
    ///
    /// - [`FormatError::ZeroValue`] for `object_version` 0 (FS-04), [`FormatError::Schema`] for
    ///   more chunks than `u32::MAX`.
    /// - [`FormatError::Rollback`] unless `prev_manifest_hash` is null exactly at version 1.
    /// - [`FormatError::Limit`] if a chunk length does not fit the tree's `u32`, or the body
    ///   breaks the CBOR limits.
    /// - [`FormatError::ChunkList`] if `plaintext_len` is not the sum of the chunks'
    ///   `plain_len`.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let count = self.chunks.len() as u64;
        if self.object_version == 0 {
            return Err(FormatError::ZeroValue);
        }
        if count > u64::from(u32::MAX) {
            return Err(FormatError::Schema);
        }
        self.check_chain_fields()?;
        let leaves = self.leaves()?;
        self.check_counts(count)?;
        self.encode_with(count, &merkle_root(&leaves))
    }

    /// Reads a body. The checks run in this order and the first failure is the error
    /// (FS-93): the CBOR (FS-08 to FS-11) and the schema; the version and chain fields
    /// (`Rollback`, FS-68); `chunk_count` and the lengths (`ChunkList`, FS-67); then the Merkle
    /// root (`Merkle`, FS-66). The envelope, AAD and index checks of FS-65 belong to
    /// [`open_manifest`](crate::manifest::open_manifest).
    ///
    /// # Errors
    ///
    /// The [`FormatError`] of the first failing check above; `Limit` for a chunk length over
    /// `u32::MAX`, which the tree cannot commit to.
    pub fn decode(body: &[u8]) -> Result<Self, FormatError> {
        let parsed = Self::parse(body)?;
        parsed
            .manifest
            .verify_lists(parsed.chunk_count, &parsed.merkle_root)?;
        Ok(parsed.manifest)
    }

    /// The CBOR and schema of a body, before the checks of FS-66 to FS-68.
    ///
    /// # Errors
    ///
    /// The [`FormatError`] of the CBOR rules or the schema; `ZeroValue` for version 0 (FS-04) and
    /// `Schema` for a count over `u32::MAX`.
    pub(crate) fn parse(body: &[u8]) -> Result<ParsedManifest, FormatError> {
        let document = Document::parse(body, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        // Key 1 sorts before every negative key (FS-09).
        let fs_attrs = map.optional(1)?.map(FsAttrs::read).transpose()?;
        let vault_id = VaultId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let object_id = ObjectId::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
        let object_version = map.required(-3)?.uint()?;
        let prev = map.required(-4)?;
        let prev_manifest_hash = match prev.nullable() {
            Some(hash) => Some(Hash32::try_from_bytes(hash.bytes_exact()?)?),
            None => None,
        };
        let class = ObjectClass::from_code(map.required(-5)?.uint()?)?;
        let dek_id = DekId::try_from_bytes(map.required(-6)?.bytes_exact()?)?;
        let plaintext_len = map.required(-7)?.uint()?;
        let plaintext_mac = Hash32::try_from_bytes(map.required(-8)?.bytes_exact()?)?;
        let mut chunks = Vec::new();
        for item in map.required(-9)?.array()? {
            let mut fields = item?.array()?;
            let (Some(blob_id), Some(ct_len), Some(plain_len), Some(ct_hash), None) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                return Err(FormatError::Schema);
            };
            chunks.push(ManifestChunk {
                blob_id: BlobId::try_from_bytes(blob_id?.bytes_exact()?)?,
                ct_len: ct_len?.uint()?,
                plain_len: plain_len?.uint()?,
                ct_hash: Hash32::try_from_bytes(ct_hash?.bytes_exact()?)?,
            });
        }
        let chunk_count = map.required(-10)?.uint()?;
        let declared_root = Hash32::try_from_bytes(map.required(-11)?.bytes_exact()?)?;
        let author_device_id = DeviceId::try_from_bytes(map.required(-12)?.bytes_exact()?)?;
        let created_at = map.required(-13)?.uint()?;
        // Optional key 4096 (`merge_parents`) is not read in Phase 1; an unknown negative key is
        // `UnknownCritical`.
        map.finish()?;

        // FS-04: a counter of 0 is `ZeroValue`; a count that does not fit 32 bits is `Schema`.
        if object_version == 0 {
            return Err(FormatError::ZeroValue);
        }
        if chunk_count > u64::from(u32::MAX) {
            return Err(FormatError::Schema);
        }
        Ok(ParsedManifest {
            manifest: Self {
                vault_id,
                object_id,
                object_version,
                prev_manifest_hash,
                class,
                dek_id,
                plaintext_len,
                plaintext_mac,
                chunks,
                author_device_id,
                created_at,
                fs_attrs,
            },
            chunk_count,
            merkle_root: declared_root,
        })
    }

    /// FS-68 within one manifest (the chain's first link and the rest), FS-67 and FS-66.
    ///
    /// # Errors
    ///
    /// `Rollback`, `ChunkList` or `Merkle`, in that order; `Limit` for a chunk length over
    /// `u32::MAX`.
    pub(crate) fn verify_lists(
        &self,
        chunk_count: u64,
        declared_root: &Hash32,
    ) -> Result<(), FormatError> {
        self.check_chain_fields()?;
        let leaves = self.leaves()?;
        self.check_counts(chunk_count)?;
        if merkle_root(&leaves) != *declared_root {
            return Err(FormatError::Merkle);
        }
        Ok(())
    }

    /// FS-68: the previous version's hash is null exactly at version 1 (`Rollback`).
    fn check_chain_fields(&self) -> Result<(), FormatError> {
        if self.prev_manifest_hash.is_some() == (self.object_version > 1) {
            Ok(())
        } else {
            Err(FormatError::Rollback)
        }
    }

    /// FS-67: `chunk_count` entries, and `plain_len` summing to `plaintext_len` (`ChunkList`).
    fn check_counts(&self, chunk_count: u64) -> Result<(), FormatError> {
        let sum = self
            .chunks
            .iter()
            .try_fold(0u64, |sum, chunk| sum.checked_add(chunk.plain_len));
        if self.chunks.len() as u64 == chunk_count && sum == Some(self.plaintext_len) {
            Ok(())
        } else {
            Err(FormatError::ChunkList)
        }
    }

    /// The tree's leaves, one per chunk.
    fn leaves(&self) -> Result<Vec<ChunkLeaf>, FormatError> {
        self.chunks
            .iter()
            .map(|chunk| {
                Ok(ChunkLeaf {
                    blob_id: chunk.blob_id,
                    ct_hash: chunk.ct_hash,
                    plain_len: u32::try_from(chunk.plain_len).map_err(|_| FormatError::Limit)?,
                })
            })
            .collect()
    }

    /// Like [`encode`](Self::encode), with the given count and root in place of the true ones,
    /// to make bodies that break FS-66 and FS-67.
    pub(crate) fn encode_with(
        &self,
        chunk_count: u64,
        merkle_root: &Hash32,
    ) -> Result<Vec<u8>, FormatError> {
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            if let Some(attrs) = &self.fs_attrs {
                map.entry(1, |e| attrs.write(e))?;
            }
            map.entry(-1, |e| {
                e.bytes(self.vault_id.as_bytes());
                Ok(())
            })?;
            map.entry(-2, |e| {
                e.bytes(self.object_id.as_bytes());
                Ok(())
            })?;
            map.entry(-3, |e| {
                e.uint(self.object_version);
                Ok(())
            })?;
            map.entry(-4, |e| {
                match &self.prev_manifest_hash {
                    Some(hash) => e.bytes(hash.as_bytes()),
                    None => e.null(),
                }
                Ok(())
            })?;
            map.entry(-5, |e| {
                e.uint(self.class.code());
                Ok(())
            })?;
            map.entry(-6, |e| {
                e.bytes(self.dek_id.as_bytes());
                Ok(())
            })?;
            map.entry(-7, |e| {
                e.uint(self.plaintext_len);
                Ok(())
            })?;
            map.entry(-8, |e| {
                e.bytes(self.plaintext_mac.as_bytes());
                Ok(())
            })?;
            map.entry(-9, |e| {
                e.array(|e| {
                    for chunk in &self.chunks {
                        e.array(|e| {
                            e.bytes(chunk.blob_id.as_bytes());
                            e.uint(chunk.ct_len);
                            e.uint(chunk.plain_len);
                            e.bytes(chunk.ct_hash.as_bytes());
                            Ok(())
                        })?;
                    }
                    Ok(())
                })
            })?;
            map.entry(-10, |e| {
                e.uint(chunk_count);
                Ok(())
            })?;
            map.entry(-11, |e| {
                e.bytes(merkle_root.as_bytes());
                Ok(())
            })?;
            map.entry(-12, |e| {
                e.bytes(self.author_device_id.as_bytes());
                Ok(())
            })?;
            map.entry(-13, |e| {
                e.uint(self.created_at);
                Ok(())
            })
        })?;
        encoder.finish(&Limits::FORMAT_0)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::manifest::merkle::{leaf_hash, node_hash, root_from};

    fn id<const N: usize>(n: u8) -> [u8; N] {
        [n; N]
    }

    fn chunk(n: u8) -> ManifestChunk {
        ManifestChunk {
            blob_id: BlobId::try_from_bytes(id(n)).expect("non-zero"),
            ct_len: 1000 + u64::from(n),
            plain_len: 500 + u64::from(n),
            ct_hash: Hash32::try_from_bytes(id(n + 50)).expect("non-zero"),
        }
    }

    pub(crate) fn manifest(chunks: u8) -> Manifest {
        let chunks: Vec<ManifestChunk> = (1..=chunks).map(chunk).collect();
        Manifest {
            vault_id: VaultId::try_from_bytes(id(1)).expect("non-zero"),
            object_id: ObjectId::try_from_bytes(id(2)).expect("non-zero"),
            object_version: 1,
            prev_manifest_hash: None,
            class: ObjectClass::Ordinary,
            dek_id: DekId::try_from_bytes(id(3)).expect("non-zero"),
            plaintext_len: chunks.iter().map(|c| c.plain_len).sum(),
            plaintext_mac: Hash32::try_from_bytes(id(4)).expect("non-zero"),
            chunks,
            author_device_id: DeviceId::try_from_bytes(id(5)).expect("non-zero"),
            created_at: 1_700_000_000,
            fs_attrs: None,
        }
    }

    /// The tree's leaves, with a length the leaf cannot hold cut to `u32::MAX`.
    fn leaves_of(manifest: &Manifest) -> Vec<ChunkLeaf> {
        manifest
            .chunks
            .iter()
            .map(|c| ChunkLeaf {
                blob_id: c.blob_id,
                ct_hash: c.ct_hash,
                plain_len: u32::try_from(c.plain_len).unwrap_or(u32::MAX),
            })
            .collect()
    }

    fn root_of(manifest: &Manifest) -> Hash32 {
        merkle_root(&leaves_of(manifest))
    }

    /// The body of `manifest` with the true count and root, whatever rule it breaks: what a
    /// writer that checked nothing would write.
    pub(crate) fn broken(manifest: &Manifest) -> Vec<u8> {
        manifest
            .encode_with(manifest.chunks.len() as u64, &root_of(manifest))
            .expect("encodes")
    }

    fn attrs(mode: u16, mtime_ns: u64) -> FsAttrs {
        FsAttrs::new(mode, mtime_ns).expect("valid")
    }

    #[test]
    fn fs_attrs_round_trip_and_key_one_is_the_first_key_on_the_wire() {
        use crypthix_types::cbor::{Document, Limits};
        let mut with = manifest(2);
        with.fs_attrs = Some(attrs(0o640, 1_700_000_000_123_456_789));
        let body = with.encode().expect("encodes");
        assert_eq!(Manifest::decode(&body).expect("decodes"), with);
        let document = Document::parse(&body, &Limits::FORMAT_0).expect("canonical");
        let keys: Vec<i32> = document
            .root()
            .map()
            .expect("map")
            .iter()
            .map(|(k, _)| k)
            .collect();
        assert!(keys.contains(&1), "{keys:?}");
        // Deterministic CBOR sorts a map by the bytes of its encoded keys (FS-09), and a small
        // positive key (0x01) sorts before every negative one (0x20 and up): on the wire key 1
        // is the first key, straight after the map head. The iterator above gives another order,
        // so the bytes are what this checks.
        assert_eq!(
            usize::from(body[0]),
            0xa0 + keys.len(),
            "a one-byte map head"
        );
        assert_eq!(body[1], 0x01, "key 1 first: {:02x?}", &body[..8]);
        // No attributes: no key 1.
        let plain = manifest(2).encode().expect("encodes");
        let document = Document::parse(&plain, &Limits::FORMAT_0).expect("canonical");
        assert!(
            !document
                .root()
                .map()
                .expect("map")
                .iter()
                .any(|(k, _)| k == 1)
        );
    }

    #[test]
    fn fs_attrs_bytes_are_the_two_keys_of_the_table() {
        // { -1: mode, -2: mtime_ns } with the shortest encodings, in this order.
        let mut with = manifest(1);
        with.fs_attrs = Some(attrs(0o755, 5));
        let body = with.encode().expect("encodes");
        let want: &[u8] = &[0x01, 0xa2, 0x20, 0x19, 0x01, 0xed, 0x21, 0x05];
        assert!(body.windows(want.len()).any(|w| w == want), "{body:02x?}");
    }

    #[test]
    fn fs_attrs_mode_limit() {
        assert!(FsAttrs::new(0o7777, 0).is_ok());
        assert_eq!(FsAttrs::new(0o10000, 0), Err(FormatError::Schema));
    }

    #[test]
    fn fs_attrs_nested_map_rules() {
        use crypthix_types::cbor::{Document, Limits};
        // A reader checks the nested map the way every map is checked.
        let decode_with = |inner: &dyn Fn(&mut Encoder) -> Result<(), FormatError>| {
            let mut e = Encoder::new();
            e.map(|map| map.entry(1, |e| inner(e))).expect("encodes");
            let bytes = e.finish(&Limits::FORMAT_0).expect("encodes");
            FsAttrs::read(
                Document::parse(&bytes, &Limits::FORMAT_0)
                    .expect("doc")
                    .root()
                    .map()
                    .expect("map")
                    .required(1)
                    .expect("k"),
            )
        };
        let ok = decode_with(&|e| {
            e.map(|m| {
                m.entry(-1, |e| {
                    e.uint(0o600);
                    Ok(())
                })?;
                m.entry(-2, |e| {
                    e.uint(1);
                    Ok(())
                })
            })
        });
        assert_eq!(ok, Ok(attrs(0o600, 1)));
        let high = decode_with(&|e| {
            e.map(|m| {
                m.entry(-1, |e| {
                    e.uint(0o10000);
                    Ok(())
                })?;
                m.entry(-2, |e| {
                    e.uint(1);
                    Ok(())
                })
            })
        });
        assert_eq!(high, Err(FormatError::Schema));
        let missing = decode_with(&|e| {
            e.map(|m| {
                m.entry(-1, |e| {
                    e.uint(0o600);
                    Ok(())
                })
            })
        });
        assert_eq!(missing, Err(FormatError::Schema));
        let critical = decode_with(&|e| {
            e.map(|m| {
                m.entry(-1, |e| {
                    e.uint(0o600);
                    Ok(())
                })?;
                m.entry(-2, |e| {
                    e.uint(1);
                    Ok(())
                })?;
                m.entry(-3, |e| {
                    e.uint(1);
                    Ok(())
                })
            })
        });
        assert_eq!(critical, Err(FormatError::UnknownCritical));
        let optional = decode_with(&|e| {
            e.map(|m| {
                m.entry(7, |e| {
                    e.uint(1);
                    Ok(())
                })?;
                m.entry(-1, |e| {
                    e.uint(0o600);
                    Ok(())
                })?;
                m.entry(-2, |e| {
                    e.uint(1);
                    Ok(())
                })
            })
        });
        assert_eq!(optional, Ok(attrs(0o600, 1)));
        let wrong_type = decode_with(&|e| {
            e.map(|m| {
                m.entry(-1, |e| {
                    e.bytes(b"x");
                    Ok(())
                })?;
                m.entry(-2, |e| {
                    e.uint(1);
                    Ok(())
                })
            })
        });
        assert_eq!(wrong_type, Err(FormatError::Schema));
    }

    #[test]
    fn debug_keeps_content_macs_out() {
        let manifest = manifest(2);
        let shown = format!("{manifest:?} {:?}", manifest.chunks[0]);
        let blob_hex = "01".repeat(32);
        let mac_hex = "04".repeat(32);
        assert!(
            !shown.contains(&blob_hex) && !shown.contains(&mac_hex),
            "{shown}"
        );
        assert!(shown.contains("plain_len"));
    }

    #[test]
    fn round_trips_with_and_without_chunks() {
        for n in [0u8, 1, 2, 7] {
            let manifest = manifest(n);
            let body = manifest.encode().expect("encodes");
            assert_eq!(Manifest::decode(&body).expect("decodes"), manifest, "{n}");
        }
        let mut second = manifest(3);
        second.object_version = 2;
        second.prev_manifest_hash = Some(Hash32::try_from_bytes(id(9)).expect("non-zero"));
        second.class = ObjectClass::Secret;
        let body = second.encode().expect("encodes");
        assert_eq!(Manifest::decode(&body).expect("decodes"), second);
    }

    #[test]
    fn the_body_has_the_fields_of_the_table() {
        use crypthix_types::cbor::{Document, Limits};
        let manifest = manifest(2);
        let body = manifest.encode().expect("encodes");
        let document = Document::parse(&body, &Limits::FORMAT_0).expect("canonical");
        let map = document.root().map().expect("map");
        let keys: Vec<i32> = map.iter().map(|(key, _)| key).collect();
        assert_eq!(keys, (-13..=-1).collect::<Vec<i32>>());
    }

    #[test]
    fn chunk_list_rules_are_chunk_list_errors() {
        let base = manifest(4);
        let root = root_of(&base);
        // Count off by one, in both directions.
        for count in [3u64, 5] {
            let body = base.encode_with(count, &root).expect("encodes");
            assert_eq!(
                Manifest::decode(&body),
                Err(FormatError::ChunkList),
                "{count}"
            );
        }
        // Plaintext length is not the sum.
        let mut wrong = base.clone();
        wrong.plaintext_len += 1;
        let body = wrong.encode_with(4, &root).expect("encodes");
        assert_eq!(Manifest::decode(&body), Err(FormatError::ChunkList));
        // A dropped chunk with the old count.
        let mut dropped = base.clone();
        dropped.chunks.remove(1);
        dropped.plaintext_len = dropped.chunks.iter().map(|c| c.plain_len).sum();
        let body = dropped.encode_with(4, &root).expect("encodes");
        assert_eq!(Manifest::decode(&body), Err(FormatError::ChunkList));
        // Two chunks of the largest committable length sum in u64 without wrapping.
        let mut wrap = manifest(2);
        wrap.chunks[0].plain_len = u64::from(u32::MAX);
        wrap.chunks[1].plain_len = u64::from(u32::MAX);
        wrap.plaintext_len = 2 * u64::from(u32::MAX);
        let body = wrap.encode().expect("encodes");
        assert!(Manifest::decode(&body).is_ok());
    }

    #[test]
    fn the_merkle_root_must_match_the_list() {
        let base = manifest(4);
        let other = Hash32::try_from_bytes(id(77)).expect("non-zero");
        let body = base.encode_with(4, &other).expect("encodes");
        assert_eq!(Manifest::decode(&body), Err(FormatError::Merkle));
        // Reordered chunks with the old root.
        let mut reordered = base.clone();
        reordered.chunks.swap(0, 1);
        let body = reordered.encode_with(4, &root_of(&base)).expect("encodes");
        assert_eq!(Manifest::decode(&body), Err(FormatError::Merkle));
        // Extra duplicated chunk with count and sum updated but the old root.
        let mut longer = base.clone();
        longer.chunks.push(base.chunks[3]);
        longer.plaintext_len += base.chunks[3].plain_len;
        let body = longer.encode_with(5, &root_of(&base)).expect("encodes");
        assert_eq!(Manifest::decode(&body), Err(FormatError::Merkle));
    }

    #[test]
    fn a_chunk_length_the_tree_cannot_commit_is_a_limit_error() {
        let mut big = manifest(1);
        big.chunks[0].plain_len = u64::from(u32::MAX) + 1;
        big.plaintext_len = big.chunks[0].plain_len;
        let body = big
            .encode_with(1, &Hash32::try_from_bytes(id(1)).expect("non-zero"))
            .expect("encodes");
        assert_eq!(Manifest::decode(&body), Err(FormatError::Limit));
    }

    #[test]
    fn version_and_chain_fields_must_agree() {
        let mut zero = manifest(1);
        zero.object_version = 0;
        assert_eq!(
            Manifest::decode(&broken(&zero)),
            Err(FormatError::ZeroValue)
        );
        assert_eq!(zero.encode(), Err(FormatError::ZeroValue));
        let mut first_with_prev = manifest(1);
        first_with_prev.prev_manifest_hash = Some(Hash32::try_from_bytes(id(9)).expect("non-zero"));
        assert_eq!(
            Manifest::decode(&broken(&first_with_prev)),
            Err(FormatError::Rollback)
        );
        assert_eq!(first_with_prev.encode(), Err(FormatError::Rollback));
        let mut later_without = manifest(1);
        later_without.object_version = 2;
        assert_eq!(
            Manifest::decode(&broken(&later_without)),
            Err(FormatError::Rollback)
        );
        assert_eq!(later_without.encode(), Err(FormatError::Rollback));
    }

    #[test]
    fn a_writer_refuses_the_lists_a_reader_rejects() {
        let mut off_by_one = manifest(3);
        off_by_one.plaintext_len += 1;
        assert_eq!(off_by_one.encode(), Err(FormatError::ChunkList));
        let mut too_long = manifest(1);
        too_long.chunks[0].plain_len = u64::from(u32::MAX) + 1;
        too_long.plaintext_len = too_long.chunks[0].plain_len;
        assert_eq!(too_long.encode(), Err(FormatError::Limit));
        // The sum of two lengths that wraps u64 is not the stated length.
        let mut wrap = manifest(2);
        wrap.chunks[0].plain_len = u64::from(u32::MAX);
        wrap.chunks[1].plain_len = u64::from(u32::MAX);
        wrap.plaintext_len = 0;
        assert_eq!(wrap.encode(), Err(FormatError::ChunkList));
    }

    /// The root wrapper over a tree root the attacker picked, for a body that lists `base`.
    fn body_with_tree(base: &Manifest, count: u64, tree_root: &Hash32) -> Vec<u8> {
        base.encode_with(base.chunks.len() as u64, &root_from(count, tree_root))
            .expect("encodes")
    }

    #[test]
    fn a_leaf_or_a_part_of_the_tree_presented_as_the_tree_is_a_merkle_error() {
        let base = manifest(4);
        let leaves = leaves_of(&base);
        let leaf = |i: usize| leaf_hash(i as u64, &leaves[i]);
        let count = base.chunks.len() as u64;
        // A leaf hash, and an inner node of the left or right half, as the whole tree.
        let planted = [
            leaf(0),
            leaf(3),
            node_hash(&leaf(0), &leaf(1)),
            node_hash(&leaf(2), &leaf(3)),
            node_hash(&leaf(1), &leaf(0)),
        ];
        for tree in planted {
            let body = body_with_tree(&base, count, &tree);
            assert_eq!(Manifest::decode(&body), Err(FormatError::Merkle));
        }
        // The true tree under the wrong count (a leaf count the list does not have).
        let true_tree = node_hash(
            &node_hash(&leaf(0), &leaf(1)),
            &node_hash(&leaf(2), &leaf(3)),
        );
        assert!(Manifest::decode(&body_with_tree(&base, count, &true_tree)).is_ok());
        for wrong in [0u64, 3, 5, u64::MAX] {
            let body = body_with_tree(&base, wrong, &true_tree);
            assert_eq!(Manifest::decode(&body), Err(FormatError::Merkle), "{wrong}");
        }
        // A tree whose last leaf is repeated to fill an odd level (CVE-2012-2459).
        let three = manifest(3);
        let l = leaves_of(&three);
        let dup = node_hash(
            &node_hash(&leaf_hash(0, &l[0]), &leaf_hash(1, &l[1])),
            &node_hash(&leaf_hash(2, &l[2]), &leaf_hash(2, &l[2])),
        );
        assert_eq!(
            Manifest::decode(&body_with_tree(&three, 3, &dup)),
            Err(FormatError::Merkle)
        );
    }

    #[test]
    fn a_dropped_duplicated_or_reordered_last_chunk_with_count_and_sum_fixed_is_a_merkle_error() {
        for n in [2u8, 3, 4, 5, 8] {
            let base = manifest(n);
            let old_root = root_of(&base);
            let fixed = |chunks: Vec<ManifestChunk>| {
                let mut changed = base.clone();
                changed.plaintext_len = chunks.iter().map(|c| c.plain_len).sum();
                changed.chunks = chunks;
                // The count follows the list and so does the sum; only the root is the old one.
                let count = changed.chunks.len() as u64;
                Manifest::decode(&changed.encode_with(count, &old_root).expect("encodes"))
            };
            let mut dropped = base.chunks.clone();
            dropped.pop();
            assert_eq!(fixed(dropped), Err(FormatError::Merkle), "{n}: dropped");
            let mut duplicated = base.chunks.clone();
            duplicated.push(duplicated[usize::from(n) - 1]);
            assert_eq!(
                fixed(duplicated),
                Err(FormatError::Merkle),
                "{n}: duplicated"
            );
            let mut reordered = base.chunks.clone();
            let last = reordered.len() - 1;
            reordered.swap(last - 1, last);
            assert_eq!(fixed(reordered), Err(FormatError::Merkle), "{n}: reordered");
            let mut middle = base.chunks.clone();
            middle.remove(usize::from(n) / 2);
            assert_eq!(
                fixed(middle),
                Err(FormatError::Merkle),
                "{n}: middle dropped"
            );
        }
    }

    #[test]
    fn schema_errors() {
        use crypthix_types::cbor::{Encoder, Limits};
        // Not a map, a missing key, a bad class, a short chunk.
        assert_eq!(Manifest::decode(&[0x80]), Err(FormatError::Schema));
        assert!(Manifest::decode(&[]).is_err());
        let mut encoder = Encoder::new();
        encoder.map(|_| Ok(())).expect("encodes");
        let empty = encoder.finish(&Limits::FORMAT_0).expect("one item");
        assert_eq!(Manifest::decode(&empty), Err(FormatError::Schema));
        // Trailing bytes after the item are not a document.
        let mut body = manifest(1).encode().expect("encodes");
        body.push(0);
        assert_eq!(Manifest::decode(&body), Err(FormatError::TrailingBytes));
    }
}

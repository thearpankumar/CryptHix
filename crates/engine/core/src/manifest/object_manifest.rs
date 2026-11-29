//! The manifest body (FS-65 to FS-68).

use crypthix_crypto::hash::Hash32;
use crypthix_types::cbor::{Document, Encoder, Limits};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, DeviceId, ObjectId, VaultId};

use crate::blob::ObjectClass;
use crate::manifest::merkle::{ChunkLeaf, merkle_root};

/// A body that passed the CBOR and schema rules, with the count and root it declares.
pub(crate) struct ParsedManifest {
    pub(crate) manifest: Manifest,
    pub(crate) chunk_count: u64,
    pub(crate) merkle_root: Hash32,
}

/// One chunk of a version: `[blob_id, ct_len, plain_len, ct_hash]`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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
/// `chunks` when it is written and are checked against it when it is read.
#[derive(Clone, PartialEq, Eq, Debug)]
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
}

impl Manifest {
    /// The deterministic CBOR of the body, with `chunk_count` and `merkle_root` from `chunks`.
    ///
    /// # Errors
    ///
    /// [`FormatError::Limit`] if a chunk length does not fit the tree's `u32`, or the body
    /// breaks the CBOR limits.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let root = merkle_root(&self.leaves()?);
        self.encode_with(self.chunks.len() as u64, &root)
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
    /// The [`FormatError`] of the CBOR rules or the schema; `Schema` also for version 0 and a
    /// count over `u32::MAX`.
    pub(crate) fn parse(body: &[u8]) -> Result<ParsedManifest, FormatError> {
        let document = Document::parse(body, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        let vault_id = VaultId::try_from_bytes(map.required(-1)?.bytes_exact()?)?;
        let object_id = ObjectId::try_from_bytes(map.required(-2)?.bytes_exact()?)?;
        let object_version = map.required(-3)?.uint()?;
        let prev = map.required(-4)?;
        let prev_manifest_hash = match prev.nullable() {
            Some(hash) => Some(Hash32::try_from_bytes(hash.bytes_exact()?)?),
            None => None,
        };
        let class = match map.required(-5)?.uint()? {
            0 => ObjectClass::Ordinary,
            1 => ObjectClass::Secret,
            _ => return Err(FormatError::Schema),
        };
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
        // Optional keys 1 (`fs_attrs`) and 4096 (`merge_parents`) are not read in Phase 1;
        // an unknown negative key is `UnknownCritical`.
        map.finish()?;

        if chunk_count > u64::from(u32::MAX) || object_version == 0 {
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
        if self.prev_manifest_hash.is_some() != (self.object_version > 1) {
            return Err(FormatError::Rollback);
        }
        let leaves = self.leaves()?;
        let sum = self
            .chunks
            .iter()
            .try_fold(0u64, |sum, chunk| sum.checked_add(chunk.plain_len));
        if self.chunks.len() as u64 != chunk_count || sum != Some(self.plaintext_len) {
            return Err(FormatError::ChunkList);
        }
        if merkle_root(&leaves) != *declared_root {
            return Err(FormatError::Merkle);
        }
        Ok(())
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
                e.uint(match self.class {
                    ObjectClass::Ordinary => 0,
                    ObjectClass::Secret => 1,
                });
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
        }
    }

    fn root_of(manifest: &Manifest) -> Hash32 {
        let leaves: Vec<ChunkLeaf> = manifest
            .chunks
            .iter()
            .map(|c| ChunkLeaf {
                blob_id: c.blob_id,
                ct_hash: c.ct_hash,
                plain_len: u32::try_from(c.plain_len).expect("fits"),
            })
            .collect();
        merkle_root(&leaves)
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
            Manifest::decode(&zero.encode().expect("encodes")),
            Err(FormatError::Schema)
        );
        let mut first_with_prev = manifest(1);
        first_with_prev.prev_manifest_hash = Some(Hash32::try_from_bytes(id(9)).expect("non-zero"));
        assert_eq!(
            Manifest::decode(&first_with_prev.encode().expect("encodes")),
            Err(FormatError::Rollback)
        );
        let mut later_without = manifest(1);
        later_without.object_version = 2;
        assert_eq!(
            Manifest::decode(&later_without.encode().expect("encodes")),
            Err(FormatError::Rollback)
        );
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

//! Writing one object version: chunk, reuse or seal, pack, and a signed manifest.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::random;
use crypthix_crypto::sign::SigningKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DekId, DeviceId, ObjectId, VaultId};

use crate::blob::{
    BlobContext, ChunkEntry, ChunkKeys, IdentifiedChunk, ObjectClass, ObjectOpener, ObjectSealer,
};
use crate::chunk::{ChunkCount, GearTable, ObjectShape, StreamChunker};
use crate::compress::{Compressor, Decompressor};
use crate::error::{ReadError, WriteError};
use crate::index::FileEntry;
use crate::manifest::{
    FsAttrs, Manifest, ManifestChunk, ManifestKeys, ManifestSigner, check_chain, seal_manifest,
};
use crate::pack::LocKey;
use crate::read::{MANIFEST_LOC_KIND, VaultReader, check_chunk_lengths};
use crate::table::{BlobRef, KeyEntry, ManifestRef};
use crate::write::data_packs::{DataPacks, NewBlob};
use crate::write::limits::WriterLimits;
use crate::write::meta_packs::{Expect, ManifestCheck, MetaPacks, PackBlob};
use crate::write::pack_store::{Outputs, PackStore};
use crate::write::reuse::{Absent, Gate};

/// What stays the same for every object of a commit.
pub(crate) struct Ctx<'w> {
    pub(crate) store: PackStore<'w>,
    pub(crate) vault_id: VaultId,
    pub(crate) gear: &'w GearTable,
    pub(crate) signer: &'w SigningKey,
    pub(crate) device_id: DeviceId,
    pub(crate) signers: &'w [ManifestSigner<'w>],
    pub(crate) created_at: u64,
    pub(crate) limits: WriterLimits,
    /// The reader of the base root for DEKs, previous manifests and reuse checks.
    pub(crate) base: Option<&'w VaultReader<'w>>,
    /// What may be reused of the base root (FS-91): a chunk of the previous version, a kept node,
    /// a manifest a rename keeps.
    pub(crate) gate: Gate,
}

/// What a commit builds up while objects are written.
pub(crate) struct State<'w> {
    pub(crate) out: Outputs,
    pub(crate) data: DataPacks,
    pub(crate) meta: MetaPacks<'w>,
    pub(crate) key_entries: BTreeMap<Vec<u8>, Option<KeyEntry>>,
    pub(crate) compressor: Compressor,
    /// The chunker's window, kept between objects and wiped after each (the part that held input):
    /// mapping 2 MiB for every small file cost more than chunking it.
    pub(crate) window: Option<crate::chunk::WipedWindow>,
}

impl Drop for State<'_> {
    fn drop(&mut self) {
        // On every path, errors included, nothing of an object stays in zstd's memory.
        self.compressor.wipe();
        self.data.wipe();
        self.window = None;
    }
}

/// A blob of the previous version that a new chunk may reuse.
#[derive(Clone, Copy)]
struct Known {
    ct_len: u64,
    ct_hash: Hash32,
}

/// The identity a new version of an object continues.
struct Identity {
    object_id: ObjectId,
    dek_id: DekId,
    dek: KdfKey,
    salt: [u8; 32],
    version: u64,
    prev_hash: Option<Hash32>,
    key_entry: Option<KeyEntry>,
    previous: Option<Manifest>,
}

fn identity(ctx: &Ctx<'_>, existing: Option<&FileEntry>) -> Result<Identity, WriteError> {
    if let (Some(file), Some(base)) = (existing, ctx.base) {
        let dek = base.dek(&file.object_id, &file.manifest_ref.dek_id)?;
        // The previous manifest is opened with every check. A version that fails a check, that
        // the store does not hold or whose author is not a signer given is the commit's failure
        // The history is never dropped silently. Replacing a file on purpose is a
        // `Remove` and then a `PutFile` of the path, which makes a new object.
        let read = base.open_file(file, ctx.signers)?;
        return Ok(Identity {
            object_id: file.object_id,
            dek_id: file.manifest_ref.dek_id,
            dek: dek.key,
            salt: dek.salt,
            version: file
                .object_version
                .checked_add(1)
                .ok_or(FormatError::Limit)?,
            prev_hash: Some(file.manifest_ref.blob_hash),
            key_entry: None,
            previous: Some(read.manifest().clone()),
        });
    }
    let object_id = ObjectId::try_from_bytes(random::bytes::<16>()?)?;
    let dek_id = DekId::try_from_bytes(random::bytes::<16>()?)?;
    let dek = KdfKey::random()?;
    let salt = random::bytes::<32>()?;
    let key_entry = ctx
        .store
        .ring
        .get(ctx.store.epoch)?
        .wrap_dek(object_id, dek_id, salt, &dek)?;
    Ok(Identity {
        object_id,
        dek_id,
        dek,
        salt,
        version: 1,
        prev_hash: None,
        key_entry: Some(key_entry),
        previous: None,
    })
}

/// The blobs of the previous version that a new version of the same object, DEK and class may
/// reuse: only an ordinary object's, whose chunk lengths are within the format's limits.
fn reusable(
    previous: Option<&Manifest>,
    id: &Identity,
    class: ObjectClass,
) -> HashMap<BlobId, Known> {
    let Some(previous) = previous else {
        return HashMap::new();
    };
    if previous.object_id != id.object_id
        || previous.dek_id != id.dek_id
        || previous.class != class
        || class != ObjectClass::Ordinary
    {
        return HashMap::new();
    }
    // Every previous manifest of a commit comes from `identity`, which opens it with
    // `VaultReader::open_file`, and that checks every chunk's lengths before it returns
    // (`ObjectRead::open`, FS-93): a length out of the format's limits fails the commit there,
    // with the length's error, so this filter never drops a chunk. It stays as the second line
    // for a caller of this function that did not come through `identity`; the one test that can
    // show the first line (`write/hostile_manifest_tests.rs`) is what pins that a manifest like
    // that stops the commit, and no input reaches the filter with a length to drop.
    previous
        .chunks
        .iter()
        .filter(|chunk| check_chunk_lengths(chunk).is_ok())
        .map(|chunk| {
            (
                chunk.blob_id,
                Known {
                    ct_len: chunk.ct_len,
                    #[cfg(test)]
                    ct_hash: crate::fault::previous_hash(chunk.ct_hash),
                    #[cfg(not(test))]
                    ct_hash: chunk.ct_hash,
                },
            )
        })
        .collect()
}

/// What a read of a chunk offered for reuse means: the sealed blob; nothing, so the chunk is
/// written again (the base cannot give the blob, a check failed, or the store does not hold the
/// shard); or the commit's failure (a key the ring lacks, a failing backend or memory), never
/// hidden as "no reuse".
fn reusable_blob(read: Result<Option<Vec<u8>>, ReadError>) -> Result<Option<Vec<u8>>, WriteError> {
    match read {
        Ok(sealed) => Ok(sealed),
        Err(ReadError::Format(FormatError::MissingKey)) => Err(FormatError::MissingKey.into()),
        Err(ReadError::Format(_) | ReadError::NotFound) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Whether the stored blob of a candidate for reuse is still there and opens, from the medium,
/// to exactly the chunk that is being written (FS-55, FS-88): its length and hash against the
/// manifest, then the checks of FS-56, then the plaintext against the source.
fn reuse_holds(
    ctx: &Ctx<'_>,
    keys: &ChunkKeys,
    shape: ObjectShape,
    decompressor: &mut Decompressor,
    object_id: &ObjectId,
    candidate: (&BlobId, Known),
    plain: &[u8],
) -> Result<bool, WriteError> {
    let Some(base) = ctx.base else {
        return Ok(false);
    };
    let (blob_id, known) = candidate;
    // A blob in a pack with a candidate shard is not reused: the chunk is stored again (FS-91).
    if ctx
        .gate
        .blob_avoided(base, &LocKey::data(object_id, blob_id), Absent::Avoid)?
    {
        return Ok(false);
    }
    let read = base.read_blob(&LocKey::data(object_id, blob_id), known.ct_len);
    let Some(sealed) = reusable_blob(read)? else {
        return Ok(false);
    };
    if hash::hash(HashLabel::Blob, &sealed) != known.ct_hash {
        return Ok(false);
    }
    let opener = ObjectOpener::new(keys, shape.class(), shape.kind_count());
    let entry = ChunkEntry::new(*blob_id, plain.len() as u64);
    match opener.open(decompressor, &entry, &sealed) {
        // A reuse is offered only for a keyed blob ID, and `open` recomputes a keyed ID from the
        // chunk it opened and compares it (FS-56 step 6, `Binding`): an `Ok` is a chunk whose
        // keyed MAC is this blob's ID, which is the ID of the chunk being written, so the
        // plaintexts are equal unless the keyed hash collides. No behaviour test can tell this
        // comparison from its absence; TV-07 (a blob that opens to another blob ID is `Binding`)
        // and the opener's tests pin the check that always runs.
        Ok(chunk) => Ok(chunk.as_slice() == plain),
        Err(ReadError::Format(_)) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// The bytes one chunk reference takes in a manifest's CBOR.
fn chunk_ref_len(ct_len: u64, plain_len: u64) -> usize {
    fn uint_len(n: u64) -> usize {
        match n {
            0..=23 => 1,
            24..=0xff => 2,
            0x100..=0xffff => 3,
            0x1_0000..=0xffff_ffff => 5,
            _ => 9,
        }
    }
    1 + 34 + uint_len(ct_len) + uint_len(plain_len) + 34
}

/// The chunks of one version as written, and what was computed from the source as received.
struct Chunked {
    chunks: Vec<ManifestChunk>,
    plaintext_len: u64,
    plaintext_mac: Hash32,
}

/// A chunk that no blob stored holds yet.
struct NewChunk<'a, 'k, 'c> {
    /// The object's registry index in the data packs.
    handle: usize,
    identified: IdentifiedChunk<'k, 'c>,
    /// The plaintext, which the pack's read-back compares with.
    bytes: &'a [u8],
    /// Whether its blob ID is keyed, so equal chunks of this version find it.
    keyed: bool,
}

/// Seals a chunk, adds its blob to the data packs with the plaintext to compare with, and notes
/// a keyed ID so an equal chunk of this version is stored once.
fn store_new_chunk(
    ctx: &Ctx<'_>,
    state: &mut State<'_>,
    object_id: &ObjectId,
    sealer: &mut ObjectSealer<'_>,
    chunk: NewChunk<'_, '_, '_>,
    current: &mut HashMap<BlobId, Known>,
) -> Result<ManifestChunk, WriteError> {
    let made = sealer.seal_identified(&mut state.compressor, chunk.identified)?;
    let entry = *made.entry();
    let ct_hash = hash::hash(HashLabel::Blob, made.sealed());
    let ct_len = made.sealed().len() as u64;
    let new_blob = NewBlob {
        object: chunk.handle,
        entry,
        loc_key: LocKey::data(object_id, entry.blob_id()),
        sealed: made.into_sealed(),
    };
    state
        .data
        .add(&ctx.store, &mut state.out, new_blob, chunk.bytes)?;
    if chunk.keyed {
        current.insert(*entry.blob_id(), Known { ct_len, ct_hash });
    }
    Ok(ManifestChunk {
        blob_id: *entry.blob_id(),
        ct_len,
        plain_len: entry.plain_len(),
        ct_hash,
    })
}

/// Cuts `source` as a stream and, for each chunk, reuses or seals it and adds it to the data
/// packs. Memory is the chunker's window, one chunk, the packs and the chunk list.
fn write_chunks(
    ctx: &Ctx<'_>,
    state: &mut State<'_>,
    id: &Identity,
    class: ObjectClass,
    source: &mut dyn Read,
) -> Result<Chunked, WriteError> {
    let known_previous = if ctx.gate.reuses() {
        reusable(id.previous.as_ref(), id, class)
    } else {
        HashMap::new()
    };
    let context = BlobContext::new(ctx.vault_id, id.object_id, id.dek_id);
    let keys = ChunkKeys::derive(&id.dek, &id.salt, context)?;
    let verify_keys = ChunkKeys::derive(&id.dek, &id.salt, context)?;
    let mut mac = ManifestKeys::derive(&id.dek, &id.salt, context)?.plaintext_mac();
    let mut chunker = StreamChunker::with_window(ctx.gear, class, source, state.window.take())?;
    let mut sealer: Option<ObjectSealer<'_>> = None;
    let mut handle = 0;
    let mut current: HashMap<BlobId, Known> = HashMap::new();
    let mut chunks: Vec<ManifestChunk> = Vec::new();
    let (mut plaintext_len, mut list_bytes) = (0u64, 0usize);
    let mut scratch = Decompressor::new();
    while let Some(chunk) = chunker.next_chunk()? {
        mac.update(chunk.bytes());
        plaintext_len += chunk.bytes().len() as u64;
        let shape = chunk.object_shape();
        if sealer.is_none() {
            handle = state.data.begin_object(
                &ctx.store,
                &mut state.out,
                ChunkKeys::derive(&id.dek, &id.salt, context)?,
                class,
                shape.kind_count(),
            )?;
            sealer = Some(ObjectSealer::new(&keys, shape));
        }
        let sealer = sealer.as_mut().ok_or(WriteError::Sequence)?;
        let identified = sealer.identify(chunk)?;
        let keyed = identified.keyed_id().copied();
        // A chunk of this version that is equal to an earlier one is stored once; one equal to
        // a chunk of the previous version of this object is reused if its blob still reads back
        // as that chunk. Random IDs (secret, single chunk) are never looked up (T-85).
        let mut found = keyed.and_then(|blob_id| current.get(&blob_id).copied());
        if let (None, Some(blob_id)) = (found, keyed)
            && let Some(known) = known_previous.get(&blob_id).copied()
        {
            let candidate = (&blob_id, known);
            if reuse_holds(
                ctx,
                &verify_keys,
                shape,
                &mut scratch,
                &id.object_id,
                candidate,
                chunk.bytes(),
            )? {
                found = Some(known);
            }
        }
        let manifest_chunk = if let Some(known) = found {
            let entry = sealer.reuse(identified)?;
            ManifestChunk {
                blob_id: *entry.blob_id(),
                ct_len: known.ct_len,
                plain_len: entry.plain_len(),
                ct_hash: known.ct_hash,
            }
        } else {
            let new_chunk = NewChunk {
                handle,
                identified,
                bytes: chunk.bytes(),
                keyed: keyed.is_some(),
            };
            store_new_chunk(ctx, state, &id.object_id, sealer, new_chunk, &mut current)?
        };
        list_bytes += chunk_ref_len(manifest_chunk.ct_len, manifest_chunk.plain_len);
        if list_bytes > ctx.limits.manifest_budget {
            return Err(FormatError::Limit.into());
        }
        chunks.push(manifest_chunk);
    }
    // Wiped, and kept for the next object; on an error above, it is dropped (wiped) with the
    // chunker and the next object maps a new one.
    state.window = Some(chunker.into_window());
    let count = match sealer {
        Some(sealer) => sealer.finish()?,
        None => ObjectSealer::new(&keys, ObjectShape::new(class, ChunkCount::Zero)).finish()?,
    };
    if count != chunks.len() as u64 {
        return Err(WriteError::Sequence);
    }
    Ok(Chunked {
        chunks,
        plaintext_len,
        plaintext_mac: mac.finalize(),
    })
}

/// Writes one version of an object read from `source` and returns the index entry for it, and
/// the key table entry if the object is new. Nothing is referenced by a root yet.
pub(crate) fn put_object(
    ctx: &Ctx<'_>,
    state: &mut State<'_>,
    existing: Option<&FileEntry>,
    class: ObjectClass,
    fs_attrs: Option<FsAttrs>,
    source: &mut dyn Read,
) -> Result<(FileEntry, Option<KeyEntry>), WriteError> {
    let id = identity(ctx, existing)?;
    #[cfg_attr(not(test), expect(unused_mut, reason = "only a test seam changes it"))]
    let mut written = write_chunks(ctx, state, &id, class, source)?;
    #[cfg(test)]
    crate::fault::tamper_manifest(
        &mut written.chunks,
        &mut written.plaintext_len,
        &mut written.plaintext_mac,
    );
    let context = BlobContext::new(ctx.vault_id, id.object_id, id.dek_id);
    let manifest_keys = ManifestKeys::derive(&id.dek, &id.salt, context)?;
    // Held wrapped until the manifest's pack is read back (see `ManifestCheck`).
    let wrapped =
        ctx.store
            .ring
            .get(ctx.store.epoch)?
            .wrap_dek(id.object_id, id.dek_id, id.salt, &id.dek)?;
    let manifest = Manifest {
        vault_id: ctx.vault_id,
        object_id: id.object_id,
        object_version: id.version,
        prev_manifest_hash: id.prev_hash,
        class,
        dek_id: id.dek_id,
        plaintext_len: written.plaintext_len,
        plaintext_mac: written.plaintext_mac,
        chunks: written.chunks,
        author_device_id: ctx.device_id,
        created_at: ctx.created_at,
        fs_attrs,
    };
    check_chain(
        id.prev_hash.as_ref().map(|hash| (id.version - 1, hash)),
        &manifest,
    )?;
    let envelope = seal_manifest(&manifest_keys, ctx.signer, ctx.device_id, &manifest)?;
    let blob_ref = BlobRef::to_sealed(*envelope.blob_id(), envelope.sealed(), None);
    let file = FileEntry::new(
        id.object_id,
        id.version,
        ManifestRef::new(*envelope.blob_id(), blob_ref.blob_hash, id.dek_id),
        class,
    )?;
    #[cfg(test)]
    let manifest = {
        let mut expected = manifest;
        crate::fault::tamper_expected(&mut expected);
        expected
    };
    state.meta.add(
        &ctx.store,
        &mut state.out,
        PackBlob {
            loc_key: LocKey::meta(MANIFEST_LOC_KIND, envelope.blob_id())?,
            blob_id: *envelope.blob_id(),
            sealed: envelope.sealed().to_vec(),
            expect: Expect::Manifest(Box::new(ManifestCheck {
                wrapped,
                version: id.version,
                manifest,
            })),
        },
        true,
    )?;
    Ok((file, id.key_entry))
}

#[cfg(test)]
mod tests {
    //! The rules of which blobs of a previous version are candidates for reuse (FS-55), with the
    //! earlier checks of a commit out of the way: the commit itself never offers a secret or
    //! other-class previous version, so only the function can be given one.

    use super::*;

    #[test]
    fn a_read_for_reuse_means_the_blob_nothing_or_the_commits_failure() {
        use crypthix_types::backend::BackendError;
        let blob = vec![1u8, 2, 3];
        assert_eq!(reusable_blob(Ok(Some(blob.clone()))), Ok(Some(blob)));
        assert_eq!(reusable_blob(Ok(None)), Ok(None));
        assert_eq!(reusable_blob(Err(ReadError::NotFound)), Ok(None));
        for error in [
            FormatError::ShardHash,
            FormatError::Binding,
            FormatError::Decrypt,
        ] {
            assert_eq!(
                reusable_blob(Err(ReadError::Format(error))),
                Ok(None),
                "{error:?}"
            );
        }
        // A key the ring lacks and a failing backend are the commit's failure.
        assert_eq!(
            reusable_blob(Err(ReadError::Format(FormatError::MissingKey))),
            Err(WriteError::Format(FormatError::MissingKey))
        );
        let failing = ReadError::from(BackendError::Unavailable);
        assert!(reusable_blob(Err(failing)).is_err());
    }

    fn id(n: u8) -> Identity {
        Identity {
            object_id: ObjectId::try_from_bytes([n; 16]).expect("non-zero"),
            dek_id: DekId::try_from_bytes([n; 16]).expect("non-zero"),
            dek: KdfKey::from_bytes([n; 32]).expect("non-zero"),
            salt: [n; 32],
            version: 2,
            prev_hash: None,
            key_entry: None,
            previous: None,
        }
    }

    fn manifest(of: &Identity, class: ObjectClass, plain_len: u64) -> Manifest {
        Manifest {
            vault_id: VaultId::try_from_bytes([9; 16]).expect("non-zero"),
            object_id: of.object_id,
            object_version: 1,
            prev_manifest_hash: None,
            class,
            dek_id: of.dek_id,
            plaintext_len: plain_len,
            plaintext_mac: hash::hash(HashLabel::Blob, b"mac"),
            chunks: vec![ManifestChunk {
                blob_id: BlobId::try_from_bytes([7; 32]).expect("non-zero"),
                ct_len: 1_000,
                plain_len,
                ct_hash: hash::hash(HashLabel::Blob, b"blob"),
            }],
            author_device_id: DeviceId::try_from_bytes([8; 16]).expect("non-zero"),
            created_at: 1,
            fs_attrs: None,
        }
    }

    #[test]
    fn the_blobs_of_an_ordinary_previous_version_of_the_same_object_are_candidates() {
        let me = id(1);
        let known = reusable(
            Some(&manifest(&me, ObjectClass::Ordinary, 900)),
            &me,
            ObjectClass::Ordinary,
        );
        assert_eq!(known.len(), 1);
    }

    #[test]
    fn a_secret_class_object_has_no_candidates() {
        let me = id(1);
        let previous = manifest(&me, ObjectClass::Secret, 900);
        assert!(reusable(Some(&previous), &me, ObjectClass::Secret).is_empty());
    }

    #[test]
    fn a_previous_version_of_another_class_has_no_candidates() {
        let me = id(1);
        let previous = manifest(&me, ObjectClass::Secret, 900);
        assert!(reusable(Some(&previous), &me, ObjectClass::Ordinary).is_empty());
    }

    #[test]
    fn another_object_or_another_dek_has_no_candidates() {
        let me = id(1);
        let other = id(2);
        let previous = manifest(&other, ObjectClass::Ordinary, 900);
        assert!(reusable(Some(&previous), &me, ObjectClass::Ordinary).is_empty());
        let mut same_object = manifest(&me, ObjectClass::Ordinary, 900);
        same_object.dek_id = other.dek_id;
        assert!(reusable(Some(&same_object), &me, ObjectClass::Ordinary).is_empty());
    }

    #[test]
    fn a_chunk_whose_lengths_are_outside_the_format_is_not_a_candidate() {
        let me = id(1);
        let previous = manifest(&me, ObjectClass::Ordinary, (1 << 20) + 1);
        assert!(reusable(Some(&previous), &me, ObjectClass::Ordinary).is_empty());
        assert!(reusable(None, &me, ObjectClass::Ordinary).is_empty());
    }
}

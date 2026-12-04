//! Manifests and tree nodes waiting to be written as meta packs (FS-87): the one packing rule
//! of a commit.

use std::collections::{BTreeMap, VecDeque};

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::sign::VerifyingKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DeviceId, Epoch, PackId};

use crate::blob::{BlobContext, MetaKind, open_meta_blob};
use crate::error::WriteError;
use crate::manifest::{Manifest, ManifestKeys, ManifestSigner, open_manifest};
use crate::pack::{LocKey, PackKind};
use crate::table::{EpochKeyring, KeyEntry, LocationEntry, PackRecord};
use crate::write::limits::{WriterLimits, fits};
use crate::write::node_links::{PackView, check_links};
use crate::write::pack_store::{Outputs, PackStore, new_pack_id};

/// What a blob must open as when it is read back.
pub(crate) enum Expect {
    /// A tree node whose children are blob references: it opens under its epoch's key for
    /// `kind` to CBOR with this hash.
    Node { kind: MetaKind, plain_hash: Hash32 },
    /// A node of the location tree or the pack table at `level`: as `Node`, and the children
    /// that lie in this very pack are checked against the pack as read back (FS-88): each must
    /// be one of its blobs, before the node, at the offset and length the reference names, with
    /// the hash the reference carries.
    Located {
        kind: MetaKind,
        level: u8,
        plain_hash: Hash32,
    },
    /// A manifest: it opens under its keys and the author's signature to this manifest.
    Manifest(Box<ManifestCheck>),
}

/// What a held manifest is checked with at read-back. The object's DEK is held wrapped under the
/// active epoch (a ciphertext, as in the key table) and opened again for the check, so a commit
/// holds no protected key slot for each manifest it holds: the pool of keys is not what limits
/// the number of objects in a commit (T-31, FS-87).
pub(crate) struct ManifestCheck {
    pub(crate) wrapped: KeyEntry,
    pub(crate) version: u64,
    pub(crate) manifest: Manifest,
}

struct Pending {
    loc_key: LocKey,
    blob_id: BlobId,
    sealed: Vec<u8>,
    expect: Expect,
}

/// Where a blob was put: the pack that will hold it and its offset there, both final the
/// moment it is added.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Slot {
    pub(crate) pack_id: PackId,
    pub(crate) offset: u64,
}

/// The blobs of one pack that is being filled.
struct Group {
    pack_id: PackId,
    blobs: Vec<Pending>,
    bytes: usize,
}

impl Group {
    fn new() -> Result<Self, WriteError> {
        Ok(Self {
            pack_id: new_pack_id()?,
            blobs: Vec::new(),
            bytes: 0,
        })
    }
}

/// The sealed manifests and nodes of a commit, in the order they were sealed, in the packs they
/// will be written to. Every blob gets its pack and offset when it is added (the pack's ID is
/// chosen when the pack is opened and a blob sits at the end of what the pack holds), so a
/// location entry, or the short reference of a parent in the same pack, can name it before the
/// pack is built; only the pack's record, which holds its hash, waits for the write.
///
/// Nothing is stored before [`release`](Self::release), which the commit calls after the last
/// data pack is written and read back (FS-87); until then the manifests wait, and the bytes held
/// are counted and bounded ([`WriterLimits::pending_meta_bytes`]). After it a pack is written as
/// soon as the next one is opened, so at most one pack is held, whatever the size of the trees,
/// and the nodes of the trees, which grow with the vault, never count against that bound: only
/// what the commit itself must hold does. Blobs are written in the order they were
/// added, so the manifests come first and a child node before its parent, and the root is put
/// last.
///
/// This is the only place that decides which blobs share a pack: the manifests, the nodes of
/// the path index and the key table and, through the placer of the location tree, its nodes
/// (a location entry names only a pack's ID) go through one instance; the nodes of the pack
/// table go through another, since the pack table lists the record of every pack but its own.
pub(crate) struct MetaPacks<'w> {
    limits: WriterLimits,
    /// Packs that hold blobs and are not yet written, in order; the last is the one being
    /// filled. After `release` only that one remains.
    groups: VecDeque<Group>,
    held_total: usize,
    ring: &'w EpochKeyring,
    epoch: Epoch,
    author: VerifyingKey,
    device_id: DeviceId,
    deferred: bool,
    /// Where the records of the packs this instance has written lie in `Outputs::records`
    /// (which holds them, so they are not copied here).
    written: BTreeMap<PackId, usize>,
}

impl<'w> MetaPacks<'w> {
    pub(crate) fn new(
        limits: WriterLimits,
        ring: &'w EpochKeyring,
        epoch: Epoch,
        author: VerifyingKey,
        device_id: DeviceId,
    ) -> Self {
        Self {
            limits,
            groups: VecDeque::new(),
            held_total: 0,
            ring,
            epoch,
            author,
            device_id,
            deferred: true,
            written: BTreeMap::new(),
        }
    }

    /// Ends the wait: from now on a blob that does not fit the pack being filled opens the next
    /// one and writes the full one. Called after the last data pack, so every manifest and node
    /// is stored after it.
    pub(crate) const fn release(&mut self) {
        self.deferred = false;
    }

    /// Adds a sealed blob to the pack being filled, or to a new pack if it does not fit, and
    /// says where it went. While data packs may still be written (before
    /// [`release`](Self::release)) nothing is stored, up to the bound; afterwards a pack that
    /// is full is written first. With `locate` the blob gets its entry in `out.locations` now,
    /// since its pack's ID is known.
    pub(crate) fn add(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
        blob: PackBlob,
        locate: bool,
    ) -> Result<Slot, WriteError> {
        let len = blob.sealed.len();
        if self.deferred && self.held_total + len > self.limits.pending_meta_bytes {
            return Err(FormatError::Limit.into());
        }
        if !self.fits_open(len) {
            self.groups.push_back(Group::new()?);
        }
        if self.groups.is_empty() {
            self.groups.push_back(Group::new()?);
        }
        if self.deferred {
            self.held_total += len;
        }
        if let Expect::Node { kind, .. } | Expect::Located { kind, .. } = &blob.expect {
            out.nodes.insert((kind.code(), blob.blob_id));
            out.nodes.node_bytes += len as u64;
        }
        let group = self.groups.back_mut().ok_or(WriteError::Sequence)?;
        let slot = Slot {
            pack_id: group.pack_id,
            offset: group.bytes as u64,
        };
        if locate {
            out.locations.insert(
                blob.loc_key.as_bytes().to_vec(),
                Some(LocationEntry {
                    loc_key: blob.loc_key.clone(),
                    pack_id: slot.pack_id,
                }),
            );
        }
        group.bytes += len;
        group.blobs.push(Pending {
            loc_key: blob.loc_key,
            blob_id: blob.blob_id,
            sealed: blob.sealed,
            expect: blob.expect,
        });
        if !self.deferred {
            while self.groups.len() > 1 {
                self.write_front(store, out)?;
            }
        }
        Ok(slot)
    }

    /// Whether a sealed blob of `len` bytes goes into the pack being filled (a new pack is
    /// always open to a blob), by the same rule [`add`](Self::add) uses.
    pub(crate) fn fits_open(&self, len: usize) -> bool {
        self.groups.back().is_none_or(|group| {
            fits(
                self.limits.meta_pack_class,
                group.blobs.len(),
                group.bytes,
                len,
            )
        })
    }

    /// The sealed bytes held in packs that are not written yet: a test samples it to show that
    /// the memory of a build is a pack and never the tree.
    #[cfg(test)]
    pub(crate) fn held_bytes(&self) -> usize {
        self.groups.iter().map(|group| group.bytes).sum()
    }

    /// The pack being filled, which may still be empty (right after
    /// [`close_open`](Self::close_open)), and where its next blob would go.
    pub(crate) fn open_slot(&self) -> Option<Slot> {
        self.groups.back().map(|group| Slot {
            pack_id: group.pack_id,
            offset: group.bytes as u64,
        })
    }

    /// Writes the pack being filled, so its record is known, and opens an empty one after it:
    /// the next blob starts a pack, and says which.
    pub(crate) fn close_open(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
    ) -> Result<Slot, WriteError> {
        self.release();
        while !self.groups.is_empty() {
            self.write_front(store, out)?;
        }
        let group = Group::new()?;
        let slot = Slot {
            pack_id: group.pack_id,
            offset: 0,
        };
        self.groups.push_back(group);
        Ok(slot)
    }

    /// The record of a pack this instance has written, found in `out`, where it was pushed.
    pub(crate) fn record_of<'o>(
        &self,
        out: &'o Outputs,
        pack_id: &PackId,
    ) -> Option<&'o PackRecord> {
        self.written
            .get(pack_id)
            .and_then(|at| out.records.get(*at))
    }

    /// Writes everything pending, in packs of the limit's class.
    pub(crate) fn flush(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
    ) -> Result<(), WriteError> {
        self.release();
        while !self.groups.is_empty() {
            self.write_front(store, out)?;
        }
        Ok(())
    }

    /// Writes the first pack of the queue.
    fn write_front(&mut self, store: &PackStore<'_>, out: &mut Outputs) -> Result<(), WriteError> {
        let Some(group) = self.groups.pop_front() else {
            return Ok(());
        };
        if group.blobs.is_empty() {
            return Ok(());
        }
        let blobs: Vec<(LocKey, &[u8])> = group
            .blobs
            .iter()
            .map(|p| (p.loc_key.clone(), p.sealed.as_slice()))
            .collect();
        let view = PackView::new(
            group.pack_id,
            group.blobs.iter().map(|p| (p.blob_id, p.sealed.as_slice())),
        );
        let (ring, epoch) = (self.ring, self.epoch);
        let signer = ManifestSigner::new(&self.author, self.device_id);
        store.write_pack(
            PackKind::Meta,
            &blobs,
            out,
            Some(group.pack_id),
            |index, at, read| {
                // The offset the pack's own header gives is the one the placer computed, which
                // every short reference of a node in this pack was written with.
                if view.offset(index) != Some(at) {
                    return Err(WriteError::ReadBack);
                }
                let blob = &group.blobs[index];
                match &blob.expect {
                    Expect::Node { kind, plain_hash } => {
                        let key = ring.get(epoch)?.meta_key(*kind)?;
                        let opened = open_meta_blob(key, &blob.blob_id, read)?;
                        if hash::hash(HashLabel::Blob, opened.as_slice()) == *plain_hash {
                            Ok(())
                        } else {
                            Err(WriteError::ReadBack)
                        }
                    }
                    Expect::Located {
                        kind,
                        level,
                        plain_hash,
                    } => {
                        let key = ring.get(epoch)?.meta_key(*kind)?;
                        let opened = open_meta_blob(key, &blob.blob_id, read)?;
                        if hash::hash(HashLabel::Blob, opened.as_slice()) != *plain_hash {
                            return Err(WriteError::ReadBack);
                        }
                        check_links(*kind, *level, opened.as_slice(), &view, index)
                    }
                    Expect::Manifest(check) => {
                        let dek = ring
                            .get(check.wrapped.wrap_epoch)?
                            .unwrap_dek(&check.wrapped)?;
                        let keys = ManifestKeys::derive(
                            &dek,
                            &check.wrapped.dek_salt,
                            BlobContext::new(
                                *ring.vault_id(),
                                check.wrapped.object_id,
                                check.wrapped.dek_id,
                            ),
                        )?;
                        drop(dek);
                        let opened =
                            open_manifest(&keys, &signer, check.version, &blob.blob_id, read)?;
                        if opened == check.manifest {
                            Ok(())
                        } else {
                            Err(WriteError::ReadBack)
                        }
                    }
                }
            },
        )?;
        let at = out
            .records
            .len()
            .checked_sub(1)
            .ok_or(WriteError::Sequence)?;
        // `write_pack` pushes the record of the pack it was given the ID of, last, so this cannot
        // differ; it guards the pairing of a pack and its record, which every full reference and
        // the pack table rest on.
        if out.records[at].pack_id != group.pack_id {
            return Err(WriteError::Sequence);
        }
        self.written.insert(group.pack_id, at);
        Ok(())
    }
}

/// A sealed blob to add to a pack.
pub(crate) struct PackBlob {
    pub(crate) loc_key: LocKey,
    pub(crate) blob_id: BlobId,
    pub(crate) sealed: Vec<u8>,
    pub(crate) expect: Expect,
}

#[cfg(test)]
mod tests {
    use crypthix_crypto::sign::SigningKey;

    use super::*;
    use crate::table::test_support::epoch;
    use crate::tree::test_support::ring;

    /// A blob of `len` sealed bytes that is never written: the rule only counts.
    fn blob(len: usize) -> PackBlob {
        let blob_id = BlobId::try_from_bytes([9; 32]).expect("non-zero");
        PackBlob {
            loc_key: LocKey::meta(MetaKind::KeyTable.code(), &blob_id).expect("key"),
            blob_id,
            sealed: vec![0; len],
            expect: Expect::Node {
                kind: MetaKind::KeyTable,
                plain_hash: Hash32::try_from_bytes([1; 32]).expect("non-zero"),
            },
        }
    }

    fn packs(ring: &EpochKeyring, class: u8) -> MetaPacks<'_> {
        let limits = WriterLimits {
            meta_pack_class: class,
            ..WriterLimits::DEFAULT
        };
        let key = SigningKey::from_seed(&[8; 32])
            .expect("seed")
            .verifying_key();
        let mut packs = MetaPacks::new(
            limits,
            ring,
            epoch(2),
            key,
            DeviceId::try_from_bytes([8; 16]).expect("non-zero"),
        );
        packs.release();
        packs
    }

    /// The most bytes one more blob may take in a class 18 pack holding `count` blobs of `bytes`
    /// bytes: 2^18 less the trailer and the header, whose size is the entries' upper bound
    /// (64 bytes each, one for the new blob, and 64 and the seal) rounded up to a power of two,
    /// at least 4,096.
    fn room(count: usize, bytes: usize) -> usize {
        let header = (((count + 1) * 64 + 64 + 72).next_power_of_two()).max(4096);
        (1 << 18) - 4 - header - bytes
    }

    #[test]
    fn a_blob_fits_the_open_pack_to_the_byte() {
        let ring = ring();
        let backend = crypthix_testkit::MemoryBackend::new();
        let store = PackStore {
            backend: &backend,
            ring: &ring,
            epoch: epoch(2),
        };
        let mut out = Outputs {
            records: Vec::new(),
            locations: BTreeMap::new(),
            nodes: crate::write::pack_store::StoredNodes::default(),
            next_seq: 1,
            room: u64::MAX,
            byte_room: u64::MAX,
        };
        let mut packs = packs(&ring, 18);
        let first = packs
            .add(&store, &mut out, blob(100_000), false)
            .expect("adds");
        assert_eq!(first.offset, 0);
        let max = room(1, 100_000);
        assert!(packs.fits_open(max), "exactly the room fits");
        assert!(!packs.fits_open(max + 1), "one byte more does not");
        // A blob that does not fit opens the next pack at offset 0 and the first stays open for
        // writing; the slot says which.
        let slot = packs.open_slot().expect("open");
        assert_eq!((slot.pack_id, slot.offset), (first.pack_id, 100_000));
    }

    #[test]
    fn the_header_of_one_more_entry_moves_the_boundary() {
        let ring = ring();
        let backend = crypthix_testkit::MemoryBackend::new();
        let store = PackStore {
            backend: &backend,
            ring: &ring,
            epoch: epoch(2),
        };
        let mut out = Outputs {
            records: Vec::new(),
            locations: BTreeMap::new(),
            nodes: crate::write::pack_store::StoredNodes::default(),
            next_seq: 1,
            room: u64::MAX,
            byte_room: u64::MAX,
        };
        let mut packs = packs(&ring, 18);
        // 60 blobs: a 61st makes a header of up to 61 entries, 61 × 64 + 64 + 72 = 4,040 bytes,
        // which still fits 4,096; a 62nd needs 4,104 and a header of 8,192.
        for _ in 0..60 {
            packs.add(&store, &mut out, blob(73), false).expect("adds");
        }
        assert_eq!(room(60, 60 * 73), (1 << 18) - 4 - 4096 - 60 * 73);
        assert!(packs.fits_open(room(60, 60 * 73)));
        assert!(!packs.fits_open(room(60, 60 * 73) + 1));
        packs.add(&store, &mut out, blob(73), false).expect("adds");
        assert_eq!(room(61, 61 * 73), (1 << 18) - 4 - 8192 - 61 * 73);
        assert!(packs.fits_open(room(61, 61 * 73)));
        assert!(!packs.fits_open(room(61, 61 * 73) + 1));
        assert!(
            room(61, 61 * 73) < room(60, 60 * 73) - 73,
            "the header doubled"
        );
    }

    /// A node of the index, key table or candidate tree is compared with the plaintext that was
    /// sealed too: a read-back that opened a node of the right ID but other content is refused.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_node_is_compared_with_the_plaintext_that_was_sealed() {
        use crate::blob::seal_meta_blob;
        use crate::table::LocationEntry;
        use crate::tree::node::encode_leaf;
        for wrong in [false, true] {
            let ring = ring();
            let backend = crypthix_testkit::MemoryBackend::new();
            let store = PackStore {
                backend: &backend,
                ring: &ring,
                epoch: epoch(2),
            };
            let mut out = Outputs {
                records: Vec::new(),
                locations: BTreeMap::new(),
                nodes: crate::write::pack_store::StoredNodes::default(),
                next_seq: 1,
                room: u64::MAX,
                byte_room: u64::MAX,
            };
            let mut packs = packs(&ring, 18);
            let key = ring
                .get(epoch(2))
                .expect("epoch")
                .meta_key(MetaKind::Index)
                .expect("key");
            let cbor = encode_leaf::<LocationEntry>(&[]).expect("encodes");
            let sealed = seal_meta_blob(key, &cbor).expect("seals");
            let blob_id = *sealed.blob_id();
            let plain_hash = hash::hash(HashLabel::Blob, if wrong { b"other" } else { &cbor[..] });
            let blob = PackBlob {
                loc_key: LocKey::meta(MetaKind::Index.code(), &blob_id).expect("key"),
                blob_id,
                sealed: sealed.into_sealed(),
                expect: Expect::Node {
                    kind: MetaKind::Index,
                    plain_hash,
                },
            };
            packs.add(&store, &mut out, blob, false).expect("adds");
            let written = packs.flush(&store, &mut out);
            if wrong {
                assert!(matches!(written, Err(WriteError::ReadBack)), "{written:?}");
            } else {
                written.expect("the right hash passes");
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_located_node_is_compared_with_the_plaintext_that_was_sealed() {
        // The read-back compares the sealed bytes first, so a node whose plaintext hash
        // differs is reached only when the sealed bytes were swapped for another valid seal of
        // the same ID: the hash of the plaintext that was sealed must still be compared.
        use crate::blob::seal_meta_blob;
        use crate::table::LocationEntry;
        use crate::tree::node::encode_leaf;
        for wrong in [false, true] {
            let ring = ring();
            let backend = crypthix_testkit::MemoryBackend::new();
            let store = PackStore {
                backend: &backend,
                ring: &ring,
                epoch: epoch(2),
            };
            let mut out = Outputs {
                records: Vec::new(),
                locations: BTreeMap::new(),
                nodes: crate::write::pack_store::StoredNodes::default(),
                next_seq: 1,
                room: u64::MAX,
                byte_room: u64::MAX,
            };
            let mut packs = packs(&ring, 18);
            let key = ring
                .get(epoch(2))
                .expect("epoch")
                .meta_key(MetaKind::Location)
                .expect("key");
            let cbor = encode_leaf::<LocationEntry>(&[]).expect("encodes");
            let sealed = seal_meta_blob(key, &cbor).expect("seals");
            let blob_id = *sealed.blob_id();
            let plain_hash = hash::hash(HashLabel::Blob, if wrong { b"other" } else { &cbor[..] });
            let blob = PackBlob {
                loc_key: LocKey::meta(MetaKind::Location.code(), &blob_id).expect("key"),
                blob_id,
                sealed: sealed.into_sealed(),
                expect: Expect::Located {
                    kind: MetaKind::Location,
                    level: 0,
                    plain_hash,
                },
            };
            packs.add(&store, &mut out, blob, false).expect("adds");
            let written = packs.flush(&store, &mut out);
            if wrong {
                assert!(matches!(written, Err(WriteError::ReadBack)), "{written:?}");
            } else {
                written.expect("the right hash passes");
            }
        }
    }
}

//! Manifests and tree nodes waiting to be written as meta packs (FS-87).

use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::sign::VerifyingKey;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{BlobId, DeviceId, Epoch};

use crate::blob::{MetaKind, open_meta_blob};
use crate::error::WriteError;
use crate::manifest::{Manifest, ManifestKeys, ManifestSigner, open_manifest};
use crate::pack::{LocKey, PackKind};
use crate::table::EpochKeyring;
use crate::write::limits::{WriterLimits, fits};
use crate::write::pack_store::{Outputs, PackStore};

/// What a blob must open as when it is read back.
pub(crate) enum Expect {
    /// A tree node: it opens under its epoch's key for `kind` to CBOR with this hash.
    Node { kind: MetaKind, plain_hash: Hash32 },
    /// A manifest: it opens under its keys and the author's signature to this manifest.
    Manifest(Box<ManifestCheck>),
}

pub(crate) struct ManifestCheck {
    pub(crate) keys: ManifestKeys,
    pub(crate) version: u64,
    pub(crate) manifest: Manifest,
}

struct Pending {
    loc_key: LocKey,
    blob_id: BlobId,
    sealed: Vec<u8>,
    expect: Expect,
}

/// The sealed manifests and nodes of a commit, in the order they were sealed. Nothing is stored
/// before [`release`](Self::release), which the commit calls after the last data pack is written
/// and read back (FS-87); until then the manifests wait, and the bytes held are counted and
/// bounded ([`WriterLimits::pending_meta_bytes`]). After it a pack is written whenever one fills,
/// so the nodes of the trees, which grow with the vault, never count against that bound: only
/// what the commit itself must hold does (F-022). Blobs are written in the order they were
/// added, so the manifests come first and a child node before its parent, and the root is
/// put last.
pub(crate) struct MetaPacks<'w> {
    limits: WriterLimits,
    pending: Vec<Pending>,
    pending_bytes: usize,
    held_total: usize,
    ring: &'w EpochKeyring,
    epoch: Epoch,
    author: VerifyingKey,
    device_id: DeviceId,
    deferred: bool,
}

impl<'w> MetaPacks<'w> {
    pub(crate) const fn new(
        limits: WriterLimits,
        ring: &'w EpochKeyring,
        epoch: Epoch,
        author: VerifyingKey,
        device_id: DeviceId,
    ) -> Self {
        Self {
            limits,
            pending: Vec::new(),
            pending_bytes: 0,
            held_total: 0,
            ring,
            epoch,
            author,
            device_id,
            deferred: true,
        }
    }

    /// Ends the wait: from now on a blob that does not fit the pack being filled writes that pack
    /// first. Called after the last data pack, so every manifest and node is stored after it.
    pub(crate) fn release(&mut self) {
        self.deferred = false;
    }

    /// Adds a sealed blob. While data packs may still be written (before
    /// [`release`](Self::release)) it only waits, up to the bound; afterwards a full pack is
    /// written first.
    pub(crate) fn add(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
        loc_key: LocKey,
        blob_id: BlobId,
        sealed: Vec<u8>,
        expect: Expect,
    ) -> Result<(), WriteError> {
        if self.deferred {
            if self.held_total + sealed.len() > self.limits.pending_meta_bytes {
                return Err(FormatError::Limit.into());
            }
        } else if !fits(
            self.limits.meta_pack_class,
            self.pending.len(),
            self.pending_bytes,
            sealed.len(),
        ) {
            self.flush_one(store, out)?;
        }
        if self.deferred {
            self.held_total += sealed.len();
        }
        self.pending_bytes += sealed.len();
        self.pending.push(Pending {
            loc_key,
            blob_id,
            sealed,
            expect,
        });
        Ok(())
    }

    /// Writes everything pending, in packs of the limit's class.
    pub(crate) fn flush(
        &mut self,
        store: &PackStore<'_>,
        out: &mut Outputs,
    ) -> Result<(), WriteError> {
        self.release();
        while !self.pending.is_empty() {
            self.flush_one(store, out)?;
        }
        Ok(())
    }

    /// Writes the longest prefix of the pending blobs that fits one pack.
    fn flush_one(&mut self, store: &PackStore<'_>, out: &mut Outputs) -> Result<(), WriteError> {
        let mut take = 0;
        let mut bytes = 0;
        for blob in &self.pending {
            if !fits(self.limits.meta_pack_class, take, bytes, blob.sealed.len()) {
                break;
            }
            take += 1;
            bytes += blob.sealed.len();
        }
        let batch: Vec<Pending> = self.pending.drain(..take.max(1)).collect();
        self.pending_bytes = self.pending.iter().map(|p| p.sealed.len()).sum();
        let blobs: Vec<(LocKey, &[u8])> = batch
            .iter()
            .map(|p| (p.loc_key.clone(), p.sealed.as_slice()))
            .collect();
        let (ring, epoch) = (self.ring, self.epoch);
        let signer = ManifestSigner::from_verified(&self.author, self.device_id);
        store.write_pack(PackKind::Meta, &blobs, out, |index, read| {
            let blob = &batch[index];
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
                Expect::Manifest(check) => {
                    let opened =
                        open_manifest(&check.keys, &signer, check.version, &blob.blob_id, read)?;
                    if opened == check.manifest {
                        Ok(())
                    } else {
                        Err(WriteError::ReadBack)
                    }
                }
            }
        })
    }
}

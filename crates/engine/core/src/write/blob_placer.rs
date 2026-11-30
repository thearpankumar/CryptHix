//! Places the nodes of the path index and the key table in the meta packs of a commit.

use crypthix_crypto::hash;
use crypthix_crypto::label::HashLabel;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::Epoch;

use crate::blob::{MetaKey, MetaKind, seal_meta_blob};
use crate::error::WriteError;
use crate::pack::LocKey;
use crate::table::BlobRef;
use crate::tree::node::{Child, encode_inner};
use crate::tree::{NodePlacer, sealed};
use crate::write::meta_packs::{Expect, MetaPacks, PackBlob};
use crate::write::pack_store::{Outputs, PackStore};

/// Seals each node of one tree and holds it for a meta pack. Its handle is the reference: these
/// trees' references name only the blob (FS-58).
pub(crate) struct BlobPlacer<'a, 's, 'w> {
    store: &'a PackStore<'s>,
    out: &'a mut Outputs,
    meta: &'a mut MetaPacks<'w>,
    kind: MetaKind,
    key: &'a MetaKey,
    epoch: Epoch,
    /// Where the log of stored nodes stood when this placer was made.
    mark: usize,
}

impl<'a, 's, 'w> BlobPlacer<'a, 's, 'w> {
    pub(crate) fn new(
        store: &'a PackStore<'s>,
        out: &'a mut Outputs,
        meta: &'a mut MetaPacks<'w>,
        kind: MetaKind,
        key: &'a MetaKey,
        epoch: Epoch,
    ) -> Self {
        let mark = out.nodes.mark();
        Self {
            store,
            out,
            meta,
            kind,
            key,
            epoch,
            mark,
        }
    }

    /// Seals a node, holds it for a meta pack and returns the reference.
    fn place(&mut self, cbor: &[u8]) -> Result<BlobRef, WriteError> {
        let sealed = seal_meta_blob(self.key, cbor)?;
        let blob_id = *sealed.blob_id();
        let reference = BlobRef::to_sealed(blob_id, sealed.sealed(), Some(self.epoch));
        self.meta.add(
            self.store,
            self.out,
            PackBlob {
                loc_key: LocKey::meta(self.kind.code(), &blob_id)?,
                blob_id,
                sealed: sealed.into_sealed(),
                expect: Expect::Node {
                    kind: self.kind,
                    plain_hash: hash::hash(HashLabel::Blob, cbor),
                },
            },
            true,
        )?;
        Ok(reference)
    }
}

impl sealed::Sealed for BlobPlacer<'_, '_, '_> {}

impl NodePlacer for BlobPlacer<'_, '_, '_> {
    type Ref = BlobRef;
    type Handle = BlobRef;

    fn cut_len(&self, handle: &BlobRef) -> Result<usize, FormatError> {
        crate::tree::TreeRef::cut_len(handle)
    }

    fn kept(&self, reference: &BlobRef) -> BlobRef {
        *reference
    }

    fn place_leaf(&mut self, cbor: &[u8]) -> Result<BlobRef, WriteError> {
        self.place(cbor)
    }

    fn encode_inner(
        &mut self,
        level: u8,
        children: &[Child<BlobRef>],
    ) -> Result<Vec<u8>, WriteError> {
        Ok(encode_inner(level, children)?)
    }

    fn parent_stub(&self) -> Option<BlobRef> {
        None
    }

    fn place_inner(&mut self, _level: u8, cbor: &[u8]) -> Result<BlobRef, WriteError> {
        self.place(cbor)
    }

    fn abandon(&mut self) {
        self.out.nodes.abandon_since(self.mark);
    }

    fn finish_root(&mut self, handle: BlobRef) -> Result<BlobRef, WriteError> {
        Ok(handle)
    }
}

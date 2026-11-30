//! The placer of the location tree and the pack table: nodes that share packs (FS-58).

use crypthix_crypto::cx_aead::OVERHEAD;
use crypthix_crypto::hash::{self};
use crypthix_crypto::label::HashLabel;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, PackId};

use crate::blob::{MetaKey, MetaKind, seal_meta_blob};
use crate::error::WriteError;
use crate::pack::LocKey;
use crate::table::{BlobRef, LocatedRef};
use crate::tree::node::encode_inner_by;
use crate::tree::{Child, NodePlacer};
use crate::write::meta_packs::{Expect, MetaPacks, PackBlob, Slot};
use crate::write::node_links::stub_located;
use crate::write::pack_store::{Outputs, PackStore};

/// What a parent keeps of a node it has placed: the blob and where it lies. The pack's record
/// is not here, since it exists only once the pack is written; it is looked up when a parent is
/// encoded, which happens after the pack has either been written (a full reference) or is the
/// parent's own (a short one).
#[derive(Clone, Debug)]
pub(crate) struct PlacedRef {
    reference: BlobRef,
    pack_id: PackId,
    offset: u64,
    length: u64,
}

/// Places the nodes of the location tree or the pack table in the packs of a [`MetaPacks`].
///
/// A leaf goes into the pack being filled. When a parent is encoded, the placer decides first
/// where the parent will lie: in the pack being filled if the parent in its short form (its
/// children there without a record) fits it, and then those children are written short;
/// otherwise the pack is written, so its record exists, and the parent opens the next pack with
/// every child in the full form. The bytes of a parent are fixed when it is sealed, so this is
/// decided before. The cut rule counts the full form either way ([`NodePlacer::cut_len`]).
pub(crate) struct LocatedPlacer<'a, 's, 'w> {
    store: &'a PackStore<'s>,
    out: &'a mut Outputs,
    meta: &'a mut MetaPacks<'w>,
    kind: MetaKind,
    key: &'a MetaKey,
    epoch: Epoch,
    /// Where the node being encoded will lie.
    parent: Option<Slot>,
}

impl<'a, 's, 'w> LocatedPlacer<'a, 's, 'w> {
    pub(crate) const fn new(
        store: &'a PackStore<'s>,
        out: &'a mut Outputs,
        meta: &'a mut MetaPacks<'w>,
        kind: MetaKind,
        key: &'a MetaKey,
        epoch: Epoch,
    ) -> Self {
        Self {
            store,
            out,
            meta,
            kind,
            key,
            epoch,
            parent: None,
        }
    }

    fn place(&mut self, cbor: &[u8], level: u8) -> Result<PlacedRef, WriteError> {
        let sealed = seal_meta_blob(self.key, cbor)?;
        let blob_id = *sealed.blob_id();
        let reference = BlobRef::to_sealed(blob_id, sealed.sealed(), Some(self.epoch));
        let length = sealed.sealed().len() as u64;
        let expect = Expect::Located {
            kind: self.kind,
            level,
            plain_hash: hash::hash(HashLabel::Blob, cbor),
        };
        let slot = self.meta.add(
            self.store,
            self.out,
            PackBlob {
                loc_key: LocKey::meta(self.kind.code(), &blob_id)?,
                blob_id,
                sealed: sealed.into_sealed(),
                expect,
            },
            false,
        )?;
        Ok(PlacedRef {
            reference,
            pack_id: slot.pack_id,
            offset: slot.offset,
            length,
        })
    }

    /// The node's CBOR with the children of `short_pack` written short and the others full.
    fn encode(
        &self,
        level: u8,
        children: &[Child<PlacedRef>],
        short_pack: Option<PackId>,
    ) -> Result<Vec<u8>, WriteError> {
        let mut fulls: Vec<Option<LocatedRef>> = Vec::with_capacity(children.len());
        for child in children {
            let placed = &child.reference;
            fulls.push(if Some(placed.pack_id) == short_pack {
                None
            } else {
                let record = self
                    .meta
                    .record_of(&placed.pack_id)
                    .ok_or(WriteError::Sequence)?;
                Some(LocatedRef::new(
                    placed.reference,
                    record.clone(),
                    placed.offset,
                    placed.length,
                ))
            });
        }
        Ok(encode_inner_by(
            level,
            children,
            |e, index, child| match &fulls[index] {
                Some(full) => full.write(e),
                None => crate::table::write_short(
                    &child.reference.reference,
                    child.reference.offset,
                    child.reference.length,
                    e,
                ),
            },
        )?)
    }
}

impl NodePlacer for LocatedPlacer<'_, '_, '_> {
    type Ref = LocatedRef;
    type Handle = PlacedRef;

    fn cut_len(&self, handle: &PlacedRef) -> Result<usize, FormatError> {
        let stub = stub_located(handle.pack_id, 0)?;
        LocatedRef::new(handle.reference, stub.record, 0, 0).cut_len()
    }

    fn place_leaf(&mut self, cbor: &[u8]) -> Result<PlacedRef, WriteError> {
        self.place(cbor, 0)
    }

    fn encode_inner(
        &mut self,
        level: u8,
        children: &[Child<PlacedRef>],
    ) -> Result<Vec<u8>, WriteError> {
        let open = self.meta.open_slot();
        let short = self.encode(level, children, open.map(|slot| slot.pack_id))?;
        if let Some(open) = open
            && self.meta.fits_open(short.len() + OVERHEAD)
        {
            self.parent = Some(open);
            return Ok(short);
        }
        // The parent does not fit the pack its children are in: write that pack, which makes its
        // record final, and let the parent open the next one with every child in the full form.
        let next = self.meta.close_open(self.store, self.out)?;
        self.parent = Some(next);
        self.encode(level, children, None)
    }

    fn parent_stub(&self) -> Option<LocatedRef> {
        let slot = self.parent?;
        stub_located(slot.pack_id, slot.offset).ok()
    }

    fn place_inner(&mut self, level: u8, cbor: &[u8]) -> Result<PlacedRef, WriteError> {
        let decided = self.parent.take().ok_or(WriteError::Sequence)?;
        let placed = self.place(cbor, level)?;
        if placed.pack_id != decided.pack_id || placed.offset != decided.offset {
            return Err(WriteError::Sequence);
        }
        Ok(placed)
    }

    fn finish_root(&mut self, handle: PlacedRef) -> Result<LocatedRef, WriteError> {
        self.meta.flush(self.store, self.out)?;
        let record = self
            .meta
            .record_of(&handle.pack_id)
            .ok_or(WriteError::Sequence)?
            .clone();
        Ok(LocatedRef::new(
            handle.reference,
            record,
            handle.offset,
            handle.length,
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crypthix_crypto::sign::VerifyingKey;
    use crypthix_testkit::MemoryBackend;
    use crypthix_types::id::DeviceId;

    use super::*;
    use crate::table::test_support::epoch;
    use crate::table::{LocationEntry, PackRecord};
    use crate::tree::NodeLimits;
    use crate::tree::node::{Body, Node};
    use crate::tree::test_support::ring;
    use crate::write::limits::WriterLimits;

    fn verifying() -> VerifyingKey {
        crypthix_crypto::sign::SigningKey::from_seed(&[8; 32])
            .expect("seed")
            .verifying_key()
    }

    fn outputs() -> Outputs {
        Outputs {
            records: Vec::new(),
            locations: BTreeMap::new(),
            next_seq: 1,
        }
    }

    fn meta(ring: &crate::table::EpochKeyring, class: u8) -> MetaPacks<'_> {
        let limits = WriterLimits {
            meta_pack_class: class,
            ..WriterLimits::DEFAULT
        };
        let mut meta = MetaPacks::new(
            limits,
            ring,
            epoch(2),
            verifying(),
            DeviceId::try_from_bytes([8; 16]).expect("non-zero"),
        );
        meta.release();
        meta
    }

    fn children(a: &PlacedRef, b: &PlacedRef) -> Vec<Child<PlacedRef>> {
        vec![
            Child {
                first_key: vec![1],
                reference: a.clone(),
                count: 5,
            },
            Child {
                first_key: vec![2],
                reference: b.clone(),
                count: 5,
            },
        ]
    }

    /// Two leaves of 100,000 and `second` sealed bytes in a class 18 pack, then a parent.
    /// Returns whether the parent joined its children's pack, the parent's bytes and the pack
    /// records written.
    fn parent_after(second: usize) -> (bool, Vec<u8>, Vec<PackRecord>) {
        let ring = ring();
        let backend = MemoryBackend::new();
        let store = PackStore {
            backend: &backend,
            ring: &ring,
            epoch: epoch(2),
        };
        let mut out = outputs();
        let mut meta = meta(&ring, 18);
        let key = ring
            .get(epoch(2))
            .expect("epoch")
            .meta_key(MetaKind::Location)
            .expect("key");
        let mut placer = LocatedPlacer::new(
            &store,
            &mut out,
            &mut meta,
            MetaKind::Location,
            key,
            epoch(2),
        );
        let a = placer
            .place_leaf(&vec![7; 100_000 - OVERHEAD])
            .expect("places");
        let b = placer
            .place_leaf(&vec![8; second - OVERHEAD])
            .expect("places");
        let list = children(&a, &b);
        let bytes = placer.encode_inner(1, &list).expect("encodes");
        let parent = placer.parent.expect("decided");
        let joined = parent.pack_id == a.pack_id;
        // The bytes decode as a reader of the node at that place would read them.
        let stub = placer.parent_stub().expect("stub");
        let node = Node::<LocationEntry, LocatedRef>::decode_under(
            &bytes,
            1,
            NodeLimits::FORMAT_0,
            Some(&stub),
        )
        .expect("decodes");
        let Body::Inner(read) = node.body else {
            panic!("inner")
        };
        if joined {
            assert!(
                read.iter().all(|c| c.reference.record.pack_id == a.pack_id),
                "short children"
            );
            assert!(
                placer.meta.record_of(&a.pack_id).is_none(),
                "the pack is still open"
            );
        } else {
            assert!(
                placer.meta.record_of(&a.pack_id).is_some(),
                "the pack was written first"
            );
            assert!(read.iter().all(|c| c.reference.record.pack_hash
                == placer.meta.record_of(&a.pack_id).expect("record").pack_hash));
        }
        let parent_placed = placer.place_inner(1, &bytes).expect("places");
        let root = placer.finish_root(parent_placed).expect("root");
        assert_eq!(root.offset, parent.offset);
        (joined, bytes, out.records.clone())
    }

    #[test]
    fn a_parent_joins_its_children_when_it_fits_the_pack_to_the_byte_and_not_one_byte_later() {
        // The sealed parent in its short form is P + 72 bytes; the second leaf is sized so that
        // the pack with the parent and a header of three entries is exactly 2^18.
        let (_, short, _) = parent_after(100_000);
        let parent_sealed = short.len() + OVERHEAD;
        let exact = (1usize << 18) - 4 - 4096 - 100_000 - parent_sealed;
        let (joined, bytes, records) = parent_after(exact);
        assert!(joined, "exactly full");
        assert_eq!(
            bytes.len(),
            short.len(),
            "the length of the short form, whatever the second leaf"
        );
        assert_eq!(records.len(), 1, "one pack holds the leaves and the parent");
        assert_eq!(records[0].size_class, 18);
        let (joined, full, records) = parent_after(exact + 1);
        assert!(!joined, "one byte over");
        assert!(full.len() > short.len(), "the full form carries a record");
        assert_eq!(records.len(), 2, "the leaves' pack, then the parent's");
        // The same, a byte under.
        assert!(parent_after(exact - 1).0);
    }
}

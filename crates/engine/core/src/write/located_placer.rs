//! The placer of the location tree and the pack table: nodes that share packs (FS-58).

use crypthix_crypto::cx_aead::OVERHEAD;
use crypthix_crypto::hash::{self};
use crypthix_crypto::label::HashLabel;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, PackId};

use crate::blob::{MetaKey, MetaKind, seal_meta_blob};
use crate::error::WriteError;
use crate::pack::LocKey;
use crate::table::{BlobRef, LocatedRef, PackRecord};
use crate::tree::node::encode_inner_by;
use crate::tree::sealed;
use crate::tree::{Child, NodePlacer};
use crate::write::meta_packs::{Expect, MetaPacks, PackBlob, Slot};
use crate::write::node_links::{WRITER_SHARDS, stub_located, stub_located_with};
use crate::write::pack_store::{Outputs, PackStore};

/// What a parent keeps of a node it has placed: the blob and where it lies. For a node this
/// commit stored, the pack's record is not here, since it exists only once the pack is written;
/// it is looked up when a parent is encoded, which happens after the pack has either been
/// written (a full reference) or is the parent's own (a short one). For a node kept from the
/// base root's tree (part 7d2) the record is known and comes with it.
#[derive(Clone, Debug)]
pub(crate) struct PlacedRef {
    reference: BlobRef,
    pack_id: PackId,
    offset: u64,
    length: u64,
    /// The record of the pack, for a kept node.
    kept: Option<PackRecord>,
}

impl PlacedRef {
    /// A node of the base root's tree that a new parent keeps as it is, as a reader resolved it:
    /// a full reference (a child that its old parent wrote short was resolved with that parent's
    /// record). The new parent writes it short if the new parent lies in the same pack and full
    /// otherwise, with this record, which must equal the pack table's (FS-58).
    pub(crate) fn kept(reference: LocatedRef) -> Self {
        Self {
            pack_id: reference.record.pack_id,
            offset: reference.offset,
            length: reference.length,
            reference: reference.reference,
            kept: Some(reference.record),
        }
    }

    /// How many shard IDs the record of the child's pack lists: the cut rule counts the record
    /// as it is (FS-95 item 2). A pack this commit writes has the format 0 writer's one shard.
    fn shards(&self) -> usize {
        self.kept
            .as_ref()
            .map_or(WRITER_SHARDS, |record| record.shard_ids.len())
    }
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
    /// Where the log of stored nodes stood when this placer was made.
    mark: usize,
}

impl<'a, 's, 'w> LocatedPlacer<'a, 's, 'w> {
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
            parent: None,
            mark,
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
            kept: None,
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
                let record = match &placed.kept {
                    Some(record) => record,
                    None => self
                        .meta
                        .record_of(self.out, &placed.pack_id)
                        .ok_or(WriteError::Sequence)?,
                };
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

impl sealed::Sealed for LocatedPlacer<'_, '_, '_> {}

impl NodePlacer for LocatedPlacer<'_, '_, '_> {
    type Ref = LocatedRef;
    type Handle = PlacedRef;

    fn cut_len(&self, handle: &PlacedRef) -> Result<usize, FormatError> {
        // A kept child counts by its own record, k and m included; a child this commit
        // writes by the format 0 writer's pack, whose record has one shard.
        if let Some(record) = &handle.kept {
            return LocatedRef::new(handle.reference, record.clone(), 0, 0).cut_len();
        }
        let stub = stub_located_with(handle.pack_id, 0, handle.shards())?;
        LocatedRef::new(handle.reference, stub.record, 0, 0).cut_len()
    }

    fn kept(&self, reference: &LocatedRef) -> PlacedRef {
        PlacedRef::kept(reference.clone())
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

    fn abandon(&mut self) {
        self.out.nodes.abandon_since(self.mark);
    }

    fn finish_root(&mut self, handle: PlacedRef) -> Result<LocatedRef, WriteError> {
        self.meta.flush(self.store, self.out)?;
        // A kept root has its record; one this commit stored has it now, its pack being written.
        let record = match handle.kept {
            Some(record) => record,
            None => self
                .meta
                .record_of(self.out, &handle.pack_id)
                .ok_or(WriteError::Sequence)?
                .clone(),
        };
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
    use proptest::prelude::*;

    use super::*;
    use crate::table::test_support::epoch;
    use crate::table::{LocationEntry, PackRecord};
    use crate::tree::NodeLimits;
    use crate::tree::node::{Body, Node, encode_inner_by};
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
            nodes: crate::write::pack_store::StoredNodes::default(),
            next_seq: 1,
            room: u64::MAX,
            byte_room: u64::MAX,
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
                placer.meta.record_of(placer.out, &a.pack_id).is_none(),
                "the pack is still open"
            );
        } else {
            assert!(
                placer.meta.record_of(placer.out, &a.pack_id).is_some(),
                "the pack was written first"
            );
            assert!(read.iter().all(|c| {
                c.reference.record.pack_hash
                    == placer
                        .meta
                        .record_of(placer.out, &a.pack_id)
                        .expect("record")
                        .pack_hash
            }));
        }
        let parent_placed = placer.place_inner(1, &bytes).expect("places");
        let root = placer.finish_root(parent_placed).expect("root");
        assert_eq!(root.offset, parent.offset);
        (joined, bytes, out.records.clone())
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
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

    /// A node of the base root's tree in another pack, as a reader resolved it: a full
    /// reference whose record lists `shards` shard IDs.
    fn kept_child(shards: usize) -> LocatedRef {
        let mut full = crate::table::test_support::located(9);
        full.record.pack_id = pack_id(99);
        full.record.m = u8::try_from(shards - 1).expect("small");
        full.record.shard_ids = (0..shards)
            .map(|n| {
                crypthix_types::id::ShardId::try_from_bytes(
                    [u8::try_from(n % 250 + 1).expect("n"); 32],
                )
                .expect("non-zero")
            })
            .collect();
        full.offset = 1_000;
        full.length = 700;
        full
    }

    #[test]
    fn a_kept_child_is_counted_by_the_length_of_its_own_record() {
        // k = 30 and m = 30 are two bytes each, where a stub of k = 1 and m = n - 1
        // counted one byte for k, so the placer was a byte short.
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
        let placer = LocatedPlacer::new(
            &store,
            &mut out,
            &mut meta,
            MetaKind::Location,
            key,
            epoch(2),
        );
        let mut kept = kept_child(60);
        kept.record.k = 30;
        kept.record.m = 30;
        let counted = placer
            .cut_len(&PlacedRef::kept(kept.clone()))
            .expect("counts");
        assert_eq!(counted, kept.cut_len().expect("counts"));
    }

    #[test]
    fn the_cut_rule_counts_the_record_of_a_child_as_it_is_and_the_node_never_exceeds_it() {
        // The case of part 7d1: with more than one shard (E9, or a kept child of
        // another pack) the record is wider, and the cut rule counts it as it is.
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
        let new = placer.place_leaf(&[7; 300]).expect("places");
        let one = PlacedRef::kept(kept_child(1));
        let many = PlacedRef::kept(kept_child(255));
        // Counted: a located ref with its record as it is, 34 bytes more for each shard, one
        // more for the longer array head and one for `m` of 254.
        let one_len = placer.cut_len(&one).expect("counts");
        assert_eq!(
            placer.cut_len(&many).expect("counts") - one_len,
            254 * 34 + 2
        );
        // A child this commit stored has the writer's one shard.
        assert_eq!(placer.cut_len(&new).expect("counts"), one_len);
        // The node with a new child (short) and a kept one (full): it takes no more than the
        // children were counted at.
        let list = vec![
            Child {
                first_key: vec![1],
                reference: new.clone(),
                count: 5,
            },
            Child {
                first_key: vec![2],
                reference: many.clone(),
                count: 5,
            },
        ];
        let bytes = placer.encode_inner(1, &list).expect("encodes");
        let counted: usize = list
            .iter()
            .map(|c| {
                crate::tree::node::child_len_with(
                    c.first_key.len(),
                    c.count,
                    placer.cut_len(&c.reference).expect("counts"),
                )
                .expect("len")
            })
            .sum();
        assert!(
            bytes.len() <= 4 + 1 + counted,
            "{} > {counted}",
            bytes.len()
        );
        // The kept child is written full, with its own record, and resolves to it; the new one
        // is short and resolves against the parent's pack.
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
        assert_eq!(read[1].reference, kept_child(255));
        assert_eq!(read[0].reference.record.pack_id, new.pack_id);
    }

    #[test]
    fn a_kept_child_is_written_short_only_when_the_new_parent_lies_in_its_pack() {
        // The conversion rule for edits: a kept child whose pack is the new parent's is short
        // and any other is full, the same child either way.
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
        let placer = LocatedPlacer::new(
            &store,
            &mut out,
            &mut meta,
            MetaKind::Location,
            key,
            epoch(2),
        );
        let kept = PlacedRef::kept(kept_child(1));
        let list = vec![Child {
            first_key: vec![1],
            reference: kept.clone(),
            count: 5,
        }];
        let full = placer.encode(1, &list, None).expect("encodes");
        let short = placer
            .encode(1, &list, Some(kept.pack_id))
            .expect("encodes");
        assert!(short.len() < full.len());
        // Read under a parent of its own pack the short one resolves to the same full reference.
        let parent = stub_located_with(kept.pack_id, 5_000, 1).expect("stub");
        let read = |bytes: &[u8], parent: Option<&LocatedRef>| {
            Node::<LocationEntry, LocatedRef>::decode_under(bytes, 1, NodeLimits::FORMAT_0, parent)
        };
        let Body::Inner(from_short) = read(&short, Some(&parent)).expect("reads").body else {
            panic!("inner")
        };
        let Body::Inner(from_full) = read(&full, None).expect("reads").body else {
            panic!("inner")
        };
        assert_eq!(
            from_short[0].reference.offset,
            from_full[0].reference.offset
        );
        assert_eq!(
            from_short[0].reference.reference,
            from_full[0].reference.reference
        );
        assert_eq!(
            from_short[0].reference.record.pack_id,
            from_full[0].reference.record.pack_id
        );
        // The short form has no meaning without its parent.
        assert!(read(&short, None).is_err());
    }

    // ---- trees that span many packs, built by the real writer and read by the real reader ----

    use crypthix_types::backend::ReadMode;
    use crypthix_types::id::PackId;

    use crate::pack::PackKind;
    use crate::table::test_support::{pack_id, record};
    use crate::table::{BackendShards, LocatedSource, PackReader, PackTable};
    use crate::tree::{TreeEntry, TreeReader, TreeWriter};

    fn location_entry(n: u32) -> LocationEntry {
        let blob_id = crypthix_types::id::BlobId::try_from_bytes({
            let mut id = [3u8; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            id
        })
        .expect("non-zero");
        LocationEntry {
            loc_key: LocKey::meta(MetaKind::KeyTable.code(), &blob_id).expect("key"),
            pack_id: pack_id(u8::try_from(n % 200 + 1).expect("small")),
        }
    }

    /// What a build of a tree of `entries` stored.
    struct Built {
        backend: MemoryBackend,
        ring: crate::table::EpochKeyring,
        root: crate::tree::TreeRoot<LocatedRef>,
        records: Vec<PackRecord>,
        forms: (usize, usize),
        peak: usize,
    }

    fn build_locations(entries: &[LocationEntry], fanout: usize, class: u8) -> Built {
        let ring = ring();
        let backend = MemoryBackend::new();
        let store = PackStore {
            backend: &backend,
            ring: &ring,
            epoch: epoch(2),
        };
        let mut out = outputs();
        let mut meta = meta(&ring, class);
        let key = ring
            .get(epoch(2))
            .expect("epoch")
            .meta_key(MetaKind::Location)
            .expect("key");
        let placer = LocatedPlacer::new(
            &store,
            &mut out,
            &mut meta,
            MetaKind::Location,
            key,
            epoch(2),
        );
        let seen = Seen::default();
        let mut writer = TreeWriter::<LocationEntry, LocatedRef, _>::with_limits(
            Probe {
                inner: placer,
                seen: &seen,
            },
            key.split_key(),
            NodeLimits::sized(fanout, 1 << 21),
        );
        for entry in entries {
            writer.push(entry.clone()).expect("pushes");
        }
        let root = writer.finish().expect("finishes");
        let records = out.records.clone();
        Built {
            backend,
            ring,
            root,
            records,
            forms: (seen.shorts.get(), seen.fulls.get()),
            peak: seen.peak.get(),
        }
    }

    fn read_locations(built: &Built, fanout: usize) -> Vec<LocationEntry> {
        let table = PackTable::from_records(built.records.clone()).expect("a table");
        let packs = PackReader::new(
            &built.ring,
            BackendShards::new(&built.backend, ReadMode::Uncached),
        );
        let source = LocatedSource::new(packs, MetaKind::Location, Some(&table));
        let mut tree = TreeReader::<LocationEntry, LocatedRef, _>::with_limits(
            built.root.clone(),
            &built.ring,
            source,
            NodeLimits::sized(fanout, 1 << 21),
        )
        .expect("opens");
        tree.iter().map(|entry| entry.expect("reads")).collect()
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_location_tree_of_many_packs_reads_back_equal_and_holds_one_pack_while_it_is_built() {
        let mut entries: Vec<LocationEntry> = (0..6_000).map(location_entry).collect();
        entries.sort_by(|a, b| a.key().cmp(&b.key()));
        let built = build_locations(&entries, 6, 18);
        assert!(built.records.len() >= 3, "{} packs", built.records.len());
        assert!(built.root.level >= 4, "level {}", built.root.level);
        assert_eq!(built.root.count, 6_000);
        for record in &built.records {
            assert!(record.size_class <= 18);
            assert_eq!(record.pack_kind, PackKind::Meta);
        }
        // Memory: the sealed bytes of the packs not yet written never pass one pack of the class
        // (the pack being filled, and the full one for a moment), whatever the size of the tree.
        assert!(built.peak <= 2 << 18, "{} bytes held", built.peak);
        assert_eq!(read_locations(&built, 6), entries);
        assert!(built.forms.0 > 0 && built.forms.1 > 0, "{:?}", built.forms);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_tree_of_many_packs_has_short_and_full_children_and_both_resolve() {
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
        let mut entries: Vec<LocationEntry> = (0..3_000).map(location_entry).collect();
        entries.sort_by(|a, b| a.key().cmp(&b.key()));
        let placer = LocatedPlacer::new(
            &store,
            &mut out,
            &mut meta,
            MetaKind::Location,
            key,
            epoch(2),
        );
        let seen = Seen::default();
        let mut writer = TreeWriter::<LocationEntry, LocatedRef, _>::with_limits(
            Probe {
                inner: placer,
                seen: &seen,
            },
            key.split_key(),
            NodeLimits::sized(6, 1 << 21),
        );
        for entry in &entries {
            writer.push(entry.clone()).expect("pushes");
        }
        writer.finish().expect("finishes");
        let (short, full) = (seen.shorts.get(), seen.fulls.get());
        assert!(short > 0 && full > 0, "short {short}, full {full}");
        assert!(
            short > full,
            "most children share their parent's pack: {short} against {full}"
        );
    }

    /// What a [`Probe`] saw, read after the writer is done.
    #[derive(Default)]
    struct Seen {
        shorts: std::cell::Cell<usize>,
        fulls: std::cell::Cell<usize>,
        peak: std::cell::Cell<usize>,
    }

    /// Forwards to a placer and records, from outside it, how many children were written short
    /// and full (short exactly when the child lies in the pack the parent was decided into) and
    /// the most bytes the packs being filled held.
    struct Probe<'c, 'a, 's, 'w> {
        inner: LocatedPlacer<'a, 's, 'w>,
        seen: &'c Seen,
    }

    impl Probe<'_, '_, '_, '_> {
        fn sample(&self) {
            let held = self.inner.meta.held_bytes();
            self.seen.peak.set(self.seen.peak.get().max(held));
        }
    }

    impl sealed::Sealed for Probe<'_, '_, '_, '_> {}

    impl NodePlacer for Probe<'_, '_, '_, '_> {
        type Ref = LocatedRef;
        type Handle = PlacedRef;
        fn cut_len(&self, h: &PlacedRef) -> Result<usize, FormatError> {
            self.inner.cut_len(h)
        }
        fn kept(&self, reference: &LocatedRef) -> PlacedRef {
            self.inner.kept(reference)
        }
        fn place_leaf(&mut self, cbor: &[u8]) -> Result<PlacedRef, WriteError> {
            let placed = self.inner.place_leaf(cbor);
            self.sample();
            placed
        }
        fn encode_inner(
            &mut self,
            level: u8,
            c: &[Child<PlacedRef>],
        ) -> Result<Vec<u8>, WriteError> {
            let bytes = self.inner.encode_inner(level, c)?;
            let parent = self.inner.parent.expect("decided").pack_id;
            let shorts = c.iter().filter(|h| h.reference.pack_id == parent).count();
            self.seen.shorts.set(self.seen.shorts.get() + shorts);
            self.seen
                .fulls
                .set(self.seen.fulls.get() + c.len() - shorts);
            Ok(bytes)
        }
        fn parent_stub(&self) -> Option<LocatedRef> {
            self.inner.parent_stub()
        }
        fn place_inner(&mut self, level: u8, cbor: &[u8]) -> Result<PlacedRef, WriteError> {
            let placed = self.inner.place_inner(level, cbor);
            self.sample();
            placed
        }
        fn finish_root(&mut self, h: PlacedRef) -> Result<LocatedRef, WriteError> {
            self.inner.finish_root(h)
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_pack_table_of_many_packs_is_built_in_packs_of_its_own_and_reads_back_equal() {
        let ring = ring();
        let backend = MemoryBackend::new();
        let store = PackStore {
            backend: &backend,
            ring: &ring,
            epoch: epoch(2),
        };
        let mut out = outputs();
        let mut own = meta(&ring, 18);
        let key = ring
            .get(epoch(2))
            .expect("epoch")
            .meta_key(MetaKind::PackTable)
            .expect("key");
        let records: Vec<PackRecord> = (1..=2_500u32)
            .map(|n| {
                let mut r = record(u8::try_from(n % 250 + 1).expect("small"), u64::from(n));
                let mut id = [1u8; 16];
                id[..4].copy_from_slice(&n.to_be_bytes());
                r.pack_id = PackId::try_from_bytes(id).expect("non-zero");
                r
            })
            .collect();
        PackTable::from_records(records.clone()).expect("table");
        let placer = LocatedPlacer::new(
            &store,
            &mut out,
            &mut own,
            MetaKind::PackTable,
            key,
            epoch(2),
        );
        let mut writer = TreeWriter::<PackRecord, LocatedRef, _>::with_limits(
            placer,
            key.split_key(),
            NodeLimits::sized(6, 1 << 21),
        );
        for record in &records {
            writer.push(record.clone()).expect("pushes");
        }
        let root = writer.finish().expect("finishes");
        assert!(
            out.records.len() >= 3,
            "{} packs of its own",
            out.records.len()
        );
        let packs = PackReader::new(&ring, BackendShards::new(&backend, ReadMode::Uncached));
        let source = LocatedSource::new(packs, MetaKind::PackTable, None);
        let mut tree = TreeReader::<PackRecord, LocatedRef, _>::with_limits(
            root,
            &ring,
            source,
            NodeLimits::sized(6, 1 << 21),
        )
        .expect("opens");
        let read: Vec<PackRecord> = tree.iter().map(|r| r.expect("reads")).collect();
        assert_eq!(read, records);
    }

    /// The cases of a run: `PROPTEST_CASES` as for every property test (the deep run sets 4096),
    /// and `default` without it, since one case builds trees of hundreds of nodes in debug code.
    fn cases(default: u32) -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(default)
    }

    /// The tree of `built` with `changes` applied, written again through a placer of its own
    /// over the same store (what a commit with a base does for the location tree): the new
    /// packs are added to the records of the old ones.
    fn rebuild_locations(
        built: Built,
        changes: BTreeMap<Vec<u8>, Option<LocationEntry>>,
        fanout: usize,
        class: u8,
    ) -> Built {
        change_locations(built, changes, fanout, class, false)
    }

    /// As [`rebuild_locations`], or with `edit` by an edit, which keeps the nodes of the base
    /// tree that the changes do not touch (part 7d2).
    fn change_locations(
        built: Built,
        changes: BTreeMap<Vec<u8>, Option<LocationEntry>>,
        fanout: usize,
        class: u8,
        edit: bool,
    ) -> Built {
        let store = PackStore {
            backend: &built.backend,
            ring: &built.ring,
            epoch: epoch(2),
        };
        let mut out = outputs();
        out.next_seq = built.records.len() as u64 + 1;
        let mut meta = meta(&built.ring, class);
        let key = built
            .ring
            .get(epoch(2))
            .expect("epoch")
            .meta_key(MetaKind::Location)
            .expect("key");
        let limits = NodeLimits::sized(fanout, 1 << 21);
        let table = PackTable::from_records(built.records.clone()).expect("a table");
        let packs = PackReader::new(
            &built.ring,
            BackendShards::new(&built.backend, ReadMode::Uncached),
        );
        let source = LocatedSource::new(packs, MetaKind::Location, Some(&table));
        let mut old = TreeReader::<LocationEntry, LocatedRef, _>::with_limits(
            built.root.clone(),
            &built.ring,
            source,
            limits,
        )
        .expect("opens");
        let placer = LocatedPlacer::new(
            &store,
            &mut out,
            &mut meta,
            MetaKind::Location,
            key,
            epoch(2),
        );
        let root = if edit {
            crate::tree::edit::edit_with(
                &mut old,
                changes,
                placer,
                key.split_key(),
                limits,
                epoch(2),
            )
            .expect("edits")
        } else {
            crate::tree::rebuild_with_limits(&mut old, changes, placer, key.split_key(), limits)
                .expect("rebuilds")
        };
        let mut records = built.records.clone();
        records.extend(out.records.iter().cloned());
        Built {
            root,
            records,
            ..built
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: cases(24), ..ProptestConfig::default() })]

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn any_location_tree_over_small_packs_and_nodes_reads_back_as_the_model(
            count in 1u32..700,
            fanout in 2usize..9,
            spread in 1u32..50,
        ) {
            let mut entries: Vec<LocationEntry> =
                (0..count).map(|n| location_entry(n * spread)).collect();
            entries.sort_by(|a, b| a.key().cmp(&b.key()));
            entries.dedup_by(|a, b| a.key() == b.key());
            let built = build_locations(&entries, fanout, 18);
            prop_assert!(built.peak <= 2 << 18);
            prop_assert_eq!(read_locations(&built, fanout), entries);
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_location_tree_rebuilt_over_its_base_reads_as_the_model_and_as_a_fresh_build(
            count in 1u32..500,
            fanout in 2usize..9,
            // Keys to add or replace, and indexes of the old entries to remove.
            adds in proptest::collection::vec(0u32..2_000, 0..60),
            removes in proptest::collection::vec(0usize..500, 0..60),
        ) {
            let mut model: BTreeMap<Vec<u8>, LocationEntry> = (0..count)
                .map(|n| location_entry(n * 3))
                .map(|e| (e.key().into_owned(), e))
                .collect();
            let first: Vec<LocationEntry> = model.values().cloned().collect();
            let base = build_locations(&first, fanout, 18);
            let mut changes: BTreeMap<Vec<u8>, Option<LocationEntry>> = BTreeMap::new();
            for n in adds {
                let entry = location_entry(n);
                changes.insert(entry.key().into_owned(), Some(entry));
            }
            let keys: Vec<Vec<u8>> = model.keys().cloned().collect();
            for at in removes {
                if let Some(key) = keys.get(at % keys.len()) {
                    changes.insert(key.clone(), None);
                }
            }
            for (key, change) in &changes {
                match change {
                    Some(entry) => { model.insert(key.clone(), entry.clone()); }
                    None => { model.remove(key); }
                }
            }
            let expected: Vec<LocationEntry> = model.values().cloned().collect();
            let rebuilt = rebuild_locations(base, changes, fanout, 18);
            prop_assert_eq!(read_locations(&rebuilt, fanout), expected.clone());
            // The same content gives a tree of the same shape whatever its history.
            let fresh = build_locations(&expected, fanout, 18);
            prop_assert_eq!((rebuilt.root.level, rebuilt.root.count), (fresh.root.level, fresh.root.count));
        }

        /// Edits one after another over small packs and nodes: kept children are written short
        /// or full as the new parent's pack says, and every tree reads as the model and has the
        /// shape of a build from nothing.
        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn a_location_tree_edited_again_and_again_reads_as_the_model_and_as_a_fresh_build(
            count in 1u32..400,
            fanout in 2usize..9,
            rounds in proptest::collection::vec(
                (proptest::collection::vec(0u32..1_500, 0..40),
                 proptest::collection::vec(0usize..400, 0..40)),
                1..5,
            ),
        ) {
            let mut model: BTreeMap<Vec<u8>, LocationEntry> = (0..count)
                .map(|n| location_entry(n * 3))
                .map(|e| (e.key().into_owned(), e))
                .collect();
            let first: Vec<LocationEntry> = model.values().cloned().collect();
            let mut built = build_locations(&first, fanout, 18);
            for (adds, removes) in rounds {
                let mut changes: BTreeMap<Vec<u8>, Option<LocationEntry>> = BTreeMap::new();
                for n in adds {
                    let entry = location_entry(n);
                    changes.insert(entry.key().into_owned(), Some(entry));
                }
                let keys: Vec<Vec<u8>> = model.keys().cloned().collect();
                for at in removes {
                    if let Some(key) = keys.get(at % keys.len().max(1)) {
                        changes.insert(key.clone(), None);
                    }
                }
                for (key, change) in &changes {
                    match change {
                        Some(entry) => { model.insert(key.clone(), entry.clone()); }
                        None => { model.remove(key); }
                    }
                }
                built = change_locations(built, changes, fanout, 18, true);
                let expected: Vec<LocationEntry> = model.values().cloned().collect();
                prop_assert_eq!(read_locations(&built, fanout), expected.clone());
                let fresh = build_locations(&expected, fanout, 18);
                prop_assert_eq!(
                    (built.root.level, built.root.count),
                    (fresh.root.level, fresh.root.count)
                );
            }
        }

        #[test]
        #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
        fn any_pack_table_over_small_packs_and_nodes_reads_back_as_the_model(
            count in 1u32..400,
            fanout in 2usize..9,
        ) {
            let ring = ring();
            let backend = MemoryBackend::new();
            let store = PackStore { backend: &backend, ring: &ring, epoch: epoch(2) };
            let mut out = outputs();
            let mut own = meta(&ring, 18);
            let key = ring.get(epoch(2)).expect("epoch").meta_key(MetaKind::PackTable).expect("key");
            let records: Vec<PackRecord> = (1..=count)
                .map(|n| {
                    let mut r = record(u8::try_from(n % 250 + 1).expect("small"), u64::from(n));
                    let mut id = [1u8; 16];
                    id[..4].copy_from_slice(&n.to_be_bytes());
                    r.pack_id = PackId::try_from_bytes(id).expect("non-zero");
                    r
                })
                .collect();
            let placer = LocatedPlacer::new(&store, &mut out, &mut own, MetaKind::PackTable, key, epoch(2));
            let mut writer = TreeWriter::<PackRecord, LocatedRef, _>::with_limits(
                placer,
                key.split_key(),
                NodeLimits::sized(fanout, 1 << 21),
            );
            for record in &records {
                writer.push(record.clone()).expect("pushes");
            }
            let root = writer.finish().expect("finishes");
            let packs = PackReader::new(&ring, BackendShards::new(&backend, ReadMode::Uncached));
            let source = LocatedSource::new(packs, MetaKind::PackTable, None);
            let mut tree = TreeReader::<PackRecord, LocatedRef, _>::with_limits(
                root,
                &ring,
                source,
                NodeLimits::sized(fanout, 1 << 21),
            )
            .expect("opens");
            let read: Vec<PackRecord> = tree.iter().map(|r| r.expect("reads")).collect();
            prop_assert_eq!(read, records);
        }
    }

    /// FS-88 with short references: the read-back of a pack opens each node and checks the
    /// children that lie in the pack against the pack as it was read.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn the_read_back_of_a_pack_refuses_a_node_whose_short_child_is_not_as_it_says() {
        for lie in [
            "offset",
            "length",
            "hash",
            "hash of the same blob",
            "id",
            "after",
        ] {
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
            let a = placer.place_leaf(&[7; 300]).expect("places");
            let b = placer.place_leaf(&[8; 400]).expect("places");
            let list = children(&a, &b);
            let good = placer.encode_inner(1, &list).expect("encodes");
            // The same node with the second child's short reference lying.
            let mut liar = b.clone();
            match lie {
                "offset" => liar.offset -= 1,
                "length" => liar.length -= 1,
                "hash" => liar.reference = a.reference,
                "hash of the same blob" => {
                    liar.reference = BlobRef::new(
                        b.reference.blob_id,
                        a.reference.blob_hash,
                        b.reference.epoch,
                    );
                }
                "id" => {
                    liar.reference = BlobRef::new(
                        a.reference.blob_id,
                        b.reference.blob_hash,
                        a.reference.epoch,
                    );
                }
                _ => {}
            }
            let bad_children = children(&a, &liar);
            let bytes = if lie == "after" {
                // A child that lies after its parent: the parent is placed first in a pack of
                // its own order by naming the place after itself.
                let mut after = b.clone();
                after.offset = placer.parent.expect("decided").offset;
                encode_inner_by(1, &children(&a, &after), |e, _, child| {
                    crate::table::write_short(
                        &child.reference.reference,
                        child.reference.offset,
                        child.reference.length,
                        e,
                    )
                })
                .expect("encodes")
            } else {
                encode_inner_by(1, &bad_children, |e, _, child| {
                    crate::table::write_short(
                        &child.reference.reference,
                        child.reference.offset,
                        child.reference.length,
                        e,
                    )
                })
                .expect("encodes")
            };
            assert_ne!(bytes, good, "{lie}");
            let parent_ref = placer.place_inner(1, &bytes).expect("places");
            let result = placer.finish_root(parent_ref);
            let expected = if lie == "after" {
                WriteError::Format(FormatError::Layout)
            } else {
                WriteError::ReadBack
            };
            assert_eq!(result.map(|_| ()), Err(expected), "{lie}");
        }
    }

    /// The placer stores a parent exactly where it decided before the bytes were fixed: bytes
    /// that are not the ones it was asked about, and so do not fit there, are refused.
    #[test]
    #[cfg_attr(miri, ignore = "slow under Miri (see long-checks.yml)")]
    fn a_parent_is_stored_where_it_was_decided_or_not_at_all() {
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
        let a = placer.place_leaf(&[7; 300]).expect("places");
        let b = placer.place_leaf(&[8; 400]).expect("places");
        placer.encode_inner(1, &children(&a, &b)).expect("encodes");
        assert!(
            placer.parent.is_some_and(|slot| slot.pack_id == a.pack_id),
            "joins"
        );
        // Bytes far larger than the ones encoded do not fit the pack: they would land elsewhere.
        assert_eq!(
            placer.place_inner(1, &vec![1; 300_000]).map(|_| ()),
            Err(WriteError::Sequence)
        );
        // With nothing decided, nothing is stored.
        assert_eq!(
            placer.place_inner(1, &[1; 100]).map(|_| ()),
            Err(WriteError::Sequence)
        );
    }
}

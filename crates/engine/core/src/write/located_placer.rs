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
    /// How many children were written short and full, for the tests.
    #[cfg(test)]
    pub(crate) forms: (usize, usize),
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
            #[cfg(test)]
            forms: (0, 0),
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
            #[cfg(test)]
            {
                let shorts = children
                    .iter()
                    .filter(|child| child.reference.pack_id == open.pack_id)
                    .count();
                self.forms.0 += shorts;
                self.forms.1 += children.len() - shorts;
            }
            return Ok(short);
        }
        // The parent does not fit the pack its children are in: write that pack, which makes its
        // record final, and let the parent open the next one with every child in the full form.
        let next = self.meta.close_open(self.store, self.out)?;
        self.parent = Some(next);
        #[cfg(test)]
        {
            self.forms.1 += children.len();
        }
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
        let mut writer = TreeWriter::<LocationEntry, LocatedRef, _>::with_limits(
            placer,
            key.split_key(),
            NodeLimits::sized(fanout, 1 << 21),
        );
        for entry in entries {
            writer.push(entry.clone()).expect("pushes");
        }
        let root = writer.finish().expect("finishes");
        let peak = meta.peak_held;
        let records = out.records.clone();
        // The forms are counted by the placer, which `finish` consumed: rebuild the count from a
        // second pass is not needed, the tests below read them from the nodes instead.
        Built {
            backend,
            ring,
            root,
            records,
            forms: (0, 0),
            peak,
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
        let _ = built.forms;
    }

    #[test]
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
        // Shared, so the test can read the counters after the writer is done.
        let counted = std::cell::Cell::new((0usize, 0usize));
        let mut writer = TreeWriter::<LocationEntry, LocatedRef, _>::with_limits(
            Counting {
                inner: placer,
                counted: &counted,
            },
            key.split_key(),
            NodeLimits::sized(6, 1 << 21),
        );
        for entry in &entries {
            writer.push(entry.clone()).expect("pushes");
        }
        writer.finish().expect("finishes");
        let (short, full) = counted.get();
        assert!(short > 0 && full > 0, "short {short}, full {full}");
        assert!(
            short > full,
            "most children share their parent's pack: {short} against {full}"
        );
    }

    /// Forwards to a placer and records its forms when the writer is done.
    struct Counting<'c, P: NodePlacer> {
        inner: P,
        counted: &'c std::cell::Cell<(usize, usize)>,
    }

    impl<P: NodePlacer<Ref = LocatedRef, Handle = PlacedRef>> NodePlacer for Counting<'_, P>
    where
        P: HasForms,
    {
        type Ref = LocatedRef;
        type Handle = PlacedRef;
        fn cut_len(&self, h: &PlacedRef) -> Result<usize, FormatError> {
            self.inner.cut_len(h)
        }
        fn place_leaf(&mut self, cbor: &[u8]) -> Result<PlacedRef, WriteError> {
            self.inner.place_leaf(cbor)
        }
        fn encode_inner(
            &mut self,
            level: u8,
            c: &[Child<PlacedRef>],
        ) -> Result<Vec<u8>, WriteError> {
            let bytes = self.inner.encode_inner(level, c)?;
            self.counted.set(self.inner.forms());
            Ok(bytes)
        }
        fn parent_stub(&self) -> Option<LocatedRef> {
            self.inner.parent_stub()
        }
        fn place_inner(&mut self, level: u8, cbor: &[u8]) -> Result<PlacedRef, WriteError> {
            self.inner.place_inner(level, cbor)
        }
        fn finish_root(&mut self, h: PlacedRef) -> Result<LocatedRef, WriteError> {
            self.inner.finish_root(h)
        }
    }

    trait HasForms {
        fn forms(&self) -> (usize, usize);
    }

    impl HasForms for LocatedPlacer<'_, '_, '_> {
        fn forms(&self) -> (usize, usize) {
            self.forms
        }
    }

    #[test]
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
        let table = PackTable::from_records(records.clone()).expect("table");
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
        for record in table.iter() {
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

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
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
    }

    /// FS-88 with short references: the read-back of a pack opens each node and checks the
    /// children that lie in the pack against the pack as it was read.
    #[test]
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

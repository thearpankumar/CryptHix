//! A synthetic first root of many objects for the scale tests of a rotation (E7). Behind the
//! `vectors` feature, which no release build enables: it makes the trees of a vault of `objects`
//! objects (key entries with real DEK wraps, file entries, location entries of blobs that exist
//! nowhere, pack records with real pack-key wraps) through the same tree writers and packs a
//! commit uses, without sealing, chunking or reading any file, so a vault of a million objects
//! takes seconds and not hours. A rotation never reads a manifest or a data pack, so the vault
//! is as good as a real one for what it measures; it is not a vault anyone can read a file from.
//!
//! **Test and benchmark support only.** Nothing outside tests, benches and the `tests/` tools calls
//! it, no release build enables `vectors`, and it stands in for no production path: a root made
//! by it names objects and packs that exist nowhere, so it must never be given a real store.

use std::collections::BTreeMap;

use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::KdfKey;
use crypthix_types::id::{BlobId, DekId, Epoch, ObjectId, PackId, ShardId};

use crate::blob::{MetaKind, ObjectClass};
use crate::error::WriteError;
use crate::index::{FileEntry, IndexEntry, IndexPath};
use crate::pack::{LocKey, PackKind};
use crate::read::TreeRoots;
use crate::table::{EpochKeys, LocationEntry, ManifestRef, PackRecord};
use crate::tree::TreeWriter;
use crate::write::blob_placer::BlobPlacer;
use crate::write::located_placer::LocatedPlacer;
use crate::write::meta_packs::MetaPacks;
use crate::write::pack_store::{Outputs, PackStore, StoredNodes};
use crate::write::{Base, CommitOutcome, CommitParams, Writer};

/// A 16-byte ID that counts: sorted by `n`, never zero.
fn id16(n: u64, tag: u8) -> [u8; 16] {
    let mut bytes = [tag; 16];
    bytes[8..].copy_from_slice(&(n + 1).to_be_bytes());
    bytes
}

fn id32(n: u64, tag: u8) -> [u8; 32] {
    let mut bytes = [tag; 32];
    bytes[24..].copy_from_slice(&(n + 1).to_be_bytes());
    bytes
}

/// The records that stand for the data packs of the synthetic objects, each with a real wrap of
/// a random pack key under `epoch`.
fn fake_records(keys: &EpochKeys, epoch: Epoch, packs: u64) -> Result<Vec<PackRecord>, WriteError> {
    let mut fake = Vec::new();
    for n in 0..packs {
        let pack_id = PackId::try_from_bytes(id16(n, 0xA1))?;
        let key = KdfKey::random()?;
        fake.push(PackRecord {
            pack_id,
            pack_seq: n + 1,
            size_class: 20,
            k: 1,
            m: 0,
            shard_ids: vec![ShardId::try_from_bytes(id32(n, 0xA2))?],
            pack_hash: Hash32::try_from_bytes(id32(n, 0xA3))?,
            wrap_epoch: epoch,
            wrap: keys.wrap_pack_key(&pack_id, &key)?,
            pack_kind: PackKind::Data,
        });
    }
    Ok(fake)
}

impl Writer<'_> {
    /// Puts a first root whose trees list `objects` objects, `objects_per_pack` to each of the
    /// pack records that stand for their data packs. Every wrap is real, under the active epoch
    /// of `params`, and every tree node is stored, so the root can be rotated.
    ///
    /// # Errors
    ///
    /// The errors of a commit's writes.
    pub fn synthetic_first_root(
        &self,
        params: &CommitParams<'_>,
        objects: u64,
        objects_per_pack: u64,
    ) -> Result<CommitOutcome, WriteError> {
        let epoch = params.inputs.active_epoch.epoch();
        let keys = self.ring.get(epoch)?;
        let store = PackStore {
            backend: self.backend,
            ring: self.ring,
            epoch,
        };
        let packs = objects.div_ceil(objects_per_pack.max(1)).max(1);
        let fake = fake_records(keys, epoch, packs)?;
        let mut out = Outputs {
            records: Vec::new(),
            locations: BTreeMap::new(),
            nodes: StoredNodes::default(),
            next_seq: packs + 1,
            room: u64::MAX,
            byte_room: u64::MAX,
        };
        let mut meta = MetaPacks::new(
            self.limits,
            self.ring,
            epoch,
            params.signer.verifying_key(),
            params.device_id,
        );
        meta.release();
        let object = |n: u64| ObjectId::try_from_bytes(id16(n, 0xB1));
        let dek = |n: u64| DekId::try_from_bytes(id16(n, 0xB2));
        let blob = |n: u64, tag: u8| BlobId::try_from_bytes(id32(n, tag));
        // The path index.
        let key = keys.meta_key(MetaKind::Index)?;
        let place = BlobPlacer::new(&store, &mut out, &mut meta, MetaKind::Index, key, epoch);
        let mut writer = TreeWriter::new(place, key.split_key());
        for n in 0..objects {
            let path = IndexPath::try_new(format!("d{:05}/f{n:08}", n / 1000).as_bytes())?;
            let manifest = ManifestRef::new(
                blob(n, 0xC1)?,
                Hash32::try_from_bytes(id32(n, 0xC2))?,
                dek(n)?,
            );
            let file = FileEntry::new(object(n)?, 1, manifest, ObjectClass::Ordinary)?;
            let entry = IndexEntry::file(path, file);
            #[cfg(test)]
            let entry = if n % 7 == 0
                && crate::write::rotate_faults::active()
                    == Some(crate::write::rotate_faults::Tamper::UnknownKeys)
            {
                entry.with_unknown_key(7, 40)
            } else {
                entry
            };
            writer.push(entry)?;
        }
        let index = writer.finish()?.into();
        // The key table.
        let key = keys.meta_key(MetaKind::KeyTable)?;
        let place = BlobPlacer::new(&store, &mut out, &mut meta, MetaKind::KeyTable, key, epoch);
        let mut writer = TreeWriter::new(place, key.split_key());
        for n in 0..objects {
            let secret = KdfKey::random()?;
            writer.push(keys.wrap_dek(object(n)?, dek(n)?, id32(n, 0xB3), &secret)?)?;
        }
        let key_table = writer.finish()?;
        // The location tree: a data blob and a manifest of every object, then the nodes above.
        let nodes = std::mem::take(&mut out.locations);
        let key = keys.meta_key(MetaKind::Location)?;
        let place = LocatedPlacer::new(&store, &mut out, &mut meta, MetaKind::Location, key, epoch);
        let mut writer = TreeWriter::new(place, key.split_key());
        let pack_of =
            |n: u64| fake[usize::try_from(n / objects_per_pack.max(1)).unwrap_or(0)].pack_id;
        for n in 0..objects {
            writer.push(LocationEntry {
                loc_key: LocKey::data(&object(n)?, &blob(n, 0xC3)?),
                pack_id: pack_of(n),
            })?;
        }
        for n in 0..objects {
            writer.push(LocationEntry {
                loc_key: LocKey::meta(0x02, &blob(n, 0xC1)?)?,
                pack_id: pack_of(n),
            })?;
        }
        for entry in nodes.into_values().flatten() {
            writer.push(entry)?;
        }
        let location = writer.finish()?;
        meta.flush(&store, &mut out)?;
        let mut all = fake;
        all.append(&mut out.records);
        let pack_table =
            self.write_resealed_table(0, all.into_iter().map(Ok), &[], &mut out, params, &store)?;
        let roots = TreeRoots {
            index,
            key_table,
            location,
            pack_table,
        };
        let facts = crate::write::commit::Facts::new(&[], 0, None);
        self.seal_and_put(Base::Empty, roots, params, (None, None), &facts)
    }
}

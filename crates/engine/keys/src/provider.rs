//! [`VaultKeys`]: the epoch KEKs of an open vault and a [`KeyProvider`] over them.
//!
//! A lookup returns the key or `MissingKey`; nothing else stands in for a missing key (FS-30,
//! rule 5). The DEK and pack-key wraps themselves live in the key table and the pack table,
//! which only the engine can read; they come in through a [`WrapSource`]. What an open vault
//! holds in locked memory does not grow with the number of objects: the epoch KEKs in use, and
//! caches of unwrapped keys for one root, bounded by [`DEK_CACHE_ENTRIES`] and [`PACK_KEY_CACHE_ENTRIES`] (32
//! bytes of protected memory each).

use std::cell::RefCell;
use std::collections::BTreeMap;

use crypthix_crypto::key::{KdfKey, KeyError};
use crypthix_crypto::key_provider::{KeyProvider, MISSING_KEY, ProvidedDek};
use crypthix_types::id::{DekId, Epoch, ObjectId, PackId, VaultId};

use crate::wraps::{unwrap_dek, unwrap_pack_key};

/// At most this many unwrapped DEKs are cached (32 KiB of protected memory).
pub const DEK_CACHE_ENTRIES: usize = 1024;
/// At most this many unwrapped pack keys are cached (8 KiB of protected memory).
pub const PACK_KEY_CACHE_ENTRIES: usize = 256;

/// A DEK wrap as the key table holds it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DekWrap {
    /// `dek_salt`.
    pub dek_salt: [u8; 32],
    /// The epoch whose KEK wraps the DEK.
    pub wrap_epoch: Epoch,
    /// The 104-byte wrap.
    pub wrap: [u8; 104],
}

/// Where the wraps are found: the key table and the pack table, read by the engine.
pub trait WrapSource {
    /// The wrap of a DEK, or `None` if the key table has no entry.
    ///
    /// # Errors
    ///
    /// Any error of reading and verifying the key table, as a [`KeyError`]: a failing store is
    /// [`KeyError::Backend`], a failed check its format error, memory its own error. It is
    /// passed on as it is and is never taken for a missing key or for tampering.
    fn dek_wrap(&self, object_id: &ObjectId, dek_id: &DekId) -> Result<Option<DekWrap>, KeyError>;

    /// The epoch and wrap of a pack key, or `None` if the pack table lists no such pack.
    ///
    /// # Errors
    ///
    /// As for [`dek_wrap`](Self::dek_wrap).
    fn pack_key_wrap(&self, pack_id: &PackId) -> Result<Option<(Epoch, [u8; 104])>, KeyError>;
}

/// The epoch KEKs of an open vault.
#[derive(Debug)]
pub struct VaultKeys {
    vault_id: VaultId,
    epochs: BTreeMap<Epoch, KdfKey>,
}

impl VaultKeys {
    /// An empty set for `vault_id`.
    #[must_use]
    pub const fn new(vault_id: VaultId) -> Self {
        Self {
            vault_id,
            epochs: BTreeMap::new(),
        }
    }

    /// Holds the KEK of `epoch`, replacing any earlier one.
    pub fn insert(&mut self, epoch: Epoch, kek: KdfKey) {
        self.epochs.insert(epoch, kek);
    }

    /// The vault.
    #[must_use]
    pub const fn vault_id(&self) -> &VaultId {
        &self.vault_id
    }

    /// The epochs held, in order.
    pub fn epochs(&self) -> impl Iterator<Item = Epoch> + '_ {
        self.epochs.keys().copied()
    }

    /// A copy of the KEK of `epoch`, or `MissingKey` (FS-30).
    ///
    /// # Errors
    ///
    /// [`MISSING_KEY`] if no KEK of that epoch is held; a memory error if the copy fails.
    pub fn epoch_kek(&self, epoch: Epoch) -> Result<KdfKey, KeyError> {
        self.kek(epoch)?.duplicate()
    }

    fn kek(&self, epoch: Epoch) -> Result<&KdfKey, KeyError> {
        self.epochs.get(&epoch).ok_or(MISSING_KEY)
    }
}

/// A small cache that evicts the least recently used entry.
#[derive(Debug)]
struct Lru<K: Ord + Copy, V> {
    capacity: usize,
    tick: u64,
    entries: BTreeMap<K, (u64, V)>,
}

impl<K: Ord + Copy, V> Lru<K, V> {
    const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            entries: BTreeMap::new(),
        }
    }

    fn get<R>(&mut self, key: &K, use_value: impl FnOnce(&V) -> R) -> Option<R> {
        self.tick += 1;
        let tick = self.tick;
        let (used, value) = self.entries.get_mut(key)?;
        *used = tick;
        Some(use_value(value))
    }

    fn insert(&mut self, key: K, value: V) {
        self.tick += 1;
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, (self.tick, value));
    }
}

type DekKey = ([u8; 16], [u8; 16]);
type DekEntry = (KdfKey, [u8; 32]);

/// A [`KeyProvider`] over a vault's KEKs and a [`WrapSource`], with bounded caches. It is not
/// `Sync`: one provider belongs to one thread.
#[derive(Debug)]
pub struct VaultKeyProvider<S: WrapSource> {
    keys: VaultKeys,
    source: S,
    deks: RefCell<Lru<DekKey, DekEntry>>,
    packs: RefCell<Lru<[u8; 16], KdfKey>>,
}

impl<S: WrapSource> VaultKeyProvider<S> {
    /// A provider with the default cache bounds.
    #[must_use]
    pub const fn new(keys: VaultKeys, source: S) -> Self {
        Self::with_cache_limits(keys, source, DEK_CACHE_ENTRIES, PACK_KEY_CACHE_ENTRIES)
    }

    /// A provider that caches at most `deks` DEKs and `packs` pack keys.
    #[must_use]
    pub const fn with_cache_limits(keys: VaultKeys, source: S, deks: usize, packs: usize) -> Self {
        Self {
            keys,
            source,
            deks: RefCell::new(Lru::new(deks)),
            packs: RefCell::new(Lru::new(packs)),
        }
    }

    /// The keys, for a writer that needs the active epoch.
    #[must_use]
    pub const fn keys(&self) -> &VaultKeys {
        &self.keys
    }

    /// The wrap source.
    #[must_use]
    pub const fn source(&self) -> &S {
        &self.source
    }

    /// The same keys over the wraps of another root, with the caches emptied.
    ///
    /// A cached key answers for its `(object, DEK)` or pack without asking the source again,
    /// so a provider belongs to one root: once a root's key table stops listing an entry, or
    /// lists another wrap or epoch for it, only a provider made for that root may answer
    /// (FS-30, FS-50). Moving to a new root consumes the old provider, so no cache outlives
    /// its root.
    #[must_use]
    pub fn with_source<T: WrapSource>(self, source: T) -> VaultKeyProvider<T> {
        let (deks, packs) = (self.deks.borrow().capacity, self.packs.borrow().capacity);
        VaultKeyProvider::with_cache_limits(self.keys, source, deks, packs)
    }

    /// How many unwrapped keys the caches hold: DEKs, then pack keys.
    #[must_use]
    pub fn cached(&self) -> (usize, usize) {
        (
            self.deks.borrow().entries.len(),
            self.packs.borrow().entries.len(),
        )
    }
}

impl<S: WrapSource> KeyProvider for VaultKeyProvider<S> {
    fn epoch_kek(&self, epoch: Epoch) -> Result<KdfKey, KeyError> {
        self.keys.kek(epoch)?.duplicate()
    }

    fn dek(&self, object_id: &ObjectId, dek_id: &DekId) -> Result<ProvidedDek, KeyError> {
        let key = (*object_id.as_bytes(), *dek_id.as_bytes());
        let hit = self.deks.borrow_mut().get(&key, |(dek, salt)| {
            dek.duplicate().map(|key| ProvidedDek { key, salt: *salt })
        });
        if let Some(hit) = hit {
            return hit;
        }
        let wrap = self
            .source
            .dek_wrap(object_id, dek_id)?
            .ok_or(MISSING_KEY)?;
        let kek = self.keys.kek(wrap.wrap_epoch)?;
        let dek = unwrap_dek(
            kek,
            self.keys.vault_id(),
            wrap.wrap_epoch,
            object_id,
            dek_id,
            &wrap.dek_salt,
            &wrap.wrap,
        )?;
        let provided = ProvidedDek {
            key: dek.duplicate()?,
            salt: wrap.dek_salt,
        };
        self.deks.borrow_mut().insert(key, (dek, wrap.dek_salt));
        Ok(provided)
    }

    fn pack_key(&self, pack_id: &PackId) -> Result<KdfKey, KeyError> {
        let key = *pack_id.as_bytes();
        let hit = self.packs.borrow_mut().get(&key, KdfKey::duplicate);
        if let Some(hit) = hit {
            return hit;
        }
        let (epoch, wrap) = self.source.pack_key_wrap(pack_id)?.ok_or(MISSING_KEY)?;
        let kek = self.keys.kek(epoch)?;
        let pack_key = unwrap_pack_key(kek, self.keys.vault_id(), epoch, pack_id, &wrap)?;
        let provided = pack_key.duplicate()?;
        self.packs.borrow_mut().insert(key, pack_key);
        Ok(provided)
    }
}

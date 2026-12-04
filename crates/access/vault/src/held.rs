//! A vault that one process holds open for its whole life (the daemon).
//!
//! It is what the command line's `open_session` and commands do for one command, kept: the
//! writer lock is held from the unlock until the vault is dropped, every write goes through
//! [`crate::flow`] (lock, commit, root, device state) and what the commit landed replaces the
//! root this holds, so the next write builds on it. Nothing here is built from unchecked parts:
//! the epoch comes from [`CheckedEpoch`](crate::epoch::CheckedEpoch) and the opening from [`open_vault`].

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::{EntryKind, IndexPath};
use crypthix_core::manifest::ManifestSigner;
use crypthix_core::read::{ParallelStop, TreeRoots, VaultReader, WalkLimits, referenced_shards};
use crypthix_core::table::PackCache;
use crypthix_core::write::Change;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs, VaultDir, WriterLock};
use crypthix_types::backend::ReadMode;
use crypthix_types::id::{VaultId, crockford};

use crate::error::VaultError;
use crate::flow;
use crate::session::{Opened, Trust, catch_up, epoch_keyring, hex, open_vault};

/// The bytes of verified packs a read keeps.
const GET_CACHE_BYTES: usize = 64 << 20;

/// One file to store.
pub struct PutJob {
    /// The path inside the vault.
    pub path: IndexPath,
    /// The object class.
    pub class: ObjectClass,
    /// The source, a regular file open for reading.
    pub source: File,
}

/// What an open vault shows without reading a tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The vault ID in Crockford Base32.
    pub vault: String,
    /// The newest root's sequence number.
    pub root_seq: u64,
    /// The first 8 bytes of its hash, in hex.
    pub root_hash: String,
    /// The active epoch.
    pub epoch: u32,
    /// The keyring generation.
    pub keyring_gen: u32,
    /// How many epochs the root lists.
    pub epochs: usize,
    /// Files and folders.
    pub entries: u64,
    /// Entries of the key table.
    pub keys: u64,
    /// Entries of the location tree.
    pub locations: u64,
    /// Records of the pack table.
    pub packs: u64,
}

/// What a rotation did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotated {
    /// The new active epoch.
    pub epoch: u32,
    /// The new root's sequence number.
    pub root_seq: u64,
    /// Tree nodes written again.
    pub nodes: u64,
}

/// An open vault with its writer lock.
pub struct HeldVault {
    // Field order is drop order: the lock goes last, after everything that reads or writes.
    opened: Opened,
    backend: LocalBackend<RealFs>,
    fs: RealFs,
    dir: VaultDir,
    lock: WriterLock,
}

impl HeldVault {
    /// Opens the vault at `path`: lock first, then every check of [`open_vault`], then brings a
    /// device state that is one root behind up to date.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: a held lock, a wrong passphrase, a lost or foreign device state, a
    /// rolled-back or forked root, damage.
    pub fn open(
        path: &Path,
        vault_id: &VaultId,
        credential: &Credential<'_>,
        wait: Duration,
    ) -> Result<Self, VaultError> {
        let dir =
            VaultDir::open(path).map_err(|e| VaultError::failed("the vault folder", &e.kind()))?;
        let lock = dir
            .lock_writer_for(wait)
            .map_err(|e| VaultError::failed("vault lock", &e))?;
        let backend = dir.backend();
        let fs = RealFs::new(path.to_path_buf());
        let opened = open_vault(&backend, &fs, vault_id, credential, &Trust::Strict)?;
        catch_up(&dir, Some(&lock), &fs, &opened, wait)?;
        Ok(Self {
            opened,
            backend,
            fs,
            dir,
            lock,
        })
    }

    /// What the vault shows, from the root alone.
    #[must_use]
    pub fn summary(&self) -> Summary {
        let root = &self.opened.root;
        Summary {
            vault: crockford::encode(self.opened.ctx.vault_id.as_bytes()),
            root_seq: root.root_seq().get(),
            root_hash: hex(&root.root_hash().as_bytes()[..8]),
            epoch: root.verified().active_epoch().get(),
            keyring_gen: root.keyring_gen().get(),
            epochs: root.epochs().len(),
            entries: root.index().leaf_count,
            keys: root.key_table().count,
            locations: root.location().count,
            packs: root.pack_table().count,
        }
    }

    /// One commit of all `jobs`: the files share the commit's packs (FS-59) and the commit is
    /// read back and checked whole (FS-88) before its root lands. Returns the new root's
    /// sequence number.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; nothing is changed when it fails, and the root this holds stays the old
    /// one.
    pub fn commit_group(&mut self, jobs: Vec<PutJob>, now: u64) -> Result<u64, VaultError> {
        let changes: Vec<Change<'static>> = jobs
            .into_iter()
            .map(|job| Change::PutFile {
                path: job.path,
                class: job.class,
                source: Box::new(job.source),
            })
            .collect();
        let landed = flow::commit(
            &self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            changes,
            now,
        )?;
        let seq = landed.root.root_seq().get();
        self.opened.root = landed.root;
        self.opened.state = Some(landed.state);
        Ok(seq)
    }

    fn signers(&self) -> Result<Vec<ManifestSigner<'_>>, VaultError> {
        self.opened
            .ctx
            .certificates
            .iter()
            .map(|c| {
                c.manifest_signer(&self.opened.ctx.vault_id)
                    .map_err(|e| VaultError::damage("manifest signer", &e))
            })
            .collect()
    }

    /// Writes the plaintext of `path` to `sink`, every chunk after its checks and the plaintext
    /// MAC last. Returns the length. The sink holds unverified bytes until this returns `Ok`.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: no such file, damage, or a failed write.
    pub fn get_into(&self, path: &str, sink: &mut File) -> Result<u64, VaultError> {
        let opened = &self.opened;
        let cache = PackCache::new(GET_CACHE_BYTES);
        let reader = VaultReader::open(
            &self.backend,
            &opened.ctx.ring,
            TreeRoots::from(&opened.root),
            ReadMode::Cached,
            Some(&cache),
        )
        .map_err(|e| VaultError::damage("opening the trees", &e))?;
        let entry = reader
            .entry(path.as_bytes())
            .map_err(|e| VaultError::damage("index lookup", &e))?
            .ok_or_else(|| VaultError::Failed("NotFound: no such file in the vault".to_owned()))?;
        let EntryKind::File(file) = entry.kind() else {
            return Err(VaultError::Failed("that path is not a file".to_owned()));
        };
        let signers = self.signers()?;
        let read = reader
            .open_file(file, &signers)
            .map_err(|e| VaultError::damage("opening the file", &e))?;
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
        let complete = read
            .read_ahead(threads, 2 * threads, |bytes| sink.write_all(bytes))
            .map_err(|stop| match stop {
                ParallelStop::Read(e) => VaultError::damage("reading a chunk", &e),
                ParallelStop::Sink(e) => VaultError::failed("writing the file", &e.kind()),
                _ => VaultError::Failed("the read stopped".to_owned()),
            })?;
        Ok(complete.plaintext_len)
    }

    /// The complete verified walk. Returns a one-line summary.
    ///
    /// # Errors
    ///
    /// [`VaultError::Damage`] with the exact error.
    pub fn verify(&self) -> Result<String, VaultError> {
        let opened = &self.opened;
        let reader = VaultReader::open(
            &self.backend,
            &opened.ctx.ring,
            TreeRoots::from(&opened.root),
            ReadMode::Uncached,
            None,
        )
        .map_err(|e| VaultError::damage("opening the trees", &e))?;
        let counts = reader
            .verify_trees()
            .map_err(|e| VaultError::damage("tree walk", &e))?;
        let signers = self.signers()?;
        let shards = referenced_shards(
            &self.backend,
            &opened.ctx.ring,
            &opened.root,
            &signers,
            WalkLimits::DEFAULT,
        )
        .map_err(|e| VaultError::damage("verified walk", &e))?;
        Ok(format!(
            "verified root {}: {} index entries, {} keys, {} locations, {} shards referenced",
            opened.root.root_seq().get(),
            counts.index,
            counts.key_table,
            counts.location,
            shards.len()
        ))
    }

    /// One KEK rotation (E7). The next write builds on the new root and the new epoch.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; the root this holds stays the old one when it fails.
    pub fn rotate(&mut self, now: u64) -> Result<Rotated, VaultError> {
        let (landed, stats) = flow::rotate(&self.opened, &self.lock, &self.backend, &self.fs, now)?;
        let epoch = landed.epoch.epoch();
        let kek = landed
            .epoch
            .kek()
            .duplicate()
            .map_err(|e| VaultError::failed("epoch key", &e))?;
        let unlocked = &mut self.opened.ctx.unlocked;
        unlocked.keys.insert(epoch, kek);
        unlocked
            .epoch_file_hashes
            .insert(epoch, *landed.epoch.file_hash());
        unlocked.active_epoch = epoch;
        let ring = epoch_keyring(&self.opened.ctx.unlocked, &landed.root)?;
        let seq = landed.root.root_seq().get();
        self.opened.ctx.ring = ring;
        self.opened.ctx.epoch = landed.epoch;
        self.opened.root = landed.root;
        self.opened.state = Some(landed.state);
        Ok(Rotated {
            epoch: epoch.get(),
            root_seq: seq,
            nodes: stats.nodes,
        })
    }

    /// The folder of the vault.
    #[must_use]
    pub const fn dir(&self) -> &VaultDir {
        &self.dir
    }
}

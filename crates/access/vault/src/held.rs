//! A vault that one process holds open for its whole life (the daemon).
//!
//! It is what the command line's `open_session` and commands do for one command, kept: the
//! writer lock is held from the unlock until the vault is dropped, every write goes through
//! [`crate::flow`] (lock, commit, root, device state) and what the commit landed replaces the
//! root this holds, so the next write builds on it. Nothing here is built from unchecked parts:
//! the epoch comes from [`CheckedEpoch`](crate::epoch::CheckedEpoch) and the opening from [`open_vault`].

use std::fs::File;
use std::path::Path;
use std::time::Duration;

use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::key::KdfKey;
use crypthix_keys::Credential;
use crypthix_store::{LocalBackend, RealFs, VaultDir, WriterLock};
use crypthix_types::id::{VaultId, crockford};

use crate::error::VaultError;
use crate::flow;
use crate::read;
use crate::session::{Opened, Trust, catch_up, epoch_keyring, hex, open_vault};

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
    pub(crate) opened: Opened,
    pub(crate) backend: LocalBackend<RealFs>,
    pub(crate) fs: RealFs,
    pub(crate) dir: VaultDir,
    pub(crate) lock: WriterLock,
    // Set when a write landed in the store but this vault could not follow it: what it holds is
    // behind the store, so it answers nothing more (FS-81, FS-87: fail closed).
    behind: bool,
    /// What the mount's reads keep between requests.
    pub(crate) fs_cache: crate::fs::FsCache,
    /// The incidents the log shows and the anomalies none covers (A15).
    pub(crate) incident_index: crate::incident::Index,
}

/// The backend of the vault folder at `path`, for reading key files before the vault is open
/// (the TPM slot says whether it has a PIN, and gives the root secret to a TPM that agrees).
/// It takes no lock and opens nothing else.
///
/// # Errors
///
/// [`VaultError::Failed`] if the folder cannot be opened.
pub fn key_file_backend(
    path: &Path,
) -> Result<impl crypthix_types::backend::Backend + use<>, VaultError> {
    VaultDir::open(path)
        .map(|dir| dir.backend())
        .map_err(|e| VaultError::failed("the vault folder", &e.kind()))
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
            behind: false,
            fs_cache: crate::fs::FsCache::new(),
            incident_index: crate::incident::Index::default(),
        })
    }

    /// Whether a write landed that this vault could not follow. It then refuses every request
    /// and must be dropped and opened again, which catches the device state up.
    #[must_use]
    pub const fn is_behind(&self) -> bool {
        self.behind
    }

    pub(crate) fn check_current(&self) -> Result<(), VaultError> {
        if self.behind {
            return Err(VaultError::Behind(
                "an earlier write landed but this vault could not follow it; lock and unlock it \
                 again"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    pub(crate) fn note(&mut self, error: &VaultError) {
        if matches!(error, VaultError::Behind(_)) {
            self.behind = true;
        }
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
        self.check_current()?;
        let changes: Vec<Change<'static>> = jobs
            .into_iter()
            .map(|job| Change::PutFile {
                fs_attrs: None,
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
        )
        .inspect_err(|error| self.note(error))?;
        let seq = landed.root.root_seq().get();
        flow::advance(&mut self.opened, landed);
        Ok(seq)
    }

    /// Appends `entries` to the genome log in one commit that changes nothing else (approvals,
    /// policy changes and denial summaries). They land with the root or not at all. Returns the
    /// new root's sequence number.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; the root this holds stays the old one when it fails, and a vault with no
    /// log refuses.
    pub fn append_log(
        &mut self,
        entries: Vec<crypthix_log::Draft>,
        now: u64,
    ) -> Result<u64, VaultError> {
        self.check_current()?;
        if self.opened.log_tail.is_none() {
            return Err(VaultError::Failed(
                "this vault has no genome log".to_owned(),
            ));
        }
        let landed = flow::commit_with_entries(
            &self.opened,
            &self.lock,
            &self.backend,
            &self.fs,
            Vec::<Change<'static>>::new(),
            now,
            entries,
        )
        .inspect_err(|error| self.note(error))?;
        let seq = landed.root.root_seq().get();
        flow::advance(&mut self.opened, landed);
        Ok(seq)
    }

    /// Writes the plaintext of `path` to `sink`, every chunk after its checks and the plaintext
    /// MAC last. Returns the length. The sink holds unverified bytes until this returns `Ok`.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: no such file, damage, or a failed write.
    pub fn get_into(&self, path: &str, sink: &mut File) -> Result<u64, VaultError> {
        self.check_current()?;
        read::read_file(&self.backend, &self.opened, path, sink)
    }

    /// The complete verified walk. Returns a one-line summary.
    ///
    /// # Errors
    ///
    /// [`VaultError::Damage`] with the exact error.
    pub fn verify(&self) -> Result<String, VaultError> {
        self.check_current()?;
        read::verify_all(&self.backend, &self.opened)
    }

    /// One KEK rotation (E7). The next write builds on the new root and the new epoch.
    ///
    /// # Errors
    ///
    /// [`VaultError`]; the root this holds stays the old one when it fails.
    pub fn rotate(&mut self, now: u64) -> Result<Rotated, VaultError> {
        self.check_current()?;
        let (landed, stats) = flow::rotate(&self.opened, &self.lock, &self.backend, &self.fs, now)
            .inspect_err(|error| self.note(error))?;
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
        self.opened.log_tail = landed.log_tail;
        Ok(Rotated {
            epoch: epoch.get(),
            root_seq: seq,
            nodes: stats.nodes,
        })
    }

    /// The log of the vault, checked whole, newest entry first, at most `limit` lines.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: damage naming the entry, or a vault with no log.
    pub fn log(
        &self,
        limit: usize,
    ) -> Result<(Vec<crate::log::LogLine>, crate::log::LogReport), VaultError> {
        self.check_current()?;
        let mut lines = Vec::new();
        let report = crate::log::verify_log(&self.backend, &self.opened, &mut |line| {
            if lines.len() < limit {
                lines.push(line.clone());
            }
        })?;
        Ok((lines, report))
    }

    /// The hash of the policy text the log names as current (M-7), after a check of the whole
    /// chain.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: damage naming the entry, or a vault with no log.
    pub fn latest_policy(&self) -> Result<Option<[u8; 32]>, VaultError> {
        self.check_current()?;
        crate::log::latest_policy(&self.backend, &self.opened)
    }

    /// The hash of the accepted `guard.toml` the log names (A8), after a check of the whole
    /// chain: `None` when it was never changed, `Some(None)` when the newest change went back to
    /// the defaults.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: damage naming the entry, or a vault with no log.
    pub fn latest_guard_settings(&self) -> Result<Option<Option<[u8; 32]>>, VaultError> {
        self.check_current()?;
        crate::log::latest_guard_settings(&self.backend, &self.opened)
    }

    /// The hash of the list of notice destinations the newest approval of action 20 names (M-163):
    /// `Some(Some(hash))` for a list, `Some(None)` when the newest says there is none, `None`
    /// when the log never named one.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: damage naming the entry, or a vault with no log.
    pub fn latest_notify_settings(&self) -> Result<Option<Option<[u8; 32]>>, VaultError> {
        self.check_current()?;
        crate::log::latest_notify_settings(&self.backend, &self.opened)
    }

    /// The tainted projects the log names (M-24), after a check of the whole chain.
    ///
    /// # Errors
    ///
    /// [`VaultError`]: damage naming the entry, or a vault with no log.
    pub fn latest_taint(&self) -> Result<Option<crypthix_log::TaintSet>, VaultError> {
        self.check_current()?;
        crate::log::latest_taint(&self.backend, &self.opened)
    }

    /// Whether `credential` opens this vault: the same derivation as an unlock, with nothing
    /// kept. It is how a protected action checks the passphrase (A14).
    ///
    /// # Errors
    ///
    /// [`VaultError`] for a wrong credential or a failed open.
    pub fn confirm(&self, credential: &Credential<'_>) -> Result<(), VaultError> {
        self.check_current()?;
        open_vault(
            &self.backend,
            &self.fs,
            &self.opened.ctx.vault_id,
            credential,
            &Trust::Strict,
        )
        .map(|_| ())
    }

    /// Runs `f` with the vault's backend and what the unlock opened: the key files of the TPM slot
    /// (O3) are read and written there, and they are not part of any root, so they need no commit.
    pub fn with_key_files<R>(
        &self,
        f: impl FnOnce(&dyn crypthix_types::backend::Backend, &crypthix_keys::Unlocked) -> R,
    ) -> R {
        f(&self.backend, &self.opened.ctx.unlocked)
    }

    /// Lends the root key and the vault's ID to `derive` and returns what it makes. The key
    /// holder derives each destination's keys for the notifier this way (M-164): the root key
    /// is a key type that is never copied out as bytes, and only a derived key leaves.
    ///
    /// # Errors
    ///
    /// [`VaultError`] when the vault is behind the store or the root key cannot be made.
    pub fn with_root_key<R>(
        &self,
        derive: impl FnOnce(&KdfKey, &VaultId) -> R,
    ) -> Result<R, VaultError> {
        self.check_current()?;
        let root = self
            .opened
            .ctx
            .unlocked
            .root
            .root_key(&self.opened.ctx.vault_id)
            .map_err(|error| VaultError::failed("root key", &error))?;
        Ok(derive(&root, &self.opened.ctx.vault_id))
    }

    /// The folder of the vault.
    #[must_use]
    pub const fn dir(&self) -> &VaultDir {
        &self.dir
    }
}

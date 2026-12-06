//! A root that passed every check of FS-79.

use crypthix_crypto::hash::Hash32;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, KeyringGen, LogHead, RootSeq};

use crate::index::IndexRoot;
use crate::root::SupersededShareSet;
use crate::root::{AcceptedRoot, Chain, DeviceName, EpochEntry, RootContent, VerifiedRoot};
use crate::table::{BlobRef, LocatedRef};
use crate::tree::TreeRoot;

/// A root whose sealed part opened and agrees with its clear fields: the only way to the four
/// trees (M-40, T-43).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OpenedRoot {
    pub(crate) verified: VerifiedRoot,
    pub(crate) content: RootContent,
}

impl OpenedRoot {
    /// The checked clear fields.
    #[must_use]
    pub const fn verified(&self) -> &VerifiedRoot {
        &self.verified
    }

    /// What a device remembers once it has accepted this root (FS-81).
    #[must_use]
    pub fn accepted(&self) -> AcceptedRoot {
        let fields = &self.verified.fields;
        AcceptedRoot::from_state(
            fields.root_seq,
            self.verified.root_hash,
            fields.min_format_version,
            fields.device_set_seq,
            fields.features,
        )
        .with_keyring_gen(self.content.keyring_gen)
        .with_snapshot_lock(
            self.content.snapshot_lock.ticks,
            self.content.snapshot_lock.next_id,
        )
    }

    /// The keyring generation of this root is not below the last accepted root's (a reader's
    /// check of the sealed part, after [`VerifiedRoot::open`]).
    ///
    /// # Errors
    ///
    /// [`FormatError::Rollback`] for a lower generation.
    pub fn check_keyring_gen(&self, last: &AcceptedRoot) -> Result<(), FormatError> {
        last.check_keyring_gen(self.content.keyring_gen)
    }

    /// The snapshot lock of this root does not lower the tick counter or the next pending number
    /// of the last accepted root (a reader's check of the sealed part, after
    /// [`VerifiedRoot::open`]).
    ///
    /// # Errors
    ///
    /// [`FormatError::Rollback`] for a lower counter or number.
    pub fn check_snapshot_lock(&self, last: &AcceptedRoot) -> Result<(), FormatError> {
        last.check_snapshot_lock(&self.content.snapshot_lock)
    }

    /// The newest entry of the genome log that this root commits to, present exactly when the
    /// root sets `ro_compat` bit 0 (format spec 14.1, FS-85).
    #[must_use]
    pub const fn log_head(&self) -> Option<LogHead> {
        self.content.log_head
    }

    /// The head of the log is not behind, and not another entry than, the head a device saw
    /// (`last_log` of the device state, FS-81): `Rollback` for a head behind it or for a root
    /// without the log when one was seen, `Fork` for another hash at the same sequence number
    /// (FS-85). A head that moved on is accepted: the commits of other devices, or of this one
    /// before the state moved, appended entries the device has not seen.
    ///
    /// # Errors
    ///
    /// `Rollback` or `Fork`.
    pub fn check_log_head(&self, seen: Option<LogHead>) -> Result<(), FormatError> {
        match (self.content.log_head, seen) {
            (None, Some(_)) => Err(FormatError::Rollback),
            (Some(head), Some(seen)) if head.seq < seen.seq => Err(FormatError::Rollback),
            (Some(head), Some(seen)) if head.seq == seen.seq => {
                // The hashes are compared in constant time (FS-15).
                match (
                    Hash32::try_from_bytes(*head.hash.as_bytes()),
                    Hash32::try_from_bytes(*seen.hash.as_bytes()),
                ) {
                    (Ok(a), Ok(b)) if a == b => Ok(()),
                    _ => Err(FormatError::Fork),
                }
            }
            _ => Ok(()),
        }
    }

    /// The sequence number.
    #[must_use]
    pub const fn root_seq(&self) -> RootSeq {
        self.verified.fields.root_seq
    }

    /// The root's chain hash.
    #[must_use]
    pub const fn root_hash(&self) -> &Hash32 {
        &self.verified.root_hash
    }

    /// How it links to the last accepted root.
    #[must_use]
    pub const fn chain(&self) -> Chain {
        self.verified.chain
    }

    /// The path index.
    #[must_use]
    pub const fn index(&self) -> &IndexRoot {
        &self.content.index
    }

    /// The key table.
    #[must_use]
    pub const fn key_table(&self) -> &TreeRoot<BlobRef> {
        &self.content.key_table
    }

    /// The location tree.
    #[must_use]
    pub const fn location(&self) -> &TreeRoot<LocatedRef> {
        &self.content.location
    }

    /// The pack table.
    #[must_use]
    pub const fn pack_table(&self) -> &TreeRoot<LocatedRef> {
        &self.content.pack_table
    }

    /// The epoch set, as the root commits to it. Only the active epoch's file hash was checked
    /// when the root opened (it is an input); the caller that reads any other epoch's key file
    /// MUST check it with [`check_epoch_file`](Self::check_epoch_file) first (FS-78).
    #[must_use]
    pub fn epochs(&self) -> &[EpochEntry] {
        &self.content.epochs
    }

    /// Checks the hash of an epoch key file against the one the root commits to for that epoch
    /// (FS-78, T-43): a backend that swaps an old epoch file is caught here.
    ///
    /// # Errors
    ///
    /// `MissingKey` for an epoch the root does not list, `Binding` for another hash.
    pub fn check_epoch_file(&self, epoch: Epoch, file_hash: &Hash32) -> Result<(), FormatError> {
        let entry = self
            .content
            .epochs
            .iter()
            .find(|entry| entry.epoch == epoch)
            .ok_or(FormatError::MissingKey)?;
        // Hash32 equality runs in constant time (FS-15).
        if entry.file_hash == *file_hash {
            Ok(())
        } else {
            Err(FormatError::Binding)
        }
    }

    /// The keyring generation.
    #[must_use]
    pub const fn keyring_gen(&self) -> KeyringGen {
        self.content.keyring_gen
    }

    /// The garbage-collection candidates, if any.
    #[must_use]
    pub const fn gc_candidates(&self) -> Option<&TreeRoot<BlobRef>> {
        self.content.gc_candidates.as_ref()
    }

    /// The snapshot lock state (format spec 14.1, key 6): pending changes, holds and ticks.
    #[must_use]
    pub const fn snapshot_lock(&self) -> &crypthix_types::snapshot_lock::SnapshotLock {
        &self.content.snapshot_lock
    }

    /// The tree of live snapshots (format spec 14.1, key 3), if any: only with `ro_compat`
    /// bit 1.
    #[must_use]
    pub const fn snapshot_set(&self) -> Option<&TreeRoot<BlobRef>> {
        self.content.snapshot_set.as_ref()
    }

    /// The device names.
    #[must_use]
    pub fn device_names(&self) -> &[DeviceName] {
        &self.content.device_names
    }

    /// The superseded share sets.
    #[must_use]
    pub fn superseded_share_sets(&self) -> &[SupersededShareSet] {
        &self.content.superseded_share_sets
    }
}

//! A root that passed every check of FS-79.

use crypthix_crypto::hash::Hash32;
use crypthix_types::id::{KeyringGen, RootSeq};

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

    /// The epoch set.
    #[must_use]
    pub fn epochs(&self) -> &[EpochEntry] {
        &self.content.epochs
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

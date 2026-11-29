//! What a `Split` test of TV-10 and TV-21 gives the writer besides its entries: the key that
//! cuts the tree (derived from `kek`, `vaultId` and `epoch` for the tree's kind, so the
//! derivation of `kdf/tree-split-key` is part of what the case checks) and the bounds and
//! parameters of a node. Included by the runners that have a `Split` group with
//! `#[path = "common/split.rs"]`.

use crypthix_core::blob::{MetaContext, MetaKey, MetaKind};
use crypthix_core::tree::ShapeLimits;
use crypthix_crypto::key::KdfKey;
use crypthix_types::id::{Epoch, VaultId};
use serde_json::Value;

use crate::common::{self, usize_of};

/// The bounds and parameters of the test's nodes.
pub(crate) fn limits(test: &Value) -> ShapeLimits {
    ShapeLimits {
        fanout: usize_of(common::int(test, "fanout")),
        max_bytes: usize_of(common::int(test, "maxBytes")),
        min_items: usize_of(common::int(test, "minItems")),
        target_shift: u32::try_from(common::int(test, "targetShift")).expect("small"),
    }
}

/// The key of the test's tree of `kind`.
pub(crate) fn key(test: &Value, kind: MetaKind) -> MetaKey {
    let kek = KdfKey::from_bytes(common::input_array(test, "kek")).expect("non-zero");
    let vault = VaultId::try_from_bytes(common::input_array(test, "vaultId")).expect("non-zero");
    let epoch = Epoch::try_new(u32::try_from(common::int(test, "epoch")).expect("small"))
        .expect("non-zero");
    MetaKey::derive(&kek, MetaContext::new(vault, kind, epoch)).expect("derives")
}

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
        // A `minItems` above any count turns the natural cuts off (the vectors use 2^40); where
        // `usize` is 32 bits no node can hold that many items either, so the largest `usize`
        // means the same, whereas the other bounds are real and must fit.
        min_items: usize::try_from(common::int(test, "minItems")).unwrap_or(usize::MAX),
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

/// Whether the limits are the format's own (4,096 items, 2 MiB, a minimum of 16 items, one
/// candidate in 32): the cases that say they run "at the format's parameters" must be, so the
/// constants of the writer and the generator's cannot drift apart unseen.
pub(crate) fn is_format(limits: &ShapeLimits) -> bool {
    use crypthix_core::tree::{MAX_FANOUT, MAX_NODE_BYTES, MIN_NODE_ITEMS, TARGET_SHIFT};
    *limits
        == ShapeLimits {
            fanout: MAX_FANOUT,
            max_bytes: MAX_NODE_BYTES,
            min_items: MIN_NODE_ITEMS,
            target_shift: TARGET_SHIFT,
        }
}

//! The key holder's side of the notices in a build without the `webhooks` feature: no notifier,
//! so nothing is made, held or counted, and `status` says nothing of notices.

use std::path::Path;

use crypthix_api::request::Field;
use crypthix_fs::vault_backend::SharedVault;

pub use crate::notify_event::Event;

/// No link: every call does nothing.
#[derive(Default)]
pub struct Notify;

impl Notify {
    /// A link that never has a notifier.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Nothing to give keys to.
    #[must_use]
    pub const fn opened(&self, _uid: u32, _vault: &SharedVault, _path: &Path) -> u64 {
        0
    }

    /// Nothing to forget.
    pub const fn vault_closed(&self, _uid: u32, _token: u64) {}

    /// Nothing to send.
    pub const fn event(&self, _uid: u32, _event: &Event, _now: u64) {}

    /// No fields.
    #[must_use]
    pub const fn status_fields(&self, _uid: u32) -> Vec<(String, Field)> {
        Vec::new()
    }

    /// Nothing dropped.
    pub const fn drop_summary(&self, _uid: u32, _now: u64, _backlog: &mut Vec<Vec<u8>>) {}
}

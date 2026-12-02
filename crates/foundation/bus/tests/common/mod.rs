//! Helpers shared by the queue tests.
#![allow(dead_code, reason = "each test file uses some of the helpers")]

pub(crate) mod sim_fs;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crypthix_bus::{
    Bus, Clock, EmbeddedQueue, JobKind, OpenReport, Publish, QueueFs, QueueIdentity, QueueLimits,
};
use crypthix_crypto::key::MacKey;
use crypthix_types::id::{Epoch, SenderId, VaultId};

#[allow(unused_imports, reason = "each test file uses some of the helpers")]
pub(crate) use sim_fs::{IMAGES, Image, Shared, SimFs};

/// The time of a test, moved by hand.
#[derive(Clone, Debug)]
pub(crate) struct TestClock(pub(crate) Arc<AtomicU64>);

impl TestClock {
    pub(crate) fn at(now: u64) -> Self {
        Self(Arc::new(AtomicU64::new(now)))
    }

    pub(crate) fn set(&self, now: u64) {
        self.0.store(now, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub(crate) fn key() -> MacKey {
    MacKey::from_bytes([0x61; 32]).expect("non-zero")
}

pub(crate) fn id(byte: u8) -> SenderId {
    SenderId::try_from_bytes([byte; 16]).expect("non-zero")
}

pub(crate) fn vault() -> VaultId {
    VaultId::try_from_bytes([7; 16]).expect("non-zero")
}

/// The recipient of every queue of the tests.
pub(crate) fn recipient() -> SenderId {
    id(0xee)
}

pub(crate) fn identity() -> QueueIdentity {
    QueueIdentity::new(vault(), recipient(), key())
}

pub(crate) fn open_with<F: QueueFs>(
    fs: F,
    clock: &TestClock,
    limits: QueueLimits,
) -> Result<(EmbeddedQueue<F, TestClock>, OpenReport), crypthix_bus::BusError> {
    EmbeddedQueue::open(fs, clock.clone(), identity(), limits)
}

pub(crate) fn open<F: QueueFs>(
    fs: F,
    clock: &TestClock,
) -> (EmbeddedQueue<F, TestClock>, OpenReport) {
    open_with(fs, clock, QueueLimits::default()).expect("opens")
}

/// The payload map `{1: n}`.
pub(crate) fn payload(n: u8) -> Vec<u8> {
    vec![0xa1, 0x01, n]
}

/// A request from `sender` with payload `{1: n}`, valid for an hour.
pub(crate) fn request(sender: u8, n: u8) -> Publish {
    Publish::new(
        (id(sender), recipient()),
        (JobKind::Scrub, Epoch::try_new(2).expect("epoch")),
        3_600,
        payload(n),
    )
}

pub(crate) fn publish_one(queue: &dyn Bus, sender: u8, n: u8) -> crypthix_bus::JobId {
    queue.publish(&[request(sender, n)]).expect("publishes")[0]
}

//! Job and event bus: embedded queue, with RabbitMQ and webhooks as features.
//!
//! The [`Bus`] trait carries jobs between daemon components. The [`EmbeddedQueue`] is its
//! persistent in-process implementation (M1): every job is a file of type `0x0D` in
//! `device/queue/`, authenticated with a MAC under the device's queue key, numbered per sender
//! and expiring (format spec section 16, FS-86, M-12, T-24, T-52). The RabbitMQ adapter (M2),
//! signed events (M3) and webhooks (M4) are other items and are not here.

pub mod bus;
pub mod clock;
pub mod envelope;
pub mod job;
mod queue;
pub mod queue_fs;
mod queue_key;
pub mod queue_name;
#[cfg(feature = "webhooks")]
pub mod webhooks;

pub use bus::{
    AckToken, Bus, BusError, Delivery, FullKind, JobId, PresenceWitness, Publish, Received, Refusal,
};
pub use clock::{Clock, SystemClock};
pub use job::{Job, JobKind};
pub use queue::{EmbeddedQueue, OpenReport, QueueIdentity, QueueLimits};
pub use queue_fs::QueueFs;
#[cfg(target_os = "linux")]
pub use queue_fs::RealQueueFs;
pub use queue_key::queue_key;

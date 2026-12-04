//! Program identity resolution: who is calling, from a pidfd and `/proc` (M-2, M-3, M-17).

mod cgroup;
mod error;
mod launch_flags;
mod proc_stat;
mod proc_status;

pub use cgroup::{MAX_CGROUP_LEN, parse_cgroup};
pub use error::IdentityError;
pub use launch_flags::{LaunchFlag, LaunchFlags, MAX_CMDLINE_LEN, MAX_ENVIRON_LEN};
pub use proc_stat::{MAX_STAT_LEN, ProcStat};
pub use proc_status::{MAX_STATUS_LEN, ProcStatus};

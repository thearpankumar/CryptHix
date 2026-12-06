//! Program identity resolution: who is calling, from a pidfd and `/proc` (M-2, M-3, M-17).

mod agent_evidence;
mod cgroup;
mod error;
mod hash_cache;
mod integrity;
mod launch_flags;
mod namespaces;
mod proc_stat;
mod proc_status;
mod process_identity;
mod program_id;
#[cfg(target_os = "linux")]
mod resolver;

pub use agent_evidence::{
    AgentEvidence, ENV_MARKERS, LauncherScope, MAX_SCRIPT_ARG_LEN, MAX_SCRIPT_ARGS, env_markers,
    script_args,
};
pub use cgroup::{MAX_CGROUP_LEN, parse_cgroup};
pub use error::IdentityError;
pub use hash_cache::{ExeStat, HashCache, MAX_CACHE_ENTRIES, RACY_NANOS};
pub use integrity::{BinaryIntegrity, Requirement};
pub use launch_flags::{LaunchFlag, LaunchFlags, MAX_CMDLINE_LEN, MAX_ENVIRON_LEN, passwd_home};
pub use namespaces::{NamespaceIds, Placement};
pub use proc_stat::{MAX_STAT_LEN, ProcStat};
pub use proc_status::{MAX_STATUS_LEN, ProcStatus};
pub use process_identity::{Ancestor, Ancestry, HardeningMode, ProcessIdentity};
pub use program_id::{ExeHash, FileId, ProgramId};
#[cfg(target_os = "linux")]
pub use resolver::{
    DirectOpener, MAX_ANCESTORS, MAX_EXE_BYTES, MAX_HASH_BYTES_PER_RESOLVE, ProcFile, ProcOpener,
    Resolver, ResolverStats, hash_executable, own_namespaces,
};

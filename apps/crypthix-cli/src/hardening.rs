//! Process hardening: no core dumps and no ptrace attach (M-13, R-26, R-28).

/// What the process is set to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DumpState {
    /// Whether the kernel would write a core dump.
    pub dumpable: bool,
    /// The soft `RLIMIT_CORE`, `None` for unlimited.
    pub core_limit: Option<u64>,
}

/// Makes the process non-dumpable and sets `RLIMIT_CORE` to 0.
///
/// # Errors
///
/// The system's error text.
pub fn harden() -> Result<(), String> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|error| format!("cannot make the process non-dumpable: {error}"))?;
    let zero = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, zero).map_err(|error| format!("cannot set the core limit: {error}"))
}

/// Reads the current dump settings.
///
/// # Errors
///
/// The system's error text.
pub fn dump_state() -> Result<DumpState, String> {
    use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};
    let dumpable =
        dumpable_behavior().map_err(|error| format!("cannot read the dumpable flag: {error}"))?;
    Ok(DumpState {
        dumpable: dumpable != DumpableBehavior::NotDumpable,
        core_limit: getrlimit(Resource::Core).current,
    })
}

/// Whether `bpf` is in the active LSM list (the contents of `/sys/kernel/security/lsm`).
///
/// This is half of what Full mode needs (M-13, threat model 3.2): the other half is the root
/// helper, which does not exist yet, so the CLI reports Degraded whatever this says and shows
/// this as a fact beside it. Nothing is probed for a helper: a stand-in would let a file at some
/// path switch the claim to Full.
#[must_use]
pub fn bpf_lsm_active(lsm_list: &str) -> bool {
    lsm_list.trim().split(',').any(|name| name == "bpf")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_disables_dumps_and_core_limit() {
        harden().expect("hardens");
        let state = dump_state().expect("reads");
        assert!(!state.dumpable, "still dumpable");
        assert_eq!(state.core_limit, Some(0));
    }

    #[test]
    fn bpf_lsm_is_found_by_whole_name_only() {
        assert!(bpf_lsm_active("lockdown,yama,bpf"));
        assert!(bpf_lsm_active("bpf\n"));
        assert!(!bpf_lsm_active("lockdown,yama"));
        assert!(!bpf_lsm_active(""));
        assert!(!bpf_lsm_active("lockdown,xbpf,bpfx"));
    }
}

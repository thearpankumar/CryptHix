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

/// The hardening mode (M-13).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// BPF-LSM active and the root helper installed.
    Full,
    /// Anything else.
    Degraded,
}

/// The mode from the contents of `/sys/kernel/security/lsm` and whether a root helper exists.
#[must_use]
pub fn mode_from(lsm_list: &str, root_helper: bool) -> Mode {
    if root_helper && lsm_list.trim().split(',').any(|name| name == "bpf") {
        Mode::Full
    } else {
        Mode::Degraded
    }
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
    fn full_mode_needs_bpf_lsm_and_the_root_helper() {
        assert_eq!(mode_from("lockdown,yama,bpf", true), Mode::Full);
        assert_eq!(mode_from("lockdown,yama,bpf", false), Mode::Degraded);
        assert_eq!(mode_from("lockdown,yama", true), Mode::Degraded);
        assert_eq!(mode_from("", true), Mode::Degraded);
        assert_eq!(mode_from("lockdown,xbpf,bpfx", true), Mode::Degraded);
    }
}

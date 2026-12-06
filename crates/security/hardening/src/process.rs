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

/// Drops every capability of the process: the ambient set, then the effective, permitted and
/// inheritable sets. The key holder calls it first (M-29): it needs none. The front calls it
/// once the inspector is started and before it starts a thread, since nothing in the front uses
/// the `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` the unit grants (OQ-7): the inspector alone
/// holds them.
///
/// # Errors
///
/// The system's error text, or a capability that is still held after the attempt.
pub fn drop_all_capabilities() -> Result<(), String> {
    use rustix::thread::{
        CapabilitySet, CapabilitySets, clear_ambient_capability_set, set_capabilities,
    };
    clear_ambient_capability_set()
        .map_err(|error| format!("cannot clear the ambient capabilities: {error}"))?;
    set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(|error| format!("cannot drop the capabilities: {error}"))?;
    if holds_any_capability()? {
        return Err("a capability is still held after dropping them".to_owned());
    }
    Ok(())
}

/// Clears the ambient and the inheritable capability sets and keeps the effective and permitted
/// ones: nothing the process starts after is given a capability (after `exec` a child's
/// capabilities come from its inheritable and ambient sets and its file's, and a filter with
/// `no_new_privs` ignores the file's). The inspector calls it at start.
///
/// # Errors
///
/// The system's error text.
pub fn drop_inherited_capabilities() -> Result<(), String> {
    use rustix::thread::{CapabilitySets, capabilities, clear_ambient_capability_set};
    clear_ambient_capability_set()
        .map_err(|error| format!("cannot clear the ambient capabilities: {error}"))?;
    let held = capabilities(None).map_err(|error| format!("cannot read capabilities: {error}"))?;
    rustix::thread::set_capabilities(
        None,
        CapabilitySets {
            effective: held.effective,
            permitted: held.permitted,
            inheritable: rustix::thread::CapabilitySet::empty(),
        },
    )
    .map_err(|error| format!("cannot clear the inheritable capabilities: {error}"))
}

/// Whether the process holds any capability in its effective, permitted or inheritable set.
///
/// # Errors
///
/// The system's error text.
pub fn holds_any_capability() -> Result<bool, String> {
    let sets = rustix::thread::capabilities(None)
        .map_err(|error| format!("cannot read the capabilities: {error}"))?;
    Ok(!sets.effective.is_empty() || !sets.permitted.is_empty() || !sets.inheritable.is_empty())
}

/// Makes `command`'s child start with a real-time timer that sends it `SIGALRM` after `limit`: it
/// is set before the program runs and `exec` keeps it, so a program that hangs ends itself and
/// its parent needs no call that signals another process.
#[cfg(target_os = "linux")]
#[expect(unsafe_code, reason = "`pre_exec` has no safe form")]
pub fn end_child_after(command: &mut std::process::Command, limit: std::time::Duration) {
    use std::os::unix::process::CommandExt;
    let timer = libc::itimerval {
        it_interval: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        it_value: libc::timeval {
            tv_sec: libc::time_t::try_from(limit.as_secs()).unwrap_or(libc::time_t::MAX),
            tv_usec: libc::suseconds_t::from(limit.subsec_micros()),
        },
    };
    // SAFETY: the closure runs between `fork` and `exec`, makes one system call and allocates
    // nothing.
    unsafe {
        command.pre_exec(move || {
            if libc::setitimer(libc::ITIMER_REAL, &raw const timer, std::ptr::null_mut()) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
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
    fn clearing_the_inherited_capabilities_keeps_what_is_held_and_leaves_no_inheritable_one() {
        // Whatever this thread held, it holds the same effective and permitted sets after, and
        // nothing inheritable or ambient (an unprivileged test holds nothing at all).
        let before = rustix::thread::capabilities(None).expect("reads");
        drop_inherited_capabilities().expect("clears");
        let after = rustix::thread::capabilities(None).expect("reads");
        assert_eq!(after.effective, before.effective);
        assert_eq!(after.permitted, before.permitted);
        assert!(after.inheritable.is_empty());
        drop_inherited_capabilities().expect("clears again");
    }

    #[test]
    fn dropping_every_capability_leaves_none() {
        // Run on a thread of its own is not enough (capabilities are per thread), so this test
        // only checks the end state: nothing held, whatever it held before.
        drop_all_capabilities().expect("drops");
        assert!(!holds_any_capability().expect("reads"));
        // Dropping twice is fine.
        drop_all_capabilities().expect("drops again");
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

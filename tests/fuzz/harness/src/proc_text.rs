//! The parsers of `/proc` text never panic and keep their bounds.

use crypthix_policy::identity::{
    IdentityError, LaunchFlag, LaunchFlags, MAX_CGROUP_LEN, MAX_CMDLINE_LEN, MAX_ENVIRON_LEN,
    MAX_STAT_LEN, MAX_STATUS_LEN, ProcStat, ProcStatus, parse_cgroup,
};

/// Parses `data[1..]` as the `/proc` file `data[0]` selects: 0 `stat`, 1 `status`, 2 `cgroup`,
/// 3 `environ`, 4 `cmdline`, anything else the executable's path.
///
/// # Panics
///
/// If text over a parser's bound is not refused as `Limit`, or an over-long `environ` does not
/// set the unreadable flag.
pub fn proc_text(data: &[u8]) {
    let Some((selector, body)) = data.split_first() else {
        return;
    };
    let over = |bound: usize| body.len() > bound;
    match selector {
        0 => {
            let parsed = ProcStat::parse(body);
            assert!(
                !over(MAX_STAT_LEN) || parsed == Err(IdentityError::Limit),
                "stat bound"
            );
        }
        1 => {
            let parsed = ProcStatus::parse(body);
            assert!(
                !over(MAX_STATUS_LEN) || parsed == Err(IdentityError::Limit),
                "status bound"
            );
        }
        2 => {
            let parsed = parse_cgroup(body);
            assert!(
                !over(MAX_CGROUP_LEN) || parsed == Err(IdentityError::Limit),
                "cgroup bound"
            );
        }
        3 => {
            let mut flags = LaunchFlags::none();
            flags.add_environ(body);
            assert!(
                !over(MAX_ENVIRON_LEN) || flags.contains(LaunchFlag::EnvironmentUnreadable),
                "an environment past its bound must not be trusted"
            );
        }
        4 => {
            let mut flags = LaunchFlags::none();
            flags.add_cmdline(b"/usr/bin/git", body);
            assert!(
                !over(MAX_CMDLINE_LEN) || flags.contains(LaunchFlag::EnvironmentUnreadable),
                "a command line past its bound must not be trusted"
            );
            if over(MAX_CMDLINE_LEN) {
                // What lies past the bound is not read, so it cannot set a flag by itself.
                let mut head = LaunchFlags::none();
                head.add_cmdline(b"/usr/bin/git", &body[..MAX_CMDLINE_LEN]);
                for flag in [LaunchFlag::InlineCode, LaunchFlag::ToolOverride] {
                    assert_eq!(flags.contains(flag), head.contains(flag), "{flag:?}");
                }
            }
        }
        _ => {
            let mut flags = LaunchFlags::none();
            flags.add_exe_path(body);
        }
    }
}

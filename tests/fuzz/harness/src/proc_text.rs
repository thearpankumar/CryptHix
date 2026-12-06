//! The parsers of `/proc` text never panic and keep their bounds.

use crypthix_policy::identity::{
    IdentityError, LaunchFlag, LaunchFlags, MAX_CGROUP_LEN, MAX_CMDLINE_LEN, MAX_ENVIRON_LEN,
    MAX_STAT_LEN, MAX_STATUS_LEN, ProcStat, ProcStatus, parse_cgroup,
};

/// Parses `data[1..]` as the `/proc` file `data[0]` selects: 0 `stat`, 1 `status`, 2 `cgroup`,
/// 3 `environ`, 4 `cmdline`, 6 the `PATH` entry of an `environ` (U2, M-25), anything else the
/// executable's path.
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
            flags.add_environ(body, 1000, || None);
            assert!(
                !over(MAX_ENVIRON_LEN) || flags.contains(LaunchFlag::EnvironmentUnreadable),
                "an environment past its bound must not be trusted"
            );
        }
        4 => {
            let mut flags = LaunchFlags::none();
            flags.add_cmdline(b"/usr/bin/git", body, || false);
            assert!(
                !over(MAX_CMDLINE_LEN) || flags.contains(LaunchFlag::EnvironmentUnreadable),
                "a command line past its bound must not be trusted"
            );
            if over(MAX_CMDLINE_LEN) {
                // What lies past the bound is not read: the text is untrusted as a whole.
                assert!(
                    !flags.any_except(&[LaunchFlag::EnvironmentUnreadable]),
                    "{flags:?}"
                );
            }
        }
        6 => {
            // The folders asked about never pass 64, and a search path that no folder vouches for
            // is never safe.
            let environ = [b"PATH=", body].concat();
            let mut asked = 0_usize;
            let mut flags = LaunchFlags::none();
            flags.add_search_path(&environ, |_| {
                asked += 1;
                true
            });
            assert!(asked <= 64, "folders asked about: {asked}");
            let mut unvouched = LaunchFlags::none();
            unvouched.add_search_path(&environ, |_| false);
            assert!(
                unvouched.contains(LaunchFlag::UnsafeSearchPath),
                "a search path with no protected folder must not be trusted"
            );
        }
        _ => {
            let mut flags = LaunchFlags::none();
            flags.add_exe_path(body);
        }
    }
}

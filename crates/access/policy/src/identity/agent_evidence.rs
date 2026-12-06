//! What a process shows that agent matching reads (M-4): its cgroup, the arguments of an
//! interpreter (the script it runs) and the environment markers that agents export.
//!
//! All of it is read from `/proc` like the rest of an identity and all of it is forgeable by the
//! process itself (a command line can be rewritten, a variable removed, a cgroup moved when the
//! user manager delegates one), so every kind of it may *deny* (a false match costs a program its
//! secrets, a false miss is the best-effort limit of R-65) and only the launcher's control group
//! may *grant* (with a pinned hash, which is not evidence read from `/proc` but the program's
//! content): a name, a path, a script argument or a variable that a program can show gives it
//! nothing. The scope's name is forgeable too (`systemd-run --user --scope --unit=...`), so a
//! forged scope is a false match that grants: the residual of R-65 (5).

use crate::identity::MAX_CMDLINE_LEN;
use crate::rules::ProgramKind;

/// The most arguments after the program name that are kept.
pub const MAX_SCRIPT_ARGS: usize = 8;
/// The most bytes of one kept argument; a longer one is cut.
pub const MAX_SCRIPT_ARG_LEN: usize = 1024;

/// The environment variables that an agent exports to the commands it runs: Claude Code sets
/// `CLAUDECODE=1` in every command's environment; Codex sets `CODEX_SANDBOX_NETWORK_DISABLED=1`
/// when a command runs without network and `CODEX_SANDBOX` under its macOS sandbox. A process
/// that removes them (`env -i`) is not marked: R-65.
pub const ENV_MARKERS: [&str; 3] = [
    "CLAUDECODE",
    "CODEX_SANDBOX",
    "CODEX_SANDBOX_NETWORK_DISABLED",
];

/// The facts of one process that agent matching reads.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AgentEvidence {
    /// The cgroup v2 path, if the process has one.
    pub cgroup: Option<String>,
    /// Whether the `cgroup` file could not be read or parsed, which makes `cgroup` unknown.
    pub cgroup_unreadable: bool,
    /// The first arguments of an interpreter's command line (the script path among them).
    pub script_args: Vec<Vec<u8>>,
    /// Whether the command line of an interpreter could not be read.
    pub cmdline_unreadable: bool,
    /// The agent environment markers the process started with.
    pub markers: Vec<&'static str>,
    /// Each launcher-named segment of `cgroup`, outermost first, with the cgroup's identity
    /// (the inode of its directory) as read from the control group file system.
    pub scopes: Vec<LauncherScope>,
    /// Whether the outermost launcher scope in `scopes` is one the daemon registered:
    /// set by `ScopeRegistry::vouch`, never by the resolver.
    pub registered: bool,
}

/// One launcher-named control group of a process.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LauncherScope {
    /// The cgroup path up to and including the segment.
    pub path: String,
    /// The inode of its directory, or `None` when it could not be read.
    pub id: Option<u64>,
}

/// The arguments of `cmdline` (NUL separated, argument zero first) that can name a script, for a
/// program that runs scripts: up to [`MAX_SCRIPT_ARGS`] arguments, each cut at
/// [`MAX_SCRIPT_ARG_LEN`]. Every argument is kept, option or not, because an option's value
/// cannot be told from the script without each runtime's grammar, and a match on any of them
/// only ever denies. A program that does not run scripts has none.
#[must_use]
pub fn script_args(exe_path: &[u8], cmdline: &[u8]) -> Vec<Vec<u8>> {
    if ProgramKind::of_path(exe_path) != ProgramKind::Interpreter
        || cmdline.is_empty()
        || cmdline.len() > MAX_CMDLINE_LEN
    {
        return Vec::new();
    }
    let text = cmdline.strip_suffix(b"\0").unwrap_or(cmdline);
    text.split(|byte| *byte == 0)
        .skip(1)
        .take(MAX_SCRIPT_ARGS)
        .map(|arg| arg[..arg.len().min(MAX_SCRIPT_ARG_LEN)].to_vec())
        .collect()
}

/// The agent markers among the variables of `environ` (NUL separated `NAME=value`): the names
/// of [`ENV_MARKERS`] that are set to something, in table order.
#[must_use]
pub fn env_markers(environ: &[u8]) -> Vec<&'static str> {
    ENV_MARKERS
        .into_iter()
        .filter(|marker| {
            environ.split(|byte| *byte == 0).any(|entry| {
                entry
                    .strip_prefix(marker.as_bytes())
                    .and_then(|rest| rest.strip_prefix(b"="))
                    .is_some_and(|value| !value.is_empty())
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_node_script_is_among_the_kept_arguments() {
        let cmd = b"node\0/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js\0--resume\0";
        let args = script_args(b"/usr/bin/node", cmd);
        assert_eq!(
            args[0],
            b"/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"
        );
        assert_eq!(args.len(), 2);
    }

    #[test]
    fn options_with_values_before_the_script_keep_it_in_reach() {
        let cmd = b"node\0--max-old-space-size=4096\0-r\0x.js\0/opt/codex/bin/codex.js\0";
        let args = script_args(b"/usr/bin/node", cmd);
        assert!(args.iter().any(|a| a == b"/opt/codex/bin/codex.js"));
    }

    #[test]
    fn a_program_that_runs_no_scripts_has_none() {
        let cmd = b"cat\0/x/@anthropic-ai/claude-code/cli.js\0";
        assert_eq!(script_args(b"/usr/bin/cat", cmd), Vec::<Vec<u8>>::new());
        assert_eq!(script_args(b"/usr/bin/node", b""), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn the_count_and_length_are_bounded_exactly() {
        let mut cmd = b"python3\0".to_vec();
        for n in 0..(MAX_SCRIPT_ARGS + 3) {
            cmd.extend_from_slice(format!("a{n}\0").as_bytes());
        }
        let args = script_args(b"/usr/bin/python3.13", &cmd);
        assert_eq!(args.len(), MAX_SCRIPT_ARGS);
        let mut long = b"node\0".to_vec();
        long.extend(std::iter::repeat_n(b'x', MAX_SCRIPT_ARG_LEN + 5));
        long.push(0);
        assert_eq!(
            script_args(b"/usr/bin/node", &long)[0].len(),
            MAX_SCRIPT_ARG_LEN
        );
        assert_eq!(
            script_args(b"/usr/bin/node", &vec![b'a'; MAX_CMDLINE_LEN + 1]),
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn markers_are_found_by_exact_name_and_need_a_value() {
        let env = b"HOME=/h\0CLAUDECODE=1\0CODEX_SANDBOX_NETWORK_DISABLED=1\0";
        assert_eq!(
            env_markers(env),
            vec!["CLAUDECODE", "CODEX_SANDBOX_NETWORK_DISABLED"]
        );
        assert_eq!(env_markers(b"CLAUDECODE=\0"), Vec::<&str>::new());
        assert_eq!(
            env_markers(b"XCLAUDECODE=1\0CLAUDECODE2=1\0CLAUDECODE\0"),
            Vec::<&str>::new()
        );
        assert_eq!(env_markers(b""), Vec::<&str>::new());
    }
}

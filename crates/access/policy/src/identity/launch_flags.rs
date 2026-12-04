//! The launch-environment check (M-17).

/// One reason to treat a program as untrusted for this launch (M-17, M-25).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LaunchFlag {
    /// A variable of the dynamic loader is set: `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH` or any
    /// other `LD_` name (`LD_BIND_NOW` and the like are tuning, but a loader switch that is not
    /// known today is one that may be tomorrow).
    LoaderEnvironment,
    /// `GCONV_PATH` is set.
    GconvPath,
    /// An interpreter's hook variable is set: the names of [`HOOK_VARIABLES`] (`NODE_OPTIONS`,
    /// `PYTHONSTARTUP`, `PERL5LIB`, `RUBYOPT`, `BASH_ENV`, `JAVA_TOOL_OPTIONS` and more) or a
    /// `BASH_FUNC_` function.
    InterpreterHook,
    /// A git or ssh command override: a variable of [`OVERRIDE_VARIABLES`] or any `GIT_CONFIG_`
    /// name, or on the command line `git -c`, `git --config-env`, `ssh -o ProxyCommand=...`
    /// (also `LocalCommand`, `PermitLocalCommand`, `KnownHostsCommand`) and `ssh -F` (M-17,
    /// T-06, T-71). It is judged from the executable's name as the kernel gives it, never from
    /// `argv[0]`.
    ToolOverride,
    /// The command line gives code inline or from a module path: a lone `-` (code on standard
    /// input), `--eval`, `--print`, `--require`, `--import`, `--loader`, `--command` (also with
    /// `=`), or a short-option cluster that holds `c`, `e`, `E`, `p`, `m` or `r` (`python3 -c`,
    /// `python3 -Bc`, `bash -lc`, `node -pe`, `perl -E`, `python3 -m`, `ruby -r`). Every argument
    /// is read, whatever its place: a cluster is not told from a script's own option, so
    /// `python3 app.py -p 8080` is flagged too, which only withdraws a secret grant.
    InlineCode,
    /// A package manager's lifecycle script or a build script runs it (`npm_lifecycle_event`,
    /// `CARGO_MANIFEST_DIR` with `OUT_DIR`, `PIP_BUILD_TRACKER`, `UV_INTERNAL__PARENT_INTERPRETER`)
    /// (M-25).
    LifecycleScript,
    /// Another process traces it.
    Traced,
    /// Its executable is the dynamic loader, so what runs is not what the hash names.
    Loader,
    /// Its executable is a memfd, which has no file behind it.
    MemfdExe,
    /// Its executable was deleted or replaced after it started.
    DeletedExe,
    /// Its environment could not be read, so the check could not be made.
    EnvironmentUnreadable,
}

/// The set of [`LaunchFlag`]s of one launch.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct LaunchFlags(u16);

impl LaunchFlags {
    /// The empty set.
    #[must_use]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Adds a flag.
    pub fn insert(&mut self, flag: LaunchFlag) {
        self.0 |= 1 << (flag as u16);
    }

    /// Whether the flag is set.
    #[must_use]
    pub const fn contains(self, flag: LaunchFlag) -> bool {
        self.0 & (1 << (flag as u16)) != 0
    }

    /// Whether any flag is set.
    #[must_use]
    pub const fn any(self) -> bool {
        self.0 != 0
    }

    /// Adds what the NUL-separated `environ` text shows. It reads at most
    /// [`MAX_ENVIRON_LEN`] bytes; a longer text sets [`LaunchFlag::EnvironmentUnreadable`], since
    /// a variable past the bound could hide a flag.
    pub fn add_environ(&mut self, environ: &[u8]) {
        if environ.len() > MAX_ENVIRON_LEN {
            self.insert(LaunchFlag::EnvironmentUnreadable);
        }
        let (mut manifest, mut out_dir) = (false, false);
        for entry in environ.split(|byte| *byte == 0) {
            let name = entry.split(|byte| *byte == b'=').next().unwrap_or_default();
            if name.starts_with(b"LD_") {
                self.insert(LaunchFlag::LoaderEnvironment);
                continue;
            }
            if name.starts_with(b"GIT_CONFIG_") {
                self.insert(LaunchFlag::ToolOverride);
                continue;
            }
            if name.starts_with(b"BASH_FUNC_") {
                self.insert(LaunchFlag::InterpreterHook);
                continue;
            }
            match name {
                b"GCONV_PATH" => self.insert(LaunchFlag::GconvPath),
                _ if HOOK_VARIABLES.iter().any(|hook| hook.as_bytes() == name) => {
                    self.insert(LaunchFlag::InterpreterHook);
                }
                _ if OVERRIDE_VARIABLES
                    .iter()
                    .any(|over| over.as_bytes() == name) =>
                {
                    self.insert(LaunchFlag::ToolOverride);
                }
                b"npm_lifecycle_event"
                | b"PIP_BUILD_TRACKER"
                | b"UV_INTERNAL__PARENT_INTERPRETER" => self.insert(LaunchFlag::LifecycleScript),
                b"CARGO_MANIFEST_DIR" => manifest = true,
                b"OUT_DIR" => out_dir = true,
                _ => {}
            }
        }
        if manifest && out_dir {
            self.insert(LaunchFlag::LifecycleScript);
        }
    }

    /// Adds what the NUL-separated `cmdline` text of the program at `exe_path` shows
    /// ([`LaunchFlag::InlineCode`], [`LaunchFlag::ToolOverride`]). It reads at most
    /// [`MAX_CMDLINE_LEN`] bytes; a longer text sets [`LaunchFlag::EnvironmentUnreadable`], since
    /// an argument past the bound could hide a flag.
    ///
    /// The command line is the process's own memory and it can rewrite it after it started
    /// (R-34): it is evidence against a program, never for one.
    pub fn add_cmdline(&mut self, exe_path: &[u8], cmdline: &[u8]) {
        if cmdline.len() > MAX_CMDLINE_LEN {
            self.insert(LaunchFlag::EnvironmentUnreadable);
        }
        let shown = cmdline.get(..MAX_CMDLINE_LEN).unwrap_or(cmdline);
        let args: Vec<&[u8]> = shown.split(|byte| *byte == 0).skip(1).collect();
        if args.iter().any(|arg| is_inline(arg)) {
            self.insert(LaunchFlag::InlineCode);
        }
        let name = exe_path
            .strip_suffix(b" (deleted)")
            .unwrap_or(exe_path)
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or_default();
        let overridden = match name {
            b"git" => git_override(&args),
            b"ssh" | b"scp" | b"sftp" => ssh_override(&args),
            _ => false,
        };
        if overridden {
            self.insert(LaunchFlag::ToolOverride);
        }
    }

    /// Adds what the executable's path as `readlink` gives shows: a deleted file, a memfd, the
    /// dynamic loader.
    pub fn add_exe_path(&mut self, path: &[u8]) {
        let path = match path.strip_suffix(b" (deleted)") {
            Some(live) => {
                self.insert(LaunchFlag::DeletedExe);
                live
            }
            None => path,
        };
        if path.starts_with(b"/memfd:") {
            self.insert(LaunchFlag::MemfdExe);
        }
        let name = path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
        let loader = name.starts_with(b"ld-") && name.windows(3).any(|part| part == b".so")
            || name.starts_with(b"ld.so");
        if loader {
            self.insert(LaunchFlag::Loader);
        }
    }

    /// Adds [`LaunchFlag::Traced`] for a non-zero tracer.
    pub fn add_tracer(&mut self, tracer_pid: u32) {
        if tracer_pid != 0 {
            self.insert(LaunchFlag::Traced);
        }
    }
}

/// Variables that run code or load files when an interpreter or a shell starts.
pub const HOOK_VARIABLES: [&str; 28] = [
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTHONBREAKPOINT",
    "PYTHONINSPECT",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "SHELLOPTS",
    "ZDOTDIR",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "LUA_INIT",
    "LUA_PATH",
    "LUA_CPATH",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
    "DOTNET_STARTUP_HOOKS",
    "R_PROFILE_USER",
];

/// Variables that make `git` or `ssh` run a command or read a config the user did not choose
/// (the `GIT_CONFIG_` names are matched by prefix).
pub const OVERRIDE_VARIABLES: [&str; 8] = [
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_PROXY_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_EXTERNAL_DIFF",
    "GIT_TEMPLATE_DIR",
];

/// Whether one argument gives code inline or a module to run (see [`LaunchFlag::InlineCode`]).
fn is_inline(arg: &[u8]) -> bool {
    if arg == b"-" {
        return true;
    }
    if let Some(long) = arg.strip_prefix(b"--") {
        let name = long.split(|byte| *byte == b'=').next().unwrap_or_default();
        return matches!(
            name,
            b"eval" | b"print" | b"require" | b"import" | b"loader" | b"command"
        );
    }
    arg.strip_prefix(b"-")
        .is_some_and(|cluster| cluster.iter().any(|byte| b"ceEpmr".contains(byte)))
}

/// `git` global options before the subcommand that set configuration: `-c name=value` and
/// `--config-env`. Later arguments belong to the subcommand (`git commit -c <commit>`).
fn git_override(args: &[&[u8]]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            b"-c" => return true,
            _ if arg.starts_with(b"--config-env") => return true,
            _ if arg.starts_with(b"--exec-path=") => return true,
            b"-C" | b"--git-dir" | b"--work-tree" | b"--namespace" => {
                args.next();
            }
            _ if arg.starts_with(b"-") => {}
            _ => return false,
        }
    }
    false
}

/// `ssh -F file` and `-o` options that run a command.
fn ssh_override(args: &[&[u8]]) -> bool {
    let runs_command = |option: &[u8]| {
        let lower = option.to_ascii_lowercase();
        [
            &b"proxycommand"[..],
            b"localcommand",
            b"permitlocalcommand",
            b"knownhostscommand",
        ]
        .iter()
        .any(|name| lower.starts_with(name))
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            b"-F" => return true,
            b"-o" => {
                if args.next().is_some_and(|option| runs_command(option)) {
                    return true;
                }
            }
            _ => {
                if arg.starts_with(b"-F") || arg.strip_prefix(b"-o").is_some_and(runs_command) {
                    return true;
                }
            }
        }
    }
    false
}

/// The longest `environ` read, in bytes.
pub const MAX_ENVIRON_LEN: usize = 256 * 1024;
/// The longest `cmdline` read, in bytes.
pub const MAX_CMDLINE_LEN: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    fn environ(entries: &[&str]) -> LaunchFlags {
        let mut text = Vec::new();
        for entry in entries {
            text.extend_from_slice(entry.as_bytes());
            text.push(0);
        }
        let mut flags = LaunchFlags::none();
        flags.add_environ(&text);
        flags
    }

    #[test]
    fn a_clean_environment_has_no_flag() {
        assert!(!environ(&["PATH=/usr/bin", "HOME=/home/a", "XLD_LIBRARY_PATH=1"]).any());
        assert!(!environ(&[]).any());
    }

    #[test]
    fn each_dangerous_variable_sets_its_flag() {
        let cases = [
            ("LD_PRELOAD=/tmp/x.so", LaunchFlag::LoaderEnvironment),
            ("LD_AUDIT=/tmp/x.so", LaunchFlag::LoaderEnvironment),
            ("LD_LIBRARY_PATH=/tmp", LaunchFlag::LoaderEnvironment),
            ("GCONV_PATH=/tmp", LaunchFlag::GconvPath),
            ("NODE_OPTIONS=--require x", LaunchFlag::InterpreterHook),
            ("PYTHONSTARTUP=/tmp/s.py", LaunchFlag::InterpreterHook),
            ("PYTHONPATH=/tmp", LaunchFlag::InterpreterHook),
            ("BASH_ENV=/tmp/e", LaunchFlag::InterpreterHook),
            ("GIT_SSH_COMMAND=x", LaunchFlag::ToolOverride),
            ("GIT_CONFIG_PARAMETERS='a'", LaunchFlag::ToolOverride),
            (
                "npm_lifecycle_event=postinstall",
                LaunchFlag::LifecycleScript,
            ),
            ("LD_PRELOAD=", LaunchFlag::LoaderEnvironment),
        ];
        for (entry, flag) in cases {
            assert!(environ(&[entry]).contains(flag), "{entry}");
        }
        // Names are exact and case matters: the loader and the kernel read exact names.
        assert!(!environ(&["ld_preload=/x"]).any());
    }

    #[test]
    fn a_build_script_needs_both_cargo_variables() {
        assert!(!environ(&["CARGO_MANIFEST_DIR=/p"]).any());
        assert!(
            environ(&["CARGO_MANIFEST_DIR=/p", "OUT_DIR=/o"]).contains(LaunchFlag::LifecycleScript)
        );
    }

    #[test]
    fn an_environment_over_the_bound_cannot_hide_a_flag() {
        let mut text = vec![b'a'; MAX_ENVIRON_LEN];
        text.push(0);
        text.extend_from_slice(b"LD_PRELOAD=/x\0");
        let mut flags = LaunchFlags::none();
        flags.add_environ(&text);
        assert!(flags.contains(LaunchFlag::EnvironmentUnreadable));
    }

    fn cmdline(exe: &[u8], args: &[u8]) -> LaunchFlags {
        let mut flags = LaunchFlags::none();
        flags.add_cmdline(exe, args);
        flags
    }

    #[test]
    fn inline_code_in_the_command_line() {
        for args in [
            &b"python3\0-c\0print(1)\0"[..],
            b"node\0-e\0x\0",
            b"x\0--eval\0y\0",
            b"x\0-p\0y\0",
            // Combined short options, attached values, long forms with `=`, standard input,
            // modules and requires (M-17, M-25).
            b"python3\0-Bc\0print(1)\0",
            b"python3\0-Ic\0print(1)\0",
            b"bash\0-lc\0cat .env\0",
            b"sh\0-ec\0cat .env\0",
            b"node\0-pe\x001\0",
            b"perl\0-E\0say 1\0",
            b"python3\0-cprint(1)\0",
            b"node\0--eval=1\0",
            b"node\0--print=1\0",
            b"python3\0-\0",
            b"python3\0-m\0http.server\0",
            b"node\0-r\0./x.js\0app.js\0",
            b"node\0--require\0./x.js\0",
            b"node\0--import=./x.mjs\0",
            b"ruby\0-rx\0",
            // An option with a separate value does not hide a later one.
            b"python3\0-W\0error\0-c\0x\0",
        ] {
            let flags = cmdline(b"/usr/bin/python3", args);
            assert!(flags.contains(LaunchFlag::InlineCode), "{args:?}");
        }
        for args in [
            &b"python3\0script.py\0"[..],
            b"gcc\0-x\0",
            b"x\0--c\0",
            b"x\0--cache\0",
            b"x\0-v\0-W\0",
            b"",
        ] {
            let flags = cmdline(b"/usr/bin/python3", args);
            assert!(!flags.any(), "{args:?}");
        }
    }

    #[test]
    fn git_and_ssh_overrides_on_the_command_line() {
        for (exe, args) in [
            (
                &b"/usr/bin/git"[..],
                &b"git\0-c\0core.sshCommand=x\0status\0"[..],
            ),
            (b"/usr/bin/git", b"git\0-C\0/p\0-c\0a=b\0pull\0"),
            (b"/usr/bin/git", b"git\0--config-env=a=B\0pull\0"),
            (b"/usr/bin/git", b"git\0--config-env\0a=B\0pull\0"),
            (b"/usr/bin/git", b"git\0--exec-path=/tmp/x\0pull\0"),
            (b"/usr/bin/git (deleted)", b"git\0-c\0a=b\0"),
            // Judged from the executable, not from argv[0].
            (b"/usr/bin/git", b"innocent\0-c\0a=b\0status\0"),
            (b"/usr/bin/ssh", b"ssh\0-F\0/tmp/c\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-F/tmp/c\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0ProxyCommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-oProxyCommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0proxycommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0LocalCommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0PermitLocalCommand=yes\0host\0"),
            (b"/usr/bin/scp", b"scp\0-o\0KnownHostsCommand=x\0a\0b\0"),
            (b"/usr/bin/sftp", b"sftp\0-o\0ProxyCommand=x\0h\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(flags.contains(LaunchFlag::ToolOverride), "{exe:?} {args:?}");
        }
        for (exe, args) in [
            (&b"/usr/bin/git"[..], &b"git\0status\0"[..]),
            // `-c` after the subcommand is the subcommand's (`commit -c <commit>`).
            (b"/usr/bin/git", b"git\0commit\0-c\0abc\0"),
            (b"/usr/bin/git", b"git\0-C\0-c\0status\0"),
            (b"/usr/bin/ssh", b"ssh\0-p\x0022\0host\0"),
            (
                b"/usr/bin/ssh",
                b"ssh\0-o\0StrictHostKeyChecking=yes\0host\0",
            ),
            (b"/usr/bin/ssh", b"ssh\0-i\0key\0host\0"),
            (b"/usr/bin/cat", b"cat\0-c\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(
                !flags.contains(LaunchFlag::ToolOverride),
                "{exe:?} {args:?}"
            );
        }
    }

    #[test]
    fn a_command_line_is_read_to_its_bound_and_no_further() {
        let args = |len: usize| {
            let mut text = b"python3\0".to_vec();
            text.resize(len, b'a');
            text
        };
        let exact = cmdline(b"/usr/bin/python3", &args(MAX_CMDLINE_LEN));
        assert!(!exact.any());
        let over = cmdline(b"/usr/bin/python3", &args(MAX_CMDLINE_LEN + 1));
        assert!(over.contains(LaunchFlag::EnvironmentUnreadable));
        // A flag past the bound is not read, and the launch is untrusted instead.
        let mut hidden = args(MAX_CMDLINE_LEN);
        hidden.extend_from_slice(b"\0-c\0x\0");
        let flags = cmdline(b"/usr/bin/python3", &hidden);
        assert!(!flags.contains(LaunchFlag::InlineCode));
        assert!(flags.contains(LaunchFlag::EnvironmentUnreadable));
    }

    #[test]
    fn an_environment_at_its_bound_is_read() {
        let mut text = vec![b'a'; MAX_ENVIRON_LEN - 1];
        text.push(0);
        assert_eq!(text.len(), MAX_ENVIRON_LEN);
        let mut flags = LaunchFlags::none();
        flags.add_environ(&text);
        assert!(!flags.any());
    }

    #[test]
    fn every_listed_hook_variable_and_prefix_sets_its_flag() {
        for name in HOOK_VARIABLES {
            let entry = format!("{name}=/tmp/x");
            assert!(
                environ(&[&entry]).contains(LaunchFlag::InterpreterHook),
                "{name}"
            );
        }
        for name in OVERRIDE_VARIABLES {
            let entry = format!("{name}=/tmp/x");
            assert!(
                environ(&[&entry]).contains(LaunchFlag::ToolOverride),
                "{name}"
            );
        }
        for entry in ["BASH_FUNC_x%%=() { :; }", "BASH_FUNC_y()=() { :; }"] {
            assert!(
                environ(&[entry]).contains(LaunchFlag::InterpreterHook),
                "{entry}"
            );
        }
        for entry in [
            "GIT_CONFIG_KEY_0=core.sshCommand",
            "GIT_CONFIG_VALUE_0=x",
            "GIT_CONFIG_GLOBAL=/tmp/c",
            "GIT_CONFIG_SYSTEM=/tmp/c",
            "GIT_CONFIG_NOSYSTEM=1",
        ] {
            assert!(
                environ(&[entry]).contains(LaunchFlag::ToolOverride),
                "{entry}"
            );
        }
        for entry in ["LD_BIND_NOW=1", "LD_DEBUG=all", "LD_ASSUME_KERNEL=3"] {
            assert!(
                environ(&[entry]).contains(LaunchFlag::LoaderEnvironment),
                "{entry}"
            );
        }
        // Names that only look alike are not flagged.
        for entry in [
            "PYTHONUNBUFFERED=1",
            "PYTHONDONTWRITEBYTECODE=1",
            "GIT_AUTHOR_NAME=a",
            "ENVX=1",
        ] {
            assert!(!environ(&[entry]).any(), "{entry}");
        }
    }

    #[test]
    fn the_executable_path_and_the_tracer() {
        let cases = [
            (&b"/usr/bin/python3 (deleted)"[..], LaunchFlag::DeletedExe),
            (b"/memfd:payload (deleted)", LaunchFlag::MemfdExe),
            (b"/memfd:x", LaunchFlag::MemfdExe),
            (b"/usr/lib64/ld-linux-x86-64.so.2", LaunchFlag::Loader),
            (b"/lib/ld-musl-x86_64.so.1", LaunchFlag::Loader),
            (b"/usr/lib/ld.so", LaunchFlag::Loader),
        ];
        for (path, flag) in cases {
            let mut flags = LaunchFlags::none();
            flags.add_exe_path(path);
            assert!(flags.contains(flag), "{path:?}");
        }
        let mut flags = LaunchFlags::none();
        flags.add_exe_path(b"/usr/bin/ssh");
        flags.add_tracer(0);
        assert!(!flags.any());
        flags.add_tracer(5);
        assert!(flags.contains(LaunchFlag::Traced));
    }
}

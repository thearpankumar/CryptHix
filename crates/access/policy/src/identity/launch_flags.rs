//! The launch-environment check (M-17).

/// One reason to treat a program as untrusted for this launch (M-17, M-25).
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LaunchFlag {
    /// `LD_PRELOAD`, `LD_AUDIT` or `LD_LIBRARY_PATH` is set.
    LoaderEnvironment,
    /// `GCONV_PATH` is set.
    GconvPath,
    /// An interpreter's hook variable is set: `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`,
    /// `PYTHONHOME`, `PERL5OPT`, `RUBYOPT`, `BASH_ENV`, `ENV`.
    InterpreterHook,
    /// A git or ssh command override is set: `GIT_CONFIG_PARAMETERS`, `GIT_CONFIG_COUNT`,
    /// `GIT_SSH_COMMAND`, `GIT_SSH`.
    ToolOverride,
    /// The command line has `-c`, `-e`, `--eval`, `-p` or `--print`: code or a config override
    /// given inline (`python3 -c`, `node -e`, `git -c`).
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
            match name {
                b"LD_PRELOAD" | b"LD_AUDIT" | b"LD_LIBRARY_PATH" => {
                    self.insert(LaunchFlag::LoaderEnvironment);
                }
                b"GCONV_PATH" => self.insert(LaunchFlag::GconvPath),
                b"NODE_OPTIONS" | b"PYTHONSTARTUP" | b"PYTHONPATH" | b"PYTHONHOME"
                | b"PERL5OPT" | b"RUBYOPT" | b"BASH_ENV" | b"ENV" => {
                    self.insert(LaunchFlag::InterpreterHook);
                }
                b"GIT_CONFIG_PARAMETERS"
                | b"GIT_CONFIG_COUNT"
                | b"GIT_SSH_COMMAND"
                | b"GIT_SSH" => self.insert(LaunchFlag::ToolOverride),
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

    /// Adds what the NUL-separated `cmdline` text shows ([`LaunchFlag::InlineCode`]).
    pub fn add_cmdline(&mut self, cmdline: &[u8]) {
        let shown = cmdline.get(..MAX_CMDLINE_LEN).unwrap_or(cmdline);
        let inline = shown
            .split(|byte| *byte == 0)
            .skip(1)
            .any(|arg| matches!(arg, b"-c" | b"-e" | b"-p" | b"--eval" | b"--print"));
        if inline {
            self.insert(LaunchFlag::InlineCode);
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
        assert!(!environ(&["PATH=/usr/bin", "HOME=/home/a", "LD_LIBRARY_PATHX=1"]).any());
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

    #[test]
    fn inline_code_in_the_command_line() {
        for args in [
            &b"python3\0-c\0print(1)\0"[..],
            b"node\0-e\0x\0",
            b"git\0-c\0core.sshCommand=x\0status\0",
            b"x\0--eval\0y\0",
            b"x\0-p\0y\0",
        ] {
            let mut flags = LaunchFlags::none();
            flags.add_cmdline(args);
            assert!(flags.contains(LaunchFlag::InlineCode), "{args:?}");
        }
        for args in [
            &b"python3\0script.py\0"[..],
            b"gcc\0-cx\0",
            b"x\0--c\0",
            b"",
        ] {
            let mut flags = LaunchFlags::none();
            flags.add_cmdline(args);
            assert!(!flags.any(), "{args:?}");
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

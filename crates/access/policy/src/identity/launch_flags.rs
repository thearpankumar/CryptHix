//! The launch-environment check (M-17).
//!
//! The check fails closed. The program is told from the executable the kernel names (never from
//! `argv[0]`), and its command line is read the way that program reads it: getopt clusters,
//! attached values, `--name=value`, the end of options. An option that is not on the program's
//! harmless list makes the launch untrusted. A program the check has no parser for is untrusted
//! for any option, and any argument of an interpreter it knows is inline code. Every variable
//! of the environment must be on one harmless list or be one of the few whose value is checked
//! (`HOME`, the XDG base directories, the runtime directory, the agent and bus sockets against
//! the user's own, `EDITOR`, `VISUAL` and `PAGER` against a plain command name). A variable of
//! a family known to steer a program, a checked one that fails its check, a name set twice and
//! an environment that cannot be read make the launch untrusted for every rule; any other
//! variable sets [`LaunchFlag::UnlistedVariable`], which withdraws secret grants, secret asks
//! and steering writes only.

use crate::rules::{ProgramKind, program_stem};

/// One reason to treat a program as untrusted for this launch (M-17, M-25). Every flag makes a
/// caller untrusted for every rule except the few that `launch_is_untrusted` names as
/// harmless (a lifecycle script, a variable of no known family, the operands of a program the
/// check cannot read; the first two still refuse a secret and a steering write), so a flag added
/// later is untrusted too.
#[non_exhaustive]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum LaunchFlag {
    /// A variable of the dynamic loader is set (any `LD_` name), or one that names a module,
    /// plugin, driver or provider a library loads (`GTK_MODULES`, `QT_PLUGIN_PATH`,
    /// `GIO_EXTRA_MODULES`, `GST_PLUGIN_*`, `VK_*`, `OPENSSL_*` and the like).
    LoaderEnvironment,
    /// `GCONV_PATH` is set.
    GconvPath,
    /// A variable of a family that steers an interpreter is set and is not on the harmless
    /// list: `PYTHON*`, `NODE_*`, `PERL*`, `RUBY*`, `BASH_FUNC_*`, `BASH_ENV`, `ENV`, `PS4`,
    /// `AWKPATH`, `TCL*`, `JAVA_TOOL_OPTIONS`, `LUA_*`, `ELECTRON_RUN_AS_NODE`, `VIMINIT`,
    /// `GEM_*`, `FPATH` and the like, for any program.
    InterpreterHook,
    /// A git or ssh override: a `GIT_*` or `SSH_*` variable that is not on the harmless list,
    /// or on the command line of git, ssh, scp or sftp an option that is not on the tool's
    /// harmless list (`git -c`, `git --config-env`, `git --attr-source`, `ssh -F`, `ssh -S`,
    /// `ssh -A`, `ssh -o ProxyCommand=...`, in any cluster or attached form) (M-17, T-06, T-71).
    ToolOverride,
    /// An interpreter's command line gives code inline, from standard input or a descriptor
    /// (`-`, `/dev/...`, `/proc/...`, no script and an input that is not a terminal), or with
    /// an option that is not on its harmless list: `python3 -c`, `bash -lc`, `bash -s`,
    /// `node --import`, `perl -M`, an awk program given as an argument, `expect -c`, and any
    /// argument of an interpreter the check has no parser for (`deno eval`, `cargo --config`,
    /// a busybox applet).
    InlineCode,
    /// A package manager's lifecycle script or a build script runs it (`npm_lifecycle_event`,
    /// `CARGO_MANIFEST_DIR` with `OUT_DIR`, `PIP_BUILD_TRACKER`, `UV_INTERNAL__PARENT_INTERPRETER`)
    /// (M-25). Harmless for an ordinary grant: it withdraws a secret grant, a secret ask and a
    /// steering write.
    LifecycleScript,
    /// Another process traces it.
    Traced,
    /// Its executable is the dynamic loader, so what runs is not what the hash names.
    Loader,
    /// Its executable is a memfd, which has no file behind it.
    MemfdExe,
    /// Its executable was deleted or replaced after it started.
    DeletedExe,
    /// Its environment or command line could not be read, was over its bound, was empty or
    /// named a variable twice, so the check could not be made.
    EnvironmentUnreadable,
    /// A program the check has no parser for was given an option (`vim -c`, `code --inspect`,
    /// a renamed copy of an interpreter given `-c`).
    UnparsedOptions,
    /// A program the check has no parser for and does not know as an interpreter was given
    /// operands, or none with an input that is not a terminal: the check cannot tell whether
    /// it runs code it was given. Harmless only for a rule that names the program by a system
    /// path and does not declare it an interpreter.
    UnparsedArguments,
    /// A variable that is not on the harmless list and of no family known to steer a program
    /// is set (`XDG_DATA_DIRS`, `QT_*`, `TMPDIR`, `VIRTUAL_ENV`, a name exported by hand), or
    /// `EDITOR`, `VISUAL` or `PAGER` is more than a plain command name. Harmless for an
    /// ordinary grant: it withdraws a secret grant, a secret ask and a steering write.
    UnlistedVariable,
    /// Its executable is on a file system the kernel does not keep itself (FUSE, NFS, CIFS, 9P,
    /// Ceph, AFS or any type not known to be local), whose server can show the daemon an owner
    /// and bytes that are not what runs.
    UntrustedFileSystem,
    /// A checked variable (`HOME`, an XDG base directory, `XDG_RUNTIME_DIR`,
    /// `DBUS_SESSION_BUS_ADDRESS`) is not the user's own, so a program reads its configuration
    /// or reaches its bus elsewhere.
    ForeignLocation,
    /// The command line of git, scp or sftp names a file the tool would read or ship for its
    /// caller: a git subcommand that is not one of the few that only talk to a remote
    /// (`git diff --no-index`, `show`, `cat-file`, `hash-object`, `archive`), an scp operand that
    /// is a local file or `-f`/`-t`, any sftp (its commands come from standard input, and `put`
    /// ships a local file). Such a tool is a confused deputy for a secret grant: harmless for an
    /// ordinary grant and for a steering write, it withdraws a secret grant and a secret ask
    /// (T-06, T-71, F-114).
    FileOperands,
    /// A folder of the search path (`PATH`) is not a plain, absolute folder that only root can
    /// write, so another program can sit behind the plain name a trusted program starts (R-34 (9)).
    /// Harmless for an ordinary grant: it withdraws a secret grant, a secret ask and a
    /// steering write.
    UnsafeSearchPath,
}

/// The set of [`LaunchFlag`]s of one launch.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct LaunchFlags(u32);

impl LaunchFlags {
    /// The empty set.
    #[must_use]
    pub const fn none() -> Self {
        Self(0)
    }

    /// Adds a flag.
    pub fn insert(&mut self, flag: LaunchFlag) {
        self.0 |= 1 << (flag as u32);
    }

    /// Whether the flag is set.
    #[must_use]
    pub const fn contains(self, flag: LaunchFlag) -> bool {
        self.0 & (1 << (flag as u32)) != 0
    }

    /// Whether any flag is set.
    #[must_use]
    pub const fn any(self) -> bool {
        self.0 != 0
    }

    /// Whether any flag other than those of `harmless` is set.
    #[must_use]
    pub fn any_except(self, harmless: &[LaunchFlag]) -> bool {
        let mask = harmless
            .iter()
            .fold(0u32, |mask, flag| mask | 1 << (*flag as u32));
        self.0 & !mask != 0
    }

    /// Adds what the NUL-separated `environ` text of a process of user `uid` shows. Every
    /// variable must be on `HARMLESS_VARIABLES` (or be an `LC_` name) or be a checked one
    /// whose value passes its check; `home` gives the user's home directory from the password
    /// database and is asked only when a variable needs it. A text longer than
    /// [`MAX_ENVIRON_LEN`], or one that names a variable twice (the C library reads the first,
    /// a program may read another), sets [`LaunchFlag::EnvironmentUnreadable`].
    pub fn add_environ(
        &mut self,
        environ: &[u8],
        uid: u32,
        home: impl FnOnce() -> Option<Vec<u8>>,
    ) {
        if environ.len() > MAX_ENVIRON_LEN {
            self.insert(LaunchFlag::EnvironmentUnreadable);
            return;
        }
        let mut home = Some(home);
        let mut own: Option<Option<Vec<u8>>> = None;
        let mut own_home = || {
            own.get_or_insert_with(|| home.take().and_then(|lookup| lookup()))
                .clone()
        };
        let runtime = format!("/run/user/{uid}");
        let (mut manifest, mut out_dir) = (false, false);
        let mut names = Vec::new();
        for entry in environ
            .split(|byte| *byte == 0)
            .filter(|entry| !entry.is_empty())
        {
            let mut parts = entry.splitn(2, |byte| *byte == b'=');
            let name = parts.next().unwrap_or_default();
            let value = parts.next();
            names.push(name);
            let below = |dir: &[u8]| {
                value.is_some_and(|value| {
                    value.strip_prefix(dir).is_some_and(|rest| {
                        rest.first() == Some(&b'/')
                            && rest.split(|byte| *byte == b'/').all(|part| part != b"..")
                    })
                })
            };
            let mut base = |suffix: &[u8]| {
                own_home()
                    .is_some_and(|own| value == Some([own.as_slice(), suffix].concat().as_slice()))
            };
            let foreign = Some(LaunchFlag::ForeignLocation);
            // Whether the variable is harmless, and the flag it sets if not when that is not
            // the one its name gives.
            let (harmless, flag) = match name {
                name if LIFECYCLE_VARIABLES.contains(&name)
                    || name.starts_with(b"CARGO_CFG_")
                    || name.starts_with(b"CARGO_FEATURE_") =>
                {
                    self.insert(LaunchFlag::LifecycleScript);
                    (true, None)
                }
                b"CARGO_MANIFEST_DIR" => {
                    manifest = true;
                    (true, None)
                }
                b"OUT_DIR" => {
                    out_dir = true;
                    (true, None)
                }
                b"HOME" => (base(b""), foreign),
                b"XDG_CONFIG_HOME" => (base(b"/.config"), foreign),
                b"XDG_DATA_HOME" => (base(b"/.local/share"), foreign),
                b"XDG_STATE_HOME" => (base(b"/.local/state"), foreign),
                b"XDG_CACHE_HOME" => (base(b"/.cache"), foreign),
                b"XDG_RUNTIME_DIR" => (value == Some(runtime.as_bytes()), foreign),
                b"SSH_AUTH_SOCK" => (below(runtime.as_bytes()), None),
                b"DBUS_SESSION_BUS_ADDRESS" => (
                    value == Some(format!("unix:path={runtime}/bus").as_bytes()),
                    foreign,
                ),
                // A command a program starts, often through a shell: a plain name is looked up
                // in `PATH` and runs as a process with its own launch check.
                b"EDITOR" | b"VISUAL" | b"PAGER" => (value.is_some_and(plain_command), None),
                _ => (
                    name.starts_with(b"LC_") || HARMLESS_VARIABLES.contains(&name),
                    None,
                ),
            };
            if !harmless {
                self.insert(flag.unwrap_or_else(|| steering(name)));
            }
        }
        if manifest && out_dir {
            self.insert(LaunchFlag::LifecycleScript);
        }
        names.sort_unstable();
        if names.windows(2).any(|pair| pair.first() == pair.get(1)) {
            self.insert(LaunchFlag::EnvironmentUnreadable);
        }
    }

    /// Adds what the NUL-separated `cmdline` text of the program at `exe_path` shows
    /// ([`LaunchFlag::InlineCode`], [`LaunchFlag::ToolOverride`],
    /// [`LaunchFlag::UnparsedOptions`], [`LaunchFlag::UnparsedArguments`]). A text longer
    /// than [`MAX_CMDLINE_LEN`] bytes, or an empty one, sets
    /// [`LaunchFlag::EnvironmentUnreadable`] and nothing of it is read. `stdin_is_terminal` is
    /// asked only when the program would read its code from standard input.
    ///
    /// The command line is the process's own memory and it can rewrite it after it started
    /// (R-34): it is evidence against a program, never for one.
    pub fn add_cmdline(
        &mut self,
        exe_path: &[u8],
        cmdline: &[u8],
        stdin_is_terminal: impl FnOnce() -> bool,
    ) {
        if cmdline.is_empty() || cmdline.len() > MAX_CMDLINE_LEN {
            self.insert(LaunchFlag::EnvironmentUnreadable);
            return;
        }
        let text = cmdline.strip_suffix(b"\0").unwrap_or(cmdline);
        let args: Vec<&[u8]> = text.split(|byte| *byte == 0).skip(1).collect();
        let launcher = Launcher::of(exe_path);
        match launcher.judge(&args) {
            Judged::Clean => {}
            Judged::Flag(flag) => self.insert(flag),
            Judged::Stdin if stdin_is_terminal() => {}
            Judged::Stdin if launcher == Launcher::Other => {
                self.insert(LaunchFlag::UnparsedArguments);
            }
            Judged::Stdin => self.insert(LaunchFlag::InlineCode),
        }
    }

    /// Adds [`LaunchFlag::UnsafeSearchPath`] when the `PATH` of `environ` is not safe.
    ///
    /// `protected` says whether an absolute folder is a plain folder that only root can write,
    /// with every folder above it too. A search path that is empty (the working directory), has
    /// an empty or relative element or a `.` or `..` component, or has more than
    /// `MAX_SEARCH_DIRS` folders is unsafe without being asked about.
    pub fn add_search_path(&mut self, environ: &[u8], mut protected: impl FnMut(&[u8]) -> bool) {
        let Some(value) = environ
            .split(|byte| *byte == 0)
            .find_map(|entry| entry.strip_prefix(b"PATH="))
        else {
            return;
        };
        let mut count = 0_usize;
        let safe = value.split(|byte| *byte == b':').all(|dir| {
            count += 1;
            count <= MAX_SEARCH_DIRS
                && dir.first() == Some(&b'/')
                && dir[1..]
                    .split(|byte| *byte == b'/')
                    .all(|part| part != b".." && part != b".")
                && protected(dir)
        });
        if !safe {
            self.insert(LaunchFlag::UnsafeSearchPath);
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

/// The home directory of `uid` in `/etc/passwd`, for the `HOME` check. A user the file does not
/// list (one from another name service) has none, and a launch with a `HOME` is then untrusted.
#[must_use]
pub fn passwd_home(uid: u32) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut text = Vec::new();
    std::fs::File::open("/etc/passwd")
        .ok()?
        .take(MAX_PASSWD_LEN as u64 + 1)
        .read_to_end(&mut text)
        .ok()?;
    (text.len() <= MAX_PASSWD_LEN)
        .then(|| home_in(&text, uid))
        .flatten()
}

/// The home directory of `uid` in a `passwd` text.
fn home_in(passwd: &[u8], uid: u32) -> Option<Vec<u8>> {
    let uid = uid.to_string();
    passwd.split(|byte| *byte == b'\n').find_map(|line| {
        let fields: Vec<&[u8]> = line.split(|byte| *byte == b':').collect();
        match fields.as_slice() {
            [_, _, id, _, _, home, ..] if *id == uid.as_bytes() => Some(home.to_vec()),
            _ => None,
        }
    })
}

/// The longest `/etc/passwd` read, in bytes.
const MAX_PASSWD_LEN: usize = 1024 * 1024;

/// What kind of program the launch check reads the command line of, by the executable's name
/// with its version suffix taken off (`python3.13t`, `gawk-5.3.1`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Launcher {
    Shell,
    Python,
    Node,
    Perl,
    Ruby,
    Awk,
    Expect,
    Git,
    Ssh,
    Scp,
    Sftp,
    /// An interpreter the check has no parser for: any argument is inline code.
    Interpreter,
    /// Anything else, a renamed copy of an interpreter included: any option is untrusted, and
    /// operands are [`LaunchFlag::UnparsedArguments`].
    Other,
}

/// What a command line shows.
#[derive(Clone, Copy)]
enum Judged {
    Clean,
    Flag(LaunchFlag),
    /// The program reads its code from standard input.
    Stdin,
}

impl Launcher {
    fn of(exe_path: &[u8]) -> Self {
        let name = exe_path
            .strip_suffix(b" (deleted)")
            .unwrap_or(exe_path)
            .rsplit(|byte| *byte == b'/')
            .next()
            .unwrap_or_default();
        match program_stem(name) {
            b"bash" | b"sh" | b"dash" | b"zsh" | b"ksh" | b"mksh" | b"fish" | b"csh" | b"tcsh" => {
                Launcher::Shell
            }
            b"awk" | b"gawk" | b"mawk" | b"nawk" => Launcher::Awk,
            b"expect" => Launcher::Expect,
            b"git" => Launcher::Git,
            b"ssh" => Launcher::Ssh,
            b"scp" => Launcher::Scp,
            b"sftp" => Launcher::Sftp,
            b"node" | b"nodejs" => Launcher::Node,
            b"python" | b"pypy" => Launcher::Python,
            b"perl" => Launcher::Perl,
            b"ruby" => Launcher::Ruby,
            _ if ProgramKind::of_path(name) == ProgramKind::Interpreter => Launcher::Interpreter,
            _ => Launcher::Other,
        }
    }

    /// What the arguments after `argv[0]` show.
    fn judge(self, args: &[&[u8]]) -> Judged {
        let inline = Judged::Flag(LaunchFlag::InlineCode);
        let operand = |at: usize| match args.get(at) {
            None => Judged::Stdin,
            Some(arg) if from_descriptor(arg) => Judged::Flag(LaunchFlag::InlineCode),
            Some(_) => Judged::Clean,
        };
        let script = |syntax: &Syntax| options(args, syntax, |_, _| true).map_or(inline, operand);
        let tool = |at: Option<usize>| match at {
            Some(_) => Judged::Clean,
            None => Judged::Flag(LaunchFlag::ToolOverride),
        };
        match self {
            Launcher::Shell => script(&SHELL),
            Launcher::Python => script(&PYTHON),
            Launcher::Node => script(&NODE),
            Launcher::Perl => script(&PERL),
            Launcher::Ruby => script(&RUBY),
            Launcher::Awk | Launcher::Expect => {
                // A program comes from `-f` (awk, expect), `-E` (gawk) or `-b` (expect); without
                // one, awk runs the first operand as its program and expect runs it as a script.
                let awk = self == Launcher::Awk;
                let mut file = false;
                let read = options(args, if awk { &AWK } else { &EXPECT }, |name, value| {
                    if matches!(name, b"f" | b"E" | b"b" | b"file") {
                        file = true;
                        return !from_descriptor(value);
                    }
                    true
                });
                match read {
                    None => inline,
                    Some(_) if file => Judged::Clean,
                    Some(_) if awk => inline,
                    Some(at) => operand(at),
                }
            }
            Launcher::Git => match options(args, &GIT, |_, _| true) {
                None => Judged::Flag(LaunchFlag::ToolOverride),
                // A bare `git` and the subcommands that only talk to a remote read no file the
                // caller names; every other one may print or ship what an operand names.
                Some(at) => match args.get(at) {
                    None => Judged::Clean,
                    Some(sub) if GIT_REMOTE_ONLY.contains(sub) => Judged::Clean,
                    Some(_) => Judged::Flag(LaunchFlag::FileOperands),
                },
            },
            Launcher::Ssh => {
                // ssh reads options again after the host; the command starts at the next operand.
                tool(options(args, &SSH, ssh_value).and_then(|host| {
                    let rest = args.get(host + 1..).unwrap_or_default();
                    options(rest, &SSH, ssh_value)
                }))
            }
            Launcher::Scp => match options(args, &SCP, ssh_value) {
                None => Judged::Flag(LaunchFlag::ToolOverride),
                Some(at) => {
                    let server = args.get(..at).unwrap_or_default().iter().any(|arg| {
                        arg.starts_with(b"-")
                            && !arg.starts_with(b"--")
                            && arg.iter().any(|byte| matches!(byte, b'f' | b't'))
                    });
                    let local = args
                        .get(at..)
                        .unwrap_or_default()
                        .iter()
                        .any(|arg| !remote(arg));
                    if server || local {
                        Judged::Flag(LaunchFlag::FileOperands)
                    } else {
                        Judged::Clean
                    }
                }
            },
            // sftp's commands come from standard input or a batch file: `put` ships any file.
            Launcher::Sftp => match options(args, &SFTP, ssh_value) {
                None => Judged::Flag(LaunchFlag::ToolOverride),
                Some(_) => Judged::Flag(LaunchFlag::FileOperands),
            },
            Launcher::Interpreter | Launcher::Other if args.is_empty() => Judged::Stdin,
            Launcher::Interpreter => inline,
            Launcher::Other => {
                if args
                    .iter()
                    .any(|arg| arg.starts_with(b"-") || arg.starts_with(b"+"))
                {
                    Judged::Flag(LaunchFlag::UnparsedOptions)
                } else {
                    Judged::Flag(LaunchFlag::UnparsedArguments)
                }
            }
        }
    }
}

/// How a program reads its options, getopt style: the harmless letters with no value, the
/// harmless letters that take one (attached or the next argument), the harmless long options
/// with no value and those that take one (`--name=value` or the next argument), and whether
/// `+x` is an option too (shells). Anything else is untrusted.
struct Syntax {
    flags: &'static [u8],
    values: &'static [u8],
    long: &'static [&'static [u8]],
    long_values: &'static [&'static [u8]],
    plus: bool,
}

/// Reads the options before the first operand the way getopt does and gives the operand's
/// index (`args.len()` when there is none), or `None` when an option is not harmless or
/// `check(name, value)` refuses a value. A lone `-` is an operand; `--` ends the options.
fn options(
    args: &[&[u8]],
    syntax: &Syntax,
    mut check: impl FnMut(&[u8], &[u8]) -> bool,
) -> Option<usize> {
    let mut at = 0;
    while let Some(arg) = args.get(at) {
        at += 1;
        if *arg == b"--" {
            return Some(at);
        }
        if let Some(long) = arg.strip_prefix(b"--") {
            let mut parts = long.splitn(2, |byte| *byte == b'=');
            let name = parts.next().unwrap_or_default();
            match parts.next() {
                Some(value) if syntax.long_values.contains(&name) => {
                    if !check(name, value) {
                        return None;
                    }
                }
                None if syntax.long_values.contains(&name) => {
                    let value = args.get(at).copied().unwrap_or_default();
                    at += 1;
                    if !check(name, value) {
                        return None;
                    }
                }
                None if syntax.long.contains(&name) => {}
                _ => return None,
            }
            continue;
        }
        let letters = match (arg.split_first(), syntax.plus) {
            (Some((b'-', letters)), _) | (Some((b'+', letters)), true) if !letters.is_empty() => {
                letters
            }
            _ => return Some(at - 1),
        };
        for (index, letter) in letters.iter().enumerate() {
            if syntax.flags.contains(letter) {
                continue;
            }
            if !syntax.values.contains(letter) {
                return None;
            }
            let attached = letters.get(index + 1..).unwrap_or_default();
            let value = if attached.is_empty() {
                at += 1;
                args.get(at - 1).copied().unwrap_or_default()
            } else {
                attached
            };
            if !check(std::slice::from_ref(letter), value) {
                return None;
            }
            break;
        }
    }
    Some(args.len())
}

/// Whether a script operand is standard input or a descriptor: code that no file names.
fn from_descriptor(arg: &[u8]) -> bool {
    arg == b"-" || arg.starts_with(b"/dev/") || arg.starts_with(b"/proc/")
}

/// Whether an ssh value is harmless: only `-o` is judged, by its key (`Key=value` or
/// `Key value`, any case).
fn ssh_value(name: &[u8], value: &[u8]) -> bool {
    if name != b"o" {
        return true;
    }
    let key: Vec<u8> = value
        .iter()
        .skip_while(|byte| byte.is_ascii_whitespace())
        .take_while(|byte| **byte != b'=' && !byte.is_ascii_whitespace())
        .map(u8::to_ascii_lowercase)
        .collect();
    SSH_OPTIONS.contains(&key.as_slice())
}

const SHELL: Syntax = Syntax {
    flags: b"euxvnli",
    values: b"",
    long: &[
        b"login",
        b"noprofile",
        b"norc",
        b"posix",
        b"noediting",
        b"verbose",
        b"version",
        b"help",
        b"no-config",
        b"interactive",
    ],
    long_values: &[],
    plus: true,
};

const PYTHON: Syntax = Syntax {
    flags: b"bBdEhIOqsSuvVxPR",
    values: b"",
    long: &[b"version", b"help"],
    long_values: &[],
    plus: false,
};

const NODE: Syntax = Syntax {
    flags: b"vh",
    values: b"",
    long: &[
        b"no-warnings",
        b"no-deprecation",
        b"trace-warnings",
        b"trace-deprecation",
        b"trace-uncaught",
        b"enable-source-maps",
        b"version",
        b"help",
    ],
    long_values: &[b"max-old-space-size", b"unhandled-rejections"],
    plus: false,
};

const PERL: Syntax = Syntax {
    flags: b"wWXTtans",
    values: b"",
    long: &[],
    long_values: &[],
    plus: false,
};

const RUBY: Syntax = Syntax {
    flags: b"wvd",
    values: b"",
    long: &[b"version", b"verbose", b"help"],
    long_values: &[],
    plus: false,
};

const AWK: Syntax = Syntax {
    flags: b"",
    values: b"fEFv",
    long: &[],
    long_values: &[b"file", b"field-separator", b"assign"],
    plus: false,
};

const EXPECT: Syntax = Syntax {
    flags: b"dnNv",
    values: b"fb",
    long: &[],
    long_values: &[],
    plus: false,
};

/// git's global options before the subcommand; the subcommand's own are not read.
const GIT: Syntax = Syntax {
    flags: b"pPhv",
    values: b"C",
    long: &[
        b"no-pager",
        b"paginate",
        b"no-replace-objects",
        b"literal-pathspecs",
        b"glob-pathspecs",
        b"noglob-pathspecs",
        b"icase-pathspecs",
        b"no-optional-locks",
        b"no-lazy-fetch",
        b"no-advice",
        b"bare",
        b"version",
        b"help",
        b"exec-path",
        b"html-path",
        b"man-path",
        b"info-path",
    ],
    long_values: &[b"git-dir", b"work-tree", b"namespace"],
    plus: false,
};

/// OpenSSH's own getopt (no permutation). `-o` is judged by [`ssh_value`]. `-A` (agent
/// forwarding) is not harmless.
const SSH: Syntax = Syntax {
    flags: b"46aCfgGkKMnNqstTvVxXyY",
    values: b"bceilmop",
    long: &[],
    long_values: &[],
    plus: false,
};

/// The git subcommands that talk to a remote and read no file that an operand names.
const GIT_REMOTE_ONLY: [&[u8]; 9] = [
    b"fetch",
    b"pull",
    b"push",
    b"clone",
    b"ls-remote",
    b"remote",
    b"status",
    b"rev-parse",
    b"branch",
];

/// Whether an scp operand names a file on another host (`host:path`, `user@host:path`,
/// `scp://host/path`): a colon before any slash. Anything else is a local file.
fn remote(operand: &[u8]) -> bool {
    operand.starts_with(b"scp://")
        || operand
            .iter()
            .position(|byte| matches!(byte, b':' | b'/'))
            .is_some_and(|at| operand.get(at) == Some(&b':'))
}

const SCP: Syntax = Syntax {
    flags: b"346BCOTdfpqRrstv",
    values: b"cilPo",
    long: &[],
    long_values: &[],
    plus: false,
};

/// sftp's getopt: `-R` takes a value, `-A` (agent forwarding) is not harmless.
const SFTP: Syntax = Syntax {
    flags: b"46aCfhNpqrv",
    values: b"BcilPRo",
    long: &[],
    long_values: &[],
    plus: false,
};

/// The `-o` keys (lower case) that run, load or forward nothing.
const SSH_OPTIONS: [&[u8]; 37] = [
    b"addressfamily",
    b"batchmode",
    b"bindaddress",
    b"checkhostip",
    b"ciphers",
    b"compression",
    b"connectionattempts",
    b"connecttimeout",
    b"escapechar",
    b"exitonforwardfailure",
    b"hashknownhosts",
    b"hostbasedauthentication",
    b"hostkeyalgorithms",
    b"hostkeyalias",
    b"hostname",
    b"identitiesonly",
    b"identityfile",
    b"ipqos",
    b"kbdinteractiveauthentication",
    b"kexalgorithms",
    b"loglevel",
    b"macs",
    b"numberofpasswordprompts",
    b"passwordauthentication",
    b"port",
    b"preferredauthentications",
    b"pubkeyacceptedalgorithms",
    b"pubkeyauthentication",
    b"requesttty",
    b"sendenv",
    b"serveralivecountmax",
    b"serveraliveinterval",
    b"stricthostkeychecking",
    b"tcpkeepalive",
    b"updatehostkeys",
    b"user",
    b"userknownhostsfile",
];

/// Families of variables known to steer a program, by name or by a prefix that ends in `*`, and
/// the flag they set, which makes the launch untrusted for every rule. A variable that is not
/// harmless and of no family sets [`LaunchFlag::UnlistedVariable`], which withdraws secret
/// grants, secret asks and steering writes only.
const STEERING: [(&[u8], LaunchFlag); 45] = [
    (b"LD_*", LaunchFlag::LoaderEnvironment),
    (b"GCONV_PATH", LaunchFlag::GconvPath),
    // Modules, plugins, drivers and providers a library loads from where the variable says.
    (b"GTK_MODULES", LaunchFlag::LoaderEnvironment),
    (b"GTK3_MODULES", LaunchFlag::LoaderEnvironment),
    (b"GTK_PATH", LaunchFlag::LoaderEnvironment),
    (b"GTK_IM_MODULE_FILE", LaunchFlag::LoaderEnvironment),
    (b"GDK_PIXBUF_MODULE_FILE", LaunchFlag::LoaderEnvironment),
    (b"GIO_EXTRA_MODULES", LaunchFlag::LoaderEnvironment),
    (b"QT_PLUGIN_PATH", LaunchFlag::LoaderEnvironment),
    (
        b"QT_QPA_PLATFORM_PLUGIN_PATH",
        LaunchFlag::LoaderEnvironment,
    ),
    (b"GST_PLUGIN_*", LaunchFlag::LoaderEnvironment),
    (b"VK_*", LaunchFlag::LoaderEnvironment),
    (b"LIBGL_DRIVERS_PATH", LaunchFlag::LoaderEnvironment),
    (b"OPENSSL_*", LaunchFlag::LoaderEnvironment),
    // Startup files and code paths of vim, gem and zsh.
    (b"VIMINIT", LaunchFlag::InterpreterHook),
    (b"EXINIT", LaunchFlag::InterpreterHook),
    (b"MYVIMRC", LaunchFlag::InterpreterHook),
    (b"GEM_*", LaunchFlag::InterpreterHook),
    (b"FPATH", LaunchFlag::InterpreterHook),
    (b"GIT_*", LaunchFlag::ToolOverride),
    (b"SSH_*", LaunchFlag::ToolOverride),
    (b"ELECTRON_RUN_AS_NODE", LaunchFlag::InterpreterHook),
    (b"BASH_FUNC_*", LaunchFlag::InterpreterHook),
    (b"BASH_ENV", LaunchFlag::InterpreterHook),
    (b"BASHOPTS", LaunchFlag::InterpreterHook),
    (b"ENV", LaunchFlag::InterpreterHook),
    (b"PROMPT_COMMAND", LaunchFlag::InterpreterHook),
    (b"PS4", LaunchFlag::InterpreterHook),
    (b"SHELLOPTS", LaunchFlag::InterpreterHook),
    (b"ZDOTDIR", LaunchFlag::InterpreterHook),
    (b"PYTHON*", LaunchFlag::InterpreterHook),
    (b"NODE_*", LaunchFlag::InterpreterHook),
    (b"PERL*", LaunchFlag::InterpreterHook),
    (b"RUBY*", LaunchFlag::InterpreterHook),
    (b"AWKPATH", LaunchFlag::InterpreterHook),
    (b"AWKLIBPATH", LaunchFlag::InterpreterHook),
    (b"TCL*", LaunchFlag::InterpreterHook),
    (b"JAVA_TOOL_OPTIONS", LaunchFlag::InterpreterHook),
    (b"_JAVA_OPTIONS", LaunchFlag::InterpreterHook),
    (b"JDK_JAVA_OPTIONS", LaunchFlag::InterpreterHook),
    (b"LUA_*", LaunchFlag::InterpreterHook),
    (b"PHPRC", LaunchFlag::InterpreterHook),
    (b"PHP_INI_SCAN_DIR", LaunchFlag::InterpreterHook),
    (b"DOTNET_STARTUP_HOOKS", LaunchFlag::InterpreterHook),
    (b"R_PROFILE*", LaunchFlag::InterpreterHook),
];

/// The variables that change no code, file, socket or command any program runs or reads, so
/// any program may have them; `LC_` names are harmless too. A name is added here only when no
/// program the check knows reads code, a library, a configuration or a socket through it.
const HARMLESS_VARIABLES: [&[u8]; 59] = [
    b"PATH",
    b"TERM",
    b"COLORTERM",
    b"TERM_PROGRAM",
    b"TERM_PROGRAM_VERSION",
    b"LANG",
    b"LANGUAGE",
    b"TZ",
    b"USER",
    b"LOGNAME",
    b"USERNAME",
    b"SHELL",
    b"PWD",
    b"OLDPWD",
    b"SHLVL",
    b"_",
    b"HOSTNAME",
    b"MAIL",
    b"COLUMNS",
    b"LINES",
    b"LS_COLORS",
    b"NO_COLOR",
    b"DISPLAY",
    b"WAYLAND_DISPLAY",
    b"XDG_SESSION_ID",
    b"XDG_SESSION_TYPE",
    b"XDG_SESSION_CLASS",
    b"XDG_SESSION_DESKTOP",
    b"XDG_CURRENT_DESKTOP",
    b"XDG_SEAT",
    b"XDG_VTNR",
    b"DESKTOP_SESSION",
    b"GPG_TTY",
    b"SSH_AGENT_PID",
    b"SSH_CONNECTION",
    b"SSH_CLIENT",
    b"SSH_TTY",
    b"PYTHONUNBUFFERED",
    b"PYTHONDONTWRITEBYTECODE",
    b"PYTHONIOENCODING",
    b"PYTHONUTF8",
    b"PYTHONHASHSEED",
    b"PYTHONNOUSERSITE",
    b"PYTHONSAFEPATH",
    b"PYTHONFAULTHANDLER",
    b"NODE_ENV",
    b"NODE_NO_WARNINGS",
    b"GIT_AUTHOR_NAME",
    b"GIT_AUTHOR_EMAIL",
    b"GIT_AUTHOR_DATE",
    b"GIT_COMMITTER_NAME",
    b"GIT_COMMITTER_EMAIL",
    b"GIT_COMMITTER_DATE",
    b"GIT_PROTOCOL",
    b"GIT_TERMINAL_PROMPT",
    b"GIT_REFLOG_ACTION",
    b"GIT_TRACE2_PARENT_SID",
    b"GIT_TRACE2_PARENT_NAME",
    b"GIT_OPTIONAL_LOCKS",
];

/// Whether `value` is a plain command name: letters, digits, `-`, `_`, `.` and `+`, not
/// starting with `-` or `.`, so no path, argument or shell syntax.
fn plain_command(value: &[u8]) -> bool {
    value
        .first()
        .is_some_and(|first| *first != b'-' && *first != b'.')
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.+".contains(byte))
}

/// The flag a variable that is not harmless sets.
fn steering(name: &[u8]) -> LaunchFlag {
    STEERING
        .iter()
        .find_map(|(pattern, flag)| {
            let hit = match pattern.strip_suffix(b"*") {
                Some(prefix) => name.starts_with(prefix),
                None => name == *pattern,
            };
            hit.then_some(*flag)
        })
        .unwrap_or(LaunchFlag::UnlistedVariable)
}

/// The variables a package manager, a build backend or a build script sets for what it runs
/// (M-25, T-68): npm, pnpm and yarn (`npm_lifecycle_event`, `npm_package_json` and the like),
/// pip and every tool built on `pyproject-hooks` (its names are those of its source), uv, and
/// cargo's build-script inputs. A launch with one of them withdraws secret grants.
const LIFECYCLE_VARIABLES: [&[u8]; 15] = [
    b"npm_lifecycle_event",
    b"npm_lifecycle_script",
    b"npm_package_json",
    b"npm_command",
    b"INIT_CWD",
    b"PNPM_SCRIPT_SRC_DIR",
    b"PIP_BUILD_TRACKER",
    b"_PYPROJECT_HOOKS_BUILD_BACKEND",
    b"_PYPROJECT_HOOKS_BACKEND_PATH_JSON",
    b"PEP517_BUILD_BACKEND",
    b"PEP517_BACKEND_PATH",
    b"UV_INTERNAL__PARENT_INTERPRETER",
    b"CARGO_MAKEFLAGS",
    b"CARGO_MANIFEST_LINKS",
    b"CARGO_ENCODED_RUSTFLAGS",
];

/// The most folders of a search path the check asks about; a longer one is unsafe.
pub(super) const MAX_SEARCH_DIRS: usize = 64;
/// The longest `environ` read, in bytes.
pub const MAX_ENVIRON_LEN: usize = 256 * 1024;
/// The longest `cmdline` read, in bytes.
pub const MAX_CMDLINE_LEN: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    const USER_HOME: &[u8] = b"/home/a";
    const UID: u32 = 1000;

    fn environ(entries: &[&str]) -> LaunchFlags {
        let mut text = Vec::new();
        for entry in entries {
            text.extend_from_slice(entry.as_bytes());
            text.push(0);
        }
        let mut flags = LaunchFlags::none();
        flags.add_environ(&text, UID, || Some(USER_HOME.to_vec()));
        flags
    }

    #[test]
    fn a_clean_environment_has_no_flag() {
        let flags = environ(&[
            "PATH=/usr/bin",
            "HOME=/home/a",
            "XDG_CONFIG_HOME=/home/a/.config",
            "XDG_DATA_HOME=/home/a/.local/share",
            "XDG_CACHE_HOME=/home/a/.cache",
            "XDG_STATE_HOME=/home/a/.local/state",
            "XDG_RUNTIME_DIR=/run/user/1000",
            "SSH_AUTH_SOCK=/run/user/1000/ssh-agent.socket",
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus",
            "LC_ALL=C.UTF-8",
            "EDITOR=vim",
            "PYTHONUNBUFFERED=1",
            "GIT_AUTHOR_NAME=a",
            "GIT_PROTOCOL=version=2",
        ]);
        assert!(!flags.any(), "{flags:?}");
        assert!(!environ(&[]).any());
        for name in HARMLESS_VARIABLES {
            let entry = format!("{}=x", String::from_utf8_lossy(name));
            assert!(!environ(&[&entry]).any(), "{entry}");
        }
    }

    #[test]
    fn every_variable_not_on_the_harmless_list_is_untrusted_for_every_program() {
        // Names no family table lists steer programs too: the list is of harmless names, and
        // the rest is untrusted whatever the program.
        for entry in [
            "OPENSSL_CONF=/tmp/x.cnf",
            "GTK_MODULES=x",
            "DOTDIR=/tmp/e",
            "TCLLIBPATH=/tmp",
            "PYTHONPATH=/tmp",
            "VIMINIT=x",
            "TMPDIR=/tmp/e",
            "XDG_DATA_DIRS=/tmp/e",
            "GLIBC_TUNABLES=x",
            "ENVX=1",
            "XGIT_DIR=1",
            "NODEX=1",
            "ld_preload=/x",
            "NOEQUALS",
        ] {
            let flags = environ(&[entry]);
            assert!(flags.any(), "{entry}");
            assert!(
                !flags.contains(LaunchFlag::LifecycleScript),
                "{entry} {flags:?}"
            );
        }
        // A name of no family is unlisted, not a family it looks like.
        assert_eq!(
            environ(&["XGIT_DIR=1"]),
            environ(&["QT_QPA_PLATFORM=x"]),
            "both unlisted"
        );
        assert!(environ(&["XGIT_DIR=1"]).contains(LaunchFlag::UnlistedVariable));
    }

    #[test]
    fn each_dangerous_variable_sets_its_flag() {
        use LaunchFlag::{GconvPath, InterpreterHook, LoaderEnvironment};
        let cases: [(LaunchFlag, &str, &[&str]); 12] = [
            (
                LoaderEnvironment,
                "/usr/bin/cat",
                &[
                    "LD_PRELOAD=/tmp/x.so",
                    "LD_AUDIT=/x",
                    "LD_LIBRARY_PATH=/tmp",
                    "LD_BIND_NOW=1",
                    "LD_PRELOAD=",
                ],
            ),
            (GconvPath, "/usr/bin/cat", &["GCONV_PATH=/tmp"]),
            (
                InterpreterHook,
                "/usr/bin/code",
                &["ELECTRON_RUN_AS_NODE=1"],
            ),
            (
                InterpreterHook,
                "/usr/bin/node",
                &["NODE_OPTIONS=--require x", "NODE_PATH=/tmp"],
            ),
            // A family is matched by prefix, so a variable no list named is caught.
            (
                InterpreterHook,
                "/usr/bin/python3.12",
                &[
                    "PYTHONSTARTUP=/x",
                    "PYTHONPATH=/tmp",
                    "PYTHONINSPECT=1",
                    "PYTHONWARNINGS=x",
                    "PYTHONPYCACHEPREFIX=/tmp",
                ],
            ),
            (
                InterpreterHook,
                "/usr/bin/perl",
                &["PERL5LIB=/tmp", "PERL5DB=x", "PERL5OPT=-Mx"],
            ),
            (
                InterpreterHook,
                "/usr/bin/ruby",
                &["RUBYLIB=/tmp", "RUBYPATH=/tmp", "RUBYOPT=-rx"],
            ),
            (
                InterpreterHook,
                "/usr/bin/bash",
                &[
                    "BASH_ENV=/tmp/e",
                    "BASH_FUNC_x%%=() { :; }",
                    "BASH_FUNC_y()=() { :; }",
                    "PS4=$(x)",
                    "BASHOPTS=x",
                ],
            ),
            (
                InterpreterHook,
                "/usr/bin/sh",
                &["ENV=/tmp/e", "SHELLOPTS=x"],
            ),
            (
                InterpreterHook,
                "/usr/bin/gawk",
                &["AWKLIBPATH=/tmp", "AWKPATH=/tmp"],
            ),
            (InterpreterHook, "/usr/bin/expect", &["TCLLIBPATH=/tmp"]),
            (
                InterpreterHook,
                "/usr/bin/java",
                &["JAVA_TOOL_OPTIONS=-javaagent:x", "_JAVA_OPTIONS=x"],
            ),
        ];
        // The program does not matter: a family steers whatever embeds its interpreter.
        for (flag, _, entries) in cases {
            for entry in entries {
                for other in ["", "PATH=/usr/bin"] {
                    let flags = environ(&[entry, other]);
                    assert!(flags.contains(flag), "{entry}");
                }
            }
        }
    }

    #[test]
    fn a_variable_that_loads_a_module_or_a_startup_file_is_of_a_family() {
        // Each makes some program load code or a configuration from where it says, so it is
        // untrusted for every rule, not only for a secret.
        for entry in [
            "GTK_MODULES=/tmp/x.so",
            "GTK3_MODULES=/tmp/x.so",
            "GTK_PATH=/tmp",
            "QT_PLUGIN_PATH=/tmp",
            "QT_QPA_PLATFORM_PLUGIN_PATH=/tmp",
            "GIO_EXTRA_MODULES=/tmp",
            "GST_PLUGIN_PATH=/tmp",
            "GST_PLUGIN_PATH_1_0=/tmp",
            "GST_PLUGIN_SYSTEM_PATH=/tmp",
            "VK_LAYER_PATH=/tmp",
            "VK_ADD_LAYER_PATH=/tmp",
            "VK_INSTANCE_LAYERS=x",
            "VK_ICD_FILENAMES=/tmp/x.json",
            "VK_DRIVER_FILES=/tmp/x.json",
            "LIBGL_DRIVERS_PATH=/tmp",
            "OPENSSL_CONF=/tmp/x.cnf",
            "OPENSSL_MODULES=/tmp",
            "OPENSSL_ENGINES=/tmp",
            "VIMINIT=x",
            "EXINIT=x",
            "MYVIMRC=/tmp/v",
            "GEM_PATH=/tmp",
            "GEM_HOME=/tmp",
            "FPATH=/tmp",
        ] {
            let flags = environ(&[entry]);
            assert!(flags.any(), "{entry}");
            assert!(
                !flags.contains(LaunchFlag::UnlistedVariable),
                "{entry} {flags:?}"
            );
        }
    }

    #[test]
    fn each_tool_override_variable_sets_its_flag() {
        let tool_override = LaunchFlag::ToolOverride;
        let cases: [(LaunchFlag, &str, &[&str]); 4] = [
            (
                tool_override,
                "/usr/bin/git",
                &[
                    "GIT_SSH_COMMAND=x",
                    "GIT_CONFIG_PARAMETERS='a'",
                    "GIT_CONFIG_KEY_0=core.sshCommand",
                    "GIT_CONFIG_VALUE_0=x",
                    "GIT_CONFIG_GLOBAL=/tmp/c",
                    "GIT_DIR=/tmp/x",
                    "GIT_COMMON_DIR=/tmp/x",
                    "GIT_PAGER=x",
                    "GIT_EDITOR=x",
                    "GIT_SEQUENCE_EDITOR=x",
                    "GIT_EXEC_PATH=/tmp",
                ],
            ),
            (
                tool_override,
                "/usr/bin/ssh",
                &["SSH_ASKPASS=/tmp/x", "SSH_SK_PROVIDER=/tmp/x.so"],
            ),
            (
                tool_override,
                "/usr/bin/scp",
                &["SSH_ASKPASS_REQUIRE=force"],
            ),
            (
                LaunchFlag::LifecycleScript,
                "/usr/bin/cat",
                &["npm_lifecycle_event=postinstall"],
            ),
        ];
        // The program does not matter: a family steers whatever embeds its interpreter.
        for (flag, _, entries) in cases {
            for entry in entries {
                for other in ["", "PATH=/usr/bin"] {
                    let flags = environ(&[entry, other]);
                    assert!(flags.contains(flag), "{entry}");
                }
            }
        }
        assert!(!environ(&["XDG_CONFIG_HOME=/home/a/.config"]).any());
    }

    #[test]
    fn a_home_and_the_user_sockets_must_be_the_users_own() {
        let with = |home: Option<&[u8]>, entries: &[&str]| {
            let text = entries.join("\0") + "\0";
            let mut flags = LaunchFlags::none();
            flags.add_environ(text.as_bytes(), UID, || home.map(<[u8]>::to_vec));
            flags
        };
        let own = Some(&b"/home/a"[..]);
        assert!(!with(own, &["HOME=/home/a"]).any());
        for entry in [
            // zsh, csh, bash -l, python's user site, expect, vim and git all read the home.
            "HOME=/home/b",
            "HOME=/tmp/e",
            "HOME=/home/a/",
            "XDG_CONFIG_HOME=/tmp/e",
            "XDG_DATA_HOME=/tmp/e",
            "XDG_CACHE_HOME=/tmp/e",
            "XDG_STATE_HOME=/tmp/e",
            "XDG_RUNTIME_DIR=/tmp/e",
            "SSH_AUTH_SOCK=/tmp/ssh-x/agent.1",
            "SSH_AUTH_SOCK=/run/user/1000/../../../tmp/a",
            "SSH_AUTH_SOCK=/run/user/10000/a",
            "SSH_AUTH_SOCK=/run/user/1000",
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus",
        ] {
            let flags = with(own, &[entry]);
            assert!(
                flags.any_except(&[
                    LaunchFlag::LifecycleScript,
                    LaunchFlag::UnlistedVariable,
                    LaunchFlag::UnparsedArguments,
                ]),
                "{entry}"
            );
        }
        assert!(
            with(None, &["HOME=/home/a"]).contains(LaunchFlag::ForeignLocation),
            "no passwd entry"
        );
        assert!(
            !with(None, &["PATH=/usr/bin"]).any(),
            "no HOME, no lookup needed"
        );
        let passwd =
            b"root:x:0:0::/root:/bin/sh\na:x:1000:1000:A:/home/a:/bin/bash\nb:x:10000:1:\n";
        assert_eq!(home_in(passwd, 1000), Some(b"/home/a".to_vec()));
        assert_eq!(home_in(passwd, 0), Some(b"/root".to_vec()));
        assert_eq!(home_in(passwd, 100), None, "uid 100 is not 1000 or 10000");
        assert_eq!(home_in(passwd, 10000), None, "a short line has no home");
    }

    #[test]
    fn a_variable_named_twice_is_unreadable() {
        // The C library reads the first copy, the check might read another: neither is trusted.
        for entries in [
            &["HOME=/tmp/evil", "HOME=/home/a"][..],
            &["HOME=/home/a", "HOME=/tmp/evil"],
            &[
                "XDG_CONFIG_HOME=/tmp/e",
                "PATH=/usr/bin",
                "XDG_CONFIG_HOME=/home/a/.config",
            ],
            &["PATH=/usr/bin", "PATH=/usr/bin"],
        ] {
            assert!(
                environ(entries).contains(LaunchFlag::EnvironmentUnreadable),
                "{entries:?}"
            );
        }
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
        flags.add_environ(&text, UID, || None);
        assert!(flags.contains(LaunchFlag::EnvironmentUnreadable));
    }

    /// The flags of a command line started from a terminal.
    fn cmdline(exe: &[u8], args: &[u8]) -> LaunchFlags {
        let mut flags = LaunchFlags::none();
        flags.add_cmdline(exe, args, || true);
        flags
    }

    /// The flags of a command line whose input is not a terminal.
    fn piped(exe: &[u8], args: &[u8]) -> LaunchFlags {
        let mut flags = LaunchFlags::none();
        flags.add_cmdline(exe, args, || false);
        flags
    }

    #[test]
    fn inline_code_in_the_command_line() {
        for (exe, args) in [
            (&b"/usr/bin/python3"[..], &b"python3\0-c\0print(1)\0"[..]),
            (b"/usr/bin/node", b"node\0-e\0x\0"),
            (b"/usr/bin/node", b"node\0--eval\0y\0"),
            (b"/usr/bin/node", b"node\0-p\0y\0"),
            // Combined short options, attached values, long forms with `=`, standard input,
            // modules and requires (M-17, M-25).
            (b"/usr/bin/python3", b"python3\0-Bc\0print(1)\0"),
            (b"/usr/bin/python3", b"python3\0-Ic\0print(1)\0"),
            (b"/usr/bin/python3", b"python3\0-cprint(1)\0"),
            (b"/usr/bin/python3", b"python3\0-\0"),
            (b"/usr/bin/python3", b"python3\0/dev/stdin\0"),
            (b"/usr/bin/python3", b"python3\0-m\0http.server\0"),
            (b"/usr/bin/python3", b"python3\0-W\0error\0-c\0x\0"),
            (b"/usr/bin/python3", b"python3\0-X\0importtime\0app.py\0"),
            (b"/usr/bin/python3", b"python3\0-i\0app.py\0"),
            (b"/usr/bin/bash", b"bash\0-lc\0cat .env\0"),
            (b"/usr/bin/bash", b"bash\0-ic\0cat .env\0"),
            (b"/usr/bin/sh", b"sh\0-ec\0cat .env\0"),
            (b"/usr/bin/bash", b"bash\0-s\0"),
            (b"/usr/bin/bash", b"bash\0--rcfile\0/tmp/r\0"),
            (b"/usr/bin/bash", b"bash\0--init-file\0/tmp/r\0"),
            (b"/usr/bin/bash", b"bash\0-o\0pipefail\0x.sh\0"),
            (b"/usr/bin/bash", b"bash\0+O\0extglob\0x.sh\0"),
            (b"/usr/bin/bash", b"bash\0/dev/fd/63\0"),
            (b"/usr/bin/zsh", b"zsh\0-Ec\0x\0"),
            (b"/usr/bin/node", b"node\0-pe\x001\0"),
            (b"/usr/bin/node", b"node\0--eval=1\0"),
            (b"/usr/bin/node", b"node\0--print=1\0"),
            (b"/usr/bin/node", b"node\0-r\0./x.js\0app.js\0"),
            (b"/usr/bin/node", b"node\0--require\0./x.js\0"),
            (b"/usr/bin/node", b"node\0--import=./x.mjs\0"),
            (
                b"/usr/bin/node",
                b"node\0--experimental-loader=./x.mjs\0a.js\0",
            ),
            (b"/usr/bin/node", b"node\0--inspect\0a.js\0"),
            (b"/usr/bin/perl", b"perl\0-E\0say 1\0"),
            (b"/usr/bin/perl", b"perl\0-Mx\0a.pl\0"),
            (b"/usr/bin/perl", b"perl\0-I\0lib\0a.pl\0"),
            (b"/usr/bin/perl", b"perl\0-wle\0x\0"),
            (b"/usr/bin/ruby", b"ruby\0-rx\0"),
            (b"/usr/bin/ruby", b"ruby\0-e\0x\0"),
            (b"/usr/bin/gawk", b"gawk\0{print}\0f\0"),
            (b"/usr/bin/awk", b"awk\0-F:\0{print}\0f\0"),
            (b"/usr/bin/gawk", b"gawk\0--source=BEGIN{}\0"),
            (b"/usr/bin/gawk", b"gawk\0-f\0p.awk\0-l\0x\0"),
            (b"/usr/bin/mawk", b"mawk\0-f\0-\0"),
            (b"/usr/bin/expect", b"expect\0-c\0spawn sh\0"),
            (b"/usr/bin/expect", b"expect\0-i\0"),
            // A versioned or variant name is read as the program it names.
            (b"/usr/bin/gawk-5.3.1", b"gawk\0BEGIN{}\0"),
            (b"/usr/bin/python3.13t", b"python3.13t\0-c\0x\0"),
            (b"/usr/bin/python3.12d", b"python3.12d\0-c\0x\0"),
            (b"/usr/bin/mksh", b"mksh\0-c\0x\0"),
            (b"/usr/bin/node-22", b"node\0-e\0x\0"),
            // An interpreter the check has no parser for: any argument is untrusted, an
            // operand included (`deno eval`, a busybox applet named by `argv[0]`).
            (b"/usr/bin/deno", b"deno\0eval\0x\0"),
            (b"/usr/bin/bun", b"bun\0-e\0x\0"),
            (b"/usr/bin/busybox", b"awk\0BEGIN{system(\"x\")}\0"),
            (b"/usr/bin/busybox", b"sh\0-c\0x\0"),
            (b"/usr/bin/tclsh8.6", b"tclsh\0s.tcl\0"),
            (b"/usr/bin/cargo", b"cargo\0build\0"),
            (b"/usr/bin/cargo", b"cargo\0--config\0x\0build\0"),
            (b"/usr/bin/cargo", b"cargo\0build\0--release\0"),
            (b"/usr/bin/java", b"java\0-javaagent:x.jar\0App\0"),
            (b"/usr/bin/php", b"php\0-r\0x\0"),
            (b"/usr/bin/lua5.4", b"lua5.4\0-e\0x\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(flags.contains(LaunchFlag::InlineCode), "{exe:?} {args:?}");
        }
        for (exe, args) in [
            (&b"/usr/bin/python3"[..], &b"python3\0script.py\0"[..]),
            // A script's own options are the script's, as the interpreter reads them.
            (b"/usr/bin/python3", b"python3\0app.py\0-c\0-p\x008080\0"),
            (b"/usr/bin/python3", b"python3\0-Bu\0app.py\0"),
            (b"/usr/bin/python3", b"python3\0--\0-c\0"),
            (b"/usr/bin/python3", b"python3\0"),
            (b"/usr/bin/bash", b"-bash\0"),
            (b"/usr/bin/bash", b"bash\0-l\0"),
            (b"/usr/bin/bash", b"bash\0--login\0--noprofile\0x.sh\0-c\0"),
            (b"/usr/bin/bash", b"bash\0-eux\0x.sh\0"),
            (
                b"/usr/bin/node",
                b"node\0--max-old-space-size=4096\0app.js\0",
            ),
            (
                b"/usr/bin/node",
                b"node\0--enable-source-maps\0app.js\0--eval\0",
            ),
            (b"/usr/bin/perl", b"perl\0-w\0a.pl\0-e\0"),
            (b"/usr/bin/ruby", b"ruby\0-w\0a.rb\0"),
            (b"/usr/bin/gawk", b"gawk\0-f\0p.awk\0-v\0a=1\0f\0"),
            (b"/usr/bin/awk", b"awk\0-F:\0-f\0p.awk\0f\0"),
            (b"/usr/bin/expect", b"expect\0-f\0s.exp\0"),
            (b"/usr/bin/expect", b"expect\0s.exp\0-c\0"),
            (b"/usr/bin/make", b"make\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(!flags.any(), "{exe:?} {args:?} {flags:?}");
        }
    }

    #[test]
    fn code_read_from_an_input_that_is_not_a_terminal_is_inline() {
        for (exe, args) in [
            (&b"/usr/bin/python3"[..], &b"python3\0"[..]),
            (b"/usr/bin/python3", b"python3\0-u\0"),
            (b"/usr/bin/bash", b"bash\0"),
            (b"/usr/bin/bash", b"-bash\0"),
            (b"/usr/bin/bash", b"bash\0-l\0"),
            (b"/usr/bin/node", b"node\0"),
            (b"/usr/bin/perl", b"perl\0"),
            (b"/usr/bin/ruby", b"ruby\0"),
            (b"/usr/bin/expect", b"expect\0"),
            (b"/usr/bin/busybox", b"sh\0"),
            (b"/usr/bin/deno", b"deno\0"),
        ] {
            assert!(
                piped(exe, args).contains(LaunchFlag::InlineCode),
                "{exe:?} {args:?}"
            );
            assert!(
                !cmdline(exe, args).any(),
                "{exe:?} {args:?} from a terminal"
            );
        }
        // A script names its code: where the input comes from does not matter.
        assert!(!piped(b"/usr/bin/python3", b"python3\0app.py\0").any());
        assert!(!piped(b"/usr/bin/git", b"git\0status\0").any());
        // A program the check cannot read is told apart, not trusted.
        assert_eq!(
            piped(b"/usr/bin/cat", b"cat\0"),
            cmdline(b"/usr/bin/cat", b"cat\0a\0")
        );
    }

    #[test]
    fn a_program_with_no_parser_is_untrusted_for_any_option() {
        for (exe, args) in [
            (&b"/usr/bin/cat"[..], &b"cat\0-e\0x\0"[..]),
            (b"/usr/bin/grep", b"grep\0-e\0x\0"),
            (b"/usr/bin/vim", b"vim\0+1\0x\0"),
            (b"/usr/bin/vim", b"vim\0-c\0py3 x\0"),
            (b"/usr/bin/emacs", b"emacs\0--eval\0x\0"),
            (b"/usr/bin/code", b"code\0--inspect\0"),
            (
                b"/usr/bin/code",
                b"code\0--extensionDevelopmentPath=/tmp/x\0",
            ),
            // A renamed copy of an interpreter, and an interpreter the name table does not know.
            (b"/tmp/x", b"x\0-c\0code\0"),
            (b"/usr/lib/x/racket", b"racket\0-e\0x\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(
                flags.contains(LaunchFlag::UnparsedOptions),
                "{exe:?} {args:?}"
            );
        }
        // Operands only are told apart: a rule may trust them only for a program it names by a
        // system path and does not declare an interpreter.
        for (exe, args) in [
            (&b"/usr/bin/cat"[..], &b"cat\0a\0b\0"[..]),
            (b"/tmp/x", b"x\0eval\0code\0"),
            (b"/usr/lib/x/racket", b"racket\0s.rkt\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(flags.contains(LaunchFlag::UnparsedArguments), "{exe:?}");
            assert!(
                !flags.any_except(&[LaunchFlag::UnparsedArguments]),
                "{exe:?}"
            );
        }
        assert!(!cmdline(b"/usr/bin/cat", b"cat\0").any());
    }

    #[test]
    fn git_and_ssh_overrides_on_the_command_line() {
        for (exe, args) in [
            (
                &b"/usr/bin/git"[..],
                &b"git\0-c\0core.sshCommand=x\0status\0"[..],
            ),
            (b"/usr/bin/git", b"git\0-C\0/p\0-c\0a=b\0pull\0"),
            (b"/usr/bin/git", b"git\0-ccore.sshCommand=x\0status\0"),
            (b"/usr/bin/git", b"git\0-pc\0a=b\0status\0"),
            (b"/usr/bin/git", b"git\0--config-env=a=B\0pull\0"),
            (b"/usr/bin/git", b"git\0--config-env\0a=B\0pull\0"),
            (b"/usr/bin/git", b"git\0--exec-path=/tmp/x\0pull\0"),
            (b"/usr/bin/git", b"git\0--attr-source\0x\0status\0"),
            (b"/usr/bin/git", b"git\0--attr-source=x\0status\0"),
            (b"/usr/bin/git", b"git\0--list-cmds=x\0"),
            (b"/usr/bin/git (deleted)", b"git\0-c\0a=b\0"),
            // Judged from the executable, not from argv[0].
            (b"/usr/bin/git", b"innocent\0-c\0a=b\0status\0"),
            (b"/usr/bin/ssh", b"ssh\0-F\0/tmp/c\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-F/tmp/c\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-vF\0/tmp/c\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-S\0/tmp/s\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-qD\x001080\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-I\0/tmp/p.so\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0ProxyCommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-oProxyCommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-voProxyCommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0proxycommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0ProxyCommand x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0LocalCommand=x\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0PermitLocalCommand=yes\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0Match=exec x\0host\0"),
            // ssh reads options again after the host.
            (b"/usr/bin/ssh", b"ssh\0host\0-F\0/tmp/c\0"),
            (b"/usr/bin/scp", b"scp\0-o\0KnownHostsCommand=x\0a\0b\0"),
            (b"/usr/bin/scp", b"scp\0-S\0/tmp/x\0a\0b\0"),
            (b"/usr/bin/sftp", b"sftp\0-o\0ProxyCommand=x\0h\0"),
            (b"/usr/bin/sftp", b"sftp\0-b\0/tmp/batch\0h\0"),
            // sftp's -R takes a value, so the -S after it is read.
            (b"/usr/bin/sftp", b"sftp\0-R\x001\0-S\0/tmp/evil\0host\0"),
            (b"/usr/bin/sftp", b"sftp\0-R1\0-S\0/tmp/evil\0host\0"),
            // Agent forwarding and adding keys to an agent are not harmless.
            (b"/usr/bin/ssh", b"ssh\0-A\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-vA\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0ForwardAgent=yes\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-o\0AddKeysToAgent=yes\0host\0"),
            (b"/usr/bin/scp", b"scp\0-A\0a\0h:b\0"),
            (b"/usr/bin/sftp", b"sftp\0-A\0host\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(flags.contains(LaunchFlag::ToolOverride), "{exe:?} {args:?}");
        }
        for (exe, args) in [
            (&b"/usr/bin/git"[..], &b"git\0status\0"[..]),
            // `-c` after the subcommand is the subcommand's (`fetch -c` is no override).
            (b"/usr/bin/git", b"git\0-C\0-c\0status\0"),
            (
                b"/usr/bin/git",
                b"git\0--no-pager\0--git-dir=/p/.git\0fetch\0",
            ),
            (b"/usr/bin/git", b"git\0--exec-path\0"),
            (b"/usr/bin/git", b"git\0push\0origin\0main\0"),
            (b"/usr/bin/ssh", b"ssh\0-p\x0022\0host\0"),
            (b"/usr/bin/ssh", b"ssh\0-vp22\0host\0"),
            (
                b"/usr/bin/ssh",
                b"ssh\0-o\0StrictHostKeyChecking=yes\0host\0",
            ),
            // The way git starts ssh.
            (
                b"/usr/bin/ssh",
                b"ssh\0-o\0SendEnv=GIT_PROTOCOL\0git@host\0git-upload-pack 'r'\0",
            ),
            (b"/usr/bin/ssh", b"ssh\0-i\0key\0host\0"),
            // The remote command is the remote's.
            (b"/usr/bin/ssh", b"ssh\0host\0ls\0-F\0"),
            (b"/usr/bin/scp", b"scp\0-rp\0-P\x002222\0a:x\0h:b\0"),
            (b"/usr/bin/scp", b"scp\0u@a:x\0scp://h/b\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(!flags.any(), "{exe:?} {args:?} {flags:?}");
        }
    }

    // F-114: a tool that reads a file its operands name is a confused deputy for a secret grant.
    #[test]
    fn git_scp_and_sftp_that_name_a_file_withdraw_a_secret_grant() {
        for (exe, args) in [
            (
                &b"/usr/bin/git"[..],
                &b"git\0diff\0--no-index\0/s/key\0/dev/null\0"[..],
            ),
            (b"/usr/bin/git", b"git\0show\0HEAD:key\0"),
            (b"/usr/bin/git", b"git\0cat-file\0-p\0abc\0"),
            (b"/usr/bin/git", b"git\0hash-object\0/s/key\0"),
            (b"/usr/bin/git", b"git\0archive\0HEAD\0"),
            (b"/usr/bin/git", b"git\0commit\0-c\0abc\0"),
            (b"/usr/bin/git", b"git\0--no-pager\0log\0-p\0"),
            (b"/usr/bin/git", b"git\0Fetch\0"),
            (b"/usr/bin/scp", b"scp\0/s/key\0host:x\0"),
            (b"/usr/bin/scp", b"scp\0host:x\0key\0"),
            (b"/usr/bin/scp", b"scp\0./a:b\0host:x\0"),
            (b"/usr/bin/scp", b"scp\0-f\0/s/key\0"),
            (b"/usr/bin/scp", b"scp\0-t\0/s\0"),
            (b"/usr/bin/scp", b"scp\0-rp\0-P\x002222\0a\0h:b\0"),
            (b"/usr/bin/sftp", b"sftp\0-P\x002222\0h\0"),
            (b"/usr/bin/sftp", b"sftp\0-R\x0064\0-P\x002222\0h\0"),
            (b"/usr/bin/sftp", b"sftp\0h\0"),
        ] {
            let flags = cmdline(exe, args);
            assert!(flags.contains(LaunchFlag::FileOperands), "{exe:?} {args:?}");
            assert!(
                !flags.any_except(&[LaunchFlag::FileOperands]),
                "{exe:?} {args:?}"
            );
        }
        // Network-only subcommands keep the grant.
        for sub in [
            "fetch",
            "pull",
            "push",
            "clone",
            "ls-remote",
            "remote",
            "status",
        ] {
            let line = format!("git\0{sub}\0x\0");
            assert!(!cmdline(b"/usr/bin/git", line.as_bytes()).any(), "{sub}");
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
        assert!(flags.contains(LaunchFlag::EnvironmentUnreadable));
        // An empty command line (argv wiped, or nothing to read) is not a clean one.
        assert!(cmdline(b"/usr/bin/python3", b"").contains(LaunchFlag::EnvironmentUnreadable));
    }

    #[test]
    fn a_command_variable_is_harmless_only_as_a_plain_name() {
        for entry in [
            "EDITOR=vim",
            "VISUAL=nvim",
            "PAGER=less",
            "EDITOR=g++.1_x-y",
        ] {
            assert!(!environ(&[entry]).any(), "{entry}");
        }
        for entry in [
            "EDITOR=",
            "EDITOR",
            "EDITOR=/tmp/vim",
            "VISUAL=vim -c x",
            "PAGER=sh -c id",
            "PAGER=less;id",
            "PAGER=$(id)",
            "EDITOR=-x",
            "EDITOR=.hidden",
        ] {
            let flags = environ(&[entry]);
            assert!(flags.contains(LaunchFlag::UnlistedVariable), "{entry}");
            assert!(
                !flags.any_except(&[LaunchFlag::UnlistedVariable]),
                "{entry}: secret grants only"
            );
        }
    }

    #[test]
    fn an_environment_at_its_bound_is_read() {
        let mut text = vec![b'a'; MAX_ENVIRON_LEN - 1];
        text.push(0);
        assert_eq!(text.len(), MAX_ENVIRON_LEN);
        let mut flags = LaunchFlags::none();
        flags.add_environ(&text, UID, || None);
        assert!(
            flags.contains(LaunchFlag::UnlistedVariable),
            "read, and judged"
        );
        assert!(!flags.contains(LaunchFlag::EnvironmentUnreadable));
    }

    #[test]
    fn every_program_the_check_parses_as_an_interpreter_is_one_to_the_kind_table() {
        for name in [
            "bash", "sh", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "awk", "gawk",
            "mawk", "nawk", "expect", "node", "nodejs", "python3", "pypy3", "perl", "ruby",
        ] {
            let path = format!("/usr/bin/{name}");
            assert_ne!(Launcher::of(path.as_bytes()), Launcher::Other, "{name}");
            assert_eq!(
                ProgramKind::of_path(path.as_bytes()),
                ProgramKind::Interpreter,
                "{name}"
            );
        }
        assert_eq!(Launcher::of(b"/usr/bin/racket"), Launcher::Other);
        assert_eq!(Launcher::of(b"/usr/bin/deno"), Launcher::Interpreter);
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

    // M-25, T-68: the package managers, build backends and build scripts mark the processes they
    // start. Each set below is what the tool really exports (npm and cargo from their manuals,
    // pip's from its own source), and each must set the lifecycle flag.
    #[test]
    fn every_package_manager_and_build_backend_marks_its_children() {
        let cases: [(&str, &[&str]); 12] = [
            ("npm", &["npm_lifecycle_event=postinstall"]),
            ("npm run", &["npm_package_json=/p/package.json"]),
            ("npm script", &["npm_lifecycle_script=node x.js"]),
            ("npm exec", &["npm_command=exec"]),
            ("pnpm", &["PNPM_SCRIPT_SRC_DIR=/p"]),
            ("yarn", &["INIT_CWD=/p"]),
            ("pip", &["PIP_BUILD_TRACKER=/tmp/t"]),
            (
                "pip backend",
                &["_PYPROJECT_HOOKS_BUILD_BACKEND=setuptools.build_meta"],
            ),
            ("poetry backend", &["_PYPROJECT_HOOKS_BACKEND_PATH_JSON=[]"]),
            (
                "older backend runner",
                &["PEP517_BUILD_BACKEND=flit_core.buildapi"],
            ),
            ("uv", &["UV_INTERNAL__PARENT_INTERPRETER=/usr/bin/python3"]),
            ("cargo build script", &["CARGO_CFG_TARGET_OS=linux"]),
        ];
        for (tool, entries) in cases {
            for other in ["", "PATH=/usr/bin", "LANG=C"] {
                let mut all = entries.to_vec();
                all.push(other);
                assert!(
                    environ(&all).contains(LaunchFlag::LifecycleScript),
                    "{tool}: {entries:?}"
                );
            }
        }
        // A make recipe run by one of them inherits its variables, so it is marked too; a
        // make of the user's own has no marker, and its own variables are not on the harmless
        // list, so a secret is still withheld from it.
        assert!(
            environ(&["MAKELEVEL=1", "npm_lifecycle_event=install"])
                .contains(LaunchFlag::LifecycleScript)
        );
        assert!(!environ(&["MAKELEVEL=1"]).contains(LaunchFlag::LifecycleScript));
        assert!(environ(&["MAKELEVEL=1"]).any());
        assert!(environ(&["CARGO_MAKEFLAGS=--jobserver"]).contains(LaunchFlag::LifecycleScript));
        // `cargo run` and `cargo test` set these two and `CARGO_PKG_*`, no marker alone.
        assert!(
            !environ(&["CARGO_MANIFEST_DIR=/p", "CARGO_PKG_NAME=a"])
                .contains(LaunchFlag::LifecycleScript)
        );
    }

    /// The `PATH` directories of a test, protected when their name says so.
    fn searched(path: &str) -> LaunchFlags {
        let text = format!("LANG=C\0PATH={path}\0");
        let mut flags = LaunchFlags::none();
        flags.add_search_path(text.as_bytes(), |dir| dir.starts_with(b"/usr/"));
        flags
    }

    // R-34 (9), CWE-427: a search path folder anyone but root can write puts another program
    // behind a plain name a trusted program starts.
    #[test]
    fn a_search_path_folder_that_is_not_root_s_withdraws_secret_grants() {
        assert!(!searched("/usr/bin:/usr/local/bin").any());
        for path in [
            "/usr/bin:/home/a/.local/bin",
            "/tmp/x:/usr/bin",
            // An empty element is the working directory, a relative one is below it.
            "/usr/bin:",
            ":/usr/bin",
            "/usr/bin::/usr/sbin",
            "/usr/bin:bin",
            "/usr/bin:./bin",
            "/usr/bin:../x",
            "/usr/../home/a",
        ] {
            assert!(
                searched(path).contains(LaunchFlag::UnsafeSearchPath),
                "{path:?}"
            );
        }
    }

    #[test]
    fn the_search_path_check_reads_the_first_variable_only_when_there_is_one() {
        let mut flags = LaunchFlags::none();
        flags.add_search_path(b"LANG=C\0", |_| false);
        assert!(!flags.any(), "no PATH, nothing searched");
        // A name that only ends in PATH is another variable.
        let mut flags = LaunchFlags::none();
        flags.add_search_path(b"MYPATH=/tmp\0XPATH=/tmp\0", |_| false);
        assert!(!flags.any());
        // A PATH set to nothing is an empty search path: the working directory.
        let mut flags = LaunchFlags::none();
        flags.add_search_path(b"PATH=\0", |_| true);
        assert!(flags.contains(LaunchFlag::UnsafeSearchPath));
        // The check asks about every folder, so one that is protected cannot vouch for another.
        let mut asked = Vec::new();
        let mut flags = LaunchFlags::none();
        flags.add_search_path(b"PATH=/a:/b:/c\0", |dir| {
            asked.push(dir.to_vec());
            true
        });
        assert!(!flags.any());
        assert_eq!(asked, [b"/a".to_vec(), b"/b".to_vec(), b"/c".to_vec()]);
    }

    #[test]
    fn the_search_path_limit_is_exact() {
        let path_of = |count: usize| format!("PATH={}\0", vec!["/usr/bin"; count].join(":"));
        let mut asked = 0_usize;
        let mut at_limit = LaunchFlags::none();
        at_limit.add_search_path(path_of(MAX_SEARCH_DIRS).as_bytes(), |_| {
            asked += 1;
            true
        });
        assert!(!at_limit.any(), "exactly the limit of safe folders is safe");
        assert_eq!(asked, MAX_SEARCH_DIRS);

        // One folder more is refused without asking about it or about any later one.
        let mut asked = 0_usize;
        let mut over = LaunchFlags::none();
        over.add_search_path(path_of(MAX_SEARCH_DIRS + 1).as_bytes(), |_| {
            asked += 1;
            true
        });
        assert!(over.contains(LaunchFlag::UnsafeSearchPath));
        assert_eq!(asked, MAX_SEARCH_DIRS);
    }
}

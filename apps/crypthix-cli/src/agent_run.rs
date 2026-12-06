//! `crypthix agent run <agent> [args]`: starts an AI coding agent inside a control group of its
//! own, so that the daemon knows every process the agent starts (M-4, U1).
//!
//! The scope is named `crypthix-agent-<agent>-<id>.scope`. A process cannot leave a control group
//! it cannot write to, and a child cannot start outside its parent's, so what the agent starts,
//! its shells, its language servers and the programs a script it wrote runs, are all in the tree.
//! The control group is best effort (R-65): a process that moves out with a service manager's help,
//! or a program that is started by one that already lives elsewhere, is not in it, and the
//! daemon's other evidence (the executable, the process's ancestors) is what is left.
//!
//! Two ways to make the scope, tried in turn: `systemd-run --user --scope`, and, where the user
//! owns a delegated control group (the one the session lives in), the control group file
//! interface directly. If neither works, nothing is started and the reason is said (a launch with
//! no tree is not the launch the user asked for).
//!
//! Agent options (M-27) keep secrets out of what the agent stores: Claude Code gets a one-day
//! transcript clean-up, Codex gets no history and a clean environment policy; Cursor has no
//! such option, which the launcher says.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crypthix_fs::leak::inside;
use crypthix_fs::leak::stores::{AGENT_STORES, store_measure};
use crypthix_policy::agent::{MAX_AGENT_NAME, is_agent_name};

/// What to run and in which scope.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Plan {
    /// The scope's name, `crypthix-agent-<agent>-<id>.scope`.
    pub scope: String,
    /// The program, found on the search path.
    pub program: OsString,
    /// Its arguments: the options of the launcher first, then the user's.
    pub args: Vec<OsString>,
    /// What the launcher says it did or could not do about the agent's stores (M-27).
    pub notes: Vec<String>,
    /// Variables the launcher sets for the agent's tree, none that the user already set (A9).
    pub env: Vec<(OsString, OsString)>,
    /// Variables the launcher takes away from the agent's tree, each said in a note (A9).
    pub unset: Vec<OsString>,
    /// Folders the launcher makes, private to the user, before it starts the agent (A9).
    pub make_dirs: Vec<PathBuf>,
}

/// The least free space a temporary folder in the runtime directory needs: the runtime
/// directory is memory, so a smaller machine keeps `TMPDIR` where it is.
pub const TMP_MIN_FREE: u64 = 256 << 20;

/// What the launcher looks at to decide on the agent's environment (A9).
#[derive(Clone, Debug)]
pub struct Environment {
    /// The user's home.
    pub home: PathBuf,
    /// Where the vaults are mounted.
    pub vaults: Vec<PathBuf>,
    /// `PYTHONPYCACHEPREFIX`, if set.
    pub pycache_prefix: Option<PathBuf>,
    /// Whether `TMPDIR` is set already.
    pub tmpdir_set: bool,
    /// The user's runtime directory, if there is one.
    pub runtime_dir: Option<PathBuf>,
    /// The free bytes of the runtime directory.
    pub runtime_free: u64,
}

/// `plan` with what leak-path control adds: the temporary folder, a foreign bytecode mirror taken
/// away, and a note naming the agent's transcript folders (A9, M-27). The arguments are never
/// changed, and no path outside the vault is rewritten for the tool: a variable is only set when
/// it was not, and only taken away when it points a vault's bytecode outside the vault.
#[must_use]
pub fn with_environment(mut plan: Plan, agent: &str, id: &str, env: &Environment) -> Plan {
    if env
        .pycache_prefix
        .as_deref()
        .is_some_and(|prefix| !inside(&env.vaults, prefix))
    {
        plan.unset.push(OsString::from("PYTHONPYCACHEPREFIX"));
        plan.notes.push(
            "PYTHONPYCACHEPREFIX was removed for the agent's tree: it sent the bytecode of files \
             in a vault to a folder outside it (python -I and -E would ignore this)"
                .to_owned(),
        );
    }
    if !env.tmpdir_set {
        match env.runtime_dir.as_deref() {
            Some(runtime) if env.runtime_free >= TMP_MIN_FREE => {
                let dir = runtime.join(format!("crypthix-agent-{agent}-{id}"));
                plan.env
                    .push((OsString::from("TMPDIR"), dir.clone().into_os_string()));
                plan.make_dirs.push(dir);
            }
            Some(_) => plan.notes.push(
                "TMPDIR was left as it is: the runtime directory has not got room for an agent's \
                 temporary files"
                    .to_owned(),
            ),
            None => plan.notes.push(
                "TMPDIR was left as it is: there is no runtime directory for a private one"
                    .to_owned(),
            ),
        }
    }
    if !env.home.is_absolute() {
        return plan;
    }
    if let Some(store) = AGENT_STORES.iter().find(|store| store.id == agent) {
        let measured = store_measure(*store, &env.home, &env.vaults);
        if measured.files > 0 {
            plan.notes.push(format!(
                "{agent}: its transcripts and history are kept under ~/{} ({}), outside the \
                 vault, as plain text; `crypthix doctor leaks` lists the fix",
                store
                    .places
                    .first()
                    .and_then(|p| p.split('/').next())
                    .unwrap_or(""),
                measured.text(),
            ));
        }
    }
    plan
}

/// The longest launch id.
const MAX_ID: usize = 32;

/// The program and options of the built-in agents; any other valid name runs the program of that
/// name with no extra option.
///
/// # Errors
///
/// A text for a name that is not a profile name (lower-case letters, digits, `_` and `-`, at most
/// 64, the rule of `crypthix_policy::agent::is_agent_name`) and for an id that is not 1 to 32 hex
/// digits.
pub fn plan(agent: &str, user_args: &[OsString], id: &str) -> Result<Plan, String> {
    if !is_agent_name(agent) {
        return Err(format!(
            "{agent:?} is not an agent name: lower-case letters, digits, _ and - only, not \
             starting with -, at most {MAX_AGENT_NAME}"
        ));
    }
    if id.is_empty() || id.len() > MAX_ID || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("the launch id is hex".to_owned());
    }
    let (program, options, note): (&str, &[&str], &str) = match agent {
        "claude-code" => (
            "claude",
            &["--settings", "{\"cleanupPeriodDays\":1}"],
            "claude-code: transcripts are cleaned up after one day (--settings cleanupPeriodDays=1)",
        ),
        "codex" => (
            "codex",
            &[
                "-c",
                "history.persistence=\"none\"",
                "-c",
                "shell_environment_policy.ignore_default_excludes=false",
            ],
            "codex: no session history is saved and variables that look like keys are kept out of \
             its commands",
        ),
        "cursor" => (
            "cursor-agent",
            &[],
            "cursor: the agent has no option that keeps its history from holding what it read; \
             `crypthix doctor leaks` lists the folders of the agents it knows",
        ),
        other => (
            other,
            &[],
            "no option that keeps secrets out of this agent's history is known",
        ),
    };
    let mut args: Vec<OsString> = options.iter().map(OsString::from).collect();
    args.extend(user_args.iter().cloned());
    Ok(Plan {
        scope: format!("crypthix-agent-{agent}-{id}.scope"),
        program: OsString::from(program),
        args,
        notes: vec![note.to_owned()],
        env: Vec::new(),
        unset: Vec::new(),
        make_dirs: Vec::new(),
    })
}

/// `systemd-run --user --scope` arguments for `plan`.
#[must_use]
pub fn systemd_args(plan: &Plan) -> Vec<OsString> {
    let unit = plan.scope.strip_suffix(".scope").unwrap_or(&plan.scope);
    let mut args: Vec<OsString> = ["--user", "--scope", "--quiet"]
        .iter()
        .map(OsString::from)
        .collect();
    args.push(OsString::from(format!("--unit={unit}")));
    args.push(OsString::from("--"));
    args.push(plan.program.clone());
    args.extend(plan.args.iter().cloned());
    args
}

/// Makes the scope's control group below `own` (the control group this process is in, as
/// `/proc/self/cgroup` names it) under the mount `root`, and moves this process into it.
///
/// # Errors
///
/// A text that says what is missing: the control group is not the user's to change.
pub fn enter_cgroup(root: &Path, own: &str, scope: &str) -> Result<PathBuf, String> {
    let made = make_cgroup(root, own, scope)?;
    move_in(&made, scope)?;
    Ok(made)
}

/// Makes the scope's directory below `own`.
fn make_cgroup(root: &Path, own: &str, scope: &str) -> Result<PathBuf, String> {
    let plain = own.strip_prefix('/').is_some_and(|rest| {
        rest.is_empty()
            || rest
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != "..")
    });
    if !plain || scope.is_empty() || scope.contains('/') || scope.starts_with('.') {
        return Err(format!("{own} is not a control group path"));
    }
    let parent = root.join(own.trim_start_matches('/'));
    if !parent.is_dir() {
        return Err(format!(
            "the control group {own} does not exist under {}",
            root.display()
        ));
    }
    let made = parent.join(scope);
    std::fs::create_dir(&made).map_err(|e| {
        format!(
            "the control group {own} is not writable by you, so no scope can be made in it: {e}"
        )
    })?;
    Ok(made)
}

/// Moves this process into the scope's directory, removing it again if that fails.
fn move_in(made: &Path, scope: &str) -> Result<(), String> {
    if let Err(e) = std::fs::write(made.join("cgroup.procs"), std::process::id().to_string()) {
        let _ = std::fs::remove_dir(made);
        return Err(format!("this process cannot be moved into {scope}: {e}"));
    }
    Ok(())
}

/// Finds the scope `scope` that `systemd-run --user --scope` made for `uid`, below the user's own
/// service manager under the mount `root`, and returns its path as `/proc/<pid>/cgroup` shows it
/// with the inode of its directory. Links are never followed and the search is bounded.
#[must_use]
pub fn find_scope(root: &Path, uid: u32, scope: &str) -> Option<(String, u64)> {
    use std::os::unix::fs::MetadataExt;

    if scope.is_empty() || scope.contains('/') || scope.starts_with('.') {
        return None;
    }
    let base = format!("/user.slice/user-{uid}.slice/user@{uid}.service");
    let mut pending = vec![(base, 0_u8)];
    while let Some((path, depth)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(root.join(path.trim_start_matches('/'))) else {
            continue;
        };
        for entry in entries.flatten() {
            // `DirEntry::file_type` does not follow a link.
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let found = format!("{path}/{name}");
            if name == scope {
                return entry.metadata().ok().map(|meta| (found, meta.ino()));
            }
            if depth < MAX_SEARCH_DEPTH {
                pending.push((found, depth + 1));
            }
        }
    }
    None
}

/// How far below the user's service manager a scope is looked for.
const MAX_SEARCH_DEPTH: u8 = 4;

/// As [`enter_cgroup`], but calls `register` with the new directory's path (as the daemon
/// sees control groups) and inode before this process moves in, because the daemon refuses a
/// registration from inside an agent's tree. A registration that fails is returned as a warning:
/// the agent still runs in its scope, which then grants nothing.
///
/// # Errors
///
/// As [`enter_cgroup`].
pub fn enter_cgroup_registered(
    root: &Path,
    own: &str,
    scope: &str,
    register: impl FnOnce(&str, u64) -> Result<(), String>,
) -> Result<(PathBuf, Option<String>), String> {
    use std::os::unix::fs::MetadataExt;

    let made = make_cgroup(root, own, scope)?;
    let path = format!("{}/{scope}", own.trim_end_matches('/'));
    let warning = made
        .metadata()
        .map_err(|e| format!("the new control group cannot be read: {e}"))
        .and_then(|meta| register(&path, meta.ino()))
        .err();
    move_in(&made, scope)?;
    Ok((made, warning))
}

/// The control group this process is in, from `/proc/self/cgroup` (the line of the unified
/// hierarchy).
fn own_cgroup() -> Result<String, String> {
    let text = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("/proc/self/cgroup cannot be read: {e}"))?;
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::to_owned)
        .ok_or_else(|| "this system has no unified (v2) control group hierarchy".to_owned())
}

/// The id of a launch: the process ID in 8 hex digits and 6 more that tell two launches of one
/// process apart. The next launch reads the process ID to know whether a temporary folder is
/// left behind (`stale_folders`).
fn launch_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!("{:08x}{:06x}", std::process::id(), nanos & 0xff_ffff)
}

/// The folders `crypthix-agent-<agent>-<id>` of `runtime` that an earlier launch left: owned by
/// the user, private, not a link, and named for a process that no longer exists. The launcher
/// replaces itself with the agent, so it never gets to remove its folder; the next launch does
/// (A9, T-190).
fn stale_folders(runtime: &Path, alive: impl Fn(u32) -> bool) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(runtime) else {
        return Vec::new();
    };
    let me = rustix::process::getuid().as_raw();
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_prefix("crypthix-agent-"))
                .and_then(|rest| rest.rsplit_once('-'))
                .map(|(_, id)| id)
            else {
                return false;
            };
            let Some(pid) = id
                .get(..8)
                .filter(|_| id.len() == 14 && id.chars().all(|c| c.is_ascii_hexdigit()))
                .and_then(|pid| u32::from_str_radix(pid, 16).ok())
            else {
                return false;
            };
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                return false;
            };
            meta.is_dir() && meta.uid() == me && meta.mode().trailing_zeros() >= 6 && !alive(pid)
        })
        .map(|entry| entry.path())
        .collect()
}

/// Removes the folders of launches that are over.
fn sweep(runtime: &Path) {
    for dir in stale_folders(runtime, |pid| Path::new(&format!("/proc/{pid}")).exists()) {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Whether `systemd-run --user --scope` can make a scope here: it runs `true` in one.
fn systemd_works(id: &str) -> Result<(), String> {
    let status = std::process::Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet"])
        .arg(format!("--unit=crypthix-agent-probe-{id}"))
        .args(["--", "true"])
        .stdin(std::process::Stdio::null())
        .output();
    match status {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => Err(format!(
            "systemd-run --user --scope failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => Err(format!("systemd-run cannot be started: {e}")),
    }
}

/// The variables of `plan` set and taken away on `command`.
fn with_env<'a>(
    command: &'a mut std::process::Command,
    plan: &Plan,
) -> &'a mut std::process::Command {
    for name in &plan.unset {
        command.env_remove(name);
    }
    for (name, value) in &plan.env {
        command.env(name, value);
    }
    command
}

/// What this machine and process show of the agent's surroundings.
fn environment() -> Environment {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute());
    let runtime_free = runtime_dir
        .as_deref()
        .and_then(|dir| rustix::fs::statvfs(dir).ok())
        .map_or(0, |v| v.f_bavail.saturating_mul(v.f_frsize));
    let vaults = crate::doctor::vault_mounts();
    Environment {
        home: std::env::var_os("HOME").map_or_else(PathBuf::new, PathBuf::from),
        vaults,
        pycache_prefix: std::env::var_os("PYTHONPYCACHEPREFIX").map(PathBuf::from),
        tmpdir_set: std::env::var_os("TMPDIR").is_some(),
        runtime_dir,
        runtime_free,
    }
}

/// Makes `dir` readable by the user alone; one that exists already must be the user's too.
fn make_private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
            if meta.is_dir()
                && meta.mode().trailing_zeros() >= 6
                && meta.uid() == rustix::process::getuid().as_raw()
            {
                Ok(())
            } else {
                Err(
                    "the temporary folder for the agent exists and is not private to you"
                        .to_owned(),
                )
            }
        }
        Err(e) => Err(format!(
            "the temporary folder for the agent cannot be made: {e}"
        )),
    }
}

/// Tells the daemon at `socket` about the scope at `path` whose directory has inode `id`, so that
/// the profile's code access grants to the tree in it. The daemon accepts this only from the
/// installed command line on a terminal, outside every agent tree.
fn register_with_daemon(socket: &Path, path: &str, id: u64) -> Result<(), String> {
    let mut client = crypthix_api::client::Client::connect(socket)
        .map_err(|e| format!("no daemon answers on {}: {:?}", socket.display(), e.kind()))?;
    let answer = client
        .call(
            &crypthix_api::request::Request::AgentScope {
                cgroup: path.to_owned(),
                id,
            },
            &[],
        )
        .map_err(|e| format!("the daemon did not answer: {:?}", e.kind()))?;
    if answer.ok {
        Ok(())
    } else {
        Err(format!("the daemon refused: {}", answer.message))
    }
}

/// What the launcher says when the scope is not registered.
fn unregistered_note(why: &str) -> String {
    format!(
        "the agent's scope is not registered ({why}), so it gets no access to code from its \
         profile: it is denied secrets and asked about every other file like an unknown \
         program, and the tree grants nothing"
    )
}

/// The exit code for how the agent ended: its own, or 128 plus the signal that ended it, as a
/// shell reports it.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;

    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(1)
}

/// How long the launcher waits for `systemd-run` to make the scope.
const SCOPE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Runs the agent under `systemd-run` as a child, registers its scope once the control group
/// exists, and returns the agent's exit status. The launcher stays, outside the scope, because
/// the daemon refuses a registration from inside an agent's tree.
fn run_under_systemd(
    plan: &Plan,
    socket: &Path,
    say: &mut dyn std::io::Write,
) -> Result<i32, String> {
    // If this launcher is killed the agent gets SIGTERM, so it never runs with nobody above it.
    let mut command = std::process::Command::new("systemd-run");
    command.args(systemd_args(plan));
    let mut child = crypthix_hardening::child::die_with_parent(with_env(&mut command, plan))
        .spawn()
        .map_err(|e| format!("systemd-run cannot be started: {e}"))?;
    let uid = rustix::process::geteuid().as_raw();
    let start = std::time::Instant::now();
    let mut registered = Err("the scope did not appear".to_owned());
    while start.elapsed() < SCOPE_WAIT {
        if let Some((path, id)) = find_scope(Path::new("/sys/fs/cgroup"), uid, &plan.scope) {
            registered = register_with_daemon(socket, &path, id);
            break;
        }
        if child.try_wait().map_err(|e| e.to_string())?.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if let Err(why) = registered {
        let _ = writeln!(say, "crypthix: {}", unregistered_note(&why));
    }
    let status = child
        .wait()
        .map_err(|e| format!("the agent's status cannot be read: {e}"))?;
    Ok(exit_code(status))
}

/// Starts the agent in its scope. Where the control group file interface is used, this process
/// becomes the agent; under `systemd-run` it stays and returns the agent's exit status. It
/// returns an error only with the reason that nothing was started.
///
/// # Errors
///
/// A text that names both ways that failed.
pub fn run(
    agent: &str,
    user_args: &[OsString],
    socket: &Path,
    say: &mut dyn std::io::Write,
) -> Result<i32, String> {
    use std::os::unix::process::CommandExt;
    let id = launch_id();
    let plan = with_environment(plan(agent, user_args, &id)?, agent, &id, &environment());
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from)
        && runtime.is_absolute()
    {
        sweep(&runtime);
    }
    for dir in &plan.make_dirs {
        make_private_dir(dir)?;
    }
    for note in &plan.notes {
        let _ = writeln!(say, "crypthix: {note}");
    }
    let systemd = systemd_works(&id);
    if systemd.is_ok() {
        return run_under_systemd(&plan, socket, say);
    }
    let cgroup = own_cgroup().and_then(|own| {
        enter_cgroup_registered(
            Path::new("/sys/fs/cgroup"),
            &own,
            &plan.scope,
            |path, id| register_with_daemon(socket, path, id),
        )
    });
    match cgroup {
        Ok((_, warning)) => {
            if let Some(why) = warning {
                let _ = writeln!(say, "crypthix: {}", unregistered_note(&why));
            }
            let mut command = std::process::Command::new(&plan.program);
            command.args(&plan.args);
            let e = with_env(&mut command, &plan).exec();
            Err(format!(
                "{} cannot be started: {e}",
                plan.program.to_string_lossy()
            ))
        }
        Err(why) => Err(format!(
            "no control group could be made for {agent}, so it was not started: {}; {why}. \
             Without one the daemon can tell the agent only by its program and its parents",
            systemd.err().unwrap_or_default()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn environment(home: &Path) -> Environment {
        Environment {
            home: home.to_path_buf(),
            vaults: vec![PathBuf::from("/mnt/vault")],
            pycache_prefix: None,
            tmpdir_set: false,
            runtime_dir: Some(PathBuf::from("/run/user/1000")),
            runtime_free: TMP_MIN_FREE,
        }
    }

    fn base(agent: &str) -> Plan {
        plan(agent, &os(&["--go"]), "ab12").expect("plan")
    }

    #[test]
    fn the_agents_tree_gets_a_private_temporary_folder_only_when_there_is_room_and_none_was_set() {
        let home = fake_root("env-home");
        let given = with_environment(base("codex"), "codex", "ab12", &environment(&home));
        assert_eq!(
            given.env,
            vec![(
                OsString::from("TMPDIR"),
                OsString::from("/run/user/1000/crypthix-agent-codex-ab12")
            )]
        );
        assert_eq!(
            given.make_dirs,
            vec![PathBuf::from("/run/user/1000/crypthix-agent-codex-ab12")]
        );
        assert_eq!(
            given.args,
            base("codex").args,
            "the arguments are never changed"
        );
        let mut small = environment(&home);
        small.runtime_free = TMP_MIN_FREE - 1;
        let kept = with_environment(base("codex"), "codex", "ab12", &small);
        assert_eq!(kept.env.len(), 0);
        assert!(
            kept.notes
                .iter()
                .any(|n| n.contains("TMPDIR") && n.contains("room")),
            "{:?}",
            kept.notes
        );
        let mut mine = environment(&home);
        mine.tmpdir_set = true;
        assert_eq!(
            with_environment(base("codex"), "codex", "ab12", &mine)
                .env
                .len(),
            0
        );
        let mut none = environment(&home);
        none.runtime_dir = None;
        let nodir = with_environment(base("codex"), "codex", "ab12", &none);
        assert_eq!(nodir.env.len(), 0);
        assert!(
            nodir.notes.iter().any(|n| n.contains("TMPDIR")),
            "{:?}",
            nodir.notes
        );
    }

    #[test]
    fn a_bytecode_mirror_outside_the_vault_is_taken_away_loudly_and_one_inside_is_kept() {
        let home = fake_root("env-pyc");
        let mut outside = environment(&home);
        outside.pycache_prefix = Some(PathBuf::from("/home/me/.cache/pyc"));
        let taken = with_environment(base("claude-code"), "claude-code", "ab12", &outside);
        assert_eq!(taken.unset, vec![OsString::from("PYTHONPYCACHEPREFIX")]);
        assert!(
            taken
                .notes
                .iter()
                .any(|n| n.contains("PYTHONPYCACHEPREFIX") && n.contains("removed")),
            "{:?}",
            taken.notes
        );
        // A prefix that climbs out of the vault and back is outside it.
        let mut climbing = environment(&home);
        climbing.pycache_prefix = Some(PathBuf::from("/mnt/vault/../out"));
        let climbed = with_environment(base("claude-code"), "claude-code", "ab12", &climbing);
        assert_eq!(climbed.unset, vec![OsString::from("PYTHONPYCACHEPREFIX")]);
        let mut inside = environment(&home);
        inside.pycache_prefix = Some(PathBuf::from("/mnt/vault/.pyc"));
        let kept = with_environment(base("claude-code"), "claude-code", "ab12", &inside);
        assert_eq!(kept.unset.len(), 0);
        assert_eq!(
            with_environment(
                base("claude-code"),
                "claude-code",
                "ab12",
                &environment(&home)
            )
            .unset
            .len(),
            0
        );
    }

    #[test]
    fn the_transcript_folder_of_an_agent_is_named_with_its_size_when_it_is_outside_the_vault() {
        let home = fake_root("env-store");
        std::fs::create_dir_all(home.join(".claude/projects/p")).expect("dirs");
        std::fs::write(home.join(".claude/projects/p/s.jsonl"), vec![b'x'; 2000]).expect("file");
        let noted = with_environment(
            base("claude-code"),
            "claude-code",
            "ab12",
            &environment(&home),
        );
        let note = noted
            .notes
            .iter()
            .find(|n| n.contains("plain text"))
            .expect("note");
        assert!(
            note.contains("2000 bytes") && note.contains("outside the vault"),
            "{note}"
        );
        assert!(note.contains("crypthix doctor leaks"), "{note}");
        assert!(
            !note.contains(home.to_str().expect("utf8")),
            "no path of the home: {note}"
        );
        let mut vaulted = environment(&home);
        vaulted.vaults = vec![home.clone()];
        let quiet = with_environment(base("claude-code"), "claude-code", "ab12", &vaulted);
        assert!(
            !quiet.notes.iter().any(|n| n.contains("plain text")),
            "{:?}",
            quiet.notes
        );
        let other = with_environment(base("mybot"), "mybot", "ab12", &environment(&home));
        assert!(!other.notes.iter().any(|n| n.contains("plain text")));
        // No home (HOME unset) means nothing is read from the working folder.
        let mut homeless = environment(&home);
        homeless.home = PathBuf::new();
        let silent = with_environment(base("claude-code"), "claude-code", "ab12", &homeless);
        assert!(!silent.notes.iter().any(|n| n.contains("plain text")));
    }

    #[test]
    fn each_built_in_agent_gets_its_program_and_the_options_that_keep_secrets_out_of_its_history() {
        let claude = plan("claude-code", &os(&["--resume", "x"]), "ab12").expect("plan");
        assert_eq!(claude.scope, "crypthix-agent-claude-code-ab12.scope");
        assert_eq!(claude.program, OsString::from("claude"));
        assert_eq!(
            claude.args,
            os(&["--settings", "{\"cleanupPeriodDays\":1}", "--resume", "x"])
        );
        let codex = plan("codex", &os(&["exec", "fix it"]), "ab12").expect("plan");
        assert_eq!(codex.program, OsString::from("codex"));
        assert_eq!(
            codex.args,
            os(&[
                "-c",
                "history.persistence=\"none\"",
                "-c",
                "shell_environment_policy.ignore_default_excludes=false",
                "exec",
                "fix it"
            ])
        );
        let cursor = plan("cursor", &os(&["."]), "ab12").expect("plan");
        assert_eq!(cursor.program, OsString::from("cursor-agent"));
        assert_eq!(cursor.args, os(&["."]));
        assert!(
            cursor.notes.iter().any(|n| n.contains("no option")),
            "{:?}",
            cursor.notes
        );
    }

    #[test]
    fn another_name_runs_the_program_of_that_name_and_a_bad_name_is_refused() {
        let own = plan("mybot", &os(&["--go"]), "1").expect("plan");
        assert_eq!(
            (own.program, own.args),
            (OsString::from("mybot"), os(&["--go"]))
        );
        for bad in [
            "",
            "Claude",
            "a b",
            "../x",
            "a/b",
            &"a".repeat(MAX_AGENT_NAME + 1),
            "-x",
            "X_y",
        ] {
            assert!(plan(bad, &[], "1").is_err(), "{bad:?}");
        }
        // The launcher takes every name a profile may have, at its limit and with `_`.
        for good in ["my_bot", "_x", "a-b-c", &"a".repeat(MAX_AGENT_NAME)] {
            assert!(plan(good, &[], "1").is_ok(), "{good:?}");
            assert!(is_agent_name(good), "{good:?}");
        }
        assert!(plan("a", &[], "bad id").is_err(), "the id is hex");
    }

    #[test]
    fn the_scope_command_runs_the_program_in_a_user_scope_of_that_name() {
        let p = plan("codex", &os(&["x"]), "ab12").expect("plan");
        let args = systemd_args(&p);
        assert_eq!(&args[..3], &os(&["--user", "--scope", "--quiet"])[..]);
        assert!(args.contains(&OsString::from("--unit=crypthix-agent-codex-ab12")));
        let dash = args.iter().position(|a| a == "--").expect("a separator");
        assert_eq!(args[dash + 1], OsString::from("codex"));
        assert_eq!(args.last(), Some(&OsString::from("x")));
    }

    #[test]
    fn a_folder_of_a_launch_that_is_over_is_found_and_one_that_runs_or_is_not_ours_is_left() {
        let root = fake_root("sweep");
        let mk = |name: &str, mode: u32| {
            let dir = root.join(name);
            std::fs::create_dir(&dir).expect("dir");
            std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .expect("mode");
            dir
        };
        // 0x7ffffff0 is above every process ID the kernel gives out.
        let gone = mk("crypthix-agent-codex-7ffffff0123456", 0o700);
        let running = mk(
            &format!("crypthix-agent-codex-{:08x}123456", std::process::id()),
            0o700,
        );
        let _open = mk("crypthix-agent-codex-7ffffff1123456", 0o755);
        let _short = mk("crypthix-agent-codex-ab12", 0o700);
        let _other = mk("somebody-else-7ffffff2123456", 0o700);
        std::fs::write(root.join("crypthix-agent-codex-7ffffff3123456"), b"").expect("file");
        std::os::unix::fs::symlink(&gone, root.join("crypthix-agent-codex-7ffffff4123456"))
            .expect("link");
        let found = stale_folders(&root, |pid| pid == std::process::id());
        assert_eq!(found, vec![gone.clone()]);
        sweep(&root);
        assert!(running.exists() && !gone.exists());
    }

    #[test]
    fn the_unregistered_note_is_one_plain_sentence() {
        assert_eq!(
            unregistered_note("no daemon"),
            "the agent's scope is not registered (no daemon), so it gets no access to code from \
             its profile: it is denied secrets and asked about every other file like an unknown \
             program, and the tree grants nothing"
        );
        assert!(!unregistered_note("x").contains("  "));
    }

    #[test]
    fn an_agent_that_a_signal_ended_gives_128_plus_the_signal() {
        let run = |script: &str| {
            exit_code(
                std::process::Command::new("sh")
                    .args(["-c", script])
                    .status()
                    .expect("sh runs"),
            )
        };
        assert_eq!(run("exit 3"), 3);
        assert_eq!(run("kill -TERM $$"), 128 + 15);
        // Not SIGHUP: a test run under `nohup` or from a script that ignores it passes that
        // disposition on to `sh`, which cannot take it back, and the shell then exits 0.
        assert_eq!(run("kill -USR1 $$"), 128 + 10);
    }

    #[test]
    fn a_scope_is_found_below_four_folders_of_the_manager_and_not_below_five() {
        let root = fake_root("depth");
        let manager = "user.slice/user-1000.slice/user@1000.service";
        let scope = "crypthix-agent-codex-ab12.scope";
        for (levels, found) in [(MAX_SEARCH_DEPTH, true), (MAX_SEARCH_DEPTH + 1, false)] {
            let mut path = PathBuf::from(manager);
            for n in 0..levels {
                path.push(format!("d{n}"));
            }
            // A directory of the right depth, one level shorter than the scope's parent.
            let dir = root.join(&path);
            std::fs::create_dir_all(&dir).expect("levels");
            let there = dir.join(scope);
            std::fs::create_dir(&there).expect("scope");
            assert_eq!(
                find_scope(&root, 1000, scope).is_some(),
                found,
                "{levels} levels"
            );
            std::fs::remove_dir_all(root.join(manager)).expect("clean");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_launch_id_names_the_process_so_the_next_launch_can_tell_it_is_over() {
        let id = launch_id();
        assert_eq!(id.len(), 14);
        assert_eq!(
            u32::from_str_radix(&id[..8], 16).expect("hex"),
            std::process::id()
        );
        assert!(plan("codex", &[], &id).is_ok());
    }

    #[test]
    fn a_private_folder_is_made_or_found_the_users_and_a_link_or_an_open_one_is_refused() {
        let root = fake_root("private");
        let dir = root.join("mine");
        make_private_dir(&dir).expect("made");
        assert_eq!(
            std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&dir).expect("meta")) & 0o777,
            0o700
        );
        make_private_dir(&dir).expect("again");
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("mode");
        assert!(make_private_dir(&dir).is_err(), "readable by others");
        let link = root.join("link");
        std::os::unix::fs::symlink(&root, &link).expect("link");
        assert!(make_private_dir(&link).is_err(), "a link");
    }

    #[test]
    fn the_scope_systemd_made_is_found_below_the_users_own_manager_with_its_inode() {
        use std::os::unix::fs::MetadataExt;
        let root = fake_root("find");
        let base = "user.slice/user-1000.slice/user@1000.service/app.slice";
        let scope = "crypthix-agent-codex-ab12.scope";
        std::fs::create_dir_all(root.join(base).join(scope)).expect("scope");
        let found = find_scope(&root, 1000, scope).expect("found");
        assert_eq!(found.0, format!("/{base}/{scope}"));
        assert_eq!(
            found.1,
            std::fs::metadata(root.join(base).join(scope))
                .expect("meta")
                .ino()
        );
        // Another user's manager, another name and a path that is not a plain name find nothing.
        assert_eq!(find_scope(&root, 1001, scope), None);
        assert_eq!(
            find_scope(&root, 1000, "crypthix-agent-codex-ff.scope"),
            None
        );
        for bad in ["", "..", "a/b", ".hidden"] {
            assert_eq!(find_scope(&root, 1000, bad), None, "{bad:?}");
        }
        // A scope that lies elsewhere (another user's tree) is not taken for the user's.
        std::fs::create_dir_all(
            root.join("system.slice")
                .join("crypthix-agent-codex-cd.scope"),
        )
        .expect("elsewhere");
        assert_eq!(
            find_scope(&root, 1000, "crypthix-agent-codex-cd.scope"),
            None
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_variables_of_a_plan_are_set_and_taken_away_on_the_command() {
        let mut plan = base("codex");
        plan.env
            .push((OsString::from("TMPDIR"), OsString::from("/x")));
        plan.unset.push(OsString::from("PYTHONPYCACHEPREFIX"));
        let mut command = std::process::Command::new("true");
        command.env("PYTHONPYCACHEPREFIX", "/out");
        with_env(&mut command, &plan);
        let envs: Vec<_> = command.get_envs().collect();
        assert!(envs.contains(&(
            std::ffi::OsStr::new("TMPDIR"),
            Some(std::ffi::OsStr::new("/x"))
        )));
        assert!(envs.contains(&(std::ffi::OsStr::new("PYTHONPYCACHEPREFIX"), None)));
    }

    #[test]
    fn what_this_process_shows_of_its_surroundings_has_an_absolute_runtime_directory() {
        let seen = super::environment();
        assert!(seen.runtime_dir.is_none_or(|dir| dir.is_absolute()));
    }

    #[test]
    fn the_scope_is_registered_before_this_process_moves_in_and_a_failure_is_only_a_warning() {
        use std::os::unix::fs::MetadataExt;
        let root = fake_root("register");
        let scope = "crypthix-agent-codex-ab12.scope";
        let dir = root.join("user.slice/session").join(scope);
        let mut seen = None;
        let (made, warning) =
            enter_cgroup_registered(&root, "/user.slice/session", scope, |path, id| {
                // The directory exists and this process is not in it yet.
                let procs = std::fs::read_to_string(dir.join("cgroup.procs")).unwrap_or_default();
                seen = Some((path.to_owned(), id, procs));
                Ok(())
            })
            .expect("entered");
        assert_eq!(warning, None);
        let (path, id, procs) = seen.expect("registered");
        assert_eq!(path, format!("/user.slice/session/{scope}"));
        assert_eq!(id, std::fs::metadata(&made).expect("meta").ino());
        assert_eq!(procs, "", "registered before the move");
        assert_eq!(
            std::fs::read_to_string(made.join("cgroup.procs"))
                .expect("procs")
                .trim(),
            std::process::id().to_string()
        );
        let _ = std::fs::remove_dir_all(&root);
        let root = fake_root("register-fails");
        let (made, warning) =
            enter_cgroup_registered(&root, "/user.slice/session", scope, |_, _| {
                Err("the daemon refused".to_owned())
            })
            .expect("entered anyway");
        assert!(warning.is_some_and(|w| w.contains("the daemon refused")));
        assert!(made.join("cgroup.procs").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn fake_root(name: &str) -> PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/agent-run-{name}-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("user.slice/session")).expect("dirs");
        std::fs::write(dir.join("user.slice/session/cgroup.procs"), b"").expect("procs");
        dir
    }

    #[test]
    fn the_cgroup_fallback_makes_the_scope_below_the_own_group_and_moves_this_process_in() {
        let root = fake_root("enter");
        let made = enter_cgroup(
            &root,
            "/user.slice/session",
            "crypthix-agent-codex-ab12.scope",
        )
        .expect("entered");
        assert_eq!(
            made,
            root.join("user.slice/session/crypthix-agent-codex-ab12.scope")
        );
        let procs = std::fs::read_to_string(made.join("cgroup.procs")).expect("procs");
        assert_eq!(procs.trim(), std::process::id().to_string());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_cgroup_fallback_says_why_it_cannot_and_never_leaves_a_scope_behind() {
        let root = fake_root("refuse");
        // No such group, and a group that is not the user's to write to.
        let gone =
            enter_cgroup(&root, "/nowhere", "crypthix-agent-a-1.scope").expect_err("no group");
        assert!(gone.contains("/nowhere"), "{gone}");
        let own = root.join("user.slice/session");
        let mut mode = std::fs::metadata(&own).expect("meta").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o555);
        std::fs::set_permissions(&own, mode).expect("chmod");
        if rustix::process::geteuid().is_root() {
            let _ = std::fs::remove_dir_all(&root);
            return;
        }
        let denied =
            enter_cgroup(&root, "/user.slice/session", "crypthix-agent-a-1.scope").expect_err("ro");
        assert!(
            denied.contains("not writable") || denied.contains("denied"),
            "{denied}"
        );
        let mut mode = std::fs::metadata(&own).expect("meta").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o755);
        std::fs::set_permissions(&own, mode).expect("chmod");
        // A path that climbs out of the mount is not followed.
        let climb = enter_cgroup(&root, "/../..", "crypthix-agent-a-1.scope").expect_err("climbs");
        assert!(climb.contains("not a control group path"), "{climb}");
        assert!(!own.join("crypthix-agent-a-1.scope").exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}

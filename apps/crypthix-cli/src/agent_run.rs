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
             a scan for these stores is a later part of crypthix (leak-path control)",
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
    if let Err(e) = std::fs::write(made.join("cgroup.procs"), std::process::id().to_string()) {
        let _ = std::fs::remove_dir(&made);
        return Err(format!("this process cannot be moved into {scope}: {e}"));
    }
    Ok(made)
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

fn launch_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!("{:x}{:x}", std::process::id(), nanos & 0xff_ffff)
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

/// Starts the agent in its scope and replaces this process with it, so it returns only with the
/// reason that nothing was started.
///
/// # Errors
///
/// A text that names both ways that failed.
pub fn run(
    agent: &str,
    user_args: &[OsString],
    say: &mut dyn std::io::Write,
) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let id = launch_id();
    let plan = plan(agent, user_args, &id)?;
    for note in &plan.notes {
        let _ = writeln!(say, "crypthix: {note}");
    }
    let systemd = systemd_works(&id);
    if systemd.is_ok() {
        let e = std::process::Command::new("systemd-run")
            .args(systemd_args(&plan))
            .exec();
        return Err(format!("systemd-run cannot be started: {e}"));
    }
    let cgroup =
        own_cgroup().and_then(|own| enter_cgroup(Path::new("/sys/fs/cgroup"), &own, &plan.scope));
    match cgroup {
        Ok(_) => {
            let e = std::process::Command::new(&plan.program)
                .args(&plan.args)
                .exec();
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

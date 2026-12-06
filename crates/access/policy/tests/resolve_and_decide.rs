//! A caller as the daemon would see it: a real process is resolved from its PID and the policy
//! decides on what the resolver returned (M-2, M-3, M-17, M-23, M-25).

#![cfg(target_os = "linux")]

use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

use crypthix_policy::identity::{AgentEvidence, Ancestry, LaunchFlag, ProcessIdentity, Resolver};
use crypthix_policy::rules::{NormalPath, Operation, Policy, Reason, Verdict};

struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn sleeper(configure: impl FnOnce(&mut Command)) -> Reaped {
    let mut command = Command::new("sleep");
    command
        .arg("30")
        // A known environment, so the runner's own variables do not flag the launch.
        .env_clear()
        .env("PATH", "/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    configure(&mut command);
    let child = command.spawn().expect("starts");
    // `spawn` can return while the kernel is still in `exec`, when `/proc/<pid>/exe` names the
    // old image, which a resolution rightly refuses as a changed program.
    let own = std::fs::read_link("/proc/self/exe").expect("own exe");
    for _ in 0..2000 {
        let link = std::fs::read_link(format!("/proc/{}/exe", child.id())).ok();
        if link.is_some_and(|link| link != own) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    Reaped(child)
}

/// Takes the agent evidence out of a resolved identity: these tests are about the program and
/// the launch, and may themselves run inside an agent's tree (Claude Code exports `CLAUDECODE`
/// to everything it starts), which the agent rules would rightly decide differently (an ancestor can be the agent itself).
fn not_an_agent(mut identity: ProcessIdentity) -> ProcessIdentity {
    identity.evidence = AgentEvidence::default();
    identity.ancestors.clear();
    // A chain that was cut at the resolver's depth is doubt, which closes secrets too.
    identity.ancestry = Ancestry::Complete;
    identity
}

fn path(text: &str) -> NormalPath {
    NormalPath::parse(text.as_bytes()).expect("valid path")
}

#[test]
#[expect(clippy::print_stderr, reason = "a skipped check says so")]
fn a_resolved_caller_is_decided_by_its_program_and_its_launch() {
    let mut resolver = Resolver::new().expect("resolver");
    let honest = sleeper(|_| {});
    let identity = not_an_agent(resolver.resolve(honest.0.id()).expect("resolves"));
    let exe = String::from_utf8(identity.exe_path.clone()).expect("utf-8 path");
    let policy_for = |program: &str| {
        Policy::parse(
            format!("version = 1\n[[rule]]\npath = \"**\"\nallow = [\"{program}\"]\n").as_bytes(),
        )
    };
    // A system tool at a protected path may be named by its path; where the host keeps it in a
    // place a user can write, the rule must name the hash, as the policy says.
    let Ok(policy) = policy_for(&exe) else {
        eprintln!("skipped: {exe} is not a place a rule may name by path");
        return;
    };
    if !identity.exe_protected {
        eprintln!("skipped: {exe} is not root-owned and closed to writers");
        return;
    }

    let read = |caller, text: &str| {
        let decision = policy.decide(caller, &path(text), Operation::Read);
        (decision.verdict, decision.reason)
    };
    assert_eq!(
        read(&identity, "src/main.rs"),
        (Verdict::Allow, Reason::RuleAllow)
    );
    assert_eq!(
        read(&identity, ".env"),
        (Verdict::Allow, Reason::RuleAllow),
        "a tool the rule names reads a secret"
    );

    // The same file under another name and `argv[0]` is the same program (M-3).
    let liar = sleeper(|command| {
        command.arg0("sshd");
    });
    let forged = not_an_agent(resolver.resolve(liar.0.id()).expect("resolves"));
    assert_eq!(forged.program, identity.program);
    assert_eq!(read(&forged, ".env").0, Verdict::Allow);

    // An environment that makes the loader run foreign code makes it untrusted (M-17).
    let preloaded = sleeper(|command| {
        command.env("LD_PRELOAD", "/nonexistent.so");
    });
    let tainted = not_an_agent(resolver.resolve(preloaded.0.id()).expect("resolves"));
    assert!(tainted.launch.contains(LaunchFlag::LoaderEnvironment));
    assert_eq!(
        read(&tainted, ".env"),
        (Verdict::Deny, Reason::UntrustedLaunch)
    );
    assert_eq!(
        read(&tainted, "src/main.rs").0,
        Verdict::Ask,
        "and is asked about the rest"
    );

    // A caller that is gone is not decided at all.
    let mut gone = sleeper(|_| {});
    let pid = gone.0.id();
    gone.0.kill().expect("kill");
    gone.0.wait().expect("reaped");
    assert!(resolver.resolve(pid).is_err());
}

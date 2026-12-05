//! Loading a policy never panics, stays within its limits, and its errors carry nothing from the
//! file.

use crypthix_policy::identity::{ExeHash, FileId, ProcessIdentity, ProgramId};
use crypthix_policy::rules::{MAX_RULES, NormalPath, Operation, Policy, Verdict};

/// The only texts a policy error may start with; the rest is empty or a rule number.
const MESSAGES: [&str; 14] = [
    "policy too large",
    "policy is not UTF-8",
    "policy syntax error",
    "policy key unknown, missing or of the wrong type",
    "policy version not supported",
    "policy has too many entries",
    "invalid pattern in rule ",
    "invalid project in rule ",
    "invalid program in entry ",
    "undeclared hash program in rule ",
    "invalid MCP profile ",
    "invalid agent profile ",
    "wildcard in a secret of MCP profile ",
    "policy file is not owned by the daemon",
];

/// Parses `data` as `policy.toml`; when it loads, decides a few paths taken from the text itself
/// for a fixed caller.
///
/// # Panics
///
/// If an error's text is anything but a fixed message and a number (a policy may name secret
/// paths, so no input may reach logs), if a loaded policy holds more rules than the limit, or if
/// deciding panics.
pub fn policy_toml(data: &[u8]) {
    match Policy::parse(data) {
        Ok(policy) => {
            assert!(
                policy.rule_count() <= MAX_RULES,
                "{} rules",
                policy.rule_count()
            );
            let caller = caller();
            for line in data.split(|byte| *byte == b'"').take(64) {
                let Ok(path) = NormalPath::parse(line) else {
                    continue;
                };
                for operation in [Operation::Read, Operation::Write, Operation::Lookup] {
                    let decision = policy.decide(&caller, &path, operation);
                    assert_eq!(decision.class, policy.class_of(&path));
                    // The agent-aware decision agrees with `decide`, and a caller that is no
                    // agent's tree is never named as one.
                    let evaluation = policy.evaluate(&caller, &path, operation);
                    assert_eq!(evaluation.decision, decision);
                    assert!(evaluation.agent.is_none());
                    // A caller in a launcher's tree never gets more than a secret or steering
                    // path allows: a secret is denied whatever the text says (M-85).
                    let agent = agent_caller();
                    let inside = policy.evaluate(&agent, &path, operation);
                    assert!(inside.agent.is_some());
                    if decision.class == crypthix_policy::rules::PathClass::Secret {
                        assert_eq!(inside.decision.verdict, Verdict::Deny);
                    }
                }
                let _ = policy.is_steering(&path);
            }
        }
        Err(error) => {
            let shown = error.to_string();
            let rest = MESSAGES
                .iter()
                .find_map(|message| shown.strip_prefix(message))
                .unwrap_or_else(|| panic!("unexpected error text: {shown}"));
            assert!(
                rest.bytes().all(|byte| byte.is_ascii_digit()),
                "error text carries more than a number: {shown}"
            );
        }
    }
}

/// A caller that the control group of `crypthix agent run` puts in an agent's tree.
fn agent_caller() -> ProcessIdentity {
    let mut caller = caller();
    caller.evidence.cgroup = Some("/app.slice/crypthix-agent-claude-code-1a2b.scope".to_owned());
    caller
}

fn caller() -> ProcessIdentity {
    let hash = ExeHash::from_hex(&"01".repeat(32)).expect("hex");
    let program = ProgramId::new(FileId::new(1, 1), hash);
    let mut caller = ProcessIdentity::new(program, b"/usr/bin/ssh".to_vec());
    caller.exe_protected = true;
    caller
}

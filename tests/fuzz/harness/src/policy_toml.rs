//! Loading a policy never panics, stays within its limits, and its errors carry nothing from the
//! file.

use crypthix_policy::identity::{
    Ancestry, ExeHash, FileId, HardeningMode, LaunchFlags, Placement, ProcessIdentity, ProgramId,
};
use crypthix_policy::rules::{MAX_RULES, NormalPath, Operation, Policy};

/// The only texts a policy error may start with; the rest is empty or a rule number.
const MESSAGES: [&str; 10] = [
    "policy too large or not UTF-8",
    "policy syntax error",
    "policy key unknown, missing or of the wrong type",
    "policy version not supported",
    "policy has too many entries",
    "invalid pattern in rule ",
    "invalid project in rule ",
    "invalid program in entry ",
    "undeclared hash program in rule ",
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

fn caller() -> ProcessIdentity {
    let hash = ExeHash::from_hex(&"01".repeat(32)).expect("hex");
    ProcessIdentity {
        pid: 1,
        start_ticks: 1,
        program: ProgramId {
            file: FileId { dev: 1, ino: 1 },
            hash,
        },
        exe_path: b"/usr/bin/ssh".to_vec(),
        exe_protected: true,
        uids: [1000; 4],
        cgroup: None,
        ancestors: Vec::new(),
        ancestry: Ancestry::Complete,
        launch: LaunchFlags::none(),
        has_tty: true,
        placement: Placement::Host,
        mode: HardeningMode::Degraded,
    }
}

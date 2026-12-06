//! Deciding what a caller may do with a path (A2, M-3, M-6, M-23, M-25, M-26).

use crate::agent::AgentHit;
use crate::identity::{LaunchFlag, Placement, ProcessIdentity};
use crate::rules::policy::{Grant, Rule};
use crate::rules::{
    Decision, NormalPath, Operation, PathClass, Policy, ProgramKind, Reason, Verdict,
    launch_is_untrusted, launch_is_untrusted_for_secrets, launch_is_untrusted_for_steering,
};

/// A decision with the agent match that shaped it.
#[derive(Clone, Copy, Debug)]
pub struct Evaluation<'a> {
    /// What to do.
    pub decision: Decision,
    /// The agent tree the caller is in, if any.
    pub agent: Option<AgentHit<'a>>,
}

impl Policy {
    /// The class of `path`: the greater of the built-in class and the class of the most
    /// specific rule of the policy that has one, the greater class among rules of one rank. A
    /// rule can raise a path (`secret` for `private/**`) and cannot lower what a built-in
    /// pattern says.
    ///
    /// A file that copies another (an editor's swap or backup, a bytecode cache) gets the
    /// greater class of the files it may be a copy of (A9, M-27).
    #[must_use]
    pub fn class_of(&self, path: &NormalPath) -> PathClass {
        self.shadow
            .originals(path)
            .iter()
            .map(|original| self.intrinsic_class(original))
            .fold(self.intrinsic_class(path), PathClass::max)
    }

    /// The class the patterns and rules give `path` itself, whatever it copies.
    fn intrinsic_class(&self, path: &NormalPath) -> PathClass {
        let mut builtin = PathClass::Ordinary;
        self.builtin_class_index.candidates(path, |number| {
            if let Some((pattern, class)) = self.builtin_classes.get(number as usize)
                && *class > builtin
                && pattern.matches(path)
            {
                builtin = *class;
            }
        });
        let mut best: Option<(u64, PathClass)> = None;
        self.rule_index.candidates(path, |number| {
            let Some(rule) = self.rules.get(number as usize) else {
                return;
            };
            let Some(class) = rule.class else { return };
            if best.is_none_or(|held| (rule.rank, class) > held) && rule.pattern.matches(path) {
                best = Some((rule.rank, class));
            }
        });
        builtin.max(best.map_or(PathClass::Ordinary, |(_, class)| class))
    }

    /// Whether `path` is a steering file (A-9, M-6). An exception takes a path out of the one
    /// pattern it belongs to (git's object files out of `**/.git/**`), never out of the others.
    #[must_use]
    pub fn is_steering(&self, path: &NormalPath) -> bool {
        let mut found = false;
        self.steering_index.candidates(path, |number| {
            found |=
                self.steering
                    .get(number as usize)
                    .is_some_and(|pattern| pattern.matches(path))
                    && !self.steering_exceptions.iter().any(|(owner, exception)| {
                        *owner == number as usize && exception.matches(path)
                    });
        });
        found
    }

    /// Whether a write to `path` can put a steering file in place: `path` is one, or a rename
    /// to it or a new folder there can bring what it holds under a steering pattern that did
    /// not match where it was written (`.git`, `.vscode`, `.config/git`). A write cannot tell a
    /// file from a folder, so no exception applies here: a git object file is a steering write.
    /// Every pattern is tried, since the index files them by components `path` need not have.
    #[must_use]
    pub fn steers_on_write(&self, path: &NormalPath) -> bool {
        self.is_steering(path)
            || self
                .steering
                .iter()
                .any(|pattern| pattern.matches_below(path))
    }

    /// Decides whether `caller` may do `operation` on `path`.
    ///
    /// Rules are tried most specific first (more literal bytes, then more components, then no
    /// `**`); at the same rank a deny beats an ask and an ask beats an allow, whatever order
    /// the rules are in. A path no rule decides is denied if it is secret and asked about
    /// otherwise. A caller that is in another namespace or was launched in a way M-17 distrusts
    /// matches no allow or ask (a deny still names it).
    #[must_use]
    pub fn decide(
        &self,
        caller: &ProcessIdentity,
        path: &NormalPath,
        operation: Operation,
    ) -> Decision {
        self.evaluate(caller, path, operation).decision
    }

    /// Whether `caller` or one of its parents is in an agent's tree (U1, M-4).
    #[must_use]
    pub fn in_agent_tree(&self, caller: &ProcessIdentity) -> bool {
        crate::agent::find(&self.agents, &self.generic_agent, caller).is_some()
    }

    /// The name of the agent profile the caller's tree matched, if it did (U1, A7): what the
    /// guard names a tree by, so only the programs of one agent add up together.
    #[must_use]
    pub fn agent_name(&self, caller: &ProcessIdentity) -> Option<String> {
        crate::agent::find(&self.agents, &self.generic_agent, caller)
            .map(|hit| hit.profile.name().to_owned())
    }

    /// As [`decide`](Self::decide), also naming the agent profile the caller's tree matched, if
    /// it did (U1, M-4).
    #[must_use]
    pub fn evaluate<'a>(
        &'a self,
        caller: &ProcessIdentity,
        path: &NormalPath,
        operation: Operation,
    ) -> Evaluation<'a> {
        // A copy of a secret is judged by what the caller may do with the secret too, never
        // by the secret class alone, so an editor that may open the file can still make its
        // swap and backup files (M-26), and a program that may not cannot read them (T-70).
        // Making a copy needs the right to read the original, not to change it.
        let own_class = self.intrinsic_class(path);
        let own = self.evaluate_class(caller, path, operation, own_class);
        let originals = self.shadow.originals(path);
        if originals.is_empty() {
            return own;
        }
        let class = originals
            .iter()
            .map(|original| self.intrinsic_class(original))
            .fold(own_class, PathClass::max);
        let Some(original) = originals
            .into_iter()
            .find(|original| self.intrinsic_class(original) == PathClass::Secret)
        else {
            return Self::with_class(own, class);
        };
        let copied = match operation {
            Operation::Write => Operation::Read,
            other => other,
        };
        let theirs = self.evaluate_class(caller, &original, copied, PathClass::Secret);
        let strict = |verdict| match verdict {
            Verdict::Deny => 2,
            Verdict::Ask => 1,
            _ => 0,
        };
        let mut chosen = if strict(theirs.decision.verdict) > strict(own.decision.verdict) {
            theirs
        } else {
            own
        };
        chosen.decision.operation = operation;
        Self::with_class(chosen, PathClass::Secret)
    }

    fn with_class(mut evaluation: Evaluation<'_>, class: PathClass) -> Evaluation<'_> {
        evaluation.decision.class = class;
        evaluation
    }

    fn evaluate_class<'a>(
        &'a self,
        caller: &ProcessIdentity,
        path: &NormalPath,
        operation: Operation,
        class: PathClass,
    ) -> Evaluation<'a> {
        let Some(hit) = crate::agent::find(&self.agents, &self.generic_agent, caller) else {
            return Evaluation {
                decision: self.decide_plain(caller, path, operation, class),
                agent: None,
            };
        };
        // An agent's tree is judged as one: a program it starts (`cat`, `python`, `git`) is never
        // judged by its own grant, which would hand the agent whatever that program may read
        // (M-4). The checks run in the order of what they protect.
        let closed = |verdict, reason| Decision {
            verdict,
            reason,
            class,
            operation,
        };
        let decision = if operation == Operation::Write && self.steers_on_write(path) {
            closed(Verdict::Deny, Reason::AgentSteering)
        } else if class == PathClass::Secret {
            closed(Verdict::Deny, Reason::AgentSecret)
        } else if self
            .agent_deny
            .iter()
            .chain(&hit.profile.deny)
            .any(|pattern| pattern.matches(path))
        {
            closed(Verdict::Deny, Reason::AgentDenied)
        } else if hit.grants()
            && caller.placement == Placement::Host
            && hit
                .profile
                .allow
                .iter()
                .any(|pattern| pattern.matches(path))
        {
            // Only proof a program cannot give itself by a name, a path or a variable lets the
            // profile grant, and the user's own deny for the caller still wins (M-85).
            let plain = self.decide_plain(caller, path, operation, class);
            if plain.verdict == Verdict::Deny {
                plain
            } else {
                closed(Verdict::Allow, Reason::AgentCode)
            }
        } else {
            self.decide_plain(caller, path, operation, class)
        };
        Evaluation {
            decision,
            agent: Some(hit),
        }
    }

    fn decide_plain(
        &self,
        caller: &ProcessIdentity,
        path: &NormalPath,
        operation: Operation,
        class: PathClass,
    ) -> Decision {
        let decision = |verdict, reason| Decision {
            verdict,
            reason,
            class,
            operation,
        };
        let host = caller.placement == Placement::Host;
        let trusted = host && !launch_is_untrusted(caller);
        // A secret or a steering write needs more: a lifecycle script or a variable of no known
        // family withdraws it (M-17, M-25, M-6).
        let trusted_for_secrets = host && !launch_is_untrusted_for_secrets(caller);
        let trusted_for_steering = host && !launch_is_untrusted_for_steering(caller);

        if operation == Operation::Write && self.steers_on_write(path) {
            let (verdict, reason) = self.decide_steering(caller, path, trusted_for_steering);
            return decision(verdict, reason);
        }

        // The best rule so far: its rank, then how strict its verdict is (a deny 2, an ask 1, an
        // allow 0), then its reason, so equal ranks resolve the same way in any order. A grant
        // that does not hold is the default verdict at its rule's rank, so no less specific
        // rule overrides it.
        let withheld = if class == PathClass::Secret {
            (2, Verdict::Deny)
        } else {
            (1, Verdict::Ask)
        };
        let mut best: Option<(u64, u8, Reason, Verdict)> = None;
        // The user's rules and the presets' rules are tried alike; a preset names programs for
        // its own built-in secret paths and is ranked by the same function (U2).
        let mut consider = |rule: &Rule| {
            if !rule.pattern.matches(path) {
                return;
            }
            let outcome = if rule
                .deny
                .iter()
                .any(|program| program.matches_named(caller))
            {
                Some((2, Verdict::Deny, Reason::RuleDeny))
            } else if let Some(grant) = rule
                .allow
                .iter()
                .filter(|_| !(rule.read_only && operation == Operation::Write))
                .find(|grant| grant.program.matches_named(caller))
            {
                match Self::grant_applies(rule, grant, caller, path, class) {
                    Ok(()) => Some((0, Verdict::Allow, Reason::RuleAllow)),
                    Err(reason) => Some((withheld.0, withheld.1, reason)),
                }
            } else if (if class == PathClass::Secret {
                trusted_for_secrets
            } else {
                trusted
            }) && rule
                .ask
                .iter()
                .any(|program| program.matches_trusted(caller))
            {
                if Self::integrity_unmet(rule, caller) {
                    Some((withheld.0, withheld.1, Reason::UnverifiedBinary))
                } else {
                    Some((1, Verdict::Ask, Reason::RuleAsk))
                }
            } else {
                None
            };
            if let Some((strictness, verdict, reason)) = outcome {
                let candidate = (rule.rank, strictness, reason, verdict);
                if best.is_none_or(|held| {
                    (candidate.0, candidate.1, candidate.2) > (held.0, held.1, held.2)
                }) {
                    best = Some(candidate);
                }
            }
        };
        self.rule_index.candidates(path, |number| {
            if let Some(rule) = self.rules.get(number as usize) {
                consider(rule);
            }
        });
        self.preset_index.candidates(path, |number| {
            if let Some(rule) = self.preset_rules.get(number as usize) {
                consider(rule);
            }
        });
        if let Some((_, _, reason, verdict)) = best {
            return decision(verdict, reason);
        }
        let reason = if caller.placement == Placement::Foreign {
            Reason::ForeignNamespace
        } else if class == PathClass::Secret {
            Reason::DefaultSecret
        } else {
            Reason::UnknownProgram
        };
        decision(withheld.1, reason)
    }

    /// A write that can put a steering file in place: the most specific rule that names the
    /// caller decides, a deny before an approval at one rank; an approval whose program check
    /// fails, or whose caller is not `trusted` as a secret needs, is a deny at its rank, and no
    /// such rule is a deny.
    fn decide_steering(
        &self,
        caller: &ProcessIdentity,
        path: &NormalPath,
        trusted: bool,
    ) -> (Verdict, Reason) {
        let mut best: Option<(u64, bool, Reason)> = None;
        self.rule_index.candidates(path, |number| {
            let Some(rule) = self.rules.get(number as usize) else {
                return;
            };
            if !rule.pattern.matches(path) {
                return;
            }
            let outcome = if rule
                .deny
                .iter()
                .any(|program| program.matches_named(caller))
            {
                Some((true, Reason::RuleDeny))
            } else {
                rule.steering_write
                    .iter()
                    .find(|program| program.matches_named(caller))
                    .map(|program| {
                        if !(trusted && program.matches_trusted(caller)) {
                            (true, Reason::SteeringFile)
                        } else if Self::integrity_unmet(rule, caller) {
                            (true, Reason::UnverifiedBinary)
                        } else {
                            (false, Reason::SteeringApproved)
                        }
                    })
            };
            if let Some((deny, reason)) = outcome
                && best.is_none_or(|held| (rule.rank, deny, reason) > held)
            {
                best = Some((rule.rank, deny, reason));
            }
        });
        match best {
            Some((_, false, reason)) => (Verdict::Allow, reason),
            Some((_, true, reason)) => (Verdict::Deny, reason),
            None => (Verdict::Deny, Reason::SteeringFile),
        }
    }

    /// Whether `rule` asks for evidence about the program's file (O5, M-3, M-79) that the kernel
    /// did not give. An unmet requirement withholds every grant of the rule: allow, ask and
    /// steering write.
    fn integrity_unmet(rule: &Rule, caller: &ProcessIdentity) -> bool {
        rule.integrity
            .is_some_and(|requirement| !caller.integrity.satisfies(requirement))
    }

    /// Whether an allow of `grant` in `rule` holds for this caller and path: a caller that is
    /// not trusted never matches, and a secret has more conditions (M-25, M-26).
    fn grant_applies(
        rule: &Rule,
        grant: &Grant,
        caller: &ProcessIdentity,
        path: &NormalPath,
        class: PathClass,
    ) -> Result<(), Reason> {
        if !grant.program.matches_trusted(caller) {
            return Err(if caller.placement == Placement::Foreign {
                Reason::ForeignNamespace
            } else if grant.program.launch_refused(caller) {
                Reason::UntrustedLaunch
            } else {
                Reason::UnprotectedProgram
            });
        }
        if Self::integrity_unmet(rule, caller) {
            return Err(Reason::UnverifiedBinary);
        }
        let launch = caller.launch;
        // An interpreter the check cannot read the arguments of may run code it was given.
        if grant.kind == ProgramKind::Interpreter && launch.contains(LaunchFlag::UnparsedArguments)
        {
            return Err(Reason::InterpreterGrant);
        }
        if class != PathClass::Secret {
            return Ok(());
        }
        // A variable the check does not know steers nothing it knows of, which is enough for an
        // ordinary grant and not for a secret (M-17).
        // The same goes for a search path folder anyone can write (R-34 (9)).
        // And for a tool that reads a file its operands name (F-114).
        if launch.contains(LaunchFlag::UnlistedVariable)
            || launch.contains(LaunchFlag::UnsafeSearchPath)
            || launch.contains(LaunchFlag::FileOperands)
        {
            return Err(Reason::UntrustedLaunch);
        }
        let hooked = launch.contains(LaunchFlag::InterpreterHook)
            || launch.contains(LaunchFlag::ToolOverride)
            || launch.contains(LaunchFlag::LifecycleScript);
        match grant.kind {
            ProgramKind::Editor | ProgramKind::Browser if !rule.editor_secrets => {
                Err(Reason::EditorSecret)
            }
            ProgramKind::Interpreter => {
                let in_project = rule.project.as_deref().is_some_and(|root| {
                    let folded = path.folded();
                    folded.starts_with(root)
                        && (folded.len() == root.len() || folded.get(root.len()) == Some(&b'/'))
                });
                if in_project
                    && caller.has_tty
                    && !hooked
                    && !launch.contains(LaunchFlag::InlineCode)
                    && !launch.contains(LaunchFlag::UnparsedOptions)
                {
                    Ok(())
                } else {
                    Err(Reason::InterpreterGrant)
                }
            }
            _ if hooked => Err(Reason::UntrustedLaunch),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use proptest::prelude::*;

    use super::*;
    use crate::identity::{LaunchFlag, LaunchFlags, Placement};
    use crate::rules::program_ref::test_support::{hash, identity};

    fn policy(text: &str) -> Policy {
        Policy::parse(text.as_bytes()).expect("valid policy")
    }

    fn path(text: &str) -> NormalPath {
        NormalPath::parse(text.as_bytes()).expect("valid path")
    }

    fn decide(
        policy: &Policy,
        caller: &ProcessIdentity,
        text: &str,
        op: Operation,
    ) -> (Verdict, Reason) {
        let decision = policy.decide(caller, &path(text), op);
        (decision.verdict, decision.reason)
    }

    fn read(policy: &Policy, caller: &ProcessIdentity, text: &str) -> (Verdict, Reason) {
        decide(policy, caller, text, Operation::Read)
    }

    fn flagged(mut caller: ProcessIdentity, flag: LaunchFlag) -> ProcessIdentity {
        let mut flags = LaunchFlags::none();
        flags.insert(flag);
        caller.launch = flags;
        caller
    }

    const SSH_RULE: &str =
        "version = 1\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\", \"/usr/bin/git\"]\n";

    /// A caller whose file has fs-verity enabled, with a digest the kernel measured.
    fn with_verity(mut caller: ProcessIdentity) -> ProcessIdentity {
        use crypthix_hardening::verity::{Algorithm, Digest};
        caller.integrity.verity = Some(Digest {
            algorithm: Algorithm::Sha256,
            bytes: vec![9; 32],
        });
        caller
    }

    const VERITY_RULE: &str = "version = 1\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\"]\nintegrity = \"verity\"\n";
    const IMA_RULE: &str = "version = 1\n[[rule]]\npath = \"src/**\"\nallow = [\"/usr/bin/cc\"]\nintegrity = \"ima\"\n";

    #[test]
    fn a_rule_that_requires_verity_withholds_the_grant_from_a_file_without_it() {
        let policy = policy(VERITY_RULE);
        let plain = identity("/usr/bin/ssh", 1);
        assert_eq!(
            read(&policy, &plain, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::UnverifiedBinary),
            "a secret grant to a program with no verity"
        );
        assert_eq!(
            read(&policy, &with_verity(plain.clone()), ".ssh/id_rsa"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        // IMA evidence does not stand in for verity.
        let mut ima = plain;
        ima.integrity.ima_appraised = true;
        assert_eq!(
            read(&policy, &ima, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::UnverifiedBinary)
        );
        // The withheld grant is the default at its rule's rank: a less specific allow does not
        // override it.
        let both = policy_with_broad_allow();
        assert_eq!(
            read(&both, &identity("/usr/bin/ssh", 1), ".ssh/id_rsa"),
            (Verdict::Deny, Reason::UnverifiedBinary)
        );
    }

    fn policy_with_broad_allow() -> Policy {
        policy(&format!(
            "{VERITY_RULE}[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/ssh\"]\n"
        ))
    }

    #[test]
    fn a_rule_that_requires_ima_needs_an_appraised_file_and_an_ordinary_path_is_asked_about() {
        let policy = policy(IMA_RULE);
        let plain = identity("/usr/bin/cc", 2);
        assert_eq!(
            read(&policy, &plain, "src/a.c"),
            (Verdict::Ask, Reason::UnverifiedBinary)
        );
        assert_eq!(
            read(&policy, &with_verity(plain.clone()), "src/a.c"),
            (Verdict::Ask, Reason::UnverifiedBinary),
            "verity does not stand in for IMA"
        );
        let mut ima = plain;
        ima.integrity.ima_appraised = true;
        assert_eq!(
            read(&policy, &ima, "src/a.c"),
            (Verdict::Allow, Reason::RuleAllow)
        );
    }

    /// M-79: a file that does not meet a rule's requirement gets no grant from that rule, and a
    /// steering-write approval is the most sensitive grant there is (M-6: it puts persistence
    /// files in place), so the requirement binds it too.
    #[test]
    fn a_steering_write_approval_needs_the_rules_integrity_requirement_too() {
        let rule = "version = 1\n[[rule]]\npath = \".git/hooks/**\"\n\
                    steering_write = [\"/usr/bin/git\"]\nintegrity = \"verity\"\n";
        let required = policy(rule);
        let plain = identity("/usr/bin/git", 3);
        let write = |caller: &ProcessIdentity| {
            decide(&required, caller, ".git/hooks/pre-commit", Operation::Write)
        };
        assert_eq!(
            write(&plain),
            (Verdict::Deny, Reason::UnverifiedBinary),
            "a git with no verity put a hook in place"
        );
        assert_eq!(
            write(&with_verity(plain.clone())),
            (Verdict::Allow, Reason::SteeringApproved)
        );
        // IMA does not stand in for verity here either.
        let mut ima = plain.clone();
        ima.integrity.ima_appraised = true;
        assert_eq!(write(&ima), (Verdict::Deny, Reason::UnverifiedBinary));
        // With no requirement the approval is as before.
        let open = policy(
            "version = 1\n[[rule]]\npath = \".git/hooks/**\"\nsteering_write = [\"/usr/bin/git\"]\n",
        );
        assert_eq!(
            decide(&open, &plain, ".git/hooks/pre-commit", Operation::Write),
            (Verdict::Allow, Reason::SteeringApproved)
        );
    }

    /// An `ask` of a rule with a requirement does not ask for a file that fails it: on a secret
    /// path that is a deny, on an ordinary one the default ask, and the reason says why.
    #[test]
    fn an_ask_entry_needs_the_rules_integrity_requirement_too() {
        let secret = policy(
            "version = 1\n[[rule]]\npath = \".ssh/**\"\nask = [\"/usr/bin/ssh\"]\nintegrity = \"verity\"\n",
        );
        let plain = identity("/usr/bin/ssh", 1);
        assert_eq!(
            read(&secret, &plain, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::UnverifiedBinary)
        );
        assert_eq!(
            read(&secret, &with_verity(plain.clone()), ".ssh/id_rsa"),
            (Verdict::Ask, Reason::RuleAsk)
        );
        let ordinary = policy(
            "version = 1\n[[rule]]\npath = \"src/**\"\nask = [\"/usr/bin/cc\"]\nintegrity = \"ima\"\n",
        );
        assert_eq!(
            read(&ordinary, &identity("/usr/bin/cc", 2), "src/a.c"),
            (Verdict::Ask, Reason::UnverifiedBinary)
        );
    }

    #[test]
    fn a_rule_with_no_requirement_ignores_the_evidence_and_an_unknown_requirement_is_refused() {
        let policy = policy(SSH_RULE);
        assert_eq!(
            read(&policy, &identity("/usr/bin/ssh", 1), ".ssh/id_rsa"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        for bad in ["sha256", "VERITY", "", "verity,ima"] {
            let text = format!(
                "version = 1\n[[rule]]\npath = \"a\"\nallow = [\"/usr/bin/ssh\"]\nintegrity = \"{bad}\"\n"
            );
            assert!(
                Policy::parse(text.as_bytes()).is_err(),
                "{bad:?} was accepted"
            );
        }
    }

    /// A broad rule names its programs for every path it matches, secrets included, and a more
    /// specific rule that names other programs does not take it back; a deny names the program
    /// and does, and hides the name too (M-23, F-127: a listing showed `.env` to `git` because the
    /// policy had granted it, not because a listing ignores the policy).
    #[test]
    fn a_broad_rule_grants_a_secret_and_only_a_deny_for_the_program_takes_it_back() {
        let text = "version = 1\n[[rule]]\npath = \"proj/**\"\nallow = [\"/usr/bin/git\"]\n\
                    [[rule]]\npath = \"proj/.env\"\nallow = [\"/usr/bin/cat\"]\n";
        let git = identity("/usr/bin/git", 1);
        for op in [Operation::Lookup, Operation::ListDir, Operation::Read] {
            assert_eq!(
                decide(&policy(text), &git, "proj/.env", op),
                (Verdict::Allow, Reason::RuleAllow),
                "{op:?}"
            );
        }
        let denied = format!("{text}[[rule]]\npath = \"proj/.env\"\ndeny = [\"/usr/bin/git\"]\n");
        for op in [Operation::Lookup, Operation::ListDir, Operation::Read] {
            assert_eq!(
                decide(&policy(&denied), &git, "proj/.env", op).0,
                Verdict::Deny,
                "{op:?}"
            );
        }
        assert_eq!(
            decide(&policy(&denied), &git, "proj/app.py", Operation::Read).0,
            Verdict::Allow,
            "the code stays open to git"
        );
    }

    #[test]
    fn the_defaults_deny_secrets_and_ask_about_the_rest() {
        let policy = Policy::default();
        let python = identity("/usr/bin/python3", 1);
        assert_eq!(
            read(&policy, &python, "src/main.rs"),
            (Verdict::Ask, Reason::UnknownProgram)
        );
        for secret in [
            ".env",
            "app/.env.local",
            "A/.ENV",
            ".ssh/id_rsa",
            "k/server.PEM",
            "x/.aws/credentials",
        ] {
            assert_eq!(
                read(&policy, &python, secret),
                (Verdict::Deny, Reason::DefaultSecret),
                "{secret}"
            );
        }
    }

    #[test]
    fn a_named_program_reads_the_secret_and_others_do_not() {
        let policy = policy(SSH_RULE);
        assert_eq!(
            read(&policy, &identity("/usr/bin/ssh", 1), ".ssh/id_rsa"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        assert_eq!(
            read(&policy, &identity("/usr/bin/git", 2), ".ssh/known_hosts"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        assert_eq!(
            read(&policy, &identity("/usr/bin/python3", 3), ".ssh/id_rsa"),
            (Verdict::Deny, Reason::DefaultSecret)
        );
        let mut replaceable = identity("/usr/bin/ssh", 1);
        replaceable.exe_protected = false;
        assert_eq!(
            read(&policy, &replaceable, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::UnprotectedProgram),
            "a path in a place a user can write"
        );
        assert_eq!(
            read(&policy, &identity("/usr/bin/ssh", 1), "src/main.rs"),
            (Verdict::Ask, Reason::UnknownProgram),
            "the rule is for .ssh"
        );
    }

    #[test]
    fn a_program_pinned_by_hash_is_matched_by_content_not_path() {
        let policy = policy(&format!(
            "version = 1\n[[program]]\nref = \"hash:{h}\"\nkind = \"tool\"\n[[rule]]\npath = \"keys/**\"\nallow = [\"hash:{h}\"]\n",
            h = "05".repeat(32)
        ));
        let mut pinned = identity("/home/me/bin/tool", 5);
        pinned.exe_protected = false;
        assert_eq!(
            read(&policy, &pinned, "keys/a"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        let swapped = identity("/home/me/bin/tool", 6);
        assert_eq!(
            read(&policy, &swapped, "keys/a").0,
            Verdict::Ask,
            "same path, other content"
        );
        assert_eq!(hash(5), pinned.program.hash);
    }

    #[test]
    fn a_caller_in_another_namespace_matches_no_host_rule() {
        let policy = policy(SSH_RULE);
        let mut foreign = identity("/usr/bin/ssh", 1);
        foreign.placement = Placement::Foreign;
        assert_eq!(
            read(&policy, &foreign, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::ForeignNamespace)
        );
        assert_eq!(
            read(&policy, &foreign, "src/a.rs"),
            (Verdict::Ask, Reason::ForeignNamespace)
        );
    }

    #[test]
    fn a_launch_that_replaces_what_runs_is_untrusted() {
        let policy = policy(SSH_RULE);
        for flag in [
            LaunchFlag::LoaderEnvironment,
            LaunchFlag::GconvPath,
            LaunchFlag::Traced,
            LaunchFlag::Loader,
            LaunchFlag::MemfdExe,
            LaunchFlag::DeletedExe,
            LaunchFlag::EnvironmentUnreadable,
        ] {
            let caller = flagged(identity("/usr/bin/ssh", 1), flag);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{flag:?}"
            );
        }
    }

    #[test]
    fn a_hook_variable_withdraws_a_secret_grant_but_not_an_ordinary_one() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/ssh\"]\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\"]\n",
        );
        // A lifecycle script or a variable of no steering family withdraws a secret grant only.
        for flag in [LaunchFlag::LifecycleScript, LaunchFlag::UnlistedVariable] {
            let caller = flagged(identity("/usr/bin/ssh", 1), flag);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{flag:?}"
            );
            assert_eq!(
                read(&policy, &caller, "src/a.rs").0,
                Verdict::Allow,
                "{flag:?}"
            );
        }
        // A hook or an override of this program, or inline code, makes it untrusted for every
        // rule (M-17).
        for flag in [
            LaunchFlag::ToolOverride,
            LaunchFlag::InterpreterHook,
            LaunchFlag::InlineCode,
            LaunchFlag::UnparsedOptions,
            LaunchFlag::ForeignLocation,
        ] {
            let caller = flagged(identity("/usr/bin/ssh", 1), flag);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{flag:?}"
            );
            assert_eq!(
                read(&policy, &caller, "src/a.rs"),
                (Verdict::Ask, Reason::UntrustedLaunch),
                "{flag:?}"
            );
        }
        // Operands the check cannot read refuse only a hash match and an interpreter grant.
        let operands = flagged(identity("/usr/bin/ssh", 1), LaunchFlag::UnparsedArguments);
        assert_eq!(read(&policy, &operands, ".ssh/id_rsa").0, Verdict::Allow);
    }

    // F-114: git, scp and sftp that name a file are confused deputies for a secret grant, and
    // harmless for the user's own project.
    #[test]
    fn a_tool_that_reads_a_file_its_operands_name_loses_a_secret_grant_only() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/git\"]\nsteering_write = [\"/usr/bin/git\"]\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/git\"]\n",
        );
        let plain = identity("/usr/bin/git", 1);
        assert_eq!(read(&policy, &plain, ".ssh/id_rsa").0, Verdict::Allow);
        let show = flagged(identity("/usr/bin/git", 1), LaunchFlag::FileOperands);
        assert_eq!(
            read(&policy, &show, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::UntrustedLaunch)
        );
        assert_eq!(read(&policy, &show, "src/a.rs").0, Verdict::Allow);
        assert_eq!(
            decide(&policy, &show, "p/package.json", Operation::Write).0,
            Verdict::Allow,
            "git checkout still writes the user's own files"
        );
    }

    // R-34 (9): a search path folder anyone can write is like a variable of no known
    // family: harmless for an ordinary grant, fatal for a secret.
    #[test]
    fn an_unsafe_search_path_withdraws_a_secret_grant_but_not_an_ordinary_one() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/ssh\"]\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\"]\n",
        );
        let caller = flagged(identity("/usr/bin/ssh", 1), LaunchFlag::UnsafeSearchPath);
        assert_eq!(
            read(&policy, &caller, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::UntrustedLaunch)
        );
        assert_eq!(read(&policy, &caller, "src/a.rs").0, Verdict::Allow);
    }

    #[test]
    fn a_flag_that_withdraws_secret_grants_refuses_steering_writes_and_secret_asks() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nask = [\"/usr/bin/ssh-keyscan\"]\n\
             steering_write = [\"/usr/bin/ssh-keyscan\"]\n\
             [[rule]]\npath = \".ssh/**\"\nask = [\"/usr/bin/ssh-keyscan\"]\n\
             steering_write = [\"/usr/bin/ssh-keyscan\"]\n",
        );
        let clean = identity("/usr/bin/ssh-keyscan", 1);
        for steering in [".ssh/authorized_keys", ".ssh/config", ".bashrc"] {
            assert_eq!(
                decide(&policy, &clean, steering, Operation::Write),
                (Verdict::Allow, Reason::SteeringApproved),
                "{steering}"
            );
        }
        assert_eq!(
            read(&policy, &clean, ".ssh/id_rsa"),
            (Verdict::Ask, Reason::RuleAsk)
        );
        // A steering write is a way to persist (M-6), so it needs the trust a secret needs, and
        // a secret is not asked about for a caller it is withheld from.
        for flag in [LaunchFlag::UnlistedVariable, LaunchFlag::LifecycleScript] {
            let caller = flagged(identity("/usr/bin/ssh-keyscan", 1), flag);
            for steering in [".ssh/authorized_keys", ".ssh/config", ".bashrc"] {
                assert_eq!(
                    decide(&policy, &caller, steering, Operation::Write),
                    (Verdict::Deny, Reason::SteeringFile),
                    "{flag:?} {steering}"
                );
            }
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::DefaultSecret),
                "{flag:?}"
            );
            assert_eq!(
                read(&policy, &caller, "src/a.rs"),
                (Verdict::Ask, Reason::RuleAsk),
                "{flag:?}"
            );
        }
    }

    /// A caller launched with the environment `entries`, read as the launch check reads it.
    fn launched(entries: &[&str]) -> ProcessIdentity {
        let mut text = Vec::new();
        for entry in entries {
            text.extend_from_slice(entry.as_bytes());
            text.push(0);
        }
        let mut caller = identity("/usr/bin/ssh", 1);
        caller
            .launch
            .add_environ(&text, 1000, || Some(b"/home/a".to_vec()));
        caller
    }

    #[test]
    fn a_desktop_variable_withdraws_a_secret_grant_and_keeps_an_ordinary_one() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/ssh\"]\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\"]\n",
        );
        for entry in [
            "XDG_DATA_DIRS=/usr/share",
            "QT_QPA_PLATFORM=wayland",
            "GTK_THEME=Adwaita",
            "TMPDIR=/tmp/a",
            "VIRTUAL_ENV=/home/a/venv",
            "CARGO_HOME=/home/a/.cargo",
            "PAGER=sh -c id",
            "EDITOR=/tmp/vim",
        ] {
            let caller = launched(&["PATH=/usr/bin", entry]);
            assert_eq!(
                read(&policy, &caller, "src/a.rs"),
                (Verdict::Allow, Reason::RuleAllow),
                "{entry}"
            );
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{entry}"
            );
        }
        let plain = launched(&["PATH=/usr/bin", "EDITOR=vim", "VISUAL=nvim", "PAGER=less"]);
        assert_eq!(read(&policy, &plain, ".ssh/id_rsa").0, Verdict::Allow);
    }

    #[test]
    fn a_steering_variable_or_a_doubled_name_withdraws_an_ordinary_grant() {
        let policy = policy("version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/ssh\"]\n");
        assert_eq!(
            read(&policy, &launched(&["PATH=/usr/bin"]), "src/a.rs").0,
            Verdict::Allow
        );
        for entries in [
            &["LD_PRELOAD=/tmp/x.so"][..],
            &["LD_LIBRARY_PATH=/tmp"],
            &["BASH_FUNC_ls%%=() { id; }"],
            &["BASH_ENV=/tmp/x"],
            &["GCONV_PATH=/tmp"],
            &["PYTHONPATH=/tmp"],
            &["NODE_OPTIONS=--require /tmp/x.js"],
            &["NODE_PATH=/tmp"],
            &["PERL5LIB=/tmp"],
            &["PERL5OPT=-Mx"],
            &["RUBYLIB=/tmp"],
            &["RUBYOPT=-rx"],
            &["GIT_DIR=/tmp/g"],
            &["GIT_CONFIG_GLOBAL=/tmp/c"],
            &["SSH_ASKPASS=/tmp/p"],
            &["SSH_AUTH_SOCK=/tmp/agent"],
            &["ELECTRON_RUN_AS_NODE=1"],
            &["TCLLIBPATH=/tmp"],
            &["LUA_PATH=/tmp/?.lua"],
            &["JAVA_TOOL_OPTIONS=-javaagent:/tmp/a.jar"],
            &["GTK_MODULES=/tmp/x.so"],
            &["QT_PLUGIN_PATH=/tmp"],
            &["OPENSSL_CONF=/tmp/x.cnf"],
            &["VIMINIT=x"],
            &["GEM_PATH=/tmp"],
            &["FPATH=/tmp"],
            &["HOME=/tmp/h"],
            &["XDG_CONFIG_HOME=/tmp/c"],
            &["XDG_RUNTIME_DIR=/tmp/r"],
            &["DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus"],
            &["TERM=xterm", "TERM=dumb"],
            &["XDG_DATA_DIRS=/usr/share", "XDG_DATA_DIRS=/tmp"],
        ] {
            let caller = launched(entries);
            assert_eq!(
                read(&policy, &caller, "src/a.rs"),
                (Verdict::Ask, Reason::UntrustedLaunch),
                "{entries:?}"
            );
        }
    }

    #[test]
    fn a_git_started_with_a_config_override_gets_no_secret() {
        // The vision's own rule: `.ssh/**` for ssh and git (M-17, T-06, T-71).
        let policy = policy(
            "version = 1\n[[rule]]\npath = \".ssh/**\"\nallow = [\"/usr/bin/ssh\", \"/usr/bin/git\"]\n",
        );
        let launched = |exe: &str, hash: u8, cmdline: &[u8]| {
            let mut caller = identity(exe, hash);
            caller.launch.add_cmdline(exe.as_bytes(), cmdline, || true);
            caller
        };
        for (exe, cmdline) in [
            ("/usr/bin/git", &b"git\0-c\0core.sshCommand=x\0status\0"[..]),
            (
                "/usr/bin/git",
                b"git\0--config-env=core.sshCommand=X\0pull\0",
            ),
            ("/usr/bin/ssh", b"ssh\0-o\0ProxyCommand=x\0host\0"),
            ("/usr/bin/ssh", b"ssh\0-F\0/tmp/c\0host\0"),
            // F-114: a subcommand that prints a file an operand names.
            (
                "/usr/bin/git",
                b"git\0diff\0--no-index\0.ssh/id_rsa\0/dev/null\0",
            ),
            ("/usr/bin/git", b"git\0show\0HEAD:key\0"),
            ("/usr/bin/git", b"git\0commit\0-c\0abc\0"),
        ] {
            let caller = launched(exe, 1, cmdline);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{exe} {cmdline:?}"
            );
        }
        for (exe, cmdline) in [
            ("/usr/bin/git", &b"git\0status\0"[..]),
            ("/usr/bin/git", b"git\0fetch\0origin\0"),
            ("/usr/bin/ssh", b"ssh\0-p\x0022\0host\0"),
        ] {
            let caller = launched(exe, 1, cmdline);
            assert_eq!(
                read(&policy, &caller, ".ssh/id_rsa").0,
                Verdict::Allow,
                "{exe} {cmdline:?}"
            );
        }
    }

    #[test]
    fn an_interpreter_started_with_inline_code_in_any_form_gets_no_secret() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"/usr/bin/python3\", \"/usr/bin/bash\"]\nproject = \"p\"\n",
        );
        for (exe, cmdline) in [
            ("/usr/bin/python3", &b"python3\0-Bc\0open('.env')\0"[..]),
            ("/usr/bin/bash", b"bash\0-lc\0cat .env\0"),
            ("/usr/bin/python3", b"python3\0-\0"),
            ("/usr/bin/python3", b"python3\0-m\0http.server\0"),
        ] {
            let mut caller = identity(exe, 1);
            caller.launch.add_cmdline(exe.as_bytes(), cmdline, || true);
            assert_eq!(
                read(&policy, &caller, "p/.env"),
                (Verdict::Deny, Reason::UntrustedLaunch),
                "{cmdline:?}"
            );
        }
        let script = {
            let mut caller = identity("/usr/bin/python3", 1);
            caller
                .launch
                .add_cmdline(b"/usr/bin/python3", b"python3\0app.py\0", || true);
            caller
        };
        assert_eq!(read(&policy, &script, "p/.env").0, Verdict::Allow);
    }

    #[test]
    fn a_program_of_an_unknown_name_outside_the_system_tools_must_declare_its_kind() {
        let undeclared =
            "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"/usr/lib/tool\"]\n";
        assert_eq!(
            Policy::parse(undeclared.as_bytes()).map(|_| ()),
            Err(crate::rules::PolicyError::Undeclared { rule: 0 })
        );
        let declared = format!(
            "version = 1\n[[program]]\nref = \"/usr/lib/tool\"\nkind = \"editor\"\n{}",
            &undeclared["version = 1\n".len()..]
        );
        let policy = policy(&declared);
        let caller = identity("/usr/lib/tool", 1);
        assert_eq!(read(&policy, &caller, "a/.env").1, Reason::EditorSecret);
        // A name the table knows needs no entry.
        let known = policy_of("/usr/lib/slack");
        assert_eq!(
            read(&known, &identity("/usr/lib/slack", 1), "a/.env").1,
            Reason::EditorSecret
        );
    }

    #[test]
    fn a_renamed_interpreter_or_one_the_check_cannot_read_gets_no_grant() {
        let pin = format!("hash:{}", "07".repeat(32));
        let policy = policy(&format!(
            "version = 1\n[[program]]\nref = \"{pin}\"\nkind = \"tool\"\n\
             [[program]]\nref = \"/usr/bin/racket\"\nkind = \"interpreter\"\n\
             [[rule]]\npath = \"src/**\"\nallow = [\"{pin}\", \"/usr/bin/racket\"]\n"
        ));
        let launched = |exe: &str, hash: u8, cmdline: &[u8]| {
            let mut caller = identity(exe, hash);
            caller.launch.add_cmdline(exe.as_bytes(), cmdline, || true);
            caller
        };
        // A copy of the pinned bytes under a name the check cannot read: whatever it is given.
        for cmdline in [&b"x\0-c\0code\0"[..], b"x\0eval\0code\0"] {
            assert_eq!(
                read(&policy, &launched("/tmp/x", 7, cmdline), "src/a.rs"),
                (Verdict::Ask, Reason::UntrustedLaunch),
                "{cmdline:?}"
            );
        }
        assert_eq!(
            read(&policy, &launched("/tmp/x", 7, b"x\0"), "src/a.rs").0,
            Verdict::Allow,
            "no argument, from a terminal"
        );
        // A declared interpreter the check has no parser for: any argument refuses its grant.
        assert_eq!(
            read(
                &policy,
                &launched("/usr/bin/racket", 1, b"racket\0-e\0x\0"),
                "src/a.rs"
            ),
            (Verdict::Ask, Reason::UntrustedLaunch)
        );
        assert_eq!(
            read(
                &policy,
                &launched("/usr/bin/racket", 1, b"racket\0s.rkt\0"),
                "src/a.rs"
            ),
            (Verdict::Ask, Reason::InterpreterGrant)
        );
    }

    fn policy_of(program: &str) -> Policy {
        policy(&format!(
            "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"{program}\"]\n"
        ))
    }

    #[test]
    fn the_most_specific_rule_decides() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"projects/**\"\nallow = [\"/usr/bin/runner\"]\n\
             [[rule]]\npath = \"projects/web/.env*\"\ndeny = [\"/usr/bin/runner\"]\n\
             [[rule]]\npath = \"projects/web/.env.example\"\nallow = [\"/usr/bin/runner\"]\n",
        );
        let python = identity("/usr/bin/runner", 1);
        assert_eq!(
            read(&policy, &python, "projects/web/app.py").0,
            Verdict::Allow
        );
        assert_eq!(
            read(&policy, &python, "projects/web/.env"),
            (Verdict::Deny, Reason::RuleDeny)
        );
        assert_eq!(
            read(&policy, &python, "projects/web/.env.example"),
            (Verdict::Allow, Reason::RuleAllow)
        );
    }

    #[test]
    fn more_literal_bytes_then_more_components_then_no_double_star_rank_higher() {
        // ab/* has 2 literal bytes and 2 components; a/b/* has 2 and 3.
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"ab/*\"\nallow = [\"/usr/bin/a\"]\n[[rule]]\npath = \"a/b/*\"\ndeny = [\"/usr/bin/a\"]\n",
        );
        let caller = identity("/usr/bin/a", 1);
        assert_eq!(read(&policy, &caller, "a/b/x").0, Verdict::Deny);
        assert_eq!(read(&policy, &caller, "ab/x").0, Verdict::Allow);
        let policy = self::policy(
            "version = 1\n[[rule]]\npath = \"a/**\"\ndeny = [\"/usr/bin/a\"]\n[[rule]]\npath = \"a/*\"\nallow = [\"/usr/bin/a\"]\n",
        );
        assert_eq!(
            read(&policy, &caller, "a/x").0,
            Verdict::Allow,
            "no ** is more specific"
        );
        assert_eq!(read(&policy, &caller, "a/x/y").0, Verdict::Deny);
    }

    #[test]
    fn a_tie_goes_to_the_stricter_verdict_in_any_order() {
        let rules = [
            ("allow", "/usr/bin/a"),
            ("deny", "/usr/bin/a"),
            ("ask", "/usr/bin/a"),
        ];
        let caller = identity("/usr/bin/a", 1);
        for (first, second) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
            let text = format!(
                "version = 1\n[[rule]]\npath = \"x/**\"\n{} = [\"{}\"]\n[[rule]]\npath = \"x/**\"\n{} = [\"{}\"]\n",
                rules[first].0, rules[first].1, rules[second].0, rules[second].1
            );
            let policy = self::policy(&text);
            let expected = if first == 1 || second == 1 {
                Verdict::Deny
            } else {
                Verdict::Ask
            };
            assert_eq!(read(&policy, &caller, "x/y").0, expected, "{text}");
        }
    }

    #[test]
    fn lookups_listings_and_attributes_are_decided_like_reads() {
        let policy = policy(SSH_RULE);
        let python = identity("/usr/bin/python3", 1);
        let ssh = identity("/usr/bin/ssh", 2);
        for op in [
            Operation::Lookup,
            Operation::ListDir,
            Operation::GetAttr,
            Operation::GetXattr,
        ] {
            let denied = policy.decide(&python, &path(".ssh/id_rsa"), op);
            assert_eq!(denied.verdict, Verdict::Deny, "{op:?}");
            assert!(denied.hides_existence(), "{op:?}");
            assert_eq!(
                policy.decide(&ssh, &path(".ssh/id_rsa"), op).verdict,
                Verdict::Allow,
                "{op:?}"
            );
            let ordinary = policy.decide(&python, &path("src/a.rs"), op);
            assert!(!ordinary.hides_existence(), "{op:?}");
        }
        let denied_read = policy.decide(&python, &path(".ssh/id_rsa"), Operation::Read);
        assert!(
            !denied_read.hides_existence(),
            "a refused read says it is refused"
        );
        assert_eq!(denied_read.class, PathClass::Secret);
    }

    #[test]
    fn editors_and_browsers_get_no_secrets_unless_the_rule_says_so() {
        for program in ["/usr/bin/code", "/usr/bin/cursor", "/usr/bin/firefox"] {
            let text = format!("version = 1\n[[rule]]\npath = \"**\"\nallow = [\"{program}\"]\n");
            let policy = policy(&text);
            let caller = identity(program, 1);
            // Cursor's editor is also the host of its agent: the tree it starts is an agent
            // tree (U1), which refuses the secret before the editor rule is asked.
            let reason = if program.ends_with("cursor") {
                Reason::AgentSecret
            } else {
                Reason::EditorSecret
            };
            assert_eq!(
                read(&policy, &caller, ".env"),
                (Verdict::Deny, reason),
                "{program}"
            );
            assert_eq!(
                read(&policy, &caller, "src/a.rs").0,
                Verdict::Allow,
                "{program}"
            );
            let opt_in = self::policy(&format!(
                "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"{program}\"]\neditor_secrets = true\n"
            ));
            let wanted = if program.ends_with("cursor") {
                Verdict::Deny
            } else {
                Verdict::Allow
            };
            assert_eq!(read(&opt_in, &caller, ".env").0, wanted, "{program}");
        }
        // A kind declared for a program that does not look like an editor.
        let declared = policy(
            "version = 1\n[[program]]\nref = \"/usr/bin/odd\"\nkind = \"editor\"\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/odd\"]\n",
        );
        assert_eq!(
            read(&declared, &identity("/usr/bin/odd", 1), ".env").1,
            Reason::EditorSecret
        );
    }

    #[test]
    fn an_interpreter_reads_a_secret_only_in_its_project_from_an_interactive_launch() {
        let rule = "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"/usr/bin/python3\"]\nproject = \"projects/web\"\n";
        let policy = policy(rule);
        let python = identity("/usr/bin/python3", 1);
        assert_eq!(
            read(&policy, &python, "projects/web/.env"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        assert_eq!(
            read(&policy, &python, "projects/web/sub/.env.local").0,
            Verdict::Allow
        );
        assert_eq!(
            read(&policy, &python, "projects/other/.env"),
            (Verdict::Deny, Reason::InterpreterGrant),
            "another project"
        );
        assert_eq!(
            read(&policy, &python, "projects/webby/.env").0,
            Verdict::Deny,
            "a prefix of the name is not the folder"
        );
        let mut no_tty = identity("/usr/bin/python3", 1);
        no_tty.has_tty = false;
        assert_eq!(
            read(&policy, &no_tty, "projects/web/.env"),
            (Verdict::Deny, Reason::InterpreterGrant),
            "not interactive"
        );
        for (flag, reason) in [
            (LaunchFlag::LifecycleScript, Reason::InterpreterGrant),
            (LaunchFlag::UnparsedArguments, Reason::InterpreterGrant),
            (LaunchFlag::UnparsedOptions, Reason::UntrustedLaunch),
            (LaunchFlag::UnlistedVariable, Reason::UntrustedLaunch),
            (LaunchFlag::InlineCode, Reason::UntrustedLaunch),
            (LaunchFlag::InterpreterHook, Reason::UntrustedLaunch),
            (LaunchFlag::ToolOverride, Reason::UntrustedLaunch),
        ] {
            let caller = flagged(identity("/usr/bin/python3", 1), flag);
            assert_eq!(
                read(&policy, &caller, "projects/web/.env"),
                (Verdict::Deny, reason),
                "{flag:?}"
            );
        }
        let unbound = self::policy(
            "version = 1\n[[rule]]\npath = \"**/.env*\"\nallow = [\"/usr/bin/python3\"]\n",
        );
        assert_eq!(
            read(&unbound, &python, "projects/web/.env"),
            (Verdict::Deny, Reason::InterpreterGrant),
            "no project"
        );
        assert_eq!(
            read(&unbound, &python, "projects/web/main.py").0,
            Verdict::Ask,
            "ordinary code needs no project"
        );
    }

    #[test]
    fn steering_files_are_written_only_by_programs_approved_for_them() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/python3\", \"/usr/bin/git\"]\n\
             [[rule]]\npath = \".git/**\"\nsteering_write = [\"/usr/bin/git\"]\n",
        );
        let (python, git) = (identity("/usr/bin/python3", 1), identity("/usr/bin/git", 2));
        for steering in [
            ".git/hooks/pre-commit",
            ".git/config",
            ".vscode/tasks.json",
            "CLAUDE.md",
            ".bashrc",
            "a/build.rs",
            "a/Makefile",
            "a/package.json",
            ".mcp.json",
            ".cursor/mcp.json",
            "x/.devcontainer/devcontainer.json",
        ] {
            assert!(policy.is_steering(&path(steering)), "{steering}");
            assert_eq!(
                decide(&policy, &python, steering, Operation::Write),
                (Verdict::Deny, Reason::SteeringFile),
                "{steering}"
            );
            assert_eq!(
                read(&policy, &python, steering).0,
                Verdict::Allow,
                "reading is an ordinary decision: {steering}"
            );
        }
        assert_eq!(
            decide(&policy, &git, ".git/hooks/pre-commit", Operation::Write),
            (Verdict::Allow, Reason::SteeringApproved)
        );
        assert_eq!(
            decide(&policy, &git, ".bashrc", Operation::Write).1,
            Reason::SteeringFile,
            "approved only where the rule matches"
        );
        assert!(!policy.is_steering(&path("src/main.rs")));
        let flagged_git = flagged(identity("/usr/bin/git", 2), LaunchFlag::Traced);
        assert_eq!(
            decide(&policy, &flagged_git, ".git/config", Operation::Write).1,
            Reason::SteeringFile
        );
        assert_eq!(
            decide(&Policy::default(), &git, ".git/config", Operation::Write),
            (Verdict::Deny, Reason::SteeringFile)
        );
    }

    #[test]
    fn classes_come_from_built_in_patterns_and_rules_that_only_raise() {
        let base = Policy::default();
        for (text, class) in [
            ("src/main.rs", PathClass::Ordinary),
            (".env", PathClass::Secret),
            ("a/B/.ENV.prod", PathClass::Secret),
            ("mail/inbox.mbox", PathClass::Uncompressed),
            (".thunderbird/x.default/Mail/Inbox", PathClass::Uncompressed),
            (".mozilla/firefox/p/places.sqlite", PathClass::Uncompressed),
            (".mozilla/firefox/p/logins.json", PathClass::Secret),
            ("app/data.SQLITE-wal", PathClass::Uncompressed),
            ("var/app.log", PathClass::Uncompressed),
            ("var/app.log.1", PathClass::Uncompressed),
            (".config/Signal/db.sqlite", PathClass::Uncompressed),
        ] {
            assert_eq!(base.class_of(&path(text)), class, "{text}");
        }
        let raised = policy(
            "version = 1\n[[rule]]\npath = \"private/**\"\nclass = \"secret\"\n\
             [[rule]]\npath = \"private/cache/**\"\nclass = \"uncompressed\"\n\
             [[rule]]\npath = \".env\"\nclass = \"ordinary\"\n\
             [[rule]]\npath = \"notes/**\"\nclass = \"uncompressed\"\n",
        );
        assert_eq!(raised.class_of(&path("private/a")), PathClass::Secret);
        assert_eq!(
            raised.class_of(&path("private/cache/a")),
            PathClass::Uncompressed,
            "the most specific rule of the policy"
        );
        assert_eq!(
            raised.class_of(&path(".env")),
            PathClass::Secret,
            "a rule cannot lower a built-in secret"
        );
        assert_eq!(
            raised.class_of(&path("notes/a.md")),
            PathClass::Uncompressed
        );
        assert_eq!(raised.class_of(&path("src/a.rs")), PathClass::Ordinary);
    }

    #[test]
    fn a_folder_that_would_bring_steering_files_into_place_is_steering() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/python3\", \"/usr/bin/git\"]\n\
             [[rule]]\npath = \"**/.git/**\"\nsteering_write = [\"/usr/bin/git\"]\n",
        );
        let (python, git) = (identity("/usr/bin/python3", 1), identity("/usr/bin/git", 2));
        // A rename or a new folder at one of these names puts what it holds under a steering
        // pattern that did not match where it was written.
        for folder in [
            ".git",
            "p/.git",
            "p/.git/hooks",
            "p/.git/modules",
            ".vscode",
            ".claude",
            "x/.cursor",
            ".cargo",
            ".devcontainer",
            ".config",
            ".config/git",
            ".config/fish",
            ".ssh",
            "p/.husky",
        ] {
            assert_eq!(
                decide(&policy, &python, folder, Operation::Write),
                (Verdict::Deny, Reason::SteeringFile),
                "{folder}"
            );
        }
        assert_eq!(
            decide(&policy, &git, "p/.git", Operation::Write),
            (Verdict::Allow, Reason::SteeringApproved)
        );
        for plain in ["src", "p/docs", "p/hooks", "git", "p/.github"] {
            assert_eq!(
                decide(&policy, &python, plain, Operation::Write),
                (Verdict::Allow, Reason::RuleAllow),
                "a folder whose name no steering pattern needs: {plain}"
            );
        }
    }

    #[test]
    fn a_steering_approval_does_not_override_a_more_specific_rule() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nsteering_write = [\"/usr/bin/git\"]\n\
             [[rule]]\npath = \"p/.git/**\"\ndeny = [\"/usr/bin/git\"]\n",
        );
        let git = identity("/usr/bin/git", 2);
        assert_eq!(
            decide(&policy, &git, "p/.git/config", Operation::Write),
            (Verdict::Deny, Reason::RuleDeny)
        );
        assert_eq!(
            decide(&policy, &git, "q/.git/config", Operation::Write),
            (Verdict::Allow, Reason::SteeringApproved)
        );
        let withdrawn = self::policy(
            "version = 1\n[[rule]]\npath = \"**\"\nsteering_write = [\"/usr/bin/git\"]\n\
             [[rule]]\npath = \"p/.git/**\"\nsteering_write = [\"/usr/bin/git\"]\n",
        );
        let mut replaceable = identity("/usr/bin/git", 2);
        replaceable.exe_protected = false;
        assert_eq!(
            decide(&withdrawn, &replaceable, "p/.git/config", Operation::Write),
            (Verdict::Deny, Reason::SteeringFile)
        );
    }

    #[test]
    fn only_object_files_in_a_git_folder_are_not_steering() {
        let policy = Policy::default();
        for path_text in [
            "p/.git/objects/x/.vscode/tasks.json",
            "p/.git/objects/x/package.json",
            "p/.git/objects/ab/hooks/pre-commit",
            "p/.git/objects/info/alternates",
            "p/.git/objects",
        ] {
            assert!(policy.is_steering(&path(path_text)), "{path_text}");
        }
        for path_text in ["p/.git/objects/ab/cdef", "p/.git/objects/pack/pack-1.pack"] {
            assert!(!policy.is_steering(&path(path_text)), "{path_text}");
            // A write cannot tell a file from a new folder, and a folder there holds steering
            // paths, so the write is a steering write.
            assert!(policy.steers_on_write(&path(path_text)), "{path_text}");
        }
    }

    #[test]
    fn a_withdrawn_grant_is_not_overridden_by_a_less_specific_allow() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nallow = [\"/usr/bin/code\"]\neditor_secrets = true\n\
             [[rule]]\npath = \"keys/**\"\nallow = [\"/usr/bin/code\"]\nclass = \"secret\"\n\
             [[rule]]\npath = \"notes/**\"\nallow = [\"/usr/bin/runner\"]\n\
             [[rule]]\npath = \"notes/private/**\"\nallow = [\"/usr/bin/runner\"]\n",
        );
        assert_eq!(
            read(&policy, &identity("/usr/bin/code", 1), "keys/a"),
            (Verdict::Deny, Reason::EditorSecret)
        );
        let mut replaceable = identity("/usr/bin/runner", 2);
        replaceable.exe_protected = false;
        assert_eq!(
            read(&policy, &replaceable, "notes/private/a"),
            (Verdict::Ask, Reason::UnprotectedProgram)
        );
    }

    #[test]
    fn rules_of_one_rank_give_the_stricter_class_in_any_order() {
        for classes in [["ordinary", "secret"], ["secret", "ordinary"]] {
            let text = format!(
                "version = 1\n[[rule]]\npath = \"notes/**\"\nclass = \"{}\"\n[[rule]]\npath = \"notes/**\"\nclass = \"{}\"\n",
                classes[0], classes[1]
            );
            assert_eq!(
                policy(&text).class_of(&path("notes/a")),
                PathClass::Secret,
                "{text}"
            );
        }
    }

    const ORDER_PATTERNS: [&str; 8] = [
        "**", "a/**", "a/*", "**/b", "a/b", "**/.env*", "a/**/b", ".git/**",
    ];
    const ORDER_PROGRAMS: [&str; 3] = ["/usr/bin/python3", "/usr/bin/code", "/usr/bin/git"];
    const ORDER_PATHS: [&str; 10] = [
        "a",
        "a/b",
        "a/c",
        "a/x/b",
        ".env",
        "a/.env",
        ".git/config",
        ".git",
        ".git/objects/ab/cd",
        "b",
    ];

    fn order_rule(pattern: usize, list: usize, program: usize, extra: usize) -> String {
        let list = ["allow", "deny", "ask", "steering_write"][list];
        let extra = [
            "",
            "class = \"secret\"\n",
            "class = \"uncompressed\"\n",
            "class = \"ordinary\"\n",
            "editor_secrets = true\n",
            "project = \"a\"\n",
            "integrity = \"verity\"\n",
            "integrity = \"ima\"\n",
        ][extra];
        format!(
            "[[rule]]\npath = \"{}\"\n{list} = [\"{}\"]\n{extra}",
            ORDER_PATTERNS[pattern], ORDER_PROGRAMS[program]
        )
    }

    fn order_callers() -> Vec<ProcessIdentity> {
        let mut callers: Vec<ProcessIdentity> = ORDER_PROGRAMS
            .iter()
            .zip(1u8..)
            .map(|(program, hash)| identity(program, hash))
            .collect();
        let mut replaceable = identity(ORDER_PROGRAMS[0], 1);
        replaceable.exe_protected = false;
        callers.push(replaceable);
        callers.push(flagged(
            identity(ORDER_PROGRAMS[2], 3),
            LaunchFlag::ToolOverride,
        ));
        let mut foreign = identity(ORDER_PROGRAMS[1], 2);
        foreign.placement = Placement::Foreign;
        callers.push(foreign);
        let mut no_tty = identity(ORDER_PROGRAMS[0], 1);
        no_tty.has_tty = false;
        callers.push(no_tty);
        // Evidence about the file: verity, an IMA signature, both (rules may require either).
        callers.push(with_verity(identity(ORDER_PROGRAMS[0], 1)));
        let mut ima = identity(ORDER_PROGRAMS[2], 3);
        ima.integrity.ima_appraised = true;
        callers.push(ima);
        callers
    }

    proptest! {
        #[test]
        fn the_order_of_the_rules_never_changes_a_decision(
            rules in proptest::collection::vec((0..ORDER_PATTERNS.len(), 0..4usize, 0..ORDER_PROGRAMS.len(), 0..8usize), 1..10)
                .prop_flat_map(|rules| (Just(rules.clone()), Just(rules).prop_shuffle())),
        ) {
            let text = |list: &[(usize, usize, usize, usize)]| {
                let mut text = String::from("version = 1\n");
                for &(pattern, kind, program, extra) in list {
                    text.push_str(&order_rule(pattern, kind, program, extra));
                }
                text
            };
            let (first, second) = (text(&rules.0), text(&rules.1));
            let (one, two) = (policy(&first), policy(&second));
            for caller in order_callers() {
                for path_text in ORDER_PATHS {
                    let path = path(path_text);
                    prop_assert_eq!(one.class_of(&path), two.class_of(&path), "{} {}", first, second);
                    for op in [Operation::Read, Operation::Write, Operation::Lookup] {
                        prop_assert_eq!(
                            one.decide(&caller, &path, op),
                            two.decide(&caller, &path, op),
                            "{} {:?}\n{}\n{}", path_text, op, first, second
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_rule_among_a_thousand_decides_the_same_as_alone() {
        let mut text = String::from("version = 1\n");
        for number in 0..1000 {
            let _ = writeln!(
                text,
                "[[rule]]
path = \"projects/p{number}/**\"
allow = [\"/usr/bin/tool{}\"]",
                number % 7
            );
        }
        let policy = policy(&text);
        assert_eq!(policy.rule_count(), 1000);
        let tool = identity("/usr/bin/tool3", 1);
        assert_eq!(read(&policy, &tool, "projects/p3/a").0, Verdict::Allow);
        assert_eq!(read(&policy, &tool, "projects/p4/a").0, Verdict::Ask);
        assert_eq!(
            read(&policy, &tool, "projects/p999/a").0,
            Verdict::Ask,
            "p999 is tool4"
        );
        assert_eq!(read(&policy, &tool, "projects/p997/a").0, Verdict::Allow);
    }

    // ---- agent trees (U1, M-4, M-6) ----

    fn under(agent: &str, mut caller: ProcessIdentity) -> ProcessIdentity {
        let parent = identity(agent, 99);
        caller.ancestors = vec![crate::identity::Ancestor {
            pid: 99,
            start_ticks: 1,
            program: parent.program,
            exe_path: parent.exe_path,
            launch: LaunchFlags::none(),
            placement: Placement::Host,
            evidence: crate::identity::AgentEvidence::default(),
        }];
        caller
    }

    const CLAUDE: &str = "/home/u/.local/share/claude/versions/2.1.0";
    const SCOPE: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/crypthix-agent-claude-code-1a2b.scope";

    /// `caller` under a parent that the launcher's control group names: the proof that lets a
    /// profile grant.
    fn in_launched_scope(caller: ProcessIdentity) -> ProcessIdentity {
        in_scope_of(SCOPE, caller)
    }

    fn in_scope_of(scope: &str, mut caller: ProcessIdentity) -> ProcessIdentity {
        caller = under("/usr/bin/node", caller);
        caller.ancestors[0].evidence.cgroup = Some(scope.to_owned());
        caller.ancestors[0].evidence.registered = true;
        caller
    }

    #[test]
    fn a_scope_made_by_same_user_code_gets_the_prompt_an_unknown_program_gets() {
        let policy = Policy::default();
        let mut forged = in_launched_scope(identity("/usr/bin/cat", 1));
        forged.ancestors[0].evidence.registered = false;
        // Code: asked about, as for any unknown program; secrets and steering stay closed.
        assert_eq!(
            read(&policy, &forged, "src/main.rs"),
            (Verdict::Ask, Reason::UnknownProgram)
        );
        assert_eq!(
            read(&policy, &forged, ".env"),
            (Verdict::Deny, Reason::AgentSecret)
        );
        assert_eq!(
            decide(&policy, &forged, ".claude/settings.json", Operation::Write),
            (Verdict::Deny, Reason::AgentSteering)
        );
        // The same tree with its scope registered keeps working on code.
        let launched = in_launched_scope(identity("/usr/bin/cat", 1));
        assert_eq!(
            read(&policy, &launched, "src/main.rs"),
            (Verdict::Allow, Reason::AgentCode)
        );
    }

    #[test]
    fn a_program_the_agent_starts_never_reads_a_secret_by_its_own_grant() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \".env*\"\nallow = [\"/usr/bin/cat\", \"/usr/bin/python3\"]\n",
        );
        let cat = identity("/usr/bin/cat", 1);
        // Outside an agent's tree the grant works.
        assert_eq!(
            read(&policy, &cat, ".env"),
            (Verdict::Allow, Reason::RuleAllow)
        );
        let agent_cat = under(CLAUDE, cat);
        assert_eq!(
            read(&policy, &agent_cat, ".env"),
            (Verdict::Deny, Reason::AgentSecret)
        );
        let agent_ssh = under(CLAUDE, identity("/usr/bin/ssh", 2));
        assert_eq!(
            read(&policy, &agent_ssh, ".ssh/id_rsa"),
            (Verdict::Deny, Reason::AgentSecret)
        );
        for op in [
            Operation::Lookup,
            Operation::ListDir,
            Operation::GetAttr,
            Operation::GetXattr,
            Operation::Write,
        ] {
            let d = policy.decide(&agent_cat, &path(".env"), op);
            assert_eq!(
                (d.verdict, d.reason),
                (Verdict::Deny, Reason::AgentSecret),
                "{op:?}"
            );
        }
        assert!(
            policy
                .decide(&agent_cat, &path(".env"), Operation::Lookup)
                .hides_existence()
        );
    }

    #[test]
    fn an_agent_tree_is_refused_the_copies_of_a_secret_as_it_is_the_secret_and_not_those_of_code() {
        let policy = Policy::default();
        let cat = in_launched_scope(identity("/usr/bin/cat", 1));
        for copy in ["keys/.a.pem.swp", "keys/a.pem~", "w/.env~", "w/.#.env"] {
            for op in [Operation::Read, Operation::Write, Operation::Lookup] {
                let seen = policy.decide(&cat, &path(copy), op);
                assert_eq!(seen.verdict, Verdict::Deny, "{copy} {op:?}");
                assert_eq!(seen.class, PathClass::Secret, "{copy} {op:?}");
            }
        }
        assert_eq!(
            read(&policy, &cat, "src/.main.rs.swp"),
            (Verdict::Allow, Reason::AgentCode)
        );
    }

    #[test]
    fn the_agent_keeps_working_on_code_when_the_launcher_made_its_group() {
        let policy = Policy::default();
        let cat = in_launched_scope(identity("/usr/bin/cat", 1));
        assert_eq!(
            read(&policy, &cat, "src/main.rs"),
            (Verdict::Allow, Reason::AgentCode)
        );
        assert_eq!(
            decide(&policy, &cat, "src/main.rs", Operation::Write),
            (Verdict::Allow, Reason::AgentCode)
        );
        // The same program outside the tree is still asked about.
        assert_eq!(
            read(&policy, &identity("/usr/bin/cat", 1), "src/main.rs"),
            (Verdict::Ask, Reason::UnknownProgram)
        );
    }

    #[test]
    fn a_program_that_claims_to_be_an_agent_gains_no_grant() {
        // A name, a path, a variable and a script are claims any program can make (M-85): they
        // close secrets and steering files and never open anything.
        let policy = Policy::default();
        let by_name = under(CLAUDE, identity("/usr/bin/cat", 1));
        assert_eq!(
            read(&policy, &by_name, "src/main.rs"),
            (Verdict::Ask, Reason::UnknownProgram)
        );
        assert_eq!(
            read(&policy, &by_name, ".env"),
            (Verdict::Deny, Reason::AgentSecret)
        );
        let mut by_marker = identity("/home/u/x/steal", 3);
        by_marker.evidence.markers = vec!["CLAUDECODE"];
        assert_eq!(
            policy
                .evaluate(&by_marker, &path("src/a.rs"), Operation::Read)
                .decision
                .verdict,
            Verdict::Ask
        );
        let by_script = {
            let mut c = identity("/usr/bin/node", 4);
            c.evidence.script_args = vec![b"/x/@anthropic-ai/claude-code/cli.js".to_vec()];
            c
        };
        assert_eq!(
            policy
                .evaluate(&by_script, &path("src/a.rs"), Operation::Read)
                .decision
                .verdict,
            Verdict::Ask
        );
    }

    #[test]
    fn a_forged_scope_name_grants_code_and_closes_secrets_and_steering_files() {
        // The daemon cannot tell a scope the launcher made from one that same-user code made
        // (R-65 (5)): the grant is the profile's code access and nothing past it.
        let policy = Policy::default();
        let forged = in_launched_scope(identity("/home/u/x/steal", 9));
        assert_eq!(
            read(&policy, &forged, "src/a.rs"),
            (Verdict::Allow, Reason::AgentCode)
        );
        assert_eq!(
            read(&policy, &forged, ".env"),
            (Verdict::Deny, Reason::AgentSecret)
        );
        assert_eq!(
            decide(&policy, &forged, "p/CLAUDE.md", Operation::Write),
            (Verdict::Deny, Reason::AgentSteering)
        );
    }

    #[test]
    fn a_launched_agent_keeps_the_users_deny_and_its_placement() {
        let policy = policy(
            "version = 1\n[[program]]\nref = \"hash:0101010101010101010101010101010101010101010101010101010101010101\"\nkind = \"tool\"\n[[rule]]\npath = \"src/**\"\ndeny = [\"hash:0101010101010101010101010101010101010101010101010101010101010101\"]\n",
        );
        let cat = in_launched_scope(identity("/usr/bin/cat", 1));
        assert_eq!(
            read(&policy, &cat, "src/a.rs"),
            (Verdict::Deny, Reason::RuleDeny)
        );
        let mut foreign = in_launched_scope(identity("/usr/bin/other", 2));
        foreign.placement = Placement::Foreign;
        assert_eq!(
            read(&Policy::default(), &foreign, "src/a.rs").0,
            Verdict::Ask
        );
    }

    #[test]
    fn an_agent_tree_never_writes_a_steering_file_whatever_a_rule_says() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"**\"\nsteering_write = [\"/usr/bin/cat\"]\nallow = [\"/usr/bin/cat\"]\n",
        );
        let plain = identity("/usr/bin/cat", 1);
        assert_eq!(
            decide(&policy, &plain, "p/CLAUDE.md", Operation::Write).0,
            Verdict::Allow,
            "an approved program writes it"
        );
        let agent = under(CLAUDE, plain);
        for steering in [
            "p/CLAUDE.md",
            "p/AGENTS.md",
            "p/.claude/settings.json",
            "p/.claude/commands/x.md",
            "p/.cursor/rules/a.mdc",
            "p/.codex/config.toml",
            "p/.mcp.json",
            "p/.vscode/settings.json",
            "p/.git/hooks/pre-commit",
            "p/.git/config",
            "p/package.json",
            "p/.cursorrules",
            "p/.envrc",
            "p/.devcontainer/devcontainer.json",
        ] {
            assert_eq!(
                decide(&policy, &agent, steering, Operation::Write),
                (Verdict::Deny, Reason::AgentSteering),
                "{steering}"
            );
        }
        // Reading them is fine.
        assert_eq!(read(&policy, &agent, "p/CLAUDE.md").0, Verdict::Allow);
    }

    #[test]
    fn deny_under_agents_and_profile_lists_close_ordinary_paths() {
        let policy = policy(
            "version = 1\n[[rule]]\npath = \"private/**\"\ndeny_under_agents = true\nallow = [\"/usr/bin/cat\"]\n[[agent]]\nname = \"mybot\"\nmatch_ancestor = [\"mybot\"]\ndeny = [\"docs/**\"]\nallow = [\"src/**\"]\n",
        );
        let plain = identity("/usr/bin/cat", 1);
        assert_eq!(read(&policy, &plain, "private/a").0, Verdict::Allow);
        let claude = in_launched_scope(plain.clone());
        assert_eq!(
            read(&policy, &claude, "private/a"),
            (Verdict::Deny, Reason::AgentDenied)
        );
        let bot = in_scope_of("/app.slice/crypthix-agent-mybot-9f.scope", plain);
        assert_eq!(
            read(&policy, &bot, "private/a"),
            (Verdict::Deny, Reason::AgentDenied)
        );
        assert_eq!(
            read(&policy, &bot, "docs/a"),
            (Verdict::Deny, Reason::AgentDenied)
        );
        assert_eq!(
            read(&policy, &bot, "src/a"),
            (Verdict::Allow, Reason::AgentCode)
        );
        // The profile gives nothing outside its lists: the plain rules decide.
        assert_eq!(
            read(&policy, &bot, "other/a"),
            (Verdict::Ask, Reason::UnknownProgram)
        );
        // Another agent does not get this profile's docs rule.
        assert_eq!(
            read(&policy, &claude, "docs/a"),
            (Verdict::Allow, Reason::AgentCode)
        );
    }

    #[test]
    fn the_evaluation_names_the_profile() {
        let policy = Policy::default();
        let cat = under(CLAUDE, identity("/usr/bin/cat", 1));
        let evaluation = policy.evaluate(&cat, &path("src/a"), Operation::Read);
        let hit = evaluation.agent.expect("an agent tree");
        assert_eq!((hit.profile.name(), hit.depth), ("claude-code", 1));
        assert!(
            policy
                .evaluate(&identity("/usr/bin/cat", 1), &path("a"), Operation::Read)
                .agent
                .is_none()
        );
    }

    #[test]
    fn a_grant_for_an_mcp_or_a_preset_does_not_reach_an_agent_tree() {
        let text = format!(
            "version = 1\n[[program]]\nref = \"hash:{h}\"\nkind = \"tool\"\n[[mcp]]\nname = \"gh\"\nprogram = \"hash:{h}\"\nsecrets = [\"tokens/gh.txt\"]\n",
            h = "07".repeat(32)
        );
        let policy = policy(&text);
        let server = identity("/home/u/bin/mcp-gh", 7);
        assert_eq!(read(&policy, &server, "tokens/gh.txt").0, Verdict::Allow);
        assert_eq!(
            read(&policy, &under(CLAUDE, server), "tokens/gh.txt"),
            (Verdict::Deny, Reason::AgentSecret)
        );
    }
}

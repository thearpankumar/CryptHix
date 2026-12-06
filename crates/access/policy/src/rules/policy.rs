//! The compiled policy (A2).

use std::collections::HashMap;
use std::fmt;

use serde::Deserialize;
use serde::de::{Deserializer, SeqAccess, Visitor};

use crate::identity::Requirement;
use crypthix_types::config::{ConfigErrorKind, parse_toml};

use crate::agent::{AgentProfile, MAX_AGENT_PROFILES, RawAgent, builtin_profiles};
use crate::rules::{
    NormalPath, PathClass, Pattern, PatternIndex, PolicyError, ProgramKind, ProgramRef,
};
use crate::rules::{ShadowSet, defaults, mcp, presets};

/// The most bytes a policy text may have, checked before anything is parsed.
pub const MAX_POLICY_BYTES: usize = 1 << 20;
/// The most `[[rule]]` entries.
pub const MAX_RULES: usize = 4096;
/// The most `[[program]]` entries.
pub const MAX_PROGRAMS: usize = 1024;
/// The most `[[mcp]]` profiles.
pub const MAX_MCP_PROFILES: usize = 256;
/// The most programs in one list of a rule.
pub const MAX_PROGRAMS_PER_LIST: usize = 64;

/// An allowed program with its kind.
#[derive(Debug)]
pub(super) struct Grant {
    pub(super) program: ProgramRef,
    pub(super) kind: ProgramKind,
}

/// One compiled `[[rule]]`.
#[derive(Debug)]
pub(super) struct Rule {
    pub(super) pattern: Pattern,
    pub(super) rank: u64,
    pub(super) allow: Vec<Grant>,
    pub(super) deny: Vec<ProgramRef>,
    pub(super) ask: Vec<ProgramRef>,
    pub(super) steering_write: Vec<ProgramRef>,
    /// Whether the grants of `allow` stop short of writes (an "always" answer to a read).
    pub(super) read_only: bool,
    pub(super) class: Option<PathClass>,
    /// The project root, folded, that an interpreter's grant is bound to.
    pub(super) project: Option<Vec<u8>>,
    pub(super) editor_secrets: bool,
    /// What the program's file must show for an allow of this rule to hold (O5).
    pub(super) integrity: Option<Requirement>,
}

/// What a policy is made of: the user's rules and the built-in patterns, each with an index.
#[derive(Debug)]
pub struct Policy {
    /// The user's rules, then one rule for each secret of each MCP profile.
    pub(super) rules: Vec<Rule>,
    pub(super) user_rules: usize,
    pub(super) rule_index: PatternIndex,
    /// One rule for each pattern of each preset that names programs (U2), tried with the
    /// user's rules and ranked by the same function.
    pub(super) preset_rules: Vec<Rule>,
    pub(super) preset_index: PatternIndex,
    pub(super) builtin_classes: Vec<(Pattern, PathClass)>,
    pub(super) builtin_class_index: PatternIndex,
    pub(super) steering: Vec<Pattern>,
    pub(super) steering_index: PatternIndex,
    /// Each exception with the number of the steering pattern it takes paths out of.
    pub(super) steering_exceptions: Vec<(usize, Pattern)>,
    /// The user's agent profiles, then the built-in ones (U1).
    pub(super) agents: Vec<AgentProfile>,
    /// The profile of an agent tree that no profile names (a cgroup of the launcher, an
    /// unreadable tree): it gives nothing and denies the secret class.
    pub(super) generic_agent: AgentProfile,
    /// The paths of rules with `deny_under_agents`: closed to every agent tree.
    pub(super) agent_deny: Vec<Pattern>,
    /// The files that copy other files, as the shipped list and the policy's own name them (A9).
    pub(super) shadow: ShadowSet,
}

/// The `policy.toml` text before it is checked.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RawPolicy {
    pub(super) version: u32,
    #[serde(default, deserialize_with = "programs")]
    pub(super) program: Vec<RawProgram>,
    #[serde(default, deserialize_with = "rules")]
    pub(super) rule: Vec<RawRule>,
    #[serde(default, deserialize_with = "mcp_profiles")]
    pub(super) mcp: Vec<RawMcp>,
    #[serde(default, deserialize_with = "agent_profiles")]
    pub(super) agent: Vec<RawAgent>,
    #[serde(default, deserialize_with = "shadow_patterns")]
    pub(super) shadow: Vec<String>,
}

/// An MCP server profile before it is checked (T-72).
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RawMcp {
    name: String,
    program: String,
    #[serde(deserialize_with = "lists")]
    secrets: Vec<String>,
}

impl RawMcp {
    fn parts(&self) -> (&str, &str, &[String]) {
        (&self.name, &self.program, &self.secrets)
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RawProgram {
    #[serde(rename = "ref")]
    pub(super) reference: String,
    pub(super) kind: Option<String>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RawRule {
    pub(super) path: String,
    #[serde(default, deserialize_with = "lists")]
    pub(super) allow: Vec<String>,
    #[serde(default, deserialize_with = "lists")]
    pub(super) deny: Vec<String>,
    #[serde(default, deserialize_with = "lists")]
    pub(super) ask: Vec<String>,
    #[serde(default, deserialize_with = "lists")]
    pub(super) steering_write: Vec<String>,
    pub(super) class: Option<String>,
    pub(super) project: Option<String>,
    #[serde(default)]
    pub(super) editor_secrets: bool,
    #[serde(default)]
    pub(super) read_only: bool,
    #[serde(default)]
    pub(super) deny_under_agents: bool,
    pub(super) integrity: Option<Requirement>,
}

/// Reads a sequence and stops, before it keeps more, at `max` items.
fn bounded<'de, D, T>(deserializer: D, max: usize) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Bounded<T>(usize, std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Bounded<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a short list")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element()? {
                if items.len() == self.0 {
                    // The TOML layer maps this fixed text to `ConfigErrorKind::Invalid`.
                    return Err(serde::de::Error::custom("too many"));
                }
                items.push(item);
            }
            Ok(items)
        }
    }

    deserializer.deserialize_seq(Bounded(max, std::marker::PhantomData))
}

fn programs<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<RawProgram>, D::Error> {
    bounded(deserializer, MAX_PROGRAMS)
}

fn rules<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<RawRule>, D::Error> {
    bounded(deserializer, MAX_RULES)
}

fn mcp_profiles<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<RawMcp>, D::Error> {
    bounded(deserializer, MAX_MCP_PROFILES)
}

fn agent_profiles<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<RawAgent>, D::Error> {
    bounded(deserializer, MAX_AGENT_PROFILES)
}

fn shadow_patterns<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    bounded(deserializer, crate::rules::MAX_SHADOW_EXTRAS)
}

fn lists<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    bounded(deserializer, MAX_PROGRAMS_PER_LIST)
}

impl Default for Policy {
    /// The policy with no rules of its own: the built-in classes and steering files, secrets
    /// denied and every program asked about.
    fn default() -> Self {
        Self::from_rules(
            Vec::new(),
            0,
            Vec::new(),
            Vec::new(),
            builtin_profiles(),
            ShadowSet::default(),
        )
    }
}

/// The rank of a pattern: more literal bytes first, then more components, then no `**`.
pub(super) fn rank(pattern: &Pattern) -> u64 {
    let literal = u64::try_from(pattern.literal_bytes()).unwrap_or(u64::MAX >> 40);
    let segments = u64::try_from(pattern.segment_count()).unwrap_or(0);
    (literal << 24) | (segments << 8) | u64::from(!pattern.has_any_depth())
}

/// The grant of `program` (written as `text`), with the kind a `[[program]]` entry declares for
/// it or the one its name gives; a program the table cannot judge must declare its kind.
pub(super) fn grant_of(
    at: u32,
    text: &str,
    program: ProgramRef,
    declared: &HashMap<&str, ProgramKind>,
) -> Result<Grant, PolicyError> {
    let kind = match (declared.get(text), &program) {
        (Some(kind), _) => *kind,
        (None, ProgramRef::Path(path)) if ProgramKind::needs_declared_kind(path) => {
            return Err(PolicyError::Undeclared { rule: at });
        }
        (None, ProgramRef::Path(path)) => ProgramKind::of_path(path),
        (None, ProgramRef::Hash(_)) => return Err(PolicyError::Undeclared { rule: at }),
    };
    Ok(Grant { program, kind })
}

/// Reads and bounds a policy text without compiling it.
pub(super) fn parse_raw(text: &[u8]) -> Result<RawPolicy, PolicyError> {
    if text.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::TooLarge);
    }
    let text = std::str::from_utf8(text).map_err(|_| PolicyError::Encoding)?;
    let raw: RawPolicy = parse_toml(text).map_err(|error| match error.kind() {
        ConfigErrorKind::Invalid => PolicyError::TooMany,
        ConfigErrorKind::Syntax => PolicyError::Syntax,
        _ => PolicyError::Schema,
    })?;
    if raw.version != 1 {
        return Err(PolicyError::Version);
    }
    Ok(raw)
}

impl Policy {
    fn from_rules(
        rules: Vec<Rule>,
        user_rules: usize,
        mut agents: Vec<AgentProfile>,
        agent_deny: Vec<Pattern>,
        builtin: Vec<AgentProfile>,
        shadow: ShadowSet,
    ) -> Self {
        agents.extend(builtin);
        let rule_index = PatternIndex::new(rules.iter().map(|rule| &rule.pattern));
        let preset_rules = presets::rules();
        let preset_index = PatternIndex::new(preset_rules.iter().map(|rule| &rule.pattern));
        let builtin_classes: Vec<(Pattern, PathClass)> = defaults::class_patterns()
            .filter_map(|(text, class)| Pattern::parse(text).ok().map(|pattern| (pattern, class)))
            .collect();
        let builtin_class_index = PatternIndex::new(builtin_classes.iter().map(|(p, _)| p));
        let steering: Vec<Pattern> = defaults::STEERING_PATTERNS
            .iter()
            .filter_map(|text| Pattern::parse(text).ok())
            .collect();
        let steering_index = PatternIndex::new(&steering);
        let steering_exceptions = defaults::STEERING_EXCEPTIONS
            .iter()
            .filter_map(|(owner, text)| {
                let owner = defaults::STEERING_PATTERNS
                    .iter()
                    .position(|p| p == owner)?;
                Some((owner, Pattern::parse(text).ok()?))
            })
            .collect();
        Self {
            rules,
            user_rules,
            rule_index,
            preset_rules,
            preset_index,
            builtin_classes,
            builtin_class_index,
            steering,
            steering_index,
            steering_exceptions,
            agents,
            generic_agent: AgentProfile::empty("agent"),
            agent_deny,
            shadow,
        }
    }

    /// Parses and checks a policy text. The text must be what the daemon's API accepted or
    /// what [`load_policy_file`](crate::rules::load_policy_file) read from a file the daemon
    /// owns (M-7): this function does not know where it came from. The size is bounded before
    /// anything is parsed and every list before it is kept (the TOML parser has its own limit on
    /// nesting, which the tests pin).
    ///
    /// # Errors
    ///
    /// The first rule the text breaks.
    pub fn parse(text: &[u8]) -> Result<Self, PolicyError> {
        Self::compile(&parse_raw(text)?)
    }

    fn compile(raw: &RawPolicy) -> Result<Self, PolicyError> {
        let mut declared: HashMap<&str, ProgramKind> = HashMap::new();
        for (number, program) in raw.program.iter().enumerate() {
            let at = u32::try_from(number).unwrap_or(u32::MAX);
            let reference =
                ProgramRef::parse(&program.reference).ok_or(PolicyError::Program { rule: at })?;
            let kind = match (&program.kind, &reference) {
                (Some(name), _) => name
                    .parse::<ProgramKind>()
                    .map_err(|_| PolicyError::Schema)?,
                (None, ProgramRef::Hash(_)) => return Err(PolicyError::Undeclared { rule: at }),
                (None, ProgramRef::Path(path)) if ProgramKind::needs_declared_kind(path) => {
                    return Err(PolicyError::Undeclared { rule: at });
                }
                (None, ProgramRef::Path(path)) => ProgramKind::of_path(path),
            };
            if declared.insert(&program.reference, kind).is_some() {
                return Err(PolicyError::Program { rule: at });
            }
        }
        let mut rules = Vec::with_capacity(raw.rule.len());
        for (number, rule) in raw.rule.iter().enumerate() {
            rules.push(Self::compile_rule(
                u32::try_from(number).unwrap_or(u32::MAX),
                rule,
                &declared,
            )?);
        }
        let user_rules = rules.len();
        for (number, profile) in raw.mcp.iter().enumerate() {
            let at = u32::try_from(number).unwrap_or(u32::MAX);
            rules.extend(mcp::compile_profile(at, profile.parts(), &declared)?);
        }
        // The rules of the profiles count against the same bound as `[[rule]]`.
        if rules.len() > MAX_RULES {
            return Err(PolicyError::TooMany);
        }
        let builtin = builtin_profiles();
        let mut agents: Vec<AgentProfile> = Vec::new();
        for (number, raw_agent) in raw.agent.iter().enumerate() {
            let at = u32::try_from(number).unwrap_or(u32::MAX);
            let profile =
                AgentProfile::compile(raw_agent).map_err(|()| PolicyError::Agent { rule: at })?;
            let taken = agents
                .iter()
                .chain(&builtin)
                .any(|p| p.name() == profile.name());
            if taken {
                return Err(PolicyError::Agent { rule: at });
            }
            agents.push(profile);
        }
        let agent_deny = raw
            .rule
            .iter()
            .filter(|rule| rule.deny_under_agents)
            .filter_map(|rule| Pattern::parse(&rule.path).ok())
            .collect();
        let shadow = ShadowSet::new(&raw.shadow).map_err(|_| PolicyError::Schema)?;
        Ok(Self::from_rules(
            rules, user_rules, agents, agent_deny, builtin, shadow,
        ))
    }

    fn compile_rule(
        at: u32,
        raw: &RawRule,
        declared: &HashMap<&str, ProgramKind>,
    ) -> Result<Rule, PolicyError> {
        let pattern = Pattern::parse(&raw.path).map_err(|_| PolicyError::Pattern { rule: at })?;
        let refer =
            |text: &String| ProgramRef::parse(text).ok_or(PolicyError::Program { rule: at });
        let pinned = |text: &String, reference: &ProgramRef| match reference {
            ProgramRef::Hash(_) if !declared.contains_key(text.as_str()) => {
                Err(PolicyError::Undeclared { rule: at })
            }
            _ => Ok(()),
        };
        let mut allow = Vec::new();
        for text in &raw.allow {
            let program = refer(text)?;
            pinned(text, &program)?;
            allow.push(grant_of(at, text, program, declared)?);
        }
        let named = |list: &[String]| -> Result<Vec<ProgramRef>, PolicyError> {
            list.iter()
                .map(|text| {
                    let program = refer(text)?;
                    pinned(text, &program)?;
                    Ok(program)
                })
                .collect()
        };
        let class = match raw.class.as_deref() {
            None => None,
            Some("ordinary") => Some(PathClass::Ordinary),
            Some("uncompressed") => Some(PathClass::Uncompressed),
            Some("secret") => Some(PathClass::Secret),
            Some(_) => return Err(PolicyError::Schema),
        };
        let project = match &raw.project {
            None => None,
            Some(text) => Some(
                NormalPath::parse(text.as_bytes())
                    .map_err(|_| PolicyError::Project { rule: at })?
                    .folded()
                    .to_vec(),
            ),
        };
        Ok(Rule {
            rank: rank(&pattern),
            pattern,
            allow,
            deny: named(&raw.deny)?,
            ask: named(&raw.ask)?,
            steering_write: named(&raw.steering_write)?,
            read_only: raw.read_only,
            class,
            project,
            editor_secrets: raw.editor_secrets,
            integrity: raw.integrity,
        })
    }

    /// The policy with no agent profile at all, so a test that runs inside an agent's process
    /// tree (a developer's own coding agent) sees the plain rules. Behind the `test-support`
    /// feature, which no release build may enable.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub fn without_agents_for_tests(mut self) -> Self {
        self.agents.clear();
        self.agent_deny.clear();
        self
    }

    /// The files `path` may be a copy of (A9).
    #[must_use]
    pub fn shadow_originals(&self, path: &NormalPath) -> Vec<NormalPath> {
        self.shadow.originals(path)
    }

    /// The names of the agent profiles in force: the user's, then the built-in ones.
    #[must_use]
    pub fn agent_names(&self) -> Vec<&str> {
        self.agents.iter().map(AgentProfile::name).collect()
    }

    /// How many `[[rule]]` entries the policy has (the grants of `[[mcp]]` profiles and the
    /// presets are not counted).
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.user_rules
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;

    fn parse(text: &str) -> Result<Policy, PolicyError> {
        Policy::parse(text.as_bytes())
    }

    fn error(text: &str) -> PolicyError {
        parse(text).expect_err("refused")
    }

    #[test]
    fn a_minimal_policy_and_the_default_agree() {
        let empty = parse("version = 1\n").expect("valid");
        assert_eq!(empty.rule_count(), 0);
        assert_eq!(Policy::default().rule_count(), 0);
    }

    #[test]
    fn version_and_keys_are_strict() {
        assert_eq!(error(""), PolicyError::Schema);
        assert_eq!(error("version = 2\n"), PolicyError::Version);
        assert_eq!(error("version = 0\n"), PolicyError::Version);
        assert_eq!(error("version = \"1\"\n"), PolicyError::Schema);
        assert_eq!(error("version = 1\nextra = 1\n"), PolicyError::Schema);
        assert_eq!(
            error("version = 1\n[[rule]]\n"),
            PolicyError::Schema,
            "a rule needs a path"
        );
        assert_eq!(
            error("version = 1\n[[rule]]\npath = \"a\"\ntypo = 1\n"),
            PolicyError::Schema
        );
        assert_eq!(
            error("version = 1\n[[rule]]\npath = \"a\"\nallow = \"/usr/bin/x\"\n"),
            PolicyError::Schema
        );
        assert_eq!(
            error("version = 1\n[[rule]]\npath = \"a\"\nclass = \"public\"\n"),
            PolicyError::Schema
        );
        assert_eq!(
            error("version = 1\n[[program]]\nref = \"/usr/bin/x\"\nkind = \"shell\"\n"),
            PolicyError::Schema
        );
        assert_eq!(error("version = [1"), PolicyError::Syntax);
        assert_eq!(error("\u{0}"), PolicyError::Syntax);
    }

    #[test]
    fn agent_tables_and_deny_under_agents_are_part_of_the_policy() {
        let text = "version = 1\n[[agent]]\nname = \"mybot\"\nmatch_ancestor = [\"mybot\"]\nmatch_script = [\"@me/bot\"]\nmatch_env = [\"CLAUDECODE\"]\ndeny = [\"docs/**\"]\nallow = [\"src/**\"]\n[[rule]]\npath = \"private/**\"\ndeny_under_agents = true\n";
        let policy = parse(text).expect("valid");
        assert_eq!(policy.rule_count(), 1);
        assert_eq!(
            policy.agent_names(),
            vec!["mybot", "claude-code", "cursor", "codex"]
        );
    }

    #[test]
    fn bad_agent_profiles_are_refused_by_number() {
        let agent = |body: &str| {
            format!(
                "version = 1\n[[agent]]\nname = \"ok\"\nmatch_ancestor = [\"ok\"]\n[[agent]]\n{body}\n"
            )
        };
        let bad = PolicyError::Agent { rule: 1 };
        for body in [
            "name = \"claude-code\"\nmatch_ancestor = [\"x\"]",
            "name = \"ok\"\nmatch_ancestor = [\"x\"]",
            "name = \"Big\"\nmatch_ancestor = [\"x\"]",
            "name = \"\"\nmatch_ancestor = [\"x\"]",
            "name = \"nothing\"",
            "name = \"b\"\nmatch_ancestor = [\"/abs/x\"]",
            "name = \"b\"\nmatch_ancestor = [\"a/../b\"]",
            "name = \"b\"\nmatch_ancestor = [\"hash:abcd\"]",
            "name = \"b\"\nmatch_script = [\"\"]",
            "name = \"b\"\nmatch_env = [\"HOME\"]",
            "name = \"b\"\nmatch_ancestor = [\"x\"]\ndeny = [\"../x\"]",
        ] {
            assert_eq!(error(&agent(body)), bad, "{body}");
        }
        assert_eq!(
            error("version = 1\n[[agent]]\nname = \"b\"\nmatch_ancestor = [\"x\"]\ntypo = 1\n"),
            PolicyError::Schema
        );
        let many = |count: usize| {
            let mut text = String::from("version = 1\n");
            for n in 0..count {
                let _ = writeln!(
                    text,
                    "[[agent]]\nname = \"a{n}\"\nmatch_ancestor = [\"a{n}\"]"
                );
            }
            text
        };
        assert!(parse(&many(MAX_AGENT_PROFILES)).is_ok());
        assert_eq!(error(&many(MAX_AGENT_PROFILES + 1)), PolicyError::TooMany);
        let list = |count: usize| {
            let items: Vec<String> = (0..count).map(|n| format!("\"p{n}\"")).collect();
            format!(
                "version = 1\n[[agent]]\nname = \"b\"\nmatch_ancestor = [{}]\n",
                items.join(",")
            )
        };
        assert!(parse(&list(crate::agent::MAX_AGENT_MATCHES)).is_ok());
        assert_eq!(
            error(&list(crate::agent::MAX_AGENT_MATCHES + 1)),
            PolicyError::Agent { rule: 0 }
        );
    }

    #[test]
    fn a_bad_pattern_project_or_program_names_its_entry() {
        let rule = |body: &str| format!("version = 1\n[[rule]]\npath = \"ok\"\n[[rule]]\n{body}\n");
        assert_eq!(
            error(&rule("path = \"../x\"")),
            PolicyError::Pattern { rule: 1 }
        );
        assert_eq!(
            error(&rule("path = \"/abs\"")),
            PolicyError::Pattern { rule: 1 }
        );
        assert_eq!(
            error(&rule("path = \"a\"\nproject = \"../x\"")),
            PolicyError::Project { rule: 1 }
        );
        assert_eq!(
            error(&rule("path = \"a\"\nallow = [\"relative\"]")),
            PolicyError::Program { rule: 1 }
        );
        assert_eq!(
            error(&rule("path = \"a\"\ndeny = [\"/home/u/x\"]")),
            PolicyError::Program { rule: 1 }
        );
        assert_eq!(
            error(&rule("path = \"a\"\nask = [\"/tmp/x\"]")),
            PolicyError::Program { rule: 1 }
        );
        assert_eq!(
            error(&rule("path = \"a\"\nsteering_write = [\"/dev/shm/x\"]")),
            PolicyError::Program { rule: 1 }
        );
        let hash = format!("hash:{}", "ab".repeat(32));
        assert_eq!(
            error(&rule(&format!("path = \"a\"\nallow = [\"{hash}\"]"))),
            PolicyError::Undeclared { rule: 1 }
        );
        let program = |body: &str| format!("version = 1\n[[program]]\n{body}\n");
        assert_eq!(
            error(&program("ref = \"/home/u/x\"")),
            PolicyError::Program { rule: 0 }
        );
        assert_eq!(
            error(&program(&format!("ref = \"{hash}\""))),
            PolicyError::Undeclared { rule: 0 }
        );
        assert_eq!(
            error(
                "version = 1\n[[program]]\nref = \"/usr/bin/x\"\n[[program]]\nref = \"/usr/bin/x\"\nkind = \"tool\"\n"
            ),
            PolicyError::Program { rule: 1 },
            "a program declared twice"
        );
    }

    #[test]
    fn the_limits_are_exact() {
        let rules = |count: usize| {
            let mut text = String::from("version = 1\n");
            for _ in 0..count {
                text.push_str("[[rule]]\npath = \"a\"\n");
            }
            text
        };
        assert_eq!(
            parse(&rules(MAX_RULES)).expect("at the limit").rule_count(),
            MAX_RULES
        );
        assert_eq!(error(&rules(MAX_RULES + 1)), PolicyError::TooMany);

        let programs = |count: usize| {
            let mut text = String::from("version = 1\n");
            for number in 0..count {
                let _ = writeln!(text, "[[program]]\nref = \"/usr/bin/p{number}\"");
            }
            text
        };
        assert!(parse(&programs(MAX_PROGRAMS)).is_ok());
        assert_eq!(error(&programs(MAX_PROGRAMS + 1)), PolicyError::TooMany);

        let list = |count: usize| {
            let items: Vec<String> = (0..count).map(|n| format!("\"/usr/bin/p{n}\"")).collect();
            format!(
                "version = 1\n[[rule]]\npath = \"a\"\nallow = [{}]\n",
                items.join(", ")
            )
        };
        assert!(parse(&list(MAX_PROGRAMS_PER_LIST)).is_ok());
        assert_eq!(
            error(&list(MAX_PROGRAMS_PER_LIST + 1)),
            PolicyError::TooMany
        );

        let mut at_limit = String::from("version = 1\n");
        at_limit.push_str(&"#".repeat(MAX_POLICY_BYTES - at_limit.len() - 1));
        at_limit.push('\n');
        assert_eq!(at_limit.len(), MAX_POLICY_BYTES);
        assert!(parse(&at_limit).is_ok());
        at_limit.push('\n');
        assert_eq!(error(&at_limit), PolicyError::TooLarge);
        assert_eq!(
            Policy::parse(b"version = 1\n\xff").expect_err("not UTF-8"),
            PolicyError::Encoding
        );
    }

    #[test]
    fn deep_nesting_is_refused_and_does_not_crash() {
        for opener in ["[", "{a=", "[{a="] {
            let text = format!("version = 1\nx = {}\n", opener.repeat(100_000));
            let refused = parse(&text);
            assert!(matches!(refused, Err(PolicyError::Syntax)), "{opener}");
        }
        let deep_table = format!("version = 1\n[{}]\n", vec!["a"; 20_000].join("."));
        assert!(parse(&deep_table).is_err());
    }

    #[test]
    fn error_texts_never_carry_the_policy() {
        let secret = "SUPER-SECRET-PATH";
        let shown = error(&format!("version = 1\n[[rule]]\npath = \"../{secret}\"\n")).to_string();
        assert!(!shown.contains(secret), "{shown}");
        let shown = error(&format!(
            "version = 1\n[[rule]]\npath = \"a\"\n{secret} = 1\n"
        ))
        .to_string();
        assert!(!shown.contains(secret), "{shown}");
    }
}

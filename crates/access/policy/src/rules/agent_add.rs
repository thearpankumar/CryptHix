//! The `[[agent]]` tables a person proposes for the policy (U1, A14).

use crate::rules::policy::parse_raw;
use crate::rules::{Policy, PolicyError};

/// Why the tables could not be added.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum AgentAddError {
    /// The proposal is empty or is not made only of `[[agent]]` tables: a key that would attach
    /// to the last table of the policy, a rule, a program or an MCP profile.
    NotAgentTables,
    /// A profile has the name of one the policy has already.
    Duplicate,
    /// The policy that would result, or the proposal alone, does not compile.
    Policy(PolicyError),
}

impl std::fmt::Display for AgentAddError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentAddError::NotAgentTables => {
                f.write_str("the proposal must be [[agent]] tables and nothing else")
            }
            AgentAddError::Duplicate => {
                f.write_str("the policy has an agent profile of that name already")
            }
            AgentAddError::Policy(error) => write!(f, "the proposal is refused: {error}"),
        }
    }
}

/// The text of `old` with the `[[agent]]` tables of `section` after it. An empty `old` is the
/// defaults. The section is read on its own first, so that nothing in it can be taken as a key
/// of the last table of `old`, and it may hold nothing but agent tables.
///
/// # Errors
///
/// [`AgentAddError`].
pub fn add_agent_profiles(old: &str, section: &str) -> Result<String, AgentAddError> {
    let alone =
        parse_raw(format!("version = 1\n{section}").as_bytes()).map_err(AgentAddError::Policy)?;
    if alone.agent.is_empty()
        || !alone.program.is_empty()
        || !alone.rule.is_empty()
        || !alone.mcp.is_empty()
    {
        return Err(AgentAddError::NotAgentTables);
    }
    let mut text = if old.is_empty() {
        "version = 1\n".to_owned()
    } else {
        old.to_owned()
    };
    let before = parse_raw(text.as_bytes()).map_err(AgentAddError::Policy)?;
    if alone
        .agent
        .iter()
        .any(|new| before.agent.iter().any(|had| had.name == new.name))
    {
        return Err(AgentAddError::Duplicate);
    }
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('\n');
    text.push_str(section);
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Policy::parse(text.as_bytes()).map_err(AgentAddError::Policy)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{ChangeKind, classify_change};

    const MINE: &str = "[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\ndeny = [\"**/.env*\"]\nallow = [\"src/**\"]\n";

    #[test]
    fn the_tables_come_after_the_old_text_and_the_result_compiles_as_a_loosening() {
        let text = add_agent_profiles("", MINE).expect("added");
        assert!(text.starts_with("version = 1\n"));
        assert!(text.ends_with(MINE));
        assert_eq!(
            classify_change(b"", text.as_bytes()),
            Ok(ChangeKind::Loosening)
        );
        // A second profile goes after the first and the old text is kept byte for byte.
        let other = MINE.replace("mine", "other");
        let both = add_agent_profiles(&text, &other).expect("added");
        assert!(both.starts_with(&text));
    }

    #[test]
    fn a_section_that_is_not_only_agent_tables_is_refused() {
        for bad in [
            "",
            "# nothing\n",
            "name = \"x\"\n",
            "[[rule]]\npath = \"a\"\ndeny = [\"hash:1111111111111111111111111111111111111111111111111111111111111111\"]\n",
            "[[program]]\nref = \"hash:1111111111111111111111111111111111111111111111111111111111111111\"\nkind = \"tool\"\n",
            "version = 1\n[[agent]]\nname = \"x\"\n",
            "[[agent]]\nname = \"x\"\nsurprise = 1\n",
        ] {
            assert!(add_agent_profiles("", bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            add_agent_profiles("", "[[rule]]\npath = \"a\"\n"),
            Err(AgentAddError::NotAgentTables),
        );
    }

    #[test]
    fn keys_cannot_attach_to_the_last_table_of_the_old_policy() {
        let old = "version = 1\n[[agent]]\nname = \"first\"\nmatch_ancestor = [\"first\"]\n";
        // Read after the old text, these keys would widen "first"; read alone they are refused.
        assert!(add_agent_profiles(old, "allow = [\"**\"]\n").is_err());
        assert!(add_agent_profiles(old, "allow = [\"**\"]\n[[agent]]\nname = \"b\"\n").is_err());
    }

    #[test]
    fn a_name_the_policy_has_is_refused_and_a_bad_name_does_not_compile() {
        let text = add_agent_profiles("", MINE).expect("added");
        assert_eq!(
            add_agent_profiles(&text, MINE),
            Err(AgentAddError::Duplicate)
        );
        let bad = MINE.replace("\"mine\"\nmatch", "\"Not A Name\"\nmatch");
        assert!(matches!(
            add_agent_profiles("", &bad),
            Err(AgentAddError::Policy(_))
        ));
    }

    #[test]
    fn the_error_reads_as_a_sentence_and_never_as_a_debug_dump() {
        for error in [
            AgentAddError::NotAgentTables,
            AgentAddError::Duplicate,
            AgentAddError::Policy(PolicyError::Syntax),
        ] {
            let shown = error.to_string();
            assert!(
                !shown.contains("Policy(") && !shown.contains('{'),
                "{shown}"
            );
        }
        assert!(
            AgentAddError::Policy(PolicyError::Syntax)
                .to_string()
                .contains("syntax")
        );
    }

    #[test]
    fn a_policy_that_does_not_compile_is_an_error_whatever_the_section() {
        assert!(add_agent_profiles("nonsense", MINE).is_err());
    }
}

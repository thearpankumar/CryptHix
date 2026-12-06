//! Taking back a standing grant: the rules of the policy that only allow (A5, A14).

use crate::identity::ExeHash;
use crate::rules::change::{ChangeKind, classify_change};
use crate::rules::policy::{RawRule, parse_raw};
use crate::rules::{Policy, PolicyError};

/// Why a rule could not be revoked.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RevokeError {
    /// There is no rule of that number, or it is one that holds more than a grant (a denial, a
    /// question, a class or an agent denial): taking that out is not a tightening and is not
    /// offered here.
    NotRevocable,
    /// The text of the rule could not be found as the policy engine reads it, so nothing was
    /// cut.
    Text,
    /// The policy does not compile.
    Policy(PolicyError),
}

impl std::fmt::Display for RevokeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RevokeError::NotRevocable => {
                f.write_str("there is no standing approval of that number")
            }
            RevokeError::Text => f.write_str("the rule could not be cut out of the policy text"),
            RevokeError::Policy(error) => write!(f, "the policy is refused: {error}"),
        }
    }
}

/// One rule that only grants, as a line for a person: its place in the policy, the path, and the
/// programs it lets use it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StandingRule {
    /// The rule's number: its place among the `[[rule]]` tables, from 0.
    pub index: u32,
    /// The path or pattern the rule is for.
    pub path: String,
    /// The programs it allows, as written (`hash:<64 hex>` or a path).
    pub allow: Vec<String>,
    /// Whether it lets the programs read only.
    pub read_only: bool,
}

/// Whether the rule holds a grant and nothing that a removal would loosen.
fn only_grants(rule: &RawRule) -> bool {
    !rule.allow.is_empty()
        && rule.deny.is_empty()
        && rule.ask.is_empty()
        && rule.class.is_none()
        && !rule.deny_under_agents
}

/// The rules of `text` that [`revoke_rule`] takes out. An empty `text` is the defaults and has
/// none.
///
/// # Errors
///
/// What [`Policy::parse`] gives for `text`.
pub fn standing_rules(text: &str) -> Result<Vec<StandingRule>, PolicyError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    Policy::parse(text.as_bytes())?;
    let raw = parse_raw(text.as_bytes())?;
    Ok(raw
        .rule
        .iter()
        .enumerate()
        .filter(|(_, rule)| only_grants(rule))
        .filter_map(|(at, rule)| {
            Some(StandingRule {
                index: u32::try_from(at).ok()?,
                path: rule.path.clone(),
                allow: rule.allow.clone(),
                read_only: rule.read_only,
            })
        })
        .collect())
}

/// Whether `line` opens a `[[rule]]` table, and whether it opens any table.
fn header(line: &str) -> (bool, bool) {
    let trimmed = line.trim_start();
    let rule = trimmed
        .strip_prefix("[[")
        .and_then(|rest| rest.split_once("]]"))
        .is_some_and(|(name, after)| {
            name.trim() == "rule"
                && (after.trim().is_empty() || after.trim_start().starts_with('#'))
        });
    (rule, trimmed.starts_with('['))
}

/// The text of `old` without its rule number `index`, which must only grant. The result is read
/// again and must be the old policy minus that rule and nothing else, and a tightening, or
/// nothing is returned.
///
/// # Errors
///
/// [`RevokeError`].
pub fn revoke_rule(old: &str, index: u32) -> Result<String, RevokeError> {
    let raw = parse_raw(old.as_bytes()).map_err(RevokeError::Policy)?;
    let wanted = usize::try_from(index).map_err(|_| RevokeError::NotRevocable)?;
    if !raw.rule.get(wanted).is_some_and(only_grants) {
        return Err(RevokeError::NotRevocable);
    }
    let mut seen = 0_usize;
    let mut cutting = false;
    let mut kept = String::with_capacity(old.len());
    for line in old.split_inclusive('\n') {
        let (rule, any) = header(line);
        if any {
            cutting = false;
        }
        if rule {
            cutting = seen == wanted;
            seen += 1;
        }
        if !cutting {
            kept.push_str(line);
        }
    }
    let after = parse_raw(kept.as_bytes()).map_err(RevokeError::Policy)?;
    let mut expected = raw;
    expected.rule.remove(wanted);
    if after != expected {
        return Err(RevokeError::Text);
    }
    match classify_change(old.as_bytes(), kept.as_bytes()) {
        Ok(ChangeKind::Tightening) => Ok(kept),
        Ok(_) => Err(RevokeError::NotRevocable),
        Err(error) => Err(RevokeError::Policy(error)),
    }
}

/// What [`withdraw_program`] did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Withdrawn {
    /// The policy text without the program's standing approvals.
    pub text: String,
    /// How many rules were taken out.
    pub removed: u32,
    /// How many standing rules still name the program next to other programs: they are one
    /// grant for several, so a cut would take the others' too; they stay until a person edits
    /// them.
    pub shared: u32,
}

/// Whether `entry` of an allow list names the program with `reference` (`hash:<64 hex>`).
fn names(entry: &str, reference: &str) -> bool {
    entry.eq_ignore_ascii_case(reference)
}

/// The policy `old` without every standing approval that allows `program` and nobody else, each
/// cut by [`revoke_rule`], so the result is read again and is a tightening (A8: the revocation
/// of an emergency). Rules that hold more than a grant are never touched. A policy that does not
/// name the program gives `removed == 0` and the same text.
///
/// # Errors
///
/// [`RevokeError`].
pub fn withdraw_program(old: &str, program: &ExeHash) -> Result<Withdrawn, RevokeError> {
    let reference = format!(
        "hash:{}",
        program.as_bytes().iter().fold(String::new(), |mut hex, b| {
            use std::fmt::Write;
            let _ = write!(hex, "{b:02x}");
            hex
        })
    );
    let mut text = old.to_owned();
    let mut removed = 0_u32;
    loop {
        let rules = standing_rules(&text).map_err(RevokeError::Policy)?;
        let Some(own) = rules
            .iter()
            .find(|rule| rule.allow.iter().all(|entry| names(entry, &reference)))
        else {
            let shared = rules
                .iter()
                .filter(|rule| rule.allow.iter().any(|entry| names(entry, &reference)))
                .count();
            return Ok(Withdrawn {
                text,
                removed,
                shared: u32::try_from(shared).unwrap_or(u32::MAX),
            });
        };
        text = revoke_rule(&text, own.index)?;
        removed += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{ProgramKind, add_always_rule};

    fn hash(byte: u8) -> ExeHash {
        ExeHash::from_hex(&format!("{byte:02x}").repeat(32)).expect("hex")
    }

    fn two() -> String {
        let one = add_always_rule("", &hash(1), ProgramKind::Tool, b"src/a.rs", true).expect("one");
        add_always_rule(&one, &hash(2), ProgramKind::Tool, b"src/b.rs", false).expect("two")
    }

    #[test]
    fn the_rules_an_always_answer_wrote_are_listed_and_the_defaults_have_none() {
        assert_eq!(standing_rules(""), Ok(Vec::new()));
        let rules = standing_rules(&two()).expect("list");
        assert_eq!(rules.len(), 2);
        assert_eq!((rules[0].index, rules[0].path.as_str()), (0, "src/a.rs"));
        assert!(rules[0].read_only && !rules[1].read_only);
        assert!(rules[1].allow[0].starts_with("hash:0202"));
    }

    #[test]
    fn revoking_takes_out_that_rule_only_and_the_result_is_a_tightening() {
        let old = two();
        let new = revoke_rule(&old, 0).expect("revoked");
        assert!(!new.contains("src/a.rs") && new.contains("src/b.rs"));
        assert_eq!(
            classify_change(old.as_bytes(), new.as_bytes()),
            Ok(ChangeKind::Tightening)
        );
        // What is left is a policy of its own, whose only rule is now number 0.
        let rest = standing_rules(&new).expect("list");
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].path, "src/b.rs");
        let last = revoke_rule(&new, 0).expect("revoked");
        assert_eq!(standing_rules(&last).expect("list").len(), 0);
        // The old text is kept as written around the cut rule.
        assert!(new.starts_with("version = 1\n"));
    }

    #[test]
    fn a_number_that_is_not_a_rule_or_a_rule_that_is_more_than_a_grant_is_refused() {
        let old = two();
        assert_eq!(revoke_rule(&old, 2), Err(RevokeError::NotRevocable));
        assert_eq!(revoke_rule(&old, u32::MAX), Err(RevokeError::NotRevocable));
        let denying = format!("{old}\n[[rule]]\npath = \"x\"\ndeny = [\"**\"]\n");
        assert_eq!(revoke_rule(&denying, 2), Err(RevokeError::NotRevocable));
        let agents = format!(
            "{old}\n[[rule]]\npath = \"y\"\nallow = [\"hash:{}\"]\ndeny_under_agents = true\n",
            "01".repeat(32)
        );
        assert_eq!(revoke_rule(&agents, 2), Err(RevokeError::NotRevocable));
        assert!(
            standing_rules(&agents).expect("list").len() == 2,
            "a rule with an agent denial is not offered"
        );
        assert!(matches!(
            revoke_rule("version = 9\n", 0),
            Err(RevokeError::Policy(_))
        ));
    }

    #[test]
    fn a_header_with_odd_spacing_or_a_comment_is_still_the_rule_it_names() {
        let old = format!(
            "version = 1\n[[program]]\nref = \"hash:{h}\"\nkind = \"tool\"\n  [[ rule ]]  # mine\npath = \"p\"\nallow = [\"hash:{h}\"]\n[[rule]]\npath = \"q\"\nallow = [\"hash:{h}\"]\n",
            h = "01".repeat(32)
        );
        let new = revoke_rule(&old, 0).expect("revoked");
        assert!(!new.contains("\"p\"") && new.contains("\"q\""), "{new}");
        let both = revoke_rule(&new, 0).expect("revoked");
        assert_eq!(standing_rules(&both).expect("list").len(), 0);
    }

    #[test]
    fn a_rule_in_a_policy_with_agent_tables_is_cut_and_the_tables_stay() {
        let with_agent = format!(
            "{}\n[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\nallow = [\"src/**\"]\n",
            two()
        );
        let new = revoke_rule(&with_agent, 1).expect("revoked");
        assert!(new.contains("[[agent]]") && !new.contains("src/b.rs"));
        assert!(new.contains("src/a.rs"));
    }

    #[test]
    fn the_display_says_what_went_wrong() {
        assert!(
            RevokeError::NotRevocable
                .to_string()
                .contains("standing approval")
        );
        assert!(RevokeError::Text.to_string().contains("cut"));
        assert!(
            RevokeError::Policy(PolicyError::Syntax)
                .to_string()
                .contains("syntax")
        );
    }

    #[test]
    fn withdrawing_a_program_cuts_every_rule_that_allows_only_it_and_nothing_else() {
        let one = add_always_rule("", &hash(1), ProgramKind::Tool, b"src/a.rs", true).expect("one");
        let two =
            add_always_rule(&one, &hash(2), ProgramKind::Tool, b"src/b.rs", false).expect("two");
        let three =
            add_always_rule(&two, &hash(1), ProgramKind::Tool, b"src/c.rs", false).expect("three");
        let done = withdraw_program(&three, &hash(1)).expect("withdrawn");
        assert_eq!((done.removed, done.shared), (2, 0));
        assert!(!done.text.contains("src/a.rs") && !done.text.contains("src/c.rs"));
        assert!(
            done.text.contains("src/b.rs"),
            "another program keeps its rule"
        );
        assert_eq!(
            classify_change(three.as_bytes(), done.text.as_bytes()),
            Ok(ChangeKind::Tightening)
        );
        // A program the policy does not name changes nothing.
        let none = withdraw_program(&three, &hash(9)).expect("withdrawn");
        assert_eq!((none.removed, none.text.as_str()), (0, three.as_str()));
    }

    #[test]
    fn a_rule_shared_with_other_programs_and_a_denial_are_left_and_counted() {
        let shared = format!(
            "version = 1\n[[program]]\nref = \"hash:{a}\"\nkind = \"tool\"\n[[program]]\nref = \"hash:{b}\"\nkind = \"tool\"\n[[rule]]\npath = \"p\"\nallow = [\"hash:{a}\", \"hash:{b}\"]\n[[rule]]\npath = \"q\"\ndeny = [\"hash:{a}\"]\n",
            a = "01".repeat(32),
            b = "02".repeat(32)
        );
        let done = withdraw_program(&shared, &hash(1)).expect("withdrawn");
        assert_eq!((done.removed, done.shared), (0, 1));
        assert_eq!(done.text, shared);
        assert!(matches!(
            withdraw_program("version = 9\n", &hash(1)),
            Err(RevokeError::Policy(_))
        ));
    }
}

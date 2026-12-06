//! Whether a policy change loosens protection (A14, M-7).
//!
//! A change that adds a grant, removes a denial or lowers a class needs user presence; a change
//! that provably only removes grants or raises a class does not. When in doubt a change is a
//! loosening: the comparison is structural and conservative, never a proof about every request.

use std::collections::HashMap;

use crate::rules::policy::{RawPolicy, RawRule, parse_raw};
use crate::rules::{Policy, PolicyError};

/// What a change does to protection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ChangeKind {
    /// The two texts say the same.
    Unchanged,
    /// Only grants are removed, denials added or a class raised.
    Tightening,
    /// Anything else.
    Loosening,
}

/// Compares the policy text `old` with `new`. An empty `old` stands for the built-in defaults.
///
/// # Errors
///
/// What [`Policy::parse`](crate::rules::Policy::parse) gives for either text.
pub fn classify_change(old: &[u8], new: &[u8]) -> Result<ChangeKind, PolicyError> {
    let old_text: &[u8] = if old.is_empty() {
        b"version = 1\n"
    } else {
        old
    };
    // Both must compile: a text the engine refuses is no policy.
    Policy::parse(old_text)?;
    Policy::parse(new)?;
    let old = parse_raw(old_text)?;
    let new = parse_raw(new)?;
    if old == new {
        return Ok(ChangeKind::Unchanged);
    }
    Ok(if only_tightens(&old, &new) {
        ChangeKind::Tightening
    } else {
        ChangeKind::Loosening
    })
}

fn subset(inner: &[String], outer: &[String]) -> bool {
    inner.iter().all(|item| outer.contains(item))
}

/// The paths that occur once; `None` if a path is given twice.
fn by_path(rules: &[RawRule]) -> Option<HashMap<&str, &RawRule>> {
    let mut map = HashMap::new();
    for rule in rules {
        if map.insert(rule.path.as_str(), rule).is_some() {
            return None;
        }
    }
    Some(map)
}

fn secret(class: Option<&str>) -> bool {
    class == Some("secret")
}

fn only_tightens(old: &RawPolicy, new: &RawPolicy) -> bool {
    // Agent tables give a tree code access, so any change to them is a loosening.
    if old.agent != new.agent {
        return false;
    }
    // A pattern of shadow files only adds protection, so the list may grow and not shrink (A9).
    if !subset(&old.shadow, &new.shadow) {
        return false;
    }
    // Programs and profiles may only stay or go.
    if !new.program.iter().all(|p| old.program.contains(p))
        || !new.mcp.iter().all(|m| old.mcp.contains(m))
    {
        return false;
    }
    let (Some(old_rules), Some(new_rules)) = (by_path(&old.rule), by_path(&new.rule)) else {
        return false;
    };
    for (path, was) in &old_rules {
        match new_rules.get(path) {
            // A rule that goes may only have granted: a denial, an ask or a class that goes
            // loosens.
            None => {
                if !was.deny.is_empty()
                    || !was.ask.is_empty()
                    || was.class.is_some()
                    || was.deny_under_agents
                {
                    return false;
                }
            }
            Some(now) => {
                let class_ok = now.class == was.class || secret(now.class.as_deref());
                let ok = class_ok
                    && now.project == was.project
                    && (now.deny_under_agents || !was.deny_under_agents)
                    && (!now.editor_secrets || was.editor_secrets)
                    && (now.read_only || !was.read_only)
                    && (was.integrity.is_none() || now.integrity == was.integrity)
                    && subset(&now.allow, &was.allow)
                    && subset(&now.steering_write, &was.steering_write)
                    && subset(&was.deny, &now.deny)
                    && subset(&now.ask, &was.ask)
                    && subset(&was.ask, &now.ask);
                if !ok {
                    return false;
                }
            }
        }
    }
    // A new rule may only deny or make a path secret.
    new_rules.iter().all(|(path, now)| {
        old_rules.contains_key(path)
            || (now.allow.is_empty()
                && now.ask.is_empty()
                && now.steering_write.is_empty()
                && !now.editor_secrets
                && !now.read_only
                && (now.class.is_none() || secret(now.class.as_deref())))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "hash:1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "hash:2222222222222222222222222222222222222222222222222222222222222222";

    fn text(rules: &str) -> String {
        format!(
            "version = 1\n[[program]]\nref = \"{H1}\"\nkind = \"tool\"\n[[program]]\nref = \"{H2}\"\nkind = \"tool\"\n{rules}"
        )
    }

    fn kind(old: &str, new: &str) -> ChangeKind {
        classify_change(old.as_bytes(), new.as_bytes()).expect("both parse")
    }

    const A: &str = "[[rule]]\npath = \"a/**\"\nallow = [\"hash:1111111111111111111111111111111111111111111111111111111111111111\", \"hash:2222222222222222222222222222222222222222222222222222222222222222\"]\n";
    const A1: &str = "[[rule]]\npath = \"a/**\"\nallow = [\"hash:1111111111111111111111111111111111111111111111111111111111111111\"]\n";
    const B: &str = "[[rule]]\npath = \"b/**\"\nallow = [\"hash:1111111111111111111111111111111111111111111111111111111111111111\"]\n";

    #[test]
    fn the_same_text_is_unchanged_and_an_empty_old_is_the_defaults() {
        assert_eq!(kind(&text(A), &text(A)), ChangeKind::Unchanged);
        assert_eq!(kind("", "version = 1\n"), ChangeKind::Unchanged);
    }

    #[test]
    fn adding_a_grant_or_a_rule_with_a_grant_is_a_loosening() {
        assert_eq!(kind(&text(A1), &text(A)), ChangeKind::Loosening);
        assert_eq!(
            kind(&text(A), &text(&format!("{A}{B}"))),
            ChangeKind::Loosening
        );
        assert_eq!(kind("", &text(A)), ChangeKind::Loosening);
        // A new program entry alone grants nothing, but is not a removal either.
        assert_eq!(kind("", &text("")), ChangeKind::Loosening);
    }

    #[test]
    fn removing_grants_or_rules_that_only_grant_is_a_tightening() {
        assert_eq!(kind(&text(A), &text(A1)), ChangeKind::Tightening);
        assert_eq!(
            kind(&text(&format!("{A}{B}")), &text(A)),
            ChangeKind::Tightening
        );
        assert_eq!(kind(&text(A), &text("")), ChangeKind::Tightening);
    }

    #[test]
    fn removing_a_denial_or_an_ask_or_a_class_is_a_loosening() {
        let deny = format!("[[rule]]\npath = \"d/**\"\ndeny = [\"{H1}\"]\n");
        let ask = format!("[[rule]]\npath = \"d/**\"\nask = [\"{H1}\"]\n");
        let secret = "[[rule]]\npath = \"d/**\"\nclass = \"secret\"\n";
        for rule in [deny.as_str(), ask.as_str(), secret] {
            assert_eq!(
                kind(&text(rule), &text("")),
                ChangeKind::Loosening,
                "{rule}"
            );
        }
        let two = format!("[[rule]]\npath = \"d/**\"\ndeny = [\"{H1}\", \"{H2}\"]\n");
        assert_eq!(kind(&text(&two), &text(&deny)), ChangeKind::Loosening);
    }

    #[test]
    fn adding_a_denial_or_a_secret_class_is_a_tightening_and_adding_an_ask_is_not() {
        let deny = format!("[[rule]]\npath = \"d/**\"\ndeny = [\"{H1}\"]\n");
        let secret = "[[rule]]\npath = \"d/**\"\nclass = \"secret\"\n";
        let ordinary = "[[rule]]\npath = \"d/**\"\nclass = \"ordinary\"\n";
        let ask = format!("[[rule]]\npath = \"d/**\"\nask = [\"{H1}\"]\n");
        assert_eq!(
            kind(&text(A), &text(&format!("{A}{deny}"))),
            ChangeKind::Tightening
        );
        assert_eq!(
            kind(&text(A), &text(&format!("{A}{secret}"))),
            ChangeKind::Tightening
        );
        // A lower class, an ask over a denial further up, and a project change are loosenings.
        assert_eq!(
            kind(&text(A), &text(&format!("{A}{ordinary}"))),
            ChangeKind::Loosening
        );
        assert_eq!(
            kind(&text(A), &text(&format!("{A}{ask}"))),
            ChangeKind::Loosening
        );
        let project_a = A.replace("allow", "project = \"a\"\nallow");
        assert_eq!(kind(&text(A), &text(&project_a)), ChangeKind::Loosening);
        assert_eq!(kind(&text(&project_a), &text(A)), ChangeKind::Loosening);
    }

    #[test]
    fn a_class_raised_on_an_existing_rule_is_a_tightening_and_lowered_is_not() {
        let ordinary = "[[rule]]\npath = \"d/**\"\nclass = \"ordinary\"\n";
        let secret = "[[rule]]\npath = \"d/**\"\nclass = \"secret\"\n";
        assert_eq!(kind(&text(ordinary), &text(secret)), ChangeKind::Tightening);
        assert_eq!(kind(&text(secret), &text(ordinary)), ChangeKind::Loosening);
    }

    #[test]
    fn steering_write_and_editor_secrets_follow_the_same_direction() {
        let sw = format!("[[rule]]\npath = \"s/**\"\nsteering_write = [\"{H1}\"]\n");
        let es = "[[rule]]\npath = \"s/**\"\neditor_secrets = true\n";
        assert_eq!(kind(&text(&sw), &text("")), ChangeKind::Tightening);
        assert_eq!(kind(&text(""), &text(&sw)), ChangeKind::Loosening);
        assert_eq!(kind(&text(es), &text("")), ChangeKind::Tightening);
        assert_eq!(kind(&text(""), &text(es)), ChangeKind::Loosening);
    }

    #[test]
    fn a_path_given_twice_and_any_program_change_are_loosenings_unless_the_text_is_the_same() {
        let twice = format!("{A1}{A1}");
        assert_eq!(kind(&text(&twice), &text(&twice)), ChangeKind::Unchanged);
        assert_eq!(kind(&text(&twice), &text(A1)), ChangeKind::Loosening);
        let interpreter = text(A1).replace("kind = \"tool\"", "kind = \"interpreter\"");
        assert_eq!(kind(&text(A1), &interpreter), ChangeKind::Loosening);
    }

    #[test]
    fn a_text_that_does_not_parse_is_an_error_not_a_tightening() {
        assert!(classify_change(b"version = 1\n", b"version = 2\n").is_err());
        assert!(classify_change(b"nonsense", b"version = 1\n").is_err());
        assert!(classify_change(b"version = 1\n", &[0xff]).is_err());
    }

    #[test]
    fn mcp_profiles_only_ever_shrink_in_a_tightening() {
        let mcp = "[[mcp]]\nname = \"m\"\nprogram = \"hash:1111111111111111111111111111111111111111111111111111111111111111\"\nsecrets = [\"x/.token\"]\n";
        assert_eq!(kind(&text(mcp), &text("")), ChangeKind::Tightening);
        assert_eq!(kind(&text(""), &text(mcp)), ChangeKind::Loosening);
        assert_eq!(kind(&text(mcp), &text(mcp)), ChangeKind::Unchanged);
    }

    #[test]
    fn making_a_grant_read_only_tightens_and_dropping_it_loosens() {
        let wide = text(A1);
        let narrow = text(&format!("{A1}read_only = true\n"));
        assert_eq!(kind(&wide, &narrow), ChangeKind::Tightening);
        assert_eq!(kind(&narrow, &wide), ChangeKind::Loosening);
        assert_eq!(kind("", &narrow), ChangeKind::Loosening);
    }

    #[test]
    fn an_agent_table_that_comes_or_changes_is_a_loosening() {
        // A profile with an allow list gives a tree code access (U1), so the comparison must not
        // skip the tables; any change to them is a loosening, never a proof of less access.
        let agent =
            "[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\nallow = [\"src/**\"]\n";
        let deny_only =
            "[[agent]]\nname = \"mine\"\nmatch_ancestor = [\"mine\"]\ndeny = [\"**/.env*\"]\n";
        assert_eq!(kind(&text(""), &text(agent)), ChangeKind::Loosening);
        assert_eq!(kind(&text(agent), &text(deny_only)), ChangeKind::Loosening);
        assert_eq!(kind(&text(agent), &text("")), ChangeKind::Loosening);
        assert_eq!(kind(&text(agent), &text(agent)), ChangeKind::Unchanged);
    }

    #[test]
    fn an_agent_denial_that_goes_or_is_dropped_from_a_rule_is_a_loosening() {
        // `deny_under_agents` keeps agents out of a rule's paths (M-4), so the comparison must
        // look at it as it looks at `deny`.
        let with = "[[rule]]\npath = \"a/**\"\nallow = [\"hash:1111111111111111111111111111111111111111111111111111111111111111\"]\ndeny_under_agents = true\n";
        let without = "[[rule]]\npath = \"a/**\"\nallow = [\"hash:1111111111111111111111111111111111111111111111111111111111111111\"]\n";
        assert_eq!(kind(&text(with), &text(without)), ChangeKind::Loosening);
        assert_eq!(kind(&text(with), &text("")), ChangeKind::Loosening);
        assert_eq!(kind(&text(without), &text(with)), ChangeKind::Tightening);
    }

    #[test]
    fn requiring_integrity_tightens_and_dropping_or_changing_it_loosens() {
        let plain = text(A1);
        let verity = text(&format!("{A1}integrity = \"verity\"\n"));
        let ima = text(&format!("{A1}integrity = \"ima\"\n"));
        assert_eq!(kind(&plain, &verity), ChangeKind::Tightening);
        assert_eq!(kind(&verity, &plain), ChangeKind::Loosening);
        assert_eq!(kind(&verity, &ima), ChangeKind::Loosening);
    }
}

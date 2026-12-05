//! One agent profile: what it matches and which paths it names (M-4).

use serde::Deserialize;

use crate::identity::{ENV_MARKERS, ExeHash};
use crate::rules::Pattern;

/// The most profiles a policy may declare.
pub const MAX_AGENT_PROFILES: usize = 64;
/// The most entries in one `match_*` list of a profile.
pub const MAX_AGENT_MATCHES: usize = 16;
/// The longest agent name, in bytes.
pub const MAX_AGENT_NAME: usize = 64;
/// The longest entry of a `match_*` list, in bytes.
const MAX_MATCH_LEN: usize = 256;

/// An `[[agent]]` table before it is checked.
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RawAgent {
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) match_ancestor: Vec<String>,
    #[serde(default)]
    pub(crate) match_script: Vec<String>,
    #[serde(default)]
    pub(crate) match_env: Vec<String>,
    #[serde(default)]
    pub(crate) deny: Vec<String>,
    #[serde(default)]
    pub(crate) allow: Vec<String>,
}

/// A compiled profile: what makes a process part of this agent and which paths the tree is
/// denied or given.
#[derive(Debug)]
pub struct AgentProfile {
    pub(crate) name: String,
    /// File names, lower case.
    pub(crate) names: Vec<Vec<u8>>,
    /// Runs of path components of the executable, lower case.
    pub(crate) exe_parts: Vec<Vec<Vec<u8>>>,
    /// Runs of path components of an interpreter's argument, lower case.
    pub(crate) script_parts: Vec<Vec<Vec<u8>>>,
    pub(crate) hashes: Vec<ExeHash>,
    pub(crate) markers: Vec<&'static str>,
    pub(crate) deny: Vec<Pattern>,
    pub(crate) allow: Vec<Pattern>,
}

/// Whether `name` is a name an agent profile may have, and so one `crypthix agent run` may start:
/// lower-case letters, digits, `_` and `-`, at most [`MAX_AGENT_NAME`] bytes, not starting with
/// `-`. The launcher puts the name in a control group's name and the matcher reads it back from
/// there, so both use this one rule.
#[must_use]
pub fn is_agent_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_AGENT_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && !name.starts_with('-')
}

/// A run of path components, lower case, from `a/b/c`: no empty, `.` or `..` component and no
/// leading slash.
fn parts(text: &str) -> Option<Vec<Vec<u8>>> {
    if text.is_empty() || text.len() > MAX_MATCH_LEN || text.starts_with('/') {
        return None;
    }
    text.split('/')
        .map(|part| {
            let bad = part.is_empty()
                || part == "."
                || part == ".."
                || part.chars().any(char::is_control);
            (!bad).then(|| part.to_ascii_lowercase().into_bytes())
        })
        .collect()
}

impl AgentProfile {
    /// The name of the profile.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// A built-in profile from its tables. The tables are fixed text, so a bad entry is a bug
    /// that the tests of `builtin` catch; here it is left out.
    pub(crate) fn built_in(
        name: &str,
        names: &[&str],
        exe_parts: &[&str],
        script_parts: &[&str],
        markers: &[&'static str],
        allow: &[&str],
    ) -> Self {
        let mut profile = Self::empty(name);
        profile.names = names
            .iter()
            .map(|n| n.to_ascii_lowercase().into_bytes())
            .collect();
        profile.exe_parts = exe_parts.iter().filter_map(|p| parts(p)).collect();
        profile.script_parts = script_parts.iter().filter_map(|p| parts(p)).collect();
        profile.markers = markers.to_vec();
        profile.allow = allow
            .iter()
            .filter_map(|p| Pattern::parse(p).ok())
            .collect();
        profile
    }

    /// Compiles an `[[agent]]` table: at least one thing to match, every entry valid, a marker
    /// only from [`ENV_MARKERS`] (the resolver reads no other).
    ///
    /// # Errors
    ///
    /// `()` for the first entry that is not valid; the caller names the table.
    pub(crate) fn compile(raw: &RawAgent) -> Result<Self, ()> {
        let name_ok = is_agent_name(&raw.name);
        let lists = [
            &raw.match_ancestor,
            &raw.match_script,
            &raw.match_env,
            &raw.deny,
            &raw.allow,
        ];
        if !name_ok || lists.iter().any(|list| list.len() > MAX_AGENT_MATCHES) {
            return Err(());
        }
        let mut profile = Self::empty(&raw.name);
        for entry in &raw.match_ancestor {
            if let Some(digits) = entry.strip_prefix("hash:") {
                profile.hashes.push(ExeHash::from_hex(digits).ok_or(())?);
            } else if entry.contains('/') {
                profile.exe_parts.push(parts(entry).ok_or(())?);
            } else {
                let mut one = parts(entry).ok_or(())?;
                profile.names.push(one.pop().ok_or(())?);
            }
        }
        for entry in &raw.match_script {
            profile.script_parts.push(parts(entry).ok_or(())?);
        }
        for entry in &raw.match_env {
            let marker = ENV_MARKERS.iter().find(|m| **m == entry).ok_or(())?;
            profile.markers.push(marker);
        }
        for entry in &raw.deny {
            profile.deny.push(Pattern::parse(entry).map_err(|_| ())?);
        }
        for entry in &raw.allow {
            profile.allow.push(Pattern::parse(entry).map_err(|_| ())?);
        }
        let any = !(profile.names.is_empty()
            && profile.exe_parts.is_empty()
            && profile.script_parts.is_empty()
            && profile.hashes.is_empty()
            && profile.markers.is_empty());
        if any { Ok(profile) } else { Err(()) }
    }

    pub(crate) fn empty(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            names: Vec::new(),
            exe_parts: Vec::new(),
            script_parts: Vec::new(),
            hashes: Vec::new(),
            markers: Vec::new(),
            deny: Vec::new(),
            allow: Vec::new(),
        }
    }
}

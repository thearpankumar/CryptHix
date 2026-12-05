//! The details of approvals, policy changes and deny summaries (A3, A4, A14, M-31).
//!
//! Nothing here holds a plaintext path or a file name (FS-84): programs, paths and process trees
//! are named by hashes, which only an entry's sealed body shows.

use crypthix_types::cbor::{Decoder, Document, Encoder, Limits, MapWriter};
use crypthix_types::format_error::FormatError;

use crate::kind::{KIND_APPROVAL, KIND_GUARD_ALERT, KIND_POLICY_CHANGE};

/// The most process-tree members a deny summary names.
pub const MAX_TREE: usize = 16;

/// An action that weakens protection or opens a way past a check (A14).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ProtectedAction {
    /// A policy change that adds a grant or lowers a class.
    PolicyLoosen,
    /// A policy change that only removes grants or raises a class: no presence needed.
    PolicyTighten,
    /// An "always" answer to a prompt, which writes a rule.
    AlwaysApproval,
    /// Opening the embedded queue past a replay mark that does not verify (R-31 (8)).
    RetrustQueue,
    /// Unfreezing the vault (defined; nothing produces it yet).
    Unfreeze,
    /// Deleting a snapshot (defined; nothing produces it yet).
    DeleteSnapshot,
    /// Adding a device (defined; nothing produces it yet).
    AddDevice,
    /// Disabling the guard (defined; nothing produces it yet).
    DisableGuard,
    /// An "once" answer to a prompt: one access, no rule, no presence.
    OnceApproval,
}

impl ProtectedAction {
    /// Every kind, in code order.
    pub const ALL: [Self; 9] = [
        Self::PolicyLoosen,
        Self::PolicyTighten,
        Self::AlwaysApproval,
        Self::RetrustQueue,
        Self::Unfreeze,
        Self::DeleteSnapshot,
        Self::AddDevice,
        Self::DisableGuard,
        Self::OnceApproval,
    ];

    /// The code in a log entry and on the API.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::PolicyLoosen => 1,
            Self::PolicyTighten => 2,
            Self::AlwaysApproval => 3,
            Self::RetrustQueue => 4,
            Self::Unfreeze => 5,
            Self::DeleteSnapshot => 6,
            Self::AddDevice => 7,
            Self::DisableGuard => 8,
            Self::OnceApproval => 9,
        }
    }

    /// The action of a code.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.code() == code)
    }

    /// Whether the action needs user presence: every action but a tightening and an answer of
    /// "once", which loosens nothing that lasts.
    #[must_use]
    pub const fn requires_presence(self) -> bool {
        !matches!(self, Self::PolicyTighten | Self::OnceApproval)
    }

    /// The name used in the log and on the command line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PolicyLoosen => "policy-loosen",
            Self::PolicyTighten => "policy-tighten",
            Self::AlwaysApproval => "always-approval",
            Self::RetrustQueue => "retrust-queue",
            Self::Unfreeze => "unfreeze",
            Self::DeleteSnapshot => "delete-snapshot",
            Self::AddDevice => "add-device",
            Self::DisableGuard => "disable-guard",
            Self::OnceApproval => "once-approval",
        }
    }
}

/// How the user was shown to be present (M-5, M-31).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Presence {
    /// None: only for a tightening.
    None,
    /// The vault passphrase, checked against the unlock path.
    Passphrase,
    /// An operating-system authentication through polkit.
    Polkit,
}

impl Presence {
    /// The code in a log entry.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Passphrase => 1,
            Self::Polkit => 2,
        }
    }

    /// The method of a code.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Passphrase),
            2 => Some(Self::Polkit),
            _ => None,
        }
    }

    /// The name shown in a list.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Passphrase => "passphrase",
            Self::Polkit => "polkit",
        }
    }
}

/// The answer to a prompt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    /// Allow once.
    Once,
    /// Allow always.
    Always,
    /// Deny.
    Deny,
}

impl Answer {
    /// The code in a log entry.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Once => 1,
            Self::Always => 2,
            Self::Deny => 3,
        }
    }

    /// The answer of a code.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Once),
            2 => Some(Self::Always),
            3 => Some(Self::Deny),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Always => "always",
            Self::Deny => "deny",
        }
    }
}

/// An approval (kind 18) or a policy change (kind 15), signed with the approving identity and
/// the presence method (M-31).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AdminRecord {
    /// What was done.
    pub action: ProtectedAction,
    /// The answer, for an approval.
    pub answer: Option<Answer>,
    /// How presence was shown.
    pub presence: Presence,
    /// The user ID of the approving caller.
    pub approver_uid: u32,
    /// The hash of the approving caller's executable.
    pub approver_program: [u8; 32],
    /// The hash of the program the approval is about.
    pub subject_program: Option<[u8; 32]>,
    /// The hash of the path the approval is about.
    pub subject_path: Option<[u8; 32]>,
    /// The operation code of the approval.
    pub operation: Option<u8>,
    /// The hash of the policy text after the change.
    pub policy: Option<[u8; 32]>,
    /// The hash of the policy text before it.
    pub previous_policy: Option<[u8; 32]>,
}

fn put_bytes(map: &mut MapWriter, key: i32, value: Option<[u8; 32]>) -> Result<(), FormatError> {
    if let Some(value) = value {
        map.entry(key, |e| {
            e.bytes(&value);
            Ok(())
        })?;
    }
    Ok(())
}

fn put_uint(map: &mut MapWriter, key: i32, value: u64) -> Result<(), FormatError> {
    map.entry(key, |e| {
        e.uint(value);
        Ok(())
    })
}

impl AdminRecord {
    /// The details: `{-1 action, -2 presence, -3 uid, -4 approver, [-5 answer, -6 program,
    /// -7 path, -8 operation, -9 policy, -10 previous]}`.
    ///
    /// # Errors
    ///
    /// `Limit` if the encoding fails (never for these values).
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            put_uint(map, -1, u64::from(self.action.code()))?;
            put_uint(map, -2, u64::from(self.presence.code()))?;
            put_uint(map, -3, u64::from(self.approver_uid))?;
            put_bytes(map, -4, Some(self.approver_program))?;
            if let Some(answer) = self.answer {
                put_uint(map, -5, u64::from(answer.code()))?;
            }
            put_bytes(map, -6, self.subject_program)?;
            put_bytes(map, -7, self.subject_path)?;
            if let Some(op) = self.operation {
                put_uint(map, -8, u64::from(op))?;
            }
            put_bytes(map, -9, self.policy)?;
            put_bytes(map, -10, self.previous_policy)
        })?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// Reads details written by [`encode`](Self::encode).
    ///
    /// # Errors
    ///
    /// `Schema` for a missing or mistyped key or an unknown code.
    pub fn decode(details: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(details, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        let small = |d: Decoder<'_>| -> Result<u8, FormatError> {
            u8::try_from(d.uint()?).map_err(|_| FormatError::Schema)
        };
        let action =
            ProtectedAction::from_code(small(map.required(-1)?)?).ok_or(FormatError::Schema)?;
        let presence = Presence::from_code(small(map.required(-2)?)?).ok_or(FormatError::Schema)?;
        let approver_uid =
            u32::try_from(map.required(-3)?.uint()?).map_err(|_| FormatError::Schema)?;
        let approver_program = map.required(-4)?.bytes_exact::<32>()?;
        let answer = match map.optional(-5)? {
            Some(d) => Some(Answer::from_code(small(d)?).ok_or(FormatError::Schema)?),
            None => None,
        };
        let mut hash = |key| -> Result<Option<[u8; 32]>, FormatError> {
            map.optional(key)?
                .map(|d| d.bytes_exact::<32>())
                .transpose()
        };
        let subject_program = hash(-6)?;
        let subject_path = hash(-7)?;
        let policy_after = hash(-9)?;
        let policy_before = hash(-10)?;
        let operation = map.optional(-8)?.map(small).transpose()?;
        // An unknown critical key is refused (FS-09, FS-20); an unknown non-critical one is not.
        let _ignored = map.finish()?;
        Ok(Self {
            action,
            answer,
            presence,
            approver_uid,
            approver_program,
            subject_program,
            subject_path,
            operation,
            policy: policy_after,
            previous_policy: policy_before,
        })
    }
}

/// A deny summary (kind 8, subtype 1): "`count` denials of `program` on `path` between `since`
/// and `until`", with the process tree of the first (A4, M-31).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DenySummary {
    /// Hash of the denied program's executable.
    pub program: [u8; 32],
    /// Hash of the path.
    pub path: [u8; 32],
    /// Operation code.
    pub operation: u8,
    /// How many denials the entry stands for.
    pub count: u64,
    /// Unix seconds of the first.
    pub since: u64,
    /// Unix seconds of the last.
    pub until: u64,
    /// Executable hashes of the ancestors of the first denial, nearest first, at most
    /// [`MAX_TREE`].
    pub tree: Vec<[u8; 32]>,
}

impl DenySummary {
    /// The details: `{-1 1, -2 program, -3 path, -4 operation, -5 count, -6 since, -7 until,
    /// -8 [tree]}`.
    ///
    /// # Errors
    ///
    /// `Limit` for a tree over [`MAX_TREE`].
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        if self.tree.len() > MAX_TREE {
            return Err(FormatError::Limit);
        }
        let mut encoder = Encoder::new();
        encoder.map(|map| {
            put_uint(map, -1, 1)?;
            put_bytes(map, -2, Some(self.program))?;
            put_bytes(map, -3, Some(self.path))?;
            put_uint(map, -4, u64::from(self.operation))?;
            put_uint(map, -5, self.count)?;
            put_uint(map, -6, self.since)?;
            put_uint(map, -7, self.until)?;
            map.entry(-8, |e| {
                e.array(|items| {
                    for hash in &self.tree {
                        items.bytes(hash);
                    }
                    Ok(())
                })
            })
        })?;
        encoder.finish(&Limits::FORMAT_0)
    }

    /// Reads details written by [`encode`](Self::encode).
    ///
    /// # Errors
    ///
    /// `Schema` for a missing or mistyped key, `Limit` for a tree over [`MAX_TREE`].
    pub fn decode(details: &[u8]) -> Result<Self, FormatError> {
        let document = Document::parse(details, &Limits::FORMAT_0)?;
        let mut map = document.root().map()?;
        if map.required(-1)?.uint()? != 1 {
            return Err(FormatError::Schema);
        }
        let program = map.required(-2)?.bytes_exact::<32>()?;
        let path = map.required(-3)?.bytes_exact::<32>()?;
        let operation = u8::try_from(map.required(-4)?.uint()?).map_err(|_| FormatError::Schema)?;
        let count = map.required(-5)?.uint()?;
        let since = map.required(-6)?.uint()?;
        let until = map.required(-7)?.uint()?;
        let mut tree = Vec::new();
        for item in map.required(-8)?.array()? {
            if tree.len() == MAX_TREE {
                return Err(FormatError::Limit);
            }
            tree.push(item?.bytes_exact::<32>()?);
        }
        let _ignored = map.finish()?;
        Ok(Self {
            program,
            path,
            operation,
            count,
            since,
            until,
            tree,
        })
    }
}

fn short(hash: &[u8; 32]) -> String {
    use std::fmt::Write;
    hash[..6].iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// One line for a list, or `None` if `kind`'s details are not of this module's forms.
///
/// The line starts with the name of the entry's kind and never with a name that the details
/// pick: only an entry of the protected kinds (approvals and policy changes) reads as one, so an
/// entry of the ordinary quota, whatever it holds, cannot pass for a signed approval (M-31).
#[must_use]
pub fn describe_admin(kind: u64, details: &[u8]) -> Option<String> {
    use std::fmt::Write;
    match kind {
        KIND_APPROVAL | KIND_POLICY_CHANGE | KIND_GUARD_ALERT => {
            if kind == KIND_GUARD_ALERT
                && let Ok(d) = DenySummary::decode(details)
            {
                return Some(format!(
                    "{} denials of program {} on path {} from {} to {}",
                    d.count,
                    short(&d.program),
                    short(&d.path),
                    d.since,
                    d.until
                ));
            }
            let r = AdminRecord::decode(details).ok()?;
            let mut line = format!(
                "{} {} by uid {} program {} presence {}",
                if kind == KIND_POLICY_CHANGE {
                    "PolicyChange"
                } else if kind == KIND_APPROVAL {
                    "Approval"
                } else {
                    "GuardAlert"
                },
                r.action.name(),
                r.approver_uid,
                short(&r.approver_program),
                r.presence.name()
            );
            if let Some(answer) = r.answer {
                let _ = write!(line, " answer {}", answer.name());
            }
            if let Some(p) = r.subject_program {
                let _ = write!(line, " for program {}", short(&p));
            }
            if let Some(p) = r.policy {
                let _ = write!(line, " policy {}", short(&p));
            }
            Some(line)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> AdminRecord {
        AdminRecord {
            action: ProtectedAction::AlwaysApproval,
            answer: Some(Answer::Always),
            presence: Presence::Passphrase,
            approver_uid: 1000,
            approver_program: [1; 32],
            subject_program: Some([2; 32]),
            subject_path: Some([3; 32]),
            operation: Some(3),
            policy: Some([4; 32]),
            previous_policy: None,
        }
    }

    #[test]
    fn a_record_round_trips_and_names_no_path() {
        let bytes = record().encode().expect("encodes");
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), record());
        let line = describe_admin(KIND_APPROVAL, &bytes).expect("described");
        assert!(
            line.starts_with("Approval always-approval by uid 1000"),
            "{line}"
        );
        assert!(line.contains("presence passphrase") && line.contains("answer always"));
        let line = describe_admin(KIND_POLICY_CHANGE, &bytes).expect("described");
        assert!(line.starts_with("PolicyChange"), "{line}");
    }

    #[test]
    fn a_record_with_an_unknown_code_or_a_missing_approver_is_schema() {
        let mut bad = record();
        bad.approver_uid = 1;
        let mut bytes = bad.encode().expect("encodes");
        // Key -1 holds the action code at bytes[2]; 0x0a is no action.
        assert_eq!(bytes[1], 0x20);
        bytes[2] = 10;
        assert_eq!(AdminRecord::decode(&bytes), Err(FormatError::Schema));
        assert_eq!(AdminRecord::decode(&[0xa0]), Err(FormatError::Schema));
        assert!(describe_admin(KIND_APPROVAL, &[0xa0]).is_none());
    }

    #[test]
    fn only_a_tightening_and_a_once_answer_need_no_presence() {
        for action in ProtectedAction::ALL {
            assert_eq!(
                action.requires_presence(),
                !matches!(
                    action,
                    ProtectedAction::PolicyTighten | ProtectedAction::OnceApproval
                )
            );
            assert_eq!(ProtectedAction::from_code(action.code()), Some(action));
        }
        assert_eq!(ProtectedAction::from_code(0), None);
        assert_eq!(ProtectedAction::from_code(10), None);
        // Every future kind is defined here with its own distinct code.
        let mut codes: Vec<u8> = ProtectedAction::ALL.iter().map(|a| a.code()).collect();
        codes.dedup();
        assert_eq!(codes.len(), 9);
    }

    #[test]
    fn a_refused_attempt_is_an_admin_record_in_a_guard_alert_and_a_summary_is_not_confused_with_it()
    {
        let mut attempt = record();
        attempt.presence = Presence::None;
        attempt.answer = None;
        let bytes = attempt.encode().expect("encodes");
        let line = describe_admin(KIND_GUARD_ALERT, &bytes).expect("described");
        assert!(
            line.starts_with("GuardAlert always-approval by uid 1000"),
            "{line}"
        );
        let summary = DenySummary {
            program: [5; 32],
            path: [6; 32],
            operation: 3,
            count: 4,
            since: 1,
            until: 2,
            tree: Vec::new(),
        }
        .encode()
        .expect("encodes");
        assert!(
            describe_admin(KIND_GUARD_ALERT, &summary)
                .expect("described")
                .starts_with("4 denials")
        );
    }

    #[test]
    fn a_guard_alert_never_reads_as_an_approval_whatever_its_details_hold() {
        // F-116, M-31: the label comes from the kind alone.
        let mut once = record();
        once.action = ProtectedAction::OnceApproval;
        once.answer = Some(Answer::Once);
        once.presence = Presence::None;
        let line =
            describe_admin(KIND_GUARD_ALERT, &once.encode().expect("encodes")).expect("described");
        assert!(
            line.starts_with("GuardAlert once-approval by uid 1000")
                && line.contains("answer once"),
            "{line}"
        );
        // Even details of an always answer with presence, in the ordinary kind.
        let line = describe_admin(KIND_GUARD_ALERT, &record().encode().expect("encodes"))
            .expect("described");
        assert!(line.starts_with("GuardAlert "), "{line}");
        assert!(!line.starts_with("Approval"), "{line}");
    }

    #[test]
    fn a_deny_summary_round_trips_and_its_tree_is_bounded() {
        let mut s = DenySummary {
            program: [5; 32],
            path: [6; 32],
            operation: 3,
            count: 10_000,
            since: 10,
            until: 70,
            tree: vec![[7; 32]; MAX_TREE],
        };
        let bytes = s.encode().expect("encodes");
        assert_eq!(DenySummary::decode(&bytes).expect("decodes"), s);
        let line = describe_admin(KIND_GUARD_ALERT, &bytes).expect("described");
        assert!(
            line.starts_with("10000 denials of program 050505050505"),
            "{line}"
        );
        s.tree.push([8; 32]);
        assert_eq!(s.encode(), Err(FormatError::Limit));
    }

    #[test]
    fn a_deny_summary_is_in_the_ordinary_class_and_approvals_in_the_protected_one() {
        use crate::kind::{Class, class_of};
        assert_eq!(class_of(KIND_GUARD_ALERT), Class::Ordinary);
        assert_eq!(class_of(KIND_APPROVAL), Class::Protected);
        assert_eq!(class_of(KIND_POLICY_CHANGE), Class::Protected);
    }

    /// `bytes` (a map of fewer than 24 entries) with the pair `key value` added: at the front
    /// for a non-negative key, which sorts first, at the end for the next negative one.
    fn with_pair(bytes: &[u8], front: bool, key: u8, value: u8) -> Vec<u8> {
        assert!(
            bytes[0] & 0xe0 == 0xa0 && bytes[0] & 0x1f < 23,
            "a short map"
        );
        let mut out = vec![bytes[0] + 1];
        if front {
            out.extend_from_slice(&[key, value]);
            out.extend_from_slice(&bytes[1..]);
        } else {
            out.extend_from_slice(&bytes[1..]);
            out.extend_from_slice(&[key, value]);
        }
        out
    }

    #[test]
    fn an_unknown_critical_key_is_refused_and_an_unknown_ordinary_one_is_ignored() {
        // FS-09, FS-20: -11 is one past the last key of a record, -9 one past a summary's.
        let bytes = record().encode().expect("encodes");
        assert_eq!(
            AdminRecord::decode(&with_pair(&bytes, false, 0x2a, 1)),
            Err(FormatError::UnknownCritical)
        );
        assert_eq!(
            AdminRecord::decode(&with_pair(&bytes, true, 0x0b, 1)).expect("ignored"),
            record()
        );
        let summary = DenySummary {
            program: [5; 32],
            path: [6; 32],
            operation: 3,
            count: 4,
            since: 1,
            until: 2,
            tree: Vec::new(),
        };
        let bytes = summary.encode().expect("encodes");
        assert_eq!(
            DenySummary::decode(&with_pair(&bytes, false, 0x28, 1)),
            Err(FormatError::UnknownCritical)
        );
        assert_eq!(
            DenySummary::decode(&with_pair(&bytes, true, 0x0b, 1)).expect("ignored"),
            summary
        );
        // A line of a list never shows what does not decode.
        assert!(describe_admin(KIND_GUARD_ALERT, &with_pair(&bytes, false, 0x28, 1)).is_none());
    }

    #[test]
    fn a_summary_tree_of_the_limit_is_read_and_one_over_is_refused() {
        let at = |n: usize| {
            let mut bytes = DenySummary {
                program: [5; 32],
                path: [6; 32],
                operation: 3,
                count: 1,
                since: 1,
                until: 2,
                tree: vec![[7; 32]; MAX_TREE],
            }
            .encode()
            .expect("encodes");
            // Rebuild the array with n members: the array head is the byte before the members.
            let head = bytes.len() - MAX_TREE * 34 - 1;
            assert_eq!(bytes[head], 0x80 | u8::try_from(MAX_TREE).expect("small"));
            bytes.truncate(head);
            bytes.push(0x80 | u8::try_from(n).expect("small"));
            for _ in 0..n {
                bytes.extend_from_slice(&[0x58, 0x20]);
                bytes.extend_from_slice(&[7; 32]);
            }
            bytes
        };
        assert_eq!(
            DenySummary::decode(&at(MAX_TREE))
                .expect("at the limit")
                .tree
                .len(),
            MAX_TREE
        );
        assert_eq!(
            DenySummary::decode(&at(MAX_TREE + 1)),
            Err(FormatError::Limit)
        );
    }
}

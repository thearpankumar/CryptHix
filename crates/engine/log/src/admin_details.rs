//! The details of approvals, policy changes and deny summaries (A3, A4, A14, M-31).
//!
//! Nothing here holds a plaintext path or a file name (FS-84): programs, paths and process trees
//! are named by hashes, which only an entry's sealed body shows.

use crypthix_types::cbor::{Decoder, Document, Encoder, Limits, MapWriter};
use crypthix_types::format_error::FormatError;

use crate::kind::{KIND_APPROVAL, KIND_GUARD_ALERT, KIND_POLICY_CHANGE};

/// The most process-tree members a deny summary names.
pub const MAX_TREE: usize = 16;
/// The most projects a taint record names; one more is recorded as the whole vault.
pub const MAX_TAINT_PROJECTS: usize = 16;
/// The most directory tags in the chain that names one project.
pub const MAX_TAINT_DEPTH: usize = 4;

/// The projects that hold changes an agent tree made and nobody reviewed (M-24): for each, the
/// tagged hashes of its directory prefixes, shortest first, so that a path inside it or above it
/// can be told from the hashes alone (FS-84: no path is stored).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct TaintSet {
    /// Every project: the agent wrote more places than a record can name.
    pub all: bool,
    /// The chains of the named projects, at most [`MAX_TAINT_PROJECTS`] of at most
    /// [`MAX_TAINT_DEPTH`] tags.
    pub projects: Vec<Vec<[u8; 32]>>,
}

/// The operation code of the playbook's throttle (A8, v0.62): `program` is the program throttled.
pub const OP_RESPONSE_THROTTLE: u8 = 21;
/// A freeze of the offending process tree (A8, v0.62); `count` is the number of the snapshot the
/// same commit pinned, 0 when the pin was refused because the vault holds 64 pins.
pub const OP_RESPONSE_FREEZE_TREE: u8 = 22;
/// A freeze of the whole vault; `count` as for [`OP_RESPONSE_FREEZE_TREE`].
pub const OP_RESPONSE_FREEZE_VAULT: u8 = 23;
/// An emergency KEK rotation the playbook started.
pub const OP_RESPONSE_ROTATE: u8 = 24;
/// The approvals of a program were withdrawn by the playbook.
pub const OP_RESPONSE_REVOKE: u8 = 25;
/// The operation code of a summary that counts the times the BPF guard was lost: the hardening
/// mode went from Full to Degraded (O4, M-28, v0.65). `program` and `path` are zero.
pub const OP_GUARD_LOST: u8 = 26;
/// The operation code of a summary that counts the notices the webhook outbox dropped (M4, M-31,
/// v0.70, v0.71): `count` is the number dropped since the last such summary, `since` and `until`
/// are both the Unix second the summary was written at, `program` and `path` are written zero.
/// Kept here and nowhere else.
pub const OP_NOTIFY_DROPS: u8 = 27;
/// The operation code of a summary that counts an agent tree's writes to a lockfile (M-6)
/// instead of denials: a guard signal.
pub const OP_SIGNAL_LOCKFILE: u8 = 7;
/// The operation code of a summary that counts an agent tree's writes to a dependency manifest
/// (M-6).
pub const OP_SIGNAL_MANIFEST: u8 = 8;
/// The operation code of a summary that counts an agent tree's refused writes to a steering file
/// (an agent configuration, a hook, a script that runs on a build): a guard signal that the agent
/// tried to widen itself (M-6, T-138).
pub const OP_SIGNAL_STEERING: u8 = 9;

/// The operation code of a summary that counts reads of a canary: a guard signal (A6, S1).
pub const OP_SIGNAL_CANARY_READ: u8 = 10;
/// The operation code of a summary that counts renames, overwrites and removals of a canary
/// (A6, S1).
pub const OP_SIGNAL_CANARY_CHANGED: u8 = 11;
/// The operation code of a summary that counts the use of a honey key where it can be seen
/// (A6, S1).
pub const OP_SIGNAL_HONEY_KEY: u8 = 12;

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
    /// A project became tainted by an agent tree's write, or the set of tainted projects grew
    /// (M-24): a tightening, so no presence.
    AgentTaint,
    /// The user reviewed the agent's changes and cleared taint (M-24): it removes a check, so
    /// it needs presence.
    AgentReview,
    /// Removing a pin: delayed like a deletion (E17).
    UnpinSnapshot,
    /// A retention change that keeps less: delayed (E17).
    ShortenRetention,
    /// A change of a backend's own retention or lifecycle settings, seen by the guard as signal
    /// S8 (M-42). It records a change made elsewhere and needs no presence.
    BackendRetention,
    /// A per-program exception of the guard that lowers the weight of the program's behaviour
    /// signals (A16): it loosens, so it needs presence. The program is in key -6.
    GuardException,
    /// A change of the accepted `guard.toml` (A8): the levels and budgets of the response
    /// playbook. It can loosen them, so it needs presence. Key -9 is the hash of the new text,
    /// key -10 the hash of the one before (all absent for none). Written as an approval (kind
    /// 18), never as a policy change, so the policy hash of M-7 never reads it.
    GuardSettings,
    /// A TPM slot was enrolled (O3): the vault now also opens through the machine's TPM and its
    /// boot state. The recovery text was shown and typed back first (M-16). Presence needed.
    TpmEnrol,
    /// The TPM slot was removed: the vault opens through the passphrase and recovery text only.
    /// Presence needed, since a remove that stays quiet could hide that the TPM way was ever used.
    TpmRemove,
    /// The TPM slot was signed for a new boot state (a re-sign after a boot change). Presence
    /// needed, since it decides which boot states open the vault.
    TpmReseal,
    /// The list of notice destinations changed (M4, M-163): a destination added would carry the
    /// alerts away, and one removed would silence them, so both need presence. Only key -9 is
    /// written: the hash of the new list's text (the hash of an empty text when the last
    /// destination was removed). The text, which may hold a secret URL, is never in the log.
    NotifyConfig,
    /// The signing key of one notice destination was shown to its owner (K-1): a receiver cannot
    /// check a notice without it, and anyone who has it can forge notices, so showing it needs
    /// presence and is logged. Only key -9 is written: the hash of the destination's ID under
    /// the action's tag, and never a key byte.
    NotifyKey,
}

impl ProtectedAction {
    /// Every kind, in code order.
    pub const ALL: [Self; 21] = [
        Self::PolicyLoosen,
        Self::PolicyTighten,
        Self::AlwaysApproval,
        Self::RetrustQueue,
        Self::Unfreeze,
        Self::DeleteSnapshot,
        Self::AddDevice,
        Self::DisableGuard,
        Self::OnceApproval,
        Self::AgentTaint,
        Self::AgentReview,
        Self::UnpinSnapshot,
        Self::ShortenRetention,
        Self::BackendRetention,
        Self::GuardException,
        Self::GuardSettings,
        Self::TpmEnrol,
        Self::TpmRemove,
        Self::TpmReseal,
        Self::NotifyConfig,
        Self::NotifyKey,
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
            Self::AgentTaint => 10,
            Self::AgentReview => 11,
            Self::UnpinSnapshot => 12,
            Self::ShortenRetention => 13,
            Self::BackendRetention => 14,
            Self::GuardException => 15,
            Self::GuardSettings => 16,
            Self::TpmEnrol => 17,
            Self::TpmRemove => 18,
            Self::TpmReseal => 19,
            Self::NotifyConfig => 20,
            Self::NotifyKey => 21,
        }
    }

    /// The action of a code.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.code() == code)
    }

    /// Whether the action needs user presence: every action but a tightening, an answer of
    /// "once", which loosens nothing that lasts, and a taint mark, which only adds a check.
    #[must_use]
    pub const fn requires_presence(self) -> bool {
        !matches!(
            self,
            Self::PolicyTighten | Self::OnceApproval | Self::AgentTaint | Self::BackendRetention
        )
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
            Self::AgentTaint => "agent-taint",
            Self::AgentReview => "agent-review",
            Self::UnpinSnapshot => "unpin-snapshot",
            Self::ShortenRetention => "shorten-retention",
            Self::BackendRetention => "backend-retention",
            Self::GuardException => "guard-exception",
            Self::GuardSettings => "guard-settings",
            Self::TpmEnrol => "tpm-enrol",
            Self::TpmRemove => "tpm-remove",
            Self::TpmReseal => "tpm-reseal",
            Self::NotifyConfig => "notify-config",
            Self::NotifyKey => "notify-key",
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
    /// The tainted projects after the change; present for an agent taint or review record and
    /// for no other.
    pub taint: Option<TaintSet>,
    /// The snapshot a delete or unpin names (key -13, E17).
    pub snapshot_seq: Option<u64>,
    /// The number of the pending change (key -14, E17).
    pub pending_id: Option<u64>,
    /// The retention windows `[hourly_hours, daily_days, weekly_weeks]` of a retention change
    /// (key -15, E17).
    pub windows: Option<[u64; 3]>,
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

pub(crate) fn put_uint(map: &mut MapWriter, key: i32, value: u64) -> Result<(), FormatError> {
    map.entry(key, |e| {
        e.uint(value);
        Ok(())
    })
}

impl AdminRecord {
    /// The details: `{-1 action, -2 presence, -3 uid, -4 approver, [-5 answer, -6 program,
    /// -7 path, -8 operation, -9 policy, -10 previous, -11 taint chains, -12 taint all,
    /// -13 snapshot, -14 pending change, -15 retention windows]}`.
    ///
    /// # Errors
    ///
    /// `Limit` for a taint set over its bounds; `Schema` for a taint set on an action that has
    /// none or none on one that needs it.
    pub fn encode(&self) -> Result<Vec<u8>, FormatError> {
        let taint_action = matches!(
            self.action,
            ProtectedAction::AgentTaint | ProtectedAction::AgentReview
        );
        if self.taint.is_some() != taint_action {
            return Err(FormatError::Schema);
        }
        if let Some(set) = &self.taint
            && (set.projects.len() > MAX_TAINT_PROJECTS
                || set
                    .projects
                    .iter()
                    .any(|chain| chain.len() > MAX_TAINT_DEPTH))
        {
            return Err(FormatError::Limit);
        }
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
            put_bytes(map, -10, self.previous_policy)?;
            if let Some(set) = &self.taint {
                map.entry(-11, |e| {
                    e.array(|items| {
                        for chain in &set.projects {
                            items.array(|tags| {
                                for tag in chain {
                                    tags.bytes(tag);
                                }
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })
                })?;
                if set.all {
                    put_uint(map, -12, 1)?;
                }
            }
            if let Some(seq) = self.snapshot_seq {
                put_uint(map, -13, seq)?;
            }
            if let Some(id) = self.pending_id {
                put_uint(map, -14, id)?;
            }
            if let Some(windows) = self.windows {
                map.entry(-15, |e| {
                    e.array(|e| {
                        for window in windows {
                            e.uint(window);
                        }
                        Ok(())
                    })
                })?;
            }
            Ok(())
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
        let taint = match map.optional(-11)? {
            None => None,
            Some(chains) => {
                let mut projects = Vec::new();
                for chain in chains.array()? {
                    if projects.len() == MAX_TAINT_PROJECTS {
                        return Err(FormatError::Limit);
                    }
                    let mut tags = Vec::new();
                    for tag in chain?.array()? {
                        if tags.len() == MAX_TAINT_DEPTH {
                            return Err(FormatError::Limit);
                        }
                        tags.push(tag?.bytes_exact::<32>()?);
                    }
                    projects.push(tags);
                }
                let all = match map.optional(-12)? {
                    None => false,
                    Some(flag) if flag.uint()? == 1 => true,
                    Some(_) => return Err(FormatError::Schema),
                };
                Some(TaintSet { all, projects })
            }
        };
        if taint.is_some()
            != matches!(
                action,
                ProtectedAction::AgentTaint | ProtectedAction::AgentReview
            )
        {
            return Err(FormatError::Schema);
        }
        let snapshot_seq = map.optional(-13)?.map(|d| d.uint()).transpose()?;
        let pending_id = map.optional(-14)?.map(|d| d.uint()).transpose()?;
        let windows = match map.optional(-15)? {
            Some(item) => {
                let mut parts = item.array()?;
                let (Some(h), Some(d), Some(w), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    return Err(FormatError::Schema);
                };
                Some([h?.uint()?, d?.uint()?, w?.uint()?])
            }
            None => None,
        };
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
            taint,
            snapshot_seq,
            pending_id,
            windows,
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

/// What a summary of operation `operation` counts; none for the loss of the guard, which has no
/// program or path.
fn summary_text(operation: u8) -> Option<&'static str> {
    Some(match operation {
        OP_SIGNAL_LOCKFILE => "lockfile writes by agent program",
        OP_SIGNAL_MANIFEST => "manifest writes by agent program",
        OP_SIGNAL_STEERING => "refused steering file writes by agent program",
        OP_SIGNAL_CANARY_READ => "reads of a trap file by program",
        OP_SIGNAL_CANARY_CHANGED => "renames, overwrites or removals of a trap file by program",
        OP_SIGNAL_HONEY_KEY => "uses of a trap key by program",
        13 => "alerts for many reads by program",
        14 => "alerts for many high-entropy writes by program",
        15 => "alerts for many writes by program",
        16 => "alerts for many renames by program",
        17 => "alerts for many removals by program",
        18 => "alerts for files that changed format by program",
        19 => "alerts for an agent tree's signals by program",
        20 => "alerts for other signals by program",
        OP_RESPONSE_THROTTLE => "throttles of program",
        OP_RESPONSE_FREEZE_TREE => "freezes of the tree of program",
        OP_RESPONSE_FREEZE_VAULT => "freezes of the vault by program",
        OP_RESPONSE_ROTATE => "emergency rotations after program",
        OP_RESPONSE_REVOKE => "withdrawn approvals of program",
        OP_GUARD_LOST => return None,
        _ => "denials of program",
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
                if d.operation == OP_NOTIFY_DROPS {
                    return Some(if d.since == d.until {
                        format!(
                            "{} notices dropped before they were sent, told at {}",
                            d.count, d.until
                        )
                    } else {
                        format!(
                            "{} notices dropped before they were sent from {} to {}",
                            d.count, d.since, d.until
                        )
                    });
                }
                let Some(what) = summary_text(d.operation) else {
                    return Some(format!(
                        "{} losses of the BPF guard from {} to {}",
                        d.count, d.since, d.until
                    ));
                };
                return Some(format!(
                    "{} {what} {} on path {} from {} to {}",
                    d.count,
                    short(&d.program),
                    short(&d.path),
                    d.since,
                    d.until
                ));
            }
            if kind == KIND_GUARD_ALERT
                && let Ok(set) = crate::canary_set::CanarySet::decode(details)
            {
                return Some(format!("GuardAlert trap set of {}", set.hashes.len()));
            }
            if kind == KIND_GUARD_ALERT
                && let Ok(state) = crate::guard_state::GuardState::decode(details)
            {
                return Some(format!(
                    "GuardAlert learning mode from {}, {} exceptions",
                    state.learning_started,
                    state.exceptions.len()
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
            if let Some(set) = &r.taint {
                let _ = write!(
                    line,
                    " {} tainted projects{}",
                    set.projects.len(),
                    if set.all { " and the whole vault" } else { "" }
                );
            }
            if let Some(id) = r.pending_id {
                let _ = write!(line, " pending change {id}");
            }
            if let Some(seq) = r.snapshot_seq {
                let _ = write!(line, " snapshot {seq}");
            }
            if let Some([hours, days, weeks]) = r.windows {
                let _ = write!(line, " retention {hours}h {days}d {weeks}w");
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
            taint: None,
            snapshot_seq: None,
            pending_id: None,
            windows: None,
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
    fn the_snapshot_lock_actions_carry_their_target_and_need_presence() {
        // E17: delete, unpin and a shortened retention are delayed protected actions; the S8
        // signal of a backend's retention change needs none (M-42).
        for (action, needs) in [
            (ProtectedAction::DeleteSnapshot, true),
            (ProtectedAction::UnpinSnapshot, true),
            (ProtectedAction::ShortenRetention, true),
            (ProtectedAction::BackendRetention, false),
        ] {
            assert_eq!(action.requires_presence(), needs, "{}", action.name());
        }
        let mut r = record();
        r.action = ProtectedAction::ShortenRetention;
        r.answer = None;
        r.snapshot_seq = Some(7);
        r.pending_id = Some(3);
        r.windows = Some([1, 0, 2]);
        let bytes = r.encode().expect("encodes");
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), r);
        let line = describe_admin(KIND_APPROVAL, &bytes).expect("described");
        assert!(line.contains("shorten-retention"), "{line}");
        assert!(line.contains("pending change 3"), "{line}");
        assert!(line.contains("snapshot 7"), "{line}");
    }

    #[test]
    fn a_record_with_an_unknown_code_or_a_missing_approver_is_schema() {
        let mut bad = record();
        bad.approver_uid = 1;
        let mut bytes = bad.encode().expect("encodes");
        // Key -1 holds the action code at bytes[2]; 22 is no action.
        assert_eq!(bytes[1], 0x20);
        bytes[2] = 22;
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
                    ProtectedAction::PolicyTighten
                        | ProtectedAction::OnceApproval
                        | ProtectedAction::AgentTaint
                        | ProtectedAction::BackendRetention
                )
            );
            assert_eq!(ProtectedAction::from_code(action.code()), Some(action));
        }
        assert_eq!(ProtectedAction::from_code(0), None);
        assert_eq!(ProtectedAction::from_code(22), None);
        assert_eq!(
            ProtectedAction::from_code(21),
            Some(ProtectedAction::NotifyKey)
        );
        assert_eq!(
            ProtectedAction::from_code(20),
            Some(ProtectedAction::NotifyConfig)
        );
        assert_eq!(
            ProtectedAction::from_code(17),
            Some(ProtectedAction::TpmEnrol)
        );
        assert_eq!(
            ProtectedAction::from_code(19),
            Some(ProtectedAction::TpmReseal)
        );
        assert_eq!(
            ProtectedAction::from_code(16),
            Some(ProtectedAction::GuardSettings)
        );
        assert_eq!(
            ProtectedAction::from_code(15),
            Some(ProtectedAction::GuardException)
        );
        // Every future kind is defined here with its own distinct code.
        let mut codes: Vec<u8> = ProtectedAction::ALL.iter().map(|a| a.code()).collect();
        codes.dedup();
        assert_eq!(codes.len(), 21);
    }

    fn taint_record(action: ProtectedAction, taint: TaintSet) -> AdminRecord {
        AdminRecord {
            action,
            answer: None,
            presence: if action.requires_presence() {
                Presence::Passphrase
            } else {
                Presence::None
            },
            approver_uid: 0,
            approver_program: [1; 32],
            subject_program: None,
            subject_path: None,
            operation: None,
            policy: None,
            previous_policy: None,
            taint: Some(taint),
            snapshot_seq: None,
            pending_id: None,
            windows: None,
        }
    }

    #[test]
    fn a_taint_record_round_trips_with_its_chains_and_flag() {
        let set = TaintSet {
            all: false,
            projects: vec![vec![[1; 32]], vec![[1; 32], [2; 32]], Vec::new()],
        };
        for action in [ProtectedAction::AgentTaint, ProtectedAction::AgentReview] {
            let record = taint_record(action, set.clone());
            let bytes = record.encode().expect("encodes");
            assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), record);
        }
        let all = taint_record(
            ProtectedAction::AgentTaint,
            TaintSet {
                all: true,
                projects: Vec::new(),
            },
        );
        let bytes = all.encode().expect("encodes");
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), all);
        let empty = taint_record(ProtectedAction::AgentReview, TaintSet::default());
        let bytes = empty.encode().expect("encodes");
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), empty);
        let line = describe_admin(KIND_APPROVAL, &bytes).expect("described");
        assert!(
            line.contains("agent-review") && line.contains("0 tainted projects"),
            "{line}"
        );
    }

    #[test]
    fn a_taint_record_holds_exactly_its_limits() {
        let at_limit = TaintSet {
            all: false,
            projects: vec![vec![[9; 32]; MAX_TAINT_DEPTH]; MAX_TAINT_PROJECTS],
        };
        let record = taint_record(ProtectedAction::AgentTaint, at_limit);
        let bytes = record.encode().expect("at the limit");
        assert!(
            bytes.len() <= crate::MAX_DETAILS_LEN,
            "{} bytes",
            bytes.len()
        );
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), record);
        let too_many = TaintSet {
            all: false,
            projects: vec![vec![[9; 32]]; MAX_TAINT_PROJECTS + 1],
        };
        assert_eq!(
            taint_record(ProtectedAction::AgentTaint, too_many).encode(),
            Err(FormatError::Limit)
        );
        let too_deep = TaintSet {
            all: false,
            projects: vec![vec![[9; 32]; MAX_TAINT_DEPTH + 1]],
        };
        assert_eq!(
            taint_record(ProtectedAction::AgentTaint, too_deep).encode(),
            Err(FormatError::Limit)
        );
    }

    #[test]
    fn a_taint_set_belongs_to_the_taint_actions_alone() {
        // Neither side can be written, and a map that has one read is Schema.
        let mut missing = taint_record(ProtectedAction::AgentTaint, TaintSet::default());
        missing.taint = None;
        assert_eq!(missing.encode(), Err(FormatError::Schema));
        let mut stray = record();
        stray.taint = Some(TaintSet::default());
        assert_eq!(stray.encode(), Err(FormatError::Schema));
        // Key -1 holds the action code at bytes[2].
        let mut bytes = record().encode().expect("encodes");
        bytes[2] = 10;
        assert_eq!(AdminRecord::decode(&bytes), Err(FormatError::Schema));
        let mut bytes = taint_record(ProtectedAction::AgentTaint, TaintSet::default())
            .encode()
            .expect("encodes");
        bytes[2] = 3;
        assert_eq!(AdminRecord::decode(&bytes), Err(FormatError::Schema));
    }

    #[test]
    fn a_decoder_bounds_a_taint_record_it_reads() {
        // A hand-made map with 17 projects, and one with a chain of 5, are refused as Limit.
        let build = |projects: usize, depth: usize| {
            let mut e = Encoder::new();
            e.map(|map| {
                put_uint(map, -1, 10)?;
                put_uint(map, -2, 0)?;
                put_uint(map, -3, 0)?;
                put_bytes(map, -4, Some([1; 32]))?;
                map.entry(-11, |e| {
                    e.array(|items| {
                        for _ in 0..projects {
                            items.array(|chain| {
                                for _ in 0..depth {
                                    chain.bytes(&[7; 32]);
                                }
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })
                })
            })
            .expect("builds");
            e.finish(&Limits::FORMAT_0).expect("finishes")
        };
        assert!(AdminRecord::decode(&build(MAX_TAINT_PROJECTS, MAX_TAINT_DEPTH)).is_ok());
        assert_eq!(
            AdminRecord::decode(&build(MAX_TAINT_PROJECTS + 1, 1)),
            Err(FormatError::Limit)
        );
        assert_eq!(
            AdminRecord::decode(&build(1, MAX_TAINT_DEPTH + 1)),
            Err(FormatError::Limit)
        );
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

    /// M-31, v0.70: the notifier's drops are one summary of operation 27, with no program, no
    /// path and no destination, so the log says that notices were lost and how many, and the
    /// operation code is kept here and nowhere else.
    #[test]
    fn a_summary_of_dropped_notices_is_described_without_a_program_or_a_path() {
        let bytes = DenySummary {
            program: [0; 32],
            path: [0; 32],
            operation: OP_NOTIFY_DROPS,
            count: 12,
            since: 100,
            until: 160,
            tree: Vec::new(),
        }
        .encode()
        .expect("encodes");
        let line = describe_admin(KIND_GUARD_ALERT, &bytes).expect("described");
        assert_eq!(OP_NOTIFY_DROPS, 27);
        assert!(
            line.starts_with("12 notices dropped before they were sent"),
            "{line}"
        );
        assert!(
            !line.contains("program") && !line.contains("path"),
            "{line}"
        );
        assert!(line.ends_with("from 100 to 160"), "{line}");
        // The key holder writes both times as the second of the summary.
        let told = DenySummary {
            program: [0; 32],
            path: [0; 32],
            operation: OP_NOTIFY_DROPS,
            count: 3,
            since: 160,
            until: 160,
            tree: Vec::new(),
        }
        .encode()
        .expect("encodes");
        assert_eq!(
            describe_admin(KIND_GUARD_ALERT, &told).as_deref(),
            Some("3 notices dropped before they were sent, told at 160")
        );
    }

    #[test]
    fn the_trap_signals_and_the_set_are_described_without_a_path() {
        let make = |operation| {
            DenySummary {
                program: [5; 32],
                path: [6; 32],
                operation,
                count: 1,
                since: 1,
                until: 2,
                tree: Vec::new(),
            }
            .encode()
            .expect("encodes")
        };
        for (op, text) in [
            (OP_SIGNAL_CANARY_READ, "reads of a trap file"),
            (
                OP_SIGNAL_CANARY_CHANGED,
                "renames, overwrites or removals of a trap file",
            ),
            (OP_SIGNAL_HONEY_KEY, "uses of a trap key"),
            (13, "alerts for many reads by program"),
            (14, "alerts for many high-entropy writes by program"),
            (15, "alerts for many writes by program"),
            (16, "alerts for many renames by program"),
            (17, "alerts for many removals by program"),
            (18, "alerts for files that changed format by program"),
            (19, "alerts for an agent tree's signals by program"),
            (20, "alerts for other signals by program"),
            (OP_RESPONSE_THROTTLE, "throttles of program"),
            (OP_RESPONSE_FREEZE_TREE, "freezes of the tree of program"),
            (OP_RESPONSE_FREEZE_VAULT, "freezes of the vault by program"),
            (OP_RESPONSE_ROTATE, "emergency rotations after program"),
            (OP_RESPONSE_REVOKE, "withdrawn approvals of program"),
            (OP_GUARD_LOST, "losses of the BPF guard"),
        ] {
            let line = describe_admin(KIND_GUARD_ALERT, &make(op)).expect("described");
            assert!(line.contains(text), "{line}");
        }
        let set = crate::canary_set::CanarySet {
            hashes: vec![[1; 32], [2; 32]],
        };
        let line =
            describe_admin(KIND_GUARD_ALERT, &set.encode().expect("encodes")).expect("described");
        assert_eq!(line, "GuardAlert trap set of 2");
        let state = crate::guard_state::GuardState {
            learning_started: 5,
            exceptions: vec![[1; 32]],
        };
        let line =
            describe_admin(KIND_GUARD_ALERT, &state.encode().expect("encodes")).expect("described");
        assert_eq!(line, "GuardAlert learning mode from 5, 1 exceptions");
    }

    #[test]
    fn a_guard_settings_change_needs_presence_and_names_the_text_by_its_hash() {
        assert!(ProtectedAction::GuardSettings.requires_presence());
        let mut r = record();
        r.action = ProtectedAction::GuardSettings;
        r.policy = Some([4; 32]);
        r.previous_policy = Some([3; 32]);
        let bytes = r.encode().expect("encodes");
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), r);
        let line = describe_admin(KIND_APPROVAL, &bytes).expect("described");
        assert!(line.starts_with("Approval guard-settings"), "{line}");
    }

    #[test]
    fn a_change_of_the_tpm_slot_needs_presence_and_names_itself() {
        for (action, name) in [
            (ProtectedAction::TpmEnrol, "tpm-enrol"),
            (ProtectedAction::TpmRemove, "tpm-remove"),
            (ProtectedAction::TpmReseal, "tpm-reseal"),
        ] {
            assert!(action.requires_presence());
            let mut r = record();
            r.action = action;
            let bytes = r.encode().expect("encodes");
            assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), r);
            let line = describe_admin(KIND_APPROVAL, &bytes).expect("described");
            assert!(line.starts_with(&format!("Approval {name}")), "{line}");
        }
    }

    #[test]
    fn a_change_of_the_notice_destinations_needs_presence_and_names_the_list_by_its_hash() {
        // M4, M-163: adding a destination exfiltrates alerts and removing one silences them.
        assert!(ProtectedAction::NotifyConfig.requires_presence());
        assert_eq!(ProtectedAction::NotifyConfig.code(), 20);
        assert_eq!(ProtectedAction::NotifyConfig.name(), "notify-config");
        let mut r = record();
        r.action = ProtectedAction::NotifyConfig;
        r.policy = Some([6; 32]);
        r.previous_policy = Some([5; 32]);
        let bytes = r.encode().expect("encodes");
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), r);
        let line = describe_admin(KIND_APPROVAL, &bytes).expect("described");
        assert!(line.starts_with("Approval notify-config"), "{line}");
    }

    #[test]
    fn showing_a_destinations_key_needs_presence_and_writes_only_a_hash() {
        // K-1: whoever holds the key can forge notices, so showing it is a protected action.
        assert!(ProtectedAction::NotifyKey.requires_presence());
        assert_eq!(ProtectedAction::NotifyKey.code(), 21);
        assert_eq!(ProtectedAction::NotifyKey.name(), "notify-key");
        let mut r = record();
        r.action = ProtectedAction::NotifyKey;
        r.policy = Some([8; 32]);
        let bytes = r.encode().expect("encodes");
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), r);
        let line = describe_admin(KIND_APPROVAL, &bytes).expect("described");
        assert!(line.starts_with("Approval notify-key"), "{line}");
    }

    #[test]
    fn a_guard_exception_needs_presence_and_names_the_program() {
        assert!(ProtectedAction::GuardException.requires_presence());
        let mut r = record();
        r.action = ProtectedAction::GuardException;
        r.subject_program = Some([9; 32]);
        let bytes = r.encode().expect("encodes");
        assert_eq!(AdminRecord::decode(&bytes).expect("decodes"), r);
        let line = describe_admin(KIND_APPROVAL, &bytes).expect("described");
        assert!(line.starts_with("Approval guard-exception"), "{line}");
    }

    #[test]
    fn a_signal_summary_says_what_it_counts() {
        let make = |operation| {
            DenySummary {
                program: [5; 32],
                path: [6; 32],
                operation,
                count: 2,
                since: 1,
                until: 2,
                tree: Vec::new(),
            }
            .encode()
            .expect("encodes")
        };
        let line = describe_admin(KIND_GUARD_ALERT, &make(OP_SIGNAL_LOCKFILE)).expect("described");
        assert!(
            line.starts_with("2 lockfile writes by agent program 0505"),
            "{line}"
        );
        let line = describe_admin(KIND_GUARD_ALERT, &make(OP_SIGNAL_MANIFEST)).expect("described");
        assert!(
            line.starts_with("2 manifest writes by agent program"),
            "{line}"
        );
        let line = describe_admin(KIND_GUARD_ALERT, &make(OP_SIGNAL_STEERING)).expect("described");
        assert!(
            line.starts_with("2 refused steering file writes by agent program"),
            "{line}"
        );
        let line = describe_admin(KIND_GUARD_ALERT, &make(5)).expect("described");
        assert!(line.starts_with("2 denials of program"), "{line}");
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
        // FS-09, FS-20: -16 is one past the last key of a record, -9 one past a summary's.
        let bytes = record().encode().expect("encodes");
        assert_eq!(
            AdminRecord::decode(&with_pair(&bytes, false, 0x2f, 1)),
            Err(FormatError::UnknownCritical)
        );
        assert_eq!(
            AdminRecord::decode(&with_pair(&bytes, true, 0x0d, 1)).expect("ignored"),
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
            DenySummary::decode(&with_pair(&bytes, true, 0x0d, 1)).expect("ignored"),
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

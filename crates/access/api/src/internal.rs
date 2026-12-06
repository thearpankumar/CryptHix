//! The messages between the daemon's front process and its key holder (M-29).
//!
//! The front parses what callers send and passes on only what it understood, in this fixed
//! binary form; the key holder never sees a caller's bytes. Both directions are bounded and
//! exact: a length that does not match, an unknown operation or flag, or more than the limits
//! is refused.

use crate::request::{
    Decision, ErrorCode, Field, MAX_PATH, Offer, Request, RollbackMode, RollbackScope, SnapshotAt,
};

/// The most fields of one reply.
pub const MAX_FIELDS: usize = 32;
/// The longest text in a reply.
pub const MAX_TEXT: usize = 4096;
/// The longest failure message the key holder sends; longer ones are cut.
pub const MAX_MESSAGE: usize = 1024;
/// The most bytes of one internal frame. A reply that would be longer is not sent
/// ([`HolderReply::encode`] refuses it), so no legal reply is over what the receiver reads.
pub const MAX_FRAME: usize = 16 * 1024;
/// The longest name of a field of a reply.
pub const MAX_KEY: usize = 64;

const VERSION: u8 = 2;

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], InternalError> {
        if self.0.len() < n {
            return Err(InternalError);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, InternalError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, InternalError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().map_err(|_| InternalError)?,
        ))
    }

    // The length is read and checked against the limit before the text is taken or copied.
    fn text(&mut self) -> Result<String, InternalError> {
        let len = usize::from(self.u16()?);
        if len > MAX_TEXT {
            return Err(InternalError);
        }
        std::str::from_utf8(self.take(len)?)
            .map(str::to_owned)
            .map_err(|_| InternalError)
    }
}

/// A request with the caller's user, as the front vouches for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderRequest {
    /// The caller's user: the front admitted the caller as this vault's owner.
    pub uid: u32,
    /// The caller's group, as the kernel recorded it at connect: a mount lets in only
    /// processes of this user and group.
    pub gid: u32,
    /// The caller's process, from the kernel's record at connect (`SO_PEERCRED`, checked
    /// against the pidfd on every request): the one way a protected action learns what asked,
    /// never a field of the request (M-26). Zero where no process stands behind a request.
    pub pid: u32,
    /// The start time of that process in clock ticks, read by the front while the pidfd shows
    /// the process alive, so that polkit is asked about one process (CVE-2013-4288). Zero where
    /// it was not read: only an approval uses it, and a zero there is a refusal of presence.
    pub start_ticks: u64,
    /// What the caller asked.
    pub request: Request,
}

/// Why an internal message was refused, or could not be written within its limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InternalError;

impl std::fmt::Display for InternalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an internal message that is not exactly what the protocol allows")
    }
}

impl std::error::Error for InternalError {}

impl HolderRequest {
    /// The bytes.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for a path over [`MAX_PATH`]: nothing is written with a length that
    /// does not match its body.
    #[expect(clippy::too_many_lines, reason = "a flat match over every request")]
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        let offender_text: String;
        // A revocation names the policy it is for as hex in the text field, and its rule in the
        // number field.
        let revoke_text = match &self.request {
            Request::Revoke { policy: hash, .. } | Request::GuardExcept { program: hash, .. } => {
                crate::request::hash_hex(hash)
            }
            _ => String::new(),
        };
        let windows;
        let scope_text;
        let tpm_text;
        let notify_text;
        let (op, flag, path, decision, id) = match &self.request {
            Request::Status => (1_u8, false, "", 0, 0),
            Request::Unlock { recovery } => (2, *recovery, "", 0, 0),
            Request::Lock => (3, false, "", 0, 0),
            Request::Put { path, secret } => (4, *secret, path.as_str(), 0, 0),
            Request::Get { path } => (5, false, path.as_str(), 0, 0),
            Request::Verify => (6, false, "", 0, 0),
            Request::Rotate => (7, false, "", 0, 0),
            Request::Mount { path } => (8, false, path.as_str(), 0, 0),
            Request::Unmount { path } => (9, false, path.as_str(), 0, 0),
            Request::MountStatus => (10, false, "", 0, 0),
            Request::Log => (11, false, "", 0, 0),
            Request::SnapshotList => (19, false, "", 0, 0),
            Request::SnapshotCreate => (20, false, "", 0, 0),
            Request::SnapshotRestore { path, at } => match at {
                SnapshotAt::Seq(n) => (21, false, path.as_str(), 1, *n),
                SnapshotAt::Time(n) => (21, false, path.as_str(), 2, *n),
            },
            Request::SnapshotRestoreAll { at, polkit } => match at {
                SnapshotAt::Seq(n) => (22, *polkit, "", 1, *n),
                SnapshotAt::Time(n) => (22, *polkit, "", 2, *n),
            },
            Request::Rollback {
                offender,
                scope,
                mode,
                snapshot,
            } => {
                offender_text = offender
                    .as_ref()
                    .map_or_else(String::new, crate::request::hash_hex);
                (
                    33,
                    *mode == RollbackMode::Polkit,
                    offender_text.as_str(),
                    u8::from(*scope == RollbackScope::Vault)
                        | u8::from(*mode == RollbackMode::DryRun) << 1,
                    snapshot.unwrap_or(0),
                )
            }
            Request::SnapshotDelete { seq, polkit } => (23, *polkit, "", 0, *seq),
            Request::SnapshotUnpin { seq, polkit } => (24, *polkit, "", 0, *seq),
            Request::SnapshotPending => (25, false, "", 0, 0),
            Request::SnapshotCancel { id } => (26, false, "", 0, *id),
            Request::RetentionSet {
                hourly,
                daily,
                weekly,
                presence,
            } => {
                // The three windows are text in the path field, "hourly,daily,weekly"; the
                // offer is the decision byte.
                windows = format!("{hourly},{daily},{weekly}");
                let offer = match presence {
                    Offer::None => 0,
                    Offer::Passphrase => 1,
                    Offer::Polkit => 2,
                };
                (27, false, windows.as_str(), offer, 0)
            }
            Request::Prompts => (12, false, "", 0, 0),
            Request::Approve {
                id,
                decision,
                polkit,
            } => (13, *polkit, "", decision.code(), *id),
            Request::AgentFeed { agent } => (14, false, agent.as_str(), 0, 0),
            Request::Review { polkit } => (15, *polkit, "", 0, 0),
            Request::AgentAdd { section, polkit } => (16, *polkit, section.as_str(), 0, 0),
            Request::Rules => (17, false, "", 0, 0),
            Request::GuardStatus => (28, false, "", 0, 0),
            Request::GuardLearning => (29, false, "", 0, 0),
            Request::GuardExcept { polkit, .. } => (30, *polkit, revoke_text.as_str(), 0, 0),
            Request::GuardUnfreeze { scope, polkit } => {
                scope_text = crate::request::scope_text(scope.as_ref());
                (31, *polkit, scope_text.as_str(), 0, 0)
            }
            Request::GuardConfig { text, polkit } => (32, *polkit, text.as_str(), 0, 0),
            Request::AgentScope { cgroup, id } => (49, false, cgroup.as_str(), 0, *id),
            Request::Revoke { rule, .. } => (18, false, revoke_text.as_str(), 0, u64::from(*rule)),
            Request::IncidentList => (34, false, "", 0, 0),
            Request::IncidentShow { incident } => (35, false, "", 0, *incident),
            Request::IncidentClose { incident, polkit } => (36, *polkit, "", 0, *incident),
            Request::IncidentRotate { incident, polkit } => (37, *polkit, "", 0, *incident),
            Request::IncidentRevoke { incident, polkit } => (38, *polkit, "", 0, *incident),
            Request::TpmStatus => (39, false, "", 0, 0),
            Request::TpmEnrol {
                pcrs,
                pin,
                consent,
                polkit,
            } => {
                tpm_text = crate::request::pcrs_text(pcrs);
                (
                    40,
                    *polkit,
                    tpm_text.as_str(),
                    u8::from(*pin) | (u8::from(*consent) << 1),
                    0,
                )
            }
            Request::TpmRemove { polkit } => (41, *polkit, "", 0, 0),
            Request::TpmReseal {
                states,
                pin,
                polkit,
            } => {
                tpm_text = crate::request::states_text(states);
                (42, *polkit, tpm_text.as_str(), u8::from(*pin), 0)
            }
            Request::UnlockTpm { pin } => (43, *pin, "", 0, 0),
            Request::NotifyList => (44, false, "", 0, 0),
            Request::NotifyAdd {
                format,
                url,
                polkit,
            } => {
                notify_text = format!("{format} {url}");
                (45, *polkit, notify_text.as_str(), 0, 0)
            }
            Request::NotifyRemove { id, polkit } => {
                notify_text = crate::request::id16_hex(id);
                (46, *polkit, notify_text.as_str(), 0, 0)
            }
            Request::NotifyTest { id } => {
                notify_text = id
                    .as_ref()
                    .map_or_else(String::new, crate::request::id16_hex);
                (47, false, notify_text.as_str(), 0, 0)
            }
            Request::NotifyKey { id, polkit } => {
                notify_text = crate::request::id16_hex(id);
                (48, *polkit, notify_text.as_str(), 0, 0)
            }
        };
        if path.len() > MAX_PATH {
            return Err(InternalError);
        }
        let length = u16::try_from(path.len()).map_err(|_| InternalError)?;
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.uid.to_be_bytes());
        out.extend_from_slice(&self.gid.to_be_bytes());
        out.extend_from_slice(&self.pid.to_be_bytes());
        out.extend_from_slice(&self.start_ticks.to_be_bytes());
        out.push(op);
        out.push(u8::from(flag));
        out.push(decision);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(path.as_bytes());
        Ok(out)
    }

    /// Reads the bytes back.
    ///
    /// # Errors
    ///
    /// [`InternalError`] for anything that is not exactly what [`encode`](Self::encode) writes.
    #[expect(clippy::too_many_lines, reason = "a flat match over every request")]
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        let mut cursor = Cursor(bytes);
        if cursor.u8()? != VERSION {
            return Err(InternalError);
        }
        let uid = u32::from_be_bytes(cursor.take(4)?.try_into().map_err(|_| InternalError)?);
        let gid = u32::from_be_bytes(cursor.take(4)?.try_into().map_err(|_| InternalError)?);
        let pid = u32::from_be_bytes(cursor.take(4)?.try_into().map_err(|_| InternalError)?);
        let start_ticks =
            u64::from_be_bytes(cursor.take(8)?.try_into().map_err(|_| InternalError)?);
        let op = cursor.u8()?;
        let flag = match cursor.u8()? {
            0 => false,
            1 => true,
            _ => return Err(InternalError),
        };
        let decision = cursor.u8()?;
        let id = u64::from_be_bytes(cursor.take(8)?.try_into().map_err(|_| InternalError)?);
        let len = usize::from(cursor.u16()?);
        if len > MAX_PATH {
            return Err(InternalError);
        }
        let path = std::str::from_utf8(cursor.take(len)?)
            .map_err(|_| InternalError)?
            .to_owned();
        if !cursor.0.is_empty() {
            return Err(InternalError);
        }
        // The two fields of an approval are zero in every other request: one reading only.
        if !matches!(
            op,
            13 | 18 | 21 | 22 | 23 | 24 | 26 | 33 | 35 | 36 | 37 | 38 | 49
        ) && (id != 0 || (decision != 0 && !matches!(op, 27 | 33 | 40 | 42)))
        {
            return Err(InternalError);
        }
        let request = match (op, flag, path.is_empty()) {
            (1, false, true) => Request::Status,
            (2, recovery, true) => Request::Unlock { recovery },
            (3, false, true) => Request::Lock,
            (4, secret, _) => Request::Put { path, secret },
            (5, false, _) => Request::Get { path },
            (6, false, true) => Request::Verify,
            (7, false, true) => Request::Rotate,
            (8, false, _) => Request::Mount { path },
            (9, false, _) => Request::Unmount { path },
            (10, false, true) => Request::MountStatus,
            (11, false, true) => Request::Log,
            (12, false, true) => Request::Prompts,
            (19, false, true) => Request::SnapshotList,
            (20, false, true) => Request::SnapshotCreate,
            (21, false, false) => Request::SnapshotRestore {
                path,
                at: snapshot_at(decision, id)?,
            },
            (22, polkit, true) => Request::SnapshotRestoreAll {
                at: snapshot_at(decision, id)?,
                polkit,
            },
            (33, polkit, _) => {
                let dry_run = decision & 2 != 0;
                if decision > 3 || (dry_run && polkit) {
                    return Err(InternalError);
                }
                Request::Rollback {
                    offender: if path.is_empty() {
                        None
                    } else {
                        Some(crate::request::hash_from_hex(&path).ok_or(InternalError)?)
                    },
                    scope: if decision & 1 != 0 {
                        RollbackScope::Vault
                    } else {
                        RollbackScope::Affected
                    },
                    mode: match (dry_run, polkit) {
                        (true, _) => RollbackMode::DryRun,
                        (false, true) => RollbackMode::Polkit,
                        (false, false) => RollbackMode::Passphrase,
                    },
                    snapshot: Some(id).filter(|seq| *seq != 0),
                }
            }
            (23..=27, ..) => lock_request(op, flag, &path, decision, id)?,
            (13, polkit, true) => {
                let decision = Decision::from_code(decision).ok_or(InternalError)?;
                if id > crate::request::MAX_ID {
                    return Err(InternalError);
                }
                Request::Approve {
                    id,
                    decision,
                    polkit,
                }
            }
            (14, false, _) => Request::AgentFeed { agent: path },
            (15, polkit, true) => Request::Review { polkit },
            (16, polkit, _) => Request::AgentAdd {
                section: path,
                polkit,
            },
            (17, false, true) => Request::Rules,
            (28, false, true) => Request::GuardStatus,
            (29, false, true) => Request::GuardLearning,
            (30, polkit, false) => Request::GuardExcept {
                program: crate::request::hash_from_hex(&path).ok_or(InternalError)?,
                polkit,
            },
            (31, polkit, false) => Request::GuardUnfreeze {
                scope: crate::request::scope_from_text(&path).ok_or(InternalError)?,
                polkit,
            },
            (32, polkit, _) => Request::GuardConfig { text: path, polkit },
            (34, false, true) => Request::IncidentList,
            (39, false, true) => Request::TpmStatus,
            (40, polkit, _) if decision <= 3 => Request::TpmEnrol {
                pcrs: crate::request::pcrs_from_text(&path).ok_or(InternalError)?,
                pin: decision & 1 != 0,
                consent: decision & 2 != 0,
                polkit,
            },
            (41, polkit, true) => Request::TpmRemove { polkit },
            (42, polkit, _) if decision <= 1 => Request::TpmReseal {
                states: crate::request::states_from_text(&path).ok_or(InternalError)?,
                pin: decision == 1,
                polkit,
            },
            (43, pin, true) => Request::UnlockTpm { pin },
            (44, false, true) => Request::NotifyList,
            (45, polkit, false) => {
                let (format, url) = path.split_once(' ').ok_or(InternalError)?;
                if format.is_empty() || url.is_empty() {
                    return Err(InternalError);
                }
                Request::NotifyAdd {
                    format: format.to_owned(),
                    url: url.to_owned(),
                    polkit,
                }
            }
            (46, polkit, false) => Request::NotifyRemove {
                id: crate::request::id16_from_hex(&path).ok_or(InternalError)?,
                polkit,
            },
            (48, polkit, false) => Request::NotifyKey {
                id: crate::request::id16_from_hex(&path).ok_or(InternalError)?,
                polkit,
            },
            (47, false, _) => Request::NotifyTest {
                id: if path.is_empty() {
                    None
                } else {
                    Some(crate::request::id16_from_hex(&path).ok_or(InternalError)?)
                },
            },
            (35, false, true) if decision == 0 && (1..=crate::request::MAX_ID).contains(&id) => {
                Request::IncidentShow { incident: id }
            }
            (36..=38, polkit, true)
                if decision == 0 && (1..=crate::request::MAX_ID).contains(&id) =>
            {
                match op {
                    36 => Request::IncidentClose {
                        incident: id,
                        polkit,
                    },
                    37 => Request::IncidentRotate {
                        incident: id,
                        polkit,
                    },
                    _ => Request::IncidentRevoke {
                        incident: id,
                        polkit,
                    },
                }
            }
            (49, false, _) => {
                if id > crate::request::MAX_ID {
                    return Err(InternalError);
                }
                Request::AgentScope { cgroup: path, id }
            }
            (18, false, false) => Request::Revoke {
                rule: u32::try_from(id).map_err(|_| InternalError)?,
                policy: crate::request::hash_from_hex(&path).ok_or(InternalError)?,
            },
            _ => return Err(InternalError),
        };
        Ok(Self {
            uid,
            gid,
            pid,
            start_ticks,
            request,
        })
    }
}

/// What the key holder answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderReply {
    /// Whether the request succeeded.
    pub ok: bool,
    /// The code of a failure (none on success).
    pub code: Option<ErrorCode>,
    /// A text of a failure without secrets (empty on success).
    pub message: String,
    /// The fields of a success.
    pub fields: Vec<(String, Field)>,
}

impl HolderReply {
    /// A failure. The message is cut to [`MAX_MESSAGE`] bytes (at a character boundary), so a
    /// failure always fits a frame whatever text the failed work produced.
    #[must_use]
    pub fn failure(code: ErrorCode, message: &str) -> Self {
        let mut end = message.len().min(MAX_MESSAGE);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        Self {
            ok: false,
            code: Some(code),
            message: message[..end].to_owned(),
            fields: Vec::new(),
        }
    }

    /// The bytes.
    ///
    /// # Errors
    ///
    /// [`InternalError`] when the reply is over a limit (a text over [`MAX_TEXT`], a field name
    /// over [`MAX_KEY`], more than [`MAX_FIELDS`] fields, or more than [`MAX_FRAME`] bytes):
    /// nothing is written with a length that does not match its body, and the sender learns
    /// that the reply cannot be sent.
    pub fn encode(&self) -> Result<Vec<u8>, InternalError> {
        fn text(out: &mut Vec<u8>, text: &str) -> Result<(), InternalError> {
            if text.len() > MAX_TEXT {
                return Err(InternalError);
            }
            let length = u16::try_from(text.len()).map_err(|_| InternalError)?;
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        if self.fields.len() > MAX_FIELDS {
            return Err(InternalError);
        }
        let mut out = vec![u8::from(self.ok)];
        text(&mut out, self.code.map_or("", ErrorCode::as_str))?;
        text(&mut out, &self.message)?;
        out.push(u8::try_from(self.fields.len()).map_err(|_| InternalError)?);
        for (key, field) in &self.fields {
            if key.len() > MAX_KEY {
                return Err(InternalError);
            }
            out.push(u8::try_from(key.len()).map_err(|_| InternalError)?);
            out.extend_from_slice(key.as_bytes());
            match field {
                Field::Str(s) => {
                    out.push(0);
                    text(&mut out, s)?;
                }
                Field::Int(i) => {
                    out.push(1);
                    out.extend_from_slice(&i.to_be_bytes());
                }
                Field::Bool(b) => {
                    out.push(2);
                    out.push(u8::from(*b));
                }
            }
        }
        if out.len() > MAX_FRAME {
            return Err(InternalError);
        }
        Ok(out)
    }

    /// Reads the bytes back.
    ///
    /// # Errors
    ///
    /// [`InternalError`].
    pub fn decode(bytes: &[u8]) -> Result<Self, InternalError> {
        let mut cursor = Cursor(bytes);
        let ok = match cursor.u8()? {
            0 => false,
            1 => true,
            _ => return Err(InternalError),
        };
        let code_text = cursor.text()?;
        let message = cursor.text()?;
        let count = usize::from(cursor.u8()?);
        let code = if ok {
            if !code_text.is_empty() || !message.is_empty() {
                return Err(InternalError);
            }
            None
        } else {
            Some(code_text.parse::<ErrorCode>().map_err(|_| InternalError)?)
        };
        if count > MAX_FIELDS || (!ok && count > 0) {
            return Err(InternalError);
        }
        let mut fields = Vec::with_capacity(count);
        for _ in 0..count {
            let key_len = usize::from(cursor.u8()?);
            if key_len > MAX_KEY {
                return Err(InternalError);
            }
            let key = std::str::from_utf8(cursor.take(key_len)?)
                .map_err(|_| InternalError)?
                .to_owned();
            let field = match cursor.u8()? {
                0 => Field::Str(cursor.text()?),
                1 => Field::Int(u64::from_be_bytes(
                    cursor.take(8)?.try_into().map_err(|_| InternalError)?,
                )),
                2 => match cursor.u8()? {
                    0 => Field::Bool(false),
                    1 => Field::Bool(true),
                    _ => return Err(InternalError),
                },
                _ => return Err(InternalError),
            };
            fields.push((key, field));
        }
        if !cursor.0.is_empty() {
            return Err(InternalError);
        }
        Ok(Self {
            ok,
            code,
            message,
            fields,
        })
    }
}

/// The snapshot a restore names: a number of 1 to `MAX_ID` (decision 1) or a time (decision 2).
fn snapshot_at(decision: u8, id: u64) -> Result<SnapshotAt, InternalError> {
    if id > crate::request::MAX_ID {
        return Err(InternalError);
    }
    match (decision, id) {
        (1, seq) if seq >= 1 => Ok(SnapshotAt::Seq(seq)),
        (2, time) => Ok(SnapshotAt::Time(time)),
        _ => Err(InternalError),
    }
}

/// The requests of the snapshot lock (E17) in the internal message: one reading only.
fn lock_request(
    op: u8,
    flag: bool,
    path: &str,
    decision: u8,
    id: u64,
) -> Result<Request, InternalError> {
    let numbered = (1..=crate::request::MAX_ID).contains(&id);
    match (op, flag, path.is_empty(), decision) {
        (23, polkit, true, 0) if numbered => Ok(Request::SnapshotDelete { seq: id, polkit }),
        (24, polkit, true, 0) if numbered => Ok(Request::SnapshotUnpin { seq: id, polkit }),
        (25, false, true, 0) if id == 0 => Ok(Request::SnapshotPending),
        (26, false, true, 0) if numbered => Ok(Request::SnapshotCancel { id }),
        (27, false, false, offer) if id == 0 => {
            let mut parts = path.split(',').map(|part| {
                part.parse::<u64>()
                    .ok()
                    .filter(|n| *n <= crate::request::MAX_ID)
            });
            let (Some(Some(hourly)), Some(Some(daily)), Some(Some(weekly)), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(InternalError);
            };
            // One reading only: the text is what the encoder writes, and not all zero.
            if path != format!("{hourly},{daily},{weekly}")
                || (hourly == 0 && daily == 0 && weekly == 0)
            {
                return Err(InternalError);
            }
            let presence = match offer {
                0 => Offer::None,
                1 => Offer::Passphrase,
                2 => Offer::Polkit,
                _ => return Err(InternalError),
            };
            Ok(Request::RetentionSet {
                hourly,
                daily,
                weekly,
                presence,
            })
        }
        _ => Err(InternalError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard_requests() -> Vec<Request> {
        vec![
            Request::GuardLearning,
            Request::GuardUnfreeze {
                scope: None,
                polkit: true,
            },
            Request::GuardUnfreeze {
                scope: Some([0x12; 32]),
                polkit: false,
            },
            Request::GuardConfig {
                text: "[playbook]\nfreeze_score = 250\n".to_owned(),
                polkit: false,
            },
            Request::GuardExcept {
                program: [0xcd; 32],
                polkit: true,
            },
            Request::GuardExcept {
                program: [0; 32],
                polkit: false,
            },
        ]
    }

    fn rollback_requests() -> Vec<Request> {
        vec![
            Request::Rollback {
                offender: Some([7; 32]),
                scope: RollbackScope::Vault,
                mode: RollbackMode::Passphrase,
                snapshot: Some(4),
            },
            Request::Rollback {
                offender: None,
                scope: RollbackScope::Affected,
                mode: RollbackMode::DryRun,
                snapshot: None,
            },
            Request::Rollback {
                offender: Some([8; 32]),
                scope: RollbackScope::Affected,
                mode: RollbackMode::Polkit,
                snapshot: None,
            },
        ]
    }

    #[test]
    fn an_incident_request_with_a_stray_byte_or_a_number_out_of_range_is_not_one() {
        let message = |request| HolderRequest {
            uid: 1,
            gid: 1,
            pid: 5,
            start_ticks: 6,
            request,
        };
        let good = message(Request::IncidentShow { incident: 40 })
            .encode()
            .expect("encodes");
        assert!(HolderRequest::decode(&good).is_ok());
        // The answer byte (index 20 of the header) is zero in an incident request.
        let mut stray = good.clone();
        stray[good.len() - 2 - 8 - 1] = 1;
        assert!(
            HolderRequest::decode(&stray).is_err(),
            "a stray answer byte"
        );
        let mut zero = good.clone();
        let at = good.len() - 2 - 8;
        zero[at..at + 8].copy_from_slice(&0_u64.to_be_bytes());
        assert!(HolderRequest::decode(&zero).is_err(), "number zero");
        zero[at..at + 8].copy_from_slice(&(crate::request::MAX_ID + 1).to_be_bytes());
        assert!(
            HolderRequest::decode(&zero).is_err(),
            "a number past the range"
        );
        let list = message(Request::IncidentList).encode().expect("encodes");
        let mut flagged = list.clone();
        flagged[list.len() - 2 - 8 - 2] = 1;
        assert!(
            HolderRequest::decode(&flagged).is_err(),
            "a list takes no flag"
        );
    }

    fn incident_requests() -> Vec<Request> {
        vec![
            Request::IncidentList,
            Request::IncidentShow { incident: 40 },
            Request::IncidentClose {
                incident: 41,
                polkit: false,
            },
            Request::IncidentClose {
                incident: crate::request::MAX_ID,
                polkit: true,
            },
            Request::IncidentRotate {
                incident: 42,
                polkit: false,
            },
            Request::IncidentRevoke {
                incident: crate::request::MAX_ID,
                polkit: true,
            },
        ]
    }

    fn scope_requests() -> Vec<Request> {
        vec![
            Request::AgentScope {
                cgroup: "/a/crypthix-agent-codex-1.scope".into(),
                id: 12,
            },
            Request::AgentScope {
                cgroup: "/a/crypthix-agent-codex-1.scope".into(),
                id: crate::request::MAX_ID,
            },
        ]
    }

    fn tpm_requests() -> Vec<Request> {
        vec![
            Request::TpmStatus,
            Request::TpmEnrol {
                pcrs: vec![],
                pin: false,
                consent: true,
                polkit: false,
            },
            Request::TpmEnrol {
                pcrs: vec![0, 4, 7, 23],
                pin: true,
                consent: false,
                polkit: true,
            },
            Request::TpmRemove { polkit: false },
            Request::TpmRemove { polkit: true },
            Request::TpmReseal {
                states: vec![vec![[1; 32], [2; 32]], vec![[3; 32]]],
                pin: true,
                polkit: false,
            },
            Request::TpmReseal {
                states: vec![],
                pin: false,
                polkit: true,
            },
            Request::UnlockTpm { pin: true },
            Request::UnlockTpm { pin: false },
            Request::NotifyList,
            Request::NotifyAdd {
                format: "siem".into(),
                url: "https://siem.example.org:6514/in".into(),
                polkit: false,
            },
            Request::NotifyRemove {
                id: [7; 16],
                polkit: true,
            },
            Request::NotifyTest { id: None },
            Request::NotifyTest { id: Some([9; 16]) },
            Request::NotifyKey {
                id: [7; 16],
                polkit: false,
            },
            Request::NotifyKey {
                id: [7; 16],
                polkit: true,
            },
        ]
    }

    fn requests() -> Vec<Request> {
        vec![
            Request::SnapshotList,
            Request::SnapshotCreate,
            Request::SnapshotRestore {
                path: "a/b".into(),
                at: SnapshotAt::Seq(9),
            },
            Request::SnapshotRestore {
                path: "é".repeat(MAX_PATH / 2),
                at: SnapshotAt::Time(1_700_000_000),
            },
            Request::SnapshotRestoreAll {
                at: SnapshotAt::Seq(9),
                polkit: false,
            },
            Request::SnapshotRestoreAll {
                at: SnapshotAt::Time(1_700_000_000),
                polkit: true,
            },
            Request::SnapshotDelete {
                seq: 9,
                polkit: true,
            },
            Request::SnapshotUnpin {
                seq: 1,
                polkit: false,
            },
            Request::SnapshotPending,
            Request::SnapshotCancel { id: 5 },
            Request::RetentionSet {
                hourly: 0,
                daily: 30,
                weekly: 12,
                presence: Offer::Polkit,
            },
            Request::Prompts,
            Request::Approve {
                id: 42,
                decision: Decision::Always,
                polkit: true,
            },
            Request::Approve {
                id: 0,
                decision: Decision::Once,
                polkit: false,
            },
            Request::AgentFeed {
                agent: "claude-code".into(),
            },
            Request::AgentFeed {
                agent: String::new(),
            },
            Request::Review { polkit: true },
            Request::Review { polkit: false },
            Request::Rules,
            Request::GuardStatus,
            Request::Revoke {
                rule: 3,
                policy: [0xab; 32],
            },
            Request::Revoke {
                rule: u32::MAX,
                policy: [0; 32],
            },
            Request::AgentAdd {
                section: "[[agent]]\nname = \"mine\"\n".into(),
                polkit: true,
            },
            Request::AgentAdd {
                section: "x".repeat(MAX_PATH),
                polkit: false,
            },
            Request::Status,
            Request::Lock,
            Request::Verify,
            Request::Log,
            Request::Rotate,
            Request::Mount {
                path: "/home/u/vault".into(),
            },
            Request::Unmount {
                path: "/home/u/vault".into(),
            },
            Request::MountStatus,
            Request::Unlock { recovery: true },
            Request::Unlock { recovery: false },
            Request::Put {
                path: "a/b".into(),
                secret: true,
            },
            Request::Put {
                path: String::new(),
                secret: false,
            },
            Request::Get {
                path: "é".repeat(MAX_PATH / 2),
            },
        ]
    }

    #[test]
    fn a_scope_inode_is_taken_at_the_wire_limit_and_refused_one_above() {
        let message = |id: u64| HolderRequest {
            uid: 1,
            gid: 1,
            pid: 2,
            start_ticks: 3,
            request: Request::AgentScope {
                cgroup: "/a/crypthix-agent-codex-1.scope".into(),
                id,
            },
        };
        let at = message(crate::request::MAX_ID);
        assert_eq!(
            HolderRequest::decode(&at.encode().expect("within the limits")),
            Ok(at)
        );
        let over = message(crate::request::MAX_ID + 1);
        assert_eq!(
            HolderRequest::decode(&over.encode().expect("within the limits")),
            Err(InternalError)
        );
    }

    #[test]
    fn every_request_round_trips() {
        for request in requests()
            .into_iter()
            .chain(guard_requests())
            .chain(rollback_requests())
            .chain(incident_requests())
            .chain(tpm_requests())
            .chain(scope_requests())
        {
            let message = HolderRequest {
                uid: 1234,
                gid: 77,
                pid: 4242,
                start_ticks: 987_654,
                request,
            };
            assert_eq!(
                HolderRequest::decode(&message.encode().expect("within the limits")),
                Ok(message)
            );
        }
    }

    #[test]
    fn no_request_needs_more_descriptors_than_the_front_and_the_key_holder_take() {
        for request in requests()
            .into_iter()
            .chain(tpm_requests())
            .chain(scope_requests())
        {
            assert!(
                request.descriptors() <= crate::fds::MAX_REQUEST_FDS,
                "{request:?}"
            );
        }
    }

    #[test]
    fn a_notify_request_of_another_shape_than_the_encoder_writes_is_refused() {
        let wire = |request: Request| {
            HolderRequest {
                uid: 1,
                gid: 2,
                pid: 3,
                start_ticks: 4,
                request,
            }
            .encode()
            .expect("within the limits")
        };
        // The fixed part is 4 + 4 + 4 + 8 + 1 + 1 (version, uid, gid, pid, ticks, then op).
        let op_at = 21;
        let mut named = wire(Request::NotifyRemove {
            id: [7; 16],
            polkit: false,
        });
        named[op_at] = 44;
        assert!(HolderRequest::decode(&named).is_err(), "a list names none");
        let mut zero = wire(Request::NotifyRemove {
            id: [7; 16],
            polkit: false,
        });
        let text_at = zero.len() - 32;
        zero[text_at..].fill(b'0');
        assert!(HolderRequest::decode(&zero).is_err(), "an ID of zeros");
        let mut key_zero = wire(Request::NotifyKey {
            id: [7; 16],
            polkit: false,
        });
        let key_text_at = key_zero.len() - 32;
        key_zero[key_text_at..].fill(b'0');
        assert!(HolderRequest::decode(&key_zero).is_err(), "no ID of zeros");
        let mut upper = wire(Request::NotifyTest {
            id: Some([0xab; 16]),
        });
        let last = upper.len() - 1;
        upper[last] = b'B';
        assert!(
            HolderRequest::decode(&upper).is_err(),
            "one spelling of an ID"
        );
        let mut flagged = wire(Request::NotifyTest { id: None });
        flagged[op_at + 1] = 1;
        assert!(
            HolderRequest::decode(&flagged).is_err(),
            "a test asks no presence"
        );
        let mut nonsense = wire(Request::NotifyAdd {
            format: "slack".into(),
            url: "https://a.org/".into(),
            polkit: false,
        });
        let space = nonsense
            .iter()
            .position(|b| *b == b' ')
            .expect("a space between the format and the URL");
        nonsense[space] = b'x';
        assert!(
            HolderRequest::decode(&nonsense).is_err(),
            "no format and URL"
        );
    }

    #[test]
    fn a_request_of_any_other_shape_is_refused() {
        let good = HolderRequest {
            uid: 1,
            gid: 2,
            pid: 0,
            start_ticks: 0,
            request: Request::Put {
                path: "ab".into(),
                secret: true,
            },
        }
        .encode()
        .expect("within the limits");
        assert!(good.len() > 3, "a message has a body");
        for n in 0..good.len() {
            assert!(HolderRequest::decode(&good[..n]).is_err(), "prefix {n}");
        }
        let mut long = good.clone();
        long.push(0);
        assert!(HolderRequest::decode(&long).is_err(), "trailing byte");
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] = 0xff;
            if let Ok(decoded) = HolderRequest::decode(&bad) {
                assert_ne!(bad, good);
                assert_eq!(
                    decoded.encode().expect("within the limits"),
                    bad,
                    "a message that decodes re-encodes to itself"
                );
            }
        }
        // A path longer than the limit.
        let mut huge = good;
        let at = huge.len() - 2;
        huge[at - 1] = 0xff;
        huge[at] = 0xff;
        assert!(HolderRequest::decode(&huge).is_err());
    }

    #[test]
    fn a_path_at_the_limit_is_taken_and_one_above_cannot_be_written() {
        let at = |n: usize| {
            HolderRequest {
                uid: 1,
                gid: 2,
                pid: 0,
                start_ticks: 0,
                request: Request::Get {
                    path: "a".repeat(n),
                },
            }
            .encode()
        };
        assert!(HolderRequest::decode(&at(MAX_PATH).expect("at the limit")).is_ok());
        assert_eq!(at(MAX_PATH + 1), Err(InternalError));
    }

    fn reply() -> HolderReply {
        HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: vec![
                ("a".into(), Field::Str("x".into())),
                ("b".into(), Field::Int(u64::MAX)),
                ("c".into(), Field::Bool(true)),
            ],
        }
    }

    #[test]
    fn a_reply_round_trips() {
        let failure = HolderReply {
            ok: false,
            code: Some(ErrorCode::Failed),
            message: "why".into(),
            fields: Vec::new(),
        };
        for r in [reply(), failure] {
            assert_eq!(
                HolderReply::decode(&r.encode().expect("within the limits")),
                Ok(r)
            );
        }
    }

    #[test]
    fn a_reply_of_any_other_shape_is_refused() {
        let good = reply().encode().expect("within the limits");
        assert!(good.len() > 3, "a message has a body");
        for n in 0..good.len() {
            assert!(HolderReply::decode(&good[..n]).is_err(), "prefix {n}");
        }
        let mut long = good;
        long.push(1);
        assert!(HolderReply::decode(&long).is_err());
    }

    #[test]
    fn the_reply_limits_are_exact() {
        let with = |n: usize| HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: (0..n).map(|i| (format!("k{i}"), Field::Int(1))).collect(),
        };
        assert!(HolderReply::decode(&with(MAX_FIELDS).encode().expect("fits")).is_ok());
        assert_eq!(with(MAX_FIELDS + 1).encode(), Err(InternalError));
        let text = |n: usize| HolderReply {
            ok: false,
            code: Some(ErrorCode::Failed),
            message: "m".repeat(n),
            fields: Vec::new(),
        };
        assert!(HolderReply::decode(&text(MAX_TEXT).encode().expect("fits")).is_ok());
        assert_eq!(text(MAX_TEXT + 1).encode(), Err(InternalError));
        let key = |n: usize| HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: vec![("k".repeat(n), Field::Int(1))],
        };
        assert!(HolderReply::decode(&key(MAX_KEY).encode().expect("fits")).is_ok());
        assert_eq!(key(MAX_KEY + 1).encode(), Err(InternalError));
    }

    #[test]
    fn a_reply_is_written_up_to_the_frame_limit_and_not_a_byte_over() {
        // Header: ok, empty code (2), empty message (2), field count = 6 bytes. A text field
        // takes key length, key, kind and text length (5 bytes with a one-byte key) and its text.
        let reply = |last: usize| HolderReply {
            ok: true,
            code: None,
            message: String::new(),
            fields: vec![
                ("a".into(), Field::Str("x".repeat(MAX_TEXT))),
                ("b".into(), Field::Str("x".repeat(MAX_TEXT))),
                ("c".into(), Field::Str("x".repeat(MAX_TEXT))),
                ("z".into(), Field::Str("y".repeat(last))),
            ],
        };
        let last = MAX_FRAME - 6 - 3 * (5 + MAX_TEXT) - 5;
        let exact = reply(last).encode().expect("exactly the limit");
        assert_eq!(exact.len(), MAX_FRAME);
        assert_eq!(HolderReply::decode(&exact), Ok(reply(last)));
        assert_eq!(reply(last + 1).encode(), Err(InternalError));
    }

    #[test]
    fn a_failure_text_is_cut_at_a_character_boundary_and_always_fits() {
        let long = "é".repeat(MAX_MESSAGE);
        let failure = HolderReply::failure(ErrorCode::Failed, &long);
        assert!(failure.message.len() <= MAX_MESSAGE);
        assert!(failure.message.chars().all(|c| c == 'é'));
        assert!(HolderReply::decode(&failure.encode().expect("fits")).is_ok());
        let exact = "m".repeat(MAX_MESSAGE);
        assert_eq!(HolderReply::failure(ErrorCode::Busy, &exact).message, exact);
    }

    #[test]
    fn an_unknown_code_or_a_code_on_a_success_is_refused() {
        let mut failure = HolderReply::failure(ErrorCode::Locked, "x")
            .encode()
            .expect("fits");
        // The code text starts after the ok byte and its 2-byte length: "locked" -> "lockeD".
        failure[3 + 5] = b'D';
        assert!(HolderReply::decode(&failure).is_err());
        let mut success = reply().encode().expect("fits");
        success[2] = 1; // a code of one byte on a success
        assert!(HolderReply::decode(&success).is_err());
    }

    #[test]
    fn an_approval_has_one_reading_and_its_two_fields_are_zero_in_every_other_request() {
        let message = |request| HolderRequest {
            uid: 1,
            gid: 1,
            pid: 5,
            start_ticks: 6,
            request,
        };
        let approve = message(Request::Approve {
            id: crate::request::MAX_ID,
            decision: Decision::Once,
            polkit: false,
        });
        let good = approve.encode().expect("encodes");
        assert_eq!(HolderRequest::decode(&good), Ok(approve));
        // Offsets: version 0, uid 1, gid 5, pid 9, start 13, op 21, flag 22, decision 23,
        // id 24, length 32.
        let with = |at: usize, bytes: &[u8]| {
            let mut copy = good.clone();
            copy[at..at + bytes.len()].copy_from_slice(bytes);
            copy
        };
        for decision in [0, 4, 255] {
            assert!(
                HolderRequest::decode(&with(23, &[decision])).is_err(),
                "{decision}"
            );
        }
        assert!(
            HolderRequest::decode(&with(24, &(crate::request::MAX_ID + 1).to_be_bytes())).is_err(),
            "an id one over the range"
        );
        let mut named = good.clone();
        named[33] = 1;
        named.push(b'x');
        assert!(
            HolderRequest::decode(&named).is_err(),
            "an approval names no path"
        );
        // A status with a decision or an id is not a status.
        let status = message(Request::Status).encode().expect("encodes");
        for (at, bytes) in [(23, 1_u8), (31, 1)] {
            let mut copy = status.clone();
            copy[at] = bytes;
            assert!(HolderRequest::decode(&copy).is_err(), "byte {at}");
        }
    }
}

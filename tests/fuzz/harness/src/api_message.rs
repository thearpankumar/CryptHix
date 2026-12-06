//! The API message parsers and framing (M-29, T-19): no input panics or allocates past its bound,
//! what the request parser accepts is exactly what an independent reading (`serde_json`) accepts
//! and means (with exactly the keys of its method), what the answer reader accepts is what that
//! reading gives, the messages between the daemon's processes (the front and the key holder, the
//! mount process and the key holder, the mount process and the decider) decode only to what they
//! encode back to byte for byte, and an answer the daemon renders is JSON that reads back to the
//! text it was given.

use crypthix_api::admin_channel::{AdminAsk, AdminReply};
use crypthix_api::frame::{FrameError, read_frame};
use crypthix_api::internal::{HolderReply, HolderRequest, MAX_FRAME};
use crypthix_api::request::{
    ErrorCode, Field, Request, RequestError, RollbackMode, RollbackScope, SnapshotAt,
    error_response, ok_response, parse_answer, parse_request,
};
use crypthix_api::vault_channel::{self, Answer, Ask, Question, Ruling};

/// Checks one parse against the independent reading. Split out so a test can show that a
/// disagreement is caught.
///
/// # Panics
///
/// If the parser accepted what the oracle refuses, or read another meaning.
pub fn check(
    data: &[u8],
    ours: &Result<(u64, Request), RequestError>,
    oracle: &Result<serde_json::Value, serde_json::Error>,
) {
    let Ok((id, request)) = ours else {
        return;
    };
    assert!(
        data.len() <= 64 * 1024,
        "accepted a message over the size limit"
    );
    let value = oracle
        .as_ref()
        .expect("the oracle refuses a message the parser accepted");
    let object = value.as_object().expect("an accepted message is an object");
    assert_eq!(
        object.get("id").and_then(serde_json::Value::as_u64),
        Some(*id)
    );
    let method = object
        .get("method")
        .and_then(serde_json::Value::as_str)
        .expect("method");
    let (allowed, required) = keys_of(request);
    for key in object.keys() {
        assert!(
            ["id", "method"].contains(&key.as_str()) || allowed.contains(&key.as_str()),
            "a key beyond the method's own was accepted: {key}"
        );
    }
    for key in required {
        assert!(
            object.contains_key(*key),
            "a required key is missing: {key}"
        );
    }
    check_meaning(object, method, request);
}

/// A rollback: its flags as `serde_json` reads them, and the hash of the program in 64 hex digits
/// in any case.
fn check_rollback(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    request: &Request,
) {
    use std::fmt::Write;
    let Request::Rollback {
        offender,
        scope,
        mode,
        snapshot,
    } = request
    else {
        unreachable!("called for a rollback");
    };
    assert_eq!(method, "rollback");
    let on = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    assert_eq!(
        (
            *scope == RollbackScope::Vault,
            *mode == RollbackMode::DryRun,
            *mode == RollbackMode::Polkit
        ),
        (on("whole"), on("dry_run"), on("polkit"))
    );
    assert_eq!(
        *snapshot,
        object.get("snapshot").and_then(serde_json::Value::as_u64)
    );
    assert!(
        matches!(snapshot, None | Some(1..)),
        "a snapshot is a number from 1"
    );
    let named = object.get("program").and_then(serde_json::Value::as_str);
    let written = offender.map(|h| {
        h.iter().fold(String::new(), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        })
    });
    assert_eq!(written, named.map(str::to_ascii_lowercase));
    assert!(
        !(on("dry_run") && on("polkit")),
        "a dry run offers no presence"
    );
}

/// An incident request (A15): its number from 1, as the oracle reads it, and its presence flag.
fn check_incident(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    request: &Request,
) {
    let number = object.get("incident").and_then(serde_json::Value::as_u64);
    match request {
        Request::IncidentList => assert_eq!(method, "incident_list"),
        Request::IncidentShow { incident } => {
            assert_eq!(method, "incident_show");
            assert_eq!(Some(*incident), number);
            assert!(*incident >= 1, "an incident is a number from 1");
        }
        Request::IncidentClose { incident, polkit }
        | Request::IncidentRotate { incident, polkit }
        | Request::IncidentRevoke { incident, polkit } => {
            assert!(
                matches!(
                    (request, method),
                    (Request::IncidentClose { .. }, "incident_close")
                        | (Request::IncidentRotate { .. }, "incident_rotate")
                        | (Request::IncidentRevoke { .. }, "incident_revoke")
                ),
                "an incident action under another name"
            );
            assert_eq!(Some(*incident), number);
            assert!(*incident >= 1, "an incident is a number from 1");
            assert_eq!(
                object
                    .get("polkit")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                *polkit
            );
        }
        _ => unreachable!("called for an incident request"),
    }
}

/// What an accepted request means, read from the oracle's object: its method and each value.
#[expect(clippy::too_many_lines, reason = "a flat match over every method")]
fn check_meaning(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    request: &Request,
) {
    let path = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let flag = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    match request {
        Request::Status => assert_eq!(method, "status"),
        Request::Lock => assert_eq!(method, "lock"),
        Request::Verify => assert_eq!(method, "verify"),
        Request::Log => assert_eq!(method, "log"),
        Request::Rotate => assert_eq!(method, "rotate"),
        Request::Prompts => assert_eq!(method, "prompts"),
        Request::Approve {
            id,
            decision,
            polkit,
        } => check_approve(object, method, *id, decision.as_str(), *polkit),
        Request::Unlock { recovery } => {
            assert_eq!(method, "unlock");
            assert_eq!(*recovery, flag("recovery"));
        }
        Request::Put { path: p, secret } => {
            assert_eq!(method, "put");
            assert_eq!(Some(p.clone()), path("path"));
            assert_eq!(*secret, flag("secret"));
        }
        Request::Get { path: p } => {
            assert_eq!(method, "get");
            assert_eq!(Some(p.clone()), path("path"));
        }
        Request::Mount { path: p } => {
            assert_eq!(method, "mount");
            assert_eq!(Some(p.clone()), path("path"));
        }
        Request::Unmount { path: p } => {
            assert_eq!(method, "unmount");
            assert_eq!(Some(p.clone()), path("path"));
        }
        Request::MountStatus => assert_eq!(method, "mount_status"),
        Request::AgentFeed { agent } => {
            assert_eq!(method, "agent_feed");
            assert_eq!(agent.clone(), path("agent").unwrap_or_default());
        }
        Request::Review { polkit } => {
            assert_eq!(method, "review");
            assert_eq!(*polkit, flag("polkit"));
        }
        Request::AgentAdd { section, polkit } => {
            assert_eq!(method, "agent_add");
            assert_eq!(Some(section.clone()), path("section"));
            assert_eq!(*polkit, flag("polkit"));
        }
        Request::AgentScope { cgroup, id } => check_scope(object, method, cgroup, *id),
        Request::Rules => assert_eq!(method, "rules"),
        Request::GuardStatus => assert_eq!(method, "guard_status"),
        Request::GuardLearning => assert_eq!(method, "guard_learning"),
        Request::GuardExcept { .. }
        | Request::GuardUnfreeze { .. }
        | Request::GuardConfig { .. } => {
            check_guard(object, method, request);
        }
        Request::SnapshotPending => assert_eq!(method, "snapshot_pending"),
        Request::SnapshotCancel { .. }
        | Request::SnapshotDelete { .. }
        | Request::SnapshotUnpin { .. }
        | Request::RetentionSet { .. } => check_lock(object, method, request),
        Request::Revoke { rule, policy } => check_revoke(object, method, *rule, policy),
        Request::SnapshotList => assert_eq!(method, "snapshot_list"),
        Request::SnapshotCreate => assert_eq!(method, "snapshot_create"),
        Request::SnapshotRestore { path: p, at } => check_restore(object, method, p, at),
        Request::Rollback { .. } => check_rollback(object, method, request),
        Request::SnapshotRestoreAll { at, polkit } => {
            assert_eq!(method, "snapshot_restore_all");
            let number = |key: &str| object.get(key).and_then(serde_json::Value::as_u64);
            match at {
                SnapshotAt::Seq(n) => assert_eq!((Some(*n), *n >= 1), (number("seq"), true)),
                SnapshotAt::Time(t) => assert_eq!(Some(*t), number("time")),
            }
            assert_eq!(
                object
                    .get("polkit")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                *polkit
            );
        }
        Request::IncidentList
        | Request::IncidentShow { .. }
        | Request::IncidentClose { .. }
        | Request::IncidentRotate { .. }
        | Request::IncidentRevoke { .. } => check_incident(object, method, request),
        Request::TpmStatus
        | Request::TpmEnrol { .. }
        | Request::TpmRemove { .. }
        | Request::TpmReseal { .. }
        | Request::UnlockTpm { .. } => check_tpm(object, method, request),
        Request::NotifyList
        | Request::NotifyAdd { .. }
        | Request::NotifyRemove { .. }
        | Request::NotifyKey { .. }
        | Request::NotifyTest { .. } => {
            check_notify(object, method, request);
        }
        _ => panic!("a request the harness does not know"),
    }
}

/// The meaning of an accepted TPM request (O3), read from the oracle's object and a second
/// reading of the PCR list and the boot states: at most 8 PCRs, each 0 to 23 with no leading
/// zero, at most 4 states of 1 to 8 values of exactly 64 hex digits.
fn check_tpm(object: &serde_json::Map<String, serde_json::Value>, method: &str, request: &Request) {
    let flag = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    let text = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    match request {
        Request::TpmStatus => assert_eq!(method, "tpm_status"),
        Request::TpmEnrol {
            pcrs,
            pin,
            consent,
            polkit,
        } => {
            assert_eq!(method, "tpm_enrol");
            let given = text("pcrs");
            let again: Vec<u8> = if given.is_empty() {
                Vec::new()
            } else {
                given
                    .split(',')
                    .map(|part| {
                        assert!(!part.is_empty() && (part.len() == 1 || !part.starts_with('0')));
                        part.parse::<u8>().expect("a number")
                    })
                    .collect()
            };
            assert_eq!(&again, pcrs);
            assert!(pcrs.len() <= 8 && pcrs.iter().all(|pcr| *pcr <= 23));
            assert_eq!(
                (*pin, *consent, *polkit),
                (flag("pin"), flag("consent"), flag("polkit"))
            );
        }
        Request::TpmRemove { polkit } => {
            assert_eq!(method, "tpm_remove");
            assert_eq!(*polkit, flag("polkit"));
        }
        Request::TpmReseal {
            states,
            pin,
            polkit,
        } => {
            assert_eq!(method, "tpm_reseal");
            let given = text("states");
            let again: Vec<Vec<[u8; 32]>> = if given.is_empty() {
                Vec::new()
            } else {
                given
                    .split(';')
                    .map(|state| {
                        state
                            .split(',')
                            .map(|hash| {
                                assert_eq!(hash.len(), 64);
                                let mut out = [0_u8; 32];
                                for (at, byte) in out.iter_mut().enumerate() {
                                    *byte = u8::from_str_radix(&hash[at * 2..at * 2 + 2], 16)
                                        .expect("hex");
                                }
                                out
                            })
                            .collect()
                    })
                    .collect()
            };
            assert_eq!(&again, states);
            assert!(states.len() <= 4 && states.iter().all(|s| (1..=8).contains(&s.len())));
            assert_eq!((*pin, *polkit), (flag("pin"), flag("polkit")));
        }
        Request::UnlockTpm { pin } => {
            assert_eq!(method, "unlock_tpm");
            assert_eq!(*pin, flag("pin"));
        }
        _ => unreachable!("only the TPM requests come here"),
    }
}

/// The meaning of an accepted notice request (M4): the destination is 32 lower-case hex digits
/// that are not all zeros, and the text of an add is what the oracle read.
fn check_notify(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    request: &Request,
) {
    let text = |key: &str| object.get(key).and_then(serde_json::Value::as_str);
    let hex = crypthix_api::request::id16_hex;
    match request {
        Request::NotifyList => assert_eq!(method, "notify_list"),
        Request::NotifyAdd {
            format,
            url,
            polkit,
        } => {
            assert_eq!(method, "notify_add");
            assert_eq!(
                (text("format"), text("url")),
                (Some(format.as_str()), Some(url.as_str()))
            );
            assert_eq!(
                object
                    .get("polkit")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                *polkit
            );
        }
        Request::NotifyRemove { id, polkit } => {
            assert_eq!(method, "notify_remove");
            assert_eq!(text("destination"), Some(hex(id).as_str()));
            assert_ne!(*id, [0; 16]);
            assert_eq!(
                object
                    .get("polkit")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                *polkit
            );
        }
        Request::NotifyKey { id, polkit } => {
            assert_eq!(method, "notify_key");
            assert_eq!(text("destination"), Some(hex(id).as_str()));
            assert_ne!(*id, [0; 16]);
            assert_eq!(
                object
                    .get("polkit")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                *polkit
            );
        }
        Request::NotifyTest { id } => {
            assert_eq!(method, "notify_test");
            assert_eq!(text("destination"), id.as_ref().map(hex).as_deref());
        }
        _ => unreachable!("only the notice requests come here"),
    }
}

/// The meaning of an accepted request of the guard that asks for presence (A8, A16): an
/// exception, an unfreeze or a new `guard.toml`, read from the oracle's object.
fn check_guard(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    request: &Request,
) {
    let path = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let flag = |key: &str| {
        object
            .get(key)
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    };
    match request {
        Request::GuardExcept { program, polkit } => {
            assert_eq!(method, "guard_except");
            assert_eq!(*polkit, flag("polkit"));
            let hex = path("program").expect("program");
            assert_eq!(
                crypthix_api::request::hash_hex(program),
                hex.to_ascii_lowercase()
            );
        }
        Request::GuardUnfreeze { scope, polkit } => {
            assert_eq!(method, "guard_unfreeze");
            assert_eq!(*polkit, flag("polkit"));
            let named = path("scope").expect("scope");
            match scope {
                None => assert_eq!(named, "vault"),
                Some(hash) => assert_eq!(
                    crypthix_api::request::hash_hex(hash),
                    named.to_ascii_lowercase()
                ),
            }
        }
        Request::GuardConfig { text, polkit } => {
            assert_eq!(method, "guard_config");
            assert_eq!(*polkit, flag("polkit"));
            assert_eq!(path("text").as_deref(), Some(text.as_str()));
        }
        _ => panic!("not a guard request"),
    }
}

/// The meaning of an accepted lock request (E17), read from the oracle's object: each number is
/// the one in the text, a snapshot or a pending change is named by one of 1 or more, and a
/// retention names at least one tier.
fn check_lock(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    request: &Request,
) {
    let number = |key: &str| object.get(key).and_then(serde_json::Value::as_u64);
    let flag = object
        .get("polkit")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    match request {
        Request::SnapshotCancel { id } => {
            assert_eq!(method, "snapshot_cancel");
            assert_eq!(
                Some(*id),
                number("pending"),
                "the pending change is the one named"
            );
            assert!(*id >= 1, "a pending change is named by 1 or more");
        }
        Request::SnapshotDelete { seq, polkit } | Request::SnapshotUnpin { seq, polkit } => {
            let want = if matches!(request, Request::SnapshotDelete { .. }) {
                "snapshot_delete"
            } else {
                "snapshot_unpin"
            };
            assert_eq!(method, want);
            assert_eq!(Some(*seq), number("seq"), "the snapshot is the one named");
            assert!(*seq >= 1, "a snapshot is named by 1 or more");
            assert_eq!(*polkit, flag);
        }
        Request::RetentionSet {
            hourly,
            daily,
            weekly,
            presence,
        } => {
            assert_eq!(method, "retention_set");
            for (key, value) in [("hourly", hourly), ("daily", daily), ("weekly", weekly)] {
                assert_eq!(*value, number(key).unwrap_or(0), "{key}");
            }
            assert!(hourly + daily + weekly > 0, "a retention of no tier");
            let named = object
                .get("presence")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("none");
            assert_eq!(presence.name(), named);
        }
        _ => panic!("not a lock request"),
    }
}

/// A launcher scope names its control group and a scope number.
fn check_scope(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    cgroup: &str,
    id: u64,
) {
    assert_eq!(method, "agent_scope");
    assert_eq!(
        object.get("cgroup").and_then(serde_json::Value::as_str),
        Some(cgroup)
    );
    assert_eq!(
        object.get("scope_id").and_then(serde_json::Value::as_u64),
        Some(id)
    );
}

/// A revocation names a rule by a number and the policy by 64 hex digits.
fn check_revoke(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    rule: u32,
    policy: &[u8; 32],
) {
    assert_eq!(method, "revoke");
    assert_eq!(
        object.get("rule").and_then(serde_json::Value::as_u64),
        Some(u64::from(rule))
    );
    let hex = object
        .get("policy")
        .and_then(serde_json::Value::as_str)
        .expect("policy");
    assert_eq!(hex.len(), 64, "a hash is 64 digits");
    assert_eq!(
        crypthix_api::request::hash_hex(policy),
        hex.to_ascii_lowercase()
    );
}

/// The keys each method may carry besides `id` and `method`, and the ones it needs.
fn keys_of(request: &Request) -> (&'static [&'static str], &'static [&'static str]) {
    match request {
        Request::Status
        | Request::Lock
        | Request::Verify
        | Request::Log
        | Request::Rotate
        | Request::Prompts
        | Request::Rules
        | Request::GuardStatus
        | Request::GuardLearning
        | Request::SnapshotPending
        | Request::MountStatus
        | Request::SnapshotList
        | Request::IncidentList
        | Request::TpmStatus
        | Request::NotifyList
        | Request::SnapshotCreate => (&[], &[]),
        Request::SnapshotRestore { at, .. } => match at {
            SnapshotAt::Seq(_) => (&["path", "seq"], &["path", "seq"]),
            SnapshotAt::Time(_) => (&["path", "time"], &["path", "time"]),
        },
        Request::Revoke { .. } => (&["rule", "policy"], &["rule", "policy"]),
        Request::SnapshotRestoreAll { at, .. } => match at {
            SnapshotAt::Seq(_) => (&["seq", "polkit"], &["seq"]),
            SnapshotAt::Time(_) => (&["time", "polkit"], &["time"]),
        },
        Request::Rollback { .. } => (&["program", "whole", "dry_run", "polkit", "snapshot"], &[]),
        Request::SnapshotCancel { .. } => (&["pending"], &["pending"]),
        Request::SnapshotDelete { .. } | Request::SnapshotUnpin { .. } => {
            (&["seq", "polkit"], &["seq"])
        }
        Request::RetentionSet { .. } => (&["hourly", "daily", "weekly", "presence"], &[]),
        Request::Approve { .. } => (&["prompt", "answer", "polkit"], &["prompt", "answer"]),
        Request::AgentFeed { .. } => (&["agent"], &[]),
        Request::Review { .. } | Request::TpmRemove { .. } => (&["polkit"], &[]),
        Request::AgentAdd { .. } => (&["section", "polkit"], &["section"]),
        Request::GuardExcept { .. } => (&["program", "polkit"], &["program"]),
        Request::GuardUnfreeze { .. } => (&["scope", "polkit"], &["scope"]),
        Request::GuardConfig { .. } => (&["text", "polkit"], &["text"]),
        Request::IncidentShow { .. } => (&["incident"], &["incident"]),
        Request::IncidentClose { .. }
        | Request::IncidentRotate { .. }
        | Request::IncidentRevoke { .. } => (&["incident", "polkit"], &["incident"]),
        Request::AgentScope { .. } => (&["cgroup", "scope_id"], &["cgroup", "scope_id"]),
        Request::Unlock { .. } => (&["recovery"], &[]),
        Request::TpmEnrol { .. } => (&["pcrs", "pin", "consent", "polkit"], &[]),
        Request::TpmReseal { .. } => (&["states", "pin", "polkit"], &[]),
        Request::UnlockTpm { .. } => (&["pin"], &[]),
        Request::NotifyAdd { .. } => (&["format", "url", "polkit"], &["format", "url"]),
        Request::NotifyRemove { .. } | Request::NotifyKey { .. } => {
            (&["destination", "polkit"], &["destination"])
        }
        Request::NotifyTest { .. } => (&["destination"], &[]),
        Request::Put { .. } => (&["path", "secret"], &["path"]),
        Request::Get { .. } | Request::Mount { .. } | Request::Unmount { .. } => {
            (&["path"], &["path"])
        }
        _ => panic!("a request the harness does not know"),
    }
}

/// The meaning of an accepted `snapshot_restore`, read from the oracle's object.
fn check_restore(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    path: &str,
    at: &SnapshotAt,
) {
    assert_eq!(method, "snapshot_restore");
    assert_eq!(
        object.get("path").and_then(serde_json::Value::as_str),
        Some(path)
    );
    assert!(!path.is_empty(), "an empty path was accepted");
    let number = |key: &str| object.get(key).and_then(serde_json::Value::as_u64);
    match at {
        SnapshotAt::Seq(n) => assert_eq!((Some(*n), *n >= 1), (number("seq"), true)),
        SnapshotAt::Time(t) => assert_eq!(Some(*t), number("time")),
    }
}

/// The meaning of an accepted `approve`, read from the oracle's object.
fn check_approve(
    object: &serde_json::Map<String, serde_json::Value>,
    method: &str,
    id: u64,
    answer: &str,
    polkit: bool,
) {
    assert_eq!(method, "approve");
    assert_eq!(
        object.get("prompt").and_then(serde_json::Value::as_u64),
        Some(id)
    );
    assert_eq!(
        object.get("answer").and_then(serde_json::Value::as_str),
        Some(answer)
    );
    assert_eq!(
        polkit,
        object
            .get("polkit")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
    );
}

/// Checks the answer reader against the independent reading.
///
/// # Panics
///
/// If the reader accepted what the oracle refuses or read another meaning.
fn check_answer(data: &[u8]) {
    let Ok(answer) = parse_answer(data) else {
        return;
    };
    let value: serde_json::Value =
        serde_json::from_slice(data).expect("the oracle refuses an answer the reader accepted");
    assert_eq!(value["id"].as_u64(), Some(answer.id));
    assert_eq!(value["ok"].as_bool(), Some(answer.ok));
    if answer.ok {
        let result = value["result"].as_object().expect("a result object");
        assert_eq!(result.len(), answer.fields.len(), "fields lost or invented");
        for key in result.keys() {
            assert!(answer.fields.contains_key(key), "field {key} lost");
        }
    } else {
        assert_eq!(value["error"]["code"].as_str(), Some(answer.code.as_str()));
        assert_eq!(
            value["error"]["message"].as_str(),
            Some(answer.message.as_str())
        );
    }
}

/// Checks the messages between the daemon's two processes: a message that decodes encodes back
/// to the same bytes (there is one reading), and one that cannot be written within the limits is
/// one that is over the frame.
///
/// # Panics
///
/// If a message decodes to something that does not encode back to it.
fn check_internal(data: &[u8]) {
    if let Ok(request) = HolderRequest::decode(data) {
        assert_eq!(
            request.encode().as_deref(),
            Ok(data),
            "a request has two readings"
        );
    }
    if let Ok(reply) = HolderReply::decode(data) {
        match reply.encode() {
            Ok(bytes) => assert_eq!(bytes, data, "a reply has two readings"),
            Err(_) => assert!(
                data.len() > MAX_FRAME,
                "a reply within the frame could not be written back"
            ),
        }
        assert_eq!(
            reply.ok,
            reply.code.is_none(),
            "a code on a success or none on a failure"
        );
        if let Some(code) = reply.code {
            assert_eq!(code.as_str().parse::<ErrorCode>(), Ok(code));
        }
    }
    // The vault channel: one reading, within the limits each side reads.
    if let Ok(ask) = Ask::decode(data) {
        assert_eq!(ask.encode().as_deref(), Ok(data), "an ask has two readings");
        assert!(data.len() <= vault_channel::MAX_ASK);
    }
    if let Ok(answer) = Answer::decode(data) {
        assert_eq!(
            answer.encode().as_deref(),
            Ok(data),
            "an answer has two readings"
        );
        assert!(data.len() <= vault_channel::MAX_ANSWER);
        if let Answer::Failed(code) = answer {
            assert!((1..=4095).contains(&code));
        }
    }
    // The channel between the key holder and the decider for prompts and policy changes.
    if let Ok(ask) = AdminAsk::decode(data) {
        assert_eq!(
            ask.encode().as_deref(),
            Ok(data),
            "an admin ask has two readings"
        );
    }
    if let Ok(reply) = AdminReply::decode(data) {
        assert_eq!(
            reply.encode().as_deref(),
            Ok(data),
            "an admin reply has two readings"
        );
    }
    // The decider's channel: one reading, within its limits.
    if let Ok(question) = Question::decode(data) {
        assert_eq!(
            question.encode().as_deref(),
            Ok(data),
            "a question has two readings"
        );
        assert!(data.len() <= vault_channel::MAX_QUESTION);
    }
    if let Ok(ruling) = Ruling::decode(data) {
        assert_eq!(
            ruling.encode().as_deref(),
            Ok(data),
            "a ruling has two readings"
        );
        assert!(data.len() <= vault_channel::MAX_RULING);
    }
}

/// Runs the properties on `data`.
///
/// # Panics
///
/// If a property fails.
pub fn api_message(data: &[u8]) {
    let ours = parse_request(data);
    let oracle: Result<serde_json::Value, _> = serde_json::from_slice(data);
    check(data, &ours, &oracle);
    check_answer(data);
    check_internal(data);

    // Framing: whatever the bytes claim, a frame over the limit is refused without reading it,
    // and one within it is exactly the claimed bytes.
    match read_frame(&mut &data[..], 4096) {
        Ok(body) => {
            assert!(body.len() <= 4096);
            assert_eq!(&data[4..4 + body.len()], &body[..]);
        }
        Err(FrameError::TooLong) => {
            let claimed = data
                .get(..4)
                .map(|h| u32::from_be_bytes([h[0], h[1], h[2], h[3]]));
            assert!(claimed.is_some_and(|n| n > 4096));
        }
        Err(FrameError::Closed) => assert_eq!(data.len(), 0),
        Err(FrameError::Io(_)) => assert!(data.len() < 4 + 4096),
    }

    // An answer carrying the input as text is JSON that gives the text back.
    let text = String::from_utf8_lossy(data).into_owned();
    let answer = error_response(7, ErrorCode::Failed, &text);
    let read: serde_json::Value = serde_json::from_slice(&answer).expect("the answer is JSON");
    assert_eq!(read["error"]["message"].as_str(), Some(text.as_str()));
    let answer = ok_response(7, &[("text", Field::Str(text.clone()))]);
    let read: serde_json::Value = serde_json::from_slice(&answer).expect("the answer is JSON");
    assert_eq!(read["result"]["text"].as_str(), Some(text.as_str()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "the oracle refuses")]
    fn a_message_the_oracle_refuses_but_the_parser_accepted_is_caught() {
        let ours = Ok((1, Request::Status));
        let oracle: Result<serde_json::Value, _> = serde_json::from_slice(b"{");
        check(b"{", &ours, &oracle);
    }

    #[test]
    #[should_panic(expected = "assertion")]
    fn another_meaning_is_caught() {
        let ours = Ok((1, Request::Status));
        let data = br#"{"id":2,"method":"status"}"#;
        let oracle: Result<serde_json::Value, _> = serde_json::from_slice(data);
        check(data, &ours, &oracle);
    }

    #[test]
    #[should_panic(expected = "a key beyond the method's own")]
    fn a_key_the_method_does_not_take_is_caught_whatever_the_count() {
        // Three keys is what `unlock` and `get` have with their one extra key, so a count alone
        // would not see this.
        let data = br#"{"id":1,"method":"unlock","x":1}"#;
        let ours = Ok((1, Request::Unlock { recovery: false }));
        let oracle: Result<serde_json::Value, _> = serde_json::from_slice(data);
        check(data, &ours, &oracle);
    }

    #[test]
    #[should_panic(expected = "a key beyond the method's own")]
    fn a_put_with_an_unknown_key_is_caught() {
        let data = br#"{"id":1,"method":"put","path":"a","x":1}"#;
        let ours = Ok((
            1,
            Request::Put {
                path: "a".into(),
                secret: false,
            },
        ));
        let oracle: Result<serde_json::Value, _> = serde_json::from_slice(data);
        check(data, &ours, &oracle);
    }

    #[test]
    fn an_answer_is_read_as_the_oracle_reads_it() {
        check_answer(br#"{"id":1,"ok":true,"result":{"a":1}}"#);
        check_answer(br#"{"id":1,"ok":false,"error":{"code":"locked","message":"m"}}"#);
        check_answer(b"not json");
    }

    #[test]
    fn the_internal_messages_have_one_reading() {
        let request = HolderRequest {
            uid: 5,
            gid: 6,
            pid: 0,
            start_ticks: 0,
            request: Request::Get { path: "a".into() },
        };
        check_internal(&request.encode().expect("encodes"));
        for snapshot in [
            Request::SnapshotList,
            Request::SnapshotCreate,
            Request::SnapshotRestoreAll {
                at: SnapshotAt::Seq(3),
                polkit: true,
            },
            Request::Rollback {
                offender: Some([3; 32]),
                scope: RollbackScope::Vault,
                mode: RollbackMode::Polkit,
                snapshot: Some(2),
            },
            Request::SnapshotRestore {
                path: "a/b".into(),
                at: SnapshotAt::Seq(3),
            },
            Request::SnapshotRestore {
                path: "a/b".into(),
                at: SnapshotAt::Time(1_700_000_000),
            },
        ] {
            let request = HolderRequest {
                request: snapshot,
                ..request.clone()
            };
            check_internal(&request.encode().expect("encodes"));
        }
        let reply = HolderReply::failure(ErrorCode::Locked, "x");
        check_internal(&reply.encode().expect("encodes"));
        check_internal(&[1, 0, 0]);
        let ask = Ask::Read {
            path: b"a".to_vec(),
            offset: 1,
            len: 2,
        };
        check_internal(&ask.encode().expect("encodes"));
        check_internal(&Answer::Failed(2).encode().expect("encodes"));
        check_internal(&[vault_channel::DATA, 1]);
        check_internal(&Question::Classify(b"a".to_vec()).encode().expect("encodes"));
        check_internal(&Ruling::Refused("x".into()).encode().expect("encodes"));
    }

    #[test]
    fn a_plain_request_passes() {
        api_message(br#"{"id":2,"method":"put","path":"a","secret":true}"#);
        api_message(b"");
        api_message(&[0xff; 9]);
    }
}

//! The key holder's part of prompts and protected changes (A3, A14, M-7, M-31): its channel to
//! the decider, the log writes an answer makes, the hash of the policy the log names, and the
//! summaries of denials.

use std::fmt::Write;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::Duration;

use crypthix_api::admin_channel::{AdminAsk, AdminReply, MAX_ADMIN, PromptRecord};
use crypthix_api::fds::{recv_frame, send_frame};
use crypthix_api::internal::HolderReply;
use crypthix_api::request::{ErrorCode, Field};
use crypthix_fs::vault_backend::SharedVault;
use crypthix_log::{Draft, KIND_GUARD_ALERT};
use crypthix_vault::held::HeldVault;

use crate::approve::{Decider, Ledger};

/// How long the key holder waits for one answer of the decider.
const DECIDER_WAIT: Duration = Duration::from_secs(10);
/// The longest list of prompts one reply shows, in bytes of text (a field holds 4,096).
const MAX_LIST_TEXT: usize = 3_800;

/// The key holder's end of the channel to the decider.
#[derive(Default)]
pub struct AdminLink(Mutex<Option<UnixStream>>);

impl AdminLink {
    /// Takes the channel the front made; false if there is one already.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the link, which is a bug.
    pub fn attach(&self, stream: UnixStream) -> bool {
        let mut held = self.0.lock().expect("the admin link is not poisoned");
        if held.is_some() {
            return false;
        }
        *held = Some(stream);
        true
    }
}

impl Decider for AdminLink {
    fn call(&self, ask: &AdminAsk) -> Result<AdminReply, String> {
        let unanswered = || "the decider did not answer".to_owned();
        let mut held = self.0.lock().expect("the admin link is not poisoned");
        let stream = held.as_ref().ok_or_else(unanswered)?;
        let answer = (|| {
            stream.set_read_timeout(Some(DECIDER_WAIT)).ok()?;
            send_frame(stream, &ask.encode().ok()?, &[]).ok()?;
            let (body, _) = recv_frame(stream, MAX_ADMIN, 0).ok()?;
            AdminReply::decode(&body).ok()
        })();
        if answer.is_none() {
            // A channel that failed once is closed for good: the next question is refused.
            *held = None;
        }
        answer.ok_or_else(unanswered)
    }
}

/// The log of a vault the owner thread holds, as an answer writes it.
pub struct VaultLedger<'a> {
    /// The vault, locked only for each append.
    pub vault: &'a SharedVault,
    /// The time of the entries, in Unix seconds.
    pub now: u64,
}

impl Ledger for VaultLedger<'_> {
    fn append(&mut self, drafts: Vec<Draft>) -> Result<(), String> {
        let mut guard = self
            .vault
            .lock()
            .map_err(|_| "the vault was given up".to_owned())?;
        let vault = guard
            .as_mut()
            .ok_or_else(|| "the vault was given up".to_owned())?;
        vault
            .append_log(drafts, self.now)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// Tells the decider which policy hash the log names for `uid`, so a policy file is held to it
/// (M-7). A log that cannot be read says none: the file is then not used.
pub fn push_expected(link: &AdminLink, uid: u32, vault: &SharedVault) {
    let policy = vault
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(HeldVault::latest_policy))
        .and_then(Result::ok)
        .flatten();
    let _ = link.call(&AdminAsk::Expect { uid, policy });
}

/// The denial summaries the decider has for `uid`, written to the log as entries of the ordinary
/// quota. Returns whether the vault changed.
pub fn flush_denials(link: &AdminLink, uid: u32, vault: &SharedVault, now: u64) -> bool {
    let Ok(AdminReply::Summaries(list)) = link.call(&AdminAsk::Summaries { uid }) else {
        return false;
    };
    if list.is_empty() {
        return false;
    }
    let drafts = list
        .into_iter()
        .map(|details| Draft {
            kind: KIND_GUARD_ALERT,
            details,
        })
        .collect();
    vault
        .lock()
        .ok()
        .and_then(|mut guard| guard.as_mut().map(|v| v.append_log(drafts, now)))
        .is_some_and(|result| result.is_ok())
}

/// The start time of process `pid` in clock ticks (field 22 of `/proc/PID/stat`), which with the
/// process ID names one process for polkit (CVE-2013-4288).
#[must_use]
pub fn start_ticks_of(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may hold anything: the fields start after the
    // last closing one.
    let rest = stat.rsplit_once(')')?.1;
    rest.split_whitespace().nth(19)?.parse().ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, b| {
        let _ = write!(text, "{b:02x}");
        text
    })
}

/// A byte string for a terminal: printable ASCII as it is, anything else as `?`.
fn plain(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| {
            if (0x20..0x7f).contains(b) {
                char::from(*b)
            } else {
                '?'
            }
        })
        .collect()
}

/// The name of an operation code of a prompt.
const fn operation_name(code: u8) -> &'static str {
    match code {
        1 => "lookup",
        2 => "list",
        3 => "attributes",
        4 => "extended attribute",
        5 => "read",
        6 => "write",
        _ => "an operation",
    }
}

/// One prompt as a line: the program (path and hash), its process tree, the path and the
/// operation (A3).
#[must_use]
pub fn prompt_line(p: &PromptRecord) -> String {
    let tree: Vec<String> = p.tree.iter().map(|h| hex(&h[..4])).collect();
    format!(
        "{}: {} wants to {} {} (program {} {}, pid {}, tree {}, {} s ago)",
        p.id,
        plain(&p.exe_path),
        operation_name(p.operation),
        plain(&p.path),
        plain(&p.exe_path),
        hex(&p.program),
        p.pid,
        if tree.is_empty() {
            "none".to_owned()
        } else {
            tree.join(" < ")
        },
        p.age_ms / 1000
    )
}

/// The reply to a `prompts` request: how many prompts are open, the notice, and as many lines as
/// a field holds.
#[must_use]
pub fn prompts_reply(reply: &AdminReply) -> HolderReply {
    let AdminReply::Prompts { notice, list } = reply else {
        return HolderReply::failure(ErrorCode::Internal, "the decider's answer is not a list");
    };
    let mut text = String::new();
    let mut shown = 0_u64;
    for p in list {
        let line = prompt_line(p);
        if text.len() + line.len() + 1 > MAX_LIST_TEXT {
            break;
        }
        text.push_str(&line);
        text.push('\n');
        shown += 1;
    }
    let count = list.len() as u64;
    HolderReply {
        ok: true,
        code: None,
        message: String::new(),
        fields: vec![
            ("count".to_owned(), Field::Int(count)),
            ("shown".to_owned(), Field::Int(shown)),
            ("notice".to_owned(), Field::Str(notice.clone())),
            ("lines".to_owned(), Field::Str(text)),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: u64, path: &[u8]) -> PromptRecord {
        PromptRecord {
            id,
            age_ms: 4_000,
            pid: 77,
            start_ticks: 9,
            program: [0xab; 32],
            exe_path: b"/home/u/bin/tool".to_vec(),
            tree: vec![[1; 32], [2; 32]],
            path: path.to_vec(),
            operation: 5,
        }
    }

    #[test]
    fn a_prompt_line_names_program_tree_path_and_operation_and_never_a_control_byte() {
        let line = prompt_line(&record(3, b"src/a\x1b[31m.rs"));
        for part in [
            "3:",
            "/home/u/bin/tool",
            "read",
            "src/a?[31m.rs",
            &"ab".repeat(32),
            "pid 77",
            "01010101 < 02020202",
            "4 s ago",
        ] {
            assert!(line.contains(part), "{part} in {line}");
        }
        assert!(!line.contains('\x1b'));
    }

    #[test]
    fn a_list_that_does_not_fit_a_field_is_cut_and_says_how_many_there_are() {
        let list: Vec<PromptRecord> = (0..64).map(|n| record(n, &[b'p'; 200])).collect();
        let reply = prompts_reply(&AdminReply::Prompts {
            notice: "n".to_owned(),
            list,
        });
        assert!(reply.ok);
        let field = |name: &str| {
            reply
                .fields
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(field("count"), Some(Field::Int(64)));
        let Some(Field::Int(shown)) = field("shown") else {
            panic!("shown");
        };
        assert!(shown > 0 && shown < 64);
        let Some(Field::Str(lines)) = field("lines") else {
            panic!("lines");
        };
        assert!(lines.len() <= MAX_LIST_TEXT);
        assert_eq!(lines.lines().count() as u64, shown);
        assert!(reply.encode().is_ok(), "the reply fits a frame");
    }

    #[test]
    fn a_reply_that_is_not_a_list_is_a_failure() {
        assert!(!prompts_reply(&AdminReply::Done).ok);
    }

    #[test]
    fn the_start_time_of_a_process_is_read_past_a_command_name_with_parentheses() {
        assert!(start_ticks_of(std::process::id()).is_some_and(|ticks| ticks > 0));
        assert_eq!(start_ticks_of(u32::MAX), None);
    }

    #[test]
    fn a_link_that_failed_once_is_closed_and_one_that_was_never_attached_refuses() {
        let link = AdminLink::default();
        assert!(link.call(&AdminAsk::List { uid: 1 }).is_err());
        let (ours, theirs) = UnixStream::pair().expect("pair");
        assert!(link.attach(ours));
        assert!(
            !link.attach(UnixStream::pair().expect("pair").0),
            "one only"
        );
        drop(theirs);
        assert!(link.call(&AdminAsk::List { uid: 1 }).is_err());
    }
}

//! The pending prompts and the grants and refusals their answers make (A3).

use std::time::Duration;

use crate::prompts::Subject;

/// How long a request of the kernel waits for an answer before it is refused (`EACCES`).
pub const PROMPT_WAIT: Duration = Duration::from_secs(30);
/// How long a prompt stays open: the wait and a grace, so an answer a moment late still lets the
/// program's retry through.
pub const PENDING_TTL: Duration = Duration::from_secs(60);
/// How long "allow once" holds for the same process, path and operation.
pub const ONCE_TTL: Duration = Duration::from_secs(120);
/// The most pending prompts in all.
pub const MAX_PENDING: usize = 256;
/// The most pending prompts of one program.
pub const MAX_PENDING_PER_PROGRAM: usize = 8;
/// The most pending prompts of one user.
pub const MAX_PENDING_PER_UID: usize = 64;
/// The most "allow once" grants kept; the oldest is dropped first.
pub const MAX_ONCE: usize = 1024;
/// The most session denials kept; the oldest is dropped first.
pub const MAX_DENIED: usize = 1024;

/// Why a question was not queued.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Refusal {
    /// [`MAX_PENDING`] prompts are open.
    QueueFull,
    /// The program has [`MAX_PENDING_PER_PROGRAM`] prompts open.
    ProgramCap,
    /// The user has [`MAX_PENDING_PER_UID`] prompts open.
    UidCap,
    /// The path is longer than [`MAX_PROMPT_PATH`](crate::prompts::MAX_PROMPT_PATH) or the tree
    /// than [`MAX_TREE`](crate::prompts::MAX_TREE).
    TooLong,
}

/// What a request for a decision meets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Request {
    /// An "allow once" covers it.
    Granted,
    /// The user denied this program and path in this session.
    Denied,
    /// A prompt is open (new or already there) under this number.
    Pending(u64),
    /// Not queued: the caller refuses the request.
    Refused(Refusal),
}

/// Why an answer was not taken.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AnswerError {
    /// No such open prompt, or it is another user's (the two are not told apart).
    Unknown,
}

/// What an answer makes of a prompt.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resolution {
    /// Allow once, or allow always (the rule is written elsewhere): a grant for the process.
    Allow,
    /// Deny, remembered for the program and path.
    Deny,
}

/// One open prompt as the API shows it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PromptView {
    /// Its number.
    pub id: u64,
    /// What it is about.
    pub subject: Subject,
    /// Milliseconds since it was opened.
    pub age_ms: u64,
}

struct Pending {
    id: u64,
    subject: Subject,
    opened: u64,
}

struct Once {
    uid: u32,
    program: [u8; 32],
    path: Vec<u8>,
    operation: u8,
    pid: u32,
    start_ticks: u64,
    until: u64,
}

struct Denied {
    uid: u32,
    program: [u8; 32],
    path: Vec<u8>,
}

#[derive(Default)]
struct State {
    next: u64,
    pending: Vec<Pending>,
    once: Vec<Once>,
    denied: Vec<Denied>,
}

/// The decider's prompts. Time is a count of milliseconds the caller reads from its own clock,
/// so nothing here sleeps and a test moves the clock by hand.
#[derive(Default)]
pub struct PromptQueue {
    state: std::sync::Mutex<State>,
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

impl PromptQueue {
    /// An empty queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().expect("the prompt queue is not poisoned")
    }

    fn prune(state: &mut State, now: u64) {
        state.once.retain(|g| g.until > now);
        state
            .pending
            .retain(|p| now.saturating_sub(p.opened) < millis(PENDING_TTL));
    }

    /// Whether `subject` already has an answer at `now`: [`Request::Denied`] for a remembered
    /// denial, [`Request::Granted`] for an allow-once, else `None`. It opens no prompt, so a
    /// request that cannot wait (a metadata call, a request the mount does not hold open) can
    /// honour the answers without asking.
    pub fn check(&self, subject: &Subject, now: u64) -> Option<Request> {
        let mut state = self.state();
        Self::prune(&mut state, now);
        Self::answered(&state, subject)
    }

    fn answered(state: &State, subject: &Subject) -> Option<Request> {
        if state
            .denied
            .iter()
            .any(|d| d.uid == subject.uid && d.program == subject.program && d.path == subject.path)
        {
            return Some(Request::Denied);
        }
        state
            .once
            .iter()
            .any(|g| {
                g.uid == subject.uid
                    && g.program == subject.program
                    && g.path == subject.path
                    && g.operation == subject.operation
                    && g.pid == subject.pid
                    && g.start_ticks == subject.start_ticks
            })
            .then_some(Request::Granted)
    }

    /// What a request of `subject` meets at `now`. A grant or a denial is looked up first; then
    /// an open prompt of the same process, path and operation is reused; else a prompt is opened
    /// within the bounds.
    pub fn request(&self, subject: &Subject, now: u64) -> Request {
        if subject.path.len() > crate::prompts::MAX_PROMPT_PATH
            || subject.tree.len() > crate::prompts::MAX_TREE
        {
            return Request::Refused(Refusal::TooLong);
        }
        let mut state = self.state();
        Self::prune(&mut state, now);
        if let Some(answer) = Self::answered(&state, subject) {
            return answer;
        }
        if let Some(p) = state.pending.iter().find(|p| {
            p.subject.uid == subject.uid
                && p.subject.program == subject.program
                && p.subject.path == subject.path
                && p.subject.operation == subject.operation
                && p.subject.pid == subject.pid
                && p.subject.start_ticks == subject.start_ticks
        }) {
            return Request::Pending(p.id);
        }
        if state.pending.len() >= MAX_PENDING {
            return Request::Refused(Refusal::QueueFull);
        }
        let of_program = state
            .pending
            .iter()
            .filter(|p| p.subject.program == subject.program)
            .count();
        if of_program >= MAX_PENDING_PER_PROGRAM {
            return Request::Refused(Refusal::ProgramCap);
        }
        let of_uid = state
            .pending
            .iter()
            .filter(|p| p.subject.uid == subject.uid)
            .count();
        if of_uid >= MAX_PENDING_PER_UID {
            return Request::Refused(Refusal::UidCap);
        }
        state.next = state.next.saturating_add(1);
        let id = state.next;
        state.pending.push(Pending {
            id,
            subject: subject.clone(),
            opened: now,
        });
        Request::Pending(id)
    }

    /// The open prompts of `uid`, oldest first.
    pub fn list(&self, uid: u32, now: u64) -> Vec<PromptView> {
        let mut state = self.state();
        Self::prune(&mut state, now);
        state
            .pending
            .iter()
            .filter(|p| p.subject.uid == uid)
            .map(|p| PromptView {
                id: p.id,
                subject: p.subject.clone(),
                age_ms: now.saturating_sub(p.opened),
            })
            .collect()
    }

    /// The subject of the open prompt `id` of `uid`, without answering it: the way to check what
    /// an "always" answer would write before presence is asked for.
    ///
    /// # Errors
    ///
    /// [`AnswerError::Unknown`] for a prompt that is not open or not `uid`'s.
    pub fn peek(&self, id: u64, uid: u32, now: u64) -> Result<Subject, AnswerError> {
        let mut state = self.state();
        Self::prune(&mut state, now);
        state
            .pending
            .iter()
            .find(|p| p.id == id && p.subject.uid == uid)
            .map(|p| p.subject.clone())
            .ok_or(AnswerError::Unknown)
    }

    /// Closes the prompt `id` of `uid`: an allow makes a grant for that process, path and
    /// operation for [`ONCE_TTL`], a deny is remembered for the program and path for the session.
    ///
    /// # Errors
    ///
    /// [`AnswerError::Unknown`] for a prompt that is not open or not `uid`'s.
    pub fn resolve(
        &self,
        id: u64,
        uid: u32,
        how: Resolution,
        now: u64,
    ) -> Result<Subject, AnswerError> {
        let mut state = self.state();
        Self::prune(&mut state, now);
        let at = state
            .pending
            .iter()
            .position(|p| p.id == id && p.subject.uid == uid)
            .ok_or(AnswerError::Unknown)?;
        let subject = state.pending.remove(at).subject;
        match how {
            Resolution::Allow => {
                if state.once.len() >= MAX_ONCE {
                    state.once.remove(0);
                }
                state.once.push(Once {
                    uid,
                    program: subject.program,
                    path: subject.path.clone(),
                    operation: subject.operation,
                    pid: subject.pid,
                    start_ticks: subject.start_ticks,
                    until: now.saturating_add(millis(ONCE_TTL)),
                });
            }
            Resolution::Deny => {
                if state.denied.len() >= MAX_DENIED {
                    state.denied.remove(0);
                }
                state.denied.push(Denied {
                    uid,
                    program: subject.program,
                    path: subject.path.clone(),
                });
            }
        }
        Ok(subject)
    }

    /// Forgets the session denials of `program` on `path` for `uid` (a policy change made by an
    /// "always" answer for that program and path must not be shadowed by an older denial; its
    /// denials of other paths stay).
    pub fn forget_denials(&self, uid: u32, program: &[u8; 32], path: &[u8]) {
        self.state()
            .denied
            .retain(|d| !(d.uid == uid && d.program == *program && d.path == path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompts::{MAX_PROMPT_PATH, MAX_TREE, TreeMember};

    fn subject(uid: u32, program: u8, pid: u32, path: &str) -> Subject {
        Subject {
            uid,
            pid,
            start_ticks: 100,
            program: [program; 32],
            exe_path: b"/home/u/bin/tool".to_vec(),
            tree: vec![TreeMember {
                program: [9; 32],
                pid: 2,
                start_ticks: 3,
            }],
            path: path.as_bytes().to_vec(),
            operation: 3,
            changed: Vec::new(),
        }
    }

    fn id_of(request: Request) -> u64 {
        match request {
            Request::Pending(id) => id,
            other => panic!("expected a pending prompt, got {other:?}"),
        }
    }

    #[test]
    fn an_unknown_program_gets_one_prompt_however_often_it_asks() {
        let q = PromptQueue::new();
        let s = subject(1000, 1, 50, "src/a.rs");
        let first = id_of(q.request(&s, 0));
        assert_eq!(q.request(&s, 10), Request::Pending(first));
        assert_eq!(q.list(1000, 20).len(), 1);
        // Another user sees nothing.
        assert_eq!(q.list(1001, 20).len(), 0);
        let view = &q.list(1000, 20)[0];
        assert_eq!(view.subject.tree.len(), 1);
        assert_eq!(view.age_ms, 20);
    }

    #[test]
    fn the_queue_a_program_and_a_user_are_each_capped() {
        let q = PromptQueue::new();
        for n in 0..MAX_PENDING_PER_PROGRAM {
            id_of(q.request(&subject(1000, 1, 50, &format!("f{n}")), 0));
        }
        assert_eq!(
            q.request(&subject(1000, 1, 50, "one-more"), 0),
            Request::Refused(Refusal::ProgramCap)
        );
        // Other programs of the same user fill the per-user cap.
        for n in 0..(MAX_PENDING_PER_UID - MAX_PENDING_PER_PROGRAM) {
            let program = u8::try_from(n / MAX_PENDING_PER_PROGRAM + 2).expect("small");
            id_of(q.request(&subject(1000, program, 50, &format!("g{n}")), 0));
        }
        assert_eq!(
            q.request(&subject(1000, 200, 50, "over"), 0),
            Request::Refused(Refusal::UidCap)
        );
        // Other users fill the whole queue.
        let mut open = q.list(1000, 0).len();
        let mut uid = 2000;
        'fill: loop {
            for n in 0..MAX_PENDING_PER_UID {
                let program = u8::try_from(100 + n / MAX_PENDING_PER_PROGRAM).expect("small");
                let mut s = subject(uid, program, 5, &format!("h{n}"));
                s.program[1] = u8::try_from(uid - 2000).expect("few users");
                match q.request(&s, 0) {
                    Request::Pending(_) => open += 1,
                    Request::Refused(Refusal::QueueFull) => break 'fill,
                    Request::Refused(Refusal::ProgramCap) => {}
                    other => panic!("{other:?}"),
                }
            }
            uid += 1;
        }
        assert_eq!(open, MAX_PENDING);
    }

    #[test]
    fn a_path_or_tree_over_the_limit_is_refused_before_it_is_kept() {
        let q = PromptQueue::new();
        let ok = "a".repeat(MAX_PROMPT_PATH);
        id_of(q.request(&subject(1, 1, 1, &ok), 0));
        let long = "a".repeat(MAX_PROMPT_PATH + 1);
        assert_eq!(
            q.request(&subject(1, 1, 1, &long), 0),
            Request::Refused(Refusal::TooLong)
        );
        let mut deep = subject(1, 2, 1, "x");
        deep.tree = vec![deep.tree[0].clone(); MAX_TREE + 1];
        assert_eq!(q.request(&deep, 0), Request::Refused(Refusal::TooLong));
    }

    #[test]
    fn allow_once_covers_the_same_process_path_and_operation_for_a_while_only() {
        let q = PromptQueue::new();
        let s = subject(1000, 1, 50, "a");
        let id = id_of(q.request(&s, 0));
        q.resolve(id, 1000, Resolution::Allow, 1_000)
            .expect("answered");
        assert_eq!(q.request(&s, 2_000), Request::Granted);
        // Another process of the same program (PID reuse or a second run) is asked again.
        assert!(matches!(
            q.request(&subject(1000, 1, 51, "a"), 2_000),
            Request::Pending(_)
        ));
        let mut reused = s.clone();
        reused.start_ticks = 101;
        assert!(matches!(q.request(&reused, 2_000), Request::Pending(_)));
        // Another path, another operation, another program.
        assert!(matches!(
            q.request(&subject(1000, 1, 50, "b"), 2_000),
            Request::Pending(_)
        ));
        let mut write = s.clone();
        write.operation = 4;
        assert!(matches!(q.request(&write, 2_000), Request::Pending(_)));
        assert!(matches!(
            q.request(&subject(1000, 2, 50, "a"), 2_000),
            Request::Pending(_)
        ));
        // After the time it is asked again.
        let late = 1_000 + millis(ONCE_TTL);
        assert!(matches!(q.request(&s, late), Request::Pending(_)));
    }

    #[test]
    fn deny_is_remembered_for_the_program_and_path_for_every_process_and_operation() {
        let q = PromptQueue::new();
        let s = subject(1000, 1, 50, "a");
        let id = id_of(q.request(&s, 0));
        q.resolve(id, 1000, Resolution::Deny, 5).expect("answered");
        assert_eq!(q.request(&s, 6), Request::Denied);
        assert_eq!(q.request(&subject(1000, 1, 99, "a"), 6), Request::Denied);
        let mut write = s.clone();
        write.operation = 4;
        assert_eq!(q.request(&write, 6), Request::Denied);
        assert!(matches!(
            q.request(&subject(1000, 1, 50, "b"), 6),
            Request::Pending(_)
        ));
        assert!(matches!(
            q.request(&subject(1000, 2, 50, "a"), 6),
            Request::Pending(_)
        ));
        assert!(matches!(
            q.request(&subject(1001, 1, 50, "a"), 6),
            Request::Pending(_)
        ));
        // The denial memory is bounded: the oldest goes first.
        for n in 0..MAX_DENIED {
            let t = subject(1000, 7, 1, &format!("d{n}"));
            let id = id_of(q.request(&t, 10_000_000 + n as u64 * 100_000));
            q.resolve(id, 1000, Resolution::Deny, 10_000_000 + n as u64 * 100_000)
                .expect("answered");
        }
        assert!(matches!(
            q.request(&s, 10_000_000 + MAX_DENIED as u64 * 100_000),
            Request::Pending(_)
        ));
    }

    #[test]
    fn a_prompt_closes_after_its_time_and_an_answer_for_another_user_is_unknown() {
        let q = PromptQueue::new();
        let s = subject(1000, 1, 50, "a");
        let id = id_of(q.request(&s, 0));
        assert_eq!(
            q.resolve(id, 1001, Resolution::Allow, 1),
            Err(AnswerError::Unknown)
        );
        assert_eq!(q.peek(id, 1001, 1), Err(AnswerError::Unknown));
        assert_eq!(q.peek(id, 1000, 1).as_ref(), Ok(&s));
        let late = millis(PENDING_TTL);
        assert_eq!(
            q.resolve(id, 1000, Resolution::Allow, late),
            Err(AnswerError::Unknown)
        );
        assert_eq!(q.list(1000, late).len(), 0);
        // Asked again, it is a new prompt under a new number.
        assert_ne!(id_of(q.request(&s, late)), id);
        // An answer is taken once.
        let id = id_of(q.request(&subject(1000, 3, 1, "z"), late));
        q.resolve(id, 1000, Resolution::Allow, late).expect("first");
        assert_eq!(
            q.resolve(id, 1000, Resolution::Allow, late),
            Err(AnswerError::Unknown)
        );
    }

    #[test]
    fn a_check_honours_answers_and_never_opens_a_prompt() {
        let q = PromptQueue::new();
        let s = subject(1000, 1, 10, "a");
        assert_eq!(q.check(&s, 0), None);
        assert_eq!(q.list(1000, 0).len(), 0, "a check opens nothing");
        let Request::Pending(id) = q.request(&s, 0) else {
            panic!("a prompt opens");
        };
        assert_eq!(q.check(&s, 0), None, "an open prompt is no answer");
        q.resolve(id, 1000, Resolution::Allow, 0).expect("resolves");
        assert_eq!(q.check(&s, 1), Some(Request::Granted));
        assert_eq!(q.check(&s, 1_000_000), None, "a grant ends");
        let d = subject(1000, 2, 11, "b");
        let Request::Pending(id) = q.request(&d, 0) else {
            panic!("a prompt opens");
        };
        q.resolve(id, 1000, Resolution::Deny, 0).expect("resolves");
        assert_eq!(q.check(&d, 5), Some(Request::Denied));
    }

    #[test]
    fn the_once_grants_are_bounded() {
        let q = PromptQueue::new();
        let first = subject(1, 1, 1, "first");
        let id = id_of(q.request(&first, 0));
        q.resolve(id, 1, Resolution::Allow, 0).expect("answered");
        for n in 0..MAX_ONCE {
            let t = subject(1, 2, 1, &format!("n{n}"));
            let id = id_of(q.request(&t, 0));
            q.resolve(id, 1, Resolution::Allow, 0).expect("answered");
        }
        assert!(
            matches!(q.request(&first, 1), Request::Pending(_)),
            "the oldest grant was dropped"
        );
        let last = subject(1, 2, 1, &format!("n{}", MAX_ONCE - 1));
        assert_eq!(q.request(&last, 1), Request::Granted);
    }
}

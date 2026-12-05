//! User presence for protected admin actions (A14, M-5, M-7, W3).
//!
//! Presence is the vault passphrase, checked by the key holder against the unlock path, or an
//! operating-system authentication through polkit where it is installed. Both can be faked by
//! code running as the same user (W3); the limiter here only slows guessing, and the
//! answers never say which part failed.

use std::collections::HashMap;
use std::time::Duration;

/// The polkit action every protected admin action asks for.
pub const POLKIT_ACTION: &str = "org.crypthix.admin";
/// The one text of every refusal of presence: a wrong passphrase, an unknown user, a refused
/// or unavailable polkit and a caller that is not the command line are not told apart.
pub const NOT_PRESENT: &str = "user presence was not shown";
/// Failures in a row that cost nothing before the waiting starts.
pub const FREE_FAILURES: u32 = 3;
/// The longest wait after failures.
pub const MAX_WAIT: Duration = Duration::from_secs(60);
/// The most users the limiter remembers.
pub const MAX_USERS: usize = 4096;

/// A process polkit is asked about: the three fields `pkcheck --process` needs to be free of the
/// race of CVE-2013-4288.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PolkitSubject {
    /// The process ID.
    pub pid: u32,
    /// Its start time in clock ticks.
    pub start_ticks: u64,
    /// Its user ID, from `SO_PEERCRED`.
    pub uid: u32,
}

/// What polkit said.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum PolkitAnswer {
    /// The user authenticated.
    Authorized,
    /// Not authorized: refused, dismissed or no agent.
    Refused,
    /// polkit is not installed or failed: presence is not shown.
    Unavailable,
}

/// The polkit check, behind a trait so tests never run `pkcheck`.
pub trait PolkitCheck {
    /// Asks whether `subject` is authorised for [`POLKIT_ACTION`].
    fn check(&self, subject: &PolkitSubject) -> PolkitAnswer;
}

/// The arguments of `pkcheck` for `subject`.
#[must_use]
pub fn pkcheck_args(subject: &PolkitSubject) -> Vec<String> {
    vec![
        "--action-id".to_owned(),
        POLKIT_ACTION.to_owned(),
        "--process".to_owned(),
        format!("{},{},{}", subject.pid, subject.start_ticks, subject.uid),
        "--allow-user-interaction".to_owned(),
    ]
}

/// What an exit code of `pkcheck` means: 0 authorised; 1 not authorised; 2 no agent or no
/// interaction allowed; 3 dismissed; 126, 127, a signal or anything else is an error.
#[must_use]
pub const fn pkcheck_answer(code: Option<i32>) -> PolkitAnswer {
    match code {
        Some(0) => PolkitAnswer::Authorized,
        Some(1..=3) => PolkitAnswer::Refused,
        _ => PolkitAnswer::Unavailable,
    }
}

/// How long `pkcheck` may wait for the user.
pub const POLKIT_WAIT: Duration = Duration::from_secs(120);

/// `pkcheck` run as a child process with an empty environment, killed after [`POLKIT_WAIT`].
pub struct Pkcheck {
    program: std::path::PathBuf,
}

impl Pkcheck {
    /// Runs `program`, normally `/usr/bin/pkcheck`.
    #[must_use]
    pub fn new(program: impl Into<std::path::PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl PolkitCheck for Pkcheck {
    fn check(&self, subject: &PolkitSubject) -> PolkitAnswer {
        use std::process::{Command, Stdio};
        let Ok(mut child) = Command::new(&self.program)
            .args(pkcheck_args(subject))
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return PolkitAnswer::Unavailable;
        };
        let started = std::time::Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return pkcheck_answer(status.code()),
                Ok(None) if started.elapsed() < POLKIT_WAIT => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return PolkitAnswer::Unavailable;
                }
            }
        }
    }
}

/// How presence was shown. A new method is a new variant that every user must name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    /// The vault passphrase, checked against the unlock path.
    Passphrase,
    /// An operating-system authentication through polkit.
    Polkit,
}

/// Proof that the user showed presence, made only by [`PresenceGate::verify`]: a protected
/// action takes one, so no path to it skips the check (A14).
#[derive(Debug)]
pub struct PresenceProof {
    method: Method,
}

impl PresenceProof {
    /// How presence was shown.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }
}

impl crypthix_bus::PresenceWitness for PresenceProof {
    fn shown(&self) -> bool {
        true
    }
}

/// What a caller offers as presence.
pub enum Attempt<'a> {
    /// A passphrase: the closure runs the unlock path's check and says whether it opened.
    Passphrase(&'a dyn Fn() -> bool),
    /// The calling process, for polkit.
    Polkit(PolkitSubject),
}

/// Why presence was not shown. A wrong passphrase, a refused or unavailable polkit and a user
/// who is not known all give [`NotShown`](Self::NotShown) with the same text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// Too many failures in a row: try again after this long.
    Wait(Duration),
    /// Presence was not shown.
    NotShown,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Wait(wait) => write!(f, "too many attempts; wait {} s", wait.as_secs() + 1),
            Refused::NotShown => f.write_str(NOT_PRESENT),
        }
    }
}

/// The check of presence: the limiter and the polkit check, behind one function.
pub struct PresenceGate<P: PolkitCheck> {
    limiter: PresenceLimiter,
    polkit: P,
}

impl<P: PolkitCheck> PresenceGate<P> {
    /// A gate that asks `polkit` for [`Attempt::Polkit`].
    pub fn new(polkit: P) -> Self {
        Self {
            limiter: PresenceLimiter::new(),
            polkit,
        }
    }

    /// Checks one attempt of `uid` at `now` (milliseconds). A failure is counted and slows the
    /// next attempt; a success clears the count.
    ///
    /// # Errors
    ///
    /// [`Refused::Wait`] before anything is checked when the user must wait, and
    /// [`Refused::NotShown`] for a failed check.
    pub fn verify(
        &mut self,
        now: u64,
        uid: u32,
        attempt: &Attempt<'_>,
    ) -> Result<PresenceProof, Refused> {
        self.limiter.allow(uid, now).map_err(Refused::Wait)?;
        let method = match attempt {
            Attempt::Passphrase(check) => check().then_some(Method::Passphrase),
            Attempt::Polkit(subject) => (self.polkit.check(subject) == PolkitAnswer::Authorized
                && subject.uid == uid)
                .then_some(Method::Polkit),
        };
        if let Some(method) = method {
            self.limiter.succeeded(uid);
            Ok(PresenceProof { method })
        } else {
            self.limiter.failed(uid, now);
            Err(Refused::NotShown)
        }
    }

    /// The failures in a row of `uid`.
    #[must_use]
    pub fn failures(&self, uid: u32) -> u32 {
        self.limiter.failures(uid)
    }

    /// Counts a failure that was not a failed check (an answer from what is not the command
    /// line) against `uid`, and returns the failures in a row.
    pub fn count_failure(&mut self, now: u64, uid: u32) -> u32 {
        self.limiter.failed(uid, now)
    }
}

/// What failed attempts cost a user: after [`FREE_FAILURES`] in a row each wait doubles up to
/// [`MAX_WAIT`]; a success clears them. Only a number is kept, never a passphrase.
#[derive(Default)]
pub struct PresenceLimiter {
    users: HashMap<u32, (u32, u64)>,
}

impl PresenceLimiter {
    /// An empty limiter.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `Ok` when `uid` may try at `now` (milliseconds), else how long it must wait.
    ///
    /// # Errors
    ///
    /// The time left to wait.
    pub fn allow(&self, uid: u32, now: u64) -> Result<(), Duration> {
        match self.users.get(&uid) {
            Some(&(_, until)) if until > now => Err(Duration::from_millis(until - now)),
            _ => Ok(()),
        }
    }

    /// Records a failed attempt and returns the failures in a row.
    pub fn failed(&mut self, uid: u32, now: u64) -> u32 {
        if self.users.len() >= MAX_USERS && !self.users.contains_key(&uid) {
            let oldest = self
                .users
                .iter()
                .min_by_key(|(_, (_, until))| *until)
                .map(|(u, _)| *u);
            if let Some(oldest) = oldest {
                self.users.remove(&oldest);
            }
        }
        let entry = self.users.entry(uid).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        let over = entry.0.saturating_sub(FREE_FAILURES);
        let wait = if over == 0 {
            Duration::ZERO
        } else {
            Duration::from_secs(1_u64 << (over - 1).min(6)).min(MAX_WAIT)
        };
        entry.1 = now.saturating_add(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX));
        entry.0
    }

    /// The failures in a row of `uid`.
    #[must_use]
    pub fn failures(&self, uid: u32) -> u32 {
        self.users.get(&uid).map_or(0, |(count, _)| *count)
    }

    /// A success clears the user's failures.
    pub fn succeeded(&mut self, uid: u32) {
        self.users.remove(&uid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHO: PolkitSubject = PolkitSubject {
        pid: 4242,
        start_ticks: 987_654,
        uid: 1000,
    };

    #[test]
    fn pkcheck_is_given_the_action_and_all_three_fields_of_the_process() {
        let args = pkcheck_args(&WHO);
        assert_eq!(
            args,
            [
                "--action-id",
                "org.crypthix.admin",
                "--process",
                "4242,987654,1000",
                "--allow-user-interaction"
            ]
        );
        // Never the bare pid form, which is racy.
        assert!(args.iter().all(|a| a != "4242"));
    }

    #[test]
    fn only_exit_zero_is_authorised_and_errors_are_not_a_refusal_of_the_user() {
        assert_eq!(pkcheck_answer(Some(0)), PolkitAnswer::Authorized);
        for code in [1, 2, 3] {
            assert_eq!(pkcheck_answer(Some(code)), PolkitAnswer::Refused, "{code}");
        }
        for code in [Some(126), Some(127), Some(-1), Some(4), Some(255), None] {
            assert_eq!(pkcheck_answer(code), PolkitAnswer::Unavailable, "{code:?}");
        }
    }

    #[test]
    fn failures_cost_nothing_at_first_then_double_to_a_cap_and_a_success_clears_them() {
        let mut limiter = PresenceLimiter::new();
        for n in 1..=FREE_FAILURES {
            assert_eq!(limiter.allow(7, 0), Ok(()));
            assert_eq!(limiter.failed(7, 0), n);
        }
        assert_eq!(
            limiter.allow(7, 0),
            Ok(()),
            "the free ones wait for nothing"
        );
        assert_eq!(limiter.failed(7, 0), 4);
        assert_eq!(limiter.allow(7, 0), Err(Duration::from_secs(1)));
        assert_eq!(limiter.allow(7, 999), Err(Duration::from_millis(1)));
        assert_eq!(limiter.allow(7, 1_000), Ok(()));
        assert_eq!(limiter.failed(7, 1_000), 5);
        assert_eq!(limiter.allow(7, 1_000), Err(Duration::from_secs(2)));
        for _ in 0..20 {
            limiter.failed(7, 0);
        }
        assert_eq!(limiter.allow(7, 0), Err(MAX_WAIT));
        // Another user is not slowed by it.
        assert_eq!(limiter.allow(8, 0), Ok(()));
        limiter.succeeded(7);
        assert_eq!(limiter.allow(7, 0), Ok(()));
    }

    #[test]
    fn the_limiter_remembers_a_bounded_number_of_users() {
        let mut limiter = PresenceLimiter::new();
        for uid in 0..u32::try_from(MAX_USERS + 100).expect("small") {
            limiter.failed(uid, 0);
        }
        assert!(limiter.users.len() <= MAX_USERS);
    }

    #[test]
    fn the_runner_maps_a_programs_exit_to_an_answer_and_a_missing_program_is_unavailable() {
        let run = |program: &str| Pkcheck::new(program).check(&WHO);
        assert_eq!(run("/usr/bin/true"), PolkitAnswer::Authorized);
        assert_eq!(run("/usr/bin/false"), PolkitAnswer::Refused);
        assert_eq!(run("/nonexistent/pkcheck"), PolkitAnswer::Unavailable);
    }

    struct Mock(PolkitAnswer);

    impl PolkitCheck for Mock {
        fn check(&self, _: &PolkitSubject) -> PolkitAnswer {
            self.0
        }
    }

    #[test]
    fn presence_is_shown_by_a_right_passphrase_or_polkit_and_by_nothing_else() {
        use crypthix_bus::PresenceWitness;
        let mut gate = PresenceGate::new(Mock(PolkitAnswer::Authorized));
        let proof = gate
            .verify(0, 1000, &Attempt::Passphrase(&|| true))
            .expect("shown");
        assert_eq!(proof.method(), Method::Passphrase);
        assert!(proof.shown());
        let proof = gate.verify(0, 1000, &Attempt::Polkit(WHO)).expect("shown");
        assert_eq!(proof.method(), Method::Polkit);
        // Polkit about another user's process is no presence for this one.
        assert_eq!(
            gate.verify(0, 1001, &Attempt::Polkit(WHO)).map(|_| ()),
            Err(Refused::NotShown)
        );
        for answer in [PolkitAnswer::Refused, PolkitAnswer::Unavailable] {
            let mut gate = PresenceGate::new(Mock(answer));
            assert_eq!(
                gate.verify(0, 1000, &Attempt::Polkit(WHO)).map(|_| ()),
                Err(Refused::NotShown),
                "{answer:?}"
            );
        }
    }

    #[test]
    fn failures_slow_the_next_attempt_even_a_right_one_and_a_success_clears_them() {
        let mut gate = PresenceGate::new(Mock(PolkitAnswer::Refused));
        for _ in 0..FREE_FAILURES {
            assert_eq!(
                gate.verify(0, 7, &Attempt::Passphrase(&|| false))
                    .map(|_| ()),
                Err(Refused::NotShown)
            );
        }
        // The next failure costs a wait, and until it is over nothing is checked at all: the
        // closure is not even run, so guessing costs no derivation.
        assert_eq!(
            gate.verify(0, 7, &Attempt::Passphrase(&|| false))
                .map(|_| ()),
            Err(Refused::NotShown)
        );
        let ran = std::cell::Cell::new(false);
        let waited = gate.verify(
            10,
            7,
            &Attempt::Passphrase(&|| {
                ran.set(true);
                true
            }),
        );
        assert_eq!(
            waited.map(|_| ()),
            Err(Refused::Wait(Duration::from_millis(990)))
        );
        assert!(!ran.get());
        // Once it is over, the right passphrase passes and clears the count.
        assert!(
            gate.verify(1_000, 7, &Attempt::Passphrase(&|| true))
                .is_ok()
        );
        assert!(
            gate.verify(1_000, 7, &Attempt::Passphrase(&|| true))
                .is_ok()
        );
        // The text never says what was wrong.
        assert_eq!(Refused::NotShown.to_string(), NOT_PRESENT);
    }

    #[test]
    fn every_refusal_has_the_same_text() {
        assert!(!NOT_PRESENT.contains("passphrase"));
        assert!(!NOT_PRESENT.contains("unknown"));
    }
}

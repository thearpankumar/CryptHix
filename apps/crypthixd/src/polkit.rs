//! The decider's polkit check (A14, M-5, M-56): the one place the daemon starts a process.
//!
//! The key holder holds every key and starts no process, so the question "is this user present
//! through polkit" goes to the decider ([`crypthix_api::admin_channel::AdminAsk::PolkitStart`]).
//! The decider runs `pkcheck` on a thread of its own, with a time limit, so a dialog that
//! nobody answers holds up neither its answers to the mount process nor the key holder's other
//! questions; the key holder polls for the verdict and takes it only for the subject and the
//! action hash it asked about. The child gets no capability: the decider clears its inheritable
//! and ambient sets at start ([`crate::decider::drop_inherited_capabilities`]) and its filter
//! sets `no_new_privs`, so a file capability or a set-user-ID bit gives it nothing.

use std::collections::HashMap;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crypthix_api::presence::{
    POLKIT_WAIT, PolkitAnswer, PolkitCheck, PolkitSubject, pkcheck_answer, pkcheck_args,
};

/// Where polkit's checker is.
pub const PKCHECK: &str = "/usr/bin/pkcheck";

/// The most checks the decider keeps at once, running or waiting to be polled.
pub const MAX_JOBS: usize = 8;

/// `pkcheck` run as a child process with an empty environment, killed through its pidfd after a
/// time limit.
pub struct Pkcheck {
    program: std::path::PathBuf,
    wait: Duration,
}

impl Pkcheck {
    /// Runs `program`, normally [`PKCHECK`], for at most [`POLKIT_WAIT`].
    #[must_use]
    pub fn new(program: impl Into<std::path::PathBuf>) -> Self {
        Self {
            program: program.into(),
            wait: POLKIT_WAIT,
        }
    }

    /// The same with another time limit.
    #[must_use]
    pub const fn with_wait(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }
}

/// `program` with an empty environment and `/dev/null` as its standard input, output and error.
/// `/dev/null` is opened for reading only, since the decider's Landlock rules let it write
/// nothing there: what the child writes is lost either way.
///
/// # Errors
///
/// `/dev/null` cannot be opened.
pub fn command(program: &std::path::Path) -> std::io::Result<Command> {
    let null = std::fs::File::open("/dev/null")?;
    let mut command = Command::new(program);
    command
        .env_clear()
        .stdin(Stdio::from(null.try_clone()?))
        .stdout(Stdio::from(null.try_clone()?))
        .stderr(Stdio::from(null));
    Ok(command)
}

impl PolkitCheck for Pkcheck {
    fn check(&self, subject: &PolkitSubject, _: &[u8; 32]) -> PolkitAnswer {
        let Ok(mut child) =
            command(&self.program).and_then(|mut c| c.args(pkcheck_args(subject)).spawn())
        else {
            return PolkitAnswer::Unavailable;
        };
        // A handle on the child itself: the decider's filter has no `kill`, and a signal through
        // the pidfd can reach this child and no other process. The child is ours and not yet
        // waited for, so its number cannot name another process here.
        let Ok(pidfd) = i32::try_from(child.id())
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .ok_or(rustix::io::Errno::INVAL)
            .and_then(|pid| rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()))
        else {
            // shortcut: with no pidfd (no descriptors left) a hung child is left to end on its
            // own; the unit's limits bound how many there can be.
            let _ = child.try_wait();
            return PolkitAnswer::Unavailable;
        };
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return pkcheck_answer(status.code()),
                Ok(None) if started.elapsed() < self.wait => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                _ => {
                    let _ =
                        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL);
                    let _ = child.wait();
                    return PolkitAnswer::Unavailable;
                }
            }
        }
    }
}

type Key = (u32, u64, u32, [u8; 32]);

struct Job {
    started: Instant,
    answer: Option<PolkitAnswer>,
}

/// The checks of the decider: started on a thread each, taken once by the poll that finds them
/// done, and dropped when nobody polls for them.
pub struct PolkitJobs {
    runner: Arc<dyn PolkitCheck + Send + Sync>,
    jobs: Arc<Mutex<HashMap<Key, Job>>>,
    keep: Duration,
}

fn key(subject: &PolkitSubject, action: &[u8; 32]) -> Key {
    (subject.pid, subject.start_ticks, subject.uid, *action)
}

impl PolkitJobs {
    /// Checks run by `runner`.
    #[must_use]
    pub fn new(runner: Arc<dyn PolkitCheck + Send + Sync>) -> Self {
        Self {
            runner,
            jobs: Arc::new(Mutex::new(HashMap::new())),
            // A check ends within the runner's limit; one nobody collected after twice that is
            // dropped.
            keep: POLKIT_WAIT * 2,
        }
    }

    /// The same, dropping an uncollected check after `keep`.
    #[cfg(test)]
    fn with_keep(mut self, keep: Duration) -> Self {
        self.keep = keep;
        self
    }

    /// Starts a check, or finds the one already begun for the same subject and action.
    ///
    /// # Errors
    ///
    /// The reason it was not started: too many checks, or no thread.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the table, which is a bug.
    pub fn start(&self, subject: &PolkitSubject, action: &[u8; 32]) -> Result<(), String> {
        let key = key(subject, action);
        {
            let mut jobs = self.jobs.lock().expect("the jobs are not poisoned");
            let keep = self.keep;
            jobs.retain(|_, job| job.started.elapsed() < keep);
            if jobs.contains_key(&key) {
                return Ok(());
            }
            if jobs.len() >= MAX_JOBS {
                return Err("too many polkit checks are waiting".to_owned());
            }
            jobs.insert(
                key,
                Job {
                    started: Instant::now(),
                    answer: None,
                },
            );
        }
        let runner = Arc::clone(&self.runner);
        let jobs = Arc::clone(&self.jobs);
        let (subject, action) = (*subject, *action);
        let started = std::thread::Builder::new()
            .name("polkit".to_owned())
            .spawn(move || {
                let answer = runner.check(&subject, &action);
                if let Some(job) = jobs
                    .lock()
                    .expect("the jobs are not poisoned")
                    .get_mut(&key)
                {
                    job.answer = Some(answer);
                }
            });
        if started.is_err() {
            self.jobs
                .lock()
                .expect("the jobs are not poisoned")
                .remove(&key);
            return Err("no thread for the polkit check".to_owned());
        }
        Ok(())
    }

    /// `None` for a check that was never started or is gone, `Some(None)` while it runs, and
    /// `Some(Some(verdict))` once, when it ended.
    ///
    /// # Panics
    ///
    /// If a thread panicked while it held the table, which is a bug.
    #[must_use]
    pub fn poll(&self, subject: &PolkitSubject, action: &[u8; 32]) -> Option<Option<PolkitAnswer>> {
        let key = key(subject, action);
        let mut jobs = self.jobs.lock().expect("the jobs are not poisoned");
        let answer = jobs.get(&key)?.answer;
        if answer.is_some() {
            jobs.remove(&key);
        }
        Some(answer)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const WHO: PolkitSubject = PolkitSubject {
        pid: 4242,
        start_ticks: 987_654,
        uid: 1000,
    };

    #[test]
    fn the_runner_maps_a_programs_exit_to_an_answer_and_a_missing_program_is_unavailable() {
        let run = |program: &str| Pkcheck::new(program).check(&WHO, &[0; 32]);
        assert_eq!(run("/usr/bin/true"), PolkitAnswer::Authorized);
        assert_eq!(run("/usr/bin/false"), PolkitAnswer::Refused);
        assert_eq!(run("/nonexistent/pkcheck"), PolkitAnswer::Unavailable);
    }

    fn script(name: &str, body: &str) -> std::path::PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join("target/tmp-tests");
        fs::create_dir_all(&dir).expect("dir");
        let path = dir.join(format!("{name}-{}", std::process::id()));
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("script");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("mode");
        path
    }

    #[test]
    fn a_hung_pkcheck_is_killed_at_the_limit_and_is_not_a_presence() {
        // F-117: a dialog that nobody answers ends in `Unavailable`, which shows no presence.
        let hung = script("hung", "exec sleep 30");
        let started = Instant::now();
        let answer = Pkcheck::new(&hung)
            .with_wait(Duration::from_millis(200))
            .check(&WHO, &[0; 32]);
        assert_eq!(answer, PolkitAnswer::Unavailable);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "killed, not waited for"
        );
        let _ = fs::remove_file(hung);
    }

    #[test]
    fn the_child_has_an_empty_environment_and_no_capability_in_any_set() {
        // F-117: the capability sets of the child, read by the child itself from /proc. The
        // decider clears its inheritable set at start (a shell or a service manager may have
        // left one: this very test process holds one), and so does this thread, as every thread
        // the decider makes after that starts with the same.
        crate::decider::drop_inherited_capabilities().expect("clears");
        let out = script("out", "").with_extension("txt");
        let spy = script(
            "spy",
            &format!(
                "env > {0}\ngrep -E '^Cap(Inh|Prm|Eff|Bnd|Amb):' /proc/self/status >> {0}\n\
                 grep NoNewPrivs /proc/self/status >> {0}\nexit 0",
                out.display()
            ),
        );
        assert_eq!(
            Pkcheck::new(&spy).check(&WHO, &[0; 32]),
            PolkitAnswer::Authorized
        );
        let text = fs::read_to_string(&out).expect("the spy wrote");
        for set in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            let line = text
                .lines()
                .find(|l| l.starts_with(&format!("{set}:")))
                .expect("the set");
            assert!(
                line.ends_with("0000000000000000"),
                "the child holds a capability: {line}"
            );
        }
        assert!(
            !text
                .lines()
                .any(|l| l.starts_with("HOME=") || l.starts_with("PATH=")),
            "the environment is empty: {text}"
        );
        let _ = fs::remove_file(spy);
        let _ = fs::remove_file(out);
    }

    /// A runner whose answer comes when the test says so.
    struct Gate(Mutex<Option<PolkitAnswer>>);

    impl PolkitCheck for Gate {
        fn check(&self, _: &PolkitSubject, _: &[u8; 32]) -> PolkitAnswer {
            loop {
                if let Some(answer) = *self.0.lock().expect("gate") {
                    return answer;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    fn wait_for(jobs: &PolkitJobs, action: &[u8; 32]) -> Option<PolkitAnswer> {
        for _ in 0..400 {
            if let Some(Some(answer)) = jobs.poll(&WHO, action) {
                return Some(answer);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    }

    #[test]
    fn a_check_runs_on_its_own_thread_and_the_poll_takes_its_verdict_once_for_its_own_action() {
        let gate = Arc::new(Gate(Mutex::new(None)));
        let jobs = PolkitJobs::new(Arc::clone(&gate) as Arc<dyn PolkitCheck + Send + Sync>);
        assert_eq!(jobs.poll(&WHO, &[1; 32]), None, "never started");
        jobs.start(&WHO, &[1; 32]).expect("starts");
        jobs.start(&WHO, &[1; 32])
            .expect("the same check, not a second");
        assert_eq!(jobs.poll(&WHO, &[1; 32]), Some(None), "still running");
        assert_eq!(
            jobs.poll(&WHO, &[2; 32]),
            None,
            "another action has no verdict"
        );
        let other = PolkitSubject { pid: 1, ..WHO };
        assert_eq!(
            jobs.poll(&other, &[1; 32]),
            None,
            "another process has none"
        );
        *gate.0.lock().expect("gate") = Some(PolkitAnswer::Authorized);
        assert_eq!(wait_for(&jobs, &[1; 32]), Some(PolkitAnswer::Authorized));
        assert_eq!(jobs.poll(&WHO, &[1; 32]), None, "taken once");
    }

    #[test]
    fn at_most_a_bounded_number_of_checks_are_kept_and_an_uncollected_one_is_dropped() {
        let gate = Arc::new(Gate(Mutex::new(None)));
        let jobs = PolkitJobs::new(Arc::clone(&gate) as Arc<dyn PolkitCheck + Send + Sync>)
            .with_keep(Duration::from_millis(300));
        for n in 0..MAX_JOBS {
            jobs.start(&WHO, &[u8::try_from(n).expect("small"); 32])
                .expect("room");
        }
        assert!(jobs.start(&WHO, &[200; 32]).is_err(), "full");
        std::thread::sleep(Duration::from_millis(400));
        jobs.start(&WHO, &[200; 32])
            .expect("the old ones are dropped");
        *gate.0.lock().expect("gate") = Some(PolkitAnswer::Refused);
    }
}

//! The hardening mode the daemon reports (M-13, M-15, threat model 3.2).
//!
//! Full needs BPF-LSM active and the root helper attached with its BPF guard whole (O4). The
//! daemon never calls `bpf()`: the helper writes its heartbeat verdict to a status file in its
//! own root-only folder, and the daemon believes it only if root owns the file and it is fresh.

use crypthix_hardening::bpf::status;

/// The mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    /// BPF-LSM is active, the root helper's guard is whole and the sandboxes are complete.
    Full,
    /// Something of that is missing; the reason says what.
    Degraded,
}

impl Mode {
    /// The text `status` shows.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Mode::Full => "full",
            Mode::Degraded => "degraded",
        }
    }
}

/// What the helper's heartbeat file says (O4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardView {
    /// The guard is whole and the file is fresh.
    Whole,
    /// It is not, or nothing vouches that it is: the reason.
    Down(String),
}

/// Reads the helper's status file (see `crypthix_hardening::bpf::status`: through one descriptor,
/// root's own, fresh).
#[must_use]
pub fn read_status(path: &std::path::Path) -> GuardView {
    match status::read(path) {
        Ok(()) => GuardView::Whole,
        Err(why) => GuardView::Down(why),
    }
}

/// What the guard is, asked of the root helper on its socket first and, when the helper does not
/// answer, from its status file (O4, M-13). The helper checks who asks; the daemon believes an
/// answer because it came over the helper's own socket, in a root-owned folder, and believes the
/// file only as `status::read` does (root's own, fresh). A helper that cannot be asked and has no
/// fresh file is a guard that is not there: `Down`, never a guess of `Whole`.
#[must_use]
pub fn read_guard(socket: &std::path::Path, status_file: &std::path::Path) -> GuardView {
    match crypthix_fs::guard_client::guard_status(socket) {
        Ok((true, _)) => GuardView::Whole,
        Ok((false, why)) => GuardView::Down(why),
        Err(_) => read_status(status_file),
    }
}

/// What the mode is decided from.
#[derive(Debug)]
pub struct Evidence {
    /// Whether `bpf` is in the active LSM list.
    pub bpf_lsm_active: bool,
    /// What the helper's heartbeat shows.
    pub guard: GuardView,
    /// What the processes' sandboxes lack (Landlock missing or partial), one sentence each
    /// (O2): the mode says so and never runs weaker in silence.
    pub sandbox_gaps: Vec<String>,
}

/// The mode and what is missing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The mode.
    pub mode: Mode,
    /// A sentence for `status`.
    pub why: String,
}

/// Decides the mode: Full only with all of BPF-LSM, a whole guard and complete sandboxes.
#[must_use]
pub fn determine(evidence: &Evidence) -> Report {
    let mut missing: Vec<String> = Vec::new();
    if !evidence.bpf_lsm_active {
        missing.push("BPF-LSM is not active".to_owned());
    }
    if let GuardView::Down(why) = &evidence.guard {
        missing.push(why.clone());
    }
    missing.extend(evidence.sandbox_gaps.iter().cloned());
    if missing.is_empty() {
        return Report {
            mode: Mode::Full,
            why: "BPF-LSM is active and the helper's guard is whole".to_owned(),
        };
    }
    Report {
        mode: Mode::Degraded,
        why: missing.join("; "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence(bpf: bool, guard: GuardView, gaps: &[&str]) -> Evidence {
        Evidence {
            bpf_lsm_active: bpf,
            guard,
            sandbox_gaps: gaps.iter().map(|g| (*g).to_owned()).collect(),
        }
    }

    #[test]
    fn full_needs_the_lsm_a_whole_guard_and_no_sandbox_gap() {
        assert_eq!(
            determine(&evidence(true, GuardView::Whole, &[])).mode,
            Mode::Full
        );
        let no_lsm = determine(&evidence(false, GuardView::Whole, &[]));
        assert_eq!(no_lsm.mode, Mode::Degraded);
        assert!(no_lsm.why.contains("BPF-LSM is not active"));
        let down = determine(&evidence(
            true,
            GuardView::Down("a pin is gone".into()),
            &[],
        ));
        assert_eq!(down.mode, Mode::Degraded);
        assert!(down.why.contains("a pin is gone"), "{}", down.why);
        let gap = determine(&evidence(
            true,
            GuardView::Whole,
            &["Landlock is unavailable"],
        ));
        assert_eq!(gap.mode, Mode::Degraded);
        assert!(gap.why.contains("Landlock"), "{}", gap.why);
    }

    #[test]
    fn a_missing_status_file_is_a_missing_helper() {
        let view = read_status(std::path::Path::new("/nonexistent/guard.status"));
        assert!(matches!(view, GuardView::Down(w) if w.contains("no root helper")));
    }

    use crypthix_fs::guard_proto::GuardQueries;
    use crypthix_fs::helper_server::{Helper, HelperConfig};
    use crypthix_fs::mounts::{MountOps, UnmountError};
    use crypthix_hardening::bpf::layout::ExecRecord;
    use crypthix_hardening::bpf::telemetry::Snapshot;

    struct NoMounts;

    impl MountOps for NoMounts {
        fn mount(
            &mut self,
            _: &std::os::fd::OwnedFd,
            _: u32,
            _: u32,
        ) -> std::io::Result<std::os::fd::OwnedFd> {
            Err(std::io::Error::other("no mounts"))
        }

        fn unmount(&mut self, _: u32, _: &[u8]) -> Result<(), UnmountError> {
            Err(UnmountError::NotMounted)
        }
    }

    struct Says(bool);

    impl GuardQueries for Says {
        fn guard_status(&mut self) -> (bool, String) {
            (
                self.0,
                if self.0 {
                    String::new()
                } else {
                    "a pin is gone".to_owned()
                },
            )
        }

        fn exec_record(&mut self, _: u32, _: u64) -> Result<Option<ExecRecord>, String> {
            Ok(None)
        }

        fn telemetry(&mut self) -> Result<Snapshot, String> {
            Err("none".to_owned())
        }
    }

    /// A helper that answers one question with `says`; the socket's folder is returned.
    fn helper_saying(name: &str, says: bool) -> (std::path::PathBuf, std::thread::JoinHandle<()>) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("root")
            .join(format!(
                "target/tmp-tests/mode-{name}-{}",
                std::process::id()
            ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let socket = dir.join("helper.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let uid = rustix::process::getuid().as_raw();
        let thread = std::thread::spawn(move || {
            let mut helper = Helper::new(
                HelperConfig {
                    store_root: "/nonexistent".into(),
                    store_uid: 0,
                    daemon_uid: uid,
                    daemon_exe: None,
                },
                NoMounts,
            );
            let (stream, _) = listener.accept().expect("accept");
            let _ = helper.serve_with(&stream, Some(&mut Says(says)));
        });
        (socket, thread)
    }

    #[test]
    fn the_helper_is_asked_first_and_its_answer_is_the_view() {
        let (socket, thread) = helper_saying("whole", true);
        let nothing = socket.with_file_name("none.status");
        assert_eq!(read_guard(&socket, &nothing), GuardView::Whole);
        thread.join().expect("helper");
        let (socket, thread) = helper_saying("down", false);
        let nothing = socket.with_file_name("none.status");
        assert_eq!(
            read_guard(&socket, &nothing),
            GuardView::Down("a pin is gone".to_owned())
        );
        thread.join().expect("helper");
    }

    #[test]
    fn with_no_helper_and_no_fresh_file_the_guard_is_not_there() {
        let gone = std::path::Path::new("/nonexistent/helper.sock");
        let view = read_guard(gone, &gone.with_file_name("guard.status"));
        assert!(
            matches!(&view, GuardView::Down(w) if w.contains("no root helper")),
            "{view:?}"
        );
    }
}

/// A fake helper for the tests of the daemon's other modules.
#[cfg(test)]
pub(crate) mod testing {
    use std::os::fd::OwnedFd;
    use std::path::PathBuf;

    use crypthix_fs::guard_proto::GuardQueries;
    use crypthix_fs::helper_server::{Helper, HelperConfig};
    use crypthix_fs::mounts::{MountOps, UnmountError};
    use crypthix_hardening::bpf::layout::ExecRecord;
    use crypthix_hardening::bpf::telemetry::Snapshot;

    struct NoMounts;

    impl MountOps for NoMounts {
        fn mount(&mut self, _: &OwnedFd, _: u32, _: u32) -> std::io::Result<OwnedFd> {
            Err(std::io::Error::other("no mounts"))
        }

        fn unmount(&mut self, _: u32, _: &[u8]) -> Result<(), UnmountError> {
            Err(UnmountError::NotMounted)
        }
    }

    struct Says(bool);

    impl GuardQueries for Says {
        fn guard_status(&mut self) -> (bool, String) {
            (
                self.0,
                if self.0 {
                    String::new()
                } else {
                    "a pin is gone".to_owned()
                },
            )
        }

        fn exec_record(&mut self, _: u32, _: u64) -> Result<Option<ExecRecord>, String> {
            Ok(None)
        }

        fn telemetry(&mut self) -> Result<Snapshot, String> {
            Err("none".to_owned())
        }
    }

    /// A helper that answers one guard question for each entry of `says` and then ends. Returns
    /// its socket and its thread.
    pub(crate) fn helper_saying(
        name: &str,
        says: Vec<bool>,
    ) -> (PathBuf, std::thread::JoinHandle<()>) {
        let dir = std::env::temp_dir().join(format!("chx-hb-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let socket = dir.join("helper.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let uid = rustix::process::getuid().as_raw();
        let thread = std::thread::spawn(move || {
            let mut helper = Helper::new(
                HelperConfig {
                    store_root: "/nonexistent".into(),
                    store_uid: 0,
                    daemon_uid: uid,
                    daemon_exe: None,
                },
                NoMounts,
            );
            for whole in says {
                let (stream, _) = listener.accept().expect("accept");
                let _ = helper.serve_with(&stream, Some(&mut Says(whole)));
            }
        });
        (socket, thread)
    }
}

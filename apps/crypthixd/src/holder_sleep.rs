//! The wipe of keys before the machine sleeps (M-11, T-30), in the key holder: the one process
//! that holds them.
//!
//! The key holder listens to systemd-logind on the system bus (`crypthix_hardening::logind`). It
//! holds a delay lock for sleep; when logind announces `PrepareForSleep(true)` it gives up every
//! open vault, so that no key stays in memory across the sleep, and releases the key arenas, so
//! that no `memfd_secret` mapping blocks hibernation; only then does it let go of the lock. After
//! the resume the vault is locked: the user unlocks it again. A screen lock (a session's `Lock`
//! signal or its `LockedHint` turning true, from logind's own connection) gives up the vault of
//! that session's user only and releases the arenas the same way (M-11). No new privilege is needed: the
//! process already makes Unix sockets, and the system bus is one (a Landlock rule for connecting
//! to a socket by path does not exist in the ABI this daemon handles). Where there is no system
//! bus, `status` says the keys are not wiped on suspend, and the listener tries again.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crypthix_hardening::logind::{Bus, SYSTEM_BUS, watch};

use crate::holder::{Shared, eprintln_note, resume, wipe_all, wipe_every_user, wipe_user};

/// Where the listener is, as `status` shows it.
pub(crate) const LISTENING: &str = "listening";

fn set(shared: &Shared, state: &'static str) {
    *shared
        .sleep_wipe
        .lock()
        .expect("the sleep state lock is never poisoned") = state;
}

/// Holds the sleep lock on `bus` and wipes before each sleep, until the bus closes.
pub(crate) fn serve_bus(shared: &Shared, bus: &mut Bus) -> std::io::Error {
    watch(
        bus,
        || {
            let released = wipe_all(shared);
            eprintln_note(&format!(
                "crypthixd: keys wiped before sleep ({} arenas released, {} kept)",
                released.arenas, released.kept
            ));
        },
        || resume(shared),
        |uid| {
            if let Some(uid) = uid {
                if let Some(released) = wipe_user(shared, uid) {
                    eprintln_note(&format!(
                        "crypthixd: keys wiped on a screen lock of user {uid} ({} arenas released, {} kept)",
                        released.arenas, released.kept
                    ));
                }
            } else {
                let released = wipe_every_user(shared);
                eprintln_note(&format!(
                    "crypthixd: a screen lock of an unknown user: every vault given up ({} arenas released, {} kept)",
                    released.arenas, released.kept
                ));
            }
        },
    )
}

/// The listener's thread: connects, listens, and connects again when the bus goes away.
fn listen(shared: &Shared, path: &Path) {
    let uid = rustix::process::geteuid().as_raw();
    let mut wait = Duration::from_secs(5);
    loop {
        set(shared, "connecting");
        match Bus::connect(path, uid).and_then(|mut bus| bus.watch_events().map(|()| bus)) {
            Ok(mut bus) => {
                set(shared, LISTENING);
                wait = Duration::from_secs(5);
                let error = serve_bus(shared, &mut bus);
                // A bus that went away has no resume to tell: vaults may open again, and the
                // next connection holds the lock afresh.
                resume(shared);
                eprintln_note(&format!(
                    "crypthixd: the system bus listener ended: {}",
                    error.kind()
                ));
            }
            Err(error) => {
                set(shared, "no system bus: keys are not wiped before sleep");
                if wait == Duration::from_secs(5) {
                    eprintln_note(&format!(
                        "crypthixd: no system bus ({}): keys are not wiped before sleep",
                        error.kind()
                    ));
                }
            }
        }
        std::thread::sleep(wait);
        wait = (wait * 2).min(Duration::from_secs(60));
    }
}

/// Starts the listener on the system bus.
pub(crate) fn start(shared: &Arc<Shared>) {
    let shared = Arc::clone(shared);
    let spawned = std::thread::Builder::new()
        .name("sleep-wipe".to_owned())
        .spawn(move || listen(&shared, Path::new(SYSTEM_BUS)));
    if spawned.is_err() {
        eprintln_note(
            "crypthixd: no thread for the sleep listener: keys are not wiped before sleep",
        );
    }
}

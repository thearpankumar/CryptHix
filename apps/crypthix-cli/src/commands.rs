//! The commands. Each one opens the vault through [`crate::session`] and writes through
//! [`crate::flow`]; none prints a key, a passphrase, a share or file content except the one
//! thing a command exists to print (the recovery share once, a file the user asked for).

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crypthix_api::request::Coverage;
use crypthix_core::blob::ObjectClass;
use crypthix_core::index::IndexPath;
use crypthix_core::write::Change;
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::secure_mem;
use crypthix_crypto::wipe::{wipe, wipe_string};
use crypthix_keys::{Credential, TARGET, calibrate, measure_derivation};
use crypthix_store::{LocalBackend, RealFs, VaultDir, WriterLock};
use crypthix_types::id::{VaultId, crockford};

use crate::args::{Command, Global};
use crate::error::CliError;
use crate::flow;
use crate::hardening;
use crate::init::{InitParams, init_into};
use crate::secret_input::{self, MIN_BITS};
use crate::session::{Opened, Trust, hex, open_vault, parse_hex16};
use crypthix_types::registry::SnapshotOrigin;
use crypthix_vault::read;
use crypthix_vault::snapshot::{At, RestoreScope};

/// How long a writer waits for the vault's lock before it says another writer holds it.
const LOCK_WAIT: Duration = Duration::from_secs(5);

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Whether a daemon that answers takes the command: everything but the usage text, `init`, which
/// makes the vault, and `secrets import`, which needs the vault's writer lock and the passphrase
/// in this process (R-45). A whole-vault restore goes through it too, with presence: the
/// passphrase travels as a pipe, as for an `always` answer (E11, A14).
fn goes_through_daemon(command: &Command) -> bool {
    !matches!(
        command,
        Command::Help
            | Command::Init { .. }
            | Command::SecretsImport { .. }
            | Command::AgentRun { .. }
            | Command::DoctorLeaks
    )
}

/// Runs `command`, writing its output to `out` and its notes to `err`.
///
/// # Errors
///
/// [`CliError`].
pub fn run(
    global: &Global,
    command: &Command,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    // A daemon that answers is used for everything but `init`, the usage text and the import.
    if goes_through_daemon(command)
        && let Some(mut client) = crate::daemon::connect(global)?
    {
        return crate::daemon::run(&mut client, global, command, out);
    }
    match command {
        Command::Help => write_all(out, crate::args::USAGE.as_bytes()),
        // Replaces this process with the agent; it returns only with the reason it did not.
        Command::AgentRun { agent, args } => {
            crate::agent_run::run(agent, args, err).map_err(CliError::Failed)
        }
        Command::DoctorLeaks => crate::doctor::leaks(out),
        Command::Init { generate } => init(global, /* generated */ *generate, out, err),
        Command::SecretsImport { root, files } => {
            secrets_import(global, root.as_deref(), files, out, err)
        }
        Command::Put {
            source,
            path,
            secret,
        } => put(global, source, path, /* secret class */ *secret, out),
        Command::Get {
            path,
            out: target,
            force,
        } => get(global, path, target, /* replace */ *force, out),
        Command::Verify => verify(global, out),
        Command::SnapshotList => snapshot_list(global, out),
        Command::SnapshotCreate => snapshot_create(global, out),
        Command::Restore { path, at } => restore(global, path.as_deref(), *at, out),
        Command::SnapshotPending => lock_pending(global, out),
        Command::SnapshotCancel { id } => lock_cancel(global, *id, out),
        Command::SnapshotDelete { seq, polkit } => lock_request(global, *seq, *polkit, false, out),
        Command::SnapshotUnpin { seq, polkit } => lock_request(global, *seq, *polkit, true, out),
        Command::RetentionSet {
            hourly,
            daily,
            weekly,
            polkit,
        } => lock_retention(global, [*hourly, *daily, *weekly], *polkit, out),
        Command::Log { verify, all } => log(global, *verify, *all, out),
        Command::Rotate { root } => rotate(global, /* root rotation */ *root, out),
        Command::Status => status(global, out),
        Command::Unlock
        | Command::Lock
        | Command::Mount { .. }
        | Command::Unmount { .. }
        | Command::Prompts
        | Command::AgentFeed { .. }
        | Command::AgentAdd { .. }
        | Command::Review { .. }
        | Command::Revoke { .. }
        | Command::Guard { .. }
        | Command::GuardLearning
        | Command::GuardExcept { .. }
        | Command::GuardUnfreeze { .. }
        | Command::GuardConfig { .. }
        | Command::Rollback { .. }
        | Command::Incident(_)
        | Command::Approve { .. } => Err(CliError::Failed(format!(
            "no daemon answers on {}: unlock, lock, mount, prompts, approve, revoke, agent feed, agent add, guard, rollback, incident and review are for the daemon (start crypthixd, or give --socket)",
            crate::daemon::socket_path(global).display()
        ))),
    }
}

fn write_all(out: &mut dyn Write, bytes: &[u8]) -> Result<(), CliError> {
    out.write_all(bytes)
        .and_then(|()| out.flush())
        .map_err(|e| CliError::failed("output", &e.kind()))
}

pub(crate) fn say(out: &mut dyn Write, text: &str) -> Result<(), CliError> {
    write_all(out, text.as_bytes())
}

pub(crate) fn io_failed(context: &str, error: &std::io::Error) -> CliError {
    CliError::failed(context, &error.kind())
}

/// Whether standard output is a regular file: the recovery share must never land in one.
fn stdout_is_file() -> bool {
    use std::os::fd::AsFd;

    std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .ok()
        .and_then(|fd| File::from(fd).metadata().ok())
        .is_some_and(|m| m.is_file())
}

fn read_secret(text: &str) -> Result<String, CliError> {
    secret_input::prompt(text).map_err(|e| CliError::Failed(format!("no input: {e:?}")))
}

/// What opened the vault: a passphrase or the recovery text.
enum Secret {
    Passphrase(Passphrase),
    Recovery(String),
}

impl Secret {
    fn credential(&self) -> Credential<'_> {
        match self {
            Secret::Passphrase(p) => Credential::Passphrase(p),
            Secret::Recovery(text) => Credential::Recovery(text),
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        if let Secret::Recovery(text) = self {
            wipe_string(std::mem::take(text));
        }
    }
}

fn read_credential(global: &Global) -> Result<Secret, CliError> {
    if global.recovery {
        Ok(Secret::Recovery(read_secret("Recovery text: ")?))
    } else {
        let text = read_secret("Passphrase: ")?;
        Ok(Secret::Passphrase(
            Passphrase::new_normalized(text).map_err(|e| CliError::failed("memory", &e))?,
        ))
    }
}

/// The vault folder and ID the options name.
///
/// # Errors
///
/// [`CliError::Failed`] if none or several are found and none was named, or the name is wrong.
pub fn find_vault(global: &Global) -> Result<(VaultId, PathBuf), CliError> {
    let bytes = if let Some(name) = &global.vault {
        parse_hex16(&name.to_ascii_lowercase())
            .or_else(|| crockford::decode(name))
            .ok_or_else(|| CliError::Usage("--vault is not a vault ID (32 hex digits or Crockford Base32 with its check symbol)".to_owned()))?
    } else {
        let mut found = Vec::new();
        let entries = fs::read_dir(&global.store).map_err(|e| io_failed("the store folder", &e))?;
        for entry in entries.flatten() {
            let id = entry.file_name().to_str().and_then(parse_hex16);
            if let (Some(id), true) = (id, entry.path().join("store").is_dir()) {
                found.push(id);
            }
        }
        match found.as_slice() {
            [one] => *one,
            [] => {
                return Err(CliError::Failed(
                    "no vault in the store folder; run init".to_owned(),
                ));
            }
            _ => {
                return Err(CliError::Usage(
                    "several vaults here: name one with --vault".to_owned(),
                ));
            }
        }
    };
    let id = VaultId::try_from_bytes(bytes).map_err(|e| CliError::failed("vault id", &e))?;
    Ok((id, global.store.join(hex(&bytes))))
}

/// An open vault with the lock if the command writes.
struct Session {
    dir: VaultDir,
    lock: Option<WriterLock>,
    backend: LocalBackend<RealFs>,
    fs: RealFs,
    opened: Opened,
}

/// Whether a command writes to the vault.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

fn open_session(global: &Global, access: Access) -> Result<Session, CliError> {
    let (vault_id, path) = find_vault(global)?;
    let dir = VaultDir::open(&path).map_err(|e| io_failed("the vault folder", &e))?;
    // Lock first: nothing is read as a basis for a write before the single-writer lock is held.
    // The lock is therefore held while the passphrase is typed, and another writer waits for it
    // for at most `LOCK_WAIT` (R-32).
    let lock = if access == Access::Write || global.retrust {
        Some(
            dir.lock_writer_for(LOCK_WAIT)
                .map_err(|e| CliError::failed("vault lock", &e))?,
        )
    } else {
        None
    };
    let secret = read_credential(global)?;
    let backend = dir.backend();
    let fs = RealFs::new(path);
    let trust = match (&lock, global.retrust) {
        (Some(lock), true) => Trust::Retrust(lock),
        _ => Trust::Strict,
    };
    let opened = open_vault(&backend, &fs, &vault_id, &secret.credential(), &trust)?;
    if global.retrust {
        // FS-81 asks for the re-trust to be logged; the genome log is P3, so the one record is
        // this notice, and the user sees which root they trusted.
        let root = &opened.root;
        let _ = if opened.retrusted {
            writeln!(
                std::io::stderr(),
                "re-trusted root {} (hash {}): the device state was lost and is written again \
                 from this root; nothing records this event until the genome log",
                root.root_seq().get(),
                hex(&root.root_hash().as_bytes()[..8])
            )
        } else {
            writeln!(
                std::io::stderr(),
                "the device state was readable: nothing was re-trusted and nothing was reset"
            )
        };
    }
    let session = Session {
        dir,
        lock,
        backend,
        fs,
        opened,
    };
    crypthix_vault::session::catch_up(
        &session.dir,
        session.lock.as_ref(),
        &session.fs,
        &session.opened,
        LOCK_WAIT,
    )?;
    Ok(session)
}

fn civil(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// The symbols of a generated passphrase: 32 distinct ones, so each of the 20 takes 5 bits
/// exactly (100 bits), with none that looks like another (no `0`, `1`, `l`, `o`).
const ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";

fn generated_passphrase() -> Result<String, CliError> {
    let mut bytes =
        crypthix_crypto::random::bytes::<20>().map_err(|e| CliError::failed("randomness", &e))?;
    let mut text = String::with_capacity(24);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            text.push('-');
        }
        text.push(char::from(ALPHABET[usize::from(*b & 31)]));
    }
    wipe(&mut bytes);
    Ok(text)
}

/// Makes the folder above the vault folders with mode 0700 where it is new (FS-92), so the
/// vault IDs in it cannot be listed by another user. A folder that exists is left as it is.
fn make_store_folder(path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::DirBuilderExt;

    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| io_failed("the store folder", &e))
}

fn init(
    global: &Global,
    generate: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    if stdout_is_file() {
        return Err(CliError::Failed(
            "standard output is a file: the recovery share is shown once on a terminal or pipe and never written to a file".to_owned(),
        ));
    }
    let (text, shown) = if generate {
        let text = generated_passphrase()?;
        (text.clone(), Some(text))
    } else {
        let first = read_secret("New passphrase: ")?;
        let second = read_secret("Repeat passphrase: ")?;
        if first != second {
            wipe_string(first);
            wipe_string(second);
            return Err(CliError::Failed("the two passphrases differ".to_owned()));
        }
        wipe_string(second);
        if secret_input::estimate_bits(&first) < MIN_BITS {
            wipe_string(first);
            return Err(CliError::Failed(format!(
                "that passphrase is too weak (below about {MIN_BITS} bits): use a longer one, or --generate-passphrase"
            )));
        }
        (first, None)
    };
    let passphrase =
        Passphrase::new_normalized(text).map_err(|e| CliError::failed("memory", &e))?;
    let _ = writeln!(
        err,
        "calibrating the key derivation to at least one second on this machine..."
    );
    let kdf =
        calibrate(TARGET, measure_derivation).map_err(|e| CliError::failed("calibration", &e))?;
    make_store_folder(&global.store)?;
    let staging = global.store.join(format!(
        ".init-{}",
        hex(&crypthix_crypto::random::bytes::<8>()
            .map_err(|e| CliError::failed("randomness", &e))?)
    ));
    let result = (|| {
        let dir =
            VaultDir::create(&staging).map_err(|e| io_failed("creating the vault folder", &e))?;
        let backend = dir.backend();
        let made = init_into(
            &backend,
            backend.fs(),
            &InitParams {
                passphrase: &passphrase,
                kdf,
                now: now(),
            },
        )?;
        show_and_confirm(&made, out, err)?;
        let final_dir = global.store.join(hex(made.vault_id.as_bytes()));
        fs::rename(&staging, &final_dir).map_err(|e| io_failed("placing the vault folder", &e))?;
        File::open(&global.store)
            .and_then(|f| f.sync_all())
            .map_err(|e| io_failed("syncing the store folder", &e))?;
        Ok::<_, CliError>((made.vault_id, final_dir))
    })();
    let (vault_id, _final_dir) = match result {
        Ok(done) => done,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };
    if let Some(shown) = shown {
        // Written in pieces: a `format!` would leave one more unwiped copy of it.
        let written = write_all(out, b"Generated passphrase (shown once): ")
            .and_then(|()| write_all(out, shown.as_bytes()))
            .and_then(|()| write_all(out, b"\n"));
        wipe_string(shown);
        written?;
    }
    say(
        out,
        &format!("vault {}\n", crockford::encode(vault_id.as_bytes())),
    )?;
    say(out, &format!("folder {}\n", hex(vault_id.as_bytes())))
}

fn show_and_confirm(
    made: &crate::init::Initialised,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    let fingerprint = crypthix_crypto::hash::hash(
        crypthix_crypto::label::HashLabel::RecoveryCheck,
        made.share_set_id.as_bytes(),
    );
    say(
        out,
        "RECOVERY SHARE. It is shown once and stored nowhere. Write it on paper and keep it away from this machine.\n",
    )?;
    say(
        out,
        &format!(
            "vault id: {}\n",
            crockford::encode(made.vault_id.as_bytes())
        ),
    )?;
    say(
        out,
        &format!(
            "created: {}   share set version: 1   share 2 of 2   fingerprint: {}\n",
            civil(now()),
            hex(&fingerprint.as_bytes()[..4])
        ),
    )?;
    let words = made.sheet.as_slice();
    for (i, line) in words
        .split(|b| *b == b' ')
        .collect::<Vec<_>>()
        .chunks(8)
        .enumerate()
    {
        if i > 0 {
            write_all(out, b"\n")?;
        }
        for (j, word) in line.iter().enumerate() {
            if j > 0 {
                write_all(out, b" ")?;
            }
            write_all(out, word)?;
        }
    }
    say(out, "\n")?;
    for attempt in 1..=3 {
        let typed = read_secret("Type the recovery share back to finish: ")?;
        let ok = crypthix_crypto::recovery::decode(&typed, &made.vault_id)
            .and_then(|(_, secret)| secret.check_commit(&made.vault_id, &made.root_commit))
            .is_ok();
        wipe_string(typed);
        if ok {
            return Ok(());
        }
        let _ = writeln!(err, "that is not the recovery share (try {attempt} of 3)");
    }
    Err(CliError::Failed(
        "the recovery share was not typed back; the new vault is discarded".to_owned(),
    ))
}

fn put(
    global: &Global,
    source: &Path,
    path: &str,
    secret: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    use std::os::unix::fs::OpenOptionsExt;

    let index_path = IndexPath::try_new(path.as_bytes())
        .map_err(|e| CliError::Usage(format!("vault path refused: {e:?}")))?;
    // `O_NONBLOCK` so that a FIFO or a device named as the source is looked at and refused rather
    // than waited for; it changes nothing for a regular file.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).unwrap_or(0))
        .open(source)
        .map_err(|e| io_failed("opening the source file", &e))?;
    let meta = file
        .metadata()
        .map_err(|e| io_failed("the source file", &e))?;
    if !meta.is_file() {
        return Err(CliError::Usage(
            "the source is not a regular file".to_owned(),
        ));
    }
    let session = open_session(global, Access::Write)?;
    let lock = session
        .lock
        .as_ref()
        .ok_or_else(|| CliError::Failed("no lock".to_owned()))?;
    let class = if secret {
        ObjectClass::Secret
    } else {
        ObjectClass::Ordinary
    };
    let change = Change::PutFile {
        fs_attrs: None,
        path: index_path,
        class,
        source: Box::new(file),
    };
    let landed = flow::commit(
        &session.opened,
        lock,
        &session.backend,
        &session.fs,
        [change],
        now(),
    )?;
    say(
        out,
        &format!("committed root {}\n", landed.root.root_seq().get()),
    )
}

fn secrets_import(
    global: &Global,
    root: Option<&Path>,
    files: &[PathBuf],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<(), CliError> {
    use crate::secrets_import::{Target, import};

    let root = match root {
        Some(root) => root.to_path_buf(),
        None => std::env::current_dir().map_err(|e| io_failed("the working folder", &e))?,
    };
    let mut session = open_session(global, Access::Write)?;
    let lock = session
        .lock
        .as_ref()
        .ok_or_else(|| CliError::Failed("no lock".to_owned()))?;
    let mut target = Target {
        backend: &session.backend,
        fs: &session.fs,
        opened: &mut session.opened,
        lock,
    };
    let outcome = import(&mut target, &root, files, now(), &mut |_| Ok(()), out, err)?;
    if outcome.refused > 0 {
        return Err(CliError::Failed(format!(
            "{} file(s) refused and left where they are",
            outcome.refused
        )));
    }
    Ok(())
}

fn get(
    global: &Global,
    path: &str,
    target: &Path,
    force: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    if target.exists() && !force {
        return Err(CliError::Failed(
            "the target exists; use --force to replace it".to_owned(),
        ));
    }
    let session = open_session(global, Access::Read)?;
    let (parent, tmp) = temporary_path(target)?;
    // The temporary file holds plaintext that no check has passed yet: whatever ends the
    // command before the file is placed (an error, or a panic that unwinds) removes it.
    let mut temporary = TemporaryFile {
        path: &tmp,
        placed: false,
    };
    let result = write_atomically(
        &session, path, &tmp, target, &parent, /* replace */ force,
    );
    temporary.placed = result.is_ok();
    drop(temporary);
    let bytes = result?;
    say(out, &format!("wrote {bytes} bytes\n"))
}

/// Gives the finished temporary file its name: a no-replace link, or a rename with `force`,
/// then a sync of the folder.
pub(crate) fn place_file(
    tmp: &Path,
    target: &Path,
    parent: &Path,
    force: bool,
) -> Result<(), CliError> {
    if force {
        fs::rename(tmp, target).map_err(|e| io_failed("placing the file", &e))?;
    } else {
        fs::hard_link(tmp, target).map_err(|e| io_failed("placing the file", &e))?;
        fs::remove_file(tmp).map_err(|e| io_failed("removing the temporary file", &e))?;
    }
    File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_failed("syncing the folder", &e))
}

/// The temporary file of a `get`, removed when this is dropped unless it was placed.
pub(crate) struct TemporaryFile<'a> {
    pub(crate) path: &'a Path,
    pub(crate) placed: bool,
}

impl Drop for TemporaryFile<'_> {
    fn drop(&mut self) {
        if !self.placed {
            let _ = fs::remove_file(self.path);
        }
    }
}

/// The folder of a `get`'s target and the name of its temporary file in that folder (on the same
/// file system, so the placing is one link or rename).
pub(crate) fn temporary_path(target: &Path) -> Result<(PathBuf, PathBuf), CliError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CliError::Usage("bad target name".to_owned()))?;
    let random =
        crypthix_crypto::random::bytes::<8>().map_err(|e| CliError::failed("randomness", &e))?;
    let tmp = parent.join(format!(".{name}.crypthix-{}", hex(&random)));
    Ok((parent, tmp))
}

fn write_atomically(
    session: &Session,
    path: &str,
    tmp: &Path,
    target: &Path,
    parent: &Path,
    force: bool,
) -> Result<u64, CliError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut sink = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)
        .map_err(|e| io_failed("creating the temporary file", &e))?;
    let length = read::read_file(&session.backend, &session.opened, path, &mut sink)?;
    // Only a finished read, with the plaintext MAC checked, may become the named file (FS-69):
    // `read_file` ends with that check.
    sink.sync_all()
        .map_err(|e| io_failed("syncing the file", &e))?;
    drop(sink);
    place_file(tmp, target, parent, force)?;
    Ok(length)
}

fn verify(global: &Global, out: &mut dyn Write) -> Result<(), CliError> {
    let session = open_session(global, Access::Read)?;
    let summary = read::verify_all(&session.backend, &session.opened)?;
    say(out, &format!("{summary}\n"))
}

/// How many entries `crypthix log` lists without `--all`.
pub(crate) const LOG_LISTED: usize = 20;

/// The whole chain of the genome log is checked (the signatures, the links, the bytes used, the
/// root's head and the head this device saw) and the newest entries are listed, newest first;
/// damage names the newest entry that fails and ends with exit code 3. The 20 newest entries
/// are held and printed when the check has passed; `--all` prints each line as the walk reaches
/// it, so memory does not grow with the log, and a damaged chain then shows the entries above
/// the bad one before the error.
fn log(global: &Global, verify: bool, all: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let session = open_session(global, Access::Read)?;
    let mut listed = Vec::new();
    let mut written: Result<(), CliError> = Ok(());
    let report = crypthix_vault::log::verify_log(&session.backend, &session.opened, &mut |line| {
        if verify {
            return;
        }
        if all {
            if written.is_ok() {
                written = say(out, &format!("{line}\n"));
            }
        } else if listed.len() < LOG_LISTED {
            listed.push(line.to_string());
        }
    });
    written?;
    let report = report?;
    for line in listed {
        say(out, &format!("{line}\n"))?;
    }
    say(out, &format!("{}\n", report.summary()))
}

/// The snapshots, each record verified, one line each.
fn snapshot_list(global: &Global, out: &mut dyn Write) -> Result<(), CliError> {
    let session = open_session(global, Access::Read)?;
    let all = crypthix_vault::snapshot::list(&session.backend, &session.opened)?;
    if all.is_empty() {
        return say(out, "no snapshots\n");
    }
    for info in all {
        say(out, &format!("{info}\n"))?;
    }
    Ok(())
}

fn snapshot_create(global: &Global, out: &mut dyn Write) -> Result<(), CliError> {
    let mut session = open_session(global, Access::Write)?;
    let lock = session
        .lock
        .as_ref()
        .ok_or_else(|| CliError::Failed("no lock".to_owned()))?;
    let made = crypthix_vault::snapshot::create(
        &mut session.opened,
        lock,
        &session.backend,
        &session.fs,
        now(),
        SnapshotOrigin::Hand,
    )?;
    say(out, &snapshot_made_text(made.seq, made.root_seq))
}

/// The approver of a protected change made in this process: the passphrase that opened the
/// vault is the presence. The program is not hashed here: the field is zero.
fn direct_approver() -> crypthix_vault::lock::Approver {
    crypthix_vault::lock::Approver {
        presence: crypthix_vault::lock::Presence::Passphrase,
        uid: rustix::process::geteuid().as_raw(),
        program: [0; 32],
    }
}

fn refuse_polkit_direct(polkit: bool) -> Result<(), CliError> {
    if polkit {
        return Err(CliError::Usage(
            "--polkit needs the daemon: this process has no polkit check; it takes the passphrase \
             that opened the vault as presence"
                .to_owned(),
        ));
    }
    Ok(())
}

/// What `snapshot pending` prints, the same through the daemon.
pub(crate) fn pending_text(lines: &str, count: u64, windows: [u64; 3]) -> String {
    let [hourly, daily, weekly] = windows;
    let kept = format!("retention in force: {hourly} hours, {daily} days, {weekly} weeks\n");
    if count == 0 {
        format!("no change is pending\n{kept}")
    } else {
        format!("{lines}\n{kept}")
    }
}

fn lock_pending(global: &Global, out: &mut dyn Write) -> Result<(), CliError> {
    let session = open_session(global, Access::Read)?;
    let all = crypthix_vault::lock::pending(&session.opened, now())?;
    let policy = crypthix_vault::lock::effective_policy(&session.opened);
    let lines: Vec<String> = all.iter().map(ToString::to_string).collect();
    say(
        out,
        &pending_text(
            &lines.join("\n"),
            all.len() as u64,
            [policy.hourly_hours, policy.daily_days, policy.weekly_weeks],
        ),
    )
}

fn lock_cancel(global: &Global, id: u64, out: &mut dyn Write) -> Result<(), CliError> {
    let mut session = open_session(global, Access::Write)?;
    let lock = session
        .lock
        .as_ref()
        .ok_or_else(|| CliError::Failed("no lock".to_owned()))?;
    crypthix_vault::lock::cancel(
        &mut session.opened,
        lock,
        &session.backend,
        &session.fs,
        now(),
        id,
    )?;
    say(out, &cancelled_text(id))
}

/// The line `snapshot cancel` prints, the same through the daemon.
pub(crate) fn cancelled_text(id: u64) -> String {
    format!("pending change {id} cancelled\n")
}

fn lock_request(
    global: &Global,
    seq: u64,
    polkit: bool,
    unpin: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    refuse_polkit_direct(polkit)?;
    let mut session = open_session(global, Access::Write)?;
    let lock = session
        .lock
        .as_ref()
        .ok_or_else(|| CliError::Failed("no lock".to_owned()))?;
    let who = direct_approver();
    let asked = if unpin {
        crypthix_vault::lock::request_unpin(
            &mut session.opened,
            lock,
            &session.backend,
            &session.fs,
            now(),
            seq,
            &who,
        )?
    } else {
        crypthix_vault::lock::request_delete(
            &mut session.opened,
            lock,
            &session.backend,
            &session.fs,
            now(),
            seq,
            &who,
        )?
    };
    say(out, &requested_text(asked.id, &asked.to_string()))
}

/// The lines a request prints, the same through the daemon.
pub(crate) fn requested_text(id: u64, line: &str) -> String {
    format!("{line}\ncancel it with `crypthix snapshot cancel {id}`\n")
}

fn lock_retention(
    global: &Global,
    windows: [u64; 3],
    polkit: bool,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    use crypthix_vault::lock::RetentionOutcome;
    refuse_polkit_direct(polkit)?;
    let policy = crypthix_vault::lock::Policy::new(windows[0], windows[1], windows[2])
        .map_err(|error| CliError::Usage(error.to_string()))?;
    let mut session = open_session(global, Access::Write)?;
    let lock = session
        .lock
        .as_ref()
        .ok_or_else(|| CliError::Failed("no lock".to_owned()))?;
    let who = direct_approver();
    let outcome = crypthix_vault::lock::set_retention(
        &mut session.opened,
        lock,
        &session.backend,
        &session.fs,
        now(),
        policy,
        Some(&who),
    )?;
    match outcome {
        RetentionOutcome::Unchanged => say(out, "retention is already so\n"),
        RetentionOutcome::Applied => say(out, "retention keeps more: in force at once\n"),
        RetentionOutcome::Pending(info) => say(out, &requested_text(info.id, &info.to_string())),
    }
}

/// The line `snapshot create` prints, the same through the daemon.
pub(crate) fn snapshot_made_text(seq: u64, root_seq: u64) -> String {
    format!("snapshot {seq} of root {root_seq}\n")
}

fn restore(
    global: &Global,
    path: Option<&str>,
    at: At,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    let scope = match path {
        Some(path) => {
            IndexPath::try_new(path.as_bytes())
                .map_err(|e| CliError::Usage(format!("vault path refused: {e:?}")))?;
            RestoreScope::Path(path)
        }
        None => RestoreScope::All,
    };
    let mut session = open_session(global, Access::Write)?;
    let lock = session
        .lock
        .as_ref()
        .ok_or_else(|| CliError::Failed("no lock".to_owned()))?;
    let done = crypthix_vault::snapshot::restore(
        &mut session.opened,
        lock,
        &session.backend,
        &session.fs,
        now(),
        at,
        scope,
    )?;
    say(
        out,
        &restored_text(path, at, done.root_seq, done.changes, done.pre_snapshot, 0),
    )
}

/// What a rollback answered, as the daemon's fields give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RollbackReport {
    pub dry_run: bool,
    pub snapshot: u64,
    pub first_anomaly: u64,
    pub changes: u64,
    pub collisions: u64,
    pub kept_clean: u64,
    pub unattributed: u64,
    pub canaries: u64,
    pub flagged: u64,
    pub attribution: Coverage,
    pub root: u64,
    pub pinned: u64,
    pub lines: String,
}

/// The text `rollback` prints: what was (or would be) put back, what was kept and why, and
/// what needs a look, then the files. Decoys are counted, never named. A real run that changed
/// nothing says so, and still says what it kept and what the guard's record lacks.
pub(crate) fn rollback_text(r: &RollbackReport) -> String {
    let from = format!(
        "snapshot {} (the newest taken before the first anomaly, at @{}",
        r.snapshot, r.first_anomaly
    );
    let unchanged = !r.dry_run && r.root == 0;
    let head = if r.dry_run {
        format!("dry run, nothing was changed: a rollback to {from}) would change")
    } else if unchanged {
        format!("nothing was changed by the rollback to {from}):")
    } else {
        format!("rolled back to {from}, root {}): changed", r.root)
    };
    let mut out = if unchanged {
        head
    } else {
        format!("{head} {} file{}", r.changes, plural(r.changes))
    };
    let mut notes: Vec<String> = Vec::new();
    if unchanged && r.collisions == 0 && r.unattributed == 0 {
        notes.push("the files already match the snapshot".to_owned());
    }
    if r.canaries > 0 {
        notes.push(format!(
            "{} decoy{} put back",
            r.canaries,
            plural(r.canaries)
        ));
    }
    if r.collisions > 0 {
        notes.push(format!(
            "{} left as {} because another program changed {} too",
            r.collisions,
            if r.collisions == 1 {
                "it is"
            } else {
                "they are"
            },
            if r.collisions == 1 { "it" } else { "them" },
        ));
    }
    if r.kept_clean > 0 {
        notes.push(format!(
            "{} clean edit{} kept",
            r.kept_clean,
            plural(r.kept_clean)
        ));
    }
    if r.unattributed > 0 {
        notes.push(format!(
            "{} file{} differ{} that no program is known to have changed (put back only with --whole)",
            r.unattributed,
            plural(r.unattributed),
            if r.unattributed == 1 { "s" } else { "" },
        ));
    }
    if r.flagged > 0 {
        notes.push(format!(
            "{} restored file{} to review before you trust {} (an executable or a steering file)",
            r.flagged,
            plural(r.flagged),
            if r.flagged == 1 { "it" } else { "them" },
        ));
    }
    if r.pinned > 0 {
        notes.push(format!(
            "the tree it replaced is kept as pinned snapshot {}",
            r.pinned
        ));
    }
    for (n, note) in notes.iter().enumerate() {
        out.push_str(if n == 0 && unchanged { " " } else { "; " });
        out.push_str(note);
    }
    out.push('\n');
    match r.attribution {
        Coverage::Partial => out.push_str(
            "warning: the guard's record of who changed what is incomplete (it dropped paths at a bound or forgot a program): files the program changed may be left as they are, which --whole puts back, and a clean edit it lost may be put back over\n",
        ),
        Coverage::None => out.push_str(
            "warning: the guard holds no record of that program's changes (the daemon may have restarted): nothing can be told apart, so --whole puts back every difference (the pinned snapshot keeps the tree as it was)\n",
        ),
        Coverage::Complete => {}
    }
    out.push_str(&r.lines);
    out
}

fn plural(n: u64) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// The line `restore` prints, the same through the daemon.
pub(crate) fn restored_text(
    path: Option<&str>,
    at: At,
    root: Option<u64>,
    changes: u64,
    pre_snapshot: Option<u64>,
    left: u64,
) -> String {
    let what = path.unwrap_or("the whole vault");
    let from = match at {
        At::Seq(n) => format!("snapshot {n}"),
        At::Time(t) => format!("the newest snapshot at or before @{t}"),
    };
    let Some(root) = root else {
        return format!("nothing to restore: {what} already matches {from}\n");
    };
    let plural = if changes == 1 { "" } else { "s" };
    let kept = pre_snapshot.map_or_else(String::new, |n| {
        format!("; the tree as it was is kept as pinned snapshot {n}")
    });
    let left = if left == 0 {
        String::new()
    } else {
        format!(
            "; {left} entr{} the snapshot lacks {} left in place (the daemon deletes nothing: \
             use --direct to remove them)",
            if left == 1 { "y" } else { "ies" },
            if left == 1 { "was" } else { "were" },
        )
    };
    format!("restored {what} from {from}: {changes} change{plural} (root {root}){kept}{left}\n")
}

fn rotate(global: &Global, root: bool, out: &mut dyn Write) -> Result<(), CliError> {
    if root {
        return Err(CliError::Usage(read::ROOT_ROTATION_REFUSAL.to_owned()));
    }
    let session = open_session(global, Access::Write)?;
    let lock = session
        .lock
        .as_ref()
        .ok_or_else(|| CliError::Failed("no lock".to_owned()))?;
    let (landed, stats) =
        flow::rotate(&session.opened, lock, &session.backend, &session.fs, now())?;
    say(
        out,
        &format!(
            "rotated to epoch {} (root {}): {} nodes, {} key wraps, {} pack key wraps\n",
            landed.epoch.epoch().get(),
            landed.root.root_seq().get(),
            stats.nodes,
            stats.dek_wraps,
            stats.pack_key_wraps
        ),
    )?;
    say(
        out,
        "note: this is a KEK rotation (E7); data keys are not renewed until E8, and a root rotation is not offered yet\n",
    )
}

fn status(global: &Global, out: &mut dyn Write) -> Result<(), CliError> {
    let session = open_session(global, Access::Read)?;
    let opened = &session.opened;
    let root = &opened.root;
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let mem = secure_mem::status();
    let level = |l: Option<secure_mem::Level>| l.map_or("none yet", secure_mem::Level::as_str);
    let dump = hardening::dump_state().map_err(CliError::Failed)?;
    let state_seq = opened.state.as_ref().map(|s| s.last_root_seq.get());
    let lines = [
        "access: direct (this process opened the vault)".to_owned(),
        format!(
            "vault: {}",
            crockford::encode(opened.ctx.vault_id.as_bytes())
        ),
        format!(
            "root: {} (hash {})",
            root.root_seq().get(),
            hex(&root.root_hash().as_bytes()[..8])
        ),
        format!("issued: {}", civil(root.verified().issued_at())),
        format!(
            "device state: root {}",
            state_seq.map_or_else(|| "none".to_owned(), |s| s.to_string())
        ),
        format!(
            "active epoch: {} (keyring generation {})",
            root.verified().active_epoch().get(),
            root.keyring_gen().get()
        ),
        format!("epochs listed: {}", root.epochs().len()),
        format!("files and folders: {}", root.index().leaf_count),
        format!(
            "keys: {}  locations: {}  packs: {}",
            root.key_table().count,
            root.location().count,
            root.pack_table().count
        ),
        // Full mode needs the root helper too (M-13), which does not exist yet.
        format!(
            "hardening mode: degraded (BPF-LSM {}; full mode needs the root helper, which is a \
             later item)",
            if hardening::bpf_lsm_active(&lsm) {
                "active"
            } else {
                "not active"
            }
        ),
        format!(
            "secure memory: keys {}, buffers {}, minimum {}",
            level(mem.key_level),
            level(mem.buffer_level),
            mem.minimum.as_str()
        ),
        format!(
            "core dumps: {}",
            if dump.dumpable || dump.core_limit != Some(0) {
                "possible"
            } else {
                "disabled"
            }
        ),
    ];
    for line in lines {
        say(out, &format!("{line}\n"))?;
    }
    Ok(())
}

/// The names of an incident report's actions, from its bits (A15): 1 rollback, 2 rotate, 4 revoke
/// and 8 unfreeze.
pub(crate) fn action_words(bits: u64) -> String {
    let words: Vec<&str> = [
        (1, "rollback"),
        (2, "rotate"),
        (4, "revoke"),
        (8, "unfreeze"),
    ]
    .iter()
    .filter(|(bit, _)| bits & bit != 0)
    .map(|(_, word)| *word)
    .collect();
    if words.is_empty() {
        "none".to_owned()
    } else {
        words.join(", ")
    }
}

#[cfg(test)]
mod tests {

    fn report() -> RollbackReport {
        RollbackReport {
            dry_run: false,
            snapshot: 7,
            first_anomaly: 1_700_000_000,
            changes: 500,
            collisions: 2,
            kept_clean: 40,
            unattributed: 0,
            canaries: 0,
            flagged: 3,
            attribution: Coverage::Complete,
            root: 12,
            pinned: 0,
            lines: "restore a\n".into(),
        }
    }

    #[test]
    fn a_rollback_report_says_what_was_changed_kept_and_left_to_review() {
        let text = rollback_text(&report());
        assert_eq!(
            text,
            "rolled back to snapshot 7 (the newest taken before the first anomaly, at @1700000000, root 12): changed 500 files; 2 left as they are because another program changed them too; 40 clean edits kept; 3 restored files to review before you trust them (an executable or a steering file)\nrestore a\n"
        );
    }

    #[test]
    fn a_dry_run_says_so_and_changes_nothing_in_its_words() {
        let mut dry = report();
        dry.dry_run = true;
        dry.root = 0;
        let text = rollback_text(&dry);
        assert!(
            text.starts_with("dry run, nothing was changed: a rollback to snapshot 7"),
            "{text}"
        );
        assert!(text.contains("would change 500 files"), "{text}");
    }

    #[test]
    fn a_real_rollback_that_changed_nothing_says_what_it_kept_and_never_that_files_match_when_they_do_not()
     {
        let mut idle = report();
        idle.root = 0;
        idle.changes = 0;
        idle.collisions = 0;
        idle.kept_clean = 0;
        idle.flagged = 0;
        idle.lines = String::new();
        assert_eq!(
            rollback_text(&idle),
            "nothing was changed by the rollback to snapshot 7 (the newest taken before the first anomaly, at @1700000000): the files already match the snapshot\n"
        );
        // Collisions and files nobody is known to have changed are not "already matching".
        idle.collisions = 2;
        idle.unattributed = 3;
        let text = rollback_text(&idle);
        assert!(!text.contains("already match"), "{text}");
        assert!(text.contains("2 left as they are"), "{text}");
        assert!(
            text.contains("3 files differ that no program is known"),
            "{text}"
        );
        assert!(text.starts_with("nothing was changed"), "{text}");
        // And the warning about the guard's record is never hidden by it.
        idle.attribution = Coverage::Partial;
        assert!(rollback_text(&idle).contains("warning: the guard's record"));
    }

    #[test]
    fn a_short_record_of_the_guard_names_what_it_costs_and_what_to_do() {
        let mut partial = report();
        partial.attribution = Coverage::Partial;
        let text = rollback_text(&partial);
        assert!(text.contains("warning: the guard's record of who changed what is incomplete"));
        assert!(
            text.contains("files the program changed may be left as they are"),
            "{text}"
        );
        assert!(text.contains("--whole puts back"), "{text}");
        assert!(
            text.contains("a clean edit it lost may be put back over"),
            "{text}"
        );
        partial.attribution = Coverage::None;
        partial.pinned = 9;
        let text = rollback_text(&partial);
        assert!(
            text.contains("holds no record of that program's changes"),
            "{text}"
        );
        assert!(text.contains("pinned snapshot 9"), "{text}");
    }

    #[test]
    fn the_import_the_usage_and_init_never_go_through_the_daemon() {
        use crate::args::Command;
        let import = Command::SecretsImport {
            root: None,
            files: Vec::new(),
        };
        assert!(!super::goes_through_daemon(&import));
        assert!(!super::goes_through_daemon(&Command::Help));
        assert!(!super::goes_through_daemon(&Command::Init {
            generate: false
        }));
        assert!(super::goes_through_daemon(&Command::Verify));
        assert!(super::goes_through_daemon(&Command::Status));
    }

    /// A panic between the temporary file and its placing leaves no file: the guard removes it as
    /// the stack unwinds, as it does on an error.
    #[test]
    fn a_panic_before_the_file_is_placed_leaves_no_temporary_file() {
        let dir = std::env::temp_dir().join(format!("crypthix-guard-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("makes a folder");
        let path = dir.join(".tmp-guard");
        let placed = dir.join(".tmp-placed");
        fs::write(&path, b"plaintext").expect("writes");
        fs::write(&placed, b"plaintext").expect("writes");
        let joined = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _guard = TemporaryFile {
                        path: &path,
                        placed: false,
                    };
                    let _kept = TemporaryFile {
                        path: &placed,
                        placed: true,
                    };
                    panic!("a failure on the way");
                })
                .join()
        });
        assert!(joined.is_err(), "the thread panicked");
        assert!(!path.exists(), "the temporary file of a failed get is gone");
        assert!(placed.exists(), "a placed file is left alone");
        fs::remove_dir_all(&dir).expect("cleans up");
    }
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn the_passphrase_alphabet_has_32_distinct_symbols_and_none_that_look_alike() {
        let distinct: BTreeSet<u8> = ALPHABET.iter().copied().collect();
        assert_eq!(distinct.len(), 32, "five bits a symbol only if all differ");
        for lookalike in b"01lo" {
            assert!(!ALPHABET.contains(lookalike), "{}", char::from(*lookalike));
        }
    }

    #[test]
    fn a_generated_passphrase_is_twenty_symbols_in_five_groups_of_four() {
        for _ in 0..50 {
            let text = generated_passphrase().expect("random");
            let groups: Vec<&str> = text.split('-').collect();
            assert_eq!(groups.len(), 5, "{text}");
            assert!(groups.iter().all(|g| g.len() == 4), "{text}");
            assert!(
                text.bytes().all(|b| b == b'-' || ALPHABET.contains(&b)),
                "{text}"
            );
        }
        assert_ne!(
            generated_passphrase().expect("a"),
            generated_passphrase().expect("b")
        );
    }

    #[test]
    fn the_sheet_date_is_the_civil_date_of_the_unix_time() {
        for (unix, date) in [
            (0, "1970-01-01"),
            (86_399, "1970-01-01"),
            (86_400, "1970-01-02"),
            (951_782_400, "2000-02-29"),
            (951_868_800, "2000-03-01"),
            (1_700_000_000, "2023-11-14"),
            (4_102_444_800, "2100-01-01"),
            (4_107_542_400, "2100-03-01"),
        ] {
            assert_eq!(civil(unix), date, "{unix}");
        }
    }

    #[test]
    fn the_words_of_an_incident_report_follow_its_bits() {
        assert_eq!(action_words(0), "none");
        assert_eq!(action_words(1 | 8), "rollback, unfreeze");
        assert_eq!(action_words(15), "rollback, rotate, revoke, unfreeze");
    }
}

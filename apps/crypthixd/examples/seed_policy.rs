//! Writes a policy for the demo and the benchmarks, offline: `seed_policy <vault folder> <policy
//! file>` reads the vault passphrase from standard input, appends a signed policy change that
//! names the hash of the file to the vault's log, and writes the file to `config/policy.toml`
//! of the vault folder, as the daemon does for an answer of "always". Run it as the daemon's
//! user while the daemon holds no vault. It needs the passphrase, so it grants nothing that its
//! caller could not grant by opening the vault itself.
//!
//! It exists because the mount refuses a lookup that the policy would ask about (only an open
//! waits for an answer), so with the built-in defaults no program ever reaches a prompt.
#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a tool prints what it did"
)]

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use crypthix_crypto::key::Passphrase;
use crypthix_crypto::wipe::wipe_string;
use crypthix_keys::Credential;
use crypthix_log::{AdminRecord, Draft, KIND_POLICY_CHANGE, Presence, ProtectedAction};
use crypthix_policy::rules::{Policy, policy_hash};
use crypthix_types::id::VaultId;
use crypthix_vault::held::HeldVault;

fn hex16(text: &str) -> Option<[u8; 16]> {
    // The vault folder is named by the lower-case hex of its ID.
    if text.len() != 32 {
        return None;
    }
    let mut out = [0_u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

fn run(vault: &Path, file: &Path) -> Result<(), String> {
    let text = std::fs::read(file).map_err(|e| format!("the policy file: {e}"))?;
    Policy::parse(&text).map_err(|e| format!("the policy is refused: {e}"))?;
    let mut line = String::new();
    let read = std::io::stdin().take(4096).read_to_string(&mut line);
    // The typed text is the caller's to wipe (R-28, R-32): the passphrase wipes its own copy.
    let made = Passphrase::new_normalized(line.trim_end_matches(['\n', '\r']).to_owned());
    wipe_string(line);
    read.map_err(|e| format!("the passphrase: {e}"))?;
    let passphrase = made.map_err(|_| "the passphrase is not usable".to_owned())?;
    let name = vault
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("the vault folder has no name")?;
    let id = hex16(name)
        .and_then(|b| VaultId::try_from_bytes(b).ok())
        .ok_or("the vault folder name is not an ID")?;
    let mut held = HeldVault::open(
        vault,
        &id,
        &Credential::Passphrase(&passphrase),
        Duration::from_secs(5),
    )
    .map_err(|e| format!("the vault did not open: {e:?}"))?;
    let record = AdminRecord {
        action: ProtectedAction::PolicyLoosen,
        answer: None,
        presence: Presence::Passphrase,
        approver_uid: rustix::process::geteuid().as_raw(),
        approver_program: [0; 32],
        subject_program: None,
        subject_path: None,
        operation: None,
        policy: Some(policy_hash(&text)),
        previous_policy: None,
        taint: None,
        snapshot_seq: None,
        windows: None,
        pending_id: None,
    };
    let details = record.encode().map_err(|_| "the record is not valid")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    held.append_log(
        vec![Draft {
            kind: KIND_POLICY_CHANGE,
            details,
        }],
        now,
    )
    .map_err(|e| format!("the log did not take it: {e:?}"))?;
    drop(held);
    let config = vault.join("config");
    std::fs::create_dir_all(&config).map_err(|e| format!("the config folder: {e}"))?;
    let target = config.join("policy.toml");
    std::fs::write(&target, &text).map_err(|e| format!("the policy file: {e}"))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("the policy file's mode: {e}"))?;
    }
    println!("policy written to {}", target.display());
    Ok(())
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [vault, file] = args.as_slice() else {
        eprintln!("usage: seed_policy <vault folder> <policy file>");
        return std::process::ExitCode::from(2);
    };
    match run(Path::new(vault), Path::new(file)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("seed_policy: {why}");
            std::process::ExitCode::FAILURE
        }
    }
}

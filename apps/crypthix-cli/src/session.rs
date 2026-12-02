//! Opening a vault the way a reader must: unlock, check the device state, then trust a root.
//!
//! The order is fixed here and nowhere else: the config the store shows, the keys, the device
//! key and the device state (a lost state is `StateLost`, never zeros: FS-81), the device set
//! and certificates, and only then the newest root, verified against the last accepted root
//! that the stored state stands for (FS-80, TV-15). A rolled-back or forked root is refused.

use std::ops::ControlFlow;
use std::path::Path;

use crypthix_core::chunk::GearTable;
use crypthix_core::root::{
    AcceptedRoot, EpochState, LastAccepted, OpenedRoot, ParsedRoot, RootInputs,
    VerifiedCertificate, VerifiedDeviceSet,
};
use crypthix_core::table::{EpochKeyring, EpochKeys};
use crypthix_core::trust::{ConfigFile, select_certificates};
use crypthix_crypto::key::MacKey;
use crypthix_crypto::sign::SigningKey;
use crypthix_keys::{Credential, Unlocked, config_seal_key, open_device_key_file, unlock};
use crypthix_store::{
    DeviceState, Fs, SlotParams, StateError, StateRead, WriterLock, is_enrolled, read_state,
    retrust_state, state_key,
};
use crypthix_types::backend::{Backend, ByteRange, ListEntry, ReadMode};
use crypthix_types::id::{ConfigSeq, DeviceId, DeviceSetSeq, Epoch, RootSeq, VaultId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::epoch::CheckedEpoch;
use crate::error::CliError;

/// Where the device key lives, relative to the vault folder (FS-92).
pub const DEVICE_KEY_PATH: &str = "device/device-key.chx";

/// Everything an open vault needs besides its root.
pub struct Ctx {
    /// The vault.
    pub vault_id: VaultId,
    /// The verified config.
    pub config: ConfigFile,
    /// The verified device set.
    pub set: VerifiedDeviceSet,
    /// The certificates the signer is looked up in.
    pub certificates: Vec<VerifiedCertificate>,
    /// The unlocked keys.
    pub unlocked: Unlocked,
    /// The epoch the opened root names as active.
    pub epoch: CheckedEpoch,
    /// The keys of every live epoch.
    pub ring: EpochKeyring,
    /// The chunker's table.
    pub gear: GearTable,
    /// This device.
    pub device_id: DeviceId,
    /// This device's signing key.
    pub signer: SigningKey,
    /// `K_state`.
    pub state_key: MacKey,
}

impl Ctx {
    /// The inputs a root is verified and sealed with, for the epoch `active`.
    #[must_use]
    pub fn inputs<'a>(
        &'a self,
        active: &'a crypthix_core::root::ActiveEpoch<'a>,
    ) -> RootInputs<'a> {
        RootInputs {
            config: self.config.verified(),
            device_set: &self.set,
            certificates: &self.certificates,
            active_epoch: active,
        }
    }
}

/// A vault opened to a verified root.
pub struct Opened {
    /// The context.
    pub ctx: Ctx,
    /// The root, opened.
    pub root: OpenedRoot,
    /// What the device had stored before this open (`None` after a re-trust).
    pub state: Option<DeviceState>,
    /// The Argon2id parameters the passphrase slot asked for, if a passphrase opened it.
    pub opened_slot: Option<SlotParams>,
}

/// Whether to accept a lost or unusable device state (FS-81).
pub enum Trust<'a> {
    /// A lost state is `StateLost`.
    Strict,
    /// The user re-trusts the newest root through a protected action: the state is written from
    /// the root. The writer lock proves nothing else writes.
    Retrust(&'a WriterLock),
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parses 32 lowercase hex digits.
#[must_use]
pub fn parse_hex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0_u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn read_file(backend: &dyn Backend, key: &StoreKey) -> Result<Vec<u8>, CliError> {
    backend
        .get(
            key,
            ByteRange::prefix(key.max_file_len()),
            ReadMode::Uncached,
        )
        .map_err(|error| CliError::failed("store read", &error))
}

/// The canonical keys under `prefix`.
///
/// # Errors
///
/// A failed listing, or a name that looks like ours but is not canonical (`NameMismatch`).
pub fn list_keys(backend: &dyn Backend, prefix: StorePrefix) -> Result<Vec<StoreKey>, CliError> {
    let mut keys = Vec::new();
    let mut odd = 0_usize;
    backend
        .list(prefix, &mut |entry| {
            match entry {
                ListEntry::File { key, .. } => keys.push(key),
                _ => odd += 1,
            }
            ControlFlow::Continue(())
        })
        .map_err(|error| CliError::failed("store listing", &error))?;
    if odd > 0 {
        return Err(CliError::Damage(format!(
            "NameMismatch: {odd} non-canonical names in the store"
        )));
    }
    Ok(keys)
}

/// The sequence number of the newest root file the store shows, if any.
///
/// # Errors
///
/// The listing failed.
pub fn newest_root_seq(backend: &dyn Backend) -> Result<Option<RootSeq>, CliError> {
    Ok(list_keys(backend, StorePrefix::Roots)?
        .into_iter()
        .filter_map(|key| match key {
            StoreKey::Root(seq) => Some(seq),
            _ => None,
        })
        .max())
}

fn newest_config(
    backend: &dyn Backend,
    vault_id: &VaultId,
    last: Option<ConfigSeq>,
) -> Result<ConfigFile, CliError> {
    let seq = list_keys(backend, StorePrefix::Configs)?
        .into_iter()
        .filter_map(|key| match key {
            StoreKey::Config(seq) => Some(seq),
            _ => None,
        })
        .max()
        .ok_or_else(|| CliError::Failed("MissingKey: the store holds no config".to_owned()))?;
    let file = read_file(backend, &StoreKey::Config(seq))?;
    let config = ConfigFile::open(&file, vault_id, last)
        .map_err(|error| CliError::damage("config", &error))?;
    config
        .check_name(seq)
        .map_err(|error| CliError::damage("config name", &error))?;
    Ok(config)
}

fn trust_files(
    backend: &dyn Backend,
    config: &ConfigFile,
    vault_id: &VaultId,
) -> Result<(VerifiedDeviceSet, Vec<VerifiedCertificate>), CliError> {
    let keys = list_keys(backend, StorePrefix::Devices)?;
    let seq = keys
        .iter()
        .filter_map(|key| match key {
            StoreKey::DeviceSet(seq) => Some(*seq),
            _ => None,
        })
        .max()
        .ok_or_else(|| CliError::Failed("MissingKey: the store holds no device set".to_owned()))?;
    let set_file = read_file(backend, &StoreKey::DeviceSet(seq))?;
    let set = VerifiedDeviceSet::open(&set_file, config.master_pk(), vault_id)
        .map_err(|error| CliError::damage("device set", &error))?;
    check_set_name(&set, seq)?;
    let mut files: Vec<Vec<u8>> = Vec::new();
    for key in &keys {
        if matches!(key, StoreKey::DeviceCertificate(_)) {
            files.push(read_file(backend, key)?);
        }
    }
    let slices: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let certificates = select_certificates(&slices, config.master_pk(), vault_id, &set)
        .map_err(|error| CliError::damage("device certificates", &error))?;
    Ok((set, certificates))
}

fn check_set_name(set: &VerifiedDeviceSet, seq: DeviceSetSeq) -> Result<(), CliError> {
    set.check_name(seq)
        .map_err(|error| CliError::damage("device set name", &error))
}

fn accepted_of(state: &DeviceState) -> AcceptedRoot {
    AcceptedRoot::from_state(
        state.last_root_seq,
        state.last_root_hash,
        state.max_min_format_version,
        state.last_device_set_seq,
        state.features_seen,
    )
}

/// The device state a root stands for, carrying `slot_params` forward.
#[must_use]
pub fn state_after(
    root: &OpenedRoot,
    config: &ConfigFile,
    previous: Option<&DeviceState>,
    opened_slot: Option<&SlotParams>,
) -> DeviceState {
    let verified = root.verified();
    let mut slot_params = previous.map_or_else(Vec::new, |state| state.slot_params.clone());
    if let Some(opened) = opened_slot {
        if let Some(at) = slot_params
            .iter()
            .position(|known| known.slot_id == opened.slot_id)
        {
            slot_params[at] = *opened;
        } else {
            slot_params.push(*opened);
            slot_params.sort_by(|a, b| a.slot_id.as_bytes().cmp(b.slot_id.as_bytes()));
        }
    }
    let features = previous.map_or(verified.features(), |state| {
        state.features_seen.union(verified.features())
    });
    DeviceState::new(
        (verified.root_seq(), *verified.root_hash()),
        previous.map_or(verified.min_format_version(), |state| {
            state
                .max_min_format_version
                .max(verified.min_format_version())
        }),
        (
            config.config_seq(),
            previous.map_or(verified.device_set_seq(), |state| {
                state.last_device_set_seq.max(verified.device_set_seq())
            }),
        ),
        features,
        slot_params,
    )
}

/// Opens `vault_id` in `backend` and `fs` to its newest root, verified against the stored
/// device state.
///
/// # Errors
///
/// [`CliError::Failed`] for a missing, unusable or lost piece, [`CliError::Damage`] for a check
/// that refused the store (a rolled-back root is `Rollback`, a forked one `Fork`).
#[expect(
    clippy::too_many_lines,
    reason = "one ordered sequence: the order is the rule"
)]
pub fn open_vault(
    backend: &dyn Backend,
    fs: &dyn Fs,
    vault_id: &VaultId,
    credential: &Credential<'_>,
    trust: &Trust<'_>,
) -> Result<Opened, CliError> {
    let config = newest_config(backend, vault_id, None)?;
    let unlocked = unlock(
        backend,
        vault_id,
        config.root_commit(),
        credential,
        &crypthix_keys::UnlockHints::default(),
    )
    .map_err(|error| CliError::failed("unlock", &error))?;
    let root_key = unlocked
        .root
        .root_key(vault_id)
        .map_err(|error| CliError::failed("root key", &error))?;
    let enrolled = is_enrolled(fs).map_err(|error| CliError::failed("device key", &error))?;
    if !enrolled {
        return Err(CliError::Failed(
            "this device is not enrolled for this vault (no device key file)".to_owned(),
        ));
    }
    let key_file = fs
        .read_at(Path::new(DEVICE_KEY_PATH), 0, 1 << 16, true)
        .map_err(|error| CliError::failed("device key file", &error))?;
    let (device_id, signer) = open_device_key_file(&key_file, &root_key, vault_id)
        .map_err(|error| CliError::damage("device key file", &error))?;
    let state_key = state_key(&root_key, vault_id, &device_id)
        .map_err(|error| CliError::failed("state key", &error))?;
    let state = match read_state(fs, &state_key, true) {
        Ok(StateRead::Known(state)) => Some(state),
        Ok(_) => None,
        Err(StateError::Format(error)) if matches!(trust, Trust::Retrust(_)) => {
            let _ = error;
            None
        }
        Err(StateError::Format(error)) => {
            return Err(CliError::Damage(format!(
                "{error:?}: the device state is missing or unusable; the newest root cannot be \
                 compared with the last one this device accepted. Re-trust it on purpose with \
                 --retrust (asks for the passphrase)"
            )));
        }
        Err(error) => return Err(CliError::failed("device state", &error)),
    };
    // A config older than the one this device saw is a rollback (FS-74).
    let config = match &state {
        Some(state) => newest_config(backend, vault_id, Some(state.last_config_seq))?,
        None => config,
    };
    let opened_slot = unlocked.opened_slot.map(|(slot_id, params)| SlotParams {
        slot_id,
        m_cost: params.m_cost(),
        t_cost: params.t_cost(),
        p: u32::from(params.parallelism()),
    });
    if let (Some(state), Some(opened)) = (&state, &opened_slot) {
        // M-10: a slot that asks for more than this device recorded is refused. The record is
        // under the state's MAC, which needs the root key, so the check follows the unlock.
        let known = state
            .slot_params
            .iter()
            .find(|k| k.slot_id == opened.slot_id);
        if known
            .is_some_and(|k| opened.m_cost > k.m_cost || opened.t_cost > k.t_cost || opened.p > k.p)
        {
            return Err(CliError::Damage(
                "KdfRaised: the passphrase slot asks for more Argon2id work than this \
                 device recorded"
                    .to_owned(),
            ));
        }
    }
    let (set, certificates) = trust_files(backend, &config, vault_id)?;
    let last = state.as_ref().map_or(LastAccepted::Nothing, |s| {
        LastAccepted::Root(accepted_of(s))
    });
    let seq = newest_root_seq(backend)?
        .ok_or_else(|| CliError::Failed("MissingKey: the store holds no root".to_owned()))?;
    let file = read_file(backend, &StoreKey::Root(seq))?;
    let (root, epoch) = verify_root(&file, seq, &unlocked, &config, &set, &certificates, &last)?;
    if let Some(state) = &state {
        root.check_keyring_gen(&accepted_of(state))
            .map_err(|error| CliError::damage("keyring generation", &error))?;
    }
    unlocked
        .check_root(epoch.epoch(), epoch.file_hash(), root.keyring_gen())
        .map_err(|error| CliError::damage("epoch files", &error))?;
    for (listed, hash) in &unlocked.epoch_file_hashes {
        if root.epochs().iter().any(|entry| entry.epoch == *listed) {
            root.check_epoch_file(*listed, hash)
                .map_err(|error| CliError::damage("epoch file", &error))?;
        }
    }
    let mut ring = EpochKeyring::new(*vault_id);
    for entry in root.epochs() {
        if entry.state == EpochState::Retired {
            continue;
        }
        if let Ok(kek) = unlocked.keys.epoch_kek(entry.epoch) {
            ring.insert(
                EpochKeys::derive(&kek, *vault_id, entry.epoch)
                    .map_err(|error| CliError::failed("epoch keys", &error))?,
            )
            .map_err(|error| CliError::failed("epoch keyring", &error))?;
        }
    }
    let k_cfg = config_seal_key(&root_key, vault_id)
        .map_err(|error| CliError::failed("config key", &error))?;
    let seed = config
        .chunker_seed(&k_cfg)
        .map_err(|error| CliError::damage("config seal", &error))?;
    let gear = GearTable::derive(&seed, vault_id)
        .map_err(|error| CliError::failed("chunker table", &error))?;
    let mut opened = Opened {
        ctx: Ctx {
            vault_id: *vault_id,
            config,
            set,
            certificates,
            unlocked,
            epoch,
            ring,
            gear,
            device_id,
            signer,
            state_key,
        },
        root,
        state,
        opened_slot,
    };
    if let Trust::Retrust(_) = trust {
        let fresh = state_after(
            &opened.root,
            &opened.ctx.config,
            None,
            opened.opened_slot.as_ref(),
        );
        retrust_state(fs, &opened.ctx.state_key, &fresh)
            .map_err(|error| CliError::failed("re-trust", &error))?;
        opened.state = Some(fresh);
    }
    Ok(opened)
}

/// Verifies and opens root file `file` (sequence `seq`) against `last`, trying the epochs the
/// store showed from the newest down: the root names its active epoch, and only an epoch whose
/// key file `unlock` opened can match.
///
/// # Errors
///
/// The error of the newest epoch's attempt when none verifies.
pub fn verify_root(
    file: &[u8],
    seq: RootSeq,
    unlocked: &Unlocked,
    config: &ConfigFile,
    set: &VerifiedDeviceSet,
    certificates: &[VerifiedCertificate],
    last: &LastAccepted,
) -> Result<(OpenedRoot, CheckedEpoch), CliError> {
    let mut epochs: Vec<Epoch> = unlocked.epoch_file_hashes.keys().copied().collect();
    epochs.sort_by(|a, b| b.cmp(a));
    let mut first_error = None;
    for epoch in epochs {
        let checked = CheckedEpoch::from_unlocked(unlocked, epoch)?;
        match verify_with(file, seq, &checked, config, set, certificates, last) {
            Ok(root) => return Ok((root, checked)),
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
    }
    Err(first_error.unwrap_or_else(|| CliError::Failed("MissingKey: no epoch key file".to_owned())))
}

/// Verifies and opens root file `file` (sequence `seq`) with the active epoch `checked`.
///
/// # Errors
///
/// The first failing check of FS-79 and the root seal.
pub fn verify_with(
    file: &[u8],
    seq: RootSeq,
    checked: &CheckedEpoch,
    config: &ConfigFile,
    set: &VerifiedDeviceSet,
    certificates: &[VerifiedCertificate],
    last: &LastAccepted,
) -> Result<OpenedRoot, CliError> {
    let active = checked.active();
    let inputs = RootInputs {
        config: config.verified(),
        device_set: set,
        certificates,
        active_epoch: &active,
    };
    let verified = ParsedRoot::parse(file, config.verified())
        .map_err(|error| CliError::damage("root", &error))?
        .verify(&inputs, last)
        .map_err(|error| CliError::damage("root", &error))?;
    verified
        .check_name(seq)
        .map_err(|error| CliError::damage("root name", &error))?;
    verified
        .open(&active)
        .map_err(|error| CliError::damage("root seal", &error))
}

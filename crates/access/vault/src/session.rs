//! Opening a vault the way a reader must: unlock, check the device state, then trust a root.
//!
//! The order is fixed here and nowhere else: the config the store shows, the keys, the device
//! key and the device state (a lost state is `StateLost`, never zeros: FS-81), the device set
//! and certificates, and only then the newest root, verified against the last accepted root
//! that the stored state stands for (FS-80, TV-15). A rolled-back or forked root is refused.

use std::ops::ControlFlow;
use std::path::Path;
use std::time::Duration;

use crypthix_core::chunk::GearTable;
use crypthix_core::root::{
    AcceptedRoot, EpochState, LastAccepted, OpenedRoot, ParsedRoot, RootInputs,
    VerifiedCertificate, VerifiedDeviceSet,
};
use crypthix_core::table::{EpochKeyring, EpochKeys};
use crypthix_core::trust::{ConfigFile, select_certificates};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::kdf::{self, KdfContext};
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_crypto::label::KdfKeyLabel;
use crypthix_crypto::sign::SigningKey;
use crypthix_keys::{
    Credential, KeysError, UnlockHints, Unlocked, config_seal_key, open_device_key_file, unlock,
};
use crypthix_log::{Log, LogKeys, Tail};
use crypthix_store::{
    DeviceState, Fs, RealFs, SlotParams, StateError, StateRead, VaultDir, WriterLock, is_enrolled,
    read_state, retrust_state, state_key, unauthenticated_slot_params, write_state,
};
use crypthix_types::backend::{Backend, BackendError, ByteRange, ListEntry, ReadMode};
use crypthix_types::id::{ConfigSeq, DeviceId, DeviceSetSeq, Epoch, RootSeq, SlotId, VaultId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

use crate::epoch::CheckedEpoch;
use crate::error::VaultError;
use crate::log::CertLookup;

/// A reader that accepted a root newer than the stored state brings the state up (FS-81); it
/// takes the writer lock for that (or uses the one held), and says so on failure instead of
/// staying silent.
///
/// # Errors
///
/// A lock that cannot be taken in `wait`, or a state that cannot be read or written.
pub fn catch_up(
    dir: &VaultDir,
    lock: Option<&WriterLock>,
    fs: &RealFs,
    opened: &Opened,
    wait: Duration,
) -> Result<(), VaultError> {
    let behind = opened
        .state
        .as_ref()
        .is_none_or(|s| s.last_root_seq < opened.root.root_seq());
    if !behind {
        return Ok(());
    }
    let held;
    let _guard: &WriterLock = if let Some(lock) = lock {
        lock
    } else {
        held = dir
            .lock_writer_for(wait)
            .map_err(|e| VaultError::failed("device state update (lock)", &e))?;
        &held
    };
    // The state read before the lock may be stale: another process can have moved it on while
    // this one waited. Read it again under the lock; a state at this root or past it needs
    // nothing (a state at this sequence with another hash is left to `write_state`: `Fork`).
    let current = match read_state(fs, &opened.ctx.state_key, true) {
        Ok(StateRead::Known(state)) => Some(state),
        Ok(_) => opened.state.clone(),
        Err(error) => return Err(VaultError::failed("device state update (re-read)", &error)),
    };
    if let Some(now) = &current {
        let same_root = now.last_root_seq == opened.root.root_seq()
            && now.last_root_hash == *opened.root.root_hash();
        if now.last_root_seq > opened.root.root_seq() || same_root {
            return Ok(());
        }
    }
    let state = state_after(
        &opened.root,
        &opened.ctx.config,
        current.as_ref(),
        opened.opened_slot.as_ref(),
    );
    write_state(fs, &opened.ctx.state_key, &state)
        .map_err(|e| VaultError::failed("device state update", &e))
}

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
    /// `K_canary = KDF(RK, -, kdf/canary-seed, vault_id)`, the seed of the guard's decoys (A-14).
    pub canary_seed: KdfKey,
    /// `K_state`.
    pub state_key: MacKey,
}

/// A vault opened to a verified root.
pub struct Opened {
    /// The context.
    pub ctx: Ctx,
    /// The root, opened.
    pub root: OpenedRoot,
    /// What the device has stored: as read, or, after a re-trust of a lost state, the state
    /// written from the root.
    pub state: Option<DeviceState>,
    /// Whether this open re-trusted the newest root because the stored state was lost (FS-81).
    pub retrusted: bool,
    /// The Argon2id parameters the passphrase slot asked for, if a passphrase opened it.
    pub opened_slot: Option<SlotParams>,
    /// Where the genome log goes on from, for a vault that has one (config feature bit 0).
    pub log_tail: Option<Tail>,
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

fn read_file(backend: &dyn Backend, key: &StoreKey) -> Result<Vec<u8>, VaultError> {
    backend
        .get(
            key,
            ByteRange::prefix(key.max_file_len()),
            ReadMode::Uncached,
        )
        .map_err(|error| VaultError::failed("store read", &error))
}

/// The most names the CLI takes from one listing: a store that shows more is refused (`Limit`)
/// before anything is read for them, so a planted flood costs a count and nothing else.
pub const MAX_LISTED: usize = 1 << 20;

/// Calls `visit` with each canonical key under `prefix` and holds none of them.
///
/// # Errors
///
/// A failed listing, more than `limit` names (`Limit`), or a name that looks like ours but is not
/// canonical (`NameMismatch`).
pub fn for_each_key(
    backend: &dyn Backend,
    prefix: StorePrefix,
    limit: usize,
    visit: &mut dyn FnMut(StoreKey),
) -> Result<(), VaultError> {
    let (mut seen, mut odd) = (0_usize, 0_usize);
    backend
        .list(prefix, &mut |entry| {
            seen += 1;
            if seen > limit {
                return ControlFlow::Break(());
            }
            match entry {
                ListEntry::File { key, .. } => visit(key),
                _ => odd += 1,
            }
            ControlFlow::Continue(())
        })
        .map_err(|error| VaultError::failed("store listing", &error))?;
    if seen > limit {
        return Err(VaultError::Failed(format!(
            "Limit: the store lists more than {limit} names in one folder"
        )));
    }
    if odd > 0 {
        return Err(VaultError::Damage(format!(
            "NameMismatch: {odd} non-canonical names in the store"
        )));
    }
    Ok(())
}

/// The sequence number of the newest root file the store shows, if any.
///
/// With the sequence `last` of the root this device accepted last, nothing is listed: the next
/// names are tried one after the other, which is one read in a vault that no other device wrote
/// to, however many roots it holds. A store that no longer has root `last` is a rolled-back one
/// (`Rollback`). With no `last` (a re-trust or a new device) the names are listed and only the
/// largest is held.
///
/// # Errors
///
/// The listing or a read failed, or the store has lost the root `last`.
pub fn newest_root_seq(
    backend: &dyn Backend,
    last: Option<RootSeq>,
) -> Result<Option<RootSeq>, VaultError> {
    let Some(last) = last else {
        let mut newest: Option<RootSeq> = None;
        for_each_key(backend, StorePrefix::Roots, usize::MAX, &mut |key| {
            if let StoreKey::Root(seq) = key {
                newest = newest.max(Some(seq));
            }
        })?;
        return Ok(newest);
    };
    let mut newest: Option<RootSeq> = None;
    let mut at = Some(last);
    while let Some(seq) = at {
        match backend.get(
            &StoreKey::Root(seq),
            ByteRange::prefix(1),
            ReadMode::Uncached,
        ) {
            Ok(_) => newest = Some(seq),
            Err(BackendError::NotFound) => break,
            Err(error) => return Err(VaultError::failed("store read", &error)),
        }
        at = seq.checked_next();
    }
    newest.map(Some).ok_or_else(|| {
        VaultError::Damage(
            "Rollback: the root this device accepted last is not in the store".to_owned(),
        )
    })
}

fn newest_config(
    backend: &dyn Backend,
    vault_id: &VaultId,
    last: Option<ConfigSeq>,
) -> Result<ConfigFile, VaultError> {
    let mut newest: Option<ConfigSeq> = None;
    for_each_key(backend, StorePrefix::Configs, MAX_LISTED, &mut |key| {
        if let StoreKey::Config(seq) = key {
            newest = newest.max(Some(seq));
        }
    })?;
    let seq = newest
        .ok_or_else(|| VaultError::Failed("MissingKey: the store holds no config".to_owned()))?;
    let file = read_file(backend, &StoreKey::Config(seq))?;
    let config = ConfigFile::open(&file, vault_id, last)
        .map_err(|error| VaultError::damage("config", &error))?;
    config
        .check_name(seq)
        .map_err(|error| VaultError::damage("config name", &error))?;
    Ok(config)
}

/// The newest device set and the certificates of the devices it names. Only those certificate
/// files are read: a file of another device in the folder is never opened, so a planted flood of
/// certificate-shaped files costs a listing and no reads (the folder is counted against
/// [`MAX_LISTED`]).
fn trust_files(
    backend: &dyn Backend,
    config: &ConfigFile,
    vault_id: &VaultId,
) -> Result<(VerifiedDeviceSet, Vec<VerifiedCertificate>), VaultError> {
    let mut newest: Option<DeviceSetSeq> = None;
    for_each_key(backend, StorePrefix::Devices, MAX_LISTED, &mut |key| {
        if let StoreKey::DeviceSet(seq) = key {
            newest = newest.max(Some(seq));
        }
    })?;
    let seq = newest.ok_or_else(|| {
        VaultError::Failed("MissingKey: the store holds no device set".to_owned())
    })?;
    let set_file = read_file(backend, &StoreKey::DeviceSet(seq))?;
    let set = VerifiedDeviceSet::open(&set_file, config.master_pk(), vault_id)
        .map_err(|error| VaultError::damage("device set", &error))?;
    set.check_name(seq)
        .map_err(|error| VaultError::damage("device set name", &error))?;
    let mut files: Vec<Vec<u8>> = Vec::new();
    for entry in &set.facts().devices {
        let key = StoreKey::DeviceCertificate(entry.device_id);
        let file = backend
            .get(
                &key,
                ByteRange::prefix(key.max_file_len()),
                ReadMode::Uncached,
            )
            .map_err(|error| match error {
                BackendError::NotFound => VaultError::Damage(
                    "CertChain: the device set names a device whose certificate is not in the \
                     store"
                        .to_owned(),
                ),
                other => VaultError::failed("store read", &other),
            })?;
        files.push(file);
    }
    let slices: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
    let certificates = select_certificates(&slices, config.master_pk(), vault_id, &set)
        .map_err(|error| VaultError::damage("device certificates", &error))?;
    Ok((set, certificates))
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
    let state = DeviceState::new(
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
    );
    state.with_last_log(root.log_head())
}

/// The genome log of an opened root: none for a vault that has none; for one that has, the
/// head the root commits to must not be behind or another entry than the one this device saw
/// (`Rollback`, `Fork`, FS-85) and its segment must be there and verify, which gives the tail a
/// writer goes on from.
fn open_log(
    backend: &dyn Backend,
    unlocked: &Unlocked,
    root: &OpenedRoot,
    state: Option<&DeviceState>,
    set: &VerifiedDeviceSet,
    certificates: &[VerifiedCertificate],
) -> Result<Option<Tail>, VaultError> {
    let Some(head) = root.log_head() else {
        return Ok(None);
    };
    root.check_log_head(state.and_then(|state| state.last_log))
        .map_err(|error| VaultError::damage("genome log head", &error))?;
    let key = unlocked.log_key.as_ref().ok_or_else(|| {
        VaultError::Failed(
            "MissingKey: the root names a genome log and the store shows no log key".to_owned(),
        )
    })?;
    let lookup = CertLookup::new(unlocked.vault_id, certificates, set);
    let log = Log::new(
        backend,
        LogKeys {
            vault_id: unlocked.vault_id,
            key,
        },
        &lookup,
    );
    let tail = log
        .read_tail(head)
        .map_err(|error| VaultError::Damage(format!("genome log: {error}")))?;
    // A head that moved on must descend from the one this device saw: another history that
    // reaches a higher sequence number is a fork too (FS-85).
    if let Some(seen) = state.and_then(|state| state.last_log)
        && seen.seq < head.seq
    {
        log.check_seen(head, seen)
            .map_err(|error| VaultError::Damage(format!("genome log: {error}")))?;
    }
    Ok(Some(tail))
}

/// Opens `vault_id` in `backend` and `fs` to its newest root, verified against the stored
/// device state.
///
/// # Errors
///
/// [`VaultError::Failed`] for a missing, unusable or lost piece, [`VaultError::Damage`] for a check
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
) -> Result<Opened, VaultError> {
    let config = newest_config(backend, vault_id, None)?;
    // M-10, FS-41: a slot that asks for more work than this device recorded is refused before its
    // KDF runs. The record is under the state's MAC, which needs the root key, so the numbers are
    // read here without the MAC and used only to refuse; the opened slot is compared with the
    // verified record again below.
    let recorded: Vec<(SlotId, KdfParams)> = unauthenticated_slot_params(fs)
        .into_iter()
        .filter_map(|known| {
            let p = u8::try_from(known.p).ok()?;
            Some((
                known.slot_id,
                KdfParams::new(known.m_cost, known.t_cost, p).ok()?,
            ))
        })
        .collect();
    let hints = UnlockHints {
        opened_slots: &recorded,
        ..UnlockHints::default()
    };
    let unlocked =
        unlock(backend, vault_id, config.root_commit(), credential, &hints).map_err(|error| {
            match error {
                KeysError::KdfRaised(_) => VaultError::Damage(
                    "KdfRaised: the passphrase slot asks for more Argon2id work than this device \
                 recorded; it was not run"
                        .to_owned(),
                ),
                other => VaultError::failed("unlock", &other),
            }
        })?;
    let root_key = unlocked
        .root
        .root_key(vault_id)
        .map_err(|error| VaultError::failed("root key", &error))?;
    let enrolled = is_enrolled(fs).map_err(|error| VaultError::failed("device key", &error))?;
    if !enrolled {
        return Err(VaultError::Failed(
            "this device is not enrolled for this vault (no device key file)".to_owned(),
        ));
    }
    let key_file = fs
        .read_at(Path::new(DEVICE_KEY_PATH), 0, 1 << 16, true)
        .map_err(|error| VaultError::failed("device key file", &error))?;
    let (device_id, signer) = open_device_key_file(&key_file, &root_key, vault_id)
        .map_err(|error| VaultError::damage("device key file", &error))?;
    let state_key = state_key(&root_key, vault_id, &device_id)
        .map_err(|error| VaultError::failed("state key", &error))?;
    let retrusting = matches!(trust, Trust::Retrust(_));
    let state = match read_state(fs, &state_key, true) {
        Ok(StateRead::Known(state)) => Some(state),
        Ok(_) | Err(StateError::Format(_)) if retrusting => None,
        Ok(_) | Err(StateError::Format(_)) => {
            return Err(VaultError::Damage(
                "StateLost: the device state is missing or unusable; the newest root cannot be \
                 compared with the last one this device accepted. Re-trust it on purpose with \
                 --retrust (asks for the passphrase)"
                    .to_owned(),
            ));
        }
        Err(error) => return Err(VaultError::failed("device state", &error)),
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
            return Err(VaultError::Damage(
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
    let seq = newest_root_seq(backend, state.as_ref().map(|s| s.last_root_seq))?
        .ok_or_else(|| VaultError::Failed("MissingKey: the store holds no root".to_owned()))?;
    let file = read_file(backend, &StoreKey::Root(seq))?;
    let (root, epoch) = verify_root(&file, seq, &unlocked, &config, &set, &certificates, &last)?;
    if let Some(state) = &state {
        root.check_keyring_gen(&accepted_of(state))
            .map_err(|error| VaultError::damage("keyring generation", &error))?;
    }
    unlocked
        .check_root(epoch.epoch(), epoch.file_hash(), root.keyring_gen())
        .map_err(|error| VaultError::damage("epoch files", &error))?;
    for (listed, hash) in &unlocked.epoch_file_hashes {
        if root.epochs().iter().any(|entry| entry.epoch == *listed) {
            root.check_epoch_file(*listed, hash)
                .map_err(|error| VaultError::damage("epoch file", &error))?;
        }
    }
    let log_tail = open_log(
        backend,
        &unlocked,
        &root,
        state.as_ref(),
        &set,
        &certificates,
    )?;
    let ring = epoch_keyring(&unlocked, &root)?;
    let k_cfg = config_seal_key(&root_key, vault_id)
        .map_err(|error| VaultError::failed("config key", &error))?;
    let seed = config
        .chunker_seed(&k_cfg)
        .map_err(|error| VaultError::damage("config seal", &error))?;
    let gear = GearTable::derive(&seed, vault_id)
        .map_err(|error| VaultError::failed("chunker table", &error))?;
    let canary_seed = kdf::kdf(
        &root_key,
        None,
        KdfKeyLabel::CanarySeed,
        &KdfContext::new().field(vault_id.as_bytes()),
    )
    .map_err(|error| VaultError::failed("canary seed", &error))?;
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
            canary_seed,
            state_key,
        },
        root,
        state,
        retrusted: false,
        opened_slot,
        log_tail,
    };
    // Only a state that was lost is replaced (FS-81). A readable state keeps everything it
    // records (the slot parameters, the highest minimum format and the feature bits seen).
    if retrusting && opened.state.is_none() {
        let fresh = state_after(
            &opened.root,
            &opened.ctx.config,
            None,
            opened.opened_slot.as_ref(),
        );
        retrust_state(fs, &opened.ctx.state_key, &fresh)
            .map_err(|error| VaultError::failed("re-trust", &error))?;
        opened.state = Some(fresh);
        opened.retrusted = true;
    }
    Ok(opened)
}

/// The most bytes of a root file read to open an older root.
pub(crate) const ROOT_READ: u64 = 2 << 20;

/// An older stored root (FS-79 except monotonicity, which is for the newest root) and the keys
/// of its epochs. When `expect` is given the file must hash to it first (`Binding`), before
/// anything in it is looked at.
///
/// # Errors
///
/// The read, the hash, or the first failing check of FS-79.
pub(crate) fn read_root(
    backend: &dyn Backend,
    ctx: &Ctx,
    seq: RootSeq,
    expect: Option<&crypthix_crypto::hash::Hash32>,
) -> Result<(OpenedRoot, EpochKeyring), VaultError> {
    let file = backend
        .get(
            &StoreKey::Root(seq),
            ByteRange::prefix(ROOT_READ),
            ReadMode::Uncached,
        )
        .map_err(|e| VaultError::damage("reading a root", &e))?;
    if let Some(hash) = expect
        && crypthix_crypto::hash::hash(crypthix_crypto::label::HashLabel::RootChain, &file) != *hash
    {
        return Err(VaultError::damage(
            "the snapshot's root",
            &crypthix_types::format_error::FormatError::Binding,
        ));
    }
    let (root, _checked) = verify_root(
        &file,
        seq,
        &ctx.unlocked,
        &ctx.config,
        &ctx.set,
        &ctx.certificates,
        &LastAccepted::Nothing,
    )?;
    let ring = epoch_keyring(&ctx.unlocked, &root)?;
    Ok((root, ring))
}

/// The keys of every epoch of `root` that is not retired and whose KEK `unlocked` holds.
///
/// # Errors
///
/// A key slot or the keyring could not be made.
pub fn epoch_keyring(unlocked: &Unlocked, root: &OpenedRoot) -> Result<EpochKeyring, VaultError> {
    let mut ring = EpochKeyring::new(unlocked.vault_id);
    for entry in root.epochs() {
        if entry.state == EpochState::Retired {
            continue;
        }
        if let Ok(kek) = unlocked.keys.epoch_kek(entry.epoch) {
            ring.insert(
                EpochKeys::derive(&kek, unlocked.vault_id, entry.epoch)
                    .map_err(|error| VaultError::failed("epoch keys", &error))?,
            )
            .map_err(|error| VaultError::failed("epoch keyring", &error))?;
        }
    }
    Ok(ring)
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
) -> Result<(OpenedRoot, CheckedEpoch), VaultError> {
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
    Err(first_error
        .unwrap_or_else(|| VaultError::Failed("MissingKey: no epoch key file".to_owned())))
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
) -> Result<OpenedRoot, VaultError> {
    let active = checked.active();
    let inputs = RootInputs {
        config: config.verified(),
        device_set: set,
        certificates,
        active_epoch: &active,
    };
    let verified = ParsedRoot::parse(file, config.verified())
        .map_err(|error| VaultError::damage("root", &error))?
        .verify(&inputs, last)
        .map_err(|error| VaultError::damage("root", &error))?;
    verified
        .check_name(seq)
        .map_err(|error| VaultError::damage("root name", &error))?;
    verified
        .open(&active)
        .map_err(|error| VaultError::damage("root seal", &error))
}

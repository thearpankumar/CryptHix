//! `init`: the keys, the trust files and the first root of a new vault, and the enrolment of
//! this device.

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::secure_mem::SecretBuf;
use std::path::Path;

use crypthix_core::root::{
    CAPABILITY_ADMIN, CAPABILITY_SIGN_LOG, CAPABILITY_SIGN_MANIFEST, CAPABILITY_SIGN_ROOT,
    DeviceSetEntry, DeviceStatus, EpochEntry, EpochState, LastAccepted, RootInputs,
    VerifiedCertificate, VerifiedDeviceSet,
};
use crypthix_core::trust::{
    CertificateParams, ConfigFile, ConfigParams, DeviceSetParams, seal_certificate, seal_config,
    seal_device_set,
};
use crypthix_core::write::{Base, CommitOutcome, CommitParams, RootExtras, Writer, WriterLimits};
use crypthix_crypto::hash;
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::random;
use crypthix_crypto::sign::SigningKey;
use crypthix_keys::{CreateParams, config_seal_key, create_vault, seal_device_key_file};
use crypthix_store::{DeviceState, Fs, SlotParams, state_key, write_state};
use crypthix_types::backend::{Backend, PutMode, PutOutcome};
use crypthix_types::id::{
    CertSeq, ConfigSeq, DeviceId, DeviceSetSeq, Epoch, KeyringGen, RootSeq, ShareSetId,
    ShareSetVersion, VaultId,
};
use crypthix_types::registry::Features;
use crypthix_types::store_key::StoreKey;

use crypthix_core::chunk::GearTable;
use crypthix_core::table::{EpochKeyring, EpochKeys};

use crypthix_log::{EntrySigner, Log, LogKeys, Tail};

use crate::epoch::CheckedEpoch;
use crate::error::VaultError;
use crate::log::{CertLookup, VaultLog, commit_failure};
use crate::session::{DEVICE_KEY_PATH, state_after, verify_with};

/// The feature bits of a new vault: `ro_compat` bit 0, the genome log (format spec 15), and bit 1,
/// the snapshots (format spec 14.1, v0.53). A later commit cannot add a bit (format 0 is a draft,
/// FS-24), so a vault made before has no snapshots.
pub(crate) const NEW_VAULT_FEATURES: Features = Features::new(
    0,
    1 << Features::RO_COMPAT_LOG | 1 << Features::RO_COMPAT_SNAPSHOTS,
    0,
);

/// What a new vault is made with.
pub struct InitParams<'a> {
    /// The normalized passphrase of the slot.
    pub passphrase: &'a Passphrase,
    /// The Argon2id parameters, from calibration.
    pub kdf: KdfParams,
    /// Unix seconds.
    pub now: u64,
}

/// A vault just made.
pub struct Initialised {
    /// The vault.
    pub vault_id: VaultId,
    /// The share set of the sheet.
    pub share_set_id: ShareSetId,
    /// `root_commit`.
    pub root_commit: Hash32,
    /// The recovery text, in protected memory.
    pub sheet: SecretBuf,
}

/// Writes a whole new vault into `backend` and `fs`, in an order that leaves no vault that
/// opens until the last step: the key files (the slot last), the certificate, the device set and
/// the config, the first root, then the device state and, last, the device key file, which is
/// what makes the device enrolled (a state is never missing for an enrolled device, FS-81).
///
/// # Errors
///
/// [`VaultError`].
#[expect(
    clippy::too_many_lines,
    reason = "one ordered sequence: the order is the crash safety"
)]
pub fn init_into(
    backend: &dyn Backend,
    fs: &dyn Fs,
    params: &InitParams<'_>,
) -> Result<Initialised, VaultError> {
    let one_epoch = Epoch::try_new(1).map_err(|e| VaultError::failed("epoch", &e))?;
    let one_gen = KeyringGen::try_new(1).map_err(|e| VaultError::failed("keyring", &e))?;
    let version = ShareSetVersion::try_new(1).map_err(|e| VaultError::failed("version", &e))?;
    let new = create_vault(
        backend,
        &CreateParams {
            passphrase: params.passphrase,
            kdf: params.kdf,
            created_at: params.now,
            epoch: one_epoch,
            keyring_gen: one_gen,
            share_set_version: version,
        },
    )
    .map_err(|e| VaultError::failed("keys", &e))?;
    let unlocked = &new.unlocked;
    let vault_id = unlocked.vault_id;
    let root_key = unlocked
        .root
        .root_key(&vault_id)
        .map_err(|e| VaultError::failed("root key", &e))?;
    let device = SigningKey::random().map_err(|e| VaultError::failed("device key", &e))?;
    let device_id = DeviceId::try_from_bytes(
        random::bytes::<16>().map_err(|e| VaultError::failed("randomness", &e))?,
    )
    .map_err(|e| VaultError::failed("device id", &e))?;
    let cert_file = seal_certificate(
        &unlocked.master,
        &device,
        &CertificateParams {
            vault_id,
            device_id,
            capabilities: CAPABILITY_SIGN_ROOT
                | CAPABILITY_SIGN_MANIFEST
                | CAPABILITY_SIGN_LOG
                | CAPABILITY_ADMIN,
            valid_from: params.now,
            valid_until: 0,
            cert_seq: CertSeq::try_new(1).map_err(|e| VaultError::failed("cert seq", &e))?,
        },
    )
    .map_err(|e| VaultError::failed("certificate", &e))?;
    let cert_hash = hash::hash(HashLabel::File, &cert_file);
    let set_seq = DeviceSetSeq::try_new(1).map_err(|e| VaultError::failed("set seq", &e))?;
    let set_file = seal_device_set(
        &unlocked.master,
        &DeviceSetParams {
            vault_id,
            seq: set_seq,
            devices: vec![(
                DeviceSetEntry {
                    device_id,
                    cert_hash,
                    status: DeviceStatus::Active,
                    revoked_at: None,
                },
                None,
            )],
        },
    )
    .map_err(|e| VaultError::failed("device set", &e))?;
    let set_hash = hash::hash(HashLabel::File, &set_file);
    let k_cfg =
        config_seal_key(&root_key, &vault_id).map_err(|e| VaultError::failed("config key", &e))?;
    let chunker_seed = crypthix_crypto::key::KdfKey::random()
        .map_err(|e| VaultError::failed("chunker seed", &e))?;
    let config_seq = ConfigSeq::try_new(1).map_err(|e| VaultError::failed("config seq", &e))?;
    let config_file = seal_config(
        &unlocked.master,
        &k_cfg,
        &chunker_seed,
        &ConfigParams {
            vault_nonce: new.vault_nonce,
            root_commit: new.root_commit,
            config_seq,
            pack_size_classes: vec![18, 19, 20, 21, 22, 23, 24],
            created_at: params.now,
            min_device_set: (set_seq, set_hash),
            features: NEW_VAULT_FEATURES,
        },
    )
    .map_err(|e| VaultError::failed("config", &e))?;
    for (key, file) in [
        (StoreKey::DeviceCertificate(device_id), &cert_file),
        (StoreKey::DeviceSet(set_seq), &set_file),
        (StoreKey::Config(config_seq), &config_file),
    ] {
        match backend.put(&key, file, PutMode::IfAbsent) {
            Ok(PutOutcome::Created) => {}
            Ok(_) => return Err(VaultError::Failed("a trust file already exists".to_owned())),
            Err(e) => return Err(VaultError::failed("store write", &e)),
        }
    }
    // The first root, through the same checks a reader applies.
    let config = ConfigFile::open(&config_file, &vault_id, None)
        .map_err(|e| VaultError::failed("config check", &e))?;
    let set = VerifiedDeviceSet::open(&set_file, config.master_pk(), &vault_id)
        .map_err(|e| VaultError::failed("device set check", &e))?;
    let certificate = VerifiedCertificate::open(&cert_file, config.master_pk(), &vault_id)
        .map_err(|e| VaultError::failed("certificate check", &e))?;
    let epoch = CheckedEpoch::from_unlocked(unlocked, one_epoch)?;
    let active = epoch.active();
    let mut ring = EpochKeyring::new(vault_id);
    ring.insert(
        EpochKeys::derive(epoch.kek(), vault_id, one_epoch)
            .map_err(|e| VaultError::failed("epoch keys", &e))?,
    )
    .map_err(|e| VaultError::failed("epoch keyring", &e))?;
    let gear = GearTable::derive(&chunker_seed, &vault_id)
        .map_err(|e| VaultError::failed("chunker table", &e))?;
    let certificates = [certificate];
    // The first root carries entry 1 of the genome log: a Commit that made no change.
    let lookup = CertLookup::new(vault_id, &certificates, &set);
    let log_key = unlocked
        .log_key
        .as_ref()
        .ok_or_else(|| VaultError::Failed("a new vault has no log key".to_owned()))?;
    let log = VaultLog::from_parts(
        Log::new(
            backend,
            LogKeys {
                vault_id,
                key: log_key,
            },
            &lookup,
        ),
        EntrySigner {
            key: &device,
            device_id,
        },
        Tail::empty(),
        params.now,
    );
    let commit = CommitParams {
        inputs: RootInputs {
            config: config.verified(),
            device_set: &set,
            certificates: &certificates,
            active_epoch: &active,
        },
        signer: &device,
        device_id,
        other_signers: &[],
        extras: RootExtras {
            epochs: vec![EpochEntry {
                epoch: one_epoch,
                file_hash: *epoch.file_hash(),
                state: EpochState::Active,
            }],
            keyring_gen: one_gen,
            gc_candidates: None,
            log_head: None,
            snapshot_set: None,
            snapshot_lock: crypthix_types::snapshot_lock::SnapshotLock::default(),
            device_names: Vec::new(),
            superseded_share_sets: Vec::new(),
        },
        min_format_version: 0,
        features: NEW_VAULT_FEATURES,
        now: params.now,
        log: Some(&log),
    };
    let sealed = match Writer::new(backend, &ring, &gear, WriterLimits::DEFAULT)
        .commit(Base::Empty, Vec::new(), &commit)
        .map_err(|e| commit_failure("first root", &e, Some(&log)))?
    {
        CommitOutcome::Committed(sealed) => sealed,
        other => {
            return Err(VaultError::Failed(format!(
                "first root not written: {other:?}"
            )));
        }
    };
    let root = verify_with(
        sealed.bytes(),
        RootSeq::try_new(1).map_err(|e| VaultError::failed("root seq", &e))?,
        &epoch,
        &config,
        &set,
        &certificates,
        &LastAccepted::Nothing,
    )?;
    let opened_slot = SlotParams {
        slot_id: new.slot_id,
        m_cost: params.kdf.m_cost(),
        t_cost: params.kdf.t_cost(),
        p: u32::from(params.kdf.parallelism()),
    };
    let state: DeviceState = state_after(&root, &config, None, Some(&opened_slot));
    let key = state_key(&root_key, &vault_id, &device_id)
        .map_err(|e| VaultError::failed("state key", &e))?;
    write_state(fs, &key, &state).map_err(|e| VaultError::failed("device state", &e))?;
    // Enrolment: the device key file lands last, by a link that cannot replace.
    let key_file = seal_device_key_file(&root_key, &vault_id, &device_id, &device)
        .map_err(|e| VaultError::failed("device key file", &e))?;
    let tmp = Path::new("device/tmp/device-key.new");
    fs.remove(tmp)
        .map_err(|e| VaultError::failed("device key file", &e))?;
    fs.create_synced(tmp, &key_file)
        .map_err(|e| VaultError::failed("device key file", &e))?;
    fs.link_new(tmp, Path::new(DEVICE_KEY_PATH))
        .map_err(|e| VaultError::failed("device key file", &e))?;
    fs.remove(tmp)
        .map_err(|e| VaultError::failed("device key file", &e))?;
    fs.sync_dir(Path::new("device"))
        .map_err(|e| VaultError::failed("device folder", &e))?;
    Ok(Initialised {
        vault_id,
        share_set_id: new.share_set_id,
        root_commit: new.root_commit,
        sheet: new.recovery_sheet,
    })
}

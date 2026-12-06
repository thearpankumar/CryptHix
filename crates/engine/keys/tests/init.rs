//! A vault's trust files made from its keys, end to end: the keys of `crypthix-keys` sign and seal
//! the config, device set and certificate of `crypthix_core::trust`, which read them back as the
//! verified types the engine takes (M-14, FS-36, FS-37, FS-74 to FS-77).

use crypthix_core::chunk::GearTable;
use crypthix_core::root::{
    CAPABILITY_SIGN_MANIFEST, CAPABILITY_SIGN_ROOT, DeviceSetEntry, DeviceStatus,
};
use crypthix_core::root::{VerifiedCertificate, VerifiedDeviceSet};
use crypthix_core::trust::{
    CertificateParams, ConfigFile, ConfigParams, DeviceSetParams, seal_certificate, seal_config,
    seal_device_set,
};
use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::hash::{self, Hash32};
use crypthix_crypto::key::{KdfKey, Passphrase};
use crypthix_crypto::label::HashLabel;
use crypthix_crypto::sign::SigningKey;
use crypthix_keys::{
    CreateParams, config_seal_key, create_vault, open_device_key_file, seal_device_key_file,
};
use crypthix_testkit::MemoryBackend;
use crypthix_types::id::{
    CertSeq, ConfigSeq, DeviceId, DeviceSetSeq, Epoch, KeyringGen, ShareSetVersion,
};
use crypthix_types::registry::Features;

fn file_hash(file: &[u8]) -> Hash32 {
    hash::hash(HashLabel::File, file)
}

#[test]
fn the_first_device_and_the_config_are_made_from_the_vaults_keys_and_read_as_verified_types() {
    let backend = MemoryBackend::new();
    let pass =
        Passphrase::new_normalized("a passphrase for the init test".to_owned()).expect("buf");
    let made = create_vault(
        &backend,
        &CreateParams {
            passphrase: &pass,
            kdf: KdfParams::new_for_tests(64, 1, 1),
            created_at: 1_700_000_000,
            epoch: Epoch::try_new(1).expect("epoch"),
            keyring_gen: KeyringGen::try_new(1).expect("gen"),
            share_set_version: ShareSetVersion::try_new(1).expect("version"),
        },
    )
    .expect("creates");
    let unlocked = &made.unlocked;
    let vault_id = unlocked.vault_id;
    let root_key = unlocked.root.root_key(&vault_id).expect("root key");

    // The first device: its key under the root (9.6), its certificate by the master key (13.2).
    let device = SigningKey::random().expect("device key");
    let device_id = DeviceId::try_from_bytes([0x44; 16]).expect("id");
    let key_file = seal_device_key_file(&root_key, &vault_id, &device_id, &device).expect("seals");
    let cert_file = seal_certificate(
        &unlocked.master,
        &device,
        &CertificateParams {
            vault_id,
            device_id,
            capabilities: CAPABILITY_SIGN_ROOT | CAPABILITY_SIGN_MANIFEST,
            valid_from: 1_700_000_000,
            valid_until: 0,
            cert_seq: CertSeq::FIRST,
        },
    )
    .expect("certificate");
    let master_pk = unlocked.master.verifying_key();
    let cert = VerifiedCertificate::open(&cert_file, &master_pk, &vault_id).expect("opens");
    let (_, reopened) = open_device_key_file(&key_file, &root_key, &vault_id).expect("device key");
    assert_eq!(reopened.verifying_key(), device.verifying_key());
    assert!(cert.manifest_signer(&vault_id).is_ok());

    // The device set names it, and the config pins that set and carries the chunker seed.
    let set_file = seal_device_set(
        &unlocked.master,
        &DeviceSetParams {
            vault_id,
            seq: DeviceSetSeq::FIRST,
            devices: vec![(
                DeviceSetEntry {
                    device_id,
                    cert_hash: file_hash(&cert_file),
                    status: DeviceStatus::Active,
                    revoked_at: None,
                },
                None,
            )],
        },
    )
    .expect("set");
    VerifiedDeviceSet::open(&set_file, &master_pk, &vault_id).expect("set opens");
    let seed = KdfKey::random().expect("seed");
    let k_cfg = config_seal_key(&root_key, &vault_id).expect("K_cfg");
    let config_file = seal_config(
        &unlocked.master,
        &k_cfg,
        &seed,
        &ConfigParams {
            vault_nonce: made.vault_nonce,
            root_commit: made.root_commit,
            config_seq: ConfigSeq::FIRST,
            pack_size_classes: vec![18, 20, 22, 24],
            created_at: 1_700_000_000,
            min_device_set: (DeviceSetSeq::FIRST, file_hash(&set_file)),
            features: Features::EMPTY,
        },
    )
    .expect("config");
    // A new machine has the vault ID and the config only: that pins the master key, and the
    // root commitment is what the recovered secret must give (FS-43).
    let config = ConfigFile::open(&config_file, &vault_id, None).expect("opens");
    assert_eq!(config.master_pk(), &master_pk);
    assert_eq!(config.root_commit(), &made.root_commit);
    assert_eq!(
        unlocked.root.root_commit(&vault_id).expect("commit"),
        *config.root_commit()
    );
    // The chunker seed comes out as a key for the chunker, the same one that went in.
    let loaded = config.chunker_seed(&k_cfg).expect("seed");
    GearTable::derive(&loaded, &vault_id).expect("a chunker table from the loaded seed");
    assert_eq!(loaded.to_bytes(), seed.to_bytes());
    // The root key of another vault cannot open it.
    let other = KdfKey::random().expect("key");
    assert!(
        config
            .chunker_seed(&config_seal_key(&other, &vault_id).expect("key"))
            .is_err()
    );
}

//! Runs TV-15: root sequences per device and the device state file (FS-78 to FS-82). The vector
//! file is written by the generator from the format spec alone.

mod common;
#[path = "../../core/tests/vault/mod.rs"]
mod vault;

use common::{VectorSet, comment, expect, input, input_text, int};
use crypthix_core::error::ReadError;
use crypthix_core::root::{
    AcceptedRoot, ActiveEpoch, Chain, DeviceStatus, LastAccepted, ParsedRoot, RootInputs,
    VerifiedConfig, VerifiedDeviceSet,
};
use crypthix_crypto::hash::Hash32;
use crypthix_crypto::key::MacKey;
use crypthix_store::DeviceState;
use crypthix_types::id::{DeviceSetSeq, RootSeq};
use crypthix_types::registry::Features;
use vault::TestVault;

const FILE: &str = "crypthix/v0/tv-15-root-sequences.json";

fn name_of(error: &ReadError) -> &'static str {
    match error {
        ReadError::Format(format) => format.name(),
        other => panic!("not a format error: {other:?}"),
    }
}

fn last_of(test: &serde_json::Value) -> LastAccepted {
    let seq = int(test, "lastSeq");
    if seq == 0 {
        return LastAccepted::Nothing;
    }
    let hash: [u8; 32] = input(test, "lastHash").try_into().expect("32 bytes");
    LastAccepted::Root(AcceptedRoot::from_state(
        RootSeq::try_new(seq).expect("non-zero"),
        Hash32::try_from_bytes(hash).expect("non-zero hash in a case with a state"),
        u16::try_from(int(test, "lastMinFormat")).expect("fits"),
        DeviceSetSeq::try_new(int(test, "lastDeviceSetSeq")).expect("non-zero"),
        Features::new(
            int(test, "lastFeaturesCompat"),
            int(test, "lastFeaturesRoCompat"),
            int(test, "lastFeaturesIncompat"),
        ),
    ))
}

fn run_root(test: &serde_json::Value) -> Result<Chain, ReadError> {
    let mut vault = TestVault::new();
    vault.config.min_device_set_seq =
        DeviceSetSeq::try_new(int(test, "minDeviceSetSeq")).expect("seq");
    vault.config.min_device_set_hash =
        Hash32::try_from_bytes(input(test, "minDeviceSetHash").try_into().expect("32"))
            .expect("hash");
    vault.config.min_format_version = u16::try_from(int(test, "configMinFormat")).expect("fits");
    vault.config.features = Features::new(
        int(test, "configFeaturesCompat"),
        int(test, "configFeaturesRoCompat"),
        int(test, "configFeaturesIncompat"),
    );
    if input_text(test, "deviceStatus") == "revoked" {
        vault.set.devices[0].status = DeviceStatus::Revoked;
    }
    let file = input(test, "file");
    let config = VerifiedConfig::from_verified(vault.config);
    let set = VerifiedDeviceSet::from_verified(vault.set.clone());
    let active = ActiveEpoch::from_verified(vault.epoch, vault::hash(12), &vault.kek);
    let inputs = RootInputs {
        config: &config,
        device_set: &set,
        certificates: &vault.certificates,
        active_epoch: &active,
    };
    let verified = ParsedRoot::parse(&file, &config)?.verify(&inputs, &last_of(test))?;
    let chain = verified.chain();
    verified.open(&active)?;
    Ok(chain)
}

#[test]
fn root_sequences_per_device() {
    let set = VectorSet::load_exact(FILE, &[("RootSequence", 31), ("StateFile", 22)]);
    for test in set.group("RootSequence") {
        match run_root(test) {
            Ok(chain) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                let found = match chain {
                    Chain::Start => "Start",
                    Chain::Unanchored => "Unanchored",
                    Chain::Same => "Same",
                    Chain::Direct => "Direct",
                    Chain::Gap { .. } => "Gap",
                    _ => "other",
                };
                assert_eq!(test["chain"].as_str(), Some(found), "{}", comment(test));
            }
            Err(error) => assert_eq!(name_of(&error), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn the_device_state_file() {
    let set = VectorSet::load_exact(FILE, &[("RootSequence", 31), ("StateFile", 22)]);
    for test in set.group("StateFile") {
        let key = MacKey::from_bytes(input(test, "key").try_into().expect("32")).expect("key");
        match DeviceState::from_file(&input(test, "file"), &key) {
            Ok(state) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(
                    state.last_root_seq.get(),
                    test["lastRootSeq"].as_u64().expect("seq"),
                    "{}",
                    comment(test)
                );
                // A state that opens writes back to the very bytes (apart from keys it ignores).
                if !comment(test).contains("unknown") {
                    assert_eq!(
                        state.to_file(&key).expect("seals"),
                        input(test, "file"),
                        "{}",
                        comment(test)
                    );
                }
            }
            Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
        }
    }
}

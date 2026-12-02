//! Runs TV-14: the config, device certificates, device set and the choice of certificates
//! (FS-02, FS-14, FS-74 to FS-77). The files were built by the generator from section 13.

#[allow(dead_code, reason = "each runner uses part of the shared helpers")]
mod common;

use crypthix_core::error::ReadError;
use crypthix_core::root::{VerifiedCertificate, VerifiedDeviceSet};
use crypthix_core::trust::{ConfigFile, select_certificates};
use crypthix_crypto::key::SealKey;
use crypthix_crypto::sign::VerifyingKey;
use crypthix_types::id::{ConfigSeq, VaultId};
use serde_json::Value;

use common::{VectorSet, comment, expect, input, input_array, input_text, int, output};

const FILE: &str = "crypthix/v0/tv-14-trust-files.json";

/// The groups of TV-14 and their sizes.
const GROUPS: [(&str, usize); 4] = [
    ("ConfigOpen", 30),
    ("CertificateOpen", 16),
    ("DeviceSetOpen", 14),
    ("CertificateSelection", 8),
];

fn vault(test: &Value) -> VaultId {
    VaultId::try_from_bytes(input_array(test, "vaultId")).expect("non-zero ID")
}

fn master(test: &Value) -> VerifyingKey {
    VerifyingKey::from_bytes(&input_array(test, "masterPk")).expect("a good master key")
}

fn name(error: &ReadError) -> &'static str {
    match error {
        ReadError::Format(format) => format.name(),
        other => panic!("not a format error: {other:?}"),
    }
}

fn int_out(test: &Value, key: &str) -> u64 {
    test[key].as_u64().unwrap_or_else(|| panic!("output {key}"))
}

#[test]
fn configs() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("ConfigOpen") {
        let last = int(test, "lastConfigSeq");
        let last = ConfigSeq::try_new(last).ok();
        let k_cfg = SealKey::from_bytes(input_array(test, "kCfg")).expect("key");
        let opened = ConfigFile::open(&input(test, "file"), &vault(test), last);
        // The sealed part is read when the seed is asked for, which is where a bad one fails.
        let result = opened.map_err(|error| name(&error)).and_then(|config| {
            let seed = config.chunker_seed(&k_cfg).map_err(|error| match error {
                crypthix_crypto::key::KeyError::Format(format) => format.name(),
                other => panic!("not a format error: {other:?}"),
            })?;
            Ok((config, seed))
        });
        match result {
            Ok((config, seed)) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(
                    config.master_pk().as_bytes().to_vec(),
                    output(test, "masterPk")
                );
                assert_eq!(config.config_seq().get(), int_out(test, "configSeq"));
                assert_eq!(
                    config.root_commit().as_bytes().to_vec(),
                    output(test, "rootCommit")
                );
                assert_eq!(
                    config.verified().facts().config_hash.as_bytes().to_vec(),
                    output(test, "configHash")
                );
                assert_eq!(seed.to_bytes().to_vec(), output(test, "chunkerSeed"));
            }
            Err(error) => assert_eq!(error, expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn certificates() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("CertificateOpen") {
        // A weak master key is not a `VerifyingKey`: no test offers one.
        let result = VerifiedCertificate::open(&input(test, "file"), &master(test), &vault(test));
        match result {
            Ok(cert) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(cert.key().as_bytes().to_vec(), output(test, "sigPk"));
                assert_eq!(
                    cert.device_id().as_bytes().to_vec(),
                    output(test, "deviceId")
                );
                assert_eq!(cert.cert_seq().get(), int_out(test, "certSeq"));
                assert_eq!(cert.capabilities(), int_out(test, "capabilities"));
                assert_eq!(
                    cert.cert_hash().as_bytes().to_vec(),
                    output(test, "certHash")
                );
            }
            Err(error) => assert_eq!(name(&error), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn device_sets() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("DeviceSetOpen") {
        let result = VerifiedDeviceSet::open(&input(test, "file"), &master(test), &vault(test));
        match result {
            Ok(opened) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                assert_eq!(opened.facts().seq.get(), int_out(test, "deviceSetSeq"));
                assert_eq!(
                    opened.facts().hash.as_bytes().to_vec(),
                    output(test, "setHash")
                );
            }
            Err(error) => assert_eq!(name(&error), expect(test), "{}", comment(test)),
        }
    }
}

#[test]
fn certificate_selection() {
    let set = VectorSet::load_exact(FILE, &GROUPS);
    for test in set.group("CertificateSelection") {
        let device_set =
            VerifiedDeviceSet::open(&input(test, "deviceSet"), &master(test), &vault(test))
                .expect("the set of a selection test is well formed");
        let files: Vec<Vec<u8>> = input_text(test, "certificates")
            .split(' ')
            .filter(|hex| !hex.is_empty())
            .map(common::hex)
            .collect();
        let refs: Vec<&[u8]> = files.iter().map(Vec::as_slice).collect();
        match select_certificates(&refs, &master(test), &vault(test), &device_set) {
            Ok(chosen) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                let devices: Vec<String> = chosen
                    .iter()
                    .map(|cert| format!("{:02x}", cert.device_id().as_bytes()[0]))
                    .collect();
                assert_eq!(
                    devices.join(" "),
                    test["devices"].as_str().expect("devices"),
                    "{}",
                    comment(test)
                );
            }
            Err(error) => assert_eq!(name(&error), expect(test), "{}", comment(test)),
        }
    }
}

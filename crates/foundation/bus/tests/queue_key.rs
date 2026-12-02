//! `K_queue` against TV-04 (FS-38): the generator derived it from the format spec with its own
//! HKDF, never through `crypthix-bus`.

use std::path::Path;

use crypthix_bus::queue_key;
use crypthix_crypto::key::{KdfKey, MacKey};
use crypthix_crypto::mac::mac;
use crypthix_types::id::{DeviceId, VaultId};
use serde_json::Value;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn k_queue_is_the_key_of_tv_04() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/test-vectors/crypthix/v0/tv-04-domain-separation.json");
    let file = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let set: Value = serde_json::from_str(&file).expect("a vector file");
    let groups = set["testGroups"].as_array().expect("groups");
    let group = groups
        .iter()
        .find(|g| g["type"] == "DerivedKey")
        .expect("the DerivedKey group");
    let test = group["tests"]
        .as_array()
        .expect("tests")
        .iter()
        .find(|t| t["comment"] == "K_queue")
        .expect("the K_queue case");
    assert_eq!(test["inputs"]["label"], "crypthix/v0/kdf/queue-mac");
    assert_eq!(test["inputs"]["keyType"], "MacKey");
    let ikm: [u8; 32] = hex(test["inputs"]["ikm"].as_str().expect("ikm"))
        .try_into()
        .expect("32 bytes");
    // The context is `vault_id ‖ device_id`.
    let context = hex(test["inputs"]["context"].as_str().expect("context"));
    assert_eq!(context.len(), 32);
    let vault = VaultId::try_from_bytes(context[..16].try_into().expect("16")).expect("an ID");
    let device = DeviceId::try_from_bytes(context[16..].try_into().expect("16")).expect("an ID");
    let expected: [u8; 32] = hex(test["key"].as_str().expect("key"))
        .try_into()
        .expect("32 bytes");
    let derived =
        queue_key(&KdfKey::from_bytes(ikm).expect("a key"), &vault, &device).expect("derives");
    let pinned = MacKey::from_bytes(expected).expect("a key");
    // Keys never leave their type, so the two are compared by what they compute.
    for message in [&b""[..], b"x", b"crypthix queue"] {
        assert_eq!(mac(&derived, message), mac(&pinned, message));
    }
}

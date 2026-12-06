//! Tests against swtpm, a software TPM the test starts itself on loopback: never the machine's
//! own TPM. They are slow and need the `swtpm` program, so they run at the end of a phase.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::num::NonZeroU8;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crypthix_crypto::key::KdfKey;
use crypthix_crypto::recovery::{self, RecoveryMeta};
use crypthix_crypto::root_secret::RootSecret;
use crypthix_crypto::sign::SigningKey;
use crypthix_crypto::tpm_bridge::PolicySigner;
use crypthix_types::id::{DeviceId, ShareSetId, ShareSetVersion, VaultId};
use tss_esapi::handles::PcrHandle;
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::structures::{Digest as TpmDigest, DigestValues};
use tss_esapi::tcti_ldr::NetworkTPMConfig;

use super::*;
use crate::tpm::{
    Pin, RecoveryProof, SingleFactorConsent, TpmSlotParams, authorized_policy_digest,
    open_device_key_file_tpm, open_tpm_slot, parse_tpm_slot, pcr_policy_digest,
    reseal_device_key_file_tpm, reseal_tpm_slot, seal_device_key_file_tpm, seal_tpm_slot,
};

/// swtpm and the folder of its state, removed on drop.
struct Swtpm {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for Swtpm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The lowest port the kernel gives to an outgoing connection (10000 when it cannot be read: the
/// default range of Linux starts at 32768).
fn ephemeral_floor() -> u16 {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|text| text.split_whitespace().next()?.parse().ok())
        .unwrap_or(32768)
}

/// Two adjacent free ports (data and control) **below the range of the kernel's ephemeral ports**.
///
/// The ports used to come from the ephemeral range (bind to port 0, ask for the number, let go),
/// where any outgoing connection of any process on the machine is given its source port from the
/// same range: one that took the chosen number before swtpm bound it kept swtpm from listening
/// ("swtpm did not listen"), and a probe to a port nobody listens on can even connect to itself
/// (TCP simultaneous open), which passed for a running swtpm and then failed with "Connection
/// refused". A port below the range is never an outgoing connection's source port.
fn free_pair() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    const LOW: u16 = 10_000;
    let high = ephemeral_floor().saturating_sub(2);
    assert!(
        high > LOW + 1000,
        "no room for test ports below the ephemeral range"
    );
    let span = u32::from(high - LOW);
    // The process and the clock spread concurrent test processes over the range.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let start = nanos ^ std::process::id().wrapping_mul(2_654_435_761);
    for _ in 0..span {
        let step = u32::from(NEXT.fetch_add(2, std::sync::atomic::Ordering::Relaxed));
        let port = LOW + u16::try_from((start + step) % span).expect("below the span");
        if TcpListener::bind(("127.0.0.1", port)).is_ok()
            && TcpListener::bind(("127.0.0.1", port + 1)).is_ok()
        {
            return port;
        }
    }
    panic!("no two adjacent free ports below the ephemeral range");
}

/// Held from the choice of the ports to swtpm's readiness, so two tests never pick the same pair.
static START: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Asks swtpm's control channel for its capabilities (`CMD_GET_CAPABILITY`): the answer is eight
/// bytes. A closed port, another program or a connection to itself does not answer so, which a
/// connect to the data port could not tell.
fn control_answers(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut answer = [0_u8; 8];
    stream.write_all(&1_u32.to_be_bytes()).is_ok()
        && stream.read_exact(&mut answer).is_ok()
        && answer != [0_u8; 8]
}

/// The most times a start is tried again with new ports when swtpm itself stopped (the ports it
/// was given were taken between the choice and its bind).
const START_TRIES: usize = 3;

fn start(tag: &str) -> Swtpm {
    let _one_at_a_time = START
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut said = String::new();
    for attempt in 0..START_TRIES {
        let dir = std::env::temp_dir().join(format!("sw{}-{tag}-{attempt}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("state folder");
        let port = free_pair();
        let child = Command::new("swtpm")
            .arg("socket")
            .arg("--tpm2")
            .arg("--tpmstate")
            .arg(format!("dir={}", dir.display()))
            .arg("--server")
            .arg(format!("type=tcp,port={port},bindaddr=127.0.0.1"))
            .arg("--ctrl")
            .arg(format!("type=tcp,port={},bindaddr=127.0.0.1", port + 1))
            .arg("--flags")
            .arg("startup-clear")
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(dir.join("swtpm.err")).expect("log file"))
            .spawn()
            .expect("swtpm starts");
        let mut swtpm = Swtpm { child, dir, port };
        for _ in 0..100 {
            if swtpm.child.try_wait().expect("status").is_some() {
                break;
            }
            if control_answers(port + 1) {
                return swtpm;
            }
            thread::sleep(Duration::from_millis(50));
        }
        said = std::fs::read_to_string(swtpm.dir.join("swtpm.err")).unwrap_or_default();
    }
    panic!("swtpm did not start in {START_TRIES} tries: {said}");
}

fn tcti(port: u16) -> TctiNameConf {
    TctiNameConf::Swtpm(
        NetworkTPMConfig::from_str(&format!("host=127.0.0.1,port={port}")).expect("conf"),
    )
}

fn open(swtpm: &Swtpm) -> EsapiTpm {
    EsapiTpm::open(tcti(swtpm.port)).expect("opens swtpm")
}

/// PCR 16 is the one a test may extend and reset: the debug PCR.
fn extend(tpm: &mut EsapiTpm, what: &[u8]) {
    let mut values = DigestValues::new();
    values.set(
        HashingAlgorithm::Sha256,
        TpmDigest::try_from(crypthix_crypto::tpm_bridge::sha256(&[what]).to_vec()).expect("digest"),
    );
    tpm.context
        .execute_with_nullauth_session(|context| context.pcr_extend(PcrHandle::Pcr16, values))
        .expect("extend");
}

fn pcrs() -> PcrSelection {
    PcrSelection::new(&[16]).expect("pcrs")
}

struct World {
    vault: VaultId,
    secret: RootSecret,
    root_key: KdfKey,
    set: ShareSetId,
    text: String,
}

fn world() -> World {
    let vault = VaultId::try_from_bytes([7; 16]).expect("id");
    let secret = RootSecret::random().expect("secret");
    let set = ShareSetId::try_from_bytes([3; 16]).expect("id");
    let meta = RecoveryMeta {
        share_set_id: set,
        version: ShareSetVersion::try_new(1).expect("version"),
        x: NonZeroU8::new(2).expect("x"),
        t: NonZeroU8::MIN,
        n: NonZeroU8::new(3).expect("n"),
    };
    let text = recovery::encode(&secret, &meta, &vault).expect("text");
    let text = String::from_utf8(text.as_slice().to_vec()).expect("words");
    let root_key = secret.root_key(&vault).expect("key");
    World {
        vault,
        secret,
        root_key,
        set,
        text,
    }
}

fn enrol(world: &World, tpm: &mut EsapiTpm, pin: Option<&Pin>) -> Vec<u8> {
    let proof = RecoveryProof::confirm(&world.text, &world.vault, &world.secret).expect("proof");
    let pcrs = pcrs();
    seal_tpm_slot(
        tpm,
        &TpmSlotParams {
            vault_id: &world.vault,
            share_set_id: world.set,
            share_set_version: ShareSetVersion::try_new(1).expect("version"),
            x: NonZeroU8::new(3).expect("x"),
            share_count: 3,
            secret: &world.secret,
            root_key: &world.root_key,
            pcrs: &pcrs,
            pin,
            proof: &proof,
            consent: Some(SingleFactorConsent::user_agreed_the_tpm_alone_opens_the_vault()),
        },
    )
    .expect("enrols")
    .1
}

#[test]
#[ignore = "slow: run at phase end; needs swtpm"]
fn the_chips_policy_digests_and_name_equal_the_offline_ones() {
    let swtpm = start("dig");
    let mut tpm = open(&swtpm);
    let root = KdfKey::random().expect("key");
    let vault = VaultId::try_from_bytes([7; 16]).expect("id");
    let id = [9u8; 16];
    let signer = PolicySigner::derive(&root, &vault, &id).expect("signer");
    let point = signer.public_point().expect("point");
    let (approved, authorized, name) = tpm
        .trial_policy_digests(&pcrs(), &point, &id)
        .expect("trial");
    let values = tpm.read_pcrs(&pcrs()).expect("pcrs");
    assert_eq!(
        approved,
        pcr_policy_digest(&pcrs(), &values).expect("digest"),
        "PolicyPCR"
    );
    assert_eq!(name, signer_name(&point), "the Name of the loaded signer");
    assert_eq!(
        authorized,
        authorized_policy_digest(&name, &id, false),
        "PolicyAuthorize"
    );
}

#[test]
#[ignore = "slow: run at phase end; needs swtpm"]
fn a_slot_seals_opens_follows_a_reseal_and_refuses_a_state_nobody_signed() {
    let swtpm = start("slot");
    let mut tpm = open(&swtpm);
    let world = world();
    let file = enrol(&world, &mut tpm, None);
    let (_, opened) = open_tpm_slot(&mut tpm, &file, &world.vault, None).expect("opens");
    assert_eq!(opened.x.get(), 3);
    // A new boot state nobody signed: refused before the chip is asked.
    extend(&mut tpm, b"update");
    assert_eq!(
        open_tpm_slot(&mut tpm, &file, &world.vault, None).map(|_| ()),
        Err(TpmError::NoSignedPolicy)
    );
    // The chip refuses it too, if the list is bypassed (T-29): the old signature is valid for the
    // old digest only.
    let (info, _) = parse_tpm_slot(&file).expect("parses");
    let stale = UnsealRequest {
        public: &info.blob.public,
        private: &info.blob.private,
        pcrs: &info.blob.pcrs,
        signer: &info.blob.signer,
        policy_ref: &info.blob.policy_ref,
        signed: &info.blob.signed[0],
        pin: None,
    };
    assert_eq!(tpm.unseal(&stale).map(|_| ()), Err(TpmError::PolicyFailed));
    // A forged signed entry: the new digest with the old signature.
    let now = pcr_policy_digest(&pcrs(), &tpm.read_pcrs(&pcrs()).expect("pcrs")).expect("digest");
    let forged = crate::tpm::SignedPolicy {
        pcr_digest: now,
        signature: info.blob.signed[0].signature,
    };
    let request = UnsealRequest {
        signed: &forged,
        ..stale
    };
    assert_eq!(
        tpm.unseal(&request).map(|_| ()),
        Err(TpmError::PolicyFailed)
    );
    // Back to the signed state, a reseal for the next one, then the update comes.
    tpm.context
        .execute_with_nullauth_session(|context| context.pcr_reset(PcrHandle::Pcr16))
        .expect("reset");
    // The value an extend with "update" will give, worked out offline: H(old ‖ H(data)).
    let old = tpm.read_pcrs(&pcrs()).expect("pcrs")[0];
    let sha = crypthix_crypto::tpm_bridge::sha256;
    let after = vec![sha(&[&old, &sha(&[b"update"])])];
    let resealed = reseal_tpm_slot(
        &mut tpm,
        &file,
        &world.vault,
        &world.root_key,
        None,
        &[after],
    )
    .expect("reseals");
    extend(&mut tpm, b"update");
    let (_, opened) = open_tpm_slot(&mut tpm, &resealed, &world.vault, None).expect("new boot");
    assert_eq!(opened.x.get(), 3);
}

#[test]
#[ignore = "slow: run at phase end; needs swtpm"]
fn another_signer_does_not_open_the_object() {
    let swtpm = start("sig");
    let mut tpm = open(&swtpm);
    let world = world();
    let file = enrol(&world, &mut tpm, None);
    let (info, _) = parse_tpm_slot(&file).expect("parses");
    let other = PolicySigner::derive(&KdfKey::random().expect("key"), &world.vault, &[1; 16])
        .expect("signer");
    let point = other.public_point().expect("point");
    let digest = info.blob.signed[0].pcr_digest;
    let signature = other
        .sign_digest(&crate::tpm::signing_hash(&digest, &info.blob.policy_ref))
        .expect("signs");
    let signed = crate::tpm::SignedPolicy {
        pcr_digest: digest,
        signature,
    };
    let request = UnsealRequest {
        public: &info.blob.public,
        private: &info.blob.private,
        pcrs: &info.blob.pcrs,
        signer: &point,
        policy_ref: &info.blob.policy_ref,
        signed: &signed,
        pin: None,
    };
    assert_eq!(
        tpm.unseal(&request).map(|_| ()),
        Err(TpmError::PolicyFailed)
    );
    // The signer is right but the reference is another: the chip's policy digest differs.
    let mut moved = info.blob.policy_ref;
    moved[0] ^= 1;
    let request = UnsealRequest {
        signer: &info.blob.signer,
        policy_ref: &moved,
        signed: &info.blob.signed[0],
        ..request
    };
    assert_eq!(
        tpm.unseal(&request).map(|_| ()),
        Err(TpmError::PolicyFailed)
    );
}

#[test]
#[ignore = "slow: run at phase end; needs swtpm"]
fn a_pin_is_checked_by_the_chip_which_locks_out_guessing() {
    let swtpm = start("pin");
    let mut tpm = open(&swtpm);
    let world = world();
    let right = Pin::new("271828".to_owned(), &world.vault).expect("pin");
    let wrong = Pin::new("314159".to_owned(), &world.vault).expect("pin");
    let file = enrol(&world, &mut tpm, Some(&right));
    assert!(open_tpm_slot(&mut tpm, &file, &world.vault, Some(&right)).is_ok());
    let mut wrongs = 0;
    let outcome = loop {
        match open_tpm_slot(&mut tpm, &file, &world.vault, Some(&wrong)) {
            Err(TpmError::PinWrong) => wrongs += 1,
            other => break other.map(|_| ()),
        }
        assert!(wrongs <= 10, "no lockout after ten wrong PINs");
    };
    assert_eq!(
        outcome,
        Err(TpmError::LockedOut),
        "after {wrongs} wrong PINs"
    );
    assert_eq!(
        open_tpm_slot(&mut tpm, &file, &world.vault, Some(&right)).map(|_| ()),
        Err(TpmError::LockedOut),
        "the right PIN is refused too while locked out"
    );
}

#[test]
fn the_chips_name_of_the_signer_must_be_the_one_the_policy_was_sealed_to() {
    let offline = [7u8; 34];
    assert_eq!(same_name(&offline, &offline), Ok(()));
    let mut other = offline;
    other[33] ^= 1;
    assert_eq!(same_name(&other, &offline), Err(TpmError::PolicyFailed));
    assert_eq!(
        same_name(&offline[..33], &offline),
        Err(TpmError::PolicyFailed)
    );
}

#[test]
#[ignore = "slow: run at phase end; needs swtpm"]
fn device_key_protectors_2_and_3_seal_open_and_follow_a_reseal_on_the_chip() {
    let swtpm = start("dev");
    let mut tpm = open(&swtpm);
    let world = world();
    let device_id = DeviceId::try_from_bytes([8; 16]).expect("id");
    let device = SigningKey::random().expect("key");
    let sha = crypthix_crypto::tpm_bridge::sha256;
    // Kind 2: no PIN.
    let file = seal_device_key_file_tpm(
        &mut tpm,
        &world.root_key,
        &world.vault,
        &device_id,
        &device,
        &pcrs(),
        None,
    )
    .expect("seals kind 2");
    let (id, opened) =
        open_device_key_file_tpm(&mut tpm, &file, &world.vault, None).expect("opens kind 2");
    assert_eq!(id, device_id);
    assert_eq!(opened.verifying_key(), device.verifying_key());
    let old = tpm.read_pcrs(&pcrs()).expect("pcrs")[0];
    let after = vec![sha(&[&old, &sha(&[b"update"])])];
    let resealed = reseal_device_key_file_tpm(
        &mut tpm,
        &file,
        &world.vault,
        &world.root_key,
        None,
        &[after],
    )
    .expect("reseals kind 2");
    extend(&mut tpm, b"update");
    let (_, opened) = open_device_key_file_tpm(&mut tpm, &resealed, &world.vault, None)
        .expect("opens on the new boot");
    assert_eq!(opened.verifying_key(), device.verifying_key());
    assert_eq!(
        open_device_key_file_tpm(&mut tpm, &file, &world.vault, None).map(|_| ()),
        Err(TpmError::NoSignedPolicy),
        "the old file does not know the new state"
    );
    // Kind 3: a PIN, counted by the chip, kept across a reseal.
    let right = Pin::new("271828".to_owned(), &world.vault).expect("pin");
    let wrong = Pin::new("314159".to_owned(), &world.vault).expect("pin");
    let file = seal_device_key_file_tpm(
        &mut tpm,
        &world.root_key,
        &world.vault,
        &device_id,
        &device,
        &pcrs(),
        Some(&right),
    )
    .expect("seals kind 3");
    assert_eq!(
        open_device_key_file_tpm(&mut tpm, &file, &world.vault, Some(&wrong)).map(|_| ()),
        Err(TpmError::PinWrong)
    );
    assert_eq!(
        open_device_key_file_tpm(&mut tpm, &file, &world.vault, None).map(|_| ()),
        Err(TpmError::PinMismatch)
    );
    let now = tpm.read_pcrs(&pcrs()).expect("pcrs")[0];
    let after = vec![sha(&[&now, &sha(&[b"again"])])];
    let resealed = reseal_device_key_file_tpm(
        &mut tpm,
        &file,
        &world.vault,
        &world.root_key,
        Some(&right),
        &[after],
    )
    .expect("reseals kind 3");
    extend(&mut tpm, b"again");
    let (_, opened) = open_device_key_file_tpm(&mut tpm, &resealed, &world.vault, Some(&right))
        .expect("opens kind 3 on the new boot");
    assert_eq!(opened.verifying_key(), device.verifying_key());
}

/// A relay on two adjacent ports that keeps every byte in both directions.
fn relay(target: u16) -> (u16, Arc<Mutex<Vec<u8>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let port = free_pair();
    for offset in 0..2u16 {
        let listener = TcpListener::bind(("127.0.0.1", port + offset)).expect("bind");
        let log = Arc::clone(&log);
        thread::spawn(move || {
            while let Ok((client, _)) = listener.accept() {
                let Ok(server) = TcpStream::connect(("127.0.0.1", target + offset)) else {
                    continue;
                };
                for (mut from, mut to) in [
                    (
                        client.try_clone().expect("clone"),
                        server.try_clone().expect("clone"),
                    ),
                    (server, client),
                ] {
                    let log = Arc::clone(&log);
                    thread::spawn(move || {
                        let mut buffer = [0u8; 4096];
                        while let Ok(count) = from.read(&mut buffer) {
                            if count == 0 || to.write_all(&buffer[..count]).is_err() {
                                break;
                            }
                            log.lock().expect("log").extend_from_slice(&buffer[..count]);
                        }
                        // swtpm serves one connection at a time: a close must reach it.
                        let _ = from.shutdown(std::net::Shutdown::Both);
                        let _ = to.shutdown(std::net::Shutdown::Both);
                    });
                }
            }
        });
    }
    (port, log)
}

/// The salt key (`tpmKey`) of every `StartAuthSession` in `wire`: tag 0x8001, a size, command code
/// 0x00000176 and the handle. A salted session names the storage primary, an unsalted one
/// `TPM_RH_NULL` (0x40000007), whose session key the nonces alone give to anyone on the bus.
fn salt_handles(wire: &[u8]) -> Vec<u32> {
    let mut handles = Vec::new();
    for at in 0..wire.len().saturating_sub(14) {
        if wire[at..at + 2] == [0x80, 0x01] && wire[at + 6..at + 10] == [0, 0, 0x01, 0x76] {
            handles.push(u32::from_be_bytes(
                wire[at + 10..at + 14].try_into().expect("4"),
            ));
        }
    }
    handles
}

fn contains(haystack: &[u8], needle: &[u8; 32]) -> bool {
    haystack.windows(32).any(|window| window == needle)
}

#[test]
#[ignore = "slow: run at phase end; needs swtpm"]
fn the_key_and_the_pin_cross_the_bus_only_inside_encrypted_parameters() {
    let swtpm = start("bus");
    let (port, log) = relay(swtpm.port);
    let world = world();
    let pin = Pin::new("271828".to_owned(), &world.vault).expect("pin");
    let mut pin_bytes = [0u8; 32];
    pin.with_auth(|bytes| pin_bytes = *bytes);
    for protected in [true, false] {
        log.lock().expect("log").clear();
        let mut tpm = EsapiTpm::open(tcti(port)).expect("opens");
        tpm.wire_protection = protected;
        let file = enrol(&world, &mut tpm, Some(&pin));
        let (info, _) = parse_tpm_slot(&file).expect("parses");
        let key = crate::tpm::object::unseal_object(&mut tpm, &info.blob, Some(&pin)).expect("key");
        let mut key_bytes = [0u8; 32];
        key.with_bytes_for_tpm(|bytes| key_bytes = *bytes);
        let seen = log.lock().expect("log").clone();
        assert_ne!(seen.len(), 0);
        let (key_seen, pin_seen) = (contains(&seen, &key_bytes), contains(&seen, &pin_bytes));
        // The commands that carry `K` or the PIN (`Create` and the two unseals of this test) run
        // in salted sessions. Those that start with no salt (the storage primary's creation and
        // the loads) carry public templates and handles only.
        let salted = salt_handles(&seen)
            .into_iter()
            .filter(|handle| *handle != 0x4000_0007)
            .count();
        assert!(salted >= 3, "only {salted} salted sessions seen");
        if protected {
            assert!(!key_seen, "the key crossed the bus in clear");
            assert!(!pin_seen, "the PIN crossed the bus in clear");
        } else {
            assert!(
                key_seen && pin_seen,
                "the check cannot see what it should: {key_seen} {pin_seen}"
            );
        }
    }
}

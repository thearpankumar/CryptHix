//! Inputs for the `verity_text` fuzz target at the edges the parsers care about: a digest at its
//! exact length and one byte short, every first byte of a `security.ima` value, and IMA policies
//! and command lines of the kinds that must not count as appraising programs (O5, F-113).

use crypthix_fuzz_harness::{policy_toml, verity_text};

fn digest(algorithm: u16, size: u16, body: &[u8]) -> Vec<u8> {
    let mut input = vec![0_u8];
    input.extend_from_slice(&algorithm.to_ne_bytes());
    input.extend_from_slice(&size.to_ne_bytes());
    input.extend_from_slice(body);
    input
}

fn state(lsm: &str, policy: Option<&str>, cmdline: &str) -> Vec<u8> {
    let mut input = vec![2_u8];
    input.extend_from_slice(lsm.as_bytes());
    if let Some(policy) = policy {
        input.push(0);
        input.extend_from_slice(policy.as_bytes());
    }
    input.push(0);
    input.extend_from_slice(cmdline.as_bytes());
    input
}

#[test]
fn digests_at_their_exact_length_and_one_short() {
    for (algorithm, size) in [(1, 32), (2, 64)] {
        let size_bytes = usize::from(size);
        verity_text(&digest(algorithm, size, &vec![7; size_bytes]));
        verity_text(&digest(algorithm, size, &vec![7; size_bytes - 1]));
        verity_text(&digest(algorithm, size, &vec![7; size_bytes + 1]));
    }
    for (algorithm, size) in [
        (1, 64),
        (2, 32),
        (0, 32),
        (3, 32),
        (1, 0),
        (u16::MAX, u16::MAX),
    ] {
        verity_text(&digest(algorithm, size, &[1; 70]));
    }
    verity_text(&[0]);
    verity_text(&[0, 1, 0, 32]);
}

#[test]
fn every_first_byte_of_an_ima_value() {
    for first in 0..=u8::MAX {
        verity_text(&[1, first]);
        verity_text(&[1, first, 1, 2, 3]);
    }
    verity_text(&[1]);
    verity_text(&[]);
}

#[test]
fn ima_states_that_must_not_count_as_appraising_programs() {
    let lsm = "lockdown,ima,evm";
    for cmdline in [
        "ima_appraise=enforce ima_policy=appraise_tcb",
        "ima_appraise=enforce ima_policy=secure_boot",
        "ima_appraise=enforce ima_policy=appraise_tcb|secure_boot",
        "ima_appraise=log ima_policy=appraise_tcb",
        "",
    ] {
        verity_text(&state(lsm, None, cmdline));
    }
    for policy in [
        "",
        "appraise\n",
        "appraise func=BPRM_CHECK\n",
        "appraise func=MODULE_CHECK\n",
        "appraise func=BPRM_CHECK fowner=0\n",
        "appraise func=BPRM_CHECK|MMAP_CHECK uid=1000 fsuuid=x\n",
        "dont_appraise fsmagic=0x9fa0\nmeasure func=BPRM_CHECK\n",
        "   appraise\tfunc=BPRM_CHECK\n\n#appraise\n",
    ] {
        verity_text(&state(lsm, Some(policy), ""));
        verity_text(&state(
            "lockdown,yama",
            Some(policy),
            "ima_appraise=enforce",
        ));
    }
    verity_text(&[2]);
    verity_text(&[2, 0, 0, 0]);
}

#[test]
fn a_policy_rule_with_an_integrity_requirement_loads_and_an_unknown_one_is_refused() {
    for text in [
        "version = 1\n[[rule]]\npath = \"a\"\nallow = [\"/usr/bin/ssh\"]\nintegrity = \"verity\"\n",
        "version = 1\n[[rule]]\npath = \"a\"\nallow = [\"/usr/bin/ssh\"]\nintegrity = \"ima\"\n",
        "version = 1\n[[rule]]\npath = \".git/hooks/**\"\nsteering_write = [\"/usr/bin/git\"]\nintegrity = \"verity\"\n",
        "version = 1\n[[rule]]\npath = \"a\"\nask = [\"/usr/bin/ssh\"]\nintegrity = \"sha256\"\n",
        "version = 1\n[[rule]]\npath = \"a\"\nallow = [\"/usr/bin/ssh\"]\nintegrity = 1\n",
        "version = 1\n[[rule]]\npath = \"a\"\nallow = [\"/usr/bin/ssh\"]\nintegrity = \"\"\n",
    ] {
        policy_toml(text.as_bytes());
    }
}

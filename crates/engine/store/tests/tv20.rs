//! Runs TV-20: store names, root retention and the sweep (FS-91, FS-92). The vector file is
//! written by the generator from the format spec alone.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use common::{VectorSet, comment, expect, scratch};
use crypthix_store::{
    Candidate, GcError, GcPolicy, Retention, RootSource, VaultDir, retained_roots, sweep,
};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{Backend, ListEntry, PutMode};
use crypthix_types::id::{RootSeq, ShardId};
use crypthix_types::store_key::{StoreKey, StorePrefix};

const FILE: &str = "crypthix/v0/tv-20-store-and-collection.json";
const DAY: u64 = 86_400;
const NOW: u64 = 100 * DAY;

fn counts() -> [(&'static str, usize); 4] {
    [
        ("Names", 24),
        ("NameValue", 7),
        ("Retention", 9),
        ("Sweep", 10),
    ]
}

fn kind_of(key: &StoreKey) -> &'static str {
    match key {
        StoreKey::Root(_) => "root",
        StoreKey::Config(_) => "config",
        StoreKey::Epoch(_) => "epoch",
        StoreKey::Keyring(_) => "keyring",
        StoreKey::VaultSigningKey => "vault-sign",
        StoreKey::Slot(_) => "slot",
        StoreKey::DeviceSet(_) => "device-set",
        StoreKey::DeviceCertificate(_) => "certificate",
        StoreKey::Shard(_) => "shard",
        _ => "other",
    }
}

#[test]
fn names() {
    let set = VectorSet::load_exact(FILE, &counts());
    let dir = VaultDir::create(&scratch("tv20").join("v")).expect("creates");
    let backend = dir.backend();
    for test in set.group("Names") {
        let name = common::input_text(test, "name");
        let parsed = StoreKey::parse(name);
        match parsed {
            Ok(found) => {
                assert_eq!(expect(test), "Ok", "{}", comment(test));
                let kind = found.as_ref().map_or("ignored", kind_of);
                assert_eq!(test["kind"].as_str(), Some(kind), "{}", comment(test));
            }
            Err(error) => assert_eq!(error.name(), expect(test), "{}", comment(test)),
        }
        // The backend lists a file of that name the same way: a canonical name as a file, a
        // name of a known shape that is not canonical as one to report, any other as nothing.
        let path = dir.path().join("store").join(name);
        if let Some(parent) = path.parent() {
            if parent.parent().is_some_and(|p| p.ends_with("shards"))
                && name.split('/').nth(1).is_some_and(|f| f.len() != 2)
            {
                continue;
            }
            std::fs::create_dir_all(parent).expect("folder");
        }
        std::fs::write(&path, b"x").expect("file");
        let prefix = match name.split('/').next() {
            Some("roots") => StorePrefix::Roots,
            Some("configs") => StorePrefix::Configs,
            Some("keys") => StorePrefix::Keys,
            Some("devices") => StorePrefix::Devices,
            _ => StorePrefix::Shards,
        };
        let (mut files, mut odd) = (0, 0);
        backend
            .list(prefix, &mut |entry| {
                match entry {
                    ListEntry::File { .. } => files += 1,
                    ListEntry::NonCanonical => odd += 1,
                    _ => {}
                }
                ControlFlow::Continue(())
            })
            .expect("lists");
        let expected = match (&parsed, expect(test)) {
            (Ok(Some(_)), _) => (1, 0),
            (Ok(None), _) => (0, 0),
            (Err(_), _) => (0, 1),
        };
        assert_eq!((files, odd), expected, "{}: listing", comment(test));
        std::fs::remove_file(&path).expect("removes");
    }
}

#[test]
fn a_name_must_carry_the_value_in_the_file() {
    // FS-92: `configs/<n>`, `devices/set-<n>` and `devices/<device_id>` must equal the file's
    // own value, else `NameMismatch`; the file itself opens either way.
    use crypthix_core::root::VerifiedCertificate;
    use crypthix_core::root::VerifiedDeviceSet;
    use crypthix_core::trust::ConfigFile;
    use crypthix_crypto::sign::VerifyingKey;
    use crypthix_types::id::VaultId;
    let set = VectorSet::load_exact(FILE, &counts());
    for test in set.group("NameValue") {
        let key = StoreKey::parse(common::input_text(test, "name"))
            .expect("a canonical name")
            .expect("of a known pattern");
        let file = common::input(test, "file");
        let vault =
            VaultId::try_from_bytes(common::input(test, "vaultId").try_into().expect("16 bytes"))
                .expect("non-zero");
        let master = || {
            VerifyingKey::from_bytes(&common::input(test, "masterPk").try_into().expect("32"))
                .expect("a good key")
        };
        let checked = match (common::input_text(test, "kind"), &key) {
            ("config", StoreKey::Config(name)) => ConfigFile::open(&file, &vault, None)
                .expect("opens")
                .check_name(*name),
            ("device-set", StoreKey::DeviceSet(name)) => {
                VerifiedDeviceSet::open(&file, &master(), &vault)
                    .expect("opens")
                    .check_name(*name)
            }
            ("certificate", StoreKey::DeviceCertificate(name)) => {
                VerifiedCertificate::open(&file, &master(), &vault)
                    .expect("opens")
                    .check_name(name)
            }
            (kind, key) => panic!("{kind} under {key}: not a kind of this group"),
        };
        match expect(test) {
            "Ok" => assert_eq!(checked, Ok(()), "{}", comment(test)),
            name => assert_eq!(
                checked.map_err(crypthix_types::format_error::FormatError::name),
                Err(name),
                "{}",
                comment(test)
            ),
        }
    }
}

fn seq(n: u64) -> RootSeq {
    RootSeq::try_new(n).expect("non-zero")
}

#[test]
fn retention() {
    let set = VectorSet::load_exact(FILE, &counts());
    for test in set.group("Retention") {
        let seqs: Vec<u64> = ints(test, "seqs");
        let issued: Vec<u64> = ints(test, "issued");
        let roots: Vec<(RootSeq, u64)> = seqs
            .iter()
            .zip(&issued)
            .map(|(s, i)| (seq(*s), *i))
            .collect();
        let now = test["inputs"]["now"].as_u64().expect("now");
        let retention = Retention {
            min_age: 7 * DAY,
            min_count: 16,
            max_age: 30 * DAY,
        };
        let kept: Vec<u64> = retained_roots(&roots, now, retention)
            .iter()
            .map(|s| s.get())
            .collect();
        assert_eq!(kept, test_ints(test, "kept"), "{}", comment(test));
    }
}

fn ints(test: &serde_json::Value, key: &str) -> Vec<u64> {
    test["inputs"][key]
        .as_array()
        .expect("an array")
        .iter()
        .map(|v| v.as_u64().expect("an integer"))
        .collect()
}

fn test_ints(test: &serde_json::Value, key: &str) -> Vec<u64> {
    test[key]
        .as_array()
        .expect("an array")
        .iter()
        .map(|v| v.as_u64().expect("an integer"))
        .collect()
}

fn id(n: u32) -> ShardId {
    let mut bytes = [0x11u8; 32];
    bytes[..4].copy_from_slice(&n.to_be_bytes());
    ShardId::try_from_bytes(bytes).expect("non-zero")
}

struct Described {
    issued: BTreeMap<u64, u64>,
    referenced: BTreeMap<u64, BTreeSet<ShardId>>,
    broken: BTreeSet<u64>,
    list: Vec<Candidate>,
}

impl RootSource for Described {
    fn issued_at(&self, s: RootSeq) -> Result<u64, GcError> {
        Ok(self.issued[&s.get()])
    }
    fn referenced(&self, s: RootSeq) -> Result<BTreeSet<ShardId>, GcError> {
        if self.broken.contains(&s.get()) {
            return Err(GcError::Source("a node does not verify".into()));
        }
        Ok(self.referenced[&s.get()].clone())
    }
    fn candidates(&self, _: RootSeq) -> Result<Vec<Candidate>, GcError> {
        Ok(self.list.clone())
    }
}

fn numbers(text: &str) -> Vec<u32> {
    text.split(',')
        .filter(|part| !part.is_empty())
        .map(|part| part.parse().expect("a number"))
        .collect()
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table runner")]
fn the_sweep() {
    let set = VectorSet::load_exact(FILE, &counts());
    let dir = VaultDir::create(&scratch("tv20-sweep").join("v")).expect("creates");
    let lock = dir.lock_writer().expect("locks");
    for test in set.group("Sweep") {
        let mut source = Described {
            issued: BTreeMap::new(),
            referenced: BTreeMap::new(),
            broken: BTreeSet::new(),
            list: Vec::new(),
        };
        let backend = MemoryBackend::new();
        let mut newest = 0;
        for root in common::input_text(test, "roots").split(';') {
            let (head, shards) = root.split_once('=').expect("seq@days=shards");
            let (seq_text, days) = head.split_once('@').expect("seq@days");
            let broken = days.ends_with('!');
            let days: u64 = days.trim_end_matches('!').parse().expect("days");
            let n: u64 = seq_text.parse().expect("seq");
            newest = newest.max(n);
            source.issued.insert(n, NOW - days * DAY);
            source
                .referenced
                .insert(n, numbers(shards).into_iter().map(id).collect());
            if broken {
                source.broken.insert(n);
            }
            let _ = backend
                .put(&StoreKey::Root(seq(n)), b"root", PutMode::IfAbsent)
                .expect("puts");
            for shard in numbers(shards) {
                let _ = backend
                    .put(&StoreKey::Shard(id(shard)), b"s", PutMode::IfAbsent)
                    .expect("puts");
            }
        }
        for candidate in common::input_text(test, "candidates").split(',') {
            let parts: Vec<u64> = candidate
                .split('@')
                .map(|p| p.parse().expect("number"))
                .collect();
            source.list.push(Candidate {
                shard_id: id(u32::try_from(parts[0]).expect("shard")),
                marked_at_seq: parts[1],
                marked_at_time: NOW - parts[2] * DAY,
            });
            let _ = backend
                .put(
                    &StoreKey::Shard(id(u32::try_from(parts[0]).expect("shard"))),
                    b"s",
                    PutMode::IfAbsent,
                )
                .expect("puts");
        }
        let policy = GcPolicy {
            grace: test["inputs"]["graceDays"].as_u64().expect("grace") * DAY,
            ..GcPolicy::DEFAULT
        };
        let before: BTreeSet<StoreKey> = backend.files().keys().copied().collect();
        let out = sweep(&backend, &source, &dir, &lock, policy, NOW, seq(newest));
        let shards = |list: &[ShardId]| -> Vec<u32> {
            list.iter()
                .map(|s| u32::from_be_bytes(s.as_bytes()[..4].try_into().expect("4")))
                .collect()
        };
        let text = |key: &str| test[key].as_str().expect("output").to_owned();
        match (text("result").as_str(), out) {
            ("ok", Ok(out)) => {
                let mut deleted = shards(&out.deleted);
                deleted.sort_unstable();
                let mut referenced = shards(&out.referenced);
                referenced.sort_unstable();
                let mut remaining: Vec<u32> = out
                    .remaining
                    .iter()
                    .map(|c| u32::from_be_bytes(c.shard_id.as_bytes()[..4].try_into().expect("4")))
                    .collect();
                remaining.sort_unstable();
                assert_eq!(
                    deleted,
                    numbers(&text("deleted")),
                    "{}: deleted",
                    comment(test)
                );
                assert_eq!(
                    referenced,
                    numbers(&text("referenced")),
                    "{}: referenced",
                    comment(test)
                );
                assert_eq!(
                    remaining,
                    numbers(&text("remaining")),
                    "{}: remaining",
                    comment(test)
                );
                let after: BTreeSet<StoreKey> = backend.files().keys().copied().collect();
                let gone: usize = before.difference(&after).count();
                assert_eq!(
                    gone,
                    deleted.len(),
                    "{}: only the deleted shards are gone",
                    comment(test)
                );
            }
            ("refused", Err(GcError::Source(_))) => {
                let after: BTreeSet<StoreKey> = backend.files().keys().copied().collect();
                assert_eq!(before, after, "{}: nothing is deleted", comment(test));
            }
            (result, other) => panic!("{}: expected {result}, got {other:?}", comment(test)),
        }
    }
}

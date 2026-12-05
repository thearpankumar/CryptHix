//! Runs TV-20: store names, root retention and the sweep (FS-91, FS-92). The vector file is
//! written by the generator from the format spec alone.
#![cfg(target_os = "linux")]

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

fn counts() -> [(&'static str, usize); 9] {
    [
        ("Names", 24),
        ("NameValue", 7),
        ("Vault", 1),
        ("Crash", 1),
        ("Retention", 9),
        ("Sweep", 10),
        ("VaultFile", 1),
        ("LogNames", 14),
        ("SnapshotNames", 11),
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
        StoreKey::LogSegment(..) => "log-segment",
        StoreKey::LogKey => "log-key",
        StoreKey::Snapshot(_) => "snapshot",
        _ => "other",
    }
}

#[test]
fn names() {
    let set = VectorSet::load_exact(FILE, &counts());
    let dir = VaultDir::create(&scratch("tv20").join("v")).expect("creates");
    let backend = dir.backend();
    let tests = set
        .group("Names")
        .iter()
        .chain(set.group("LogNames"))
        .chain(set.group("SnapshotNames"));
    for test in tests {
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
            Some("log") => StorePrefix::Log,
            Some("snapshots") => StorePrefix::Snapshots,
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
    fn pinned(&self, _: RootSeq) -> Result<Vec<RootSeq>, GcError> {
        Ok(Vec::new())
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

// ----------------------------------------------------------------------------------------------
// The golden tiny vault and the crash of the commit on top of it

/// The files of the golden vault as `(store-relative path, bytes)`: the small files, then each
/// shard from its prefix, a run of zero fill and its suffix.
fn golden_files(test: &serde_json::Value) -> Vec<(String, Vec<u8>)> {
    let paths = common::input_text(test, "paths");
    let split = |joined: Vec<u8>, lens: Vec<u64>| -> Vec<Vec<u8>> {
        let mut rest = &joined[..];
        lens.iter()
            .map(|len| {
                let (head, tail) = rest.split_at(usize::try_from(*len).expect("small"));
                rest = tail;
                head.to_vec()
            })
            .collect()
    };
    let small = split(common::input(test, "files"), ints(test, "fileLens"));
    let prefixes = split(
        common::input(test, "shardPrefixes"),
        ints(test, "shardPrefixLens"),
    );
    let suffixes = split(
        common::input(test, "shardSuffixes"),
        ints(test, "shardSuffixLens"),
    );
    let zeros = ints(test, "shardFills");
    let mut found: Vec<(String, Vec<u8>)> = Vec::new();
    for (index, path) in paths.split('\n').enumerate() {
        let bytes = if index < small.len() {
            small[index].clone()
        } else {
            let shard = index - small.len();
            [
                prefixes[shard].clone(),
                vec![0u8; usize::try_from(zeros[shard]).expect("small")],
                suffixes[shard].clone(),
            ]
            .concat()
        };
        found.push((path.to_owned(), bytes));
    }
    found
}

/// Everything a reader does with the golden vault, through `backend`: the files open, each is
/// at the name that carries its own value, root `seq` verifies against them and its four trees
/// and every pack it names read whole. Returns the shards the walk names.
fn open_golden(
    backend: &dyn Backend,
    test: &serde_json::Value,
    seq: u64,
) -> Result<BTreeSet<ShardId>, String> {
    open_golden_with(backend, test, seq, (0, 0, 2), None)
}

/// [`open_golden`] for a vault whose trees hold `entries` (index, key table, location tree),
/// and, if `file` names a path, whose file at that path is read whole, every check of a read
/// passing, and compared with `plaintext`.
#[allow(
    clippy::too_many_lines,
    reason = "one reader, every step of opening a vault"
)]
fn open_golden_with(
    backend: &dyn Backend,
    test: &serde_json::Value,
    seq: u64,
    entries: (u64, u64, u64),
    file: Option<(&str, &[u8])>,
) -> Result<BTreeSet<ShardId>, String> {
    use crypthix_core::read::{TreeRoots, VaultReader, WalkLimits, referenced_shards};
    use crypthix_core::root::{
        ActiveEpoch, LastAccepted, ParsedRoot, RootInputs, VerifiedCertificate, VerifiedDeviceSet,
    };
    use crypthix_core::table::{EpochKeyring, EpochKeys};
    use crypthix_core::trust::ConfigFile;
    use crypthix_crypto::hash::{self, Hash32};
    use crypthix_crypto::key::KdfKey;
    use crypthix_crypto::label::HashLabel;
    use crypthix_types::backend::{ByteRange, ReadMode};
    use crypthix_types::id::{Epoch, VaultId};

    let fail = |what: &str, error: &dyn std::fmt::Debug| format!("{what}: {error:?}");
    let read = |key: &StoreKey| {
        backend
            .get(key, ByteRange::prefix(1 << 20), ReadMode::Uncached)
            .map_err(|error| fail("read", &error))
    };
    let vault = VaultId::try_from_bytes(common::input(test, "vaultId").try_into().expect("16"))
        .expect("non-zero");
    let epoch = Epoch::try_new(u32::try_from(common::int(test, "epoch")).expect("small"))
        .expect("non-zero");
    let kek = KdfKey::from_bytes(common::input(test, "kek").try_into().expect("32")).expect("kek");
    let config_file = read(
        &StoreKey::parse("configs/1.chx")
            .expect("name")
            .expect("known"),
    )?;
    let config = ConfigFile::open(&config_file, &vault, None).map_err(|e| fail("config", &e))?;
    config
        .check_name(crypthix_types::id::ConfigSeq::try_new(1).expect("non-zero"))
        .map_err(|e| fail("config name", &e))?;
    let set_file = read(
        &StoreKey::parse("devices/set-1.chx")
            .expect("name")
            .expect("known"),
    )?;
    let set = VerifiedDeviceSet::open(&set_file, config.master_pk(), &vault)
        .map_err(|e| fail("device set", &e))?;
    set.check_name(crypthix_types::id::DeviceSetSeq::try_new(1).expect("non-zero"))
        .map_err(|e| fail("device set name", &e))?;
    let device = set.facts().devices[0].device_id;
    let certificate_name = StoreKey::DeviceCertificate(device);
    let certificate_file = read(&certificate_name)?;
    let certificate = VerifiedCertificate::open(&certificate_file, config.master_pk(), &vault)
        .map_err(|e| fail("certificate", &e))?;
    certificate
        .check_name(&device)
        .map_err(|e| fail("certificate name", &e))?;
    assert_eq!(
        certificate_name.to_string(),
        format!("devices/{}.chx", hex_of(device.as_bytes()))
    );
    let epoch_file = read(&StoreKey::Epoch(epoch))?;
    let epoch_hash = hash::hash(HashLabel::File, &epoch_file);
    if epoch_hash.as_bytes() != &common::input(test, "epochFileHash")[..] {
        return Err("the epoch file is not the one the root names".to_owned());
    }
    let active = ActiveEpoch::from_verified(
        epoch,
        Hash32::try_from_bytes(*epoch_hash.as_bytes()).expect("non-zero"),
        &kek,
    );
    let root_name = StoreKey::Root(RootSeq::try_new(seq).expect("non-zero"));
    let root_file = read(&root_name)?;
    let certificates = [certificate];
    let inputs = RootInputs {
        config: config.verified(),
        device_set: &set,
        certificates: &certificates,
        active_epoch: &active,
    };
    let root = ParsedRoot::parse(&root_file, config.verified())
        .map_err(|e| fail("parse", &e))?
        .verify(&inputs, &LastAccepted::Nothing)
        .map_err(|e| fail("verify", &e))?;
    root.check_name(RootSeq::try_new(seq).expect("non-zero"))
        .map_err(|e| fail("root name", &e))?;
    let opened = root.open(&active).map_err(|e| fail("open", &e))?;
    opened
        .check_epoch_file(epoch, &epoch_hash)
        .map_err(|e| fail("epoch file", &e))?;
    let mut ring = EpochKeyring::new(vault);
    ring.insert(EpochKeys::derive(&kek, vault, epoch).expect("derives"))
        .map_err(|e| fail("ring", &e))?;
    let reader = VaultReader::open(
        backend,
        &ring,
        TreeRoots::from(&opened),
        ReadMode::Uncached,
        None,
    )
    .map_err(|e| fail("reader", &e))?;
    let counts = reader.verify_trees().map_err(|e| fail("trees", &e))?;
    assert_eq!(
        (counts.index, counts.key_table, counts.location),
        entries,
        "the entries of the trees"
    );
    if let Some((path, expected)) = file {
        read_file(&reader, &certificates[0], &vault, path, expected)?;
    }
    // The walk opens every manifest, so it needs the device that signed them.
    let signers = [certificates[0]
        .manifest_signer(&vault)
        .map_err(|e| fail("signer", &e))?];
    referenced_shards(backend, &ring, &opened, &signers, WalkLimits::DEFAULT)
        .map_err(|e| fail("walk", &e))
}

/// Reads the file at `path` whole through the real read code (the index entry, the DEK, the
/// manifest, its signature and Merkle root, every data blob, the plaintext MAC) and compares it
/// with `expected`.
fn read_file(
    reader: &crypthix_core::read::VaultReader<'_>,
    certificate: &crypthix_core::root::VerifiedCertificate,
    vault: &crypthix_types::id::VaultId,
    path: &str,
    expected: &[u8],
) -> Result<(), String> {
    use crypthix_core::index::EntryKind;

    let fail = |what: &str, error: &dyn std::fmt::Debug| format!("{what}: {error:?}");
    let entry = reader
        .entry(path.as_bytes())
        .map_err(|e| fail("entry", &e))?
        .ok_or_else(|| "no entry at the path".to_owned())?;
    let EntryKind::File(file) = entry.kind() else {
        return Err("the entry is not a file".to_owned());
    };
    let signers = [certificate
        .manifest_signer(vault)
        .map_err(|e| fail("signer", &e))?];
    let mut read = reader
        .open_file(file, &signers)
        .map_err(|e| fail("open", &e))?;
    let mut got = Vec::new();
    while let Some(chunk) = read.next_chunk().map_err(|e| fail("chunk", &e))? {
        got.extend_from_slice(chunk.as_slice());
    }
    let complete = read.finish().map_err(|e| fail("finish", &e))?;
    if got != expected || complete.plaintext_len != expected.len() as u64 {
        return Err("the plaintext is not the one written".to_owned());
    }
    Ok(())
}

fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn shard_set(test: &serde_json::Value) -> BTreeSet<ShardId> {
    common::output(test, "shardIds")
        .chunks(32)
        .map(|id| ShardId::try_from_bytes(id.try_into().expect("32")).expect("non-zero"))
        .collect()
}

#[test]
fn the_golden_tiny_vault_opens_end_to_end_through_the_local_backend() {
    let set = VectorSet::load_exact(FILE, &counts());
    let test = &set.group("Vault")[0];
    let dir = VaultDir::create(&scratch("tv20-golden").join("v")).expect("creates");
    for (path, bytes) in golden_files(test) {
        let full = dir.path().join("store").join(&path);
        std::fs::create_dir_all(full.parent().expect("a folder")).expect("folder");
        std::fs::write(&full, bytes).expect("writes");
    }
    let backend = dir.backend();
    // Every name of the store is canonical and in its place (FS-92): listing finds no odd name.
    let mut names = BTreeSet::new();
    for prefix in [
        StorePrefix::Configs,
        StorePrefix::Roots,
        StorePrefix::Keys,
        StorePrefix::Devices,
        StorePrefix::Shards,
    ] {
        backend
            .list(prefix, &mut |entry| {
                match entry {
                    ListEntry::File { key, .. } => {
                        names.insert(key.to_string());
                    }
                    other => panic!("a name that is not canonical: {other:?}"),
                }
                ControlFlow::Continue(())
            })
            .expect("lists");
    }
    let planted: BTreeSet<String> = golden_files(test)
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(names, planted);
    let walked = open_golden(&backend, test, 1).expect("the golden vault opens");
    assert_eq!(walked, shard_set(test), "the walk names both packs");
    assert_eq!(test["rootSeq"].as_u64(), Some(1));
}

#[test]
fn a_crash_at_every_step_of_the_next_root_leaves_the_previous_root_valid() {
    use common::sim_fs::{IMAGES, SimFs};
    use crypthix_store::LocalBackend;
    use crypthix_types::backend::{ByteRange, ReadMode};
    let set = VectorSet::load_exact(FILE, &counts());
    let test = &set.group("Crash")[0];
    let files = golden_files(test);
    let root_two_key = StoreKey::parse(common::input_text(test, "rootTwoPath"))
        .expect("name")
        .expect("known");
    let root_two = common::input(test, "rootTwo");
    let planted = || {
        let fs = SimFs::with_layout();
        for (path, bytes) in &files {
            fs.plant(&format!("store/{path}"), bytes);
        }
        fs
    };
    let dry = LocalBackend::new(planted());
    let start = dry.fs().ops();
    assert_eq!(
        dry.put(&root_two_key, &root_two, PutMode::IfAbsent),
        Ok(crypthix_types::backend::PutOutcome::Created)
    );
    let steps = dry.fs().ops() - start;
    assert!(
        steps >= 4,
        "a temporary file, its fsync, a link and a folder fsync"
    );
    for crash in 0..=steps {
        let fs = planted();
        fs.crash_after(crash);
        let backend = LocalBackend::new(fs);
        let _ = backend.put(&root_two_key, &root_two, PutMode::IfAbsent);
        for image in IMAGES {
            let restarted = LocalBackend::new(backend.fs().image(image));
            open_golden(&restarted, test, 1)
                .unwrap_or_else(|error| panic!("crash {crash}, {image:?}: root 1: {error}"));
            match restarted.get(
                &root_two_key,
                ByteRange::prefix(1 << 20),
                ReadMode::Uncached,
            ) {
                Err(crypthix_types::backend::BackendError::NotFound) => {}
                Ok(bytes) => {
                    assert_eq!(bytes, root_two, "crash {crash}, {image:?}: a torn root");
                    open_golden(&restarted, test, 2).unwrap_or_else(|error| {
                        panic!(
                            "crash {crash}, {image:?}: root 2 is there but does not open: {error}"
                        )
                    });
                }
                Err(error) => panic!("crash {crash}, {image:?}: {error:?}"),
            }
        }
    }
}

#[test]
fn a_changed_byte_in_any_file_of_the_golden_vault_stops_the_reader() {
    // Every file of the vault is checked by something: the config and certificate by their
    // signatures, the device set by the master key's, the root by the device's and its hash
    // chain, the epoch file by the hash the root names, a shard by its name (FS-63).
    use common::sim_fs::SimFs;
    use crypthix_store::LocalBackend;
    let set = VectorSet::load_exact(FILE, &counts());
    let test = &set.group("Vault")[0];
    let files = golden_files(test);
    for (target, (path, bytes)) in files.iter().enumerate() {
        for at in [20, bytes.len() / 2, bytes.len() - 1] {
            let fs = SimFs::with_layout();
            for (index, (name, original)) in files.iter().enumerate() {
                let mut copy = original.clone();
                if index == target {
                    copy[at] ^= 1;
                }
                fs.plant(&format!("store/{name}"), &copy);
            }
            let backend = LocalBackend::new(fs);
            assert!(
                open_golden(&backend, test, 1).is_err(),
                "{path}: byte {at} changed and the vault still opens"
            );
        }
    }
}

#[test]
fn the_golden_vault_with_a_file_reads_the_file_end_to_end_through_the_local_backend() {
    let set = VectorSet::load_exact(FILE, &counts());
    let test = &set.group("VaultFile")[0];
    let dir = VaultDir::create(&scratch("tv20-golden-file").join("v")).expect("creates");
    for (path, bytes) in golden_files(test) {
        let full = dir.path().join("store").join(&path);
        std::fs::create_dir_all(full.parent().expect("a folder")).expect("folder");
        std::fs::write(&full, bytes).expect("writes");
    }
    let backend = dir.backend();
    let plaintext = common::output(test, "plaintext");
    let path = common::input_text(test, "filePath");
    assert_eq!(plaintext.len(), 1_400, "two chunks of 1,000 and 400 bytes");
    let walked = open_golden_with(&backend, test, 1, (1, 1, 5), Some((path, &plaintext)))
        .expect("the golden vault with a file opens and its file reads");
    assert_eq!(walked, shard_set(test), "the walk names the three packs");
    assert_eq!(walked.len(), 3);
    assert_eq!(test["rootSeq"].as_u64(), Some(1));
    // The file is the one the vector says: another plaintext is refused.
    let mut other = plaintext;
    other[0] ^= 1;
    assert!(
        open_golden_with(&backend, test, 1, (1, 1, 5), Some((path, &other))).is_err(),
        "a plaintext that is not the file's is not accepted"
    );
}

#[test]
fn a_changed_byte_in_any_file_of_the_golden_vault_with_a_file_stops_the_reader() {
    // The data pack, the manifest's pack and every other file is checked by something on the
    // way to the file: the shard by its name, the manifest by its hash, signature and Merkle
    // root, each chunk by its hash and AEAD and keyed ID, the plaintext by its MAC.
    use common::sim_fs::SimFs;
    use crypthix_store::LocalBackend;
    let set = VectorSet::load_exact(FILE, &counts());
    let test = &set.group("VaultFile")[0];
    let files = golden_files(test);
    let plaintext = common::output(test, "plaintext");
    let path = common::input_text(test, "filePath");
    for (target, (name, bytes)) in files.iter().enumerate() {
        for at in [20, bytes.len() / 2, bytes.len() - 1] {
            let fs = SimFs::with_layout();
            for (index, (file_name, original)) in files.iter().enumerate() {
                let mut copy = original.clone();
                if index == target {
                    copy[at] ^= 1;
                }
                fs.plant(&format!("store/{file_name}"), &copy);
            }
            let backend = LocalBackend::new(fs);
            assert!(
                open_golden_with(&backend, test, 1, (1, 1, 5), Some((path, &plaintext))).is_err(),
                "{name}: byte {at} changed and the file still reads"
            );
        }
    }
}

//! Making, unlocking and rotating a vault's keys through the `Backend` trait (FS-31 to FS-39).
//! Each vault costs Argon2id at its 256 MiB floor, so these run with `--ignored`.

use std::io::Write;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};

use crypthix_crypto::argon2id::KdfParams;
use crypthix_crypto::key::Passphrase;
use crypthix_crypto::key_provider::MISSING_KEY;
use crypthix_keys::{
    CreateParams, Credential, KeysError, NewVault, Unlocked, create_vault, rotate_root,
};
use crypthix_testkit::MemoryBackend;
use crypthix_types::backend::{
    Backend, BackendError, ByteRange, Capabilities, DeleteOutcome, ListEntry, ObjectMeta, PutMode,
    PutOutcome, ReadMode,
};
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{Epoch, KeyringGen, ShareSetVersion};
use crypthix_types::store_key::{StoreKey, StorePrefix};

/// `unlock` with no record of earlier slots.
fn unlock(
    backend: &dyn Backend,
    vault_id: &crypthix_types::id::VaultId,
    root_commit: &crypthix_crypto::hash::Hash32,
    credential: &Credential<'_>,
) -> Result<Unlocked, KeysError> {
    crypthix_keys::unlock(
        backend,
        vault_id,
        root_commit,
        credential,
        &crypthix_keys::UnlockHints::default(),
    )
}

fn passphrase(text: &str) -> Passphrase {
    Passphrase::new_normalized(text.to_owned()).expect("buffer")
}

fn params(passphrase: &Passphrase, epoch: u32, generation: u32) -> CreateParams<'_> {
    CreateParams {
        passphrase,
        kdf: KdfParams::new(262_144, 3, 1).expect("floor"),
        created_at: 1_700_000_000,
        epoch: Epoch::try_new(epoch).expect("epoch"),
        keyring_gen: KeyringGen::try_new(generation).expect("gen"),
        share_set_version: ShareSetVersion::try_new(1).expect("version"),
    }
}

fn sheet(vault: &NewVault) -> String {
    String::from_utf8(vault.recovery_sheet.as_slice().to_vec()).expect("utf8")
}

#[test]
#[ignore = "slow: Argon2id at its 256 MiB floor, several times"]
fn a_new_vault_opens_with_its_passphrase_and_with_its_recovery_sheet_and_not_otherwise() {
    let backend = MemoryBackend::new();
    let pass = passphrase("correct horse battery staple");
    let made = create_vault(&backend, &params(&pass, 1, 1)).expect("creates");
    let files = backend.files();
    assert_eq!(
        files.len(),
        5,
        "signing key, log key, slot, keyring and epoch file"
    );
    assert!(files.contains_key(&StoreKey::VaultSigningKey));
    assert!(files.contains_key(&StoreKey::LogKey));

    let id = made.unlocked.vault_id;
    let by_pass = unlock(
        &backend,
        &id,
        &made.root_commit,
        &Credential::Passphrase(&pass),
    )
    .expect("passphrase");
    let text = sheet(&made);
    assert_eq!(text.split(' ').count(), 47);
    let by_sheet = unlock(
        &backend,
        &id,
        &made.root_commit,
        &Credential::Recovery(&text),
    )
    .expect("sheet");
    for opened in [&by_pass, &by_sheet] {
        assert_eq!(
            opened.master.verifying_key(),
            made.unlocked.master.verifying_key()
        );
        assert_eq!(
            (opened.active_epoch, opened.keyring_gen),
            (made.unlocked.active_epoch, made.unlocked.keyring_gen)
        );
        assert_eq!(
            opened.root.root_commit(&id).expect("commit"),
            made.unlocked.root.root_commit(&id).expect("commit")
        );
    }

    let wrong = passphrase("correct horse battery stapl");
    assert_eq!(
        unlock(
            &backend,
            &id,
            &made.root_commit,
            &Credential::Passphrase(&wrong)
        )
        .map(|_| ()),
        Err(KeysError::Format(FormatError::Decrypt))
    );
    let other = create_vault(&MemoryBackend::new(), &params(&pass, 1, 1)).expect("other vault");
    assert_eq!(
        unlock(
            &backend,
            &id,
            &made.root_commit,
            &Credential::Recovery(&sheet(&other))
        )
        .map(|_| ()),
        Err(KeysError::Format(FormatError::Checksum)),
        "another vault's sheet"
    );
    assert_eq!(
        unlock(
            &backend,
            &id,
            &other.root_commit,
            &Credential::Passphrase(&pass)
        )
        .map(|_| ()),
        Err(KeysError::Format(FormatError::RootCommit)),
        "a root that does not match the config's commitment"
    );
    let empty = MemoryBackend::new();
    assert_eq!(
        unlock(
            &empty,
            &id,
            &made.root_commit,
            &Credential::Passphrase(&pass)
        )
        .map(|_| ()),
        Err(KeysError::Format(FormatError::MissingKey)),
        "no slot"
    );
}

/// Counts what a rotation reads and writes, by kind.
struct Counting<'a> {
    inner: &'a MemoryBackend,
    puts: AtomicUsize,
    put_bytes: AtomicUsize,
    shard_reads: AtomicUsize,
    lists: AtomicUsize,
}

impl Backend for Counting<'_> {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    fn get(
        &self,
        key: &StoreKey,
        range: ByteRange,
        read: ReadMode,
    ) -> Result<Vec<u8>, BackendError> {
        if matches!(key, StoreKey::Shard(_)) {
            self.shard_reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get(key, range, read)
    }
    fn stat(&self, key: &StoreKey) -> Result<Option<ObjectMeta>, BackendError> {
        self.inner.stat(key)
    }
    fn put(&self, key: &StoreKey, bytes: &[u8], mode: PutMode) -> Result<PutOutcome, BackendError> {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.put_bytes.fetch_add(bytes.len(), Ordering::SeqCst);
        self.inner.put(key, bytes, mode)
    }
    fn list(
        &self,
        prefix: StorePrefix,
        visit: &mut dyn FnMut(ListEntry) -> ControlFlow<()>,
    ) -> Result<(), BackendError> {
        if prefix == StorePrefix::Shards {
            self.lists.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.list(prefix, visit)
    }
    fn delete(&self, key: &StoreKey) -> Result<DeleteOutcome, BackendError> {
        self.inner.delete(key)
    }
}

#[allow(clippy::too_many_arguments, reason = "a test helper over two vaults")]
fn old_credentials_open_nothing_of_the_new_vault(
    old_backend: &MemoryBackend,
    new_backend: &MemoryBackend,
    old: &NewVault,
    rotated: &NewVault,
    old_pass: &Passphrase,
    new_pass: &Passphrase,
) {
    let (old_id, new_id) = (old.unlocked.vault_id, rotated.unlocked.vault_id);
    // The new vault opens with its own credentials.
    assert!(
        unlock(
            new_backend,
            &new_id,
            &rotated.root_commit,
            &Credential::Passphrase(new_pass)
        )
        .is_ok()
    );
    assert!(
        unlock(
            new_backend,
            &new_id,
            &rotated.root_commit,
            &Credential::Recovery(&sheet(rotated))
        )
        .is_ok()
    );
    // The old sheet and the old passphrase open nothing of it.
    assert_eq!(
        unlock(
            new_backend,
            &new_id,
            &rotated.root_commit,
            &Credential::Recovery(&sheet(old))
        )
        .map(|_| ()),
        Err(KeysError::Format(FormatError::Checksum))
    );
    assert_eq!(
        unlock(
            new_backend,
            &new_id,
            &rotated.root_commit,
            &Credential::Passphrase(old_pass)
        )
        .map(|_| ()),
        Err(KeysError::Format(FormatError::Decrypt))
    );
    // The old root does not open the new vault's keyring files, nor the new root the old ones.
    assert_eq!(
        unlock(
            new_backend,
            &new_id,
            &old.root_commit,
            &Credential::Passphrase(new_pass)
        )
        .map(|_| ()),
        Err(KeysError::Format(FormatError::RootCommit))
    );
    assert_eq!(
        unlock(
            old_backend,
            &old_id,
            &old.root_commit,
            &Credential::Passphrase(new_pass)
        )
        .map(|_| ()),
        Err(KeysError::Format(FormatError::Decrypt))
    );
    // The old vault is untouched until the re-seal that FS-39 step 3 asks of E7 is done.
    assert!(
        unlock(
            old_backend,
            &old_id,
            &old.root_commit,
            &Credential::Recovery(&sheet(old))
        )
        .is_ok()
    );
}

#[test]
#[ignore = "slow: Argon2id at its 256 MiB floor, several times"]
fn rotation_gives_a_vault_that_opens_with_the_new_root_and_not_the_old() {
    let old_backend = MemoryBackend::new();
    let old_pass = passphrase("the old passphrase is long");
    let old = create_vault(&old_backend, &params(&old_pass, 1, 1)).expect("creates");
    let new_backend = MemoryBackend::new();
    let new_pass = passphrase("a brand new passphrase");
    let rotated =
        rotate_root(&new_backend, &old.unlocked, &params(&new_pass, 9, 9)).expect("rotates");
    let (old_id, new_id) = (old.unlocked.vault_id, rotated.unlocked.vault_id);
    assert_ne!(
        old_id, new_id,
        "a new master key, so a new vault_id (FS-39 step 2)"
    );
    assert_ne!(
        old.unlocked.master.verifying_key(),
        rotated.unlocked.master.verifying_key()
    );
    assert_eq!(
        rotated.unlocked.active_epoch,
        Epoch::try_new(2).expect("epoch"),
        "the next epoch"
    );
    assert_eq!(
        rotated.unlocked.keyring_gen,
        KeyringGen::try_new(2).expect("gen"),
        "the next keyring generation"
    );
    assert_ne!(old.root_commit, rotated.root_commit);
    assert_ne!(old.share_set_id, rotated.share_set_id);

    old_credentials_open_nothing_of_the_new_vault(
        &old_backend,
        &new_backend,
        &old,
        &rotated,
        &old_pass,
        &new_pass,
    );
    // No KEK of the new epoch is the old one (FS-33), and the old epoch is not in the new vault.
    let epoch = |n: u32| Epoch::try_new(n).expect("epoch");
    let old_kek = old
        .unlocked
        .keys
        .epoch_kek(epoch(1))
        .expect("held")
        .to_bytes();
    let new_kek = rotated
        .unlocked
        .keys
        .epoch_kek(epoch(2))
        .expect("held")
        .to_bytes();
    assert_ne!(old_kek, new_kek);
    assert_eq!(
        rotated
            .unlocked
            .keys
            .epoch_kek(epoch(1))
            .expect_err("not held"),
        MISSING_KEY
    );
}

#[test]
#[ignore = "slow: Argon2id, and a store of 1,000,000 shard files"]
fn rotation_reads_and_writes_the_same_whatever_the_size_of_the_vault() {
    let measure = |objects: usize| {
        let backend = MemoryBackend::new();
        let pass = passphrase("a long enough passphrase");
        let old = create_vault(&backend, &params(&pass, 1, 1)).expect("creates");
        for n in 0..objects {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(n as u64 + 1).to_be_bytes());
            let key = StoreKey::Shard(crypthix_types::id::ShardId::try_from_bytes(id).expect("id"));
            let _created = backend.put(&key, b"x", PutMode::IfAbsent).expect("put");
        }
        let started = std::time::Instant::now();
        let new_backend = MemoryBackend::new();
        let counting_new = Counting {
            inner: &new_backend,
            puts: AtomicUsize::new(0),
            put_bytes: AtomicUsize::new(0),
            shard_reads: AtomicUsize::new(0),
            lists: AtomicUsize::new(0),
        };
        let new_pass = passphrase("another long passphrase");
        rotate_root(&counting_new, &old.unlocked, &params(&new_pass, 2, 2)).expect("rotates");
        let elapsed = started.elapsed();
        // `rotate_root` is given no backend of the old vault, so it cannot read a shard of it;
        // the new store sees only the five key files.
        assert_eq!(counting_new.shard_reads.load(Ordering::SeqCst), 0);
        assert_eq!(counting_new.lists.load(Ordering::SeqCst), 0);
        (
            counting_new.puts.load(Ordering::SeqCst),
            counting_new.put_bytes.load(Ordering::SeqCst),
            elapsed,
        )
    };
    let (small_puts, small_bytes, small_time) = measure(1_000);
    let (large_puts, large_bytes, large_time) = measure(1_000_000);
    writeln!(
        std::io::stdout(),

        "rotation of a vault of 1,000 and of 1,000,000 shards: {small_puts} and {large_puts} writes, {small_bytes} and {large_bytes} bytes, {small_time:?} and {large_time:?}"
    ).expect("stdout");
    assert_eq!(
        small_puts, 5,
        "signing key, log key, slot, keyring and epoch file"
    );
    assert_eq!(large_puts, small_puts, "the number of writes");
    let (low, high) = (small_bytes * 9 / 10, small_bytes * 11 / 10);
    assert!(
        (low..=high).contains(&large_bytes),
        "bytes written: {small_bytes} and {large_bytes}"
    );
    // Argon2id dominates and is the same; the vault's size adds nothing to speak of.
    assert!(
        large_time.as_secs_f64() < small_time.as_secs_f64() * 1.5 + 0.5,
        "{small_time:?} and {large_time:?}"
    );
}

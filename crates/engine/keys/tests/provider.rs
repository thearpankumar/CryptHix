//! `VaultKeyProvider`: a lookup is the key or `MissingKey`, never a stand-in (FS-30, rule 5).

use std::cell::Cell;

use crypthix_core::table::EpochKeys;
use crypthix_crypto::key::{KdfKey, KeyError};
use crypthix_crypto::key_provider::{KeyProvider, MISSING_KEY};
use crypthix_keys::{DekWrap, VaultKeyProvider, VaultKeys, WrapSource, wrap_dek, wrap_pack_key};
use crypthix_types::backend::BackendError;
use crypthix_types::format_error::FormatError;
use crypthix_types::id::{DekId, Epoch, ObjectId, PackId, VaultId};

fn vault() -> VaultId {
    VaultId::try_from_bytes([7; 16]).expect("id")
}

fn epoch(value: u32) -> Epoch {
    Epoch::try_new(value).expect("epoch")
}

fn object(value: u8) -> ObjectId {
    ObjectId::try_from_bytes([value; 16]).expect("id")
}

fn dek_id(value: u8) -> DekId {
    DekId::try_from_bytes([value; 16]).expect("id")
}

fn pack(value: u8) -> PackId {
    PackId::try_from_bytes([value; 16]).expect("id")
}

fn kek(value: u8) -> KdfKey {
    KdfKey::from_bytes([value; 32]).expect("kek")
}

/// A key table and pack table that answer from what the test gives them.
struct Source {
    deks: Vec<(ObjectId, DekId, DekWrap)>,
    packs: Vec<(PackId, Epoch, [u8; 104])>,
    reads: Cell<usize>,
    fail: bool,
}

impl Source {
    fn new(deks: Vec<(ObjectId, DekId, DekWrap)>, packs: Vec<(PackId, Epoch, [u8; 104])>) -> Self {
        Self {
            deks,
            packs,
            reads: Cell::new(0),
            fail: false,
        }
    }
}

impl WrapSource for Source {
    fn dek_wrap(&self, object_id: &ObjectId, dek_id: &DekId) -> Result<Option<DekWrap>, KeyError> {
        self.reads.set(self.reads.get() + 1);
        if self.fail {
            return Err(KeyError::Backend(BackendError::Unavailable));
        }
        Ok(self
            .deks
            .iter()
            .find(|(o, d, _)| o == object_id && d == dek_id)
            .map(|(_, _, wrap)| *wrap))
    }

    fn pack_key_wrap(&self, pack_id: &PackId) -> Result<Option<(Epoch, [u8; 104])>, KeyError> {
        self.reads.set(self.reads.get() + 1);
        if self.fail {
            return Err(KeyError::Backend(BackendError::Unavailable));
        }
        Ok(self
            .packs
            .iter()
            .find(|(p, _, _)| p == pack_id)
            .map(|(_, e, w)| (*e, *w)))
    }
}

fn keys_with(epoch_number: u32, kek_byte: u8) -> VaultKeys {
    let mut keys = VaultKeys::new(vault());
    keys.insert(epoch(epoch_number), kek(kek_byte));
    keys
}

fn dek_wrap_of(n: u8, salt: [u8; 32]) -> (ObjectId, DekId, DekWrap) {
    let dek = kek(n + 100);
    let wrap = wrap_dek(
        &kek(5),
        &vault(),
        epoch(2),
        &object(n),
        &dek_id(n),
        &salt,
        &dek,
    )
    .expect("wraps");
    (
        object(n),
        dek_id(n),
        DekWrap {
            dek_salt: salt,
            wrap_epoch: epoch(2),
            wrap,
        },
    )
}

fn fixture(objects: u8) -> VaultKeyProvider<Source> {
    let deks = (1..=objects).map(|n| dek_wrap_of(n, [n; 32])).collect();
    let pack_wrap = wrap_pack_key(&kek(5), &vault(), epoch(2), &pack(1), &kek(77)).expect("wraps");
    let source = Source::new(deks, vec![(pack(1), epoch(2), pack_wrap)]);
    VaultKeyProvider::with_cache_limits(keys_with(2, 5), source, 2, 1)
}

#[test]
fn an_epoch_lookup_is_the_key_or_missing_key() {
    let provider = fixture(1);
    assert_eq!(
        provider.epoch_kek(epoch(2)).expect("held").to_bytes(),
        [5; 32]
    );
    for missing in [1, 3, u32::MAX] {
        assert_eq!(
            provider.epoch_kek(epoch(missing)).expect_err("miss"),
            MISSING_KEY
        );
    }
}

#[test]
fn a_dek_lookup_is_the_key_with_its_salt_or_missing_key() {
    let provider = fixture(2);
    let dek = provider.dek(&object(1), &dek_id(1)).expect("found");
    assert_eq!((dek.key.to_bytes(), dek.salt), ([101; 32], [1; 32]));
    assert_eq!(
        provider.dek(&object(9), &dek_id(9)).expect_err("no entry"),
        MISSING_KEY
    );
    assert_eq!(
        provider.dek(&object(1), &dek_id(2)).expect_err("other id"),
        MISSING_KEY
    );
}

#[test]
fn a_wrap_under_an_epoch_that_is_not_held_is_missing_not_a_stand_in() {
    let wrap = wrap_dek(
        &kek(6),
        &vault(),
        epoch(1),
        &object(1),
        &dek_id(1),
        &[1; 32],
        &kek(1),
    )
    .expect("wraps");
    let source = Source::new(
        vec![(
            object(1),
            dek_id(1),
            DekWrap {
                dek_salt: [1; 32],
                wrap_epoch: epoch(1),
                wrap,
            },
        )],
        vec![],
    );
    let provider = VaultKeyProvider::new(keys_with(2, 5), source);
    assert_eq!(
        provider
            .dek(&object(1), &dek_id(1))
            .expect_err("no KEK of epoch 1"),
        MISSING_KEY
    );
}

#[test]
fn a_wrap_that_does_not_open_is_decrypt_and_never_missing() {
    let (_, _, good) = dek_wrap_of(2, [2; 32]);
    let mut flipped = good;
    flipped.wrap[103] ^= 1;
    let source = Source::new(
        vec![
            (object(1), dek_id(1), good),
            (object(2), dek_id(2), flipped),
            (
                object(3),
                dek_id(3),
                DekWrap {
                    dek_salt: [9; 32],
                    ..good
                },
            ),
        ],
        vec![],
    );
    let provider = VaultKeyProvider::new(keys_with(2, 5), source);
    let decrypt = KeyError::Format(FormatError::Decrypt);
    assert_eq!(
        provider
            .dek(&object(1), &dek_id(1))
            .expect_err("other object"),
        decrypt
    );
    assert_eq!(
        provider.dek(&object(2), &dek_id(2)).expect_err("flipped"),
        decrypt
    );
    assert_eq!(
        provider
            .dek(&object(3), &dek_id(3))
            .expect_err("other salt"),
        decrypt
    );
    assert_eq!(provider.cached(), (0, 0), "nothing that failed is cached");
}

#[test]
fn a_failing_source_is_its_own_error_neither_missing_nor_tampering() {
    let mut source = Source::new(vec![], vec![]);
    source.fail = true;
    let provider = VaultKeyProvider::new(keys_with(2, 5), source);
    let backend = KeyError::Backend(BackendError::Unavailable);
    assert_eq!(
        provider.dek(&object(1), &dek_id(1)).expect_err("fails"),
        backend
    );
    assert_eq!(provider.pack_key(&pack(1)).expect_err("fails"), backend);
    for error in [backend, MISSING_KEY] {
        assert_ne!(error, KeyError::Format(FormatError::Decrypt));
    }
    assert_ne!(backend, MISSING_KEY);
    assert_eq!(provider.cached(), (0, 0));
}

#[test]
fn a_cached_key_answers_only_for_its_own_root() {
    let provider = fixture(2);
    let read = |provider: &VaultKeyProvider<Source>, n: u8| {
        provider
            .dek(&object(n), &dek_id(n))
            .map(|dek| dek.key.to_bytes())
    };
    assert_eq!(read(&provider, 1), Ok([101; 32]));
    assert_eq!(
        provider.pack_key(&pack(1)).expect("found").to_bytes(),
        [77; 32]
    );
    assert_eq!(provider.cached(), (1, 1));
    // The next root's key table lists no object 1 and no pack 1, lists object 2 under another
    // wrap, and the pack under another epoch: the old answers must not survive the move.
    let moved = Source::new(vec![dek_wrap_of(2, [9; 32])], vec![]);
    let provider = provider.with_source(moved);
    assert_eq!(provider.cached(), (0, 0), "the caches start empty");
    assert_eq!(read(&provider, 1), Err(MISSING_KEY), "the entry is gone");
    assert_eq!(provider.pack_key(&pack(1)).expect_err("gone"), MISSING_KEY);
    assert_eq!(
        read(&provider, 2),
        Ok([102; 32]),
        "an entry the new root lists opens from the new wrap"
    );
    assert!(
        provider.source().reads.get() >= 3,
        "every answer came from the new source"
    );
}

#[test]
fn the_cache_is_bounded_and_the_least_recently_used_goes_first() {
    let provider = fixture(3);
    let read = |n: u8| {
        provider
            .dek(&object(n), &dek_id(n))
            .expect("found")
            .key
            .to_bytes()
    };
    assert_eq!(read(1), [101; 32]);
    assert_eq!(read(2), [102; 32]);
    assert_eq!(provider.cached().0, 2);
    assert_eq!(read(1), [101; 32], "a hit");
    assert_eq!(read(3), [103; 32], "evicts object 2");
    assert_eq!(provider.cached().0, 2, "never more than the bound");
    assert_eq!(provider.source().reads.get(), 3);
    assert_eq!(read(1), [101; 32], "still cached");
    assert_eq!(
        provider.source().reads.get(),
        3,
        "a hit makes no source read"
    );
    assert_eq!(read(2), [102; 32], "read again from the source");
    assert_eq!(provider.source().reads.get(), 4);
}

#[test]
fn a_pack_key_is_the_key_or_missing_and_a_dek_wrap_is_not_a_pack_wrap() {
    let provider = fixture(1);
    assert_eq!(
        provider.pack_key(&pack(1)).expect("found").to_bytes(),
        [77; 32]
    );
    assert_eq!(provider.pack_key(&pack(2)).expect_err("miss"), MISSING_KEY);
    let (_, _, dek) = dek_wrap_of(1, [1; 32]);
    let source = Source::new(vec![], vec![(pack(1), epoch(2), dek.wrap)]);
    let provider = VaultKeyProvider::new(keys_with(2, 5), source);
    assert_eq!(
        provider.pack_key(&pack(1)).expect_err("wrong label"),
        KeyError::Format(FormatError::Decrypt)
    );
}

#[test]
fn a_wrap_of_the_cores_key_table_opens_through_the_provider() {
    let epoch_keys = EpochKeys::derive(&kek(5), vault(), epoch(2)).expect("keys");
    let entry = epoch_keys
        .wrap_dek(object(4), dek_id(4), [4; 32], &kek(42))
        .expect("entry");
    let wrap = DekWrap {
        dek_salt: entry.dek_salt,
        wrap_epoch: entry.wrap_epoch,
        wrap: entry.wrap,
    };
    let source = Source::new(vec![(object(4), dek_id(4), wrap)], vec![]);
    let provider = VaultKeyProvider::new(keys_with(2, 5), source);
    assert_eq!(
        provider
            .dek(&object(4), &dek_id(4))
            .expect("opens")
            .key
            .to_bytes(),
        [42; 32]
    );
}

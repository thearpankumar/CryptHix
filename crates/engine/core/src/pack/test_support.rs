//! Helpers the tests of `pack` and `shard` share.

use crypthix_crypto::aad::Aad;
use crypthix_crypto::cx_aead::{self, NonceKind, OVERHEAD};
use crypthix_crypto::key::KdfKey;
use crypthix_crypto::label::AadLabel;
use crypthix_types::id::{BlobId, ObjectId, PackId, VaultId};

use crate::pack::{LocKey, PackKeys};

/// The keys of vault `[1; 16]`, pack `[2; 16]`, from the pack key `[9; 32]`.
pub(crate) fn keys() -> PackKeys {
    PackKeys::derive(
        &KdfKey::from_bytes([9; 32]).expect("non-zero"),
        VaultId::try_from_bytes([1; 16]).expect("non-zero"),
        PackId::try_from_bytes([2; 16]).expect("non-zero"),
    )
    .expect("derives")
}

/// The `loc_key` of a data blob of object `[4; 16]` with blob ID `[n; 32]`.
pub(crate) fn data_key(n: u8) -> LocKey {
    LocKey::data(
        &ObjectId::try_from_bytes([4; 16]).expect("non-zero"),
        &BlobId::try_from_bytes([n; 32]).expect("non-zero"),
    )
}

/// A pack of `1 << size_class` bytes that ends in `plaintext` sealed as a header of `kind`
/// under `keys` and its length, behind zeros: a header as a writer that broke a rule would make
/// it. `plaintext` is padded with zeros to 4 KiB less the seal's overhead.
pub(crate) fn seal_pack_header(
    keys: &PackKeys,
    kind: u8,
    size_class: u8,
    mut plaintext: Vec<u8>,
) -> Vec<u8> {
    plaintext.resize(plaintext.len().max(4096 - OVERHEAD), 0);
    let aad = Aad::new(AadLabel::PackHeader)
        .field(keys.vault_id().as_bytes())
        .field(keys.pack_id().as_bytes())
        .u8(kind);
    let sealed =
        cx_aead::seal(keys.header_key(), &aad, &plaintext, NonceKind::Hedged).expect("seals");
    let mut pack = vec![0u8; (1usize << size_class) - 4 - sealed.len()];
    pack.extend_from_slice(&sealed);
    pack.extend_from_slice(&u32::try_from(sealed.len()).expect("fits").to_be_bytes());
    pack
}

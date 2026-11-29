//! TV-12 for k = 1 and m = 0: shards (FS-61 to FS-64). Erasure coding with m > 0 is Phase 4.
//!
//! A shard file is `preamble ‖ sealed header ‖ stripe` (FS-62). The stripe of a pack is too big
//! for hex, so it is the first `length` bytes of the keyed BLAKE3 XOF under `dataKey`, or `zeros`
//! zero bytes. The sealed header is the 96-byte plaintext under `K_sh` with the synthetic nonce,
//! computed by [`cx`] from format spec 7.2 and 10.7.

use crypthix_crypto::test_rng::Stream;

use crate::cx;
use crate::labels;
use crate::pre;
use crate::test_case::{Input, TestCase};
use crate::tv07;
use crate::tv11::PackCtx;
use crate::vector_set::VectorSet;

fn seed() -> [u8; 32] {
    *blake3::hash(b"crypthix-vector-gen TV-12").as_bytes()
}

fn int(value: usize) -> i64 {
    i64::try_from(value).expect("small")
}

/// `H(hash/pack, pack)` and `H(hash/shard-id, file)`.
pub(crate) fn pack_hash(pack: &[u8]) -> [u8; 32] {
    cx::h(labels::full("hash", "pack"), pack)
}

pub(crate) fn shard_id(file: &[u8]) -> [u8; 32] {
    cx::h(labels::full("hash", "shard-id"), file)
}

/// The 96-byte header plaintext of FS-62, every field settable.
#[derive(Clone)]
pub(crate) struct Header {
    pub(crate) pack_id: [u8; 16],
    pub(crate) index: u8,
    pub(crate) k: u8,
    pub(crate) m: u8,
    pub(crate) size_class: u8,
    pub(crate) pack_len: u32,
    pub(crate) stripe_len: u32,
    pub(crate) pack_hash: [u8; 32],
    pub(crate) reserved: [u8; 36],
}

impl Header {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut out = self.pack_id.to_vec();
        out.extend_from_slice(&[self.index, self.k, self.m, self.size_class]);
        out.extend_from_slice(&self.pack_len.to_be_bytes());
        out.extend_from_slice(&self.stripe_len.to_be_bytes());
        out.extend_from_slice(&self.pack_hash);
        out.extend_from_slice(&self.reserved);
        assert_eq!(out.len(), 96);
        out
    }
}

/// The pack a shard holds: `length` bytes of XOF under `key`.
#[derive(Clone)]
struct Stripe {
    key: [u8; 32],
    length: usize,
}

impl Stripe {
    fn bytes(&self) -> Vec<u8> {
        tv07::xof(&self.key, self.length)
    }
}

/// Everything about one shard-open test, with the valid shard of a 2^`class` pack as default.
#[derive(Clone)]
pub(crate) struct Shard {
    ctx: PackCtx,
    stripe: Stripe,
    header: Header,
    /// What the pack record holds.
    record_index: u8,
    record_k: u8,
    record_m: u8,
    record_class: u8,
    record_hash: Option<[u8; 32]>,
    /// The shard index in the header's AAD.
    aad_index: u8,
    /// Keys the header is sealed under, if not the reader's.
    sealer: Option<PackCtx>,
    /// The preamble bytes, or the valid one for the actual body length.
    preamble: Option<Vec<u8>>,
    /// The sealed header, replacing the one sealed from `header`.
    sealed: Option<Vec<u8>>,
    /// Bytes of the sealed header and stripe kept: for a shard cut short.
    body_len: Option<u32>,
    flip: Option<(usize, u8)>,
    /// The record's shard ID is the hash of the file before the flip, or this.
    id: IdMode,
    /// The header is sealed under this preamble context rather than the file's.
    aad_context: Option<[u8; 16]>,
    /// The header is a consistent one made for a record that agrees with it.
    from_header: bool,
}

#[derive(Clone, Copy)]
enum IdMode {
    OfFile,
    OfFileBeforeFlip,
    Flipped,
}

impl Shard {
    fn valid(ctx: &PackCtx, class: u8, key: [u8; 32]) -> Self {
        let length = 1usize << class;
        let stripe = Stripe { key, length };
        let len = u32::try_from(length).expect("fits");
        Self {
            ctx: ctx.clone(),
            header: Header {
                pack_id: ctx.pack_id,
                index: 0,
                k: 1,
                m: 0,
                size_class: class,
                pack_len: len,
                stripe_len: len,
                pack_hash: pack_hash(&stripe.bytes()),
                reserved: [0; 36],
            },
            stripe,
            record_index: 0,
            record_k: 1,
            record_m: 0,
            record_class: class,
            record_hash: None,
            aad_index: 0,
            sealer: None,
            preamble: None,
            sealed: None,
            body_len: None,
            flip: None,
            id: IdMode::OfFile,
            aad_context: None,
            from_header: true,
        }
    }

    /// The sealed header: `K_sh`, the synthetic nonce, the AAD of FS-62.
    pub(crate) fn seal(ctx: &PackCtx, context: &[u8], index: u8, header: &[u8]) -> Vec<u8> {
        let aad = [
            cx::prefix(labels::full("aad", "shard-header")),
            context.to_vec(),
            ctx.vault_id.to_vec(),
            ctx.pack_id.to_vec(),
            vec![index],
        ]
        .concat();
        let nonce = cx::synthetic_nonce(&ctx.shard_nonce_key(), &aad, header);
        cx::seal(&ctx.shard_key(), &aad, header, &nonce)
    }

    fn case(self, comment: &'static str, flag: &'static str, expect: &'static str) -> TestCase {
        let stripe = self.stripe.bytes();
        let header_bytes = self.header.bytes();
        let body_len = self
            .body_len
            .unwrap_or_else(|| u32::try_from(168 + stripe.len()).expect("fits"));
        let preamble = self
            .preamble
            .clone()
            .unwrap_or_else(|| pre::pre(0x08, body_len));
        let sealed_by = self.sealer.as_ref().unwrap_or(&self.ctx);
        let context = self
            .aad_context
            .map_or_else(|| preamble[..16].to_vec(), |c| c.to_vec());
        let sealed = self
            .sealed
            .clone()
            .unwrap_or_else(|| Self::seal(sealed_by, &context, self.aad_index, &header_bytes));
        let mut file = [preamble.clone(), sealed.clone(), stripe].concat();
        let before = shard_id(&file);
        if let Some((at, by)) = self.flip {
            file[at] ^= by;
        }
        let id = match self.id {
            IdMode::OfFile => shard_id(&file),
            IdMode::OfFileBeforeFlip => before,
            IdMode::Flipped => {
                let mut id = shard_id(&file);
                id[0] ^= 1;
                id
            }
        };
        let mut inputs = self.ctx.inputs();
        inputs.extend([
            ("shardId", Input::bytes(&id)),
            ("shardIndex", Input::Int(i64::from(self.record_index))),
            ("k", Input::Int(i64::from(self.record_k))),
            ("m", Input::Int(i64::from(self.record_m))),
            ("sizeClass", Input::Int(i64::from(self.record_class))),
            (
                "packHash",
                Input::bytes(
                    &self
                        .record_hash
                        .unwrap_or_else(|| pack_hash(&self.stripe.bytes())),
                ),
            ),
            ("preamble", Input::Bytes(preamble)),
            ("sealedHeader", Input::Bytes(sealed)),
            ("dataKey", Input::bytes(&self.stripe.key)),
            ("length", Input::Int(int(self.stripe.length))),
        ]);
        if let Some((at, by)) = self.flip {
            inputs.push(("flipAt", Input::Int(int(at))));
            inputs.push(("flipBy", Input::Int(i64::from(by))));
        }
        // The plaintext, for a header the reader's own keys sealed and nothing changed.
        let own = self.sealed.is_none()
            && self.sealer.is_none()
            && self.aad_context.is_none()
            && self.aad_index == self.record_index
            && self.from_header;
        if own {
            inputs.push(("header", Input::Bytes(header_bytes)));
        }
        TestCase::new(comment, &[flag], expect, inputs)
    }
}

#[allow(clippy::too_many_lines, reason = "one table of cases")]
fn tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "shard-open");
    let ctx = PackCtx::draw(&mut stream);
    let other = PackCtx::draw(&mut stream);
    let key: [u8; 32] = stream.bytes();
    let other_key: [u8; 32] = stream.bytes();
    let base = || Shard::valid(&ctx, 18, key);
    let mut tests = Vec::new();

    // Shards that open.
    tests.push(base().case("a shard of a 2^18 pack", "Opens", "Ok"));
    tests.push(Shard::valid(&ctx, 19, key).case("a shard of a 2^19 pack", "Opens", "Ok"));
    tests.push(Shard::valid(&ctx, 24, key).case("a shard of a 2^24 pack", "Opens", "Ok"));

    // The hash of the file against its name, before anything is decoded (FS-63, T-47).
    let mut s = base();
    s.id = IdMode::Flipped;
    tests.push(s.case(
        "the name differs from the hash in one bit",
        "ShardName",
        "ShardHash",
    ));
    let mut s = base();
    s.flip = Some((188 + 1000, 1));
    s.id = IdMode::OfFileBeforeFlip;
    tests.push(s.case(
        "a stripe byte changed after the name was made",
        "ShardName",
        "ShardHash",
    ));
    let mut s = base();
    s.flip = Some((100, 1));
    s.id = IdMode::OfFileBeforeFlip;
    tests.push(s.case(
        "a header byte changed after the name was made",
        "ShardName",
        "ShardHash",
    ));
    let mut s = base();
    s.flip = Some((0, 1));
    s.id = IdMode::OfFileBeforeFlip;
    tests.push(s.case(
        "a preamble byte changed after the name was made",
        "ShardName",
        "ShardHash",
    ));

    // The pack hash, after the header (FS-64).
    let mut s = base();
    s.record_hash = Some(pack_hash(b"another pack"));
    tests.push(s.case(
        "the record's pack hash is another pack's",
        "PackHash",
        "ShardHash",
    ));
    let mut s = base();
    s.header.pack_hash = pack_hash(b"another pack");
    tests.push(s.case(
        "the header's pack hash is another pack's",
        "PackHash",
        "ShardHash",
    ));
    let mut s = base();
    let wrong = pack_hash(b"another pack");
    s.header.pack_hash = wrong;
    s.record_hash = Some(wrong);
    tests.push(s.case(
        "header and record agree on a hash the pack does not have",
        "PackHash",
        "ShardHash",
    ));
    let mut s = base();
    s.header.pack_hash = pack_hash(
        &Stripe {
            key: other_key,
            length: 1 << 18,
        }
        .bytes(),
    );
    s.record_hash = Some(s.header.pack_hash);
    tests.push(s.case(
        "header and record carry the hash of a different pack of the same size",
        "PackHash",
        "ShardHash",
    ));

    // The preamble (FS-06, FS-07), after the name matched.
    let with_pre = |pre: Vec<u8>| {
        let mut s = base();
        s.preamble = Some(pre);
        s
    };
    let good = pre::pre(0x08, 168 + (1 << 18));
    let mut bad_magic = good.clone();
    bad_magic[0] ^= 1;
    let bad_magic_order = bad_magic.clone();
    let mut bad_fmt = good.clone();
    bad_fmt[9] = 1;
    let mut bad_suite = good.clone();
    bad_suite[11] = 2;
    let mut bad_struct = good.clone();
    bad_struct[13] = 2;
    let mut flags = good.clone();
    flags[15] = 1;
    let preambles: [(&'static str, &'static str, Vec<u8>); 10] = [
        ("a wrong magic", "Magic", bad_magic),
        ("an unknown format", "UnsupportedFormat", bad_fmt),
        ("an unknown suite", "UnsupportedSuite", bad_suite),
        ("an unknown struct version", "UnsupportedStruct", bad_struct),
        ("non-zero flags", "Flags", flags),
        (
            "a file type of an epoch key file",
            "NameMismatch",
            pre::pre(0x04, 168 + (1 << 18)),
        ),
        (
            "a nested type used as a file",
            "UnknownType",
            pre::pre(0x20, 168 + (1 << 18)),
        ),
        (
            "a private-use type",
            "UnknownType",
            pre::pre(0xf0, 168 + (1 << 18)),
        ),
        (
            "a body_len over the cap of a shard",
            "Limit",
            pre::pre(0x08, (1 << 24) + 169),
        ),
        (
            "a body_len one longer than the bytes that follow",
            "Truncated",
            pre::pre(0x08, 168 + (1 << 18) + 1),
        ),
    ];
    for (comment, expect, bytes) in preambles {
        tests.push(with_pre(bytes).case(comment, "Preamble", expect));
    }
    tests.push(with_pre(pre::pre(0x08, 168 + (1 << 18) - 1)).case(
        "a body_len one shorter than the bytes that follow",
        "Preamble",
        "TrailingBytes",
    ));
    let mut s = base();
    s.body_len = Some(100);
    s.stripe.length = 0;
    s.sealed = Some(vec![7; 100]);
    tests.push(s.case(
        "a shard whose body is shorter than its sealed header",
        "Preamble",
        "Truncated",
    ));
    let mut s = base();
    s.stripe.length = 0;
    s.record_hash = Some(pack_hash(&[]));
    s.body_len = Some(168);
    tests.push(s.case("a shard with no stripe", "StripeLength", "Layout"));

    // The sealed header: key, AAD and bytes (FS-62, FS-28).
    let mut s = base();
    s.sealer = Some(PackCtx {
        pack_key: other.pack_key,
        ..ctx.clone()
    });
    tests.push(s.case(
        "a header sealed under another pack key",
        "HeaderSeal",
        "Decrypt",
    ));
    let mut s = base();
    s.sealer = Some(PackCtx {
        pack_id: other.pack_id,
        ..ctx.clone()
    });
    tests.push(s.case(
        "a header sealed for another pack ID",
        "HeaderSeal",
        "Decrypt",
    ));
    let mut s = base();
    s.sealer = Some(PackCtx {
        vault_id: other.vault_id,
        ..ctx.clone()
    });
    tests.push(s.case("a header sealed for another vault", "HeaderSeal", "Decrypt"));
    let mut s = base();
    s.aad_index = 1;
    tests.push(s.case(
        "a header sealed for shard index 1, read as index 0",
        "HeaderSeal",
        "Decrypt",
    ));
    let mut s = base();
    s.aad_context = Some(pre::pre(0x09, 0)[..16].try_into().expect("16 bytes"));
    s.from_header = false;
    tests.push(s.case(
        "a header sealed under the first 16 preamble bytes of another file type",
        "HeaderSeal",
        "Decrypt",
    ));
    for (comment, at) in [
        ("a nonce byte of the header changed", 20),
        ("a commitment byte of the header changed", 20 + 30),
        ("a ciphertext byte of the header changed", 20 + 100),
        ("the last tag byte of the header changed", 20 + 167),
    ] {
        let mut s = base();
        s.flip = Some((at, 1));
        tests.push(s.case(comment, "HeaderSeal", "Decrypt"));
    }
    let mut s = base();
    let mut sealed = Shard::seal(
        &ctx,
        &pre::pre(0x08, 168 + (1 << 18))[..16],
        0,
        &base().header.bytes(),
    );
    sealed[..24].fill(0);
    s.sealed = Some(sealed);
    tests.push(s.case("an all-zero nonce", "HeaderSeal", "ZeroValue"));

    // The header's fields against FS-62 and the pack record (all `Layout`).
    let mut s = base();
    s.header.reserved[0] = 1;
    tests.push(s.case("the first reserved byte not zero", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.reserved[35] = 0x80;
    tests.push(s.case("the last reserved byte not zero", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.k = 0;
    s.record_k = 0;
    tests.push(s.case("k of 0", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.k = 200;
    s.header.m = 56;
    s.record_k = 200;
    s.record_m = 56;
    tests.push(s.case("k + m of 256", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.index = 1;
    s.record_index = 1;
    s.aad_index = 1;
    tests.push(s.case("a shard index not below k + m", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.size_class = 17;
    s.record_class = 17;
    tests.push(s.case("a size class of 17", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.size_class = 25;
    s.record_class = 25;
    tests.push(s.case("a size class of 25", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.size_class = 19;
    tests.push(s.case(
        "a size class that is not the record's",
        "HeaderFields",
        "Layout",
    ));
    let mut s = base();
    s.header.pack_len += 64;
    s.header.stripe_len += 64;
    tests.push(s.case(
        "a pack_len that is not 2^size_class",
        "HeaderFields",
        "Layout",
    ));
    let mut s = base();
    s.header.stripe_len += 64;
    tests.push(s.case("a stripe_len 64 bytes too long", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.stripe_len -= 64;
    tests.push(s.case("a stripe_len 64 bytes too short", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.stripe_len -= 1;
    tests.push(s.case(
        "a stripe_len that is not a multiple of 64",
        "HeaderFields",
        "Layout",
    ));
    let mut s = base();
    s.header.pack_id = other.pack_id;
    tests.push(s.case("a header that names another pack", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.m = 1;
    tests.push(s.case("an m that is not the record's", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.k = 2;
    tests.push(s.case("a k that is not the record's", "HeaderFields", "Layout"));
    let mut s = base();
    s.header.index = 1;
    tests.push(s.case(
        "a shard index that is not the record's",
        "HeaderFields",
        "Layout",
    ));
    let mut s = base();
    s.stripe.length -= 64;
    s.record_hash = Some(pack_hash(&s.stripe.bytes()));
    s.header.pack_hash = pack_hash(&s.stripe.bytes());
    tests.push(s.case(
        "a stripe 64 bytes shorter than stripe_len says",
        "StripeLength",
        "Layout",
    ));
    let mut s = base();
    s.stripe.length += 1;
    s.record_hash = Some(pack_hash(&s.stripe.bytes()));
    s.header.pack_hash = pack_hash(&s.stripe.bytes());
    tests.push(s.case(
        "a stripe one byte longer than stripe_len says",
        "StripeLength",
        "Layout",
    ));

    // Two faults at once: the first check in the order of FS-62 to FS-64 decides, which is the
    // name, the preamble, the seal, the header's fields, then the pack hash (FS-93).
    let mut s = with_pre(bad_magic_order);
    s.id = IdMode::Flipped;
    tests.push(s.case(
        "a name that differs from the hash, and a wrong magic",
        "Order",
        "ShardHash",
    ));
    let mut s = base();
    s.header.reserved[0] = 1;
    s.id = IdMode::Flipped;
    tests.push(s.case(
        "a name that differs from the hash, and a reserved byte not zero",
        "Order",
        "ShardHash",
    ));
    let mut flags_order = good.clone();
    flags_order[15] = 1;
    let mut s = with_pre(flags_order);
    s.sealer = Some(PackCtx {
        pack_key: other.pack_key,
        ..ctx.clone()
    });
    tests.push(s.case(
        "non-zero flags, and a header sealed under another pack key",
        "Order",
        "Flags",
    ));
    let mut s = base();
    s.sealer = Some(PackCtx {
        pack_key: other.pack_key,
        ..ctx.clone()
    });
    s.header.k = 0;
    s.record_k = 0;
    tests.push(s.case(
        "a header sealed under another pack key, and a k of 0",
        "Order",
        "Decrypt",
    ));
    let mut s = base();
    s.header.reserved[0] = 1;
    s.record_hash = Some(pack_hash(b"another pack"));
    tests.push(s.case(
        "a reserved byte not zero, and a pack hash that is another pack's",
        "Order",
        "Layout",
    ));
    let mut s = base();
    s.header.stripe_len += 64;
    s.header.pack_hash = pack_hash(b"another pack");
    tests.push(s.case(
        "a stripe_len 64 bytes too long, and a header pack hash that is another pack's",
        "Order",
        "Layout",
    ));

    // Erasure coding is Phase 4: a Phase 1 reader has no decoder for it.
    let mut s = base();
    s.header.k = 2;
    s.header.stripe_len = 1 << 17;
    s.record_k = 2;
    s.stripe.length = 1 << 17;
    s.header.pack_hash = pack_hash(&s.stripe.bytes());
    s.record_hash = Some(s.header.pack_hash);
    tests.push(s.case(
        "k = 2, m = 0, a consistent shard that Phase 4 reads",
        "ErasureP4",
        "Layout",
    ));
    let mut s = base();
    s.header.m = 1;
    s.record_m = 1;
    tests.push(s.case(
        "k = 1, m = 1, a consistent shard that Phase 4 reads",
        "ErasureP4",
        "Layout",
    ));
    tests
}

fn seal_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "shard-header-seal");
    let ctx = PackCtx::draw(&mut stream);
    let hash: [u8; 32] = stream.bytes();
    let mut header = Header {
        pack_id: ctx.pack_id,
        index: 0,
        k: 1,
        m: 0,
        size_class: 18,
        pack_len: 1 << 18,
        stripe_len: 1 << 18,
        pack_hash: hash,
        reserved: [0; 36],
    };
    let mut cases = Vec::new();
    let mut make = |comment: &'static str, header: &Header, index: u8, body_len: u32| {
        let preamble = pre::pre(0x08, body_len);
        let plain = header.bytes();
        let aad = [
            cx::prefix(labels::full("aad", "shard-header")),
            preamble[..16].to_vec(),
            ctx.vault_id.to_vec(),
            ctx.pack_id.to_vec(),
            vec![index],
        ]
        .concat();
        let nonce = cx::synthetic_nonce(&ctx.shard_nonce_key(), &aad, &plain);
        let mut inputs = ctx.inputs();
        inputs.extend([
            ("shardIndex", Input::Int(i64::from(index))),
            ("preamble", Input::Bytes(preamble)),
            ("header", Input::Bytes(plain.clone())),
        ]);
        cases.push(
            TestCase::new(comment, &["HeaderSeal"], "Ok", inputs).with_outputs(vec![
                ("nonce", Input::bytes(&nonce)),
                (
                    "sealed",
                    Input::Bytes(cx::seal(&ctx.shard_key(), &aad, &plain, &nonce)),
                ),
            ]),
        );
    };
    make(
        "the header of the only shard of a 2^18 pack",
        &header,
        0,
        168 + (1 << 18),
    );
    make(
        "the same header for shard index 1: another AAD, another nonce",
        &header,
        1,
        168 + (1 << 18),
    );
    header.pack_hash[31] ^= 1;
    make(
        "a header that differs in one hash bit: another nonce",
        &header,
        0,
        168 + (1 << 18),
    );
    cases
}

/// A shard of a pack the writer builds: one blob of `blob_len` bytes.
fn build_tests(seed: &[u8; 32]) -> Vec<TestCase> {
    let mut stream = Stream::new(seed, "shard-build");
    let ctx = PackCtx::draw(&mut stream);
    let mut tests = Vec::new();
    for (comment, blob_len, class) in [
        ("a shard of the smallest pack", 300usize, 18u8),
        ("a shard of a pack of the next class", 300_000, 19),
        (
            "a shard of a pack of exactly 2^18 bytes of blobs and header",
            (1 << 18) - 4100,
            18,
        ),
    ] {
        let loc = [&[1u8][..], &[7; 16], &[9; 32]].concat();
        let len = 1u32 << class;
        let header = Header {
            pack_id: ctx.pack_id,
            index: 0,
            k: 1,
            m: 0,
            size_class: class,
            pack_len: len,
            stripe_len: len,
            pack_hash: [0; 32],
            reserved: [0; 36],
        };
        let mut inputs = ctx.inputs();
        inputs.extend([
            ("locKey", Input::Bytes(loc)),
            ("blobLen", Input::Int(int(blob_len))),
        ]);
        tests.push(
            TestCase::new(comment, &["ShardBuild"], "Ok", inputs).with_outputs(vec![
                ("shardLen", Input::Int(int(20 + 168 + (1usize << class)))),
                ("preamble", Input::Bytes(pre::pre(0x08, 168 + len))),
                ("headerPrefix", Input::Bytes(header.bytes()[..28].to_vec())),
            ]),
        );
    }
    tests
}

fn notes() -> Vec<(&'static str, &'static [&'static str], &'static str)> {
    vec![
        (
            "HeaderSeal",
            &["FS-62", "FS-29", "M-39"],
            "the shard header is sealed under K_sh with the synthetic nonce and the AAD of FS-62; any change to key, IDs, index, preamble or bytes fails to open",
        ),
        (
            "ShardBuild",
            &["FS-61", "FS-62", "M-39"],
            "a k = 1, m = 0 shard is the preamble, the sealed header and the whole pack; rebuilt, it is byte-identical",
        ),
        (
            "Opens",
            &["FS-62", "FS-64", "T-47"],
            "a shard that passes every check returns its pack",
        ),
        (
            "ShardName",
            &["FS-63", "T-47"],
            "the file's hash against its name, before anything is decoded",
        ),
        (
            "PackHash",
            &["FS-64", "T-47"],
            "the pack hash in the header and in the record equals the hash of the pack, checked before any blob is opened",
        ),
        (
            "Preamble",
            &["FS-06", "FS-07", "T-39"],
            "the preamble of a shard, in the order of FS-07; another file type is NameMismatch",
        ),
        (
            "StripeLength",
            &["FS-62", "T-39"],
            "body_len is 168 + stripe_len and the stripe is stripe_len bytes",
        ),
        (
            "HeaderFields",
            &["FS-62", "M-39", "T-39"],
            "reserved bytes, k, m, index, class, lengths and the pack ID agree with FS-62 and the pack record",
        ),
        (
            "Order",
            &["FS-93", "FS-62", "FS-63", "FS-64", "T-47"],
            "a shard that breaks two rules gives the error of the first check: name against hash, preamble, header seal, header fields, then the pack hash",
        ),
        (
            "ErasureP4",
            &["FS-61", "FS-62", "T-47"],
            "erasure coding with k above 1 or m above 0 is Phase 4; a Phase 1 reader refuses it",
        ),
    ]
}

pub(crate) fn set() -> VectorSet {
    let seed = seed();
    VectorSet {
        file: "tv-12-shard.json",
        set: "TV-12",
        structure: "shard",
        seed: Some(seed),
        extra: Vec::new(),
        notes: notes(),
        groups: vec![
            ("ShardHeaderSeal", seal_tests(&seed)),
            ("ShardBuild", build_tests(&seed)),
            ("ShardOpen", tests(&seed)),
        ],
    }
}

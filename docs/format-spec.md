# CryptHix: On-Disk Format Spec

> **Every byte CryptHix writes to a store, what each byte is bound to, and how a reader rejects what it does not trust.**

| | |
| --- | --- |
| Status | Format 0, draft v0.57 after two rounds of persona review; preamble and CBOR implemented in `crypthix-types`, the primitives, label registry and CX-AEAD in `crypthix-crypto`, chunking, compression, padding and data and meta blobs in `crypthix-core`, with generated vectors and fuzz targets; packs, k = 1 shards, manifests with their Merkle root and the path rules in `crypthix-core`, with fuzz targets, the storage tables, references and their trees of section 10.5 in `crypthix-core`, and generated vectors for TV-10, TV-11, TV-12 (k = 1), TV-13 and TV-21 (the path rules, the leaf entries, the index nodes and trees and the entry against its manifest), with the path index tree, its entries, lookups, listings and walks in `crypthix-core`, and the signed vault root (verified, opened and written in the order of FS-79) in `crypthix-core` with its fuzz target, and the whole write and read path over a backend with the read-after-write check of FS-88 and the writer's rules of FS-96, and the keyed split rule of FS-95 that keeps a change local, with the nodes of a commit sharing packs (the short located ref of FS-58). No compatibility promise (see [FS-24](#6-versioning-and-no-downgrade)) |
| Owner | Arpan ([@thearpankumar](https://github.com/thearpankumar)) |
| Date | 2026-10-29 |
| Format / suite | Format version `0x0000`, suite `0x0001` |
| Supersedes | [Vision section 9](project-vision.md#9-data-model-and-formats), the HKDF-derived KEKs and shared signing key in [vision 5.4](project-vision.md#54-key-hierarchy), the AAD text in [vision 5.3](project-vision.md#53-write-and-read-data-flow) |
| Covers | Phase 1 in full; fields for Phases 2–5 are defined and marked *Reserved Px* |
| Next review | End of Phase 1, together with the [threat-model review](threat-model.md#15-did-we-do-a-good-job) |
| Related | [Threat model 11.1](threat-model.md#111-new-mitigations-design-requirements) · [Backlog](backlog.md) · [Vision section 5](project-vision.md#5-architecture) · [Style guide](style-guide.md) |

## Contents

1. [How to read this document](#1-how-to-read-this-document)
2. [Goals, leakage and limits](#2-goals-leakage-and-limits)
3. [Overview](#3-overview)
4. [Identifiers, primitives and randomness](#4-identifiers-primitives-and-randomness)
5. [Encoding](#5-encoding)
6. [Versioning and no-downgrade](#6-versioning-and-no-downgrade)
7. [Domain separation and committing AEAD](#7-domain-separation-and-committing-aead)
8. [Key hierarchy](#8-key-hierarchy)
9. [Key files](#9-key-files)
10. [Data path: chunks, blobs, packs and shards](#10-data-path-chunks-blobs-packs-and-shards)
11. [Object manifest](#11-object-manifest)
12. [Path index](#12-path-index)
13. [Vault config and devices](#13-vault-config-and-devices)
14. [Signed vault root and monotonicity](#14-signed-vault-root-and-monotonicity)
15. [Genome log entry](#15-genome-log-entry)
16. [Queue job envelope](#16-queue-job-envelope)
17. [Commit, rotation and garbage collection](#17-commit-rotation-and-garbage-collection)
18. [Directory layout](#18-directory-layout)
19. [Errors](#19-errors)
20. [Test vectors](#20-test-vectors)
21. [Traceability](#21-traceability)
22. [Open items](#22-open-items)
23. [Changelog](#23-changelog)
24. [References](#24-references)

---

## 1. How to read this document

**Scope.** This document is the byte-level contract for everything CryptHix stores: key files, packs, shards, manifests, the path index, the storage tables, the vault config, device certificates, the signed vault root, log entries and queue jobs. It covers format version 0 on Linux. The threat model says *why* each rule exists; this document says *what* the bytes are. Rules name the threat-model mitigation (M-) or threat (T-) they serve.

**Keywords.** The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY and OPTIONAL are to be read as described in BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)) when, and only when, they appear in capitals.

**Notation.**

| Notation | Meaning |
| --- | --- |
| `a ‖ b` | Byte concatenation |
| `u8`, `u16be`, `u32be`, `u64be` | Unsigned integers, big-endian, fixed width |
| `[n]` | A byte array of exactly n bytes |
| `H(label, x)` | Domain-separated BLAKE3-256 hash ([7.1](#71-label-registry)) |
| `KDF(ikm, salt, label, ctx)` | HKDF-SHA-256 Extract then Expand to 32 bytes; `-` means an empty salt or context |
| `MAC(k, x)` | Keyed BLAKE3-256 under a 32-byte single-purpose key from `KDF` |
| `Seal`, `Open` | The committing AEAD CX-AEAD ([7.2](#72-cx-aead)) |
| Byte boxes | RFC-style diagrams in `text` blocks; offsets are in bytes |
| CDDL | CBOR bodies in [CDDL (RFC 8610)](https://www.rfc-editor.org/rfc/rfc8610) `cddl` blocks. Where a structure has only a field table, the table is normative |

### 1.1 Identifiers

IDs are stable and never reused once a version is committed; a removed rule is marked *withdrawn*. Code, tests and vector files cite them (for example `// FS-55`).

| Prefix | Meaning |
| --- | --- |
| FS-nn | A normative format rule. Numbered in document order, written in bold at the start of a sentence |
| TV-nn | A test-vector set: one JSON file in `tests/test-vectors/crypthix/v0/` |
| `0x..` codes | File types, blob kinds, slot kinds, protector kinds, feature bits, log kinds and capability bits; each has a registry table |
| M-, T-, OQ-, SP-, W, R- | IDs from the [threat model](threat-model.md#11-identifiers) |

### 1.2 Phase labels

| Label | Meaning |
| --- | --- |
| **P1** (or no label) | Written and checked from Phase 1 |
| ***Reserved Px*** | Part of format 0 now, first written in phase x. A Phase 1 writer leaves it out. A reader that does not implement it treats it by its key: an unknown critical key is rejected, an unknown non-critical key is ignored ([FS-20](#6-versioning-and-no-downgrade)) |

Field-table columns: **Key** is the CBOR map key (negative = critical, [FS-09](#52-deterministic-cbor)); **Size** is in bytes ("var" = variable); **Enc** is **C** (clear on the backend) or **E** (encrypted); **Phase** as above. For unsigned integers, Size and CDDL `.size` give an upper bound on the value; the encoding is always the shortest form (FS-08). A field written `{a, b}` is a nested map with keys -1, -2, … in the order listed; `[{…}]` is an array of such maps; `a, b` in one row is a 2-element array. Every field of every structure is authenticated, by an AEAD, an AAD, a signature or a hash chain from a signed root, so the tables do not repeat it.

---

## 2. Goals, leakage and limits

**Goals.** Against a backend that can read, change, reorder, drop and replay every byte it stores, format 0 gives:

| Property | From | What the format does |
| --- | --- | --- |
| SP-C1 confidentiality | P1 | Contents, paths, file sizes beyond the pack size class, and the structure of manifests and trees are encrypted |
| SP-C2 integrity | P1 | Every byte sits under an AEAD tag, a signature or a hash chain from a signed root. Tampering returns an error, never wrong plaintext |
| SP-C3 binding | P1 | A chunk cannot move to another object, version, position or vault; truncation and extension are detected (M-8) |
| SP-C4 key commitment | P1 | Every ciphertext opens under exactly one key, nonce and AAD (M-9) |
| SP-C10 tree authenticity | P1, relative to the root shown | The root commits to the whole path index, so no file can be dropped or remapped *within that root* (M-40) |
| SP-C11 structure hiding | P1 | Backends see packs in seven size classes, never chunk boundaries; a commit that touches one file still shows that file's approximate size ([2.1](#21-what-a-backend-learns)) (M-39) |
| SP-C5 freshness | Per device in P1, full in P4 | `root_seq` gives per-device monotonicity now; cross-device and freeze detection come with E18 |
| SP-C6 retirement | Format precondition in P1, property in P4 | Epoch KEKs are random (M-34), so they can be retired once E8 exists |

### 2.1 What a backend learns

| It sees | Because |
| --- | --- |
| `vault_id`, `master_pk`, format, suite, feature bits, `config_seq`, config `created_at` | Clear signed config: the trust anchor must be checkable before unlock |
| Number of commits (`root_seq`), commit times, which device signed each root | Clear signed root fields; the signer must be checked before anything is decrypted |
| Number of devices, their IDs, public keys, capability bits, validity windows, `cert_seq` | Clear certificates and device set |
| Number of share slots, their kinds, thresholds and Argon2id parameters | Clear slot fields, needed before unlock |
| Number of epochs, keyring generations and when each epoch file was created | File names and clear key-file fields |
| Number of packs, their size classes and write times; shard sizes and counts | Storage itself (R-5) |
| An upper bound on how much changed per commit | Pack count and size class per commit |
| Total volume by size class; not the depth of the trees and not where in a tree a change lies | A commit's manifests and the nodes of the path index, the key table and the location tree share meta packs, and the nodes of the pack table go in packs of their own ([FS-58](#105-storage-tables-and-references), part 7d1): a commit whose new nodes and manifests fit one pack of the writer's meta class (4 MiB by default) stores two meta packs, one shared and one for the pack table, whatever the depth of any tree (2 to 4 levels from 100 to 1,000,000 files, FS-95) and wherever the change lies. Their size classes are the smallest that hold the bytes, so what a backend learns is the total volume of the new nodes, by class. Measured in a release build, one new directory in a vault of 100, 2,000 and 8,000 files of 64 bytes (and one of 16 MiB) stored 513, 1,281 and 4,353 KiB in 2 packs each, where the nodes of each tree sat in packs of their own before (10, 100 and 377 packs, 2,563, 26,387 and 100,422 KiB). Since part 7d2 a commit edits the trees and writes only the nodes its changes touch and their paths to the root (FS-95 item 9), so the volume of a small commit's new nodes follows the change and the depth and not the vault: a test (`tests/pack_sharing.rs`) shows the same classes for one new file in a vault of 100 and one of 2,500 files (a shared meta pack and a pack-table pack, both of the smallest class, 256 KiB), where a rebuild gave a shared pack of 2 MiB at 2,500 files. Measured with the probe of part 7d2 (release build, memory backend, vaults of 100, 2,000 and 8,000 files of 64 bytes and three files of 8 MiB at the front, middle and end of the key order, each change on a copy of the same vault, at the front, the middle and the end of the key order): one new directory or one removal stores 2 packs of class 18 (512 KiB) at every size and every place, where the code before edits stored 512, 1,280 and 4,352 KiB (classes 18 and 18, 20 and 22 at 8,000 files); one new small file stores 3 packs of class 18 (768 KiB, the data pack and the two meta packs; before 768, 1,536 and 4,608 KiB); a changed byte in the middle of an 8 MiB file stores 3 packs of 768 to 1,024 KiB (a data pack of class 18 or 19 for the changed chunks and the two meta packs), wherever the file lies in the key order. So the number and classes of a small commit's packs no longer depend on the size of the vault or on where in the key order the change lies, and a commit that changes nothing stores no pack at all (the root it puts names the four trees of the one before). What a backend learns of a small commit is therefore the volume of its data and that two small meta packs were written; the time to commit one directory fell from 5, 62 and 241 ms to 4.5, 9 and 16 ms at 100, 2,000 and 8,000 files. What still grows with the vault is the reading, not the writing: the same commit makes 9, 9 and 14 backend reads of 2.0, 3.8 and 11 MiB (7, 7 and 12 reads of 1.5, 4.9 and 18 MiB before), and the pack table, read whole when the base root is opened and again for the new root (since v0.44 an index of 24 bytes a pack and a cache of records of 2 MiB are held, where about 270 bytes a pack with one shard ID and 32 more for each further one were; at most 2^20 packs and 2^28 bytes of encoded records, `MAX_PACK_RECORDS` and `MAX_PACK_TABLE_BYTES`), is what grows by design: its reads are one shard for each pack that holds its nodes, and one such pack for each commit that wrote it (part 7e: a vault of 50,000 files built in 13 commits makes 50 reads for one mkdir against 10 at 100 files); a data change also reads the chunks of the file it compares with. At 50,000 files one directory or removal still stores 2 packs of 512 KiB (in 29 to 36 ms) and makes 46 to 48 backend reads of 25 to 33 MiB, where the code before edits stored 7 packs and 24,833 KiB in 1.6 to 1.8 s and read 83 MiB in 56 reads, of which the pack table, read whole twice, is part (which part was not separated). While the root names garbage-collection candidates a commit keeps only the nodes whose pack has no candidate shard (FS-91, v0.25), and writes every node again if its list changes. Measured again in part 7e (release build, memory backend, `benches/scale.rs`, medians of three): the same two or three packs (512 or 768 KiB, one or two listed in the table and one of the table's own) at 100, 2,000, 8,000 and 50,000 files and, for one mkdir, 4.5, 11.6, 22.3 and 32.6 ms with 10, 10, 17 and 51 backend reads (the backlog text has the other operations and the figures of the code before) |
| Nothing of where a node ends | Node boundaries are bits of a keyed hash of the names (FS-95), nodes are 3 to 15 KB and sit in packs of 256 KiB or more, so neither a boundary nor a node size is visible, only that a commit wrote some packs. A small edit shows that something near a path of nodes changed, never where in the tree. This assumes that an observer cannot tell whether one inserted name made a node split. Since part 7d1 the number of a commit's meta packs does not show it while the nodes fit one pack, and what the class of the shared pack shows is the total volume, which a split changes by the bytes of one node. The oracle is reduced to the edges of the size classes, not removed: an observer who can bring the vault's meta volume just under a class edge (256 KiB, 512 KiB and so on, by creating files) and sees the class of the shared pack change after one more name learns that the name made a node split, so, as before, one bit per name it probes (format 0 accepts this; padding a commit's meta volume to fixed classes would close it, and is not done). One that can still tell (by the class of a pack at a size-class edge, or its timing) learns one bit per name it probes, whether the name is a candidate (1/32), and with candidates only can fill a range of names that no natural cut ever ends, so that one change in it rewrites the run of nodes up to the hard bounds: no bound breaks and no key is learned, since the bits are those of a PRF |
| Whether a commit reused chunks of an ordinary file | Fewer new data packs (residual of [FS-55](#104-blobs)) |
| How many chunks of one version of an ordinary file repeat, for example runs of zeros cut at 1 MiB that share one keyed ID, which point to sparse regions | Less new pack space than the file's size needs (residual of [FS-55](#104-blobs)) |
| For a commit that changes one file: that file's approximate size and its set of packs | The commit's new packs are that file (Padmé bounds the leak per chunk, not per commit) |
| When shards are written and deleted, and which were written and deleted together; when compaction runs | Storage itself; garbage collection ([FS-91](#17-commit-rotation-and-garbage-collection)) |
| Key-management events: a root rotation (new `vault_id` and keyring), a passphrase change (rewritten slot), a revocation (device-set status) | Clear key files and device sets |
| A rough device class | Argon2id parameters are calibrated to the device (rounded to presets, [FS-41](#91-share-slot)) |
| Which packs are read together (P4, remote backends) | Fetch patterns |
| The account, client IP addresses and access times | The provider's own logs (R-22) |

It does not see paths, file names, chunk boundaries, chunk counts, manifest contents, log kinds or device names, and for commits that touch many files it does not see which pack belongs to which file or individual file sizes. The sealed part of each root is padded ([FS-78](#14-signed-vault-root-and-monotonicity)), so its size does not track the number of garbage-collection candidates.

### 2.2 Limits of format 0 in Phase 1

- **Monotonicity, not freshness.** A device rejects any root older than the last one it accepted ([FS-80](#14-signed-vault-root-and-monotonicity)). A device with no state (a fresh install, a recovery, a lost or restored `device/` folder) accepts any validly signed root, and no device detects a backend that stops showing new roots (freeze). E18 closes this (W5).
- **No retirement.** Retirement needs E8 (P4). KEK rotation alone does not renew DEKs (W4).
- **The recovery sheet is the root.** With t = 1 every share equals the secret ([FS-42](#92-share-plaintext-and-recovery-text)). A leaked sheet is a full compromise until the root is rotated ([FS-39](#8-key-hierarchy)).
- **A passphrase change does not revoke the old passphrase.** Old copies of the slot file (backend versions, retained roots, the user's own backups) still open the root with it. A passphrase that may have leaked needs a root rotation.
- **Deletion is not erasure.** A deleted file is unreachable from the current root at once, but stays recoverable by anyone holding the root until its packs are collected and the deletion horizon has passed ([FS-91](#17-commit-rotation-and-garbage-collection)); against old-key holders, only after E8 and the retention windows (P4).
- **Stateless readers trust the newest device set they are shown,** within the minimum the config pins ([FS-77](#133-device-set-and-revocation)).
- **One writer per vault**, and the compare-and-swap of [FS-87](#17-commit-rotation-and-garbage-collection) is defined for the local backend only.
- **Queue jobs are authenticated per device,** not per component ([FS-86](#16-queue-job-envelope)).
- **A manifest is one blob in one pack, which caps an object's size.** A sealed manifest holds the whole chunk list, so it is at most 2^24 − 4,100 = 16,773,116 bytes: the largest pack class less its smallest header (4,096) and trailer (4), since a blob never spans packs ([FS-59](#106-packs)). The envelope takes 106 bytes and the seal 72, which leaves a body of at most 16,772,938 bytes. A chunk-ref of a chunk of 64 KiB or more takes 79 bytes, so a version 1 manifest holds at most 212,313 chunks: about 13 GiB of 64 KiB chunks (the smallest an ordinary object has, apart from its last), 52 GiB at the 256 KiB average, and 207 GiB of 1 MiB chunks (the largest, and every chunk of a secret-class object). The limit on CBOR items in a document (2^22, [FS-11](#52-deterministic-cbor)) would allow 838,855 chunk-refs but is never the one reached, since each takes at least 72 bytes and the document is at most 16 MiB. A writer refuses a larger manifest (`Limit`) and no object above the cap can be written in format 0; splitting a manifest is a format change.

---

## 3. Overview

```mermaid
flowchart LR
    F["File bytes"] --> C["1. Chunk<br/>FastCDC, secret seed"]
    C --> Z["2. Compress<br/>zstd, skipped for secrets"]
    Z --> P["3. Pad<br/>Padmé"]
    P --> E["4. Encrypt<br/>CX-AEAD under the object DEK"]
    E --> K["5. Pack<br/>size-class packs, random pack key"]
    K --> R["6. Erasure-code<br/>RS k+m per pack (P1: none)"]
    R --> S["7. Shards<br/>named by their BLAKE3 hash"]
    E --> M["8. Manifest<br/>chunk list + Merkle root,<br/>signed by the device, sealed under the DEK"]
    M --> T["9. Trees<br/>path index, key table,<br/>location tree, pack table"]
    T --> V["10. Signed vault root"]
    V --> L["11. Log entry (P3)"]
```

**Read path.** Read the newest vault root and verify it ([FS-79](#14-signed-vault-root-and-monotonicity)). Open its sealed part. Walk the path index to the entry, take the DEK from the key table, resolve the manifest through the location tree and the pack table, open it, then resolve and open each data blob. Every hash is checked on the way down; a shard whose hash is wrong is discarded before decoding.

**Object graph.**

```mermaid
flowchart TB
    CFG["Vault config<br/>signed by the master key"] --> ROOT
    DSET["Device set<br/>signed by the master key"] --> ROOT
    ROOT["Signed vault root<br/>root_seq, prev_root_hash"] --> IDX["Path index"]
    ROOT --> KT["Key table<br/>object DEKs, wrapped"]
    ROOT --> LOC["Location tree<br/>blob → pack"]
    ROOT --> PT["Pack table<br/>pack → shards, pack key"]
    ROOT --> ES["Epoch set"]
    IDX --> MAN["Manifests"] --> BL["Data blobs"]
    LOC -. finds .-> MAN & BL & IDX & KT
    PT -. finds .-> PK["Packs"] --> SH["Shards"]
    ES --> EF["Epoch key files"]
    DSET --> DC["Device certificates"]
```

| Layer | Unit | Sealed under | Section |
| --- | --- | --- | --- |
| Content | Chunk → data blob | Key derived from the object DEK | [10](#10-data-path-chunks-blobs-packs-and-shards) |
| Object metadata | Manifest | Key derived from the object DEK | [11](#11-object-manifest) |
| Vault metadata | Index, key-table, location and pack-table nodes | Keys derived from an epoch KEK | [10.5](#105-storage-tables-and-references), [12](#12-path-index) |
| Storage | Pack header, shard header | Keys derived from a random pack key | [10.6](#106-packs) |
| Trust | Config, device set, certificates, vault root | Master key and device keys (signatures) | [13](#13-vault-config-and-devices), [14](#14-signed-vault-root-and-monotonicity) |
| Keys | Share slots, keyring, epoch files | Root | [9](#9-key-files) |

---

## 4. Identifiers, primitives and randomness

### 4.1 Identifiers

| ID | Size | How it is made | In clear on a backend? |
| --- | --- | --- | --- |
| `vault_id` | 16 | `H(hash/vault-id, master_pk ‖ vault_nonce)[..16]` | Yes: config, directory name |
| `vault_nonce` | 16 | `getrandom` at `init` | Yes: config |
| `device_id` | 16 | `getrandom` at enrolment | Yes: certificates, device set, root |
| `object_id`, `dek_id`, `pack_id` | 16 | `getrandom` | No |
| `slot_id`, `share_set_id` | 16 | `getrandom` | Yes: share slots |
| `sender_id` | 16 | `getrandom`, per daemon component (a `device_id` on the bus) | Device-local: queue job names and envelopes ([16](#16-queue-job-envelope)) |
| `blob_id` (data, ordinary class) | 32 | `MAC(K_blobid, chunk plaintext)`, keyed per object | No |
| `blob_id` (data, secret class; meta) | 32 | `getrandom` | No |
| `shard_id` | 32 | `H(hash/shard-id, whole shard file)` | Yes: file name |
| `key_id` | 32 | `H(hash/key-id, public key)` | Yes: signed envelopes |
| `epoch`, `keyring_gen`, `share_set_version` | u32 | Counter from 1 | Yes: key-file names and fields |
| `root_seq`, `config_seq`, `device_set_seq`, `cert_seq` | u64 | Counter from 1 | Yes |
| `object_version`, log `seq` | u64 | Counter from 1 | No (log `seq` from P3: yes) |

**FS-01.** Keys, salts, random IDs and the randomness that every nonce is hedged with MUST come straight from the kernel (`getrandom`) (M-36, T-81). Linux reseeds it after a VM restore only when the hypervisor exposes a VM generation ID (`vmgenid`, Linux 5.18 and later); without one, a restored snapshot can replay its random output. No nonce is therefore taken straight from `getrandom`: every nonce is hedged or synthetic (FS-29), so replayed randomness repeats a nonce only for an identical seal. Random IDs, salts and keys drawn after such a restore can still repeat; the commit's compare-and-swap on the vault root (FS-87) rejects a write that collides with one already committed. Implementations MUST NOT keep a user-space RNG that a fork could duplicate. The only seeded RNG is the test-vector generator, behind a feature that release builds cannot enable ([FS-94](#20-test-vectors)).

**FS-02.** A reader MUST recompute `vault_id` from `master_pk` and `vault_nonce` and reject a mismatch (`VaultId`). The `vault_id` the user holds (recovery sheet, first unlock) is the trust anchor: it pins the master key, so a backend cannot substitute its own (T-37). The comparison MUST be done by machine on all 16 bytes (typed, pasted or scanned), never by eye on a prefix. 128 bits resist second preimages; if `vault_id` ever becomes a global name across users, it grows to 32 bytes in a new format.

**FS-03.** An all-zero key, ID, salt, nonce or hash is invalid wherever it appears (`ZeroValue`). This blocks the "ghost key" pattern from the Nextcloud attacks. A CBOR `null` where the schema allows it is not a zero value.

**FS-04.** Counters start at 1. A 0 where a counter is required is `ZeroValue`. Counters MUST NOT wrap; a writer that would overflow one stops with an error.

### 4.2 Suite `0x0001`

**FS-05.** Format 0 has exactly one suite, `0x0001` (M-33; answers OQ-5). A reader MUST reject any other suite ID in a format 0 file (`UnsupportedSuite`).

| Purpose | Primitive | Sizes (bytes) | Candidate crate |
| --- | --- | --- | --- |
| AEAD | XChaCha20-Poly1305 inside CX-AEAD | key 32, nonce 24, tag 16, commitment 32 | `chacha20poly1305` |
| Key derivation | HKDF-SHA-256 ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) | output 32 | `hkdf`, `sha2` |
| Hashes, Merkle trees, MACs | BLAKE3-256 (plain and keyed mode) | output 32 | `blake3` |
| Signatures | Ed25519, pure, strict verification ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)) | public key 32, signature 64 | `ed25519-dalek` (version pinned) |
| Passphrase | Argon2id v0x13 ([RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)) | salt 32, output 32 | `argon2` |
| Secret sharing | Shamir over the Ristretto255 scalar field; Feldman VSS from P4 | share 32 | `vsss-rs`, `curve25519-dalek` |
| Erasure coding | Reed-Solomon over GF(2^16) | — | `reed-solomon-simd` |
| KEM (*Reserved P4*) | X-Wing ([draft-connolly-cfrg-xwing-kem-11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html)) | encapsulation key 1216, ciphertext 1120, shared secret 32 | `x-wing`, or `ml-kem` with `x25519-dalek` |

Why XChaCha20-Poly1305: 192-bit nonces need no counters, it needs no AES hardware, and the per-nonce subkey of CX-AEAD removes any per-key usage limit (T-38). AES-256-GCM is not in format 0. There is no FIPS mode: XChaCha20, BLAKE3 and Argon2id are not FIPS-approved, so a FIPS suite would be a new suite on a validated module, planned after 1.0 as the backlog's FIPS suite item (OQ-13, decided).

---

## 5. Encoding

### 5.1 Preamble

Every file starts with a 20-byte preamble in clear. Its first 16 bytes are part of every signature input and of the shard-header AAD; `fmt` and `suite` are part of every AAD.

```text
 0                         8       10      12  13  14      16              20
+-------------------------+-------+-------+---+---+-------+---------------+
| magic                   | fmt   | suite |typ|sv | flags | body_len      |
| 89 43 48 58 0D 0A 1A 0A | u16be | u16be |u8 |u8 | u16be | u32be         |
+-------------------------+-------+-------+---+---+-------+---------------+
  magic    "\x89CHX\r\n\x1a\n": high bit, name, CR LF, ^Z, LF (catches
           7-bit and line-ending damage, as in PNG)
  fmt      format_version, 0x0000 for format 0
  suite    suite_id, 0x0001
  typ      file type (registry below)
  sv       struct_version of that file type, 1 in format 0
  flags    MUST be 0x0000 in format 0
  body_len number of bytes after the preamble
```

| Code | File type | Section | Max `body_len` | Phase |
| --- | --- | --- | --- | --- |
| 0x01 | Vault config | [13.1](#131-vault-config) | 64 KiB | P1 |
| 0x02 | Share slot | [9.1](#91-share-slot) | 64 KiB | P1 |
| 0x03 | Keyring | [9.3](#93-keyring) | 4 KiB | P1 |
| 0x04 | Epoch key file | [9.4](#94-epoch-key-file) | 16 MiB | P1 |
| 0x05 | Vault signing key | [9.5](#95-vault-signing-key) | 4 KiB | P1 |
| 0x06 | Device certificate | [13.2](#132-device-certificate) | 64 KiB | P1 |
| 0x07 | Device key (device-local) | [9.6](#96-device-key) | 64 KiB | P1 |
| 0x08 | Shard | [10.7](#107-shard-file) | 2^24 + 168 | P1 |
| 0x09 | Vault root | [14.1](#141-root-fields) | 1 MiB | P1 |
| 0x0A | Device state (device-local) | [14.2](#142-device-state) | 64 KiB | P1 |
| 0x0B | Log segment | [15](#15-genome-log-entry) | 16 MiB | P3 |
| 0x0C | Snapshot record | [14.1](#141-root-fields) | 1 MiB | P3 (v0.53) |
| 0x0D | Queue job (device-local) | [16](#16-queue-job-envelope) | 1 MiB | P1 |
| 0x0E | Log key | [15](#15-genome-log-entry) | 4 KiB | P3 |
| 0x0F | Token wrapper | — | 64 KiB | *Reserved P4* (E14) |
| 0x10 | Device set | [13.3](#133-device-set-and-revocation) | 1 MiB | P1 |
| 0x11–0x1F | Unassigned | — | — | — |
| 0x20–0x2F | Nested types: never files, only synthetic preambles ([FS-13](#53-aad-kdf-context-and-signature-input)) | — | — | — |
| 0x30–0xEF | Unassigned | — | — | — |
| 0xF0–0xFF | Private use; rejected on a backend | — | — | — |

**FS-06.** A file whose first 8 bytes are not the magic is rejected (`Magic`). An unknown file type, a nested type used as a file, or a private-use type read from a backend is rejected (`UnknownType`). The type MUST match the type implied by the file's path ([FS-92](#18-directory-layout), `NameMismatch`).

**FS-07.** `flags` MUST be zero (`Flags`). `body_len` MUST NOT exceed the maximum for the type, checked right after reading the preamble (`Limit`), and MUST equal the number of bytes that follow; extra bytes are `TrailingBytes` and missing bytes are `Truncated`. A reader checks the preamble in this order and reports the first failure (FS-93): magic (`Magic`; a file shorter than the magic that matches it so far is `Truncated`), 20 bytes present (`Truncated`), `fmt` (`UnsupportedFormat`), `suite` (`UnsupportedSuite`), `typ` (`UnknownType`), `sv` (`UnsupportedStruct`), `flags` (`Flags`), `body_len` against the cap (`Limit`), then the actual body length.

### 5.2 Deterministic CBOR

Bodies are CBOR ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)) except where a fixed binary layout is given (shards, packs, wraps, share plaintexts).

**FS-08.** Bodies MUST use the core deterministic encoding of RFC 8949 section 4.2.1: shortest-form integers and lengths, definite lengths only, no duplicate keys, and map keys sorted **bytewise lexicographically by their encoded bytes** (not the length-first order of RFC 7049; so key 24, encoded `0x18 0x18`, sorts before key -1, encoded `0x20`). Floats, tags, `undefined` and simple values other than `true`, `false` and `null` MUST NOT appear, also inside fields typed `any`. A reader MUST reject any input whose bytes differ from the deterministic encoding of its value (`NonCanonical`), by re-encoding or by equivalent checks in a strict decoder. The decoder MUST keep unknown values as raw bytes so the re-encoding is exact, MUST apply the limits of FS-11 while decoding, and MUST apply this rule again to every CBOR item carried inside a byte string (envelope bodies, sealed plaintexts, pack headers, `kdf-params`). None of the candidate CBOR crates guarantees canonical decoding on its own, which is why this rule is written for all of them.

**FS-09.** Maps use integer keys in the range −2^31 to 2^31 − 1. A **negative** key is *critical*: a reader that does not know it MUST reject the file (`UnknownCritical`). A key of 0 or more is *non-critical* ([FS-20](#6-versioning-and-no-downgrade)). Integer values are unsigned 64-bit unless a table says otherwise; negative integers below −2^63 are rejected (`Schema`).

**FS-10.** Text strings MUST be valid UTF-8 (RFC 8949 §5.3.1) and MUST NOT contain control characters (Unicode category Cc: C0, DEL and C1) or bidirectional formatting characters (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069); `.size` limits count bytes. An optional field is encoded by leaving its key out, never as `null`; `null` is allowed only where a schema says `/ null`. A value of the wrong type, a missing required key, a wrong size or an out-of-range enum value is `Schema`. Paths are byte strings, never text strings.

**FS-11.** Limits, checked before any allocation (T-39):

| Limit | Value |
| --- | --- |
| `body_len` per file type | Table in [5.1](#51-preamble) |
| One CBOR document | 16 MiB |
| Nesting depth | 8 |
| Items in one array, or entries in one map | 2^20, and pre-allocation never above `min(declared, remaining bytes)` |
| Items in one document, counted recursively | 2^22; every head counts once, containers included, so a map entry counts as two |
| One byte string | 16 MiB |
| Decompressed chunk | `plain_len` from the manifest, at most 1 MiB ([FS-53](#102-compression)) |
| Inner plaintext payload | `payload_len` at most 2^20 ([FS-54](#103-padding-and-inner-plaintext)) |
| Sealed data blob | `ct_len` from the manifest, 78 to 1,081,416 bytes, checked for the whole chunk list when a manifest is opened for reading ([FS-67](#11-object-manifest)) |
| Tree fan-out (index, key-table, location and pack-table nodes) | 4,096 entries per node |
| Tree node size (the same four trees and the GC-candidate tree) | 2,097,152 bytes (2^21) of CBOR plaintext per node, checked from the length before the node is decoded ([FS-95](#202-file-schema)); at least 16 items between natural cuts (a writer's rule) |
| Tree depth | 16 |

Exceeding a limit is `Limit`, except a `plain_len` above 2^20, which is `Decompress` (FS-53), and a `ct_len` under 78, which is `Truncated` (FS-67). A declared string length or container count larger than the bytes left in the document is `Limit` too, decided at that item's head, before anything is read or allocated for it; input that ends inside a head is `Truncated`.

### 5.3 AAD, KDF context and signature input

**FS-12.** Every AAD is a fixed-width concatenation `u8 len(label) ‖ label ‖ field_1 ‖ … ‖ field_n`, and every KDF context is `field_1 ‖ … ‖ field_n` alone (`KDF` prepends its label once). Each field has the width given for its structure (IDs at full size, counters as `u32be` or `u64be`). A label is its full ASCII string, for example `crypthix/v0/kdf/cx-key` (22 bytes), and `len` is its byte length. Variable-length data enters only as its hash `H(hash/aad-part, data)`. Every AAD contains `fmt ‖ suite` right after its label, except where a structure gives `preamble[0..16]`, which includes them.

**FS-13.** A signed body is a *signed envelope*, a CBOR array `[body, signer, sig]`:

```cddl
signed-envelope = [
  body:   bstr,              ; deterministic CBOR of the inner map, kept as bytes
  signer: bstr .size 32,     ; key_id of the signing public key
  sig:    bstr .size 64,     ; Ed25519 signature
]
```

The signature input, inspired by [DSSE PAE](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) (lengths here are binary, not decimal), is:

```text
sig_input = u8 len(type_label) ‖ type_label ‖ ctx[16] ‖ signer[32] ‖ u64be(len(body)) ‖ body
```

`type_label` is one of the `sig/` labels of [7.1](#71-label-registry). `ctx` is `preamble[0..16]` for a file, and for an envelope nested inside another structure it is a **synthetic preamble**: the magic, `fmt`, `suite`, the nested type code below, `struct_version` 1 and `flags` 0. The verifier MUST look up the key by `signer`, check the signature on the raw `body` bytes, and only then decode the body. Both the type label and the context are signed, so a valid signature for one structure is never valid for another (the class of type confusion seen in cosign CVE-2022-35929).

| Nested type | Code | Type label |
| --- | --- | --- |
| Manifest | 0x20 | `sig/manifest` |
| Log entry | 0x21 | `sig/log-entry` |
| Device proof of possession | 0x22 | `sig/device-pop` |
| Epoch device wrap | 0x23 | `sig/epoch-device-wrap` |

**FS-14.** Ed25519 verification MUST be strict: use `verify_strict` of a pinned `ed25519-dalek` version, which rejects S ≥ L, small-order R and weak public keys. In addition, the reader MUST re-encode the decoded A and R and compare them with the input bytes, so non-canonical encodings fail too. A key that is not in the prime-order subgroup, whether of small order (`is_weak()`) or with a torsion component (mixed order, which `verify_strict` alone accepts), is never certified or accepted (`WeakKey`); every key made from a seed passes. TV-14 runs the [ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck) cases. A failed signature is `Signature`.

**FS-15.** Every comparison of a tag, commitment, MAC, hash or key ID that decides authenticity MUST run in constant time.

---

## 6. Versioning and no-downgrade

| Layer | Where | Changes when | Reader on unknown value |
| --- | --- | --- | --- |
| Magic and file type | Preamble, every file | Never (magic); new file kind (type) | Reject |
| `format_version` | Preamble, config, vault root | The whole format changes | Reject |
| `suite_id` | Preamble, every AAD | Never within a format (FS-05) | Reject |
| `struct_version` | Preamble | One file type changes inside a format | Reject |
| Feature bits | Config and vault root | A phase adds optional structure | By class ([FS-21](#6-versioning-and-no-downgrade)) |

**FS-16.** A reader MUST reject an unknown `format_version` (`UnsupportedFormat`) and any suite other than the one pinned for that format (`UnsupportedSuite`). It MUST NOT fall back to another format or suite (gocryptfs audit, Seafile downgrade).

**FS-17.** Every file's `format_version` and `suite_id` MUST equal those in the vault's signed config and current root. A file that differs is `Downgrade` (T-78), even if it would otherwise verify.

**FS-18.** `min_format_version` sits in the signed config and in every vault root and MUST NOT decrease from one to the next. Each device keeps the highest value it has seen ([FS-81](#14-signed-vault-root-and-monotonicity)) and rejects anything below it (`Downgrade`).

**FS-19.** An unknown `struct_version` for a known file type is rejected (`UnsupportedStruct`).

**FS-20.** Inside a map, an unknown critical (negative) key is `UnknownCritical`. An unknown non-critical key is ignored for meaning but stays authenticated. Non-critical keys follow PNG's safe-to-copy idea:

| Key range | When a writer rewrites the structure without understanding the key |
| --- | --- |
| 0 – 4,095 | Copy unchanged (safe to copy) |
| 4,096 and above | Drop (its meaning may depend on fields the writer changes) |

The keys of 0 to 4,095 that a structure keeps on rewrite take at most 1,024 bytes in one entry ([FS-95](#202-file-schema)).

**FS-21.** The config and every vault root carry `features = {-1: compat, -2: ro_compat, -3: incompat}`, three u64 bit sets (ext4 style). An unknown `incompat` bit: reject (`Feature`). An unknown `ro_compat` bit: the reader may read, but MUST NOT write, commit or garbage-collect (`Feature` on write). All three keys are always present, zero when empty; production writers set no GREASE bits; a root's sets MUST include every bit set in the config. An unknown `compat` bit: ignore. Every phase that adds structure holding references to shards MUST add a `ro_compat` bit, so an older writer cannot delete what it does not know about. Format 0 assigns:

| Bit | Class | Meaning | Phase |
| --- | --- | --- | --- |
| 0 | `ro_compat` | Genome log present (`log_head`) | P3 |
| 1 | `ro_compat` | Snapshots present (`snapshot_set`) | P3: set by `init` in every new vault (v0.53); a vault made before cannot gain it (FS-24) |
| 2 | `ro_compat` | Erasure coding with m > 0 | *Reserved P4* |
| 3 | `incompat` | Several devices may write | *Reserved P4* |
| 42, 58, 63 | any | GREASE ([FS-22](#6-versioning-and-no-downgrade)) | — |

**FS-22.** GREASE ([RFC 8701](https://www.rfc-editor.org/rfc/rfc8701)). Every value of the form `0x?A?A` (16 values: `0x0A0A`, `0x1A1A`, … `0xFAFA`) is reserved in every 16-bit-or-wider integer registry (map keys, in both their positive form v and their negative form −v, and log kinds) and MUST NOT be assigned; a negative GREASE key is ignored like a positive one, not treated as critical; bit numbers 42, 58 and 63 are reserved the same way in capability and feature bit sets. Readers MUST ignore GREASE map keys and GREASE bits, and MUST skip log entries of a GREASE kind. A GREASE map entry is ignored for meaning only: it stays among the unknown entries, so the structure re-encodes to exactly its bytes (FS-08) and FS-20 decides whether a rewrite keeps it. An unknown non-GREASE capability bit grants nothing. An unknown non-GREASE log kind is kept and shown as unknown. Test writers emit GREASE values at random and TV-17 includes them, so a reader that rejects them fails its tests.

**FS-23.** There is no in-place migration. A new format is reached by copying: read every object under the old format, write it into a new vault root under a new epoch and the new format, then raise `min_format_version` (the model of `borg transfer`).

**FS-24.** Format 0 is a draft. Any 0.x release MAY change it, and a vault made by one 0.x release may need a fresh `init` under the next. Format 1 freezes at the external audit before 1.0. From format 1 on, readers MUST read every frozen format at or above the signed `min_format_version`, and writers write only the newest.

---

## 7. Domain separation and committing AEAD

### 7.1 Label registry

Every label has the form `crypthix/v0/<class>/<purpose>` and serves exactly one purpose.

| Class | Labels |
| --- | --- |
| `kdf/` | `root`, `root-commit`, `keyring-wrap`, `vault-sign-wrap`, `device-key-wrap`, `device-state`, `config-seal`, `canary-seed`, `gear`, `log-key-wrap`, `queue-mac`, `dek-wrap`, `pack-key-wrap`, `index-key`, `key-table-key`, `location-key`, `pack-table-key`, `tree-split-key`, `root-seal`, `manifest-key`, `chunk-key`, `blob-id-key`, `plaintext-mac-key`, `pack-header-key`, `shard-header-key`, `shard-nonce`, `cx-key`, `cx-commit`, `cx-nonce` |
| `aad/` | `share-slot`, `keyring`, `epoch`, `vault-sign-key`, `device-key`, `dek-wrap`, `pack-key-wrap`, `blob-data`, `blob-meta`, `manifest`, `pack-header`, `shard-header`, `config-seal`, `root-seal`, `log-details`, `log-key` |
| `sig/` | `config`, `device-cert`, `device-pop`, `device-set`, `root`, `manifest`, `log-entry`, `snapshot`, `epoch-device-wrap` |
| `hash/` | `vault-id`, `key-id`, `shard-id`, `blob`, `pack`, `file`, `aad-part`, `cx-aad`, `merkle-manifest`, `root-chain`, `log-chain`, `recovery-check` |

`H(label, x) = BLAKE3(u8 len(label) ‖ label ‖ x)`. `KDF(ikm, salt, label, ctx) = HKDF-Expand(HKDF-Extract(salt, ikm), u8 len(label) ‖ label ‖ ctx, 32)`; an empty salt is HKDF's default of 32 zero bytes. Every hash of a whole file (`*_file_hash`, `config_hash`, `device_set_hash`, `cert_hash`) is `H(hash/file, file)`; `pack_hash = H(hash/pack, pack bytes)`. KDF contexts do not repeat `fmt` and `suite`: every AAD already carries them, and the labels carry the format.

**FS-25.** Each key has one purpose and is derived under one label. A key MUST NOT be used with two primitives or two labels (the key reuse that the gocryptfs audit and the MEGA attacks exploited). The one exception is CX-AEAD's own use of its key K as an HKDF PRK under `cx-key`, `cx-commit` and `cx-nonce` (FS-27, FS-29): one primitive, three labels whose infos differ in their first byte, so the outputs are independent. Signing seeds are used only for signing.

**FS-26.** HKDF-SHA-256 is the only KDF. BLAKE3 is used for `H` and, in keyed mode, only under keys that `KDF` derived for that one purpose.

### 7.2 CX-AEAD

CX-AEAD wraps XChaCha20-Poly1305 so every ciphertext commits to its key, nonce and AAD. Since decryption is deterministic, that also fixes the message: committing to key, nonce and AAD gives full commitment, CMT-4 in [RFC 9771](https://datatracker.ietf.org/doc/rfc9771/), by the argument of [Bellare–Hoang](https://eprint.iacr.org/2022/268) (M-9, T-36). It follows the pattern of the [AWS Encryption SDK committing suites](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/algorithms-reference.html): a subkey and a commitment value derived from the key, the nonce and the context.

**FS-27.** Every encrypted field in format 0 MUST be a CX-AEAD Seal; bare XChaCha20-Poly1305 MUST NOT appear. Seal, for a 32-byte uniformly random key K:

```text
Seal(K, AAD, pt, nonce):
  a     = H(hash/cx-aad, AAD)
  K_enc = HKDF-Expand(K, u8 len ‖ "crypthix/v0/kdf/cx-key"    ‖ nonce ‖ a, 32)
  C     = HKDF-Expand(K, u8 len ‖ "crypthix/v0/kdf/cx-commit" ‖ nonce ‖ a, 32)
  ct, tag = XChaCha20-Poly1305(K_enc, nonce, AAD, pt)
  return nonce ‖ C ‖ ct ‖ tag
```

HKDF-Expand is keyed directly by K, which RFC 5869 section 3.3 allows for uniform keys; every K in this format is 32 uniform bytes. This keeps the secret in HMAC's key slot (the standard PRF assumption) instead of using the public nonce as the HKDF salt.

```text
 0          24                     56                     56+len(pt)   +16
+-----------+----------------------+----------------------+-----------+
| nonce [24]| commitment C [32]    | ciphertext [len(pt)] | tag [16]  |
+-----------+----------------------+----------------------+-----------+
  overhead: 72 bytes. A wrapped 32-byte key is 104 bytes.
```

**FS-28.** A key wrap and a data seal never share an AAD label: the key-wrap labels (`keyring`, `epoch`, `vault-sign-key`, `device-key`, `dek-wrap`, `pack-key-wrap`, `log-key`) are sealed and opened only as wrapped keys, so a wrapped key's bytes never reach a caller and chosen bytes never become a key (backlog rule 9). A seal shorter than its 72 bytes of overhead is `Truncated`, and an all-zero nonce is `ZeroValue` (FS-03). Open MUST recompute `C` and compare it in constant time before it checks the tag. Any change to the key, nonce or AAD therefore fails as `Commitment`; only a change to the ciphertext or tag reaches `AeadTag`. Both names exist only inside `crypthix-crypto` (behind a `vectors` feature for TV-05); every caller outside that crate sees the one opaque error `Decrypt`, so there is no oracle. An open whose commitment holds but that gets no protected memory for its plaintext fails with a memory error of `crypthix-crypto`, not a format error and never `Decrypt`, so memory pressure is not mistaken for tampering; it reveals nothing, since only a genuine nonce and commitment get that far.

**FS-29.** Nonces are 24 bytes and come in two kinds. Neither is taken straight from `getrandom`: following the hedging framework of [Ristenpart and Yilek (NDSS 2010)](https://www.cs.toronto.edu/~ristenpart/papers/sslhedge.html), the randomness is mixed with the key, the AAD and the plaintext, so repeated randomness (a VM restored from a snapshot, T-81) leaks at most that two seals are equal, the minimum any deterministic scheme leaks ([RFC 8452](https://www.rfc-editor.org/rfc/rfc8452)). This is a privacy bound; authenticity rests, as always, on the commitment and the Poly1305 tag under the per-nonce key:

| Kind | Used for | Nonce |
| --- | --- | --- |
| Hedged | Every sealed field except shard headers: data and meta blobs, manifests, pack headers, config and root sealed parts, log bodies, and key wraps (slots, keyring, epoch files, vault signing key, device keys, DEK and pack-key wraps) | `MAC(K_n, rand[32] ‖ a ‖ pt)[..24]` with `K_n = HKDF-Expand(K, u8 len ‖ "crypthix/v0/kdf/cx-nonce", 32)` and `rand` from `getrandom` (M-36). If the RNG repeats its output, only an identical seal gets the same nonce, and then the same ciphertext, which leaks only equality; if the RNG fails, nothing is sealed. It costs one keyed BLAKE3 pass over the plaintext before encryption |
| Synthetic (SIV) | Shard headers | `MAC(K_shn, a ‖ header plaintext)[..24]`: a rebuilt shard is byte-identical ([FS-62](#107-shard-file)), and a different header under the same key gets a different nonce except with probability about q²/2^193 for q headers (the 192-bit truncation) |

**FS-30.** A key lookup that misses (an unknown `dek_id`, epoch, pack or `key_id`) is `MissingKey`. It MUST NOT produce a default, zero or derived stand-in key.

---

## 8. Key hierarchy

This replaces the diagram in [vision 5.4](project-vision.md#54-key-hierarchy). Everything that must be retirable is random and stored wrapped; nothing retirable is derived from the root.

```mermaid
flowchart TB
    subgraph SHARES["Share slots (t of n)"]
        PW["Passphrase slot<br/>Argon2id"]
        RC["Recovery share<br/>printed, never stored"]
        TPM["TPM slot (P3)"]
        DEVS["Device slots (P4)"]
    end
    SHARES -- "recombine in protected memory" --> S["Root secret s<br/>(random Ristretto255 scalar)"]
    S -- HKDF --> RK["Root key"]
    RK -- wraps --> KR["Keyring key (random, per generation)"]
    KR -- wraps --> KEK1["Epoch KEK e1 (random)"]
    KR -- wraps --> KEK2["Epoch KEK e2 (random, active)"]
    KEK2 -- "wraps (key table)" --> DEK["Object DEKs (random)"]
    KEK2 -- "wraps (pack table)" --> PKK["Pack keys (random)"]
    KEK2 -- HKDF --> TK["Index, key-table, location,<br/>pack-table and root-seal keys"]
    DEK -- HKDF --> CK["Chunk and manifest keys"]
    PKK -- HKDF --> HK["Pack and shard header keys"]
    RK -- wraps --> VSK["Vault master signing key (random)"]
    VSK -- "certifies, signs device set" --> DC["Device certificates"]
    DK["Device signing keys<br/>one per device"] -- "sign roots, manifests, log" --> SIGNED["Roots, manifests, log entries"]
    DC -. names .-> DK
    RK -- HKDF --> CAN["Canary seeds, queue and device-state MAC keys"]
    XW["Device X-Wing keys (P4)"] -- "signed wrap of epoch KEK" --> KEK2
```

**FS-31.** The root secret `s` is a uniformly random, canonically encoded Ristretto255 scalar (32 bytes, below the group order ℓ), sampled as `Scalar::from_bytes_mod_order_wide(getrandom[64])`. The root key is `RK = KDF(s, -, kdf/root, vault_id)`. Neither is ever stored whole; only share slots and the printed recovery share hold `s`, and only protected memory (the key pool of `crypthix-crypto::secure_mem`, O1) holds them once recombined.

**FS-32.** The keyring key is 32 random bytes per keyring generation, stored wrapped under `KDF(RK, -, kdf/keyring-wrap, vault_id ‖ u32be(gen))`.

**FS-33.** Each epoch KEK is 32 random bytes, stored wrapped under the keyring key. An epoch KEK MUST NOT be derived from the root, from the keyring key or from another epoch, and the format holds no chain from one epoch to the next (M-34, T-79).

**FS-34.** Each object has a random 32-byte DEK and a random 32-byte `dek_salt`, created with the object and replaced only by full re-encryption (E8, P4). DEKs are wrapped under an epoch KEK in the **key table** ([10.5](#105-storage-tables-and-references)), never inside the manifest, so KEK rotation rewrites only the key table.

**FS-35.** Each pack has a random 32-byte pack key, wrapped under an epoch KEK in its pack-table record. Pack headers and shard headers are sealed under keys derived from the pack key, so storage keys rotate with the pack table and no epoch number is needed in clear.

**FS-36.** The vault master signing key is a random Ed25519 key, stored wrapped under `KDF(RK, -, kdf/vault-sign-wrap, vault_id)`. It signs only the config, device certificates and device sets. It MUST NOT sign roots, manifests or log entries.

**FS-37.** Each device has its own Ed25519 signing key and certificate ([13.2](#132-device-certificate)). Roots, manifests, log entries and epoch device wraps are signed by the device that wrote them, so each is tied to one device and one device cannot forge another's history (M-14, T-34).

**FS-38.** Derived keys (all 32 bytes):

| Key | Input key | Salt | Label | Context |
| --- | --- | --- | --- | --- |
| `RK` | root secret `s` | — | `kdf/root` | `vault_id` |
| `root_commit` | `RK` | — | `kdf/root-commit` | `vault_id` |
| `K_keyring_g` | `RK` | — | `kdf/keyring-wrap` | `vault_id ‖ u32be(g)` |
| `K_vsign` | `RK` | — | `kdf/vault-sign-wrap` | `vault_id` |
| `K_devwrap` | `RK` | — | `kdf/device-key-wrap` | `vault_id ‖ device_id` |
| `K_state` | `RK` | — | `kdf/device-state` | `vault_id ‖ device_id` |
| `K_queue` | `RK` | — | `kdf/queue-mac` | `vault_id ‖ device_id` |
| `K_cfg` | `RK` | — | `kdf/config-seal` | `vault_id` |
| `K_canary` | `RK` | — | `kdf/canary-seed` | `vault_id` |
| `K_logkey` | `RK` | — | `kdf/log-key-wrap` | `vault_id` (P3) |
| `K_gear` | `chunker_seed` | — | `kdf/gear` | `vault_id` |
| `K_dekwrap_e` | `KEK_e` | — | `kdf/dek-wrap` | `vault_id ‖ u32be(e)` |
| `K_pkwrap_e` | `KEK_e` | — | `kdf/pack-key-wrap` | `vault_id ‖ u32be(e)` |
| `K_idx_e` | `KEK_e` | — | `kdf/index-key` | `vault_id ‖ u32be(e)` |
| `K_kt_e` | `KEK_e` | — | `kdf/key-table-key` | `vault_id ‖ u32be(e)` |
| `K_loc_e` | `KEK_e` | — | `kdf/location-key` | `vault_id ‖ u32be(e)` |
| `K_pt_e` | `KEK_e` | — | `kdf/pack-table-key` | `vault_id ‖ u32be(e)` |
| `K_split_e` | `KEK_e` | — | `kdf/tree-split-key` | `vault_id ‖ u32be(e) ‖ u8 kind` ([FS-95](#202-file-schema)) |
| `K_root_s` | `KEK_active` | — | `kdf/root-seal` | `vault_id ‖ u64be(root_seq)` |
| `K_man` | DEK | `dek_salt` | `kdf/manifest-key` | `vault_id ‖ object_id ‖ dek_id` |
| `K_chunk` | DEK | `dek_salt` | `kdf/chunk-key` | `vault_id ‖ object_id ‖ dek_id` |
| `K_blobid` | DEK | `dek_salt` | `kdf/blob-id-key` | `vault_id ‖ object_id ‖ dek_id` |
| `K_ptmac` | DEK | `dek_salt` | `kdf/plaintext-mac-key` | `vault_id ‖ object_id ‖ dek_id` |
| `K_ph` | pack key | — | `kdf/pack-header-key` | `vault_id ‖ pack_id` |
| `K_sh` | pack key | — | `kdf/shard-header-key` | `vault_id ‖ pack_id` |
| `K_shn` | pack key | — | `kdf/shard-nonce` | `vault_id ‖ pack_id` |

Canary seeds and MAC keys stay derived from the root because they protect no stored content and never need retiring.

**FS-39.** *Root rotation* replaces everything the old root could open or sign:
1. a new random root secret, new share slots and a new printed recovery share;
2. a new vault master signing key, and so a new `vault_id` (FS-02), printed on the new sheet and re-pinned by every device;
3. a new keyring generation and a new epoch (FS-90), with every tree node, DEK wrap and pack-key wrap re-sealed under it before the old keyring files are deleted from every store;
4. a new config, device set and certificates signed by the new master key.

Root rotation MUST happen when the threshold changes (for example from t = 1 to t ≥ 2 with U7), when a passphrase or recovery sheet may have leaked, and at every emergency retirement (member removal, device loss). It SHOULD happen at scheduled retirements. **Reading of step 2 (v0.31).** A new master key gives a new `vault_id`, and `vault_id` is in the AAD of every blob (FS-55, FS-57), so a rotation as step 2 and 3 write it is not a re-wrap of keys: every data blob would have to be sealed again under the new `vault_id`, which is the data re-encryption of E8 (W4) and not the KEK-only re-seal of E7. This item writes the new keys (`crypthix_keys::rotate_root`: root secret, slot, sheet, master key, keyring generation, epoch) in the new vault's store and nothing per object; the maintainer decided (v0.33, threat model OQ-20) that a root rotation is a copy into a new vault (FS-23): `vault_id` stays derived from `master_pk`, so the trust anchor of FS-02 does not change, and every blob is sealed again under the new `vault_id` by E8's re-encryption, which a complete `rotate` needs. Until all four steps are done, a leaked sheet is a full compromise. Afterwards, data written before the rotation stays readable to the old-root holder until E8 has re-encrypted it and the backends' retention windows have passed ([FS-47](#94-epoch-key-file)).

---

## 9. Key files

Key files are small CBOR files. Their clear fields are covered by the AAD of their own wrap; that is how M-10 binds the KDF parameters.

### 9.1 Share slot

`store/keys/slot-<slot_id hex>.chx`, file type `0x02`.

| Key | Field | Type | Size | Enc | Phase | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| -1 | `slot_id` | bstr | 16 | C | P1 | |
| -2 | `slot_kind` | uint | 1 | C | P1 | Registry below |
| -3 | `share_set_id` | bstr | 16 | C | P1 | |
| -4 | `share_set_version` | uint | 4 | C | P1 | |
| -5 | `threshold` | uint | 1 | C | P1 | t; 1 in P1 |
| -6 | `share_count` | uint | 1 | C | P1 | n; 2 in P1 |
| -7 | `kdf` | map | ~45 | C | P1 | Passphrase slots only |
| -8 | `wrap` | bstr | 106 | E | P1 | `Seal` of the 34-byte share plaintext ([9.2](#92-share-plaintext-and-recovery-text)) |
| -9 | `tpm` | map | var | C | *Reserved P3* | TPM2 public area, policy digest, NV index |

| `slot_kind` | Meaning | Phase |
| --- | --- | --- |
| 1 | Passphrase (Argon2id) | P1 |
| 2 | Recovery share. Never stored; the code exists so recovery text can name its kind | P1 |
| 3 | TPM 2.0 sealed share, salted session, PIN (M-19) | *Reserved P3* |
| 4 | Device share, wrapped to another device's X-Wing key | *Reserved P4* |
| 5 | KMS share (E15) | *Reserved P5* |

```cddl
share-slot = {
  -1 => bstr .size 16,          ; slot_id
  -2 => 1..5,                   ; slot_kind
  -3 => bstr .size 16,          ; share_set_id
  -4 => uint .size 4,           ; share_set_version
  -5 => 1..16,                  ; threshold t
  -6 => 1..16,                  ; share_count n
  ? -7 => kdf-params,           ; passphrase slots
  -8 => bstr .size 106,         ; CX-AEAD wrap
  ? -9 => { * int => any },     ; TPM, reserved P3
  * uint => any,                ; unknown non-critical keys (FS-20)
}

kdf-params = {
  -1 => 1,                      ; kdf_id: 1 = Argon2id
  -2 => 19,                     ; Argon2 version 0x13
  -3 => uint .size 4,           ; m_cost in KiB
  -4 => uint .size 4,           ; t_cost
  -5 => uint .size 1,           ; parallelism p
  -6 => bstr .size 32,          ; salt
}
```

The wrapping key of kind 1 is `Argon2id(passphrase, salt, m, t, p, 32)`. The wrap AAD is:

```text
aad = u8 len ‖ "crypthix/v0/aad/share-slot" ‖ fmt ‖ suite ‖ vault_id[16]
      ‖ slot_id[16] ‖ u8 slot_kind ‖ share_set_id[16] ‖ u32be share_set_version
      ‖ u8 t ‖ u8 n ‖ H(hash/aad-part, canonical CBOR of the slot map without key -8)
```

**FS-40.** The wrap AAD MUST cover every clear field of the slot, including the whole KDF block and any unknown keys. Changing any KDF parameter, the salt, the threshold or the set ID makes the wrap fail to open (`Commitment`; M-10, T-26).

**FS-41.** Argon2id parameters are checked **before** the KDF runs:

| Parameter | Floor (`KdfBelowFloor`) | Ceiling (`KdfAboveCeiling`) |
| --- | --- | --- |
| `m_cost` | 262,144 KiB (256 MiB) | 4,194,304 KiB (4 GiB) |
| `t_cost` | 3 | 32 |
| `p` | 1 | 4 |
| `m_cost × t_cost` | — | 16,777,216 KiB·passes (16 GiB·passes) |

**Passphrase normalization (v0.31).** The passphrase is normalized to Unicode NFKC before it is given to Argon2id, by both the writer and the reader of a slot: nothing else is done to it (no trimming, no case folding, no length rule), so the same typed passphrase opens the slot on any keyboard and system, whichever way accents or width forms compose (`e` and a combining acute, the ligature `ﬁ`, full-width letters). NFKC is the form NIST SP 800-63B names for memorized secrets, and it folds compatibility variants that NFC leaves apart, which is the safer reading of a typed secret. The Argon2id test vectors (TV-08) give raw bytes and do not normalize. A passphrase that holds an unassigned code point is normalized with the table of the Unicode version of the implementation; a later table that changes a form is a format change, because the passphrase would no longer open its slot. The floor stops a tampered file from weakening the KDF; the ceilings stop it from hanging the daemon (age caps scrypt for the same reason). Writers take KDF parameters from local calibration, rounded to one of four presets, never from an existing slot. A device records the parameters of each slot it has opened and refuses higher ones without user confirmation, so a backend cannot make every unlock slow. `init` calibrates to at least 1 second on the device and refuses a passphrase below a minimum strength estimate unless the user takes a generated one. **Reading (v0.32).** The four presets are 256 MiB with 3 passes and 1 lane, 512 MiB with 3 and 2, 1 GiB with 3 and 4, and 1 GiB with 5 and 4 (inside the floors and ceilings); `init` takes the cheapest whose derivation takes at least one second here (the dearest if none does), measured with a fixed passphrase and a fresh salt. A reader refuses to try more than 16 slot files, 256 keyring files and 1,024 epoch files (`Limit`, before any KDF runs), checks a slot's name and parameters before running it, and refuses a slot whose parameters are above those the device recorded for that slot (`opened_before`, from `slot_params` of the device state, 14.2) unless the user confirms; a slot with no record runs at any parameters inside the ceilings, which is the most a hostile backend can make one unlock cost, once for each of at most 16 slots, until the local storage item keeps the record. TV-08 pins the floors, ceilings and the binding of every clear field.

### 9.2 Share plaintext and recovery text

The share plaintext inside `wrap` is a fixed 34-byte layout: `u8 x ‖ u8 slot_kind ‖ y[32]`, where `y` is a canonical Ristretto255 scalar.

**FS-42.** Shares are points on a random polynomial over the Ristretto255 scalar field with `f(0) = s`. Field arithmetic MUST be constant time. For t ≥ 2 each share alone reveals nothing about `s`. For t = 1 the polynomial is the constant `s`, so **every share is the root secret**: in Phase 1 the printed recovery sheet is the root, and moving to t ≥ 2 MUST rotate the root ([FS-39](#8-key-hierarchy)), because an earlier sheet cannot be revoked. The passphrase only encrypts its share, so a routine change rewrites one slot and never reissues other shares (M-18). A routine change does not revoke the old passphrase, because old copies of the slot still open; a passphrase that may have leaked needs root rotation (FS-39).

**FS-43.** When shares are combined: `x` MUST be in `1..=n` and distinct (reject `x = 0` and duplicates, `ShareInvalid`); `y` MUST be a canonical scalar (`ShareInvalid`); all shares MUST carry the same `share_set_id` and `share_set_version` (`ShareMix`); and the recovered `s` MUST give the `root_commit` of the signed config (`RootCommit`). **Reading (v0.32).** In Phase 1 shares combine only for t = 1, where every share is the secret: the checks run as listed (`x` and the set parameters first, then the mix, then `Feature` for a threshold above 1) and shares of one set that differ in `y` are `ShareInvalid`. A recovery sheet used alone needs no combining. TV-16 pins each error. From P4, a share-set record signed by the master key carries Feldman commitments (t × 32 bytes, compressed Ristretto255 points), so a wrong share is caught before combining (T-33).

**FS-44.** Phase 1 uses a 1-of-2 set: the passphrase slot and a printed recovery share. Either one unlocks the vault alone (M-35).

**FS-45.** Recovery text encodes `share_set_id[16] ‖ u32be version ‖ u8 x ‖ u8 t ‖ u8 n ‖ y[32]` (55 bytes, 44 words) in the SLIP-39 wordlist (1,024 words, 10 bits each), followed by a 3-word RS1024 checksum whose customisation string is `crypthix-v0` followed by the `vault_id`: 47 words. A sheet used on the wrong vault therefore fails its checksum. It is **not** a SLIP-39 share; only the wordlist and checksum are borrowed, and the customisation string keeps wallets from importing it. A bad checksum is `Checksum`; a reader MAY try single-word corrections and confirm them with the checksum and `root_commit`. The sheet also prints, in clear and not secret: `vault_id` in Crockford Base32 with a check character (FS-02), the creation date, `share_set_version`, "share x of n", and a short fingerprint `H(hash/recovery-check, share_set_id)[..4]`. `init` makes the user type the sheet back before it finishes. The sealed root keeps a list of superseded `share_set_id`s with dates (key 5), so an old sheet fails with a clear message. The wordlist is SLIP-39 (its 10-bit words give the 47-word count); a QR code is OQ-16. **Readings (v0.31).** The customisation string is the 11 ASCII bytes `crypthix-v0` followed by the 16 raw bytes of the `vault_id`, each byte one value of the RS1024 input. Words are read case-insensitively and separated by any white space. Every text that is not 47 words of the list with a valid checksum for the vault, whatever is wrong with it (an unknown word, a missing or extra word, a changed word, another vault's sheet), is `Checksum`, so a sheet tells a typist nothing but that it is wrong; the fields are checked after the checksum: `x`, `t` and `n` in `1..=16` with `x` and `t` at most `n` (`ShareInvalid`), `y` a canonical scalar (`ShareInvalid`) and not zero (`ZeroValue`). **The vault ID text (v0.41).** The `vault_id` on the sheet is 26 Crockford Base32 symbols (`0-9A-Z` without `I`, `L`, `O` and `U`) of its 128 bits behind two zero bits, then one check symbol: the number modulo 37 written with `0-9A-Z*~$=U`, so a single wrong symbol, or two different neighbours swapped, is caught. A reader ignores case and dashes and reads `I` and `L` as `1` and `O` as `0`; any other text (26 or 28 symbols, an unknown symbol, a first symbol above `7`, a wrong check symbol, `U` anywhere but last) is not a vault ID, and the answer tells a typist nothing more than that. The machine comparison is always on all 16 bytes (FS-02). TV-16 pins it (the `VaultIdText` group, 21 cases written by the generator from bits) and the `id_text` fuzz target compares the code with a second reading of this paragraph.

### 9.3 Keyring

`store/keys/keyring-<gen>.chx`, file type `0x03`: `{-1: gen, -2: wrap[104]}`. AAD: `aad/keyring ‖ fmt ‖ suite ‖ vault_id ‖ u32be(gen)`.

### 9.4 Epoch key file

`store/keys/epoch-<epoch>.chx`, file type `0x04`. One file per live epoch.

| Key | Field | Type | Size | Enc | Phase | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| -1 | `epoch` | uint | 4 | C | P1 | |
| -2 | `keyring_gen` | uint | 4 | C | P1 | Generation whose key wraps this epoch |
| -3 | `created_at` | uint | 8 | C | P1 | Unix seconds |
| -4 | `wrap` | bstr | 104 | E | P1 | KEK under the keyring key |
| 1 | `device_wraps` | array | var | C | *Reserved P4* | Per device: signed envelope over `{device_id, xwing_ct[1120], wrap[104]}` |

AAD of `wrap`: `aad/epoch ‖ fmt ‖ suite ‖ vault_id ‖ u32be(epoch) ‖ u32be(keyring_gen) ‖ u64be(created_at)`.

**FS-46.** *Reserved P4.* Every device wrap of an epoch KEK MUST be a signed envelope (nested type `0x23`) by a device whose certificate has `admin`. Unsigned or wrongly signed wraps are rejected, so no one can wrap a KEK of their choice to a device (M-38, T-37, T-82).

**FS-47.** Retiring epoch e (P4, after E8 has moved all data off it): delete `epoch-<e>.chx` from every store, write a signed `Retire` log entry, and mark e `retired` in the next root's epoch set. A file for a retired epoch that reappears is rejected (`Retired`) and raises guard signal S8 (M-34). A reader that holds a verified root checks each key file it reads against that root's epoch set, before it opens the file's wrap (v0.32), so a retired KEK is never recovered; TV-09 pins the order against `NameMismatch`. **Reading (v0.36).** E7 marks an epoch retired in the root and deletes no file (E8 does, and the local backend deletes shards only), so a key file of an epoch the root lists as retired is present in every vault that has rotated: a reader that opens a vault skips such a file unread, and so every file below the oldest epoch the last verified root lists live (the retired list is capped at 64 entries, FS-90), without opening its wrap, so no retired KEK is recovered and the files that wait for E8 neither lock the vault out nor count against the reader's bound of 1,024 epoch files (`crypthix_keys::unlock`, `UnlockHints`). The one function that opens a single epoch file still refuses a retired one with `Retired` (TV-09). Two limits are part of the claim:
- Backends are assumed to keep deleted files for their retention window, so retirement protects against a later root compromise only after those windows end, or immediately if the root is rotated ([FS-39](#8-key-hierarchy); M-41, T-87).
- Retiring a KEK alone does not renew the DEKs it wrapped; only E8 re-encryption does (W4).

**FS-48.** *Reserved P4.* At each retirement the keyring generation rotates. Key files MUST NOT be Object-Locked longer than the E8 grace period, and retirement waits for the later of lock expiry and the grace period (M-41). Key files are mirrored to every backend, since losing the only copy of an epoch file loses everything it wraps.

### 9.5 Vault signing key

`store/keys/vault-sign.chx`, file type `0x05`: `{-1: master_pk[32], -2: wrap[104]}`, the wrap holding the 32-byte Ed25519 seed under `K_vsign`. AAD: `aad/vault-sign-key ‖ fmt ‖ suite ‖ vault_id ‖ master_pk`.

**Keys no AAD covers (v0.32).** The AADs of the keyring, epoch and vault signing key files and of the device key wrap cover none of the clear map, so an extra entry in them would be neither authenticated nor ever written by a writer. FS-20 says unknown non-critical keys stay authenticated, which these AADs cannot give, so the safer reading is that a reader refuses them (`Schema`), with one exception: key 1 of an epoch file and of a device key file (`device_wraps`, `kem_pk`, *Reserved P4*) is ignored, since its own signatures or key give it its meaning. The share slot keeps FS-20's rule, because its AAD hashes the whole map. TV-06 pins it (the `UncoveredKey` and `ReservedKey` cases).

### 9.6 Device key

`device/device-key.chx`, file type `0x07`. Device-local, never uploaded.

| Key | Field | Size | Enc | Phase |
| --- | --- | --- | --- | --- |
| -1 | `device_id` | 16 | C | P1 |
| -2 | `sig_pk` | 32 | C | P1 |
| -3 | `protectors`: array of `{-1: kind, -2: wrap}` | var | E | P1 |
| 1 | `kem_pk` | 1216 | C | *Reserved P4* |

Each wrap holds the Ed25519 seed (and from P4 the X-Wing seed), with AAD `aad/device-key ‖ fmt ‖ suite ‖ vault_id ‖ device_id ‖ u8 kind`.

| Protector kind | Wrapping key | Phase |
| --- | --- | --- |
| 1 | `K_devwrap` from the root | P1 |
| 2 | TPM 2.0 sealed, salted session | *Reserved P3* |
| 3 | TPM 2.0 sealed with a PIN and dictionary-attack lockout (M-19) | *Reserved P3* |

**FS-49.** *Reserved P4.* A device whose certificate has `receive-kek` MUST hold its key under protector 3, so a stolen disk or one extracted share does not open current data without the PIN (M-14, T-32). With protector 1, a device key is no stronger than the root, which keeps the threshold intact.

### 9.7 DEK and pack-key wraps

Both are 104-byte CX-AEAD wraps of a 32-byte key:

```text
 0          24                     56                   88          104
+-----------+----------------------+--------------------+-----------+
| nonce [24]| commitment C [32]    | encrypted key [32] | tag [16]  |
+-----------+----------------------+--------------------+-----------+
DEK wrap,      key K_dekwrap_e:
  aad = u8 len ‖ "crypthix/v0/aad/dek-wrap" ‖ fmt ‖ suite ‖ vault_id
        ‖ object_id ‖ dek_id ‖ dek_salt ‖ u32be wrap_epoch
pack-key wrap, key K_pkwrap_e:
  aad = u8 len ‖ "crypthix/v0/aad/pack-key-wrap" ‖ fmt ‖ suite ‖ vault_id
        ‖ pack_id ‖ u32be wrap_epoch
```

**FS-50.** A wrap MUST NOT open for another object, DEK, pack or epoch: all are in its AAD. AES-KW (RFC 3394, 5649) is not used anywhere, because it has neither AAD nor commitment.

---

## 10. Data path: chunks, blobs, packs and shards

**FS-51.** The write order is fixed: chunk → compress → pad → encrypt → pack → erasure-code → hash. Compression comes before encryption, padding after compression, packing after encryption (hides chunk boundaries), and erasure coding after packing, so backends only ever see ciphertext.

### 10.1 Chunking

**FS-52.** Ordinary objects are cut with FastCDC (2020, normalised chunking level 2) with minimum `min` = 64 KiB, average `avg` = 256 KiB and maximum `max` = 1 MiB. The 256-entry gear table `gear` is the first 2,048 bytes of the BLAKE3 XOF in keyed mode under `K_gear`, over the empty input, read as u64 little-endian words. The masks are `MASK_S = 0x0000d91747537000` (20 bits set) and `MASK_L = 0x0000d90303537000` (16 bits set), entries 20 and 16 of the FastCDC 2020 mask table. The first chunk of `n` remaining bytes is cut by this rule:

1. If `n ≤ min`, the chunk is all `n` bytes. An empty file therefore has no chunks, and a file no longer than the minimum is one chunk.
2. Otherwise let `end = min(n, max)`, `center = min(n, avg)` and `h = 0`.
3. For each byte position `i` from `2⌊min/2⌋` up to but not including `2⌊end/2⌋`, set `h = (h << 1) + gear[b_i] mod 2^64`, where `b_i` is the byte at `i`. The mask is `MASK_S` while `i < 2⌊center/2⌋` and `MASK_L` after. If `h & mask = 0`, the chunk is bytes `0` to `i − 1`: the cut comes just before the byte that matched.
4. If no position matches, the chunk is the first `end` bytes, so a chunk is cut at `max` at the latest. An odd last byte is never tested, so it is never a cut point.

The next chunk is cut the same way from where this one ends. This is the cut rule of `fastcdc::v2020::cut_gear` in the `fastcdc` crate 5.0.0, which takes two bytes per step with a shifted table and shifted masks and cuts at the same places; `fastcdc` 3.x differs at odd tails. The masks are fixed here, not chosen by the crate's `select_masks`, which computes them through floating point. TV-07 checks the boundaries against a second chunker in the generator that takes one byte per step. `chunker_seed` is 32 random bytes in the sealed part of the config, so backends cannot recompute boundaries. The design assumes the seed may still leak, since keyed gear tables have been recovered from observed chunk sizes ([ePrint 2025/558](https://eprint.iacr.org/2025/558)); a writer keeps the table in plaintext memory (a `SecretBuf`: wiped on free and, on Linux, locked where the memory limit allows and out of core dumps; plain heap memory elsewhere), not in the secret pages that hold keys (FS-31). Packs (FS-59) are what hide the sizes; Padmé (FS-54) only coarsens them, to steps of 8 KiB for a 256 KiB chunk and 32 KiB for a 1 MiB one, so about 7 bits of each chunk's length stay visible in any blob seen outside a pack (5 significant bits and the octave: 129 padded lengths between 64 KiB and 1 MiB), which a backend never sees, since a writer stores every blob inside a pack (FS-59) and the write path of `crypthix-core` does (M-39, T-84, R-5).

Objects of the secret class (FS-55) are not cut by this rule. They are cut into chunks of exactly `max` = 1 MiB from the start, with the remainder as a shorter last chunk; an empty object has no chunks, and an object of exactly 1 MiB is one chunk. No byte is looked up in the gear table. The FastCDC loop indexes the table with plaintext bytes and stops early at a cut, so a process sharing the CPU cache could learn bits of the bytes and the cut positions from its timing, and the chunk lengths of every object cut with the table feed the gear-table recovery of T-84. Secret-class chunks get random blob IDs and are never reused, so content-defined boundaries would give them nothing. A reader does not check boundaries, for either class; TV-07 checks both rules.

### 10.2 Compression

**FS-53.** Each chunk of an ordinary object is compressed with zstd (libzstd 1.5.7, level 3) into exactly one frame with its content size declared, no checksum, no dictionary ID and `window_log = 20`. For a chunk of at most 1 MiB libzstd shrinks the window to the content size, so the frame is always a single segment: it has no window descriptor and its window is `plain_len`. Its compressed length is the length of that frame. If `16 × compressed > 15 × plain`, the chunk is stored with `comp = 0`, so a frame is kept only if it saves at least 1/16 (the store-raw rule). A reader enforces the rule too, so a chunk has one encoding. A zstd error fails the write; the chunk is never stored raw instead. Each chunk is its own frame, with no dictionary and no history from other chunks. Objects of the secret class are never compressed, so nothing in a secret-class object shares a compression context with its secrets. That keeps attacker-influenced data and secrets apart only where every secret is in a secret-class object. An ordinary object whose content mixes trust levels, such as a mail store, a chat or app SQLite database or a browser profile, can hold injected data and a secret in one chunk, which is the setting of compression injection attacks ([Fábrega et al., IEEE S&P 2024](https://arxiv.org/abs/2411.09228)); Padmé only raises the number of injections such an attack needs, and packs (FS-59) are what hide the sizes it reads. This is a residual for ordinary objects of mixed trust (T-40); the recourse is a per-path policy (P2) that makes such paths secret class or stores them with `comp = 0`. A writer that the policy tells to store a path uncompressed gives every chunk of the object `comp = 0` and still cuts, keys and pads it as an ordinary object (`ObjectSealer::without_compression` in `crypthix-core`); a reader needs no change, since a chunk with `comp = 0` has `payload_len = plain_len` and no rule asks a compressible chunk to be compressed. zstd output may differ between versions, so the encoder is pinned. A reader accepts a frame exactly when it passes the checks below and libzstd 1.5.7 then decodes it to `plain_len` bytes; that, not RFC 8878 alone, defines a valid frame, so a reader built on another decoder must accept what 1.5.7 accepts after these checks, and nothing more.

A reader takes `plain_len` from the manifest. Above 2^20 the chunk is `Decompress` before it is decrypted or anything is allocated. After the inner plaintext passes FS-54, a chunk of a secret-class object with `comp = 1` is `Padding`, before its frame is looked at. Then, each failure being `Decompress`:
- with `comp = 0`, `payload_len` MUST equal `plain_len`;
- with `comp = 1`, the payload MUST first keep the store-raw rule, `16 × payload_len ≤ 15 × plain_len`, since no writer keeps a frame that saves less; this needs only the two lengths, so it comes before the frame is read. The payload MUST then be exactly one zstd frame: the zstd magic number, so no skippable frame; the single-segment bit (`0x20`) of the frame header descriptor set, so no window descriptor and a window of `plain_len`; the unused bit (`0x10`) and the reserved bit clear; no checksum; no dictionary ID; a declared content size equal to `plain_len`, in the shortest field that holds it (one byte below 256 bytes, two bytes with the offset of 256 for 256 to 65,791 bytes, otherwise four), as libzstd's encoder writes it; blocks of type raw, RLE or compressed, never the reserved type 3, each with a `Block_Size` of at most `min(plain_len, 128 KiB)`, the `Block_Maximum_Size` of RFC 8878 for a window of `plain_len`, where an RLE block's `Block_Size` is the number of bytes it regenerates; and no bytes after the last block. These are checked before a byte is decoded, by walking the block headers to the frame's end. RFC 8878 has encoders write the unused bit as zero but decoders ignore it, lets a size be written in any field that holds it, and lets any frame carry a window descriptor; libzstd 1.5.7 decodes all three, but no FS-53 writer produces them, so a reader refuses them rather than accept two encodings of one chunk. libzstd 1.5.7 checks the block maximum only on its block-by-block path (`ZSTD_decompressContinue`), not when it decodes a whole frame in one pass, as `ZSTD_decompress` does and as `ZSTD_decompressStream` does when given the whole frame and room for its content; so it decodes, for example, one RLE block of 2^20 bytes, which a reader refuses. A streaming decoder then writes into a buffer of exactly `plain_len` bytes, and MUST fill it and end the frame.

### 10.3 Padding and inner plaintext

**FS-54.** The plaintext that goes into a data blob is:

```text
+--------+--------+-----------------+------------------+-------------+
| comp   | rsv    | payload_len     | payload          | zero pad    |
| u8     | u8 = 0 | u32be           | [payload_len]    | [pad]       |
+--------+--------+-----------------+------------------+-------------+
  comp 0 = none, 1 = zstd. The total is padded with Padmé (Nikitin et al.,
  PETS 2019): at most 12% overhead, leaking O(log log n) bits of size.
```

The payload is the chunk for `comp = 0` and its zstd frame for `comp = 1` (FS-53). The total length MUST be `padme(6 + payload_len)`, where for `L ≥ 2`: `E = ⌊log2 L⌋`, `S = ⌊log2 E⌋ + 1`, `z = E − S`, `padme(L) = (L + 2^z − 1) & ¬(2^z − 1)` (for `L < 2`, `padme(L) = L`). A reader checks, in this order: at least the 6 header bytes (`Padding`); `comp` is 0 or 1 (`Padding`); `rsv` is 0 (`Padding`); `payload_len ≤ 2^20` (`Limit`), before the length is used for anything; the total length is exactly `padme(6 + payload_len)` (`Padding`); every pad byte is zero (`Padding`).

### 10.4 Blobs

| Kind | Blob | Sealed under | Section |
| --- | --- | --- | --- |
| 0x01 | Data (one chunk) | `K_chunk` | here |
| 0x02 | Manifest | `K_man` | [11](#11-object-manifest) |
| 0x03 | Index node | `K_idx_e` | [12](#12-path-index) |
| 0x04 | Key-table node | `K_kt_e` | [10.5](#105-storage-tables-and-references) |
| 0x05 | Location node | `K_loc_e` | [10.5](#105-storage-tables-and-references) |
| 0x06 | Pack-table node | `K_pt_e` | [10.5](#105-storage-tables-and-references) |
| 0x07 | Snapshot node | `K_loc_e` | [14.1](#141-root-fields) (v0.53) |
| 0x08 | GC-candidate node | `K_loc_e` | [FS-91](#17-commit-rotation-and-garbage-collection) |

**Why kinds 0x05, 0x07 and 0x08 share `K_loc_e` (v0.53, reading of FS-25).** The snapshot node (0x07) and the GC-candidate node (0x08) are sealed under the location tree's key, `K_loc_e`, because each is a small tree whose nodes are found through the location tree like the others and a key of its own would add a derivation and a rotation step (FS-90) for no gain. FS-25 says each key has one purpose; the purpose of `K_loc_e` is read as "the nodes of the trees that the location tree locates", and what keeps one kind of node from being taken for another is not the key but the AAD: FS-57 puts the kind byte in the AAD of every meta blob, CX-AEAD commits to key, nonce and AAD, and the reader asks for the kind its tree has, so a node sealed as 0x07 does not open as 0x05 or 0x08 (`Decrypt`) and the reverse. The split key `K_split_e` differs by kind (FS-95 item 6). A change of the AAD that dropped the kind byte would break this at once, so a test opens a node of each of the three kinds as each of the others and refuses it.

**FS-55.** A data blob is `Seal(K_chunk, aad, inner_plaintext, hedged nonce)` with:

```text
aad = u8 len ‖ "crypthix/v0/aad/blob-data" ‖ fmt ‖ suite ‖ vault_id ‖ u8 0x01
      ‖ object_id ‖ dek_id ‖ blob_id
```

The AAD binds each chunk to its vault, object and DEK. Version, position, order, count and the final chunk are bound by the manifest, which is signed and lists every chunk ([FS-66](#11-object-manifest), [FS-67](#11-object-manifest)). `blob_id` is keyed, `MAC(K_blobid, chunk plaintext)`, exactly when the object has `class = 0` (ordinary) and two or more chunks; otherwise it is 32 random bytes. A keyed ID lets the next version of the object reuse an unchanged chunk without re-encryption (E1). Deduplication stays inside one object, so no one learns whether another file shares a chunk (OQ-9, T-85). For secret-class objects, and for objects of a single chunk, nothing is reused, so content injected into a small or secret file cannot confirm a guess through the number of new packs. An ordinary object of two or more chunks whose content mixes trust levels, such as a mail store, a chat database or a log, has no such protection: in-object reuse is an injection oracle, since an attacker who injects a chunk of 64 KiB or more equal to an existing chunk with a guessed secret sees fewer new blobs, and steering boundaries is easier once the gear seed leaks (T-84). The recourse is a per-path policy (P2) that makes such paths secret class, as for T-40 (T-85). Inside one version of an ordinary object, equal chunks share a keyed ID, so a backend learns how many chunks repeat: runs of zeros, cut at 1 MiB (FS-52), all share one ID, which points to sparse regions ([2.1](#21-what-a-backend-learns)). A keyed ID looks like a random one, so no field records the kind: writer and reader both derive it from the manifest's `class` and `chunk_count`. A path whose chunks must never be reused is marked secret class; there is no other switch.

**FS-56.** After opening a data blob with a keyed `blob_id` (FS-55), the reader MUST recompute it from the decrypted chunk and compare in constant time (`Binding`, FS-15). A random `blob_id` has nothing to recompute. A reader opens a data blob with these checks in this order, and the first failure is the error (FS-93); no plaintext is released before all of them pass:
1. `plain_len ≤ 2^20` (`Decompress`, FS-53), before anything is decrypted or allocated;
2. the CX-AEAD open under `K_chunk` with the AAD of FS-55 (`Decrypt`; `Truncated` or `ZeroValue` as FS-28 says);
3. the inner plaintext (`Padding`, `Limit`, FS-54);
4. a secret-class object with `comp = 1` (`Padding`, FS-53);
5. the payload against `plain_len`: for `comp = 0` its length, for `comp = 1` the store-raw rule, then the frame checks and decoding (`Decompress`, FS-53);
6. a keyed `blob_id` (`Binding`).

**FS-57.** A meta blob of kind 0x03–0x06 or 0x08 is `Seal(K_kind_e, aad, CBOR, hedged nonce)` with a random `blob_id` and:

```text
aad = u8 len ‖ "crypthix/v0/aad/blob-meta" ‖ fmt ‖ suite ‖ vault_id ‖ u8 kind
      ‖ u32be epoch ‖ blob_id
```

### 10.5 Storage tables and references

Blobs are found through two trees, as in restic, Kopia and Borg 2, so packs can be rewritten (compacted) without touching manifests or older roots. A third tree holds the DEKs.

| Tree | Sorted by | Leaf entry | Purpose |
| --- | --- | --- | --- |
| Key table (kind 0x04) | `object_id ‖ dek_id` | `{-1 object_id, -2 dek_id, -3 dek_salt[32], -4 wrap_epoch, -5 wrap[104]}` | Object DEKs |
| Location tree (kind 0x05) | `loc_key` | `{-1 loc_key, -2 pack_id}` | Which pack holds a blob |
| Pack table (kind 0x06) | `pack_seq` (insertion order) | Pack record (below) | Where a pack's shards are and its key |
| GC candidates (kind 0x08) | `shard_id` (its 32 bytes) | `[shard_id, marked_at_seq, marked_at_time]` (below) | Shards marked for deletion (FS-91), a tree reached by `ref`s like the index and key table |

`loc_key` is `0x01 ‖ object_id ‖ blob_id` (49 bytes) for data blobs and `kind ‖ blob_id` (33 bytes) for meta blobs of kinds 0x02–0x06 and 0x08 (v0.25: the GC-candidate node; it has a location key and is found through the location tree like the nodes of the index and the key table). Kind 0x07 (the snapshot node, v0.53: the tree of `snapshot_set`, 14.1, is found through the location tree like the others), 0x00, 0x01 in the 33-byte form, and every other byte are refused (`Schema`), and a `loc_key` is a key of no tree but the location tree: the children of the index, key-table, pack-table and candidate trees carry first keys of their own kind (a path, `object_id ‖ dek_id`, `u64be(pack_seq)`, a `shard_id`) and a short ref or located ref in a candidate node is `Schema`. A node is read as the kind its tree has, so a reader that asks for a node of kind 0x04 looks up `0x04 ‖ blob_id`, and a pack header that lists the blob under another kind is `Binding`. `pack_id` MUST be unique in the pack table. Node layouts:

```cddl
pack-record = {
  -1 => bstr .size 16,          ; pack_id
  -2 => uint,                   ; pack_seq, insertion order
  -3 => 18..24,                 ; size_class, log2 of the pack length
  -4 => 1..255,                 ; k
  -5 => 0..254,                 ; m, with k + m <= 255
  -6 => [+ bstr .size 32],      ; shard_ids, in shard_index order
  -7 => bstr .size 32,          ; pack_hash
  -8 => uint .size 4,           ; wrap_epoch
  -9 => bstr .size 104,         ; pack-key wrap (9.7)
  -10 => 1..2,                  ; pack_kind: 1 data, 2 meta
  * uint => any,
}

ref = {                         ; reference to a meta blob found through the trees
  -1 => bstr .size 32,          ; blob_id
  -2 => bstr .size 32,          ; blob_hash = H(hash/blob, sealed blob)
  ? -3 => uint .size 4,         ; epoch that seals it; absent for manifests (K_man)
  * uint => any,
}

located-ref = {                 ; reference that carries its own location
  -1 => ref,
  -2 => pack-record,
  -3 => uint,                   ; offset of the blob in the pack
  -4 => uint,                   ; length of the sealed blob
  * uint => any,
}

short-ref = {                   ; a blob in the pack the holding node was read from: the
  -1 => ref,                    ; located-ref without its record; only as a child of a node of
  -3 => uint,                   ; the location tree or the pack table (FS-58)
  -4 => uint,
  * uint => any,
}

manifest-ref = {
  -1 => bstr .size 32,          ; blob_id
  -2 => bstr .size 32,          ; blob_hash
  -3 => bstr .size 16,          ; dek_id
  * uint => any,
}

tree-node = {                   ; index, key-table, location and pack-table nodes
  -1 => uint,                   ; level, 0 for leaves
  -2 => [* leaf-entry] / [* child],
  * uint => any,
}
gc-candidate = [                ; the leaf entry of the candidate tree (kind 0x08, v0.25)
  shard_id:       bstr .size 32,                 ; the key, not all zero; strictly increasing by bytes
  marked_at_seq:  1..18446744073709551615,       ; root_seq of the marking commit, 0 is ZeroValue
  marked_at_time: uint .size 8,                  ; Unix seconds, any value
]

child = {
  -1 => bstr,                   ; first key of the child: path, object_id ‖ dek_id,
                                ; loc_key, u64be(pack_seq) or shard_id
  -2 => ref / located-ref / short-ref,  ; located-ref or short-ref for location and
                                ; pack-table nodes, ref for the others
  -3 => uint,                   ; leaf count below this child
  * uint => any,
}
```

Trees are built deterministically: each level is cut into nodes left to right, at a keyed boundary after at least 16 items and at 4,096 items or 2,097,152 bytes of CBOR whatever the keys are, so the same content under the same epoch's key gives the same nodes and a small change changes only the nodes near it (rule [FS-95](#202-file-schema), which is stated with the vector rules after FS-94 because rule IDs follow document order).

**FS-58.** References:
- The path index, key table and manifests are reached by a `ref`. The reader looks up the pack in the location tree and the pack record in the pack table, then the offset in the pack header, and checks `blob_hash` before decrypting.
- Location-tree and pack-table nodes are reached by a `located-ref`, which carries the pack record inline. This keeps the trees from depending on themselves: the root holds a located ref to the root node (always the full form), and each internal node holds a reference to each child.
- A reader MUST check that `blob_hash` matches (`Binding`), that the pack header's `pack_id`, `pack_kind` and blob entries agree with the pack record and the reference, and that a located ref's inline pack record equals the pack table's record for that `pack_id` (`Binding`).
- **Cache of verified nodes (v0.26).** A reader MAY keep a node that passed every check and answer a later read of it from the cache. The key is the vault, the kind of tree, the blob ID, the blob hash and the epoch. What differs with the place is checked again on every hit: the level and leaf count the parent gives, the first key and the upper bound, and, for a located ref, that its pack record, offset and length are those the node was verified under and that its record equals the pack table's (`Binding`, `MissingKey`); for a ref, that the location tree names a pack for the blob and the table lists it. The reader checks on every hit that its keyring still holds the epoch's key (`MissingKey`). A node that failed a check is never kept, and keeping a node evicts only to make room for it. A hit returns the node as it was verified even if the store has since lost or changed the pack: the reference's hash commits to its bytes, so the answer is the one the signed root names. Nothing that looks at the store may use such a cache: the read-back, the final check (FS-88) and a scrub.
- **Short form (v0.22).** A child of an inner node of the location tree or the pack table (kinds 0x05 and 0x06) MAY be a `short-ref`, `{-1 ref, -3 offset, -4 length}`: a `located-ref` without the record, naming a blob in the very pack the node was read from. It lets a node and its children share a pack, since a full located ref holds the pack's hash and so cannot be written before the pack is final. It has no other place. A root's `location` and `pack_table` fields (14.1) and every other place that reads a located ref need the record, so a missing `-2` there is `Schema`; the children of an index, key-table or GC-candidate node are `ref`s, and a short-ref in one has a map where the blob ID is (`Schema`); a leaf holds no references. A reader resolves a short child when it decodes the node, with the node's own resolved reference: the child's record is that reference's record. It checks, in u64 arithmetic, that the child lies strictly before its node in the pack (offset + length at most the node's offset, `Layout` otherwise, before any pack is opened for the child: a child at its parent's own place or after it is refused, as git refuses an `OFS_DELTA` base that is not earlier), then the bounds of any located ref (at least 72 bytes, inside the body of the record's size class: `Layout`). Only the resolved, full reference is passed on, cached, compared and shown to a caller, never the short form, so a reference never changes meaning when a node is read under another parent: the same bytes under a parent in another pack resolve in that pack, whose header lists no such blob (`Binding`). A node reached through a located ref is checked in this order: the pack (shard hash, pack hash, header, entry offset and length), `blob_hash` (`Binding`), the size, the seal (`Decrypt`), the CBOR and its schema, then each child in turn (its fields, then the `Layout` rules above), and a child's own pack-level checks when it is read. No loop is possible: `blob_hash` commits to a child's bytes (a child at its parent's place would need a hash that contains itself) and the level falls by one per step, so the depth is at most 16.
- **Writing.** A writer puts every child before its parent in a pack and writes a child short exactly when it lies in the pack that holds its parent; a child in an earlier pack is written full, with that pack's final record (the pack is written, read back and hashed before a parent in another pack is sealed). The bytes of a node are fixed when it is sealed, so the writer decides where a parent will lie before it encodes it: in the pack being filled if the parent in its short form fits it by the rule of FS-59, else that pack is written first and the parent opens the next with every child full. A node is never written with a full ref to its own pack (its hash would depend on itself). The cut rule counts a located ref at its widest full form whichever form is written (FS-95 item 2), so no cut depends on where a pack was filled and a node as written is never longer than counted. The nodes of the location tree share packs with manifests and with index, key-table and GC-candidate nodes (a location entry holds only the random `pack_id`; the candidate tree's nodes are located like the index's, by a location entry for `0x08 ‖ blob_id`, v0.25). The pack table lists the record, hash included, of every pack that holds located blobs and so cannot list the pack of its own nodes, which therefore go in packs of their own, with full refs between packs and short ones inside.
- **A node that moves.** Whoever writes a node again into another pack (compaction, an edit that keeps old children, a re-seal) takes the children as a reader gives them, resolved and full, and writes each short if its pack is the new parent's pack and full otherwise: a child whose old parent shared its pack and whose new parent does not becomes full, with the record of the pack it stays in (`LocatedRef::write_child` in `crypthix-core`), and a child that moves with its parent stays short. A full form's record MUST equal the pack table's (above), so when a pack key is rewrapped under a new epoch (FS-90, E7) the pack table's record changes and every full ref that names the pack, in a parent in another pack and in the root, must be written again with it; short refs name no record and need nothing, so a rewrap rewrites the nodes whose full refs name the pack and their ancestors and never the nodes inside the pack, which is fewer than when every child ref carried the record. A re-seal of the trees is a rebuild (FS-90) and writes both forms afresh. With k above 1 (E9), a repair that rebuilds a shard keeps its ID (FS-62) and changes no record, so no reference; a pack re-encoded with other parameters is a new pack with a new `pack_id`, and the nodes that referred to it are written again as above.

### 10.6 Packs

**FS-59.** Blobs MUST be stored in packs whose length is exactly a size class: a power of two from 256 KiB (2^18) to 16 MiB (2^24). Data and meta blobs go into separate packs. A writer picks the smallest class that fits its blobs, the header and the trailer; a 1 MiB chunk therefore needs at least the 2 MiB class. Unused space is random bytes. A blob never spans two packs. Commits share packs when their writes arrive together: the puts that wait while an earlier commit runs become one commit, and its files share that commit's packs. There is no timed window: a writer MUST NOT hold a commit back to wait for more writes, since every put is acknowledged only after its root is durable (FS-87) and a wait would be latency on every put, and a later commit never extends an earlier pack, since a pack is an immutable shard named by its hash. A commit with no writes waiting writes its own packs. The rule was decided by the maintainer on 2026-12-05. A commit's manifests and the nodes of the path index, the key table, the location tree and the GC-candidate tree (a commit that writes one, FS-91) share meta packs, filled in the order they are sealed (a child before its parent) and written when the next is opened; the nodes of the pack table go in packs of their own (FS-58). Size-class tuning is OQ-15.

```text
+--------+--------+-----+--------+-------------+--------------------+-----------+
| blob 1 | blob 2 | ... | blob n | random fill | sealed header      | hdr_len   |
|        |        |     |        |             | [hdr_len]          | u32be     |
+--------+--------+-----+--------+-------------+--------------------+-----------+
```

**FS-60.** The pack header is `Seal(K_ph, aad, plaintext, hedged nonce)` with AAD `aad/pack-header ‖ fmt ‖ suite ‖ vault_id ‖ pack_id ‖ u8 pack_kind`. Its plaintext is one CBOR item followed by zero bytes, padded so the sealed header is a power of two of at least 4 KiB; the reader decodes exactly one item and requires the rest to be zero (`Padding`). `hdr_len` is clear and shows the header's size class only. A reader MUST check, in u64 arithmetic with overflow checks (`Layout`):
- the pack length equals `2^size_class`;
- `hdr_len` is a power of two, at least 4,096, and `hdr_len + 4 ≤ pack length`;
- every entry has `length ≥ 72` and `offset + length ≤ pack length − 4 − hdr_len`;
- entries are sorted by offset and do not overlap;
- a `loc_key` has the shape of its pack kind (`Schema`): 49 bytes with `0x01` first in a data pack, 33 bytes with a kind of 0x02 to 0x08 in a meta pack (0x07 is the snapshot node, v0.53; every other byte is refused); and the object ID and blob ID inside it are not all zero (`ZeroValue`, FS-03).

The checks run in this order and the first failure decides (FS-93): pack length and `hdr_len`, the seal, the CBOR item (encoding and limits), the zero padding after it, the schema, that the header names this pack and kind, then each entry in turn, its key before its bounds.

```cddl
pack-header = {
  -1 => bstr .size 16,          ; pack_id
  -2 => 1..2,                   ; pack_kind
  -3 => [* pack-entry],
  * uint => any,
}
pack-entry = [
  loc_key: bstr .size 33 / bstr .size 49,
  offset:  uint,
  length:  uint,
]
```

**FS-61.** Reed-Solomon RS(k, m), the Leopard-RS FFT construction as implemented by `reed-solomon-simd` 3.x (pinned), runs over the whole pack, split into k equal stripes (the last zero-padded) and m parity stripes, with `stripe_len` a multiple of 64. Phase 1 uses k = 1, m = 0 and skips the coder: the one shard holds the pack. `k` and `m` live in the pack record and in each shard's sealed header.

### 10.7 Shard file

`store/shards/<first 2 hex of shard_id>/<64 hex>.chx`, file type `0x08`.

```text
 0          20                          188              188+stripe_len
+-----------+---------------------------+----------------+
| preamble  | sealed shard header       | stripe         |
| [20]      | [168] = 72 + 96           | [stripe_len]   |
+-----------+---------------------------+----------------+
```

Sealed header plaintext, a fixed 96-byte layout:

| Offset | Field | Size |
| --- | --- | --- |
| 0 | `pack_id` | 16 |
| 16 | `shard_index` | 1 |
| 17 | `k` | 1 |
| 18 | `m` | 1 |
| 19 | `size_class` | 1 |
| 20 | `pack_len` u32be | 4 |
| 24 | `stripe_len` u32be | 4 |
| 28 | `pack_hash` | 32 |
| 60 | reserved, zero | 36 |

The header is `Seal(K_sh, aad, header, synthetic nonce)` (FS-29) with `aad = u8 len ‖ "crypthix/v0/aad/shard-header" ‖ preamble[0..16] ‖ vault_id ‖ pack_id ‖ u8 shard_index`. The reader takes `pack_id` and `shard_index` from the pack record.

**FS-62.** The only clear bytes of a shard MUST be the preamble; pack IDs, epochs, chunk boundaries and erasure parameters are never in clear (M-39, T-84). A reader MUST check that the reserved bytes are zero, `k ≥ 1`, `k + m ≤ 255`, `shard_index < k + m`, `size_class` is 18–24, `pack_len = 2^size_class`, `stripe_len` equals `pack_len / k` rounded up to a multiple of 64, `body_len = 168 + stripe_len`, and that all of these match the pack record (`Layout`). Because the header nonce is synthetic, a shard rebuilt by repair is byte-identical and keeps its `shard_id`. A pack that is re-encoded with other parameters gets a new `pack_id` and pack key.

**FS-63.** `shard_id = H(hash/shard-id, whole file)` and the file name is its lowercase hex. Scrub can check every shard against its name without keys; finding missing siblings needs the pack table. A shard whose name does not match its hash, or whose ID is not in its pack record, is discarded before decoding (`ShardHash`, T-47).

**FS-64.** A reader decodes a pack only from shards that passed FS-62 and FS-63, then checks `pack_hash` before opening any blob (`ShardHash`). With m > 0 (P4) it tries other shards before failing.

---

## 11. Object manifest

One manifest per object version, stored as a meta blob of kind `0x02`. The plaintext is a signed envelope (nested type `0x20`) by the author device. It is sealed under `K_man`, derived from the object's DEK, so KEK rotation never rewrites or re-signs it, and backends never learn which device wrote it.

```text
aad = u8 len ‖ "crypthix/v0/aad/manifest" ‖ fmt ‖ suite ‖ vault_id ‖ object_id
      ‖ dek_id ‖ u64be object_version ‖ blob_id
```

| Key | Field | Type | Size | Phase | Notes |
| --- | --- | --- | --- | --- | --- |
| -1 | `vault_id` | bstr | 16 | P1 | |
| -2 | `object_id` | bstr | 16 | P1 | |
| -3 | `object_version` | uint | 8 | P1 | From 1, +1 per version |
| -4 | `prev_manifest_hash` | bstr / null | 32 | P1 | `blob_hash` of the previous version; null only at version 1 |
| -5 | `class` | uint | 1 | P1 | 0 ordinary, 1 secret (T-09) |
| -6 | `dek_id` | bstr | 16 | P1 | Looked up in the key table |
| -7 | `plaintext_len` | uint | 8 | P1 | |
| -8 | `plaintext_mac` | bstr | 32 | P1 | `MAC(K_ptmac, whole plaintext)` (M-45) |
| -9 | `chunks` | array | var | P1 | `[blob_id[32], ct_len, plain_len, ct_hash[32]]` each |
| -10 | `chunk_count` | uint | 4 | P1 | |
| -11 | `merkle_root` | bstr | 32 | P1 | Over the chunk list |
| -12 | `author_device_id` | bstr | 16 | P1 | Equals the envelope signer's device |
| -13 | `created_at` | uint | 8 | P1 | Unix seconds |
| 1 | `fs_attrs` | map | var | P2 | `{-1 mode, -2 mtime_ns}`: written by the mount (A1) and by `crypthix secrets import` (U2) with the file's mode and modification time, left out by `put`; extended attributes are not stored (OQ-14) |
| 4096 | `merge_parents` | array | var | *Reserved P4* | Concurrent edits (OQ-11); dropped by writers that do not know it |

```cddl
manifest = {
  -1 => bstr .size 16,
  -2 => bstr .size 16,
  -3 => uint,
  -4 => bstr .size 32 / null,
  -5 => 0..1,
  -6 => bstr .size 16,
  -7 => uint,
  -8 => bstr .size 32,
  -9 => [* chunk-ref],
  -10 => uint .size 4,
  -11 => bstr .size 32,
  -12 => bstr .size 16,
  -13 => uint,
  ? 1 => fs-attrs,
  ? 4096 => [* bstr .size 32],
  * uint => any,
}
fs-attrs = {
  -1 => 0..4095,               ; mode: permission bits and the set-user-ID, set-group-ID and sticky bits
  -2 => uint .size 8,          ; modification time, nanoseconds since the Unix epoch
  * uint => any,
}
chunk-ref = [
  blob_id:   bstr .size 32,
  ct_len:    uint,              ; sealed blob length
  plain_len: uint,              ; chunk length before compression and padding
  ct_hash:   bstr .size 32,     ; H(hash/blob, sealed blob)
]
```

**FS-65.** A manifest MUST be signed by a device certified for `sign-manifest`, then sealed. A reader checks, in order: the blob AAD (by opening it), the envelope signature and certificate, that `vault_id`, `object_id`, `dek_id` and `object_version` match the AAD and the index entry, that `author_device_id` matches the signer (`Binding`), and then FS-66 to FS-68.

**FS-66.** `merkle_root` follows the tree of [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162): `leaf_i = H(hash/merkle-manifest, 0x00 ‖ u64be(i) ‖ blob_id ‖ ct_hash ‖ u32be(plain_len))`, `node = H(hash/merkle-manifest, 0x01 ‖ left ‖ right)`, split at the largest power of two below n, and `merkle_root = H(hash/merkle-manifest, 0x02 ‖ u64be(chunk_count) ‖ tree_root)`; an empty object has `tree_root = H(hash/merkle-manifest, "")`. Leaves cannot pass as nodes, and the count is committed (M-37, `Merkle`).

**FS-67.** `chunks` MUST have exactly `chunk_count` entries, the sum of `plain_len` MUST equal `plaintext_len`, and chunks are used in list order (`ChunkList`). With FS-66 this detects truncation, extension, reordering and a missing final chunk (M-8, T-35).

A reader MUST also check the two lengths of every chunk-ref against the format's own limits before it fetches, decrypts or allocates anything for any chunk of the object (T-39), in this order for each chunk and over the whole list when the manifest is opened: `plain_len` at most 2^20 (`Decompress`, FS-53), then `ct_len` at most 1,081,416 bytes (`Limit`) and at least 78 (`Truncated`). The two bounds are those of a data blob: 72 bytes of seal and the Padmé length of an inner plaintext (FS-54) with the largest payload, 2^20 and 6 header bytes (`72 + 1,081,344`), and with an empty one (`72 + 6`). A manifest is not refused when it is parsed for these, since a manifest that breaks them is still a well-formed document and nothing is allocated for it; no valid manifest is refused by them, and a writer never writes a chunk-ref outside them. A reader that copies a blob out of a pack MUST also compare the pack entry's length with `ct_len` before copying (`Binding`), so a signed length that disagrees with the pack header costs no allocation.

**FS-68.** For one `object_id`, `object_version` MUST increase by exactly 1 per version and `prev_manifest_hash` MUST be the previous manifest's `blob_hash`; a gap, repeat or broken chain is `Rollback`. Re-encryption under a new DEK (E8) writes a new version.

**FS-69.** `plaintext_mac` is checked after every full read and is part of the read-after-write check ([FS-88](#17-commit-rotation-and-garbage-collection); M-45, T-91).

**`fs_attrs` (v0.48, v0.50).** The mount, and `crypthix secrets import` (v0.50), write the file's mode and modification time as the map at key 1 of the manifest body, `{-1: mode, -2: mtime_ns}`, so a new version of a file made by a write, a truncation, a `chmod` or a `touch` carries them and they are signed with the rest of the manifest (FS-65). Both keys are required; a mode over `0o7777` or a value of another type is `Schema`, a key that is not in order or a number that is not in its shortest form is `NonCanonical`, an unknown critical (negative) key is `UnknownCritical` (the place where extended attributes would go: none are stored, threat model OQ-14), and an unknown non-critical key is ignored (FS-20). The mount writes the permission bits only (`0o777`): the set-user-ID, set-group-ID and sticky bits are not stored. A file that `crypthix put` stored has no `fs_attrs`, and the mount shows it with mode `0o644` and the time of the vault's clock when it was looked up; directories and links have none, and the mount shows `0o755` and `0o777`. The same content with other attributes is a new version of the same object whose chunks the writer reuses (FS-55), so a `chmod` of a large file writes a manifest and the tree nodes and no data. A writer that rewrites a manifest it does not understand copies the keys of 0 to 4,095 it does not know (FS-20); the mount never rewrites a manifest, it writes the next version from the file's content, so keys of an earlier version's body that it does not know are not carried over.

**Ranged reads (v0.48).** Format 0 has no ranged read of a file in the sense of a tree or an index over the plaintext, and v0.16 said none is provided. The mount reads by range anyway, from the chunk list: the chunks of a version are consecutive and the manifest gives each one's `plain_len`, so a read at an offset opens only the chunks it covers (`ObjectRead::chunk_at`), each through every check of FS-56 and at the place the signed chunk list gives it (FS-67). What a ranged read does not check is `plaintext_mac`, which is a MAC of the whole plaintext in order (FS-69): it is checked by every full read (`get`, `verify`, a retag's copy of the content), not by the chunks a mount serves one at a time. No chunk is released before its own checks pass; what the reader cannot detect by ranged reads alone is a whole-file property that the manifest's signature and Merkle root (FS-66) already bind chunk by chunk.

---

## 12. Path index

The path index maps each path to its current object version. It is a Merkle B+ tree of meta blobs of kind `0x03`. There is no `path_hash` anywhere (answers OQ-2): paths appear only inside sealed index nodes, which are re-sealed with a fresh hedged nonce (FS-29) whenever they change.

**FS-70.** Paths MUST NOT appear on a backend in clear or as a stable keyed or unkeyed hash (M-39, T-59).

**FS-71.** Paths are normalised as bytes: relative to the vault root, `/`-separated, no empty, `.` or `..` components, no NUL, no trailing `/`, at most 4,096 bytes, components at most 255 bytes. No Unicode normalisation is applied; two byte strings are two paths. A path that breaks a rule is rejected on write and on read (`Path`).

**FS-72.** Index nodes are sorted by path bytes. A node holds `level` (0 for leaves) and either entries or child references `{first_path, ref, leaf_count}`. The root commits to the root node's `ref`, its `level` and the total `leaf_count`. A reader checks each `blob_hash`, that each child's level is its parent's minus 1, that paths strictly increase and that `leaf_count` adds up (`Merkle`). Dropping a file or pointing a path at another object therefore changes a signed hash (M-40, T-86). A reader that keeps verified nodes keeps them as FS-58 says, so a lookup in a kept node searches it where it lies and never changes an answer or an error (v0.26).

**FS-73.** A leaf entry:

| Key | Field | Size | Phase |
| --- | --- | --- | --- |
| -1 | `path` | ≤ 4,096 | P1 |
| -2 | `kind`: 1 file, 2 directory, 3 symlink | 1 | P1 |
| -3 | `object_id` (files) | 16 | P1 |
| -4 | `object_version` (files) | 8 | P1 |
| -5 | `manifest_ref` (files), CDDL `manifest-ref` | 87 | P1 |
| -6 | `class` (files) | 1 | P1 |
| -7 | `symlink_target` (symlinks), byte string ≤ 4,096 | var | P1 |

An entry takes at most 9,229 bytes: its unknown keys 0 to 4,095 take at most 1,024 ([FS-95](#202-file-schema)), so index nodes are bounded by size as well as by 4,096 entries. The entry's `class` and `object_version` MUST equal the manifest's (`Binding`). Directories are explicit entries without an object, so an empty directory survives. Deleting a file removes its entry; the manifest stays reachable from older roots until garbage collection.

Whether a parent directory must have an entry, whether a file may have entries below it, and what removing or renaming a directory means are rules for writers ([FS-96](#202-file-schema)). Readers enforce none of them: a listing shows a directory that has entries below it and no entry of its own, so nothing is hidden (changelog v0.13 and v0.16).

---

## 13. Vault config and devices

### 13.1 Vault config

`store/configs/<config_seq>.chx`, file type `0x01`, a signed envelope (`sig/config`) by the master key. It is the only file a new machine can check with nothing but `vault_id`. Configs are immutable, like every file a root commits to: a change writes a new config under the next `config_seq` before the first root that names it, so a crash in between leaves the current root and its config intact. A reader takes the config whose hash the current root names; a reader without a root takes the highest valid `config_seq`. Garbage collection removes a config once no retained root names it.

| Key | Field | Size | Enc | Phase |
| --- | --- | --- | --- | --- |
| -1 | `vault_id` | 16 | C | P1 |
| -2 | `vault_nonce` | 16 | C | P1 |
| -3 | `master_pk` | 32 | C | P1 |
| -4 | `format_version` | 2 | C | P1 |
| -5 | `min_format_version` | 2 | C | P1 |
| -6 | `suite_id` | 2 | C | P1 |
| -7 | `features` | 7–31 | C | P1 |
| -8 | `root_commit` | 32 | C | P1 |
| -9 | `config_seq` | 8 | C | P1 |
| -10 | `pack_size_classes`: array of 1–7 values in 18..24, strictly increasing | 8 | C | P1 |
| -11 | `created_at` | 8 | C | P1 |
| -12 | `sealed` | var | E | P1 |
| -13 | `min_device_set` `{seq, hash}` | 42 | C | P1 |
| 1 | `erasure_default` `{k, m}` | 4 | C | *Reserved P4* |

`sealed` is `Seal(K_cfg, aad/config-seal ‖ fmt ‖ suite ‖ vault_id ‖ u64be(config_seq), CBOR {-1: chunker_seed[32], -2: padding_scheme})` with `padding_scheme = 1` meaning Padmé.

**FS-74.** A reader MUST check the config signature against `master_pk`, check FS-02, and refuse a config whose `config_seq` is lower than the one in its device state (`Rollback`). Every vault root names the hash of the config it was written under ([FS-78](#14-signed-vault-root-and-monotonicity)), so an old config cannot be paired with a new root.

### 13.2 Device certificate

`store/devices/<device_id hex>.chx`, file type `0x06`, a signed envelope (`sig/device-cert`) by the master key.

| Key | Field | Size | Phase | Notes |
| --- | --- | --- | --- | --- |
| -1 | `vault_id` | 16 | P1 | |
| -2 | `device_id` | 16 | P1 | |
| -3 | `sig_pk` | 32 | P1 | Device Ed25519 key |
| -4 | `capabilities` | 8 | P1 | Bit registry below |
| -5 | `valid_from` | 8 | P1 | Unix seconds |
| -6 | `valid_until` | 8 | P1 | 0 = no expiry in P1 |
| -7 | `cert_seq` | 8 | P1 | +1 on every reissue for this device |
| -8 | `pop` | ~205 | P1 | Proof of possession: signed envelope (nested type `0x22`) by `sig_pk` whose body is the canonical CBOR of keys -1 to -7 |
| 1 | `kem_pk` | 1216 | *Reserved P4* | X-Wing encapsulation key |
| 2 | `intermediate` | var | *Reserved P4* | Device-signing subkey, Matrix cross-signing style |

| Bit | Capability | Phase |
| --- | --- | --- |
| 0 | `sign-root` | P1 |
| 1 | `sign-manifest` | P1 |
| 2 | `sign-log` | P3 |
| 3 | `admin` (enrol and revoke devices, wrap KEKs) | P1 |
| 4 | `receive-kek` | *Reserved P4* |
| 42, 58, 63 | GREASE ([FS-22](#6-versioning-and-no-downgrade)) | — |

Device names shown to the user live in the sealed part of the root, not in certificates.

**FS-75.** A certificate is valid only with both signatures: `pop` by the device key over exactly its fields -1 to -7, and the master key's envelope signature. `sig_pk` MUST NOT be a weak key (FS-14). In P1 the vault has one device, enrolled at `init`.

**FS-76.** Before accepting any signature by a device, a reader checks that the certificate's `vault_id` matches, that it holds the capability for the action and is the newest `cert_seq` for that device (`CertChain`), and, from P4, that the time is inside the validity window with the skew rules of M-32 (`Expired`).

**Choosing the certificate (v0.32).** For each device of the device set a reader uses the certificate with the newest `cert_seq` among those it holds, which must be the one whose hash the set names; two certificates of one device with one `cert_seq`, a device of the set with no certificate, a newest certificate the set does not name and two devices that certify one key are `CertChain`; a certificate of a device the set does not list is dropped. TV-14 pins each (`CertificateSelection`).

### 13.3 Device set and revocation

`store/devices/set-<device_set_seq>.chx`, file type `0x10`, a signed envelope (`sig/device-set`) by the master key: `{-1: vault_id, -2: device_set_seq, -3: [{-1: device_id, -2: cert_hash, -3: status, ? -4: revoked_at_root_seq}]}`, sorted by `device_id`, with status 1 active or 2 revoked and `cert_hash = H(hash/file, certificate file)`.

**FS-77.** Every vault root names the device set it was written under (`device_set_seq` and its file hash, in clear). The root's signer MUST be active in that set, with that certificate hash (`Revoked`, `CertChain`). `device_set_seq` MUST NOT decrease from one root to the next, and MUST be at least the config's `min_device_set` (`Rollback`). Revoking a device is a new device set signed by the master key, a new config raising `min_device_set` to it, and a root that names both (and a `Revoke` log entry from P3). A stateless reader therefore rejects device sets older than the config it accepted; it can still be shown an older config (the limit of [2.2](#22-limits-of-format-0-in-phase-1)) until E18.

**Device set readings (v0.32).** Entries are strictly ascending by `device_id` (two entries for one device is `Schema`); a status other than 1 or 2 is `Schema`; `revoked_at_root_seq` (key -4) belongs to a revoked device and is not 0 (`Schema` on an active device, `ZeroValue` for 0), and a revoked device without it is accepted, since the format does not require it. A config's `pack_size_classes` are 1 to 7 values, strictly increasing, in 18 to 24 (`Schema`). TV-14 pins them.

---

## 14. Signed vault root and monotonicity

### 14.1 Root fields

`store/roots/<root_seq as 20 decimal digits>.chx`, file type `0x09`, a signed envelope (`sig/root`) by a device with `sign-root`. Each commit writes one new root.

Clear fields (signed):

| Key | Field | Size | Phase | Notes |
| --- | --- | --- | --- | --- |
| -1 | `vault_id` | 16 | P1 | |
| -2 | `root_seq` | 8 | P1 | The anti-rollback counter (OQ-1) |
| -3 | `prev_root_hash` | 32 / null | P1 | `H(hash/root-chain, previous root file)`; null only at seq 1 |
| -4 | `format_version` | 2 | P1 | |
| -5 | `min_format_version` | 2 | P1 | |
| -6 | `suite_id` | 2 | P1 | |
| -7 | `features` | 7–31 | P1 | [FS-21](#6-versioning-and-no-downgrade) |
| -8 | `[active_epoch, active_epoch_file_hash]` | 38 | P1 | |
| -9 | `config_hash` | 32 | P1 | `H(hash/file, config file)` |
| -10 | `[device_set_seq, device_set_hash]` | 43 | P1 | [FS-77](#133-device-set-and-revocation) |
| -11 | `[signer_device_id, signer_cert_hash]` | 51 | P1 | |
| -12 | `issued_at` | 8 | P1 | Unix seconds |
| -13 | `sealed` | var | P1 | Below |
| 1 | `expires_at` | 8 | *Reserved P4* | Freeze detection (E18) |

Sealed fields, `Seal(K_root_s, aad/root-seal ‖ fmt ‖ suite ‖ vault_id ‖ u64be(root_seq), CBOR)`:

| Key | Field | Phase | Notes |
| --- | --- | --- | --- |
| -1 | `index` `{ref, level, leaf_count}` | P1 | [FS-72](#12-path-index) |
| -2 | `key_table` `{ref, level, count}` | P1 | As `index`: the root commits to the root node's level as well (v0.14) |
| -3 | `location` `{located-ref, level, count}` | P1 | As `key_table`; the full located ref, never the short form (FS-58) |
| -4 | `pack_table` `{located-ref, level, count}` | P1 | As `key_table`; the full located ref |
| -5 | `epoch_set` `[{epoch, file_hash, state}]` | P1 | State 1 active, 2 draining, 3 verified, 4 grace, 5 retired; at most 64 entries, more is `Limit` on read and on write (v0.36, FS-90) |
| -6 | `keyring_gen` | P1 | |
| -7 | `gc_candidates` `{ref, level, count}`: a tree of `[shard_id, marked_at_seq, marked_at_time]` entries in meta blobs of kind 0x08 | P1 | [FS-91](#17-commit-rotation-and-garbage-collection); its nodes follow [FS-95](#202-file-schema) | **Finding the list (v0.25):** the field is absent when no shard is marked, and a tree with a count of 0 means the same and is not read. Otherwise it is a `ref` to the root node, its `level` and its `count`; the root node and every node below it are found like the nodes of the index and the key table: the location tree gives the pack of `0x08 ‖ blob_id`, the pack table the record, and `blob_hash` is checked before the node is decrypted (it is sealed under `K_loc_e`, the key of the location tree: 10.4, and its AAD carries the kind byte 0x08, FS-57). A reader checks the kind, key, epoch, level, first keys, counts, key order and depth as for every tree, and an entry is used only after its node verified. The entries are `[shard_id, marked_at_seq, marked_at_time]` (10.5), ordered by `shard_id` as bytes, strictly, with the split rule of FS-95 under the key of kind 0x08; a node is in the candidate tree and nowhere else (a child of another tree that names a candidate node fails the kind check of its own tree). The count and the exact errors: a count above the reader's bound is `Limit` before anything is read, a count that is not the entries' is `Merkle`, an entry whose shard ID is all zero or whose sequence is 0 is `ZeroValue`, any other wrong field or number of fields is `Schema`.
| 1 | `device_names` `[{device_id, name}]`, sorted by `device_id` | P1 | Shown to the user; at most 256 entries, more is `Limit` on read and on write (v0.31) |
| 2 | `log_head` `{seq, hash}` | P3 | Present exactly with feature bit 0 (`Schema` otherwise, on read and on write): the newest entry of the genome log, [FS-85](#15-genome-log-entry) (v0.49) |
| 3 | `snapshot_set` `{-1 ref, -2 level, -3 count}`: a tree of `[snapshot_seq, record_hash, created_at, origin]` entries in meta blobs of kind 0x07, sorted strictly by `snapshot_seq` | P3 | Present only with feature bit 1 (`Schema` otherwise, on read and on write); at most 4,096 entries, more is `Limit` before anything is read and a count of 0 is `ZeroValue`. The count is bound to the node it names: the reader walks the tree through the location tree and the pack table with every check of the other trees (hash before decryption, kind 0x07, level, first keys, order) and the entries it finds must be exactly `count`, else `Merkle` (v0.53) |
| 4 | `counter_anchors` `{tpm_nv_index, published_head}` | *Reserved P4* | E18 mechanism (OQ-1) |
| 5 | `superseded_share_sets` `[{share_set_id, superseded_at}]` | P1 | [FS-45](#92-share-plaintext-and-recovery-text); at most 64 entries, more is `Limit` on read and on write; a writer drops the oldest beyond the 64th (v0.31) |
| 6 | `snapshot_lock` `{-1 ticks, -2 next_id, -3 [pending change], -4 [hold], [-5 retention]}` | P3 | Present only with feature bit 1 (`Schema` otherwise, on read and on write); a writer leaves it out while it holds nothing, and a reader accepts a map that says nothing: the pending changes, the holds and the tick counter of the snapshot lock, below (v0.56, v0.57) |

**FS-78.** The sealed plaintext is padded with zero bytes to a Padmé length (FS-54), so its size does not track its contents. A vault root MUST commit to everything a read depends on: the config, the device set, the active epoch file, every live epoch, the path index, the key table, the location tree and the pack table. Mixing parts from different points in time therefore fails a hash (T-43).

**FS-79.** A reader verifies a root in this order and stops at the first failure:
1. Preamble, FS-17 and feature bits (FS-21).
2. Find the certificate by the envelope's `signer` key ID; check it (FS-75, FS-76) and the envelope signature on the raw body.
3. Decode; require `vault_id`, `signer_device_id` and `signer_cert_hash` to match the certificate (`Binding`).
4. Check `config_hash` and the device set (FS-77); a hash that does not match is `Binding`.
5. Monotonicity (FS-80).
6. Open the sealed part; then check every commitment as it is used.

Nothing in the sealed part is trusted before step 5.

**FS-80.** A new root MUST have `root_seq = previous + 1` and `prev_root_hash` equal to the previous root's hash. A root whose `root_seq` is below the last one this device accepted is `Rollback` (T-41). A different root with the same `root_seq` as one this device accepted is `Fork` (T-44); from P4 it raises guard signal S8. A `root_seq` is never reused, even after garbage collection. **`keyring_gen` and `issued_at` (v0.31).** The `keyring_gen` of the sealed part MUST NOT decrease from one root to the next (`Rollback`): a lower generation is the keyring of a rolled-back root, and nothing in the format makes a generation go down (a generation rises when a keyring is rotated and never falls back), so no reason to allow it was found. A writer holding its predecessor refuses a lower one before it seals, and a reader checks the sealed part against the last accepted root after step 6 (`OpenedRoot::check_keyring_gen`). The device state of FS-81 holds no generation, so a reader with only that state compares nothing, and a stateless reader cannot catch a rolled-back keyring beyond what the root's own `root_seq` check already shows; a device state key for it is a format change and is left to the local storage item, which owns the state. `issued_at` is Unix seconds from the writer's clock, is not compared between roots and never decides whether a root is accepted (AS-8: the clock is roughly right and never the only proof of freshness; two devices' clocks can disagree by more than the time between their commits); a reader MUST NOT reject a root for its `issued_at`, and the freeze check of P4 uses `expires_at`.

**The snapshot record (type `0x0C`, v0.53).** A snapshot is the file `snapshots/<snapshot_seq, 20 digits>.chx`: a preamble and the signed envelope `[body, signer, sig]` (FS-13), `sig/snapshot`, the context the first 16 bytes of the preamble, signed by a key that a verified certificate with `sign-root` certifies (FS-76). The body is a canonical map `{-1 vault_id, -2 snapshot_seq (from 1), -3 root_seq (from 1), -4 root_hash, -5 created_at, -6 device_id, -7 origin (0 the key holder's timer, 1 a pin, 2 made by hand; 3 or more is `Schema`)}`: the root it names is `roots/<root_seq>.chx` and `root_hash` is `H(hash/root-chain, that file)`, so a snapshot is a name for one root and costs one small file, never a copy of the tree. A reader opens it in this order and the first failure is the error (FS-93): a file over 4,096 bytes is `Limit` before anything is decoded; the preamble (FS-07; another type is `NameMismatch`); the envelope has exactly three items (`Schema`); the signer is one the lookup certifies (`CertChain`); the signature on the raw body (`Signature`); then the body (`NonCanonical`, `Schema`, `ZeroValue`, an unknown critical key `UnknownCritical`, an unknown non-critical key ignored and dropped on write); then that the vault and the device are the vault's and the certified signer's (`Binding`). The number in the name MUST equal `snapshot_seq` (`NameMismatch`, FS-92). The leaf entry of the snapshot tree is `[snapshot_seq, record_hash, created_at, origin]` with `record_hash = H(hash/file, the record file)`; a reader reads a record only if it has that hash, and `created_at` and `origin` MUST equal the record's (`Binding`). The origin is signed with the record, so a caller cannot move a snapshot from one bucket of the retention policy to another; it is the one field that says who made the snapshot. A snapshot number is never given again, also after a prune.

**Retention and creation (v0.53).** The default policy keeps, among the snapshots the key holder's timer made (origin 0), the newest of each hour for 48 hours, of each day for 30 days and of each week (Monday to Sunday, UTC) for 12 weeks; a snapshot is kept if any bucket keeps it. A snapshot made by hand (origin 2) is in a bucket of its own: the newest 20 are kept, and it is never counted in the hourly, daily or weekly buckets, so a caller that makes snapshots cannot make retention drop one the timer made. A pin (origin 1: a freeze's, or the current tree before a whole-vault restore) is never pruned: a create of a pin is refused with an error when the set already holds 64 pins, and removing one is a protected action (E17). A snapshot dated after the time of the prune is never pruned and never takes a bucket from another. The set holds at most 4,096 snapshots and a create into a full set is refused before anything is written. A snapshot number is the next above every number the set holds and above every `snapshots/` name in the store, so a number a prune freed is not given again. A create, a prune and a restore each write one genome log entry of kind 6 in the same commit as the root that makes it true (FS-87, FS-88). A restore is a new commit on the newest root: what the snapshot has inside the scope is written as new versions, what it lacks is removed, a file that already has the snapshot's bytes and mode is left, and history is never rewritten; a restore of the whole vault also keeps the current tree as a pinned snapshot in the same commit. A caller that has no delete restores add-only: what the snapshot lacks stays and is counted in the answer (the daemon's API, M-84). The key holder's timer prunes by the default policy first and then takes a snapshot of origin 0 when the newest of origin 0 that is not dated in the future is at least 3,600 seconds old, checked at unlock and every 300 seconds.

### 14.2 Device state

`device/state.chx`, file type `0x0A`. Device-local, never uploaded. The body is a CBOR map followed by a 32-byte `MAC(K_state, preamble ‖ map)`; `body_len` covers both.

| Key | Field | Phase |
| --- | --- | --- |
| -1 | `[last_root_seq, last_root_hash]` | P1 |
| -2 | `max_min_format_version` | P1 |
| -3 | `[last_config_seq, last_device_set_seq]` | P1 |
| -5 | `features_seen` (the union of every root's feature bits) | P1 |
| -6 | `slot_params` `[{slot_id, m_cost, t_cost, p}]` (FS-41) | P1 |
| -4 | `last_log` `{seq, hash}` | P3 (the head of the newest root accepted; left out, never `null`, for a vault with no log; never moves back or to another hash, [FS-85](#15-genome-log-entry), v0.49) |
| 1 | `tpm_nv_index` | *Reserved P4* |
| 2 | `max_head_age` per backend | *Reserved P4* |

**FS-81.** The device state MUST be updated after every accepted root (write a temporary file, fsync, rename, fsync the directory). If it is missing or its MAC fails on an enrolled device, the daemon MUST NOT treat the last seen values as 0 (go-tuf CVE-2022-29173). It refuses to mount (`StateLost`) until the user re-trusts the newest root through a protected action (A14; in P1 a CLI flag that asks for the passphrase), which is logged. A root without a feature bit in `features_seen` is `Downgrade`. An old but valid copy of the state (a VM snapshot, a restored backup) is not detected in P1; TV-15 documents the case.

**The snapshot lock (v0.56, E17).** Deleting a snapshot, removing a pin and shortening retention are protected actions that wait in the signed root; a delay is state of the root and never a file of its own, so a store with no signing key cannot make one end sooner (T-77). Sealed key 6 is `{-1 ticks, -2 next_id, -3 pending, -4 holds, [-5 retention]}`: `ticks` is the counter below; `next_id` is the number the next pending change takes (from 1; a number is never given twice); `pending` is an array of at most 64 changes `{-1 id, -2 kind (1 delete a snapshot, 2 remove a pin, 3 replace retention), [-3 snapshot_seq], [-4 windows], -5 requested_at, -6 requested_ticks, -7 delay_secs, -8 presence (1 passphrase, 2 polkit)}`, strictly increasing by `id`, each `id` below `next_id`, a delay above 0, kinds 1 and 2 naming a snapshot and no windows and kind 3 naming windows `[hourly_hours, daily_days, weekly_weeks]` and no snapshot, windows that are never all zero; `holds` is an array of at most 64 `[snapshot_seq, reference]` (a 32-byte reference that is not all zero), strictly increasing by `snapshot_seq`, the hold field of a snapshot tied to an open incident that A15 will set and nothing sets yet; `retention` is the windows in force and is absent for the default (48 hours, 30 days, 12 weeks). More than 64 changes or holds is `Limit`, before anything past the 64th is read; the CBOR is checked first, in byte order (FS-93), and then the content in this order, the first failure being the error: the counts (`Limit`), then each change in array order, and in one change `ZeroValue` (a number or a delay of 0), `Merkle` (a number not above the one before), `Schema` (a number not below `next_id`, a presence other than 1 and 2, a kind that does not fit its snapshot and windows) and `ZeroValue` (windows that keep nothing), then each hold in array order (`ZeroValue` for a reference of zeros, `Merkle` for a number not above the one before), then `retention` (`ZeroValue` for windows that keep nothing); so a number of 0 after a lower number is `ZeroValue`, and a fault in a change decides before any fault of a hold (v0.57). The lock is inside the sealed part, which the root's `sig/root` signature covers, so a change and a hold have no label or signature of their own and the `sig/` rules of FS-02 and FS-13 are those of the root. A lock that is all empty (no change, no hold, no tick, no retention) is left out of the root. A root that carries one needs bit 1, because only a vault with snapshots can have something to delete.

*The delay is counted twice (M-32).* A change waits for both of two counts and a clock moved forward never shortens either. (1) The tick counter `ticks` is raised by the key holder's hourly timer, one tick for each hour of the key holder's own monotonic clock since it started (a restart gives no tick at once, and a tick is at most one for each 3,540 seconds of that clock), and it is signed state that only moves up: a root with a lower value than the one a change was requested at is `CounterWentBack` in the reason shown, and a root whose `ticks` or `next_id` is below the last accepted root's is `Rollback` (v0.57), refused by a writer that holds its predecessor before it seals and by a reader that holds the last accepted root once the sealed part is open (`OpenedRoot::check_snapshot_lock`); a device state holds neither, so a reader with only that compares nothing, as for `keyring_gen` (FS-80). The hourly step commits a tick only while a change is pending, since only a pending change reads the counter, and the key holder counts a tick as taken after the step that could commit it ended without an error. (2) The wall clock must have passed `requested_at + delay_secs`, with a skew of 7,200 seconds in the change's favour so that a clock a little slow does not hold a change forever. A change is ready only when `ticks - requested_ticks >= ceil(delay_secs / 3600)` and the wall clock passed the delay. When they disagree the change waits and the reason says which: the counter is behind (`CounterBehind`, with the hours missing; a clock moved forward, or a key holder that has not run long enough, lands here), or the counter says more time passed than the wall clock by more than the skew, so the clock was set back (`ClockSetBack`); a counter that has counted the whole delay while the wall clock is short of it by more than the skew is that set-back case, so no reason of its own exists for a wall clock that is early; a root that is older than the request is `CounterWentBack`. All of them fail closed: the change stays pending until a later check finds both counts agree, and a user can cancel it meanwhile. Why two: a wall clock alone is moved by NTP, a user or a program with the right to (T-77); a monotonic counter alone is reset by a reboot and stops during a suspend, so the counter is kept in signed state, and it counts only the time the key holder ran, which is the safe side (a laptop that is mostly shut waits longer, never less).

*Requests, cancels and applies.* A request for a delete, an unpin or a shortened retention is a protected action: it comes with user presence through the same gate and limiter as an `always` approval (A14), is one genome log entry of kind 18 with the action 6 (delete snapshot), 12 (remove a pin) or 13 (shorten retention), the snapshot number in key -13, the pending number in -14 and the windows in -15 (all optional), and counts against the protected quota (M-31). The same commit writes the pending change into key 6. A cancel is at once and needs no presence; a retention change that keeps at least as much in every window (and so adds a bucket, lengthens one or keeps more) is a tightening and is applied at once with no presence and no delay; a mix of a longer window and a shorter one is a shortening. Both are logged in the ordinary quota as kind 6 entries so that they cannot fill the protected quota with no presence: sub-kind 4 `{-1 4, -2 id}` a cancel, 5 `{-1 5, -2 [hourly_hours, daily_days, weekly_weeks]}` retention raised, 6 `{-1 6, -2 id, -3 kind, -4 snapshot_seq}` a change applied (the snapshot number is 0 for retention) and 7 `{-1 7, -2 ticks}` a tick. A change is applied by the key holder's timer step in one commit that also removes the snapshot from the set or changes `retention`, takes the change out of key 6 and writes the apply entry, so a crash leaves the change pending with the snapshot there or the snapshot gone with the change done, and never the snapshot gone with the change still pending. A change whose delay is over and whose snapshot is held stays pending (a held snapshot is never deleted, and retention never prunes it). At most one retention change is pending. Backend retention changes are guard signal S8 (M-42); there is no remote backend yet, so S8 has no producer here.

### 14.3 Anti-rollback counter and expiry

**FS-82.** The anti-rollback counter is `root_seq`, kept per device in the device state from P1 (answers the field part of OQ-1). Phase 4 (E18) picks the anchors that make it hold when the device state is lost or rolled back: a TPM NV counter, head comparison between devices, and a published head. Their fields are reserved now (`counter_anchors`, device state keys 1 and 2).

**FS-83.** *Reserved P4.* A root whose `expires_at` has passed is rejected (`Expired`, T-42), with the skew rules of M-32. Writers renew the root before it expires even when nothing changed.

---

## 15. Genome log entry

*P3* (E12, feature bit 0; written and checked from v0.49). Entries sit in log segments (file type `0x0B`); the log key (file type `0x0E`) is a random 32-byte key wrapped under `K_logkey`.

| Key | Field | Size | Enc | Notes |
| --- | --- | --- | --- | --- |
| -1 | `seq` | 8 | C | From 1, no gaps |
| -2 | `prev_hash` | 32 / null | C | `H(hash/log-chain, previous entry)`; null only at seq 1 |
| -3 | `vault_id` | 16 | C | |
| -4 | `device_id` | 16 | C | Signer |
| -5 | `time` | 8 | C | Unix seconds |
| -6 | `root_seq` | 8 | C | Root the entry belongs to |
| -7 | `body` | var | E | `Seal(K_log, aad/log-details ‖ fmt ‖ suite ‖ vault_id ‖ u64be(seq), CBOR {-1 kind, -2 details, -3 used})`; `used` is `[ordinary, protected]`, the bytes of entries before this one by class (v0.49) |

Each entry is a signed envelope (nested type `0x21`). The `kind` sits inside the sealed body, so a backend cannot tell rotations from guard alerts.

| Kind | Name | Kind | Name |
| --- | --- | --- | --- |
| 1 | Put | 11 | Incident |
| 2 | Delete | 12 | Restore |
| 3 | Rotate | 13 | RestoreDrill |
| 4 | Retire | 14 | Revoke |
| 5 | Repair | 15 | PolicyChange |
| 6 | Snapshot | 16 | MemberChange |
| 7 | Rollback | 17 | DeviceChange |
| 8 | GuardAlert | 18 | Approval (M-31) |
| 9 | Freeze | 19 | Commit |
| 10 | Unfreeze | 20 | EpochCreate |
| `0x?A?A` | GREASE (FS-22) | 21 | RootRotation |

**FS-84.** Entries are hash-chained, signed by the writing device (capability `sign-log`) and never contain plaintext paths or file contents; they name objects by `object_id` (T-59).

**Details of the kinds that approvals, policy changes and denials write (v0.51, extended in v0.54 and v0.56).** The `details` of an entry is a deterministic CBOR map with negative integer keys, and names programs, paths and policies only by hashes (FS-84). Kinds 15 (PolicyChange) and 18 (Approval) hold `{-1 action, -2 presence, -3 approver uid, -4 approver program hash, [-5 answer], [-6 program hash], [-7 path hash], [-8 operation], [-9 policy hash], [-10 previous policy hash], [-11 tainted projects], [-12 taint covers the vault], [-13 snapshot seq], [-14 pending id], [-15 windows]}`: the action is 1 loosen policy, 2 tighten policy, 3 always approval, 4 retrust of the embedded queue, 5 unfreeze, 6 delete snapshot, 7 add device, 8 disable guard, 9 once approval, 10 agent taint, 11 agent review, 12 remove a pin, 13 shorten retention or 14 a change of a backend's own retention (a reader that meets another code rejects the entry, `Schema`); presence is 0 none, 1 passphrase or 2 polkit; the answer is 1 once, 2 always or 3 deny; the operation is 1 lookup, 2 list, 3 attributes, 4 extended attribute, 5 read or 6 write; a hash is the 32-byte content hash of the domain tag, a zero byte and the bytes (`path` for a path, `policy` for the policy text, `project` for the directory prefix of a project). *Agent taint (v0.54, U1, M-24).* Actions 10 and 11 are kind 18 entries and the only ones that hold `-11`, an array of at most 16 arrays of at most 4 hashes: each inner array names one project by the `project` hashes of its directory prefixes, shortest first (an empty array is the vault's top), so that a path inside a project or above it can be told from the hashes alone and no path is written. `-12` is 1 when more places were written than 16 projects can name, which taints the whole vault, and is absent otherwise. The newest kind 18 entry of action 10 or 11 is the set in force: an agent taint names the whole set after a write made a project new, an agent review (which needs presence, so it is a protected action) names an empty one and clears it. A map holds `-11` if and only if its action is 10 or 11 (otherwise `Schema`); more than 16 projects or more than 4 hashes in one is `Limit`. The taint set survives a restart because it is read from the log, which the vault's signing key and the hash chain hold, and never from a file beside it. Kind 8 (GuardAlert) holds either a deny summary, `{-1 1, -2 program hash, -3 path hash, -4 operation, -5 count, -6 since, -7 until, -8 [process-tree hashes]}` with at most 16 tree members (`since` and `until` are Unix seconds; a summary of all-zero program and path and operation 0 holds the denials a storm found no room for; a summary whose operation is 7, 8 or 9 counts the writes of an agent tree to a lockfile (7) or a dependency manifest (8) and its refused writes to a steering file (9), which are no denials of a read but a guard signal, M-6, and `program` and `path` name the agent's program and the file), or the map of kinds 15 and 18 in kind 8: an attempt that was refused (presence 0, no answer, an action of 3 or 9) or a `once` answer (an answer of 1 or 3 with presence 0), so `-1` is 1 only in a summary. The actions 12 (remove a pin), 13 (shorten retention) and 14 (a change of a backend's own retention, guard signal S8, which needs no presence and is written as a kind 8 entry with the 32-byte hash of the backend's name in key -7 by `HeldVault::log_backend_retention_change`; nothing calls it yet) were added in v0.56 with the optional keys `-13 snapshot_seq`, `-14 pending_id` and `-15 windows` (an array of three numbers); a reader refuses a map with a key it does not know among the negative ones (`UnknownCritical`, FS-09, FS-20) and ignores a non-negative one. Always approvals (kind 18) and policy changes count against the protected quota; summaries, refused attempts and once or deny answers against the ordinary one (M-31). No byte outside the sealed `details` changed. The maps have a fuzz target (`admin_details`, seeded by the generator with 29 maps at their limits (taint sets and the keys and actions of the snapshot lock among them) and with an unknown critical and an unknown ordinary key, and since v0.54 checking that a taint set belongs to its two actions and keeps its bounds) and the tests of `crypthix-log`; a vector file for a second implementation is still left for the generator.

**FS-85.** The `log_head` in each root MUST match the last entry. A gap in `seq`, a broken chain or a head that goes backwards is `Rollback`.

**What E12 decided (v0.49).** Each reading takes the safer side; the bytes of the entry table above are as before except the sealed body's `used`. *Segments.* A segment is a file of type `0x0B` named `log/<seq of its last entry, 20 digits>-<hash of its last entry, 64 hex>.chx`, a CBOR array of 1 to 4,096 entry envelopes with consecutive sequence numbers, written once with `IfAbsent` and never replaced (FS-87). The name carries the last entry, so a reader goes from the head that a root commits to back to entry 1 by names, one segment at a time, and a segment that no head leads to (a commit that crashed after its segment, or lost the race) is never read; the file against its name is `NameMismatch` (FS-92). The hash of an entry is `H(hash/log-chain, its whole envelope)`. *Quotas (M-31).* The sealed body carries `used`, the bytes of entry envelopes before the entry, by class: approvals (kind 18) and policy changes (kind 15) count as protected, every other kind, known or not, as ordinary. An entry whose class would pass its quota (256 MiB ordinary, 16 MiB protected) is `Limit`, and a count that is not the sum of the entries before is `Binding`, so a flood of ordinary entries cannot take the room of the protected ones. *Bounds (FS-11).* An entry envelope is at most 8,192 bytes, its sealed body at most 4,256 and its details at most 4,096 bytes of deterministic CBOR, each `Limit` before the next step, and a segment's count is decided from its array head, before an entry is read. *Order of an entry (FS-93).* Its length, the envelope's three items (`Schema`), the signer asked by key ID from the certificates (`CertChain`, `Revoked`), the signature on the raw body with `sig/log-entry` and the synthetic preamble `0x21` (`Signature`), and only then the body's CBOR and keys in key order (`NonCanonical`, `Schema`, `ZeroValue`, `UnknownCritical`), the previous hash that is null exactly at 1 (`Schema`), the vault and the certified device (`Binding`), the sealed body (`Limit`, `Decrypt`, then its keys and the quota). *Chain.* A walk starts at a head and checks, for each entry, its hash against the name or the hash its successor names, its sequence number and its `used`: a segment that is missing, a gap, a hash that is not the one named and a head below the head a device saw (`last_log`) are `Rollback`, another entry at a sequence number the device saw is `Fork`; the error names the newest entry that fails, since nothing below it can be trusted, and the walk holds one segment at a time. *Roots.* A root sets bit 0 and names a head together, and each commit appends at least one entry, so the head of a root is beyond the head of the root before it (a writer refuses one that is not, a reader compares with `last_log` after the sealed part opens: `Rollback` for a head behind it or none, `Fork` for another hash at its sequence number, `OpenedRoot::check_log_head`); the device state moves `last_log` forward with the root and refuses the other directions (`write_state`). *Order of a commit (FS-87, FS-88).* After the final check of the new trees and before the root, the writer puts the segment, reads it back uncached, compares it with the bytes it wrote and checks it as a reader would; an append that fails stores no root, and a root that is then lost leaves a segment that nothing names. *What is logged.* A Put (`{-1 object_id, -2 object_version}`) for each version a commit makes, a Rotate (`{-1 from_epoch, -2 to_epoch}`) for a KEK rotation, and a Commit (`{-1 changes}`) for a commit that makes no object (`init` writes entry 1, a Commit of 0 changes); a Snapshot (kind 6) for each snapshot create (`{-1 1, -2 snapshot_seq, -3 root_seq, -4 pre_restore}`), prune (`{-1 2, -2 [snapshot_seq]}`, at most 200 numbers an entry, a longer list is several entries) and restore (`{-1 3, -2 snapshot_seq, -3 whole, -4 changes}`, no path), in the same commit as what it records; the other kinds are defined, checked and kept, and nothing writes them yet. *Key and capability.* `keys/log-key.chx` is `{-1: wrap[104]}`, a seal key under `K_logkey` with `aad/log-key ‖ fmt ‖ suite ‖ vault_id` (the key wrap of this label holds a seal key, the CX-AEAD key of the bodies, FS-25), made by `init` and by a root rotation; the device certificate that `init` writes holds `sign-log` (bit 2), and a signer must be an active device of the set whose newest certificate holds it (FS-76). *Which vaults.* `init` sets bit 0 in the config and the first root and writes entry 1 with it; a vault made before has no bit and no log, and a later commit cannot add them (format 0 is a draft, FS-24). A writer and the garbage-collection walk know bit 0 (`Features::KNOWN`): a log segment names no shard, so the sweep needs no list of them.

---

## 16. Queue job envelope

Queue jobs (M1) are device-local files of type `0x0D` in `device/queue/`.

| Key | Field | Size | Phase |
| --- | --- | --- | --- |
| -1 | `sender_id` (a daemon component ID; a device ID on the bus) | 16 | P1 |
| -2 | `seq` (per sender) | 8 | P1 |
| -3 | `[issued_at, expires_at]` | 19 | P1 |
| -4 | `audience` `{vault_id, recipient}` | 37 | P1 |
| -5 | `epoch` the job acts on | 4 | P1 |
| -6 | `job_kind`: 1 rotate, 2 rewrap, 3 scrub, 4 repair, 5 gc-mark, 6 gc-sweep, 7 compact, 8 alert | 2 | P1 |
| -7 | `payload`: a kind-specific CBOR map, inline | var | P1 |
| -8 | `mac` = `MAC(K_queue, preamble[0..16] ‖ canonical CBOR of keys -1 to -7)` | 32 | P1 |
| 1 | `sig` (device signature for bus events, M3) | 64 | *Reserved P5* |

**FS-86.** A job MUST carry a valid MAC (P1) or device signature (bus, P5) (`Signature`), be addressed to this vault and recipient (`Audience`), and not be expired (`Expired`). The receiver keeps the highest `seq` per sender and rejects anything at or below it (`Replay`; M-12, T-24, T-52). A destructive job (retire, delete, prune) re-reads the current signed root and checks its precondition before acting. One MAC key serves the whole device, so a component of the daemon could forge another's `sender_id`; that is accepted, because all components share one process boundary.

**What the embedded queue decided (v0.37, v0.38).** Each reading takes the safer side; no byte of the envelope changes. *Order.* A reader checks a job file in this order and reports the first failure (FS-93): the preamble (FS-07), the CBOR document (`NonCanonical`, `Limit`, `Truncated`), the MAC (`Signature`), and only then the fields (`Schema`, `ZeroValue`, `UnknownCritical`), the name against the content (`NameMismatch`), the audience (`Audience`), the expiry (`Expired`) and the replay window (`Replay`). The MAC is over `preamble[0..16]` (the file's own, so it covers the type and the format) and the deterministic encoding of the map of keys -1 to -7 alone, re-encoded from the values that were read; nothing of the job is interpreted before it holds (v0.38: the MAC is computed over the keys -1 to -7 that are there, so a file with a field missing, no key -8, or a key -8 that is not 32 bytes is `Signature` and not `Schema`; a missing field under a valid MAC over the rest is `Schema`), and the window moves only for a job that passes every check, so a forged job with a huge `seq` moves nothing (RFC 4303 section 3.4.3). *Fields.* `issued_at` and `expires_at` are seconds since the Unix epoch and `issued_at` must be below `expires_at` (`Schema`); a job is expired from `expires_at` on (`now >= expires_at`) and is not refused before `issued_at`, since the clock is only roughly right (AS-8); `epoch` and `seq` are counters above zero (FS-04) and `seq` never wraps: a sender whose next number would be 2^64 - 1 stops with `Limit`; `job_kind` outside 1 to 8 is `Schema`; `payload` is a deterministic CBOR map inside the job, so the depth limit of FS-11 counts it (a payload of 7 nested maps reads, 8 is `Limit`). A job file holds its payload in clear (it is authenticated, not encrypted), so a payload carries IDs, counts and epochs, never keys, passphrases or plaintext. *Unknown keys.* An unknown negative key is `UnknownCritical`; an unknown non-critical key, the reserved `sig` of key 1 included, and a GREASE key are ignored and are not under the MAC (a job is never written again), and a format 0 reader checks no `sig`. *Names and stages.* A job is one file in `device/queue/`, named `<sender_id hex>-<seq>.<stage>` with the sequence number in decimal without leading zeros: `.chx` while it waits, `.taken` once handed to a receiver, `.done` for the newest acknowledged job of a sender, `.tmp` while it is written; the one process that owns the queue holds an `flock` on the folder itself (v0.38), so the lock is no file in the folder, cannot be freed by removing one, and a second process that opens the folder is refused (`Locked`). A name of that shape that is not canonical (uppercase hex, a leading zero, a zero value) is ignored and counted, other names are left alone. Every change of stage is a rename and a sync of the folder, so a crash leaves each job in one stage: written (`.tmp` then `.chx`, the job is durable once the publish returns), handed out, or done. *The replay mark.* The receiver's "highest `seq` per sender" is the sender's newest `.done` file: a job that carries its own MAC, so it survives a restart and cannot be forged, and it is the only record of a sender once its jobs are done, so the disk the queue takes does not grow with the jobs acknowledged (one file per sender). The mark and every `.taken` file are read and checked as jobs when the queue opens (a `.taken` file that fails, or is at or below the mark, is removed; a mark that fails, or whose vault, recipient or name is wrong, stops the queue with that error, since it may have been replaced to reset the window); a `.chx` file is read when it is taken, so opening costs the names and the jobs in flight and not the jobs waiting, and a planted name never moves a counter: the next `seq` of a sender is above its mark and its handed-out jobs, skipping names that exist. *Delivery.* Jobs of one sender are handed out in order, and a handed-out job is not handed out again in the same run unless the receiver releases it. The queue's delivery is at-least-once: a job is out of the queue only when its acknowledgement has returned, so a job whose receiver died is delivered again after a restart, marked `redelivered`, because the queue cannot know whether its effect happened, and acting on it must be idempotent (a destructive job re-reads the signed root and checks its precondition, above). It is never delivered after its acknowledgement returned, never twice at once, and never lost: after a crash at any step of publish, take and acknowledge each job is queued, handed out or done. An acknowledgement is refused (`OutOfOrder`) if a job of the same sender with a lower `seq` would stay handed out, since after a restart that job would be at or below the mark and lost. A job that fails a check on its way out (a `.chx` file that fails, or a handed-out job that expired meanwhile) is removed, so one cannot block the queue, and reported with its error. *Bounds.* The queue holds at most `max_jobs` queued and handed-out jobs (262,144 by default), `max_bytes` of their files (512 MiB) and `max_senders` senders (256), each a `Full` error before anything is stored; a job file is at most the 1 MiB body cap of 0x0D. Acknowledged jobs are removed, except the one mark of each sender. *Open is bounded too (v0.38).* A folder with more job names than `max_jobs` plus two for each of `max_senders` (a crashed acknowledgement leaves at most one stale mark for each sender), more than `max_jobs` temporary files, or more than `max_senders` senders is refused at open with `Full`, before any file is read, since a queue that follows these rules never holds so many; a sender's slot is kept for as long as its mark is, so the senders limit counts the senders the folder has ever held a mark for. *Destructive kinds (v0.38).* The destructive jobs of FS-86 are rotate (1: it retires epochs), rewrap (2), gc-sweep (6) and compact (7); mark, scrub, repair and alert (5, 3, 4, 8) delete nothing. The queue only delivers: the receiver reads the current signed root and checks the precondition before it acts on one of the four, and on any job that is `redelivered`; `JobKind::is_destructive` of `crypthix-bus` says which. *A damaged mark (v0.38).* A mark that fails its checks stops the queue (above); the one way on is an explicit open that discards it and falls back to that sender's newest older mark that verifies, or starts the window afresh if none does (an older mark is removed only after a newer one verifies), so jobs the sender had acknowledged after that mark can be accepted again, like a device that has lost its state (FS-81, W5); it is meant for a protected action of the daemon that has asked the user and logged it. *A refused job in flight (v0.38).* A handed-out job that is refused when it is delivered again (it expired meanwhile, or its file was damaged) is removed; the sequence number it held is free again after a restart, which loses nothing that was acknowledged, since the marks hold every acknowledged number and a job that was handed out and never acknowledged is delivered again by design.

---

## 17. Commit, rotation and garbage collection

```mermaid
sequenceDiagram
    participant W as Writer (crypthixd)
    participant S as Store
    participant D as Device state
    W->>W: chunk, compress, pad, seal data blobs
    W->>S: write data packs as shards (temp file, fsync, rename to shard_id, fsync dir)
    W->>W: seal manifests and changed tree nodes
    W->>S: write meta packs as shards (same steps)
    W->>S: open the new blobs again, check blob IDs and plaintext MAC (M-45)
    W->>S: log entry (P3)
    W->>S: write root to a temp file, fsync, link to roots/<seq+1> without replace, fsync dir
    W->>D: update last_root_seq and hash (temp, fsync, rename, fsync)
    Note over W,S: A crash before the link leaves the old root current<br/>and the new shards unreferenced, to be collected later
```

**FS-87.** A commit follows the order above (M-44, T-90). Every file a root commits to (configs, key files other than share slots, device certificates and sets, shards) is written once under a new name and never replaced; only share slots are replaced in place, and that gives no rollback protection.
- **Shards.** Shards are immutable and content-addressed. Creating a new `shards/<2 hex>/` directory also fsyncs its parent.
- **Root.** The new root is written to a temporary file and fsynced. It is then given its name with `linkat()` or `renameat2(RENAME_NOREPLACE)`, which fails if `roots/<seq+1>` exists; that failure is the compare-and-swap, and the commit is retried on top of the newer root. `O_EXCL` followed by a write MUST NOT be used, since a crash would leave a truncated root that blocks the sequence.
- **Probe.** `init` checks that the store supports no-replace links and refuses a store that does not.
- **Other backends.** Every backend MUST offer `put_if_absent` (S3 `If-None-Match: *`) before it may hold roots (P4). In a versioned bucket a deleted name can be created again, so the never-reuse rule of FS-80 is what keeps a sequence from coming back.
- **Meta packs.** The commit's manifests and the nodes of the path index, key table and location tree (and of the GC-candidate tree, when a commit writes one, FS-91) go into shared meta packs (FS-59) and the nodes of the pack table into packs of their own; nothing in a pack depends on a write after it: a location entry holds the random `pack_id`, chosen when the pack is opened; a short reference holds an offset, a length and a blob hash, all fixed when the blob is added; a full reference names a pack that was written, read back and hashed before the parent was sealed; the pack table lists every pack but its own and is built last, and the root is put after all of them. Each pack is read back as soon as it is written (FS-88), the nodes whose children lie in the same pack checked against the blobs of the pack, each read back and compared, with the offsets of its header (FS-88).
- **What a commit holds (v0.26, v0.27).** The DEK of an object is held wrapped under the active epoch (a ciphertext, as in the key table) from the time its manifest is sealed until the manifest's pack is read back, and opened again for that check, so the number of objects in a commit is not limited by the pool of protected key slots (each held manifest took two). One chunker window serves all the objects of a commit, wiped after each (the part that held input) and dropped, wiped, on an error. Memory that grows with the commit is bounded by named limits with exact errors, and by nothing that grows with the entries of a directory a removal or rename covers (below): more changes given than `max_changes` (131,072 by default), counted together with the folders the commit makes for their paths (each ancestor that has no entry yet, counted before it is kept), is `TooManyChanges` (before anything is stored when the changes given are too many; a folder made is found as its change is applied, and the data packs of earlier changes may then be stored and named by no root); a root that already lists `pack_records` packs, or whose pack table already takes `pack_table_bytes`, is `PackTableFull` before anything is stored, and a commit that would list more than that, or than a reader accepts, stops before the pack that would pass the limit is stored (the packs stored before it stay unreferenced). **The pack table's limits, which a reader applies to every table it loads and a writer applies to the table it writes, are one rule (v0.27):** at most 2^20 records (`MAX_PACK_RECORDS`, `Limit` before any node is read), the records at most 2^28 bytes in all, each counted by the length of its deterministic CBOR encoding as a writer writes it, without unknown keys (`MAX_PACK_TABLE_BYTES`; 209 bytes with one shard ID in small numbers, 221 at the widest numbers, 34 more for each further ID, 8,860 for the widest record of 255 IDs), and the inline records of the located refs the reader meets at most 2^28 bytes in all (`MAX_PACK_INLINE_BYTES`, one record for each distinct pack, counted the same way), each charge made before the record or copy is kept and refused with `Limit`. The limits leave room: 2^20 records of one shard (Phase 1) are 221 MiB of the 256 MiB, so the count limit is the one reached first, and the layouts planned for E9 fit 400,000 packs of 14 shards (k + m = 14), 200,000 of 29 and 30,000 of the widest layout; the inline records of any tree a writer makes (a tree of 2^20 records has at most 70,000 nodes, FS-95 item 5, each naming one pack) stay under their limit for records of up to 99 shard IDs, which E9 re-checks if it writes wider ones. The writer applies the byte rule to each record before its pack is stored, to the table as the base's records and the commit's own, and the inline rule to the records of the table's own node packs (`pack_inline_bytes`, as each such pack is stored, with the base table's inline records counted as all kept, so that it may stop a table a reader would accept and never writes one a reader with the same limits refuses; tested at the limit and one byte past it, for the bytes and for the inline records). **The most a reader holds at the limits (v0.44):** a table that was read keeps no record (it keeps an index of 24 bytes a pack, sorted by pack ID with the sequence number: 25 MiB at 2^20 packs; the sums that the limits count; the epochs the pack keys are wrapped under; a digest of 32 bytes of each inline record in place of the record, which is what the located refs' cross-check with the table compares; and a cache of the records asked for, 2 MiB, the oldest dropped first), so while a table loads and after it a hostile root that sits at both limits holds the index and at most 2^28 / 209 digests (1,284,380, each with its pack ID, in an ordered map that grows one entry at a time; a hash map of the same entries doubles and held 147 MiB at its peak, where the ordered map holds 95 MiB, measured in a standalone program with the same key and value types, so the figure is of the map and not of a whole hostile vault), which is 119 MiB with the 24 MiB index while the table loads, and a commit holds two tables (the base reader's and the final check's, 238 MiB of the two when both are hostile), and the 128 MiB of the bound at 2^20 records below is the figure for a table a writer made, not for this root (which needs a device signing key and a million distinct node packs), where the records and the inline records of the table held whole were about 650 MB and a commit about 1.3 GB; a table a writer made has at most 70,000 inline records (70,000 nodes of at most 221 bytes of the table's own packs), about 4 MB of digests. A record that is not in the cache is read from the table's tree again, through the reader that asks, with every check of FS-58 and FS-62 to FS-64: a node that the medium lost or changed is an error at that lookup, never an answer that the pack is not listed. **What a removal or rename of a directory takes (v0.28):** no entry held for each entry below it, and no limit refuses it (a rename of a directory is atomic, so a limit would refuse a rename that works); what still grows is a record for each node the edit replaces or writes, so the memory follows the nodes of the folder (about one node for every 30 entries) and not a named limit. The commit keeps, for the path index, the entries it puts and the folders it makes (at most `max_changes` together) and, for each removal, rename and removal of one path, a few *ranges* of the base index: a segment says that the base entries at and below one path show at another path, a hole takes a path or a path and everything below it out of a segment (`crypthix_core::write::overlay`). A rename cuts the moved path out of the segments it lies in and makes a segment of it at the new path, so renames of one folder there and back, renames of renamed folders, changes inside a moved or removed folder before and after it, a folder removed and made again and a path put, removed and put again each leave the same few ranges and never an entry for each entry or for each rename; a removal holds a hole only where the base has an entry to take out. The result of the changes is exactly that of applying them one after the other with the same errors (`Path` for every refusal of FS-96, before any shard is written for the change), which a reference model checks on random sequences of changes of folders against a plain map. The index entries that follow from the ranges are never held: they are read from the base index in key order, 64 at a time, merged with the explicit entries, and the changes between the base and the result (an entry the result has and the base lacks or has otherwise, a path of the base the result lacks) are a stream in key order that the tree edit applies as it comes (a stream that starts again from its first change gives the same changes, for an edit that gives up and the rebuild that follows) and that the final check reads again (FS-88). The edit holds the old nodes of one emitted node, the records of the nodes it replaces and the changes of the level above, so the memory of such a change follows the nodes it writes and not the entries: about 1.5 KiB of records for each node the edit replaces or writes (the old nodes held are counted by `peak_olds` and the records handed to the level above, one for each node replaced and each node stored, by a test of the removal of a stretch; the bytes are measured with a counting allocator in a throwaway copy, not pinned by a test), one location entry for each node stored, and the bounded caches (three caches of verified packs of `pack_cache_bytes`, 16 MiB each, and the 512 KiB of CBOR of old nodes of the edit). The candidate rule of FS-91 for a rename (the manifest pack of each file it moves) is checked as the entries are streamed, before any shard that depends on it is stored. Measured (v0.29; release build, a quiet machine, a backend on disk, one change in one commit, resident memory above the process before the commit; a commit of one new directory in brackets): removal 22 MiB (130,000 entries), 23 (200,000) and 34 (500,000), rename 23 MiB (65,000 entries), 41 (200,000) and 59 (500,000) of a link and a short path (4 to 13 MiB), so a rename of 500,000 entries is 46 MiB above a new directory and its memory grows by 63 bytes an entry from 200,000 to 500,000 entries (the removal's by 38); and for 65,000 entries of about 4,000 bytes of path and as many of target 41 MiB (removal) and 68 MiB (rename) (14), so the peak does not grow with the total size of the entries. The times are 4.7 s (removal) and 16 s (rename) at 200,000 entries and 12 and 49 s at 500,000. At 647aeec a rename of 65,000 entries took 224 MiB and 19 s and a removal of 130,000 took 229 MiB and 16 s, and at 106ee01 a removal of 200,000 took 342 MiB and 127 s and a rename of 200,000 took 670 MiB and 350 s. Three things changed the figures of v0.28 (94 MiB for the rename of 500,000 entries, 122 bytes an entry): the vectors a backend hands over may have room to spare (one filled by growing holds up to twice its bytes) and a cache of packs kept them as they came, so a pack is now kept at the size of its bytes whichever backend filled it; the edit's cache of decoded old nodes counted CBOR while a decoded node takes about seven times that (about 15 MiB were held for 2 MiB of CBOR), so it holds 512 KiB of CBOR; and the first form of the independent evaluation of the final check (below) looked every key up on its own and took more than 259 s for a rename of 200,000 entries (11 s before it), which batches of 64 entries cut to 16 s. What is still open is in the threat model (R-27).
- **Crash safety.** A crash at any step leaves the previous root valid and complete.

**FS-88.** Before linking the root, the writer MUST read back every new blob from the store, bypassing the page cache (SHOULD use `O_DIRECT`; MUST otherwise fsync and `posix_fadvise(DONTNEED)` first), open it, recompute its blob ID (FS-56), and compare the rebuilt plaintext of each new chunk with the source. `plaintext_mac` is computed from the source plaintext as it was received, independently of the encoded chunks. For a node of the location tree or the pack table the read-back also checks every child that lies in the same pack: it must be one of the pack's blobs, before the node, at the offset and length its reference names and with the hash it carries. The blobs it is checked against are the bytes the writer holds, each of which was read back from the store and found equal to them, at the offset that the pack's header gives it, before the node that names it was checked (a child lies before its parent). Any mismatch aborts the commit (M-45, T-91). Remote backends (P4) MAY defer the read-back to scrub at a stated sample rate.

**The final check (parts 7d2 and 7d3).** Before the root is put the writer reads, uncached and through the real read code, every node it wrote in each of the four trees, every new file whole with its `plaintext_mac`, and every link from a new node to a node it kept, and nothing else; and it checks the result against the changes it was asked to make. *What it reads.* The nodes it wrote are known from what it stored (an edit that gives up after it stored nodes and builds the tree whole says so, and the nodes of the abandoned attempt are recorded exactly and are not nodes of the tree, nor are their location entries written). The walk from each new root must reach exactly those: a stored node that the walk does not reach (`Merkle`), a node reached that is neither one the commit stored nor a node of the verified base root's own tree with exactly the reference, level, first key and count the new parent gives it, or one that names another epoch than the active one (`Binding`), stop the commit. A root that is not new is the base root (the tree is unchanged) or a kept lower node of the base tree, which the edit returns when the tree shrinks to it: it must name the active epoch, load under its claimed level and count, have two children or more if it has any, and be exactly a node of the verified base tree (reference, level, first key and count), with no upper bound above it, since its keys lie below the first key of the node that followed it in the base tree; for the location tree its record must be the new pack table's (FS-58). Any other root stops the commit (`Binding`). A link to a kept node is checked against the base tree (it reads the nodes of its own path through the reader's checks), against the active epoch, for the location tree against the new pack table (a full reference's record must equal the table's record, FS-58) and, where the new parent ends the child earlier than the base did, down the whole right edge of the child to its last leaf, each node read with its own first key, level and count under the new bound, since only the bytes of the last leaf show whether a key reaches it. A node reached twice needs no check of its own: the first keys of the children of a node strictly increase, each node is read against its parent's first key and upper bound, and the ranges of two nodes of one level do not meet, so a node listed twice (under one parent or two) has a first key outside the second range and is refused (`Merkle`). *What it compares.* It takes the changes the commit gave to the four tree edits, as they went in (after the commit applied its changes, kept apart from what the edits returned), and for each tree looks every change up in the new tree from the medium, uncached: an added or replaced entry must be there and equal, whole, to the entry meant, and a removed one must be gone (`Binding`). It works out the count each new root must have from the verified base root's count and the changes, with checked arithmetic, counting a key as added only if a lookup in the verified base tree does not find it and as removed only if it does (so a replacement, an entry put as it is and a removal of a key that is not there move nothing), and compares it with the count of the new root (`Merkle`). The path index, key table and location tree are looked up in the trees; the pack table is read whole when a reader opens it, and each new record is looked up in that table and must not be in the base's. A tree that is unchanged passes with its changes (which may be removals of keys it never held, or entries put as they were). *What it compares for the entries no change names (part 7d4).* While the walk reads each new leaf it compares every entry of the leaf with the commit's own change under its key, if there is one (the entry must equal it whole; a change that removes the key refuses the entry), and else with the entry under that key in the verified base tree (a lookup in a second reader of the base tree, which holds the leaf of the last key it was asked for, so a run of keys in order reads each base leaf once and the memory is one leaf and the path of nodes to it); an entry that the changes remove or that neither holds is `Binding`. In a tree with no base (the first commit) every entry must equal a change; for the pack table, which a reader holds in memory, a record must equal the base table's record of that pack. *The proof that the new tree is the base tree with the changes applied.* (1) A kept node is an exact node of the verified base tree: its reference, level, first key and count are those of the base tree's node (checked on every link and on a kept root, above), so every entry below it is an entry of the base tree. (2) Every entry of a new leaf is the change under its key or the base tree's entry under it (this check), so no entry of the new tree is invented, replaced or swapped for another: with (1), the entries of the new tree are among those of the base tree, with the value of the change for every key a change names. (3) Every change is looked up in the new tree, so each added or replaced entry is in it and each removed key is not. (4) The keys of every node strictly increase and every node is read against the range its parent gives it (`Merkle`, FS-72), so a key is in the tree once, and each node's count is checked against what it holds, so the root's count is the number of entries. (5) The count equals the base count plus the keys the changes add that the base does not hold less the keys they remove that it holds. Take S, the entries of the base tree whose keys no change removes or names, with the entries the changes put: S has exactly that many entries. By (1) to (3) the entries of the new tree lie in S and S's put entries are all in it; by (4) and (5) it has as many entries as S, so it is S. The base tree and the changes decide the result and the edit is only trusted to write it. *Cost.* The comparisons are the lookups of the changes in the new and the base tree (each a path of nodes) and, for the entries of the new leaves, one lookup of the base tree for each entry that no change names, which reads each base leaf once for a run of keys in order; so the cost follows the new leaves, and the nodes of a leaf the commit wrote are read once whatever the changes. When every leaf is new (the first commit, or a tree built whole again, as the safe rule of FS-91 does) the cost is that of reading the whole tree and the base tree once. *Changes of folders, as ranges (v0.28).* For a removal or rename of a folder the changes are not a list: the check is given the commit's own ranges and explicit entries and makes the stream of changes from them over its own reader of the base tree, which starts empty in the check, so the changes are worked out again from a fresh, verified read of the base and never from what the edit returned or what the commit's own reader read. Every comparison above is then the same: each change of the stream is looked up in the new tree (an added or replaced entry equal whole, a removed one gone), the count is the base count plus the keys the stream adds that the base does not hold less the keys it removes that it holds, and each entry of a new leaf equals the commit's change under its key or the base's entry (for a key in the places the ranges touch, the result as the ranges give it, read from the base again; for any other key, the base's entry). A lost, extra, duplicated, wrongly moved or wrongly valued entry stops the commit before the root is put; tests seed one fault at a time (the first change lost, an entry replaced or added, the old root returned, a node stored that no link reaches, an old entry altered, swapped or invented in a new leaf) in each kind of change of a folder (a removal, a rename, a rename with changes inside, a removal inside and a rename there and back). What this trusts (v0.29): the edit and the check read the changes through the same overlay code (`write/overlay.rs`), so a fault there that loses a removal, a move, a put or a folder would be the same on both sides; the check therefore does not take the overlay's answer on trust, for any commit. The commit keeps its own changes as given, in order (`write/folder_oracle.rs`: one record for each put, folder, removal, removal of a folder and move; a put keeps its entry, so a commit holds each put's entry twice, the overlay's and this one, which the bound `max_changes` counts), and a plain function that shares no code with the overlay works the entry of any key out from them and the verified base: it walks the changes backwards, rewrites the key through every move and stops at the one that decides. An index of the changes by path and the list of the removals and moves make a key look at the few changes that can decide it and not at every change of the commit (about eight steps for a put among 131,072 changes, counted by a test; a walk over all of them for each key would be the square of the changes). The check applies it twice. (1) To every key it compares: each change of the stream and each entry of a new leaf must equal it (`Binding`). (2) To the places the changes touch (`Oracle::verify`): every path the commit put or made and every folder above it and above the target of a move (the folders a commit makes for a path have no change of their own), and, for each path a removal or move starts from (a removal of one path included), that path and, for a removal of a folder or a move (a removal of one path cannot reach what lies below it), every key of the base below it, read in key order from `path/` up to `path0` so that names that sort between the path and its children, such as `path-x` and `path.b`, neither end the walk of the path nor are taken for part of it, and the key each ends at: the new tree must hold there what the evaluation says (`Binding`), so a removal, a move, a put or a folder that the new tree lost is found even when no change and no entry names it, in the first place a change starts from and in each later one. Every lookup goes through batches of 64 entries of its tree (`Cursor`), since the keys come in key order: one read for 64 keys in place of a descent from the root for each (an answer from a batch is the answer of the tree, which a test checks for keys that are present, absent and out of order); the first form of this check looked every key up alone and took more than 259 s for a rename of 200,000 entries where it took 11 s before. Tests lose one kind of change in the overlay at a time (a removal of a folder, a move, a put, a removal of one path, the folders made above a path, and each also at one path only, so the second removal of a commit and a path after a name such as `a-x` are seen) and the commit is refused with no root put; a plain walk over every step is compared with the indexed evaluation on random lists. What it still trusts: the ordered list of changes as given, the verified base reader and the plain function itself (pinned by the reference model, by that comparison and by these tests); it does not trust the overlay. What it costs, measured (release build, a backend on disk, 500,000 entries): a removal of a folder 12 s (10.6 s before the check), a rename 49 s (33 s before); for 65,000 entries of 4,000 bytes of path and of target 45 s and 71 s (40 and 58 s before): about a third of the time, with every key checked. A seeded sample would be cheaper and would leave a fault in the keys it skipped undetected, so the full check is kept. *What it cannot catch.* The bytes of a node it kept, which no new object reads through: an earlier commit's reader verified them against its root, and a scrub (`VaultReader::verify_trees`, which reads every node of every tree against the root's counts) and the tests, which run it after every commit, are what read them (the edit also keeps a node only after its own checks of the old tree, which read the node's header and its children, never every leaf); and what the base tree itself got wrong, which an earlier commit's check owed. FS-88 asks for every NEW blob and T-91 is about corruption before encryption, and neither concerns a blob this commit did not write. *Caches (v0.26).* The read-back and the final check read the medium: the final check's readers (of the new roots and of the base trees it looks changes up in) use a cache of packs and a cache of verified nodes made for the check and empty when it starts, so a node or pack is fetched and verified from the medium at least once in the check and nothing an earlier read of the commit kept (the commit's own lookups, made through caches that start empty in the commit) can answer it; `verify_trees` and a scrub use no cache. *The order of the new files (v0.42).* The final check reads the new files in groups: the wrapped key entry and the location of the manifest of each file of a group are looked up in key order, the manifests are opened in the order of their packs, the locations of the chunks are looked up in key order and each file's chunks are read in the order the commit wrote them. The lookups answer only which pack to read: every pack is read from the medium through the check's own empty cache and checked as before, and each file still passes every check of FS-93 and the plaintext MAC.

**FS-89.** Phase 1 has one writer per vault, enforced by `device/lock` (an `flock`). Concurrent writers, root merging and conflicts are *Reserved P4* (feature bit 3, OQ-11).

**FS-90.** KEK rotation (E7) creates epoch e+1 (new random KEK and epoch file) and makes it active; epoch e moves to state 2 (draining). New tree nodes, DEK wraps and pack-key wraps use e+1 from then on. A background job, under a rate budget, re-seals the remaining index, key-table, location, pack-table and GC-candidate nodes and rewraps the remaining DEKs and pack keys under e+1 (the candidate tree is read by every commit that carries the list over, FS-91, so a candidate tree still sealed under an epoch whose key a reader no longer holds makes every such commit fail with `MissingKey`: it is rebuilt through the split rule under the new epoch like the other trees, and epoch e is not retired while the root's candidate tree names it). When nothing in the current root uses e, e moves to state 3 (verified). Manifests and data blobs are never touched, because their keys come from DEKs and pack keys. A writer that re-seals tree nodes during rotation or compaction drops unknown keys from them (FS-20 safe-to-copy applies to signed structures only), and checks each moved blob's hash against its reference. A re-seal is a rebuild of the tree through the split rule under the new epoch's `K_split` ([FS-95](#202-file-schema), item 6), never a swap of references in place: the references' widths decide forced cuts, and the keyed cuts change with the epoch. Retirement then follows FS-47 (P4). The cost is proportional to the number of objects and packs, about 200 bytes of metadata each, not to the data. **What E7 decided (v0.36).** *One commit.* A rotation is one commit on top of the current root (`Writer::rotate` of `crypthix-core`): it reads the five trees in key order and writes each again through the tree writer under the new epoch's keys, opens every DEK wrap and pack-key wrap under the epoch it names and wraps the same key under the new one, adds the location entries of the nodes it wrote, lists every old pack again with its rewrapped record and the packs of the new nodes, and puts one root whose epoch set names the new epoch as the only active one. The old epoch is `Verified` in that root, since nothing in it uses it; epochs older than that move on by the rule below. Because the old root stays current and complete until the no-replace link of the new root (FS-87), a crash at any step leaves the old root, or the new one, and nothing to resume: the rotation starts again from the old root, and the epoch key file that a crashed rotation left under its name (`epoch-<e+1>.chx`, written once, never replaced) is opened and used again, so a restart never makes a second candidate epoch and never loses the KEK that file holds. Data packs and manifests are not read or written (W4). A rotation that a writer starts on a root that another writer's commit has already followed loses the compare-and-swap (`LostRace`); a commit whose active epoch is not the active epoch of the root it builds on is refused (`EpochMismatch`, nothing written), so no root mixes epochs, and a writer that waits for the lock takes it for a bounded time and is then refused with `Held` (FS-89). *The final check.* Before the root is put, every node of the five new trees is read from the store, uncached; each must be a node the rotation stored and must name the new epoch (a kept node is `Binding`), each entry must equal the base tree's entry in the same place (a DEK or pack-key wrap must open under the new epoch and hold the very key the old wrap held, compared in constant time), the location tree must hold the base's entries and one for each stored node of the path index, key table and candidate tree and nothing else, and the pack table the base's records, rewrapped, and the new packs'; a lost, changed, added or kept entry or node stops the rotation with no root. *The epoch set.* A root lists at most 64 epochs, live and retired together (`Limit`, on read and on write): with a grace period of 7 days a daily rotation holds about 8 live epochs, and a retired epoch stays listed so that its key file, if it reappears, is refused (FS-47); when the set would pass 64 the oldest retired entries are dropped, and a set whose live epochs alone would pass 64 is refused before anything is stored. An epoch moves `Verified` to `Grace` at the next rotation and `Grace` to `Retired` once the epoch that replaced it is at least the grace period old and no retained root, snapshot or window lists it live (`live_epochs` of each; none is ever retired while one does), and an epoch whose replacement date is not known is never retired; the clock only ever moves it later (AS-8). Retiring in the epoch set deletes no file: the epoch key file is removed from the stores by E8 (FS-47, P4), since the local backend deletes shards only (FS-87). *When.* A rotation is due when the active epoch's key file is at least the interval old (a day by default; `rotation_due`), never when the clock is behind the file's date; running it on a schedule is E8's; the daemon's `rotate` request runs one on demand. The cost is proportional to the number of objects and packs, about 200 bytes of metadata each, not to the data; the old node blobs and their location entries stay until compaction (their blob IDs are random and no new root names them).

**FS-91.** Garbage collection runs in two phases (after Kopia's maintenance safety):
1. **Mark.** A shard no longer referenced by any retained root, snapshot (v0.53) or retention window is added to `gc_candidates` with the current `root_seq` and time. The roots of live snapshots are retained roots here (v0.53): the mark walks each in full and stops on a record or root that does not verify.
2. **Sweep.** A candidate is deleted only after `gc_grace` (default 24 hours) has passed since it was marked and it is still unreferenced.

Further rules:
- A writer that wants to reuse a blob whose pack is a candidate MUST first remove the candidate in its commit.
- **What a commit reuses while the root lists candidates (part 7d4, the exact rule).** *Which packs can be candidates.* By the mark rule above a shard is marked only if no retained root references it, and the root a commit builds on is retained, so with a correct marker no pack that holds a node, manifest or chunk the base root references has a candidate shard. A writer does not rely on that: a list that a device signed can name shards of live packs, by a bug or on purpose, and the check that would show it (walking every manifest of every retained root) is not bounded by the commit's own work. What the writer can check from verified nodes is every thing the commit itself chooses to reference without storing it again, and that is the whole rule. *The candidates it uses.* The candidate tree (14.1) of the base root, read and verified in this commit before any shard is written, at most `candidate_entries` entries (262,144 by default: at most 53 bytes of leaf CBOR an entry and about a tenth as much of inner nodes, 17 MB), a longer list `Limit`, a damaged, missing or wrong tree the error of its first failed check. It is used only if the root being written names the same list (the same reference, level and count: a commit carries the list over); a commit that changes the list (marks or unmarks, which writes a tree of its own, or names another list) keeps the safe rule below, and a tree with a count of 0 is no list. A list the commit did not write that differs from the base root's is read first through the base root's trees (the same checks and the same bound, before any shard is written) and a missing, damaged, oversized or wrong one is refused with the error of its first failed check, since a root that names a list nobody can read would make every later commit fail (a writer refuses what a reader rejects); on a first commit, which has no tree to read it from, a list is `MissingKey`. Writing a candidate tree (marking) is `Writer::commit_with_candidates` of `crypthix-core` (v0.34: a production API; the local storage item's `crypthix_store::plan_mark` decides what it is given). *The rule.* A pack has a candidate if any shard of its record is listed (with k = 1 the shard is the pack, with k above 1 a missing shard damages every blob of the pack). (1) A node of the base root's trees that the new tree would keep (a link from a new node to an old one, or the old root of a tree that does not change) is kept only if its pack has no candidate: the pack is found from the located ref's own record for the location tree and the pack table (so the nodes of the pack table's own packs, which the table does not list, are covered), and from the location tree and the pack table for the index and the key table; a tree in which such a node would be kept is written whole again, every node in a new pack. (2) A chunk of the previous version that equals a chunk of the new one is reused only if its pack has no candidate, else the chunk is stored again. (3) A rename keeps the manifest of each file it moves, which is not written again: if the pack of a manifest has a candidate the commit is refused (`Candidate`, no shard written), since a manifest is not stored again by a commit that does not change the file. Removing the candidate instead would need a writer of the candidate tree in every commit; storing again needs none, so it is the rule. A blob or node a commit stored itself lies in a new pack and has no candidate. *What it costs.* Nothing while the list names no pack the commit touches (an unrelated candidate, or a shard that no pack holds, costs the lookups of the kept links of the changed paths); a candidate in a pack of nodes costs the rewriting of the trees that keep such a node (the whole tree), in a pack of chunks the chunks of the file being changed. *What stays unchecked, and who checks it (v0.26).* The commit's rule alone is not enough, and it does not claim to be. A commit checks exactly the links it makes: a link from a new node to a kept node (its pack, by the located ref's own record or by the location tree and the pack table), a chunk of the previous version it reuses, and the manifest a rename carries. It does not check the nodes below a kept node (a kept inner node in a safe pack may have children, or leaves with entries, whose blobs lie in a listed pack), the unchanged root of a tree it does not edit, or the manifests and chunks of files it does not touch, and the new root still references all of them: a list that names their packs is not stopped by any commit, since reading them all is not bounded by the commit's own work, and a test (`the_commit_checks_a_kept_node_but_not_the_nodes_below_it`) pins exactly where the check ends, so this text and the code cannot drift apart. The sweep therefore MUST, for each candidate and immediately before it deletes that candidate's shard, while it holds the lock that keeps commits out, prove that no tree of any retained root, snapshot or retention window, and no root committed since the mark, references the pack that the shard belongs to, by a complete verified walk (every node of every tree read through the reader's checks, every manifest opened, every chunk reference compared with the pack's header entries); one walk may serve several candidates only while the lock is held without a break from the first candidate's check to the last candidate's deletion. Any error, and anything the walk cannot read, means that nothing is deleted. A candidate that the walk finds referenced is removed from the list and not deleted. Nothing about the commit's own checks, a marker's correctness or the passage of `gc_grace` replaces this walk. *The safe rule*, kept for every case the exact rule does not cover (the list changes, or is not the base's own): no node of the base root's trees is kept, no chunk of an earlier version is reused and every tree is written whole. *The size of the list (v0.26).* A root that lists more than `candidate_entries` shards stops every commit that carries the list over (`Limit`, before anything is read), so the marking step MUST never write a list longer than that limit: what does not fit waits for a later mark (`Writer::commit_with_candidates` refuses a longer list with `Limit` before anything is stored); the refusal of a longer list by a commit stays, since reading it would be unbounded. A vault whose root nevertheless lists more (a faulty or hostile device signed it) recovers by the smallest commit that checks nothing less: a marking commit, which never reads the base root's list, writes a list within the limit or none, and writes every tree whole under the safe rule; the shards of the dropped list stay stored, so dropping candidates only keeps data longer, and a later mark lists them again (a test, `a_vault_whose_root_lists_more_than_the_limit_recovers_by_a_marking_commit`). Raising the limit instead would let a signed count of any size set the work and memory of a reader, and is not the way. The local storage item owns marking, the sweep, and the lock that keeps a sweep and a commit apart (a sweep reads the list and the roots, a commit reads the same list: restic's exclusive lock, Kopia's lesson that maintenance without a safety margin while writers run loses data); a sweep that finds a candidate referenced by a retained root or a newer root removes the candidate from the list and does not delete it.
- **A lookup has three answers (v0.26).** A commit asks the location tree where a blob lies, and the answer is found, not found (`Ok(None)`) or an error. Every error (a key the keyring lacks, a failed check, the backend) is passed on and is never read as "not a candidate" or as "stored by this commit". Not found means: for a node of the base root's trees or a manifest the base lists, damage (`Binding`); for a chunk of an earlier version offered for reuse, not reused (it is stored again); for a blob the commit itself stored (its own record of what it wrote holds exactly that blob), safe, since it lies in a new pack, also while the list changes. A pack the pack table does not list is a candidate. The gate of each tree (index, key table, location tree, pack table) is tested on its own, for a carried list and for a changed list, through whole commits.
- Roots are retained by age: at least 7 days and at least the last 16, and at most `max_root_age` (default 30 days).
- An Object Lock refusal to delete is not an error; the candidate stays until its lock expires.
- Packs whose live blobs fall below 50% are rewritten (compacted). Only the location tree and the pack table change, never manifests.
- Epoch files are never garbage-collected; they follow FS-47.
- **Shred.** `crypthix shred <path>` removes the entry, marks the object's packs and the tree nodes that held it for compaction whatever their live ratio, and starts a KEK rotation. It reports the *deletion horizon*: the latest of `max_root_age`, `gc_grace`, snapshot retention (P3), backend retention and versioning terms, and epoch retirement (P4). Before the horizon, the data stays recoverable to anyone holding the root; it is never recoverable from the current root.

---

## 18. Directory layout

**FS-92.** The daemon's system user (M-15) owns everything below, mode `0700` for directories and `0600` for files. `store/` holds exactly what a backend holds; the local backend is this folder. `device/` never leaves the machine. `config/` changes only through the API (M-7). Names follow these rules:
- Hex is lowercase and of full length, and `<2 hex>` equals the first two characters of the name.
- Numbers are decimal without leading zeros, except `roots/` and `snapshots/` names, which are 20 digits.
- The value in a name (config_seq, root_seq, snapshot_seq, epoch, gen, slot_id, device_id, device_set_seq, shard_id) MUST equal the value in the file (`NameMismatch`).
- Readers open store files with `O_NOFOLLOW` and ignore names that do not match a pattern. A name that matches a pattern's shape (the right directory, prefix and kind of digits) but is not canonical, such as uppercase hex, a leading zero, a root name that is not 20 digits, a zero value or a fan-out directory that differs from the name, is `NameMismatch`.

```text
/var/lib/crypthix/                         crypthix:crypthix 0700
  <uid>/                                   crypthix:crypthix 0700, one for each human (the user ID in decimal)
    <vault-id hex>/
      store/                                 everything a backend stores
        configs/<config_seq>.chx
        roots/<root_seq, 20 digits>.chx
        keys/
          slot-<slot_id hex>.chx
          keyring-<gen>.chx
          epoch-<epoch>.chx
          vault-sign.chx
          log-key.chx                        (P3, FS-85)
        devices/
          <device_id hex>.chx
          set-<device_set_seq>.chx
        shards/<2 hex>/<64 hex>.chx
        log/<last seq, 20 digits>-<last entry hash, 64 hex>.chx   (P3, FS-85)
        snapshots/<snapshot_seq, 20 digits>.chx   (P3, 14.1, v0.53)
      device/                                never uploaded
        tmp/                                 temporary files of a put, on the same file system as store/ (v0.35)
        state.chx
        device-key.chx
        lock
        queue/<sender_id hex>-<seq>.chx    queued; .taken handed out, .done the newest acknowledged of a sender (its replay mark), .tmp being written (FS-86); the queue's lock is an flock on this folder
        cache/                               plaintext-free caches only
      config/
        policy.toml  guard.toml  backends.toml
/run/crypthix/                             API socket, api.sock (P2)
```

**One shared user and a folder for each human (v0.45, OQ-7, decided 2026-12-04).** One system user, `crypthix`, owns everything below `/var/lib/crypthix/`, and each human's vaults live in `<uid>/<vault-id hex>/`, where `<uid>` is the human's numeric user ID in decimal without leading zeros. The daemon serves a caller only from the folder named for the caller's own user ID, which the kernel reports (`SO_PEERCRED`) and a pidfd of the caller confirms, so one human's vault is never opened for another. A folder is used only if it is a real directory (not a link) owned by the daemon's user with mode exactly `0700`, at the store root, the `<uid>` level and the vault level; anything else is refused with its reason (`crypthixd` of the daemon item: `layout`). The vault folder and everything in it are as above. The command line's direct mode names one such `<uid>` folder (or any folder of the user's own) as its `--store`.

---

## 19. Errors

The names below are the `expect` values of the test vectors. All but `Commitment` and `AeadTag` are variants of the format error type in `crypthix-types`; those two are private to `crypthix-crypto`.

| Error | Raised by | Meaning |
| --- | --- | --- |
| `Magic` | FS-06 | Not a CryptHix file |
| `UnknownType` | FS-06 | Unknown, nested or private-use file type |
| `NameMismatch` | FS-06, FS-92 | File name or path does not match the content |
| `Flags` | FS-07 | Non-zero preamble flags |
| `TrailingBytes` | FS-07 | Bytes past `body_len` |
| `Truncated` | FS-07, FS-11, FS-28, FS-67 | File shorter than declared, input ending inside a CBOR head, a seal shorter than its overhead, or a `ct_len` under 78 |
| `Limit` | FS-07, FS-11, FS-54, FS-67, FS-90, FS-95 | A size, count, depth or fan-out limit exceeded |
| `NonCanonical` | FS-08 | CBOR not in deterministic form |
| `Schema` | FS-09, FS-10 | Wrong type, missing key, wrong size, bad enum, invalid text, misplaced null |
| `UnknownCritical` | FS-09, FS-20 | Unknown negative map key |
| `UnsupportedFormat` | FS-16 | Unknown format version |
| `UnsupportedSuite` | FS-05, FS-16 | Suite other than the pinned one |
| `UnsupportedStruct` | FS-19 | Unknown struct version |
| `Downgrade` | FS-17, FS-18 | Format, suite or minimum version lower than the signed state |
| `Feature` | FS-21 | Unknown incompat bit, or a write with an unknown ro_compat bit |
| `ZeroValue` | FS-03, FS-04, FS-28 | Zero key, ID, salt, hash, nonce or counter |
| `VaultId` | FS-02 | `vault_id` does not match `master_pk` |
| `MissingKey` | FS-30 | Key lookup missed |
| `Decrypt` | FS-28 | Any failed CX-AEAD check, as seen outside `crypthix-crypto` |
| `Commitment` | FS-28 | Inside `crypthix-crypto` only: commitment mismatch (key, nonce or AAD changed) |
| `AeadTag` | FS-28 | Inside `crypthix-crypto` only: tag mismatch (ciphertext or tag changed) |
| `Binding` | FS-56, FS-58, FS-65, FS-73, FS-78, FS-79 | A blob, header, entry or signer does not match what refers to it |
| `KdfBelowFloor` | FS-41 | Argon2id parameters too weak |
| `KdfAboveCeiling` | FS-41 | Argon2id parameters too costly |
| `Signature` | FS-13, FS-14, FS-86 | Signature or MAC invalid |
| `WeakKey` | FS-14 | Small-order, mixed-order or non-canonical public key |
| `CertChain` | FS-76, FS-77 | Certificate missing, wrong vault, wrong capability or stale |
| `Revoked` | FS-77 | Signer not active in the device set |
| `Expired` | FS-76, FS-83, FS-86 | Outside a validity window |
| `Merkle` | FS-66, FS-72 | Merkle or tree commitment mismatch |
| `ChunkList` | FS-67 | Chunk count or length mismatch |
| `Padding` | FS-53, FS-54, FS-60 | Reserved byte, pad or trailing header bytes not zero; bad compression code; wrong padded length; a compressed chunk in a secret-class object |
| `Decompress` | FS-53, FS-67 | `plain_len` over the cap; a raw payload not `plain_len` bytes; a compressed payload that breaks the store-raw rule, is not exactly one allowed zstd frame, or does not decode to exactly `plain_len` bytes |
| `Layout` | FS-58, FS-60, FS-62 | Pack or shard bounds or parameters inconsistent; a short child that does not lie before its node in the pack |
| `ShardHash` | FS-63, FS-64 | Shard or pack hash mismatch |
| `Path` | FS-71 | Path breaks the normalisation rules |
| `Rollback` | FS-68, FS-74, FS-77, FS-80, FS-85 | A counter or chain went backwards |
| `Fork` | FS-80, FS-85 | Two roots, or two log entries, with the same sequence number |
| `StateLost` | FS-81 | Device state missing or invalid |
| `Retired` | FS-47 | Key file of a retired epoch |
| `ShareInvalid` | FS-43 | Bad share index or scalar |
| `ShareMix` | FS-43 | Shares from different sets or versions |
| `RootCommit` | FS-43 | Recovered root does not match `root_commit` |
| `Checksum` | FS-45 | Recovery text checksum wrong |
| `Audience` | FS-86 | Job for another vault or recipient |
| `Replay` | FS-86 | Job sequence number not above the last seen |

**FS-93.** Every failure maps to exactly one error from this table: the first failing check in the order the rules give. In a CBOR document, items are checked in byte order, so the first item that breaks any rule decides; at one head, its encoding (FS-08: `Truncated`, `NonCanonical`, including a tag, float or simple value used as a map key) comes before the key rules of FS-09 (`Schema`), and those before the item's own rules and limits. Schema checks of a structure (missing keys, wrong types, `UnknownCritical`) run only on a document that passed. A tree node is checked in the order of FS-95: `blob_hash`, then its size from the length, then the seal, then its CBOR. A data blob is checked in the order of FS-56, its inner plaintext in the order of FS-54. No plaintext is released from a chunk before its commitment, tag and blob ID verify, and no file content is released before the chunk list of that read verifies (SP-C2). A child in the short form of a located ref (FS-58) is checked after its fields and before it is fetched: a child that does not lie before its node is `Layout`, and the form has no meaning where no node resolves it (`Schema`).

---

## 20. Test vectors

### 20.1 Layout

```text
tests/test-vectors/
  README.md                          schema, expect values, how to regenerate
  schema/vector-file.schema.json     JSON Schema for every file below
  external/<source>/                 vendored, unchanged, each with SOURCE and LICENSE
    wycheproof/                      XChaCha20-Poly1305, Ed25519, HKDF (X25519 with E13)
    blake3/  ed25519-speccheck/      copied unchanged at a pinned commit
    rfc8439/  xchacha-draft/  rfc5869/  rfc9106/  rfc8032/
                                     transcribed byte for byte from the documents to JSON
  crypthix/v0/tv-<NN>-<name>.json    CryptHix format vectors (sets below)
  gen/                               dev-only generator crate: write, check, seeds
```

`tests/` is its own Cargo workspace, outside the main one, so the generator's `test-rng` feature can never be unified into a release build (FS-01) and the fuzz targets' nightly toolchain stays out of normal builds. `cargo xtask vectors [--check]` runs the generator; `cargo xtask test-extra` runs the workspace's tests on stable.

### 20.2 File schema

Files are modelled on [Wycheproof](https://github.com/C2SP/wycheproof) (`testGroups` of `tests` with `tcId`, `comment`, `flags`). Instead of Wycheproof's `result` (valid, invalid, acceptable), each test has an `expect` naming the exact error, because format errors must be distinguishable. `schema/vector-file.schema.json` (JSON Schema draft 2020-12) is the contract. A set that draws no randomness has no `seed`, and only sets that compress have `zstd`. A set may add header strings of its own, such as the `limits` it runs with.

```json
{
  "set": "TV-07",
  "structure": "data-blob",
  "formatVersion": 0,
  "suiteId": 1,
  "generator": "crypthix-vector-gen 0.1.0",
  "zstd": "<pinned version>",
  "seed": "<32 bytes hex>",
  "numberOfTests": 42,
  "notes": {
    "WrongObjectId": { "cites": ["M-8", "T-35", "FS-55"], "description": "AAD object_id changed" }
  },
  "testGroups": [
    { "type": "DataBlobOpen",
      "tests": [
        { "tcId": 1, "comment": "valid", "flags": [], "inputs": { "dek": "…", "blob": "…" },
          "expect": "Ok", "plaintextHash": "…" }
      ] }
  ]
}
```

**FS-94.** Vector rules:
- Every `flag` cites at least one M- or T- ID and the FS rule it tests.
- Every `expect` is `Ok` or a name from [section 19](#19-errors). Only TV-05 expects `Commitment` or `AeadTag`; every other set expects `Decrypt` for a CX-AEAD failure.
- Every rule that can fail has at least one negative vector.
- The generator uses a seeded `ChaCha20Rng` (from the `chacha20` crate) behind the `test-rng` feature of `crypthix-crypto` and draws only through `fill_bytes` on a separately labelled stream per test, seeded with keyed BLAKE3 of the set's `seed` and the label, never through `gen_range` or other distributions that may change between `rand` releases. `cargo xtask check-features` fails if a release build of the main workspace would enable `test-rng` or `vectors` (FS-01). TV-02, TV-03 and TV-17 draw no randomness, and the generator writes their bytes by hand rather than through the decoder they test. For TV-04, TV-05, TV-07 and TV-11 to TV-13 the generator computes `H`, `KDF`, `MAC`, CX-AEAD and the nonces with its own code over the audited crates, written from section 7 and not from `crypthix-crypto`, so the two implementations check each other; TV-11 to TV-13 also build their CBOR, AADs, Merkle tree and signature inputs by hand, and take only the Ed25519 signature from `ed25519-dalek`. Inputs too large for hex are described, not written out: a pack or stripe is a `dataKey` and `length` of the keyed BLAKE3 XOF, `zeros`, or a pattern repeated to a length.
- zstd is pinned to one version, named in the set's `zstd` header (1.5.7 for TV-07), since its encoder output may change between versions. A runner checks encoder output only under that version and fails under another; decoding vectors give the results FS-53 defines, through libzstd 1.5.7. A reader built on another decoder must give the same results; `crypthix-core`'s own `Decompressor` requires 1.5.7 and refuses any other libzstd (`CompressError::Version`).
- CI regenerates the vectors and diffs them against the committed files (`cargo xtask vectors --check`). Vectors are frozen per format; changing a committed vector needs a changelog row here.
- Argon2id vectors run at the 256 MiB floor and are marked slow (`#[ignore]`); the deep-test job of the long checks runs them with `--ignored`.
- Before the 1.0 audit, a second, independent decoder (for example a short Python reader) runs every set.

**FS-95.** Node size and splitting. Every node of the key table, location tree, pack table, path index and GC-candidate tree is bounded by its encoded size as well as by its entry count, by one number for all trees, and is cut by one rule that keeps a change local.
1. *Bound.* The CBOR plaintext of a node, the bytes `{-1 level, -2 [items]}` takes before sealing, is at most **2,097,152 bytes (2^21)**. The map head, key -1, the level (at most 15) and key -2 take 4 bytes, and the array head 1 byte for up to 23 items, 2 up to 255 and 3 up to 4,096, so a node of `n` items of `S` bytes together takes `4 + head(n) + S`. A sealed node is 72 bytes more. The number was chosen for three things, checked by tests that measure real encodings:
   - *Well below one pack:* a sealed node is 2,097,224 bytes at most, one eighth of the 16,773,116 bytes a 2^24 pack holds (2.2) and in a 2^22 pack with its header.
   - *4,096 ordinary entries fit:* the largest ordinary node is 4,096 entries of the index with a 255-byte path (377 bytes each, 1,544,199 bytes), then 4,096 location-tree children with one shard ID (378 bytes, the located ref counted at its widest, item 2), key-table entries (185), pack records of one shard (221) and location entries (71); all are below 2,097,152.
   - *Two of the largest always fit, so a tree can grow.* The largest valid items, counted from the CDDL (a path or symlink target of 4,096 bytes, a first key, a located ref of 255 shard IDs and the widest numbers) are: index entry 9,229 bytes (a symlink with a 4,096-byte path and target and 1,024 bytes of unknown keys in 326 keys, whose map head takes 3 bytes); key-table entry 185 and child 124 (a first key of 32 bytes); location entry 71 and child 9,016 (a first key of 49 bytes and a located ref of 8,952); pack record 8,860 and child 8,974 (a first key of 8 bytes); index child 4,189 (a first key of 4,096 bytes and a reference of 78). The largest is 9,229, and `4 + 3 + 2 × 9,229 = 18,465` is far below the bound.
2. *Split rule.* A level is a sorted list of items: entries at level 0, children `{first key, reference, leaf count}` above. It is cut into nodes from left to right, by two kinds of cut.
   - *Forced cut, which depends on no key.* A node takes the next item unless it would then pass 4,096 items or 2,097,152 bytes, counted exactly as `4 + head(n + 1) + S + length(item)`, the array head included; otherwise the item starts a new node. An item that does not fit an empty node is `Limit` for a writer, which cannot happen to a valid one by item 1. A child is counted by its first key, its reference and its count, where a located ref (location tree and pack table) counts in its widest full form, whichever form is written (FS-58) and wherever the child lies: `pack_seq` at 2^64 − 1, the wrap epoch and the blob's offset and length at 2^32 − 1 and the size class at 24, the rest as it is (the shard list is the one of the child's pack: one ID for a pack the format 0 writer makes, `k + m` IDs for a record that lists more, such as a kept child's). A child's real size depends on the pack it and its parent were put in (the offset of a blob, its pack's sequence number), which is decided only when packs are filled, and a short form has no record at all, so counting the widest full form makes every cut independent of how packs were filled: the same content gives the same nodes whatever the pack classes, and the node as written, whose children are each no longer than counted, never passes the bound when the counted node does. The writer, the reader's own limits and the generator of the vectors count alike.
   - *Natural cut, which depends on the key and on nothing else.* The *word* of an item is the first 8 bytes, big-endian, of `MAC(K_split, u8 level ‖ key)`, where `key` is the entry's sort key (level 0) or the child's first key, `level` is the level of the node that holds the item, and `K_split` is the key of item 6. The item is a *candidate* if the top 5 bits of its word are zero (probability 1/32). A candidate is the last item of its node if at least **16** items have passed since the previous candidate, itself counted, the start of the level counting as one. The count belongs to the level: a cut of either kind does not reset it, only a candidate does.
   Nothing but the keys decides a natural cut: not the value of an entry, not its size, not the size of the node so far, not a reference, not the history of the tree. The same sorted content under the same `K_split` gives the same nodes, whether built at once, rebuilt after any changes in any order, or merged from smaller nodes (for inner nodes: given the references, whose widths decide the forced cuts: two builds that write the same references cut alike). A reader checks neither cuts nor fill (a node may hold any number of items from 1 to the bounds), so any writer's nodes read, and a re-seal under another epoch (E7) is a rebuild through this rule, never an edit of single nodes (item 6).
3. *Unknown keys.* An entry that keeps unknown keys when it is rewritten (FS-20: keys 0 to 4,095) carries at most **1,024 bytes** of them, the sum over those keys of the encoded key and the encoded value, the same on read and on write, so a reader never accepts an entry that a writer cannot write back, and 1,024 bytes leave room for later fields (a modification time, a mode or an owner take a few dozen). Only the index entry keeps unknown keys. The key table, location and pack-table entries, pack records, references, located refs, manifest refs and the node map itself drop them on rewrite (FS-20, FS-90), so nothing is written back and they count only in the node's length until then. A structure added later that keeps unknown keys MUST state its cap here. Keys of 4,096 and above and negative GREASE keys are dropped when the entry is read and do not count. An entry over the cap is `Limit`; since keys 0 to 4,095 sort before every negative key, the check comes before every other rule of the entry (FS-93).
4. *Errors and order.* A reader checks the size from the length, before it decodes the node and so before any allocation for its contents: after `blob_hash` (`Binding`, FS-58) and before the seal is opened, a sealed node over 2,097,224 bytes is `Limit`; a plaintext over 2,097,152 bytes is `Limit` before its CBOR is read, whatever the bytes are. The bound limits what is decrypted and decoded, not what is fetched: a reader must have the sealed bytes to check `blob_hash` first, so the fetch and hash cost stays that of the blob's pack (a cache of verified packs, bounded in bytes, saves the fetch of a pack read before; it never answers the read-back or final check of a commit with what an earlier read kept, FS-88). Then the order of FS-93 continues with the CBOR, the level, the width (`Limit` for more than 4,096 items, decided from the array head) and the items. A writer reads each node back through the same checks before it stores it, so it writes only what a reader accepts.
5. *Depth and shrinking: certain, whatever the keys and the entries are.* Take a level of `N` items cut into `N'` nodes, with the format's bounds. Between two natural cuts (a *stretch*) there are at least 16 items, since a natural cut comes at least 16 items after the previous candidate and every natural cut is a candidate; so does the first stretch (the start counts as a candidate). A stretch holds forced cuts only if it passes 4,096 items or the size bound, and a node that the size bound closed holds more than `(2^21 − 7 − 9,229) / 9,229 = 226.2` of the largest items (item 1), so at least 227 items (or 4,096 if the count closed it). A stretch of `s ≥ 16` items with `k` forced cuts therefore has `k + 1` nodes and `s ≥ 227k + 1` items, which is at most `s / 16` nodes; only the last stretch may be shorter than 16 items. So `N' ≤ ⌊(N − 1) / 16⌋ + 1`, for the leaves as well as every inner level: **every level above the leaves has at least 16 times fewer nodes than the one below, less one**, and a level of two items or more always has fewer nodes than items, so no level fails to shrink and nothing grows without end; the root is the first level of one node, and it has at least two children. A node may still hold a single child: the tail of a level, the node that the end of the level closes, can be short, and only the tail can, so the one-child nodes form at most one chain along the right edge of the tree, no longer than its depth (at most 16), and every other node closed by a natural cut holds 16 items or more. A node that a forced cut leaves short (the tail of a stretch) is not a counterexample: it is paired with the node that held at least 227 items before it. `16^16 = 2^64` is more than any leaf count below 2^64, so a tree of any number of entries the format allows has at most 16 levels (a root at level 15 at most), and the limit of 16 (FS-11) is never reached. A test with a bound that holds exactly two items shows 2^16 entries in 16 levels and 2^16 + 1 refused with `Limit` (forced cuts alone), and tests with keys under which every item is a candidate or none is show the same bounds (below).
6. *The key.* `K_split_e = KDF(KEK_e, -, kdf/tree-split-key, vault_id ‖ u32be(e) ‖ u8 kind)`, `kind` being the blob kind of the tree (0x03 index, 0x04 key table, 0x05 location, 0x06 pack table, 0x08 GC candidates), so each tree and each epoch has its own key, derived next to the other keys of the epoch (FS-38) and used for nothing but the word above (FS-25). It lives in `crypthix-crypto`'s key types (a `MacKey`) and in `crypthix-core`'s `MetaKey`, never in a node or an error. A reader never uses it, since it checks no cut; a holder of an epoch's keys (`EpochKeys`) still derives it with the other keys of the epoch, which costs four 32-byte slots of the key pool and about 1.6 µs per epoch (measured, `measure_tests`), and no mapping. The key changes with the epoch, so a tree cut under epoch `e` is not the tree that epoch `e + 1` gives for the same content: a writer reuses a node only if the node's reference names the active epoch (the `-3` of a `ref`), and the first commit after a KEK rotation writes every node of every tree again. That is the cost of the re-seal that FS-90 already asks of E7 (a rebuild through this rule under the new epoch), paid once, by whichever comes first, and the commits after it are local again; nodes of an epoch that is draining are replaced as the re-seal reaches them. A key that does not change with the epoch (derived from the chunker seed, say) would avoid that one rewrite but would couple the trees to a key that the design assumes may leak (T-84) and that E6, not the epoch keys, owns; the epoch's own key is what the branch's keyring already holds. E6 owes nothing new for it: the key comes from the same epoch KEK as the other epoch keys (`EpochKeys`), and E7's re-seal gets it from the new epoch's keys.
7. *What is certain and what is probable.* Certain, with no assumption about the key: the bounds of item 1, the forced cuts, the shrink factor and the depth of item 5, that a reader reads every tree, and the locality below. Probable, because it rests on the words being unpredictable to whoever picks names and does not know `K_split`: how long a stretch is. A stretch is long only if no item in it is a candidate, which has probability `(31/32)^k` for `k` items: 8 × 10^-4 for the 227 items of the largest size that a size cut needs, 3 × 10^-57 for the 4,096 that a count cut needs. Whoever picks names without the key can neither make a boundary (by 1/32, a name has no more chance than any other) nor avoid one, as long as they cannot see whether a name they created made a node split: one who can (by the count or class of the new meta packs of a commit, its timing, or a process on the host) learns one bit per name, whether it is a candidate, and can then fill a range of keys with names that are candidates, so that no natural cut falls in it and one change in the range rewrites its run of nodes up to the hard bounds (the cost of the old rule for that range, about 32 files created per name that works, and no bound breaks, no key is learned and no reader fails); since part 7d1 the rule for sharing packs does not let one node's change alter the number of a commit's packs (a commit whose nodes fit one pack stores the same two meta packs whatever splits, and 2.1 says what class and volume still show); only the class of the shared pack follows the total volume of new nodes, which a split changes by the bytes of one node, never by where a name sorts, so the oracle remains at the edges of the size classes (2.1); and the minimum of 16 items stops chains of tiny nodes whatever the words are. **Locality is certain given the stretches:** a natural cut at an item is decided by the 16 items up to and including it (it is a cut if it is a candidate and none of the 15 before it is), so inserting, removing or replacing items changes natural cuts only from the first changed item up to 15 items after the last; a stretch is cut by the forced rule from an empty node, so a forced cut moves boundaries only inside its own stretch; the nodes of every other stretch are the same nodes. A change of `r` consecutive items therefore changes at most `⌈(r + 16) / 16⌉ + 2` nodes of a level (at most 4 for one entry) plus what the stretches it touches hold when forced cuts run through them, and above the leaves the same bound on the number of children that changed below. A value changed under an unchanged key moves no natural boundary, and the node count changes only where the size bound forces a cut (a larger value or a longer reference can push a node over 2,097,152 bytes, and then only the nodes of its stretch change); a key added in increasing order (the pack table, `u64be(pack_seq)`) changes the last node and its path only. Under a key with no candidate at all (the test seam) every cut is a forced cut and one insert at the front moves every later boundary, which is the old rule; the real key makes that impossible without its knowledge. What a stretch costs when forced cuts do run through it (an adversary who has the key, or luck of 10^-4 or less): all the nodes of that stretch and no others. An edit also decides the form of each reference it writes (FS-58): a kept child that lies in the new parent's pack is written short, one in another pack full with that pack's record, a new child in the pack being filled short and a new child in an earlier pack full; the counted size of a child (item 2) is the same for all of them, so an edit cuts exactly as a rebuild does.
8. *Parameters and measured costs.* The minimum of 16 items is the smallest that gives 16 levels for 2^64 entries (item 5); 1/32 makes a node about 50 items. Measured on entries of realistic size with `cargo test -p crypthix-core --release --lib measure -- --ignored --nocapture` (index entries of 50-byte paths, 190 bytes; key table 185; location entries 71 with children of 371 bytes as written, 378 as item 1 counts them, which changes no cut here since a node of about 50 children is far below the bounds; pack records of one shard 221): at 100, 10,000 and 1,000,000 files a tree has a depth of 2, 3 to 4 and 4, a mean leaf of 8.4 to 9.3 KB (index, key table), 3.7 KB (location tree) and 10.9 KB (pack table), and **one changed entry rewrites one node per level: 6.5 to 8.2 KB at 100 files, 18 to 30 KB at 10,000 and 27 to 64 KB at 1,000,000 files** (the old rule rewrote every node: 166 MB of index nodes at 1,000,000 files). Sampled inserts and removals at 12 random places of trees up to 100,000 files write the nodes of their path and 0.0 to 0.2 more (2.0 nodes at 100 and 1,000 files, 3.0 at 10,000, 4.0 to 4.2 at 100,000). Other parameters at 1,000,000 files, path of one index entry: a candidate in 16 gives 22 KB and a location tree of 5 levels, one in 64 gives 46 to 58 KB, one in 128 gives 75 to 120 KB; a minimum of 8 changes it by about 10 %. A node is thus a few KB and a tree has about `entries / 50` nodes plus about a fiftieth of that above. A meta pack is at least 256 KiB: a path of 4 nodes of 3 to 12 KB each in a pack of its own was 1 MiB of packs for 30 KB of nodes, which part 7d1 removed: the nodes of one commit share packs (FS-58, FS-59) and a one-directory commit in a vault of 100 files stores 513 KiB in 2 packs instead of 2,563 KiB in 10; since part 7d2 a commit writes only the nodes of its changes and their paths (2.1 has the measured figures).
9. *What an edit needs (part 7d2).* A node start carries no state of its own, but a natural cut looks back up to 15 items: the count since the last candidate is 0 at the start of a node whose predecessor ended in a natural cut (that item is a candidate) and at the start of the level, and otherwise it must be recomputed from the keys of the 15 items before the start. To rebuild a changed region, start at such a node start before the first changed item; and the new boundaries agree with the old ones again from the first node start that both trees have and that lies at least 16 items after the last changed item: from there on every node is the same node. The test `locality_tests` in `crypthix-core` computes that point from two built trees and checks it. *The edit as implemented (part 7d2, `crypthix_core::tree::edit`, no format change).* An edit works one level at a time from the leaves up; the changes of a level (old nodes removed, new nodes added, by first key) are the changes of the level above. For the changes of a level it (a) finds the node that holds the first change, and goes back while the node before it does not end in a natural cut that the node alone proves (its last item is a candidate and at least 16 items have passed since the candidate before it, or the node has no other candidate and at least 16 items): at the start of such a run the count since the last candidate is 0, as at the start of a level, and a node that ended by a forced cut depends on the next item and so is never a start; (b) cuts again from there with the one rule of this item, applying the changes in key order; (c) ends before the first old node start where all of these hold: something changed, at least 16 items have passed since the last change (so the count since the last candidate is the same in both trees: it counts to the minimum and stops), no change is pending before the node, the new tree has a cut there (its open node is empty, closed by a natural cut, or the node's first item would not fit it) and the next change's own run starts after the node; every node from there to the next run is the same node and is kept by its reference. A new node that equals an old node of the run (the same items) is kept too and never stored again. Two cases need the whole level: a level that the edit covers from its first node to its last has all its nodes in the edit's hands (its count of nodes is known, and one node is the root), and a level that would be one node with one child is not a level of the tree: the child, an old node, is the root (a root has at least two children, item 5; if that node also has one child the next one down is the root, read from the old tree). A whole level that is one old node that came out the same is the old root only at the old root's level (reference, level and count the same: nothing changed); below it the levels above it are gone and that node is the new root, with the same rule for a node that has one child, so a tree that shrinks to a kept leaf or inner node, by one level or by several at once, is that node. The outcome of an edit is *unchanged* only if the new tree is the old tree: the same root reference, level and count. A level above the old root has no old nodes, so it is made of the whole new level below, kept nodes included. A tree with no entries is one empty leaf. A change that changes nothing (a removal of a key the tree does not hold, an entry equal byte for byte to the one there) is found before any region starts, from the verified leaf that would hold the key, and dropped, so it costs the nodes of its own path and never makes a region read to the end of its level; an edit of changes of that kind alone returns the old root and writes nothing. An edit that meets a node below its root that names another epoch than the active one (a re-seal part way, FS-90) rebuilds the whole tree through the rule instead of failing, and so does one whose root names another epoch; the nodes it stored before it met the node belong to no tree: the writer records them exactly (those stored since the edit began, which are the attempt's and no others) and leaves them out of the nodes its final check expects and out of the location entries of the commit, so they are blobs in packs that no root names, until garbage collection. An edit keeps a node only if its reference names the active epoch (the `-3` of a `ref`) and the reader checked its level, first key and count against its verified parent; a tree whose root names another epoch is rebuilt whole (item 6), and so is a tree with a node of another epoch below a root of the active one (above). A node whose pack holds a shard that the root's garbage-collection candidates list (read in the commit, FS-91) is not kept either, and a tree in which an edit would keep one is built whole again.

**FS-96.** Writer rules for parents, files and directories. They bind a writer; no reader checks them, no vector pins them and no byte of any structure changes.
1. *Parents.* If the path index holds an entry at `a/b/c`, it MUST hold an entry of kind directory at every proper ancestor of that path, `a/b` and `a`. The vault root has no entry. A directory entry is made with the first entry below it; a writer that is given a path whose parents are missing writes them (`mkdir -p`).
2. *Files and links.* An entry of kind file or symlink MUST NOT have an entry below it. With rule 1 this is the one rule: every ancestor is a directory.
3. *Removal.* A directory entry is removed only in a change that removes every entry below it, so removing a directory with contents is the removal of all its entries at once, and a directory with entries below it and no entry of its own is never written.
4. *Replacing.* A directory with nothing below it may be replaced by a file or link, and a file or link by a directory (to put entries below it in the same change); rules 1 to 3 hold for the result.
5. *Rename.* Renaming a path is, in one change, the removal of its entry and of everything below it, and entries at the new paths with the same content: a file keeps its object, version, manifest reference and class (so no data is written and no manifest changes), a link its target. The new path must have no entry and must not lie below the old one, and its parents are written by rule 1. Paths are bytes (FS-71): a rename never changes a name's bytes except for the replaced prefix.
6. *Enforcement.* `build_index` and `rebuild_index` of `crypthix-core` refuse an index that breaks rules 1 to 3 with `Path` and the commit refuses a change that does, before any data is written for the change: a file, link or removal at a path that has entries below it, a missing rename source, a target that exists or lies below the source are checked as the change is applied, so no shard is written for them (the index check at the end of a commit stays as the backstop). A rebuild checks the changed paths against the old index and the other changes; it does not scan the paths an old index already held, which a writer that followed these rules made right.
7. *Several changes in one commit.* Changes apply in order to the index as the changes before them left it. A commit makes each `(object_id, object_version)` at most once, whatever paths lead to it, and a path whose file this commit made is not put again: a caller that wants the last content sends one put. A put that would make a version the commit already made, or that continues a file the commit made (the same path again, also after a rename of the new file, and a path that another entry's object leads to, which a hostile device can sign), is refused before anything is sealed (`AlreadyMade` in `crypthix-core`, nothing written for it). The set of versions made is kept for the whole commit: a removal does not take a version out of it, so `Remove` and then a put through another path of the same object is refused the same way. A committed entry is told from an entry made in the commit by the whole entry (object, version, manifest reference and class), never by object and version alone, so an index in which two paths name one object (a hostile or older writer) cannot make a put skip the checks of rule 8 or take a committed entry for a new one. A put continues what the path held before the commit: if that was a file, the put is its next version (`object_version + 1`, `prev_manifest_hash` the committed manifest's `blob_hash`, the same object and DEK), also after a rename of the committed file, so no put drops the history of a committed version. A base index that already holds one object at two paths is not scanned for (the index has no key by object, so only a walk of the whole index, which a scrub makes, finds it): a put of one path makes the next version beside the other path's committed entry, which keeps its own manifest, so the root then names two manifests for one version; this takes a device holding a signing key, and readers check no such rule (rule 9). A path that had no committed file ends as one new object at version 1. Every put must be of the committed file's class (rule 8). A `Remove` of a path and then a put of it is a new object (rule 8).
8. *History is never dropped silently.* A put on a path that holds a file continues that file's object, and the commit fails with the read error (`Binding`, `Signature`, `CertChain`, `Decrypt`, `Backend` and the others of FS-93, or `NotFound` as a backend error) if its manifest is missing, does not verify, or was signed by a device that is not among the signers given, before any shard is written for the change. Replacing a file on purpose is explicit: a `Remove` of the path and then a put of it, in the same commit or in two, makes a new object at version 1 with nothing reused. A change of class is refused (`Path`) in the same way, so it needs the same explicit `Remove`: a class change that chained to nothing would end a committed object's history without opening its manifest, which is the silent loss this rule exists to prevent, and a wrong class from a policy change or a caller's bug would do it with no error (the safer reading, decided in v0.19). A commit never signs two manifests for one `(object_id, object_version)` (FS-68): rule 7 refuses the put that would, so a version has one manifest from this commit, the one the index entry's `blob_hash` names. A version that was made and then removed in the same commit (a put and a `Remove`) keeps its manifest in its pack, named by no index entry, until garbage collection; no second manifest of its version follows.
9. *What a reader and A1 may rely on.* A reader may rely on nothing: an index from a hostile device (one holding a signing key) or an older writer can break these rules, and listings and walks show what is there, with implied directories for missing parents. A consumer built on an index written by this crate, such as the filesystem of Phase 2 (A1), may rely on every ancestor of an entry being an explicit directory entry, so `readdir`, `mkdir`, `rmdir` and `rename` each map to entries of the index, but it MUST NOT treat a missing parent or an entry below a file as corruption and MUST show implied directories as the readers of `crypthix-core` do.

### 20.3 Sets

| Set | Covers | Rules | Phase |
| --- | --- | --- | --- |
| TV-01 | External known-answer tests for every primitive | FS-05 | P1 |
| TV-02 | Preamble: magic, type, flags, lengths, per-type caps | FS-06, FS-07 | P1 |
| TV-03 | Deterministic CBOR, key order, text, null, limits | FS-08–FS-11 | P1 |
| TV-04 | Labels, `H`, `KDF`, `MAC`, the gear-table XOF, every derived key of FS-38 (`K_split_e` of the four trees included), zero values | FS-03, FS-04, FS-12, FS-25, FS-26, FS-38, FS-52 | P1 |
| TV-05 | CX-AEAD seal, open, commitment, nonce kinds, an all-zero nonce | FS-03, FS-27–FS-29, FS-62 | P1 |
| TV-06 | Key wraps: keyring, epoch, vault signing key, device key, log key, DEK, pack key | FS-03, FS-32–FS-36, FS-50 | P1 |
| TV-07 | Chunking boundaries, compression, padding, data and meta blobs | FS-52–FS-57 | P1 |
| TV-08 | Share slots and Argon2id | FS-40, FS-41 | P1 |
| TV-09 | Epoch files and retirement | FS-33, FS-47 | P1 |
| TV-10 | Storage tables and references, the short located ref, the split rule of their trees, the GC-candidate entry and tree (v0.25), a tree after an edit | FS-58, FS-95 | P1 |
| TV-11 | Packs and pack headers | FS-59, FS-60 | P1 |
| TV-12 | Shards and Reed-Solomon | FS-61–FS-64 | P1 (k = 1), P4 |
| TV-13 | Manifests, the Merkle tree and `fs_attrs` (v0.48) | FS-65–FS-68 | P1 |
| TV-14 | Signed envelopes, config, certificates, device set, Ed25519 strictness | FS-02, FS-13, FS-14, FS-74–FS-77 | P1 |
| TV-15 | Root sequences: accept, rollback, fork, mix-and-match, state lost, old state restored, the caps of the sealed part, the root's `log_head` with feature bit 0 and the state's `last_log` (v0.49), the root's `snapshot_set` with feature bit 1 (v0.53), the root's `snapshot_lock` with feature bit 1 (v0.57) | FS-78–FS-82, FS-90 | P1 |
| TV-16 | Shares, recovery text and the vault ID text | FS-42–FS-45 | P1 (t = 1), P4 |
| TV-17 | Versions, criticality, feature bits and GREASE | FS-16–FS-22 | P1 |
| TV-18 | Queue envelope: opening a job file (the preamble, the CBOR document, the MAC over its exact input, the fields, unknown keys), what a receiver accepts (audience, expiry window, replay window and their order) and the name against the content (v0.37) | FS-86, FS-92 | P1 |
| TV-19 | Log chain: a walk of whole stores of segments (the chain, the head a device saw, the signature, the signer, the fields, the sealed body, the quotas, each cap at its value and one above (v0.49), the segment file and its name) | FS-84, FS-85 | P3 |
| TV-20 | Golden tiny vault, store names of the log (v0.49): a whole `store/` directory with no files, read end to end (v0.35), and the same with one file of two chunks, whose plaintext a read gives after every check (v0.43); a crash at every file step of the put of the next root; store names (and the names under `snapshots/`, v0.53), the value in a name against the file's, root retention and the sweep (v0.34, v0.35) | FS-69, FS-87–FS-92 | P1 |
| TV-21 | Path index, the split rule of its tree | FS-70–FS-73, FS-95 | P1 |
| TV-22 | Reading storage tables and trees through packs and sealed nodes (the groups TV-10 held until v0.25), the sealed nodes of the candidate tree | FS-57, FS-58, FS-72, FS-91, FS-95 | P1 |
| TV-23 | Snapshots (v0.53): the signed record (every check of its opening, in the order of FS-93), a node of the snapshot tree (kind 0x07) and the count a root names for it | FS-13, FS-21, FS-58, FS-92, FS-93 | P3 |
| TV-24 | Snapshot lock (v0.56): the map under key 6 of a root's sealed part, with its pending changes, holds and tick counter, each rule broken once and the order of the rules when two are broken (v0.57) | FS-03, FS-04, FS-08, FS-09, FS-11, FS-20, FS-93 | P3 |

### 20.4 Negative matrix

| Case | Set | Expect | Cites |
| --- | --- | --- | --- |
| Wrong magic; unknown type; nested type as a file | TV-02 | `Magic`, `UnknownType` | FS-06 |
| Type does not match the path | TV-02 | `NameMismatch` | FS-06, FS-92 |
| Non-zero flags | TV-02 | `Flags` | FS-07 |
| Trailing bytes; short file; `body_len` over the type cap | TV-02 | `TrailingBytes`, `Truncated`, `Limit` | FS-07 |
| Unsorted keys (including 24 and -1 in the wrong order), duplicate key, indefinite length, non-minimal integer, float, tag inside `any` | TV-03 | `NonCanonical` | FS-08, M-37, T-83 |
| Non-canonical CBOR inside a byte string | TV-03 | `NonCanonical` | FS-08 |
| Key above 2^31; invalid UTF-8; bidi character in a name; null where not allowed | TV-03 | `Schema` | FS-09, FS-10 |
| Depth 8 accepted; depth 9 rejected; declared length over remaining bytes | TV-03 | `Ok`, `Limit` | FS-11, T-39 |
| Tag, float or simple value as a map key; two bad items, the first by position decides | TV-03 | `NonCanonical`, first error | FS-08, FS-93, T-83 |
| Exactly 2^20 items in an array and 2^22 in a document; one more | TV-03 | `Ok`, `Limit` | FS-11, T-39 |
| Key, nonce or any AAD field changed | TV-05 | `Commitment` | FS-28, M-9, T-36 |
| Ciphertext or tag changed | TV-05 | `AeadTag` | FS-28 |
| Same key and ciphertext opened with another nonce or AAD | TV-05 | `Commitment` | FS-27, M-9 |
| DEK or pack-key wrap moved to another object, pack or epoch | TV-06 | `Decrypt` | FS-50, M-8 |
| Data blob AAD: vault, object, DEK, blob ID, kind byte and label changed in turn; another key | TV-07 | `Decrypt` | FS-55, M-8, T-35 |
| Data or meta blob one byte shorter than a seal; all-zero nonce | TV-07 | `Truncated`, `ZeroValue` | FS-28, FS-03, FS-57 |
| Blob decrypts but gives another blob ID; a random blob ID in an ordinary object of two or more chunks | TV-07 | `Binding` | FS-55, FS-56, T-85 |
| Inner plaintext shorter than its header; unknown `comp`; `rsv` or a pad byte not zero; one byte longer or shorter than `padme(6 + payload_len)` | TV-07 | `Padding` | FS-54, T-39 |
| `payload_len` exactly 2^20; 2^20 + 1; 2^32 − 1; a bad `comp` or `rsv` with 2^20 + 1 | TV-07 | `Ok`, `Limit`, `Padding` first | FS-54, FS-93, T-39 |
| `plain_len` exactly 2^20, as a frame and as a data blob of a compressed 1 MiB of zeros; 2^20 + 1, refused before decryption | TV-07 | `Ok`, `Decompress` | FS-53, FS-11, T-39 |
| Zstd frame holding more or less than it declares; content size missing or other than `plain_len`; content size in a wider field than needed (four or eight bytes for 5, four for 300); checksum; dictionary ID; reserved bit; unused bit; a window descriptor in place of a single segment, of 2^20 or 2^21 bytes; skippable frame before, after or alone; two frames; a trailing byte; a frame cut off in its last byte, after the magic number and descriptor, inside a two-byte content size or inside a block header; a valid header followed by a block of the reserved type 3; a raw block of exactly 128 KiB, the block maximum, and a compressed block of exactly 128 KiB followed by a raw block of 4 bytes are `Ok` (libzstd up to 1.5.2 refused the compressed one, zstd's decompressor errata) | TV-07 | `Decompress`, `Ok` | FS-53, T-39 |
| A block over `min(plain_len, 128 KiB)`: one RLE block of 2^20 zeros and one raw block of 128 KiB + 1 bytes, which libzstd 1.5.7 decodes in one pass; an RLE block of 6 bytes in a frame of 5 | TV-07 | `Decompress` | FS-53, T-39 |
| Raw payload one byte shorter or longer than `plain_len` | TV-07 | `Decompress` | FS-53, T-39 |
| A frame of exactly 15/16 of `plain_len` (45 bytes for 48) is `Ok`; one that saves less (46 for 49, or a raw-block frame longer than its chunk) breaks the store-raw rule, also with a wrong blob ID | TV-07 | `Ok`, `Decompress` | FS-53, FS-56, FS-93, T-40 |
| Secret-class chunk with `comp = 1`, also with a bad frame | TV-07 | `Padding` | FS-53, FS-93, T-40 |
| Bad frame, or a raw payload other than `plain_len` bytes, and a wrong blob ID together | TV-07 | `Decompress` | FS-56, FS-93 |
| Meta blob opened with another kind byte, epoch, blob ID, vault or KEK | TV-07 | `Decrypt` | FS-57, M-8, T-35 |
| Argon2id `m`, `t` or `p` below the floor; above a ceiling; `m × t` over the cap | TV-08 | `KdfBelowFloor`, `KdfAboveCeiling` | FS-41, M-10, T-26 |
| KDF salt or parameter changed in the slot; unknown key added | TV-08 | `Decrypt` | FS-40, M-10 |
| Retired epoch file reappears | TV-09 | `Retired` | FS-47, M-34 |
| Location tree names another pack; pack header disagrees with the pack record, the located ref's offset or length, or the blob's entry; a blob not listed once in its header; a located ref whose inline record differs from the pack table's, or from another located ref's of the same tree; the pack table lists its own nodes' pack with another record; a pack ID twice in the pack table; a blob whose `blob_hash` is wrong (checked before decrypting) | TV-10, TV-22 | `Binding` | FS-58, T-47, T-86 |
| A tree node of another level than its parent's minus one; keys repeated or out of order; a child's first key, key range or leaf count that is not what the child holds; a root count that is not the total; an inner node without children; a `pack_seq` that does not increase | TV-10, TV-22 | `Merkle` | FS-58, FS-72, T-86 |
| A node of 4,096 entries or children is `Ok`, one of 4,097 is `Limit` from the head of its array; a tree whose root is level 15 reads, level 16 is `Limit` before anything is fetched | TV-10, TV-22 | `Ok`, `Limit` | FS-11, FS-58, T-39 |
| A node of exactly 2,097,152 bytes (a leaf and an inner node) is `Ok`, one of 2,097,153 is `Limit` before it is read; the split rule of FS-95 for the key table, location tree and pack table: natural cuts at the format's parameters and with small nodes (inner levels too), the minimum of items (a key with a candidate at every item cuts only at the bounds; candidates closer than the minimum cut nothing and the count runs from the last candidate), cuts forced by count at 4,097 and by size where the count is far from 4,096 (pack records of 255 shard IDs, inner nodes of the largest children), an array head that grows at 24 items counts, an entry that does not fit a node alone is `Limit`; the largest located ref reads | TV-10 (`NodeParse`, `Split`, `StructureParse`) | `Ok`, `Limit` | FS-11, FS-38, FS-58, FS-95, M-50, T-39, T-98 |
| An index node of exactly 2,097,152 bytes and one byte more; the split rule of FS-95 for the index (natural cuts, the minimum, candidates closer than the minimum, cuts forced by count and by size with the longest paths and targets and 1,024 bytes of unknown keys, exact fits); the unknown keys of an entry at exactly 1,024 bytes (`Ok`, written back as read) and 1,025 (`Limit`, before a bad path is seen); dropped keys that do not count; the largest valid entry of 9,229 bytes | TV-21 (`NodeParse`, `Split`, `EntryParse`) | `Ok`, `Limit` | FS-20, FS-72, FS-73, FS-95, M-50, T-39, T-98 |
| A pack record with a size class outside 18 to 24, `k` or `m` out of range, `pack_kind` outside 1 to 2, an epoch over 32 bits, a wrong size or type, a `located-ref` whose reference has no epoch when it names a node; unknown critical key | TV-10 | `Schema`, `UnknownCritical` | FS-58, FS-10, FS-20 |
| `k + m` over 255, or a shard list that does not hold `k + m` IDs; a located ref whose blob lies outside the pack body | TV-10 | `Layout` | FS-58, FS-62, T-39 |
| The short form of a located ref where a full one is read (a root reference, a structure of its own), with no node to resolve it against, or as the child of an index, key-table or GC-candidate node, or in the place of an entry of a leaf; a root's `location` or `pack_table` field in the short form (a unit test of the root's content, `Schema`); a short child with a missing field, a wrong type or an unknown critical key (`UnknownCritical`) | TV-10 (`StructureParse`, `NodeParse`), TV-21 (`NodeParse`, `RootParse`) | `Schema`, `UnknownCritical` | FS-58, FS-93, T-39 |
| A short child whose end is past its node's offset by one byte, at its node's own place, after its node, with an offset and length that overflow, under 72 bytes; the same in a real pack (the node first, the child named at the node's place) | TV-10 (`NodeParse`), TV-22 (`LocatedTree`) | `Layout` | FS-58, FS-60, T-39 |
| A short child that names a blob the pack does not list at that place; the same nodes under a parent in another pack | TV-22 (`LocatedTree`), `tests/short_refs.rs` | `Binding` | FS-58, T-47, T-86 |
| A short child that ends exactly at its node's offset, a full child under a node that has a parent (it keeps its own record), a pack table and a location tree whose leaves and root share one pack | TV-10 (`NodeParse`), TV-22 (`LocatedTree`) | `Ok` | FS-58, FS-87 |
| `pack_seq` or epoch 0; an all-zero ID, hash or salt | TV-10 | `ZeroValue` | FS-03, FS-04, FS-58 |
| A DEK, blob, pack or epoch that is not in its table, key table or key ring | TV-10, TV-22 | `MissingKey` | FS-30, FS-58 |
| A DEK wrap moved to another object, DEK ID, salt or epoch; a wrap of another label; a node sealed as another kind or epoch | TV-10, TV-22 | `Decrypt` | FS-50, FS-57, M-8 |
| Shard or pack hash wrong, found while reading a blob through its record | TV-22 | `ShardHash` | FS-63, FS-64, T-47 |
| A candidate entry (`[shard_id, marked_at_seq, marked_at_time]`, kind 0x08) with an all-zero shard ID or a sequence of 0 | TV-10, TV-22 | `ZeroValue` | FS-91, FS-03, FS-04, T-39 |
| A candidate entry with a shard ID of 31 or 33 bytes or of another type, a sequence or time of another type, an array of other than three items, a map in its place; the first item that breaks a rule decides, the head of the array first | TV-10 | `Schema`, `ZeroValue` | FS-91, FS-93, T-39 |
| A candidate entry with a sequence in two bytes or an array of indefinite length; a byte after it | TV-10 | `NonCanonical`, `TrailingBytes` | FS-08, FS-91, T-83 |
| The largest and smallest candidate entries (sequence 1 and 2^64 - 1, time 0 and 2^64 - 1) | TV-10 | `Ok` | FS-91 |
| A candidate leaf or inner node with its keys out of order or repeated, a child that is a short ref; 4,096 entries is `Ok` and 4,097 is `Limit` from the head of its array; a sealed candidate tree whose root count or level is not what it holds | TV-10, TV-22 | `Merkle`, `Schema`, `Ok`, `Limit` | FS-72, FS-91, FS-95, T-86, M-50 |
| A candidate node sealed as a location node (the same key `K_loc_e`, kind byte 0x05 in the AAD), as a key-table node (another key) or under another epoch, opened as a candidate node; a wrong hash (checked before the seal); an epoch the reader holds no key for | TV-22 | `Decrypt`, `Binding`, `MissingKey` | FS-57, FS-91, M-8, T-35, T-86 |
| The candidate tree cut by the split rule (natural, minimum, forced by count) and after an edit (inserts in the middle, removals at the front and end, shrinking to one node, a change that changes nothing) is the tree of a build from nothing of the entries that are left | TV-10 | `Ok` | FS-95, FS-91, M-50, T-98 |
| Header plaintext with a non-zero byte after its item; a blob length whose encoding ends in zero bytes (256, 65,536, 2^20) is accepted, 2^24 is `Layout` | TV-11 | `Padding`, `Ok`, `Layout` | FS-60, T-39 |
| Pack header sealed for another pack, vault, kind or key, or with a changed byte; an all-zero nonce; a header naming another pack or kind; a location key that does not fit the pack kind (in either kind of pack, at the edges 0x00, 0x01 and 0x09; 0x07 and 0x08 are accepted in a meta pack and refused in a data pack and in the 49-byte form), or has an all-zero object or blob ID; two faults at once, the first in FS-60 order decides | TV-11 | `Decrypt`, `ZeroValue`, `Binding`, `Schema`, first error | FS-60, FS-28, M-8, T-35 |
| `hdr_len` not a power of two, below 4,096 or past the pack; a size class outside 18 to 24; a writer given a blob under 72 bytes | TV-11 | `Layout` | FS-60, T-39 |
| Pack length not its class; header size not a power of two; entry out of bounds or overlapping | TV-11 | `Layout` | FS-60 |
| Shard reserved bytes non-zero; `k + m > 255`; stripe length wrong | TV-12 | `Layout` | FS-62 |
| Shard name does not match its hash; pack hash wrong | TV-12 | `ShardHash` | FS-63, FS-64, T-47 |
| Shard header sealed for another pack, vault, index or file type, or with a changed byte; an all-zero nonce; a body shorter than the sealed header | TV-12 | `Decrypt`, `ZeroValue`, `Truncated` | FS-62, FS-28, M-39, T-47 |
| Shard with two faults at once: name, preamble, seal, header fields and pack hash in that order; shard of another file type; k above 1 or m above 0 (Phase 4) | TV-12 | `NameMismatch`, `Layout` | FS-06, FS-62 |
| Two shard headers with different contents get the same nonce | TV-05 | must not occur except with negligible probability (SIV, about q²/2^193) | FS-29 |
| Chunk dropped, duplicated or reordered; final chunk missing; count changed | TV-13 | `ChunkList`, `Merkle` | FS-66, FS-67, M-8, T-35 |
| Leaf presented as a node; wrong leaf count | TV-13 | `Merkle` | FS-66, M-37, T-83 |
| Manifest version gap or broken chain; author differs from signer | TV-13 | `Rollback`, `Binding` | FS-65, FS-68 |
| Manifest sealed for another version, blob, vault, object or DEK; envelope of two or four items; signature under another label or context | TV-13 | `Decrypt`, `Schema`, `Signature` | FS-13, FS-65, M-8, M-37, T-35 |
| Manifest with version 0 or an all-zero ID or hash, or an envelope signer of zeros; a chunk count that does not fit 32 bits; chunk lengths of 2^63 whose sum wraps (`Limit` first) | TV-13 | `ZeroValue`, `Schema`, `Limit` | FS-03, FS-04, FS-65 |
| 212,313 chunks of 64 KiB or more; one more | TV-13 | `Ok`, `Limit` | FS-65, 2.2, T-39 |
| Small-order key; non-canonical S, R or A; manifest signature presented as a root signature | TV-14 | `WeakKey`, `Signature` | FS-13, FS-14, M-37 |
| Config with another `master_pk` for the same `vault_id`; lower `config_seq` | TV-14 | `VaultId`, `Rollback` | FS-02, FS-74, T-37 |
| Certificate without the capability; stale `cert_seq`; signer revoked in the named device set; device set older than the config's minimum | TV-14 | `CertChain`, `Revoked`, `Rollback` | FS-76, FS-77, M-14 |
| Older root served; same sequence, different root | TV-15 | `Rollback`, `Fork` | FS-80, T-41, T-44 |
| 256 device names, 64 superseded share sets and 64 epochs in the epoch set are `Ok`, one more of each is `Limit` | TV-15 | `Ok`, `Limit` | FS-78, FS-90, T-98, T-99, M-50, M-51 |
| Root paired with another root's index, config or device set | TV-15 | `Binding` | FS-78, T-43 |
| Root signer fields differ from the envelope signer | TV-15 | `Binding` | FS-79 |
| Device state missing or MAC wrong | TV-15 | `StateLost` | FS-81 |
| A log key file wrapped under another vault, root or wrap key, with a changed bit, under the label of another key, holding a zero key, an extra entry or the type of the keyring | TV-06 | `Decrypt`, `ZeroValue`, `Schema`, `NameMismatch` | FS-03, FS-25, FS-32, M-61 |
| `log_head` without feature bit 0 or bit 0 without `log_head`; a head with sequence 0, a zero hash, a missing field or an unknown critical key; a head behind the one a device saw, or another hash at the same sequence | TV-15 | `Schema`, `ZeroValue`, `UnknownCritical`, `Rollback`, `Fork` | FS-85, M-40, M-60, T-110 |
| A root that drops feature bit 0 after the device saw a head | TV-15 | `Downgrade` | FS-17, FS-85 |
| A device state whose `last_log` has sequence 0, a zero hash, a missing field, a key that is not a number or an unknown critical key; a state that moves `last_log` back, drops it or puts another hash at its sequence | TV-15 | `ZeroValue`, `Schema`, `UnknownCritical`, `StateLost`, `Rollback`, `Fork` | FS-81, FS-85, M-60 |
| A snapshot record of 4,097 bytes | TV-23 | `Limit` | FS-11, FS-93, T-39 |
| A snapshot record with a wrong magic, the type of a log segment or a root file, non-zero flags, a byte after it or one short | TV-23 | `Magic`, `NameMismatch`, `Flags`, `TrailingBytes`, `Truncated` | FS-06, FS-07, FS-92, FS-93 |
| A snapshot record whose envelope has two or four items or a body that is not a byte string | TV-23 | `Schema` | FS-13, FS-93 |
| A snapshot record signed by a key the lookup does not know, or with no certified key at all | TV-23 | `CertChain` | FS-13, FS-76, FS-93, M-80, T-130 |
| A snapshot record with a changed body or signature bit, signed under the manifest label, with the context of a root file, or by another key under the certified key's ID | TV-23 | `Signature` | FS-02, FS-13, FS-14, FS-93, M-80, T-130 |
| A signed snapshot body whose keys are not in order; with a key missing, an origin of 3, a vault ID of 15 bytes, a root hash of 31 bytes, a number that is a byte string, or a body that is an array; an unknown critical key | TV-23 | `NonCanonical`, `Schema`, `UnknownCritical` | FS-08, FS-09, FS-20, FS-93, T-83 |
| A snapshot with number 0, root sequence 0, or a root hash, device or vault of zeros | TV-23 | `ZeroValue` | FS-03, FS-04 |
| A snapshot record of another vault, or whose signer certifies another device | TV-23 | `Binding` | FS-93, M-80, T-130 |
| A snapshot lock of 65 pending changes or 65 holds | TV-24 | `Limit` | FS-11, FS-93, T-77 |
| A snapshot lock whose pending numbers or held snapshots do not increase or repeat | TV-24 | `Merkle` | FS-93, T-77 |
| A snapshot lock with a pending number or a delay of 0, windows that keep nothing, or a hold of snapshot 0 or with an all-zero reference | TV-24 | `ZeroValue` | FS-03, FS-04, T-77 |
| A snapshot lock with a pending number not below the next, presence code 0, 3 or 256, kind 0 or 4, a delete with no target or with windows, a retention change with no windows or with a target, windows of two or four numbers, a hold reference of 31 bytes, a missing key or a tick counter that is a byte string | TV-24 | `Schema` | FS-08, FS-93, T-77 |
| A snapshot lock with a longer integer head than needed or keys out of order; an unknown critical key | TV-24 | `NonCanonical`, `UnknownCritical` | FS-08, FS-09, FS-20, T-77 |
| A snapshot lock with two faults: a pending number of 0 after a lower one, or with a delay of 0 and a number not below the next (`ZeroValue` first); presence 3 in the first change and a delay of 0 in the second (the first change decides); pending numbers that do not increase, or presence 3, with a hold of zeros after them (the pending changes decide, then the holds) | TV-24 | `ZeroValue`, `Schema`, `Merkle` | FS-93, T-77 |
| A root's key 6 with feature bit 1 (also with bit 0), and one with a lock that says nothing (read; a writer leaves it out) | TV-15 (`SnapshotLock`) | `Ok` | FS-21, M-95, T-145 |
| A root's key 6 without feature bit 1, with bit 0 only or bit 2 only, a lock that is an array or a byte string | TV-15 (`SnapshotLock`) | `Schema` | FS-21, FS-93, M-95, T-145 |
| A snapshot with an unknown non-critical key, the largest numbers and time 0, or an origin of 1 or 2 | TV-23 | `Ok` | FS-20, FS-93 |
| A snapshot record with a format version, a suite or a struct version the reader does not know | TV-23 | `UnsupportedFormat`, `UnsupportedSuite`, `UnsupportedStruct` | FS-05, FS-16, FS-19, FS-93 |
| A snapshot node with a number not above the one before, a repeated number, children whose first numbers are not increasing, or a level other than the parent's minus one | TV-23 | `Merkle` | FS-58, FS-72, M-81, T-86, T-131 |
| A snapshot entry with number 0 or a record hash of zeros; with an origin of 3, a hash of 31 bytes, three or five items, a map, or a number that is a byte string | TV-23 | `ZeroValue`, `Schema` | FS-03, FS-58, M-81 |
| A snapshot node of 4,096 entries is `Ok`, one of 4,097 is `Limit` | TV-23 | `Ok`, `Limit` | FS-11, T-39 |
| A root's count of snapshots of 0, of 4,097 or 2^64 - 1, or one that is not the entries' | TV-23 | `ZeroValue`, `Limit`, `Merkle` | FS-21, M-81, T-131 |
| `snapshot_set` without feature bit 1, or a set that is not a map, has no count, names no epoch, has a level of 16 or more, a count of 0 or over 4,096, or an unknown critical key; bit 1 with no set is `Ok` | TV-15 | `Schema`, `ZeroValue`, `Limit`, `UnknownCritical` | FS-21, M-81, T-131 |
| A root that drops feature bit 1 after the device saw it | TV-15 | `Downgrade` | FS-17, FS-21, M-81, T-131 |
| A `snapshots/` name that is not `<snapshot_seq, 20 digits>.chx` with a number from 1 | TV-20 | `NameMismatch` | FS-92, M-80, T-130 |
| A `log/` name that is not `<seq, 20 digits>-<hash, 64 lower-case hex digits>.chx`, or whose sequence or hash is not the last entry of the file | TV-20 | `NameMismatch` | FS-69, FS-92, M-63, T-86 |
| A sealed body of 4,256 bytes, an entry of 8,192 bytes, a segment of 4,096 items and an entry that ends exactly at its quota are read as far as the next check; one more is `Limit` | TV-19 | `Decrypt`, `Ok`, `Schema`, `Binding`, `Limit` | FS-11, M-31, M-62, T-39, T-113 |
| Older format or suite than the vault's; lower `min_format_version`; root missing a seen feature bit | TV-15, TV-17 | `Downgrade` | FS-17, FS-18, FS-81, M-33, T-78 |
| Unknown suite; unknown struct version | TV-17 | `UnsupportedSuite`, `UnsupportedStruct` | FS-05, FS-19 |
| Unknown critical key; unknown non-critical key; GREASE key, bit and log kind | TV-17 | `UnknownCritical`; `Ok`; `Ok` | FS-20, FS-22 |
| Unknown incompat bit; write with an unknown ro_compat bit | TV-17 | `Feature` | FS-21 |
| All-zero key, ID or counter | TV-04, TV-06 | `ZeroValue` | FS-03, FS-04 |
| Share x = 0, duplicate x, scalar not canonical; mixed sets; wrong root; bad checksum | TV-16 | `ShareInvalid`, `ShareMix`, `RootCommit`, `Checksum` | FS-43, FS-45, M-18, T-33 |
| Job replayed; expired; for another vault | TV-18 | `Replay`, `Expired`, `Audience` | FS-86, M-12, T-24 |
| Log entry gap, broken chain, head behind | TV-19 | `Rollback` | FS-85, M-60, T-41 |
| A log with its head, a middle or its first segment missing; an entry that names a previous entry the store does not hold | TV-19 | `Rollback` | FS-85, M-60, T-110 |
| Another entry at the sequence number a device saw; two histories that branch after entry 1 | TV-19 | `Fork` | FS-85, M-60, T-44, T-111 |
| One bit of the signature; a signature made under the manifest label or the manifest or root context; another key's signature under the certified key's ID | TV-19 | `Signature` | FS-13, FS-14, M-60, T-112 |
| A key that no certificate with `sign-log` holds, or no signer at all | TV-19 | `CertChain` | FS-76, FS-84, T-112 |
| An entry that names another device or another vault than the certified one | TV-19 | `Binding` | FS-84, M-8 |
| Sequence number 0; a previous hash of zeros; a previous hash on entry 1 or none after it | TV-19 | `ZeroValue`, `Schema` | FS-03, FS-04, FS-84 |
| A body sealed for another sequence number or under another log key | TV-19 | `Decrypt` | FS-27, M-61, T-112 |
| An unknown critical key in the signed map or the sealed body; a non-critical or GREASE key is `Ok`; a GREASE or unknown kind is `Ok` | TV-19 | `UnknownCritical`, `Ok` | FS-20, FS-22 |
| A sealed body without `used`, with a kind as text or with three counts; details at 4,096 bytes `Ok`, at 4,097 `Limit`, not deterministic CBOR | TV-19 | `Schema`, `Ok`, `Limit`, `NonCanonical` | FS-11, FS-84, M-62 |
| An ordinary entry when the ordinary quota is used, an approval when the protected one is; a count of bytes that is not the sum | TV-19 | `Limit`, `Binding` | M-31, M-60, T-113 |
| An envelope of two or four items, or over 8,192 bytes; a segment of 4,097 entries or an array head declaring 2^20 + 1 | TV-19 | `Schema`, `Limit` | FS-11, M-62, T-39 |
| A segment of the type of a shard, with flags, another format or struct version, a byte after it, cut short, or with an empty array; the file of another entry under a name | TV-19 | `NameMismatch`, `Flags`, `UnsupportedFormat`, `UnsupportedStruct`, `TrailingBytes`, `Truncated`, `Schema` | FS-07, FS-92 |
| Wrong vault's recovery sheet | TV-16 | `Checksum` | FS-45 |
| `fs_attrs`: a mode over `0o7777` or that does not fit 16 bits, a missing key, a value of another type, key 1 that is not a map, an unknown critical key inside, the two keys out of order, a mode not in its shortest form | TV-13 (`FsAttrs`) | `Schema`, `UnknownCritical`, `NonCanonical` | FS-65, FS-20, FS-09, T-83 |
| Crash between every pair of commit steps | TV-20 | previous root valid (`Ok`) | FS-87, M-44, T-90 |
| Name with uppercase hex or a leading zero; name value differs from content | TV-20 | `NameMismatch` | FS-92 |
| Index entry removed; path pointed at another object; bad path | TV-21 | `Merkle`, `Binding`, `Path` | FS-71–FS-73, M-40, T-86 |
| Leaf entry with a missing, extra, mistyped, wrongly sized or zero field, a kind outside 1 to 3, an unknown critical key; a first key of a child that is not a path; a file entry against a manifest of another object, DEK, version, class, blob ID or blob hash | TV-21 | `Schema`, `ZeroValue`, `UnknownCritical`, `Path`, `Binding`, `NonCanonical`, `Truncated` | FS-10, FS-20, FS-71–FS-73, FS-65, M-40, T-86 |
| Empty path, leading, trailing or doubled slash, `.` or `..` component, NUL byte, component of 256 bytes, path of 4,097 bytes; the same limits at 255 and 4,096 and every other byte are accepted | TV-21 | `Path`, `Ok` | FS-71, M-37, T-83 |

---

## 21. Traceability

### 21.1 Mitigations

| Mitigation | Rules | Vector sets |
| --- | --- | --- |
| M-8 Full AAD (chunk AAD plus the signed manifest) | FS-50, FS-55–FS-57, FS-66–FS-68 | TV-06, TV-07, TV-13 |
| M-9 Key commitment | FS-27–FS-29 | TV-05, TV-06, TV-07 |
| M-10 Argon2id floor and authenticated parameters | FS-40, FS-41 | TV-08 |
| M-12 Event envelope | FS-86 | TV-18 |
| M-14 Per-device keys | FS-37, FS-49, FS-75–FS-77 | TV-14 |
| M-18 Verifiable, versioned shares | FS-42–FS-45 | TV-16 |
| M-33 No downgrade | FS-05, FS-12, FS-13, FS-16–FS-19 | TV-01, TV-02, TV-15, TV-17 |
| M-34 Retirable epoch keys | FS-33, FS-39, FS-47 | TV-09 |
| M-36 Kernel randomness | FS-01, FS-29 | TV-05 |
| M-37 Domain separation and canonical encoding | FS-08, FS-12–FS-14, FS-25, FS-26, FS-66, FS-71 | TV-03, TV-04, TV-13, TV-14, TV-21 |
| M-38 Sound hybrid KEM | FS-46 (*Reserved P4*) | — (P4) |
| M-39 Hide chunk structure | FS-52, FS-54, FS-57, FS-58, FS-59, FS-60, FS-62, FS-65, FS-70 | TV-07, TV-11, TV-12, TV-21 |
| M-40 Signed vault root | FS-58, FS-72, FS-73, FS-78–FS-80, FS-88, FS-91, FS-95, FS-96 | TV-10, TV-15, TV-21, TV-22 |
| M-41 Retention and retirement together | FS-39, FS-47, FS-48 | TV-09 |
| M-44 Crash-consistent commits | FS-63, FS-87, FS-89, FS-91 | TV-10, TV-20 |
| M-60 Signed, hash-chained log with a head in the root | FS-13, FS-14, FS-76, FS-84, FS-85, FS-92 | TV-19 |
| M-61 Sealed kinds, objects and not paths | FS-27, FS-84, FS-85 | TV-19 |
| M-62 Bounded log parser | FS-11, FS-85 | TV-19 |
| M-63 Log appended in the order of a commit | FS-87, FS-88, FS-85 | TV-19 |
| M-64 Whole-log verification | FS-85 | TV-19 |
| M-80 Signed snapshot record, checked before it is trusted | FS-13, FS-14, FS-76, FS-92, FS-93 | TV-20, TV-23 |
| M-81 Snapshot set committed by the signed root | FS-21, FS-25, FS-57, FS-58, FS-72 | TV-15, TV-23 |
| M-82 Bounded, clock-safe retention | FS-87, FS-88 (14.1) | none (policy tests) |
| M-83 Collection keeps what a snapshot needs | FS-91 | none (crash tests) |
| M-84 A restore is a new commit | FS-87, FS-88 (14.1) | none (vault tests) |
| M-50 Bounded tree nodes | FS-11, FS-20, FS-25, FS-38, FS-58, FS-72, FS-91, FS-95 | TV-04, TV-10, TV-21, TV-22 |
| M-51 Atomic, checked KEK rotation | FS-47, FS-87–FS-90 | TV-15 |
| E12 log (P3) | FS-84, FS-85 | TV-19 |
| M-45 Read-after-write check | FS-67, FS-69, FS-88 | TV-20 |

### 21.2 Threats

| Threat | Rules |
| --- | --- |
| T-09 Path tricks (class per object) | FS-53, FS-73 |
| T-24 Queue injection | FS-86 |
| T-26 KDF parameter downgrade | FS-40, FS-41 |
| T-31 Memory hygiene | FS-58, FS-87, FS-88 |
| T-32 Device key bypasses the threshold | FS-49 |
| T-33 Shamir share tampering | FS-43 |
| T-34 One signing key for the whole vault | FS-36, FS-37 |
| T-35 Weak binding | FS-55–FS-57, FS-66–FS-68 |
| T-36 No key commitment | FS-27, FS-28 |
| T-37 Key substitution | FS-02, FS-46, FS-75 |
| T-38 Nonce misuse | FS-05, FS-29 |
| T-39 Parser bugs | FS-08–FS-11, FS-53, FS-54, FS-56, FS-58, FS-60, FS-62, FS-67, FS-94, FS-95 |
| T-40 Compression size oracle | FS-53 |
| T-41 Rollback | FS-68, FS-80, FS-81 (per device in P1; full in P4) |
| T-42 Freeze | FS-83 (*P4*) |
| T-43 Mix-and-match | FS-72, FS-78, FS-88 |
| T-44 Fork | FS-80 (per device in P1; across devices in P4) |
| T-47 Shard poisoning | FS-63, FS-64 |
| T-52 Event replay | FS-86 |
| T-59 Metadata leaks | FS-70, FS-78, FS-84, [2.1](#21-what-a-backend-learns) |
| T-78 Downgrade | FS-16–FS-18 |
| T-79 Retired keys can be re-derived | FS-33, FS-39 |
| T-80 Forgotten passphrase before U7 | FS-44 |
| T-82 Hybrid KEM pitfalls | FS-46 (*P4*) |
| T-81 Repeated randomness | FS-01, FS-29 |
| T-83 Ambiguous encodings | FS-08, FS-13, FS-14, FS-66, FS-71, FS-96 |
| T-84 Chunk-boundary fingerprinting | FS-52, FS-54, FS-59, FS-62 |
| T-85 Deduplication oracle | FS-55, FS-56, FS-91 |
| T-86 Tree tampering | FS-72, FS-88, FS-95, FS-96 |
| T-87 Retention outlives retirement | FS-47, FS-48 |
| T-90 Concurrent writers and crashes | FS-87, FS-89 |
| T-91 Corruption before encryption | FS-69, FS-88 |
| T-110 Cutting the log | FS-85 |
| T-111 Forking the log | FS-85 |
| T-112 Forged or moved log entries | FS-13, FS-14, FS-76, FS-84 |
| T-113 Flooding the log | FS-85 |
| T-114 A log that says more than the root does | FS-85, FS-87 |
| T-98 Oversized or lopsided tree node | FS-11, FS-20, FS-25, FS-38, FS-58, FS-91, FS-95 |
| T-99 A KEK rotation that loses or mixes keys | FS-47, FS-88, FS-89, FS-90 |
| T-130 A forged, swapped or replayed snapshot record | FS-13, FS-14, FS-76, FS-92, FS-93 |
| T-131 A snapshot set that lies | FS-21, FS-57, FS-58, FS-72 |
| T-132 Retention or creation used to destroy good snapshots | FS-87, FS-88 |
| T-133 Collection deletes what a snapshot needs | FS-91 |
| T-134 A restore that makes things worse | FS-87, FS-88 |

### 21.3 Open questions

| Question | Status after format 0 |
| --- | --- |
| OQ-1 Anti-rollback counter | Field decided: `root_seq` in device state (FS-82). Anchors reserved; mechanism chosen in E18 |
| OQ-2 `path_hash` rotation | Answered: there is no path hash on a backend (FS-70) |
| OQ-5 Default AEAD | Answered: XChaCha20-Poly1305 inside CX-AEAD, suite `0x0001` (FS-05) |
| OQ-9 Deduplication scope | Answered: within one object for multi-chunk ordinary files, none for secrets or single-chunk files (FS-55) |
| OQ-11 Concurrent edits | Open; fields and feature bit reserved (FS-89) |
| OQ-13 FIPS mode | Decided (v0.6): no FIPS mode in format 0; a FIPS suite would be a new suite on a validated module, a backlog item after 1.0 (Phase 5) |

---

## 22. Open items

| ID | Question | Decide by |
| --- | --- | --- |
| OQ-15 | Pack size classes, packing window and compaction threshold for small commits | MVP benchmarks (P2) |
| OQ-16 | *Answered (2026-12-03, CLI v0):* no QR code in Phase 1 (threat model OQ-16 has the reasons). The wordlist is settled as SLIP-39 | — |
| OQ-17 | FS-10: whether to also forbid other invisible characters in text (U+2028, U+2029, U+200B, U+FEFF, tag characters U+E0000–U+E007F), or all of category Cf | Format 1 freeze at the external audit |

All three are tracked in [threat-model section 14](threat-model.md#14-open-questions).

---

## 23. Changelog

| Version | Date | Change |
| --- | --- | --- |
| v0.57 | 2026-12-06 | From the snapshot lock item (E17), review fixes: **no byte of any structure changed**; the text says how guard signal S8 is written (kind 8, action 14, presence none, the hash of the backend's name in key -7, ordinary quota) and that the record file of a deleted or pruned snapshot is deleted by no item yet (Metabolism, E10, owes it); key 6 is read when it says nothing and a writer leaves it out; the order of the errors of the lock's content is stated as the code has it; a root whose `ticks` or `next_id` is below the last accepted root's is `Rollback` (a check of the reader and the writer, with no vector, since the vectors give a root no predecessor with a lock). **Vectors added:** the group `SnapshotLock` of TV-15 (8 tests, key 6 and feature bit 1) and 5 tests of TV-24 for two faults at once (46 in all), with their rows of the negative matrix; no other committed vector file changed. Version numbers v0.52, v0.54 and v0.55 have no row in this changelog |
| v0.56 | 2026-12-05 | From the snapshot lock item (E17): **format change** (format 0 is a draft, FS-24): the sealed part of the root gains key 6, `snapshot_lock` (pending changes with their delay, holds and the tick counter; at most 64 each; present only with `ro_compat` bit 1 and while it holds something), the Approval kind (18) gains the actions 12 (remove a pin), 13 (shorten retention) and 14 (backend retention, guard signal S8) and the optional keys -13, -14 and -15 (after the agent taint actions and keys of v0.54), and the Snapshot kind (6) gains the sub-kinds 4 (cancel), 5 (retention raised), 6 (change applied) and 7 (tick). 14.1 states the delay of M-32: counted on a signed tick counter that only moves up and on the wall clock with a skew of 7,200 seconds, and a clock moved forward never shortens it. **Vectors added:** TV-24 (`SnapshotLock`, 41 tests) and its rows of the negative matrix, a bounded parser (`SnapshotLock::parse`) and a fuzz target (`snapshot_lock`). No other committed vector file changed. |
| v0.54 | 2026-12-05 | From the AI coding agent guard item (U1): **no byte of any envelope, segment, root or key file changed**; the `details` of kind 18 gain two actions (10 agent taint, 11 agent review) and two keys (`-11` the tainted projects, `-12` the whole vault) that only those actions hold, and the `details` of a kind 8 summary gain three operation codes (7, 8 and 9) for the guard signals of lockfile, manifest and steering writes (the paragraph after the kind table). A reader of v0.51 refuses an entry of these actions (`Schema`, then `UnknownCritical` for `-11`), which is the right answer for a reader that does not know the item; no vault has written an agent taint before this item. No vector file changed or was added; the fuzz target `admin_details` checks the bounds and the pairing of the set with its actions. |
| v0.53 | 2026-12-05 | From the snapshots item (E11), part 2, vault operations: **format change** (format 0 is a draft, FS-24; drafts before v0.53 cannot open what a new vault holds): `init` sets `ro_compat` bit 1, the store has a `snapshots/` folder, a snapshot is created, listed, pruned and restored by `crypthix-vault`, and the genome log entry of kind 6 (Snapshot) is written in the commit of each create, prune and restore (details are a map of numbers, never a path, FS-84). 10.4 states why the snapshot node (0x07) is sealed under `K_loc_e` and what separates it from kinds 0x05 and 0x08 (the AAD's kind byte; FS-25 read as above), and 14.1 states that the count of `snapshot_set` is bound to its node (`Merkle` on read). **Part 3, surface, vectors and text (format change, vectors added):** 14.1 gains the snapshot record (type 0x0C: its body, its order of checks, its hash in the tree entry, its name) and the retention and restore rules, with the cap of 64 pinned snapshots that retention keeps; 5.1, 10.5, FS-60, 18 and FS-91 no longer call type 0x0C, kind 0x07, `snapshots/` and the snapshot roots reserved (FS-92 names `snapshots/<snapshot_seq, 20 digits>.chx` and its value-against-name rule); **vectors added** (no committed file changed in its bytes except by the new groups): TV-23 (`SnapshotRecord`, `SnapshotNode`, `SnapshotSet`), the group `SnapshotSet` of TV-15 (root key 3 with bit 1, and a root that drops bit 1), the group `SnapshotNames` of TV-20 (with a name in another directory under `snapshots/` and a snapshot name outside it, both ignored), each with its rows in 20.4, and the table of 20.3. **Origin of a snapshot (same version, before release):** body key -7 and the tree entry's last item are an origin, 0 timer, 1 pin and 2 by hand, in place of a pinned flag of 0 or 1 (TV-23 has the new valid cases and an origin of 3 as `Schema`; the committed TV-10 and TV-11 changed with kind 0x07: TV-10 gains a located snapshot-node key as `Ok`, and TV-11 accepts 0x07 in a meta pack, refuses it in a data pack and in the 49-byte form, and has 93 `PackHeaderOpen` cases in place of 92); retention counts only the timer's snapshots in its three buckets, keeps the newest 20 by hand in a bucket of their own, never prunes a pin and refuses the 65th pin (replacing the earlier rule that dropped pins past 64); the hourly snapshot is taken after the prune and is due by the timer's own snapshots only; a path restore of a caller with no delete is add-only. |
| v0.51 | 2026-12-05 | From the prompts, deny log and protected admin actions item (A3, A4, A14): **no byte of any envelope, segment, root or key file changed**; the text now says what the sealed `details` of kinds 8, 15 and 18 hold (the paragraph after the kind table), which the genome log item left open. No vault has written these kinds before this item, so no existing vault is affected. No vector file changed or was added; the generator now writes 12 fuzz seeds of these maps (target `admin_details`), and the reader refuses an unknown critical key, which no earlier reader of these kinds existed to do. A vector table for a second implementation is left for the generator when one is needed. |
| v0.50 | 2026-12-05 | From the secrets-never-on-disk item (U2), review fix: **no byte of any structure changed, no reader changed and no vector changed** (normative text of the `fs_attrs` key and paragraph). `crypthix secrets import` now writes `fs_attrs` (the file's permission bits and modification time) for each file it moves into the vault, so the mount shows a key with the mode `ssh` accepts; before, the text said the command line never writes it. A mode or time the vault cannot hold refuses that file; `put` still leaves `fs_attrs` out. The committed TV-13 `FsAttrs` cases already cover the bytes. |
| v0.49 | 2026-12-05 | From the genome log item (E12): **format change** (format 0 is a draft, FS-24; drafts before v0.49 do not write a log and a vault made by them has none) and **new vectors only: TV-19, and groups added to TV-06, TV-15 and TV-20 (generated, never edited by hand; every earlier test case has the same ID)**. Written now: log segments (`log/<last seq>-<last hash>.chx`, type `0x0B`), the log key file (`keys/log-key.chx`, type `0x0E`), `log_head` (sealed key 2, exactly with feature bit 0), `last_log` (device state key -4), feature bit 0 (known by this build: `Features::KNOWN`), the `sign-log` capability (bit 2) in the certificate that `init` writes. The text of section 15 is completed (see "What E12 decided"): the segment and its name, the hash of an entry, the check order, the bounds, the walk and its errors, the order of a commit and what is logged. **Changes to the reserved text:** the sealed body is `{-1 kind, -2 details, -3 used}`, `used` the bytes of entries before the entry by class (the quota of M-31); the key wrap of `aad/log-key` holds a seal key and not a KDF key (the log key is the CX-AEAD key of the bodies, FS-25); `log_head` is required with bit 0 and refused without it; `Fork` is also raised by FS-85. **TV-19** (`tv-19-log-chain.json`, written by `gen/src/tv19.rs` with the generator's own CBOR, BLAKE3, HKDF, CX-AEAD and `ed25519-dalek`, never the code of `crypthix-log`) holds the group `ChainWalk` (68 cases, each cap at its value and one above): a store of segments, the head a root commits to and the head a device saw, and the answer of a walk with the number of the entry it names. The vector sets that mention feature bit 0 are unchanged: TV-17 pins bit 0 as unknown to a reader that knows no bits (its header says `Features::EMPTY`), which stays true of such a reader. TV-06 gains the group `LogKeyFile` (9 cases), TV-15 `LogHead` (17), `LastLog` (8) and `LastLogUpdate` (6), and TV-20 `LogNames` (14). New fuzz target `log_segment`, seeded from TV-19; it takes a mode byte: a whole file, a signed body the target signs, or the plaintext of a sealed body the target seals; the `key_file_open`, `store_key` and `device_state` targets are seeded from the new vectors. |
| v0.48 | 2026-12-05 | From the transparent folder item (A1): **format change in the manifest only** (format 0 is a draft, FS-24): key 1, `fs_attrs`, is now written and read: the map `{-1: mode (0 to 4095), -2: mtime_ns (uint, 8 bytes)}`, both keys required, an unknown critical key inside is `UnknownCritical`, an unknown non-critical key is ignored (FS-20), and a manifest without key 1 is as before; a manifest that carried the reserved key 1 with any other content, such as the empty map the committed vector used to hold, is `Schema` now. Extended attributes are not stored (OQ-14). Normative text added after FS-69 for the attributes and for ranged reads (a read by range opens only the chunks it covers and does not check `plaintext_mac`, which every full read still does). **Committed vectors changed:** TV-13 (`ManifestBody` 62 to 79 cases: the case that said the reserved keys 1 and 4096 are not read is now one for 4096 alone, and 17 cases of the new flag `FsAttrs`: four that read back with their mode and time, one with an ignored non-critical key inside, twelve refusals, each with its error), written by the generator from this text; no other vector changed. |
| v0.47 | 2026-12-05 | From the daemon item: **no byte of any structure changed, no reader changed and no vector changed.** FS-59 is restated as decided by the maintainer: commits share packs when their writes arrive together, and there is no timed window, so no "window" setting exists. |
| v0.46 | 2026-12-05 | From the per-program policy item (A2): **no byte of any structure changed, no reader changed and no vector changed** (normative text added to FS-53). The writer's rule for the per-path recourse of T-40 and T-85 is stated: an ordinary object whose path a policy marks as stored uncompressed has every chunk written with `comp = 0`, cut, keyed and padded as before. `crypthix-core` gains `ObjectSealer::without_compression` for it; an exact test checks that the blob is the Padmé length of the whole chunk, that the same text compresses to a tenth of that under the default sealer and that `ObjectOpener` opens it. Readers already accept it: FS-53 requires `payload_len = plain_len` for `comp = 0` and only forbids a compressed chunk that saves less than 1/16, and the committed TV-07 case "a raw chunk of a two-chunk object" (2,000 bytes of text that compress, stored with `comp = 0`, expected `Ok`) pins it from the independent generator. The writer's option that lets a commit pick the mode is not part of this row. |
| v0.45 | 2026-12-04 | From the daemon item: **no byte of any structure changed and no vector changed** (normative text added to FS-92). One shared system user and a folder named for each human's user ID above the vault folder (OQ-7, decided 2026-12-04): `/var/lib/crypthix/<uid>/<vault-id hex>/`, every level owned by the daemon's user with mode exactly `0700`, links and other owners and modes refused; a caller is served only from the folder of its own user ID. FS-87 and FS-88 are unchanged and apply to a commit of several files at once (the daemon's group commit, FS-59): the files share the commit's packs, the commit is read back and checked whole, and a crash at any step leaves a root that names only whole shards. FS-59's window is read as stated in FS-59 (no wait is built; no byte or vector is affected). |
| v0.44 | 2026-12-03 | From the second Phase 1 findings pass: **no byte of any structure changed and no vector changed** (normative text added and changed; the format is as before). FS-87: what a reader holds of the pack table is stated again. A table that was read keeps an index of 24 bytes a pack and a bounded cache of records, not the records, and reads a record it does not hold from the table's tree through the reader that asks, with every check of FS-58 and FS-62 to FS-64 (the limits on records, bytes and inline bytes and every cross-check are applied as the table is read, as before; the inline records are kept as digests); a rotation (FS-90) rewraps each record as it reads it and writes the new table as it goes, so no copy of the table is held, and finds a pack-key wrap that does not open when it writes the table, after the other trees' shards are stored and unreferenced, as every failure of the final check is (the keys of the epochs the wraps name are checked before anything is stored). FS-88 is unchanged: the final check's readers still start with caches that are empty, and a scrub (`verify_trees`) empties the cache of records first. The bound at 2^20 records is 128 MiB for a reader beside its cache of packs and for a rotation (measured 103.6 and 105.0 MiB at 1,000,112 records). |
| v0.43 | 2026-12-03 | From the Phase 1 findings pass: **no byte of any structure changed and no existing vector changed** (TV-20 gains the group `VaultFile`, one case, last in the file, so no earlier case changes its number; written by the generator from the spec: a vault of one file `a.txt` of two chunks of 1,000 and 400 bytes with a data pack, a meta pack holding the manifest and the index, key-table and location nodes, and the pack of the pack table's node, read end to end through the local backend, with a changed byte in any file stopping the read). Normative text: a node that finds the reader's share of locked memory full is kept at its second miss only (FS-58 says a reader MAY keep a verified node; it never said when), and a read of a file may look up all the chunks of the file in key order before it opens any (a lookup only says which pack to read; the checks and their order per chunk are those of FS-56 and FS-93). |
| v0.42 | 2026-12-03 | From the Phase 1 findings pass: **no byte of any structure changed** (normative text added to FS-88: the final check reads the new files in groups, looks up in key order and opens in pack order; no vector changed). Also no format rule changed in a reader that reads a file with several threads: the checks and their order per chunk are those of FS-56 and FS-93. |
| v0.41 | 2026-12-03 | From the CLI v0 item, review fixes: **no byte of any structure changed** (normative text added; TV-16 gains the `VaultIdText` group of 21 cases and no existing case changed, written by the generator from bits). Readings, each the safer side: the text of the `vault_id` on the sheet (FS-45) has its exact alphabet, check symbol and reading of `I`, `L` and `O` in the rule itself, its code moved from the CLI into `crypthix-types` next to the other ID text forms, and the `id_text` fuzz target covers it with a second reading; the recorded Argon2id parameters of a slot (FS-41, device state key -6) are read from the state file **without its MAC** before the KDF runs and used only to refuse (a forged lower record makes an unlock refuse, which is no worse than deleting the state, and a forged higher one allows nothing above the ceilings of FS-41), and the opened slot is compared with the verified record afterwards as in v0.40, so a slot a backend made dearer is refused without a derivation where a record exists (v0.40 said it cost one derivation); a re-trust (FS-81) replaces only a state that is missing or unusable and keeps a readable one whole (its slot parameters, highest minimum format and feature bits), and is logged where a log exists: on standard error with the root's sequence and hash, since the genome log is P3. |
| v0.40 | 2026-12-03 | From the CLI v0 item: **no byte of any structure changed** (normative text added; no vector changed). Readings, each the safer side: the recorded Argon2id parameters of a slot (device state key -6) sit under the state's MAC, whose key comes from the root key, so they can be read only after an unlock: the CLI unlocks (one derivation, at most at the ceilings of FS-41), then refuses a slot that asks for more than the record (`KdfRaised`) before it trusts anything else, and records the parameters of the slot it opened in every state it writes; the `vault_id` on the recovery sheet (FS-45) is Crockford Base32 of its 16 bytes (26 symbols) with Crockford's check symbol (the value modulo 37, from `0-9A-Z*~$=U`), read back case-insensitively with `I` and `L` as 1 and `O` as 0; in Phase 1 the reader of a root with no stored state is the explicit re-trust of FS-81 (`--retrust`, which asks for the passphrase or the sheet and takes the writer lock). |
| v0.39 | 2026-12-03 | From the embedded event queue item (M1): **no byte of any structure changed** (normative text changed). A queue that opens removes an older replay mark only after a newer one of that sender verifies, and an explicit open past a mark that does not verify falls back to the newest older mark that verifies instead of starting the window afresh (FS-86). |
| v0.38 | 2026-12-03 | From the embedded event queue item (M1), review fixes: **no byte of any structure changed** (normative text added; TV-18 is still new in this branch and gains five cases and three changed `expect` values, written by the generator). Readings, each the safer side, are in FS-86: the MAC is checked over the keys that are there, so a missing field, a missing key -8 or one that is not 32 bytes is `Signature` where v0.37 said `Schema` (TV-18: "no MAC" and "a MAC of 31 bytes" now expect `Signature`; new cases for 33 bytes and for a missing field with no or a short MAC); the body cap of 2^20 bytes is a vector at its value (`Ok`) and one above (`Limit`); the queue's lock is an `flock` on the folder, not a `lock` file; the destructive job kinds are named (rotate, rewrap, gc-sweep, compact); open is bounded (`Full`); a damaged replay mark has one explicit way past it. |
| v0.37 | 2026-12-03 | From the embedded event queue item (M1): **no byte of any structure changed** (normative text added; TV-18 is new and no committed vector changed). Readings, each the safer side, are in FS-86: the order of the checks (preamble, document, MAC, fields, name, audience, expiry, replay) and that the MAC covers `preamble[0..16]` and the re-encoded map of keys -1 to -7; `issued_at` below `expires_at`, expiry from `expires_at` on and no check against `issued_at`; `seq` never wraps and 2^64 - 1 is never used; the payload is a map in clear and counts against the depth limit; unknown non-critical keys, `sig` included, are ignored and not under the MAC; the stages of a job file in the folder (`.chx`, `.taken`, `.done`, `.tmp`, and `lock`, FS-92), the newest acknowledged job of a sender as its replay mark (MAC-checked at open), at-least-once delivery with in-order acknowledgement, removal of refused jobs and the bounds. Vectors: TV-18 (77 `JobOpen`, 17 `JobAccept`, 3 `JobName` cases), written by the generator from this document with its own CBOR writer and keyed BLAKE3, and the fuzz target `job_open`. |
| v0.36 | 2026-12-03 | From the KEK rotation item (E7): **a reader rule added, no byte of any structure changed** (format 0 is a draft; no committed vector changed meaning). The sealed part's epoch set lists at most 64 epochs, `Limit` on read and on write (FS-90); TV-15 gains the cases of 64 epochs (`Ok`) and 65 (`Limit`), written by the generator (its `RootCaps` group cites FS-90, T-99 and M-51 too, which changes the committed file's text and no case), and the `root_open` fuzz target two seeds at the same edges. Normative text added, each the safer reading: a rotation is one commit that re-seals every tree, DEK wrap and pack-key wrap under the new epoch with a final check against the base trees, the epoch set after it, the retirement rule, the retained-root rule, what a restart does and how a commit that meets a rotation fails (FS-90, FS-89), the reader rule that skips the key file of a retired epoch unread (FS-47), and that a re-seal for a rotation drops the unknown keys of the index entries it moves (FS-90, as that rule says) and the final check compares each entry without them. |
| v0.35 | 2026-12-02 | From the local storage item, second pass: **no format change** (normative text changed, bytes did not; TV-15 and TV-20 gained cases and no committed vector changed meaning). Readings, each the safer side: only a share slot is replaced and only a shard is deleted by the local backend (FS-87: every file a root commits to is written once; FS-80: a root sequence is never reused), so a replace of a root, config, key file, device file or shard and a delete of anything else are refused with nothing written; a folder fsync that fails stops the local backend until the vault is opened again, and a put that finds its name taken fsyncs the folder before it says so (FS-87, fsyncgate); `device/tmp` holds the temporary files of a put (FS-92 tree); a state file that is there and unusable is `StateLost` for the read that offers the re-trust, whatever the damage (FS-81); the sweep walks every root from the oldest retained or marked root to the newest, so a signed `marked_at_seq` or `issued_at` never takes a root out of it, and it takes the clock of the caller (FS-91); a config, a device set and a certificate must be at the name that carries their own value (`NameMismatch`, FS-92), as a root already must. Vectors: TV-15 gains three `Downgrade` root cases (a minimum format below the config's, above the root's own format, a root that drops a feature bit of the config; an older format or suite is `UnsupportedFormat` or `UnsupportedSuite` of TV-17, since format 0 and suite 1 are the only values) and TV-20 gains `NameValue` (7 cases), the golden tiny vault (config, certificate, device set 1, epoch key file, root 1 and two shards, written by the generator from this document, with packs described by their pieces) and the crash of the put of root 2 on top of it. |
| v0.34 | 2026-12-02 | From the local storage item: **no format change** (normative text changed, bytes did not, and no committed vector changed). Readings, each the safer side: a put is a temporary file, fsync, a link that fails if the name exists, and a folder fsync (FS-87), a new fan-out folder fsyncs `shards/` too, and a delete makes no folder fsync (only garbage is deleted: a lost delete leaves a shard that the next mark lists); an uncached read drops the file's cached pages after the data was fsynced (FS-88); the device state's "enrolled device" is one that holds its device key file, a state update refuses a lower sequence, device set or config (`Rollback`), another root at a sequence (`Fork`) and a lower minimum format or fewer feature bits (`Downgrade`), and the only way past a lost state is an explicit re-trust (FS-81); a root file must be at the name of its own sequence (`NameMismatch`, FS-92); a sealed root part without `device_names` or `superseded_share_sets` is `Schema` (every writer writes both, an empty list as an empty array: TV-15); the sweep walks the retained roots, every root since the earliest due mark and the newest before any deletion, and a root that appears during the walks stops it (FS-91); a pack table with k above 1 and any feature this code does not know make the walk fail closed (FS-21). TV-15 is new (root sequences with the root caps, a revoked signer and a device set older than the config's minimum, and the device state file) and TV-20 is new in part: names, retention and the sweep; its golden vault and crash vectors are not built. |
| v0.33 | 2026-12-02 | From the key hierarchy item (E6), a maintainer decision: **no format change** (normative text changed, bytes did not). FS-39: a root rotation is a copy into a new vault (FS-23), with a new `vault_id` derived from the new master key as FS-02 says and every blob sealed again under it by E8; the open question of v0.31 is answered (threat model OQ-20). |
| v0.32 | 2026-12-02 | From the key hierarchy item (E6), second part: **no change to any committed byte or vector** (the sets TV-06, TV-08, TV-09, TV-14 and TV-16 are new, and every earlier vector is unchanged). Normative text added, each a reading that takes the safer side: keys no AAD covers are refused in the keyring, epoch, vault signing key and device key files (9.5); the four Argon2id presets, `init`'s calibration and the bounds and the per-slot parameter check of an unlock (FS-41); the Phase 1 rule for combining shares (FS-43); the retired-epoch check of a reader (FS-47); the choice of the certificate for each device (FS-76); the device set and config readings (FS-77). Traceability gains no row. The vector sets: TV-06 (46 cases), TV-08 (27 slot parses and 13 Argon2id openings, the latter slow), TV-09 (9), TV-14 (68) and TV-16 (43), written by the generator from this document (its own CBOR, RS1024, signature inputs, AADs and seals; Argon2id and Ed25519 from their audited crates), with runners that pin each group and its size. A reader now also checks the sealed `keyring_gen` against the last accepted root inside `VerifiedRoot::open` (FS-80), so it cannot reach the content without it; and the caps of v0.31 (256 device names, 64 superseded share sets) are seeds of the `root_open` fuzz target at their edges, not committed vectors: a vector for them belongs to TV-15 (roots), which the local storage item writes. |
| v0.31 | 2026-12-02 | From the key hierarchy item (E6), first part: **no change to any committed byte or vector.** Normative text added: passphrases are normalized to NFKC (FS-41); the recovery text's readings (FS-45); `keyring_gen` never decreases and `issued_at` is not compared (FS-80); device names (256) and superseded share sets (64) are capped, `Limit` on both sides, and what E7 must bound (FS-90); the reading of FS-39 step 2. The sealed part of a root that held more of either is refused by a reader now. Traceability gains no row. |
| v0.30 | 2026-12-02 | From the encrypt pipeline item (E4, E5), the last checks: **no format change** (normative text changed, bytes did not: no byte of any structure and no committed vector changes). FS-95 says what the cache of packs saves and what it never answers, in place of a pointer to a later part. |
| v0.29 | 2026-12-02 | From the encrypt pipeline item (E4, E5), part 7h: **no format change** (normative text changed, bytes did not: no byte of any structure and no committed vector changes, and every vector runner passes as before). FS-96 rules 7 and 8 change and the text that called a second signed manifest of one version garbage and allowed it (rule 8 of v0.19, its changelog row and the threat model) is withdrawn: a commit makes each `(object_id, object_version)` at most once, whatever paths lead to it (put, rename, `Remove`, a put through another path whose entry names the same object), and refuses a second put of a path whose file it made, before anything is sealed (FS-68: never two different manifests for one version); a committed entry is told from one made in the commit by the whole entry, never by object and version; each location key is unique in a pack by design, since two seals of one chunk are never made by one commit. FS-88 says what the final check of a folder change trusts now: it no longer takes the overlay's answer (v0.28 said it trusted the overlay's code for the edit and the check alike): a plain function of the commit's own changes, sharing no overlay code, evaluates every key the check compares, for every commit, and every path a put or a move made (and the folders above them) and, for each place a removal or move starts from, every key of the base below it and where each ends up, place after place (the first form walked only the first place, and stopped at a name that sorts beside a folder), read through batches of 64 entries; what it costs is stated. FS-87 gives the memory of a removal or rename of a folder as measured again (the old-node cache of an edit is 512 KiB of CBOR, and a cache of packs keeps a pack at the size of its bytes). FS-96 rule 7 says what it does not check (a base that already holds one object at two paths). Traceability gains no row. |
| v0.28 | 2026-12-02 | From the encrypt pipeline item (E4, E5), part 7g: **no format change** (normative text changed, bytes did not: no byte of any structure and no committed vector changes, and every vector runner passes as before). FS-87 no longer says that the memory of a removal or rename of a directory grows with its entries (v0.27 said about 1.2 KB and 3 KB each and gave the caller no bound): the commit keeps a few ranges of the base index and streams the changes, so what such a change holds follows the nodes it writes, with the measured figures and what is still open (R-27). FS-88 says what the final check reads the changes from when they are ranges (its own reader of the base, never what the edit returned) and what it trusts (the code that turns ranges into entries is the edit's and the check's alike; it is pinned by a reference model against a plain map and by seeded faults, one at a time, in each kind of change). FS-87 also names `pack_cache_bytes` (16 MiB for each of a commit's three caches of packs; it was 64 MiB for each). Traceability gains no row. |
| v0.27 | 2026-12-01 | From the encrypt pipeline item (E4, E5), part 7f: **no format change** (normative text changed, bytes did not: no byte of any structure and no committed vector changes, and every vector runner passes as before). FS-87 gains the limit on the pack table in bytes as one rule for readers and writers (the records at most 2^28 bytes in all, each counted by the length of its deterministic CBOR encoding, and the inline records of located refs at most 2^28 bytes, charged before each record or copy is kept; `Limit` for a reader, `PackTableFull` for a writer, tested at the limit and one byte past it), with the room it leaves for the layouts planned for E9 and the corrected figures of a record (209 bytes with one shard ID in small numbers, 221 at the widest numbers, 34 more for each further ID, 8,860 at the widest; about 270 bytes held in memory with one ID, where earlier text gave 270 as an encoded size). FS-87 also says what the bound of `max_changes` counts after the part: the changes given and the folders made for their paths (each counted before it is kept), and that the entries a removal or rename of a directory expands to are not limited (the earlier text of v0.26 counted them against `max_changes`, which refused a rename of more than 65,535 entries and a removal of more than 131,071 that worked before; a rename of a directory is atomic, so no limit may refuse one that works, and the memory of these two changes grows with the entries, with the measured bytes for each). 2.1 has the corrected figures. FS-58's cache of verified nodes is unchanged; what a node cache may lock is not a format rule and is in the threat model (T-31). |
| v0.26 | 2026-12-01 | From the encrypt pipeline item (E4, E5), part 7e: **no format change** (normative text changed, bytes did not: no byte of any structure and no committed vector changes, and every vector runner passes as before). FS-58 gains the reading of a cache of verified nodes (the key, what is checked again on every hit, what a hit returns when the store has changed, what may not use it), FS-72 says a lookup in a kept node changes no answer, FS-87 says what a commit holds (a DEK held wrapped, one chunker window, the named limits `max_changes` and `pack_records` and the reader's `MAX_PACK_RECORDS`, each with its exact error), FS-88 says the final check reads through caches made for it that start empty and that the read-back, `verify_trees` and a scrub use none, and FS-91 changes in three ways: the sweep's second check is now a MUST (a complete verified walk of every retained root, snapshot and window and every root since the mark, for each candidate immediately before its shard is deleted and under the lock that keeps commits out, any error meaning nothing is deleted; the commit's rule alone is not enough and its limit is stated exactly), the marking step MUST never write a list longer than `candidate_entries` (what does not fit waits for a later mark; a vault whose root lists more recovers by a marking commit that drops the list), and a lookup in the location tree has three answers that stay three (an error is never "safe"; not found is safe only for a blob this commit stored itself). The reading of a rename of a file put in the same commit is stated (it works under every gate: its manifest lies in a new pack). 2.1 gives the measured costs of reads and commits of part 7e and withdraws the earlier figures of a read (at most 0.15 ms a chunk, a fifth of a read): they came from vaults of at most 200 files. Corrections of the part (normative text, no byte of any structure and no vector changes): the changes a commit may hold are counted with what a removal or rename of a directory expands to (withdrawn in v0.27: those entries are not counted), and the packs a pack table may list are checked before the pack that would pass the limit is stored (FS-87, "What a commit holds"). Traceability (21.2) gains T-31. |
| v0.25 | 2026-12-01 | From the encrypt pipeline item (E4, E5), part 7d4: **format change** (format 0 is a draft, FS-24; drafts before v0.25 cannot read what this writes: a pack header or location tree that lists a kind 0x08 key is `Schema` to them). Kind 0x08, the GC-candidate node, is allowed in a meta `loc_key` (10.5), in meta pack headers (FS-60) and as a leaf of the location tree, and nowhere else: 0x07 and unknown kinds stay refused, a 49-byte key never starts with it, a data pack does not list it, and it means nothing as the first key of a child of another tree (each tree asks for its own kind, so a header that lists a node under another kind is `Binding`). 10.5 gains the candidate entry `[shard_id, marked_at_seq, marked_at_time]` with the range of each field (a zero shard ID or sequence is `ZeroValue`, the time is any `uint`, an array of another length is `Schema`), its tree (sorted by the bytes of `shard_id`, strictly, reached by `ref`s, split by FS-95 under the key of kind 0x08) and 14.1 says how `gc_candidates` is found (absent or a count of 0: none and nothing read; else through the location tree and the pack table like the index, every check of the other trees, a bound on the entries before anything is read, `Limit`, and a count that is not the entries' `Merkle`). Why a candidate node cannot be taken for another kind (and the reverse): 10.4 seals kind 0x08 under `K_loc_e`, the location tree's key, so the key does not separate them; the AAD of FS-57 carries the kind byte, and CX-AEAD commits to key, nonce and AAD, so a node sealed as 0x08 does not open as 0x05 (`Decrypt`) and the reverse, a reader asks for the kind its tree has, and `K_split_e` differs by kind (FS-95 item 6): tests open a node under every other kind and refuse it. FS-91 replaces the reading of v0.23 (no node kept, no chunk reused while any candidate is named) by the exact rule: a commit that carries the base root's list over reads it and keeps a node, reuses a chunk or keeps a manifest only if its pack has no candidate shard, writes the trees that would keep such a node whole, and refuses a rename of a file whose manifest pack has one (`Candidate`); the safe rule stays for every case it does not cover (the list changes or is not the base's); what stays unchecked (kept subtrees, files the commit does not touch) and who checks it (the sweep) are stated. **Committed vectors changed:** TV-10 (`StructureParse` 164 to 190: a location entry with a kind 0x08 key is `Ok`, one of kind 0x09 and a 49-byte key that starts 0x08 are `Schema` (before, kind 0x08 was pinned `Schema`), and 24 cases of the candidate entry: every range, type and number of fields, the order in which two faults are found and the non-canonical forms; `NodeParse` 71 to 82: candidate leaves and nodes, entries out of order or repeated, a child that is a short ref, 4,096 and 4,097 entries; `Split` 19 to 23: the candidate tree under the key of kind 0x08; the new group `Edit`, 8 cases of a candidate tree after an edit, whose widths come from the rule applied to the entries that are left (FS-95 item 9)), TV-11 (`PackHeaderOpen` 88 to 92: a meta pack lists a 0x08 key; a data pack, a 49-byte key and kind 0x09 refuse it) and the new TV-22. TV-10 had reached 1,037,013 bytes of the 1 MiB hygiene limit, so its groups `TreeRead`, `PackResolve`, `InlineRecord` and `LocatedTree` moved to TV-22 (`tv-22-table-reads.json`, the same cases and the same seed: a script that compares the cases of TV-10 before with TV-10 and TV-22 after, by content, finds all 352 and none changed), and TV-22 gains 14 `TreeRead` cases of the candidate tree (sealed nodes of kind 0x08 read through the tree code: a leaf, a lookup, a count of 0, two levels, a wrong root count or level, a node sealed as kind 0x05 (the same key, another kind byte) or 0x04 or under another epoch (`Decrypt`), a wrong hash (`Binding`, before the seal), an epoch the reader holds no key for, entries out of order, a sequence of 0). 20.3 and 20.4 gain the TV-22 row and the candidate rows; the fuzz targets `table_structure` (the candidate entry), `tree_node` (kind 0x08), `tree_read` (a second tree, cut by size alone) and the new `candidate_read` (the candidate reader on a store whose shards are edited) are seeded from them. FS-88 states the proof that the new tree is the base tree with the changes applied (every entry of a new leaf is the commit's change under its key or the base tree's entry, a change that removes a key refuses the entry) and what it still cannot catch (the bytes of a node it kept); FS-90 names the candidate tree in the re-seal; FS-91 says that a list the commit did not write is read before it is signed and that writing one is test-only until the local storage item; no byte of any other structure changes.
| v0.24 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7d3: **no format change** (no byte of any structure, no vector and no reader behaviour changes). FS-95 item 9 is corrected where part 7d2's text was wrong or incomplete: the outcome of an edit is *unchanged* only if the new tree is the old tree (the same root reference, level and count), a whole level that is one old node that came out the same is the old root at the old root's level and the new root below it (with the rule for a node with one child), a change that changes nothing is dropped before any region starts, and an edit that meets a node of another epoch below its root rebuilds the tree whole: the sentence that said such a node is refused is removed, and the nodes the failed attempt stored are recorded exactly and are not expected by the final check, nor are their location entries written. FS-88's final check is completed: it compares every change the commit gave to the four tree edits, as it went in and apart from what the edits returned, with the new trees (each entry whole, each removed entry gone), compares each new root's count with the count the base root's count and the changes give (a key counts as added or removed only if a lookup in the verified base tree says so, with checked arithmetic), accepts a root that is not new and not the base root only as a kept lower node that is exactly a node of the verified base tree in the active epoch (the location tree's record against the new pack table), reads a kept node under a tighter upper bound down its whole right edge, and says what it cannot catch (an entry changed in place that no change names, and the bytes of a kept node, which `verify_trees` in a scrub and the tests read). Traceability (21.1, 21.2) gains FS-88 and FS-95 for M-40 and T-86. Why a node reached twice needs no check of its own: the first keys of the children of a node strictly increase, every node is read against its parent's first key and upper bound, and the ranges of two nodes of one level do not meet, so a node listed twice has a first key outside the second range (`Merkle`). |
| v0.23 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7d2 (partly landed): **no format change** (no byte of any structure, no vector and no reader behaviour changes). FS-95 item 9 says how an edit of a tree starts, ends and keeps nodes, as implemented (`crypthix_core::tree::edit`): the commit now edits the path index, the key table, the location tree and the pack table instead of rebuilding them, so a commit writes the nodes its changes touch and their paths to the root; the tree it makes is the tree of a build from nothing of the same content (the same cuts at every level). FS-91 reading: while the root names garbage-collection candidates a writer keeps no node of the base root's trees and reuses no chunk (the whole of each tree is written again), because the candidate tree cannot be read yet: its nodes (kind 0x08) have no location key (10.5 gives `loc_key` kinds 0x02 to 0x06 only, FS-60), so no tree of candidates can be located until a format change gives them one (the candidate count of the verified base root decides, and the root being written is checked too). The final check of FS-88 is narrowed and completed: it reads the nodes the commit wrote, every new file and every link from a new node to a kept one (reference, level, first key, count, upper bound, epoch, and for the location tree the pack record against the new pack table), and looks up every new location entry and pack record, instead of reading every node of every tree (`verify_trees` stays for scrub and tests). An edit that meets a node of another epoch below the root rebuilds the tree whole. Nothing in a location tree or pack table is removed by a commit (the growth, and what compaction must do, are in the backlog text). 2.1 gains the figures of the part 7d2 probe. |
| v0.22 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7d1: **format change** (format 0 is a draft, FS-24): tree nodes share packs. A located ref carries the pack record of its child's pack, whose hash exists only when the pack is final, so every node of the location tree and the pack table had a pack of its own of at least 256 KiB (one directory created in a vault of 2,000 files stored 26,387 KiB in 100 packs). New: the `short-ref` of 10.5, `{-1 ref, -3 offset, -4 length}`, a child of an inner node of the location tree or the pack table that lies in the pack its node was read from, resolved by the reader with the node's own resolved reference (never passed on in the short form), strictly before its node in the pack (`Layout` otherwise), `Schema` anywhere it has no meaning (a root, an index, key-table or GC-candidate node, a reader with no parent); FS-58 gains the short form, the writer's rule (a child short exactly when it lies in its parent's pack, the pack of the parent decided before the parent is sealed, a pack written before a parent in another pack is sealed), the rule for a node that moves (short becomes full when the parent leaves the child's pack) and what a rewrap of pack keys (FS-90, E7), a repair and k above 1 (E9) do with both forms; FS-59 says which blobs share a meta pack (manifests, index, key-table and location nodes; the pack table's nodes in packs of their own, since it lists every other pack and so not its own); FS-87 and FS-88 say that nothing in a pack depends on a later write and that the read-back checks the children inside the pack; FS-95 item 2 counts a located ref in its widest full form whichever form is written, so no cut depends on how packs were filled (the largest child of each tree is unchanged, the ordinary location child grows from 371 to 378 bytes; 4,096 of them still fit); 2.1 says what a backend learns now (two meta packs for a commit whose nodes fit one pack, whatever the depth, the class of the shared pack following total volume) and what still grows with the vault until part 7d2; items 7 to 9 of FS-95 are rewritten for it. No valid bytes of the key table, index, manifests or packs change; the root's tree references stay full located refs. **Committed vectors changed:** TV-10 gains the flags `ShortRef` and `SharedPack` (25 `NodeParse` cases, among them a leaf whose entry is a short ref, one `StructureParse`, five `LocatedTree` cases for the pack table and the location tree, with real packs, built by the generator from this text) and its `Split` cases count located refs at their widest; TV-21 gains a short child in an index node and a short ref as the root's reference (`Schema`); the fuzz target `tree_node` reads each node under a parent, and `table_load` reads a location tree whose root has short children in its own pack (the parent's CBOR edited and sealed again, the root's reference edited, swapped shards, a parent before or between its children). Readings: a child lies strictly before its node (the reader requires it, the writer always does it); a full ref to the node's own pack is not written and not special-cased, since its pack hash would have to contain itself and the read fails with `ShardHash`; the pack table's own packs are written after the table's records are taken, so they are not listed in it (v0.11). |
| v0.21 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7c, corrections: **no format change** (no byte of any structure and no reader behaviour changes; the rule of v0.20 is the same). Committed vectors gain cases: TV-04 a row for `K_split_e` of the GC-candidate tree (kind 0x08), so every kind of tree of FS-95 item 6 has one (30 derived-key rows); the `Split` groups of TV-10 (15 to 19 cases) and TV-21 (22 to 24) gain the flag `SplitMixed`, trees in which forced cuts (by count and by size, in the leaves and in the inner levels) fall between natural ones, so that the rule that a forced cut does not reset the count since the last candidate (FS-95 item 2) is pinned by the independent generator and an implementation that resets it fails (the earlier cases had either forced or natural cuts, never both). Text corrected: FS-95 item 5 no longer says that no node has one child (the tail of a level can, a chain along the right edge at most as long as the depth, and shrinking holds regardless); item 6 says that every holder of an epoch's keys derives the split key though a reader never uses it, with its measured cost; item 7 says that a changed value moves no natural boundary and the node count changes only where the size bound forces a cut, and states what an observer who can see whether one inserted name made a node split (the count or class of a commit's new meta packs) learns and what it can do with it; 2.1 says that one node per level is what the rule allows and part 7d will write, and that today every commit still rewrites every node. |
| v0.20 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7c: **format change** (format 0 is a draft, FS-24): the split rule of FS-95 rule 2 is replaced. The old rule filled every node left to right, so one inserted or removed entry moved the boundaries of every later node and a commit could never reuse an unchanged node. Now each level is cut at keyed content-defined boundaries: an item is a candidate with probability 1/32 by the first 8 bytes of `MAC(K_split_e, u8 level ‖ key)` (the key of the entry, or the first key of the child), a candidate ends its node if at least 16 items have passed since the previous candidate, and 4,096 items or 2,097,152 bytes still force a cut whatever the keys are; the same rule for all five trees and every level. New label `kdf/tree-split-key` (7.1, a `MacKey` of crypthix-crypto) and the derived key `K_split_e = KDF(KEK_e, -, kdf/tree-split-key, vault_id ‖ u32be(e) ‖ u8 kind)` (FS-38), one per tree and epoch, used only for the words; readers need no key and check no cut, so the byte format of nodes is unchanged and old nodes read. FS-95 gains: the proof that every level has at least 16 times fewer nodes (less one) whatever the keys and entries are, so the depth is at most 16 for any count below 2^64 and no level fails to shrink; what is certain (bounds, shrinking, locality given the stretches between natural cuts) and what is probable (that a stretch is short, which needs the words to be unpredictable); that a value change moves no boundary and a change of `r` consecutive items changes at most `⌈(r + 16) / 16⌉ + 2` nodes of a level; the cost of a KEK rotation (the first commit after it writes every node again, the same rebuild as E7's re-seal, FS-90); the measured sizes (one changed entry rewrites one node per level: 6.5 to 8.2 KB at 100 files, 27 to 64 KB at 1,000,000, where the old rule rewrote every node); and what part 7d needs to edit a tree (item 9). Section 2.1 states what a backend learns from node and pack counts. **Committed vectors changed:** TV-04 gains the four rows `K_split_e` (kinds 0x03 to 0x06) and the label; the `Split` groups of TV-10 (7 to 15 cases) and TV-21 (15 to 22) are regenerated by the generator's own implementation of the rule (its own HKDF and keyed BLAKE3 over the KEK, vault and epoch the cases name) and now cover natural cuts at the format's parameters and with small nodes, the minimum, candidates closer than the minimum, cuts forced by count and by size and inner levels; no other bytes change. The v0.15 reading that a re-seal is a rebuild is kept and extended to the keyed cuts. |
| v0.19 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7b, corrections: **no format change** (no byte, vector or reader changes). FS-96 rule 8: a put that changes the class of a path that holds a file is refused (`Path`) before any shard is written for it, and needs a `Remove` first, so no class change ends a committed object's history unseen; rule 7 no longer has the class exception; rule 8 also said that an unreferenced manifest of a version replaced in the same commit is garbage and that two manifests of one version are no conflict (withdrawn in v0.29: a commit never signs two manifests for one version, FS-68). Reading for FS-87: after the last data pack is written and read back, a writer writes the manifests and then the tree nodes as meta packs fill, and the root last; nothing is put before what it depends on in the sense that matters, since the root is what names every node and no earlier root names a new one, so a crash leaves only unreferenced packs. A node's children may sit in a later pack than the node (a pack is read back alone, so its parent nodes are not checked against their children there); the check of every link is the final read through the new root. |
| v0.18 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7b: **no format change** (no byte, vector or reader behaviour changes). FS-96 rule 7 is replaced: a put of a path continues the version the path held before the commit (version + 1, chained to the committed manifest) instead of starting a new object at version 1, so two puts of a file that exists in the base no longer drop its history; and the new rule 8: a previous version of the same class that is missing, does not verify or was signed by a device that is not among the signers given fails the commit with that error before any shard is written (before, the file silently became a new object with no chain); replacing a file on purpose is a `Remove` and then a put, and a change of class is explicit by itself. The rule 8 of the earlier text is now rule 9. The v0.17 reading that a previous version that does not verify is not continued is withdrawn. |
| v0.17 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7, corrections: **no format change** (no byte of any structure, no vector and no reader behaviour changes; the committed vectors stay). The rule on chunk lengths that v0.16 recorded only in its changelog row is now normative text: FS-67 says a reader checks every `plain_len` (at most 2^20, `Decompress`) and `ct_len` (78 to 1,081,416, `Truncated` below and `Limit` above) of the whole chunk list when it opens a manifest, before it fetches, decrypts or allocates for any chunk, and compares a pack entry's length with `ct_len` before it copies the blob (`Binding`); the limits table of FS-11 and the error table (`Limit`, `Truncated`, `Decompress`) cite it. FS-96 gains rule 7 (a path put more than once in one commit is one new object at version 1 with the last content) and its rule 6 now says what is true: the changes that a writer can see are wrong are refused as they are applied, before any shard is written for them. Traceability (21.1, 21.2) gains FS-67 and FS-96 where they apply (M-45, M-40, T-39, T-83, T-86). Readings for the writer: a previous version that does not verify (a failed check, or not found in the store) is not continued, so the file becomes a new object with no chain to it and nothing reused, while a failing backend or memory fails the commit and is never hidden as "nothing to reuse" (FS-68 is kept: a chain never runs through a manifest that did not verify); no chunk of an earlier version is reused while the root names garbage-collection candidates, since a writer that reuses a blob whose pack is a candidate MUST first remove the candidate in its commit (FS-91) and this crate does not read or change candidates yet (the local storage item adds the sweep and lifts this). |
| v0.16 | 2026-11-30 | From the encrypt pipeline item (E4, E5), part 7 (the write and read path): **new rule FS-96**, the writer's rules for parent directories, files with entries below them, and the removal and renaming of directories (which v0.13 left open): every ancestor of an entry is an explicit directory, no entry lies below a file or link, a directory is removed only with everything below it, a rename is removal plus the same entries elsewhere, writers refuse a change that breaks them (`Path`) and create missing parents, readers check nothing. **No format change:** no byte of any structure, no vector and no reader behaviour changes, so no vector file is regenerated and no fuzz target changes; the committed vectors of TV-21 are the readers', and several of them list entries without parents, which stay valid. The text of FS-73 and of 10.1 that said a blob is outside a pack "until packs land" is now true as written: the write path stores every blob in a pack. Readings written down for the write path. FS-87: the order is exact for a commit: data packs, then the manifests and nodes of the index and key table in meta packs, then the location tree and the pack table, each node in a pack of its own because a parent's located ref carries its child's final pack record (a pack-table node's pack is not itself in the pack table, a location node's is); the root last with `IfAbsent`. A data pack is read back at once, while the plaintext it holds is still in memory, which is earlier than the diagram's single read-back step and is not weaker. FS-88: the read-back of a pack goes through `PackReader` (the pack-key wrap, shard hash, pack hash, header, entry) with an uncached read and a cache made for that one pack, then opens every blob (a data blob with FS-56, a meta blob with its epoch key and a comparison with the CBOR that was sealed, a manifest with its signature and a comparison with the manifest written); after all packs the new trees are read from the store as a reader would, every node and every new file whole with `plaintext_mac`; only then is the root sealed and put. A put answered `AlreadyExists` for a shard is read back like a new one; for the root it is a success only if the file read is the writer's own bytes, else a lost race; a root put that failed is resolved the same way, by reading the root. Chunk reuse (FS-55): a keyed ID is looked up in this version's new blobs and in the previous version's chunk list of the same object, DEK and class, and a hit from the previous version is used only if its blob reads back uncached with the length and hash of the manifest and opens to the chunk being written. The rule on chunk lengths is decided at first use, not in the manifest parser: every `plain_len` over 2^20 is `Decompress`, a `ct_len` over 1,081,416 (the largest padded inner plaintext and the seal) is `Limit` and under 78 `Truncated`, all checked for the whole chunk list when a read opens the manifest, before any chunk is fetched; every valid manifest stays valid and no vector changes. A mismatch of `plaintext_mac` after a full read is `Signature` (a MAC that is invalid). Open: ranged reads are not part of format 0 and are not provided.
| v0.15 | 2026-11-29 | From the encrypt pipeline item (E4, E5), part 5b: every tree node is bounded by its encoded size, fixing it. **Format change** (format 0 is a draft, FS-24): a node took at most 4,096 entries whatever their size, but a valid index entry takes up to 9,229 bytes and a pack-table or location child up to 9,016, so 4,096 long paths made a node of about 17 MiB, over the 16 MiB of a CBOR document and of one pack, and every later build, rebuild and commit failed with `Limit`: anyone who can create files could stop all commits. New rule FS-95: the CBOR of a node is at most 2,097,152 bytes (2^21) for all five trees, with 4,096 entries; a node takes the next entry or child unless it would then pass either, counted exactly with the array head, and the same rule fills the inner levels, so a node always holds at least 227 of the largest items and 16 levels hold more than any count; the unknown keys 0 to 4,095 of an index entry take at most 1,024 bytes, the same on read and write (the other structures drop unknown keys on rewrite); readers check the size after `blob_hash` and before the seal, and from the length before the CBOR; `Limit` for all of them. Why 2^21: one eighth of a pack, 4,096 ordinary entries of every table fit (the most 1,544,199 bytes), the largest item is 9,229 bytes so a node holds two with a wide margin, and a lookup or listing holds at most 16 nodes of 2 MiB plaintext (32 MiB, a few times that with the sealed and decoded copies), where a node could be 16 MiB. Readings: a reader does not require full nodes; the grouping of inner nodes follows the references as written, whose widths vary with the epoch and a located ref's record, so a re-seal under another epoch must rebuild through the rule (E7); an entry that does not fit a node alone is `Limit` and cannot happen to a valid one. **Committed vectors changed:** TV-10 and TV-21 gain the `Split` group (7 and 13 cases written from the rule by the generator, which implements it again: leaves cut by size and by count, an inner level cut by size at a small bound where two of the largest records and located refs fill a node, nodes of exactly the bound and one byte less, with the array head that grows at 24 items, and an entry that does not fit), `NodeParse` cases for a node of exactly 2,097,152 bytes and one byte more (a leaf and an inner node, padded with an unknown key 1 that is not written out), `StructureParse` the largest located ref, and TV-21 `EntryParse` the cap at 1,024 and 1,025 bytes, dropped keys that do not count, the cap before a bad path and the largest valid entry; after review, `SealedSize` cases in TV-10 `TreeRead` and TV-21 `IndexTree` (a sealed node of exactly 2,097,224 bytes with its hash reaches the seal and is `Decrypt`, one byte more and a whole pack are `Limit`, and with a wrong hash both are `Binding`: the order of FS-95 item 4), two of the largest entries and children of each of the three tables as `NodeParse` cases, and two TV-21 `Split` cases with the longest paths; no valid bytes of other sets change. The sizes of other count-limited parts of the signed root (epoch set, device names, superseded share sets) are not bounded by this rule: see the threat model, T-98. |
| v0.14 | 2026-11-29 | From the encrypt pipeline item (E4, E5), fifth part: the signed vault root of 14.1 in `crypthix-core` (`root`), with every check of FS-77 to FS-80 in the order of FS-79, and a fuzz target `root_open` seeded by hand-written roots. No valid bytes of another structure change; no vector file is added or changed (TV-14 and TV-15 come with the key hierarchy and the local backend; one root is pinned byte for byte in a unit test, computed by a separate program from the spec). **Format change:** the sealed `key_table`, `location`, `pack_table` and `gc_candidates` roots carry the level of their root node like `index` does, `{-1 ref, -2 level, -3 count}` (the table listed `{ref, count}`): FS-72 says the root commits to the root node's ref, level and total count, and the one tree reader of part 3 takes a root with its level; the node's own level is bound by its hash, so the field adds no trust but lets the reader check it before reading. Readings written down. Clear fields (14.1): all of -1 to -13 are required; `prev_root_hash` is `null` exactly at `root_seq` 1 (a `null` above 1, or a hash at 1, is `Schema`, FS-10); `format_version`, `min_format_version` and `suite_id` are `uint .size 2` (`Schema` above 65,535); the pair fields are arrays of exactly two items; zero IDs, hashes and counters are `ZeroValue` (FS-03, FS-04); `issued_at` has no rule of its own; key 1 (`expires_at`, Phase 4) and any other unknown non-critical key is ignored for meaning and stays signed, an unknown critical key is `UnknownCritical`, GREASE keys of either sign are ignored (FS-20, FS-22); roots are written fresh at every commit, so nothing is carried over. The chain hash `H(hash/root-chain, root file)` is over the whole file, preamble included. FS-79, in code: step 1 reads the preamble in the order of FS-07, then the file type (`NameMismatch` for another type, FS-06), the config's format and suite against the preamble's (`Downgrade`, FS-17), the config's own `incompat` bits (`Feature`) and the envelope `[body, signer, sig]`; the root's own format, suite, minimum format and bits are in the signed body, which FS-13 says is decoded only after its signature, so they are checked right after the decode, before the binding of step 3, and not before step 2. Step 2 finds the certificate by the signer's key ID in constant time (`CertChain` if there is none, if it is of another vault or lacks `sign-root`), then checks the signature over the raw body with `sig/root` and the preamble `[0..16]` (`Signature`). Step 3 decodes (`NonCanonical`, `Schema`, `ZeroValue`, `UnknownCritical`, first failing key in key order), then `UnsupportedFormat` and `UnsupportedSuite` for an unknown code, `Downgrade` for a format or suite other than the config's, a `min_format_version` below the config's or above the root's own `format_version` (FS-18), `Feature` for an unknown `incompat` bit and `Downgrade` for a root that lacks a bit of the config (FS-21; the same error as a bit missing from `features_seen`, FS-81), then `Binding` for a `vault_id`, signer device or certificate hash other than the certificate's. Step 4: `Binding` for another `config_hash`, another device set (hash, sequence or vault), then `Rollback` for a `device_set_seq` below the config's `min_device_set`, `Binding` for another set at exactly that sequence (the config pins `{seq, hash}`), then the signer in the set (`CertChain` if absent or if the set names another certificate hash, `Revoked` if revoked, which is checked before the hash), then `Binding` for another active epoch or epoch file hash (the key file is an input from E6). Step 5 is the pure check against the last accepted root, which is either nothing or `{root_seq, root_hash, min_format_version, device_set_seq, features_seen}`, in this order: a lower sequence is `Rollback`; the same sequence is `Same` when the hash is the accepted root's and `Fork` when not (FS-80); a lower `device_set_seq` is `Rollback` (FS-77); a lower `min_format_version` or a feature bit missing from the bits seen is `Downgrade` (FS-18, FS-81); the next sequence must name the accepted root's hash in `prev_root_hash` (`Fork`: a history that is not the one this device accepted); a higher sequence is `Gap { skipped }`, which cannot check the chain through the roots it skipped, so the link stays unchecked until a caller fetches them and checks each (`AcceptedRoot::check_successor`). A device with no state is its own case (`Nothing`, never a sequence of 0, the go-tuf flaw of CVE-2022-29173): it accepts any validly signed root, `Start` at sequence 1 and `Unanchored` above (format spec 2.2). A writer, which takes the previous root as `Predecessor::After(&AcceptedRoot)` (or `Predecessor::First`, for `init` only, so a caller that lost its state cannot start a second chain by passing nothing), sets `root_seq` and `prev_root_hash` itself, refuses an unknown `ro_compat` or `incompat` bit in the config or the draft (`Feature`, FS-21) and reads its own file back through every check above, so it never writes what a reader rejects. Step 6: the active epoch must be the one the clear fields name (`MissingKey`, `Binding` for another file hash), `K_root_s` is derived from `KEK_active` with `vault_id ‖ u64be(root_seq)`, the seal's AAD is `aad/root-seal ‖ fmt ‖ suite ‖ vault_id ‖ u64be(root_seq)`, so a sealed part of another sequence is `Decrypt` (T-43); the plaintext is read in this order: the CBOR item (its encoding and limits), the padding, the schema. The padding rule: the plaintext is the item followed by zero bytes, its total length exactly `padme(length of the item)` (FS-78; FS-54's 6 header bytes are the data blob's, not the root's), else `Padding`. Sealed keys: -1 to -6 are required, -7 `gc_candidates` is optional, 1 `device_names` and 5 `superseded_share_sets` are required and empty arrays when empty; keys 2 (`log_head`) and 3 (`snapshot_set`) are present only with `ro_compat` bit 0 and 1 (`Schema` if present without), their contents and key 4 (`counter_anchors`) belong to later phases and are ignored like any unknown non-critical key; `epoch_set` entries are strictly increasing by epoch (`Schema`) with a state of 1 to 5 (`Schema`), and must list the active epoch in state 1 with the file hash of the clear fields and no other epoch in state 1 (`Binding`); `device_names` are strictly increasing by `device_id` (`Schema`), names are text under FS-10 and have no other limit than the 1 MiB of the file; `keyring_gen` is a counter of at most 32 bits; a tree root's reference must carry an epoch (`Schema`) and its level is at most 15 (`Limit`). Open: the format spec does not say whether `keyring_gen` may fall between roots, or what a root's `issued_at` must be relative to the clock or to the previous root; readers enforce neither. **Review readings.** (1) The sealed map is read in the byte order of its encoded keys, 1, 2, 3 and 5 (0x01 to 0x05) before -1 to -7 (0x20 to 0x26), so of two failures the earlier item decides (FS-93): a zero `device_id` in key 1 is `ZeroValue` even when the index root of key -1 has level 16. (2) A key ID that matches two certificates in the inputs is `CertChain`, in the reader and the writer: FS-76 asks for the newest `cert_seq`, which the key hierarchy picks, and a stale certificate listed first must not shadow a newer one, so no choice is made between them. (3) `verify` takes the config that `parse` was given, and any other is `Binding`, so the format and suite of the preamble (FS-17) and the root's body are held to one config. (4) `check_successor`: `Fork` for another root at the accepted sequence or a `prev_root_hash` that is not the accepted hash, `Rollback` for a lower sequence and for the accepted root itself (it is not newer), `Binding` for a root that skips some (its link to the accepted root is what is missing; a newer root is no rollback). (5) Only the active epoch's file hash is an input of `open`; the file hash that the root commits to for any other listed epoch is checked by `OpenedRoot::check_epoch_file` (`MissingKey` for an epoch not listed, `Binding` for another hash), which a caller must use before reading that epoch's key file (FS-78). (6) A writer's body is the sealed part (a Padmé length, 72 bytes more) in an envelope, so near 1 MiB it grows in steps of 16 KiB and cannot land on the cap itself: the largest step under it is written and the next is `Limit`; the reader's cap is exact. (7) The generator's `root-file-one` seed, a root with a real seal made by the generator's own code, is opened in a unit test of `crypthix-core`, which pins `K_root_s`, the AAD, the Padmé length and the layout of the sealed map against an independent reading. **For TV-15:** the set must carry the four tree roots with their `level` (`{-1 ref, -2 level, -3 count}`), since no committed vector pins that change yet. |
| v0.13 | 2026-11-29 | From the encrypt pipeline item (E4, E5), fourth part: the path index tree, its leaf entries and their lookups in `crypthix-core`, and the rest of TV-21, generated by code written from this document: the groups `EntryParse`, `NodeParse`, `IndexTree`, `ManifestCheck` and `RootParse` join `Path`; the limits of a tree are at their value and one above (a node of 4,096 and 4,097 entries or children, a first key of 4,096 and 4,097 bytes, a tree of 16 levels with a root of level 15 and one of level 16), the `index` field of the root has its own group (level 15 `Ok`, 16 and 256 `Limit`, no epoch `Schema`) and an entry that is rewritten has vectors for the unknown keys it keeps (0 to 4,095) and drops (4,096 and above, a negative GREASE key: it is not in the range FS-20 says to copy). No valid bytes of another set change. **Committed vectors changed:** the flags of the `Path` group of TV-21 cited T-59 (metadata leaks) and M-39 for the path rules of FS-71; ambiguous paths are a matter of T-83 (and M-37, canonical encoding), so they now cite T-83 and M-37; the file also gains a `seed` in its header, since the tree groups draw their keys and IDs. The vectors found one defect in code that had landed, now fixed: a lookup of a key below the first child's first key returned "not found" from the parent's claim without reading the child; a miss is now shown by reading the leaf that would hold the key (`Merkle` if its first key, count or order is wrong). Readings written down. Entry (FS-73): the first key in key order that breaks a rule decides (FS-93): a path that breaks FS-71 (a byte string; a text string is `Schema`) is `Path` and is checked before the kind; a kind outside 1 to 3 is `Schema`; `object_id`, `object_version`, `manifest_ref` and `class` are required for a file and absent (never null) for the other kinds, and `symlink_target` is required for a symlink and absent for the others (`Schema`); an all-zero `object_id` or an `object_version` of 0 is `ZeroValue` (FS-03, FS-04); a `class` over 1 or a `symlink_target` over 4,096 bytes is `Schema` (a wrong size, FS-10); the `manifest_ref` is read as in 10.5; an unknown critical key is `UnknownCritical`, an unknown non-critical or GREASE key is ignored for meaning and kept, so an entry that is rewritten (`rebuild_index` reads and re-encodes the entries it carries over) keeps every such key from 0 to 4,095 byte for byte, and one of 4,096 or more is dropped (FS-20). A symlink target is stored data: it may be empty, absolute, hold `..` or NUL; no rule of FS-71 applies to it and nothing resolves or follows it. Paths: FS-71 is applied to every path that is written or read, which includes a child's first key in an inner node (`Path`, checked as soon as the key is read, before the child's reference and count), the path of a lookup, and the directory of a listing or walk. Nodes and root: index nodes are meta blobs of kind 0x03 sealed under `K_idx_e`; the `index` field of the signed root (14.1) is `{-1 ref, -2 level, -3 leaf_count}`, the `ref` carries the epoch that seals the root node (`Schema` if it does not) and `level` is at most 15 (`Limit`); an empty index is one empty leaf, level 0, count 0. File entry against its manifest: after the manifest is opened, the entry's `object_id`, `manifest_ref.dek_id`, `object_version` and `class` must equal the manifest's, and the `manifest_ref`'s `blob_id` and `blob_hash` the blob it was read from (`Binding`, FS-65, FS-73; the vault ID is bound by the manifest's AAD). Order and listings: paths are compared as bytes, so `-` and `.` sort before `/` and `0` after it: `a`, `a-b`, `a.txt`, `a/b`, `a/b-x`, `a/b/c`, `a/c`, `a0`; everything below a directory `d` is the run of keys from `d/` up to, not including, `d0`, but the direct children of `d` are not a run, so a listing reads the tree in order and jumps past the run of each child that has entries below it. **Open question, safe reading:** FS-72 and FS-73 do not say whether a parent directory must have an entry, or whether a file may have entries below it (`f` and `f/g`). Readers do not enforce either (no format rule is invented, so no index is refused for it); a listing shows a directory that has entries below it and none of its own as an implied child, and a walk shows everything below a path, so nothing is hidden. The builders of this crate (`build_index`, `rebuild_index`) take any paths that pass FS-71 and check no parent, so an index with a missing parent, or a file with entries below it, can be built and is read; whether writers MUST write the entry of every parent and never make a file the parent of another (and whether `rename`, `remove` of a directory and an ordinary file at a directory's path are one rule) is to be decided with the write path (part 7) and the FUSE mount (A1), before the format freezes. Memory: a lookup, listing or walk holds the nodes of one path through the tree, at most 16, and a node is bounded only by the 16 MiB of FS-11 (4,096 entries of up to 4,096 bytes of path and as much target), so the bound is 16 nodes and not a small size; part 7's caching must count bytes. Vectors: a source that does not hold a node is reported apart (`NotFound`, as for TV-10) and has no vector. |
| v0.12 | 2026-11-29 | From the encrypt pipeline item (E4, E5), third part, after review: TV-10 gains the group `LocatedTree` (ten cases) that reads a location tree and a pack table end to end through located refs and real packs, which the vectors gave only through single blobs before: a blob found through a located ref that agrees with the pack table, a blob in a second pack, a blob the tree does not list (`MissingKey`), a table whose record of the pack differs from the located ref's (`Binding`), a table that does not list the pack (`MissingKey`), a located ref whose reference has no epoch (`Schema`, decided when the node is read), a located ref whose offset is not the header's (`Binding`), a pack table whose nodes are reached through located refs, two located refs of one tree that disagree about the pack that holds their nodes (`Binding`) and a pack table that lists the pack of its own nodes with another record (`Binding`). No rule changes and no other vector changes; the matrix of 20.4 lists every error TV-10 expects. A tree's `len` and `is_empty` return the root reference's count, which is checked against the root node only when a node is read. |
| v0.11 | 2026-11-29 | From the encrypt pipeline item (E4, E5), third part: the storage tables, references and their trees of 10.5 in `crypthix-core`, and the vector set TV-10, generated by code written from this document. No valid bytes change. Readings written down. Structures: every range of the CDDL is checked, and the first failing key in key order decides (FS-93): `size_class` outside 18 to 24, `k` outside 1 to 255, `m` outside 0 to 254, `pack_kind` outside 1 to 2 and an epoch over 32 bits are `Schema`; `pack_seq` of 0 and an epoch of 0 are `ZeroValue` (FS-04: `pack_seq` is a counter from 1); `k + m` over 255, or a `shard_ids` list that does not hold exactly `k + m` IDs, is `Layout`, decided from the head of the list before an ID is read; a pack record, `ref`, `located-ref`, `manifest-ref` and leaf entry ignore unknown non-critical and GREASE keys, refuse an unknown critical one (`UnknownCritical`), and a writer that re-seals a node drops them (FS-90); the `epoch` of a `ref` is required where it names a tree node (absent: `Schema`); a `located-ref` whose blob is under 72 bytes, or whose offset and length overflow or end past `2^size_class − 4 − 4,096`, is `Layout`; a location key of kind 0x08 is not a leaf of the location tree (`Schema`) until GC candidates are built. Trees: the key table is sorted by `object_id ‖ dek_id`, the location tree by the bytes of `loc_key`, the pack table by `u64be(pack_seq)`; the empty tree is one empty leaf, level 0, count 0; a tree is at most 16 levels deep, so the root's level is at most 15, and a root of level 16 or more is `Limit` before anything is read; a node with more than 4,096 entries or children is `Limit`, decided from the head of its array before an item is read; a node of another level than its parent's minus one, keys that do not strictly increase (a repeat as much as a swap, within a node and among children), a child with no entry or more than `4,096^(level + 1)` below it, child counts that overflow 64 bits, a child count, first key or key range that is not what the child holds (no key of a child reaches the next child's first key, so one node listed under two parents repeats keys), an inner node without children and a root count that is not the total are `Merkle` (FS-72); `blob_hash` is checked before the blob is decrypted (`Binding`), a node whose epoch the reader holds no key for is `MissingKey` before the source is asked, a node sealed as another kind of meta blob or under another epoch is `Decrypt`; a reader does not require every node but the last of a level to be full, only a writer does, so the same content gives the same nodes. Cross-checks (FS-58): the pack header must name the pack and kind of the record (`Binding`), list the blob's `loc_key` exactly once (`Binding` for none or two), and at the offset and length of a located ref (`Binding`); a located ref's inline pack record must equal the pack table's record for that pack (`Binding`; a pack the table does not list is `MissingKey`); two located refs of one tree that disagree about a pack are `Binding`; the pack that holds the pack table's own nodes need not be listed in it, since its record would hold the hash of the pack that holds it; `pack_id` twice in the pack table is `Binding` and a `pack_seq` that does not strictly increase is `Merkle`; a record with k above 1 or m above 0 is `Layout` for a Phase 1 reader. Keys: a lookup that misses is `MissingKey` and never a stand-in key (FS-30): a DEK by object and DEK ID, a blob in the location tree, a pack in the pack table, an epoch the reader holds no key for; a DEK wrap and a pack-key wrap are bound as section 9.7 says and a wrap of another label does not open (`Decrypt`, FS-50); an all-zero salt is `ZeroValue` when written and when read. A shard or blob that the source does not hold is not a format error: it is reported apart (`NotFound`), so it never looks like tampering. |
| v0.10 | 2026-11-29 | From the encrypt pipeline item (E4, E5), second part: the vector sets TV-11 (packs and pack headers), TV-12 for k = 1 and m = 0 (shards), TV-13 (manifests and the Merkle tree) and the path rules of TV-21 are generated, each computed by the generator's own code from this document (the Ed25519 signatures of TV-13 are `ed25519-dalek`'s, deterministic per RFC 8032, which both deny files now allow the generator to use), and the fuzz targets `pack_header`, `shard_open`, `manifest_open` and `index_path` are seeded from them. The vectors fixed two readings in `crypthix-core`, and no valid bytes change. FS-60: the header plaintext is one CBOR item followed by zero bytes, so the item is decoded first and only then is the rest required to be zero; a blob length whose encoding ends in zero bytes (256, 65,536, 2^24) is part of the item, not padding, and an entry of 2^24 bytes is `Layout`, not a decoding error. FS-04: a manifest `object_version` of 0 is `ZeroValue`, not `Schema` (a `chunk_count` that does not fit 32 bits stays `Schema`). Readings written down: a `loc_key` whose length does not fit the pack's kind (33 bytes in a data pack, 49 in a meta pack) or that is not 33 bytes with a kind of 0x02 to 0x06 or 49 bytes starting 0x01 is `Schema` (FS-60); a pack of a class outside 18 to 24, or whose length is not 2^class, is `Layout` (FS-60); an unknown non-critical key in a pack header or manifest is read and ignored, and a Phase 1 reader does not rewrite it (FS-20: nothing here rewrites a manifest, so the copy rule applies when E8 or P2 do); the empty path and a path with a leading, trailing or doubled slash have an empty component and are `Path` (FS-71); a path of 4,096 bytes and a component of 255 bytes are accepted, one more is `Path`; a shard sealed under the first 16 preamble bytes of another file type is `Decrypt`, and `body_len` is not in the AAD (FS-62); a chain check against no previous version accepts only version 1 (FS-68); a `loc_key` with an all-zero object ID or blob ID is `ZeroValue` (FS-03), checked after its shape; a header that breaks two rules gives the first error in the order of FS-60, and a shard the first in the order of FS-62 to FS-64 (name against hash, preamble, header seal, header fields, pack hash); a manifest chunk length over 2^32 − 1 is `Limit` before the sum of FS-67 is formed, so that sum cannot wrap in 64 bits; a signer field of 32 zero bytes in the envelope is `ZeroValue` and a signature of 64 zero bytes is `Signature`. |
| v0.9 | 2026-11-29 | From the encrypt pipeline item (E4, E5), first part: packs, k = 1 shards, manifests and the path rules in `crypthix-core`; no valid bytes change. Readings written down: a Phase 1 reader refuses a shard with k > 1 or m > 0 as `Layout`, since erasure decoding is P4 (FS-62); a shard file whose preamble is another file type is `NameMismatch` (FS-06); `pack_hash` is checked against both the shard header and the pack record, `ShardHash` (FS-64); a manifest body is read in the order CBOR and schema, chain fields (`Rollback`), count and lengths (`ChunkList`), then the Merkle root (`Merkle`), as the negative matrix lists them, and a chunk length over `u32::MAX`, which the leaf cannot commit to, is `Limit` (FS-66, FS-67); a manifest whose `prev_manifest_hash` is null exactly when `object_version` is 1 is the only one accepted (`Rollback`, FS-68); the signer field of an envelope that is not the certified key is `Binding` (FS-65). Writers refuse what readers reject: a pack, shard or manifest writer returns the error the reader would give for the same bytes, a manifest naming another vault, object, DEK or author, a version 0, a chain field that does not fit the version, a chunk length sum that differs from `plaintext_len`, or a sealed manifest over the pack limit above (2.2). The order of FS-64 is kept in the types: a pack is opened only after its shard was hashed (a pack header or blob is read only from a pack that passed `pack_hash`). |
| v0.8 | 2026-11-10 | From the chunking, compression and padding item (E1, E2, E3) in `crypthix-core`; no valid bytes change, but readers reject more. FS-52 states the FastCDC cut rule and the masks and pins `fastcdc` 5.0.0 as the reference; after review, secret-class objects are cut at fixed 1 MiB steps with no gear-table lookup instead of with FastCDC, since the loop leaks bits of the bytes through cache timing and their lengths feed gear-table recovery while they never deduplicate (writers change, readers do not); FS-52 also says Padmé only coarsens chunk sizes and packs hide them. FS-53 says the separation of attacker data from secrets holds only for secret-class objects, and names ordinary objects of mixed trust as a residual (T-40). FS-55 and 2.1 add that equal chunks inside one version of an ordinary object share a keyed ID, which shows how many repeat. FS-53 pins libzstd 1.5.7, says the compressed length is the frame's, requires `payload_len = plain_len` for `comp = 0`, lists the reader's frame checks (after review, a single segment, which is all libzstd writes for a chunk of at most 1 MiB, so no window descriptor and a window of `plain_len`; the unused bit clear and the content size in its shortest field, which libzstd 1.5.7 does not check; every block at most `min(plain_len, 128 KiB)`, an RLE block counting what it regenerates, which libzstd 1.5.7 does not check when it decodes a frame in one pass; acceptance defined as what libzstd 1.5.7 decodes after those checks, in place of "frames decode under any version"), makes a reader enforce the store-raw rule, so a chunk has one encoding, and makes a compressed chunk of a secret-class object `Padding`. FS-54 gives its check order and makes `payload_len > 2^20` `Limit`. FS-55: `blob_id` is keyed exactly for ordinary objects of two or more chunks, and the reader derives the kind from the manifest; the policy switch for reuse is dropped, since a path that must not reuse chunks is secret class. FS-56 checks keyed IDs only and gives the data-blob open order, with the store-raw rule before the frame checks in step 5. FS-28: a seal shorter than its overhead is `Truncated`. TV-07 added, with an independent byte-at-a-time chunker in the generator and hand-built zstd frames, and with secret-class `Chunking` cases (`SecretFixed`; every `Chunking` test names its `class`); `CutEdges` cases, found by search and checked by the generator, put a cut at the minimum and one past it, at the switch of masks, at the last position tested, and after a pattern only at the maximum, and give an odd last byte that would match if tested and, after review, a file between 256 KiB and 1 MiB in which no position matches, so it is one chunk; a `pattern` input is a short byte string repeated to `length`; more negative rows in 20.4, among them a raw payload of the wrong length with a wrong blob ID (`Decompress`), a meta blob too short to be a seal or with an all-zero nonce, a block of the reserved type 3 (`Decompress`) and raw and compressed blocks of exactly 128 KiB (`Ok`; the compressed one hand-built, as libzstd's encoder never writes it and libzstd up to 1.5.2 refused it, and followed by a raw block of 4 bytes so a single segment's window holds it), and after review a window descriptor (`Decompress`, no longer `Ok` at 2^20), blocks over the block maximum (`BlockSize`), frames cut off inside the header, a raw payload one byte longer than `plain_len`, a frame breaking the store-raw rule and one exactly at it (`StoreRaw`), and a data blob of `plain_len` 2^20 (`Ok`); a frame with a run of more than 1,024 zero bytes is given as `frameHead`, `frameZeros` and `frameTail`, and an all-zero plaintext of more than 1,024 bytes as `plaintextZeros`. FS-11 lists the `payload_len` limit of FS-54 and makes `plain_len` above 2^20 its one `Decompress` exception. FS-94: decoding vectors give the results FS-53 defines through libzstd 1.5.7, in place of passing under any version. FS-55 names in-object reuse as an injection oracle for ordinary objects of mixed trust (T-85) |
| v0.7 | 2026-11-08 | From the protected key memory item (O1); no bytes change. FS-31's protected memory is the key pool of `crypthix-crypto::secure_mem`. FS-28: no protected memory for the plaintext is a memory error, never `Decrypt` |
| v0.6 | 2026-10-30 | From the crypto wrappers item (`crypthix-crypto`). Every nonce that was random is now hedged (FS-29, FS-55, FS-57, FS-60), because the kernel reseeds after a VM restore only with a VM generation ID (FS-01, T-81); readers are unaffected, since Open reads the nonce from the seal. FS-29 also says a failed RNG seals nothing, states that the equality bound is about privacy and the SIV distinctness bound, and FS-25 names CX-AEAD's internal labels as its one exception. FS-28 separates key-wrap labels from data labels and makes an all-zero nonce `ZeroValue`; the path index text says hedged. TV-05 has a hedged pair with replayed randomness and an all-zero nonce. FS-14 also rejects mixed-order public keys (`WeakKey`): `verify_strict` alone accepts them, as Wycheproof tcId 160 to 180 and speccheck case 3 show. TV-04 and TV-05 added; the generator computes them with its own section 7 code (FS-94), and `expect` may name `Commitment` and `AeadTag` in TV-05 only. The RFC and XChaCha draft vectors are transcribed to JSON (20.1). OQ-13 decided: no FIPS mode in format 0 |
| v0.5 | 2026-10-29 | From the fuzzing and test-harness item; no valid bytes change. `tests/` is its own workspace, holding the generator and the fuzz targets (20.1). The vector schema is draft 2020-12; `seed` and `zstd` are optional for sets with no randomness or compression, and sets may add header strings (20.2). The seeded generator stream arrives with `crypthix-crypto` (FS-94). External vectors: Wycheproof, BLAKE3 and ed25519-speccheck vendored unchanged; RFC vectors are transcribed with their runners |
| v0.4 | 2026-10-29 | From implementing `crypthix-types` and four persona reviews of it. Configs are immutable and named `configs/<config_seq>.chx`, since a config replaced in place broke crash safety (FS-87); only share slots are replaced in place. Clarifications that change no valid bytes: preamble check order (FS-07); `Limit` versus `Truncated` for short input and how items are counted (FS-11); control characters are Unicode Cc including DEL (FS-10); the negative GREASE key is −v and GREASE entries are kept for exact re-encoding (FS-22); byte-order error precedence, with a tag, float or simple value as a key being `NonCanonical` (FS-93); non-canonical store names of a known shape are `NameMismatch` (FS-92); `sender_id` added to 4.1 |
| v0.3 | 2026-10-29 | Second round of four persona reviews (malicious-server cryptanalyst, Rust implementer, plan-conformance auditor, privacy and recovery engineer). Root rotation now also replaces the master key, `vault_id`, epoch and device set; config pins a minimum device set; SIV shard-header nonces; slot AAD covers every clear key; no reuse for single-chunk files; passphrase-change and deletion limits stated, with a `shred` operation and deletion horizon; GC candidates in meta blobs and padded root; recovery sheet metadata and vault-bound checksum; byte-exact CDDL for trees and references, Padmé formula, zstd and FastCDC parameters; opaque `Decrypt` error; leakage list completed |
| v0.2 | 2026-10-29 | Four persona reviews merged (applied cryptographer, parser engineer, storage engineer, auditor). CX-AEAD keys HKDF-Expand directly. Shares move to the Ristretto255 scalar field, and the P1 recovery sheet is stated to be the root. Root rotation added. DEKs move to a key table and manifests are sealed under DEK-derived keys, so rotation no longer rewrites manifests. Random pack keys; location tree and located references make meta packs findable and packs compactable. No clear epoch in shards. Root creation by no-replace link; two-phase GC; feature bits. Synthetic preambles for nested envelopes; signer-first root verification; device set signed by the master key. Stricter CBOR, limits and error table. Leakage and Phase 1 limits stated. Rules renumbered FS-01 to FS-94 |
| v0.1 | 2026-10-29 | First draft of format 0 |

---

## 24. References

**Comparable formats**
- [restic design](https://restic.readthedocs.io/en/stable/100_references.html): encrypted pack headers, index, repository versions
- [Borg 2 security internals](https://borgbackup.readthedocs.io/en/master/internals/security.html), [data structures](https://borgbackup.readthedocs.io/en/master/internals/data-structures.html) and [compact](https://borgbackup.readthedocs.io/en/master/usage/compact.html)
- [borg transfer](https://borgbackup.readthedocs.io/en/2.0.0b5/usage/transfer.html): migration by copy and re-encrypt
- [Kopia architecture](https://kopia.io/docs/advanced/architecture/), [encryption](https://kopia.io/docs/advanced/encryption/) and [maintenance safety](https://kopia.io/docs/advanced/maintenance/)
- [Cryptomator vault format](https://docs.cryptomator.org/security/vault/) and [format history](https://docs.cryptomator.org/misc/vault-format-history/)
- [gocryptfs file format](https://github.com/rfjakob/gocryptfs/blob/master/Documentation/file-format.md) and [2017 audit](https://defuse.ca/downloads/audits/gocryptfs-cryptography-design-audit.pdf)
- [age v1 specification](https://github.com/C2SP/C2SP/blob/main/age.md) and [CCTV age test vectors](https://github.com/C2SP/CCTV/tree/main/age)
- [Tahoe-LAFS file encoding](https://tahoe-lafs.readthedocs.io/en/latest/specifications/file-encoding.html)
- [Keybase KBFS crypto](https://book.keybase.io/docs/crypto/kbfs) and [team keys](https://book.keybase.io/docs/teams/crypto)
- [Tink streaming AEAD](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming) and [wire format](https://developers.google.com/tink/wire-format)
- [ext4 superblock feature flags](https://www.kernel.org/doc/html/latest/filesystems/ext4/super.html) · [PNG chunk naming (safe-to-copy)](https://www.w3.org/TR/png-3/#5Chunk-naming-conventions)

**Attacks on encrypted storage**
- [End-to-End Encrypted Cloud Storage in the Wild (ePrint 2024/1616)](https://eprint.iacr.org/2024/1616) and [brokencloudstorage.info](https://brokencloudstorage.info/)
- [MEGA: Malleable Encryption Goes Awry](https://mega-awry.io/)
- [Share with Care: Breaking E2EE in Nextcloud (ePrint 2024/546)](https://eprint.iacr.org/2024/546)
- [Zero Knowledge (About) Encryption: A Comparative Security Analysis of Three Cloud-based Password Managers (ePrint 2026/058)](https://eprint.iacr.org/2026/058)
- [Breaking and Fixing Content-Defined Chunking (ePrint 2025/558)](https://eprint.iacr.org/2025/558) · [ePrint 2025/532](https://eprint.iacr.org/2025/532)
- Fábrega et al., [Injection Attacks Against End-to-End Encrypted Applications](https://arxiv.org/abs/2411.09228) (IEEE S&P 2024) and [Mitigating Injection Attacks against E2EE Applications via View-Based Partitioning](https://www.usenix.org/conference/usenixsecurity25/presentation/fabrega-partitioning) (USENIX Security 2025)

**Standards and constructions**
- [RFC 9771: Properties of AEAD algorithms](https://datatracker.ietf.org/doc/rfc9771/) · [Bellare–Hoang, committing AE (ePrint 2022/268)](https://eprint.iacr.org/2022/268) · [CTX (ePrint 2022/1260)](https://eprint.iacr.org/2022/1260)
- [AWS Encryption SDK committing suites](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/algorithms-reference.html) · [DNDK-GCM draft](https://datatracker.ietf.org/doc/draft-gueron-cfrg-dndkgcm/)
- [XChaCha20-Poly1305 draft](https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/) · [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) · [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869) · [RFC 9106 Argon2](https://www.rfc-editor.org/rfc/rfc9106) · [RFC 8032 Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
- [RFC 8949 CBOR](https://www.rfc-editor.org/rfc/rfc8949) · [RFC 8610 CDDL](https://www.rfc-editor.org/rfc/rfc8610) · [RFC 8701 GREASE](https://www.rfc-editor.org/rfc/rfc8701) · [RFC 9162 Certificate Transparency 2.0](https://www.rfc-editor.org/rfc/rfc9162)
- [DSSE protocol (PAE)](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md) · [ed25519-dalek](https://docs.rs/ed25519-dalek) · [ed25519-speccheck](https://github.com/novifinancial/ed25519-speccheck)
- [X-Wing KEM draft-11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html) · [SLIP-0039](https://github.com/satoshilabs/slips/blob/master/slip-0039.md)
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [The Update Framework security model](https://theupdateframework.io/security/) · [go-tuf CVE-2022-29173](https://osv.dev/vulnerability/CVE-2022-29173) · [cosign CVE-2022-35929](https://nvd.nist.gov/vuln/detail/CVE-2022-35929)
- [S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html) · Pillai et al., "All File Systems Are Not Created Equal" (OSDI 2014) · Li et al., SUNDR (OSDI 2004) · Nikitin et al., Padmé padding (PETS 2019)

**Test vectors and tools**
- [Wycheproof](https://github.com/C2SP/wycheproof) · [CCTV](https://github.com/C2SP/CCTV)
- Rust crates: `proptest`, `cargo-fuzz` with `arbitrary`, `insta`, `hex-literal`; `minicbor` only as a differential fuzz oracle (no CBOR crate checks canonical form on decode, so `crypthix-types` has its own codec)

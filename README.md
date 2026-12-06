<div align="center">

# CryptHix

**A self-healing, self-rotating encrypted workspace.**
Your editors, compilers and AI tools work on it unchanged. Thieves, malware and nosy AI agents get ciphertext.

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Commercial license available](https://img.shields.io/badge/commercial%20license-available-purple.svg)](docs/COMMERCIAL.md)
[![Status: pre-alpha](https://img.shields.io/badge/status-pre--alpha%20%2F%20unaudited-orange.svg)](docs/project-vision.md#14-roadmap)
[![Rust: stable](https://img.shields.io/badge/rust-stable-b7410e.svg?logo=rust)](https://www.rust-lang.org)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-informational.svg?logo=linux&logoColor=white)](#roadmap)
[![Dev Container](https://img.shields.io/badge/dev%20container-ready-2496ed.svg?logo=docker&logoColor=white)](.devcontainer/devcontainer.json)
[![Crypto: standard primitives only](https://img.shields.io/badge/crypto-standard%20primitives%20only-success.svg)](#cryptography)

[Vision](docs/project-vision.md) · [Backlog](docs/backlog.md) · [Comparison](#how-crypthix-compares) · [Roadmap](#roadmap) · [Development](#development)

</div>

---

> **Project status:** CryptHix is pre-alpha. The Phase 1 engine (encryption pipeline, key hierarchy, KEK rotation, local store) and the `crypthix` command line (`init`, `put`, `get`, `verify`, `rotate`, `status`, `log`, `snapshot`, `restore`, `secrets import`) exist and are tested, but nothing has been audited, and nothing in this repository should be used to protect real data. The daemon (`crypthixd`, with a separate key-holder process and a local socket API) exists in Degraded mode only; the root helper and the filesystem mount (`crypthix mount`) are built, served by a mount process that holds no key and decides each request with the per-program policy engine (`crypthix-policy`), which resolves the calling program's identity; a launcher scope grants an agent profile's code access only after the installed `crypthix agent run` registered it with the daemon; a program that the policy does not decide waits for an answer (`crypthix prompts`, `crypthix approve`), and an always answer needs presence (passphrase or polkit) and is a signed log entry. An AI coding agent's process tree is told apart (Claude Code, Cursor, Codex and profiles of your own): `crypthix agent run <agent>` starts it in a control group the daemon recognises, the tree is denied secrets and agent configs and allowed code, `crypthix agent feed` shows what it asked for, and a secret read in a project the agent wrote in is asked about until `crypthix review`. Leak-path control keeps the swap, backup and bytecode files that editors and build tools make next to a protected file inside the vault with the file's class, and `crypthix doctor leaks` lists the copies that are outside it (an unencrypted swap, editor and agent transcript folders, `/tmp`), each with a fix (docs/editor-settings.md); a tool that writes outside the mount is warned about, not stopped, and an agent that sends content to its provider is out of reach (docs/threat-model.md, R-121 to R-124). A VS Code extension (`extensions/vscode`) shows the lock state, the prompts and what agents were denied; it never answers for you, it types the `crypthix` command and you press Enter, `crypthix agent add <file>` puts an agent profile in the policy with presence, and `crypthix revoke [n]` lists the standing approvals and takes one back. This is best effort, not a sandbox: a command the agent gets you to run yourself, or a program started through your service manager, is outside the tree (docs/threat-model.md, R-65 to R-69). Signed snapshots exist (hourly, kept by a retention policy, restored by file, folder or the whole vault: `crypthix snapshot`, `crypthix restore`), with a lock against a program that runs as you: deleting a snapshot, removing a pin and shortening retention need your presence and wait 7 days (`crypthix snapshot delete`, `unpin`, `pending`, `cancel`, `crypthix retention set`), counted by the running daemon on a signed counter and the clock; a snapshot tied to an open incident cannot be deleted once the incident workflow sets that hold, and nothing watches a remote backend's own retention until backends exist. The first part of the guard is built: decoy files and keys (canaries, made from the vault's root and put among your real files) raise an alert, logged by hash only, when any program reads, changes, renames or removes one through the mount, indexers included, or gets, puts or restores its path through the daemon's own API (`crypthix guard status`, `crypthix guard canaries`). The guard also keeps a baseline for each program (by its executable's content, never its name): a program that reads, writes, renames or removes far more than is normal for it, writes data that looks encrypted, or replaces the format of a file raises an alert, and for the first 7 days after the first unlock these alerts are marked as learning (`crypthix guard learning`; `crypthix guard except <hash>` lowers the weight of a noisy program's behaviour signals with your presence and never excuses a canary touch). A response playbook acts on alerts: a canary touch freezes the offending program or agent tree (writes and secret reads are refused, with a snapshot pinned and logged in one commit), a heavy behaviour alert throttles it, a vault freeze needs several trees and a budget bounds the freezes, and an emergency rotates the KEK; learning mode holds back behaviour alerts only. After an attack, `crypthix rollback` puts back what the offending program or agent tree changed since the last clean snapshot, keeps what other programs changed, lists what both changed and flags restored executables and steering files for review; `--dry-run` lists and changes nothing, the real run shows that list, asks you to type y, then needs your presence for that one rollback and is one log entry in the commit of the restore; the record of who changed what is in the decider's memory, so a restart or a bound can make the answer `partial` or `none` and it says so (the editor has two buttons that type the command). A freeze, or five anomalies of one program, opens an incident in the log (`crypthix incident list`, `show <n>`, `close <n>`): it holds the clean snapshot and the pin so they cannot be deleted while it is open, and `crypthix incident rollback|rotate|revoke|unfreeze <n>` acts on the program the log names, each with presence (rollback and unfreeze through the commands of that name, rotate and revoke through requests of their own that check the incident first); closing it needs presence and writes a signed report of the actions taken, and the editor's incident view types these commands. `crypthix guard unfreeze vault|<tree hash>` lifts a freeze with your presence and a log entry, `crypthix guard config <file>` changes the playbook's levels and budgets (`guard.toml`, used only while the log names its hash, the safe defaults otherwise) with your presence, `crypthix guard status` shows each scope's level and cooldown, and an emergency withdraws the offending program's approvals but never your own command line; the freezes and baselines are lost when the decider restarts, intermittent encryption and base64 output slip under the entropy test, and the use of a decoy key away from this machine cannot be seen (docs/threat-model.md, R-90 to R-102, R-108, R-109). The vault's key can be sealed in the machine's TPM to the boot state (`crypthix tpm enrol|status|remove|reseal`, with an optional PIN that the chip counts tries of): `crypthix unlock` tries the TPM first and falls back to the passphrase, an enrolment needs the recovery text typed back from your printed sheet, and the passphrase and the recovery text always work (a TPM that is cleared, locked out or sees another boot loses nothing). Alerts can leave the machine (`crypthix notify add|remove|list|test`): a destination is a Slack-compatible or generic webhook, or a SIEM's HTTPS collector (JSON; email goes through a webhook relay), a notice holds a kind, a time, a count, program hashes and an incident number and never a path or a name, each is signed so the receiver can check it, only a separate sandboxed process has the network, and adding or removing a destination needs presence and is in the signed log, so a process of yours can neither send the alerts to itself nor remove a destination to silence them (a process that runs as the daemon's user or as root can still delete the list and stop them); a test notice is rate-limited for each user and sent after the real ones; `notify add` shows the destination's signing key once and `notify key <id>` shows it again, only after presence and logged, so a receiver can check the headers `X-CryptHix-Id`, `X-CryptHix-Timestamp` and `X-CryptHix-Signature` (HMAC-SHA-256 over `<id>.<timestamp>.<body>`, 300 seconds, remember the ids; one worked example in docs/threat-model.md, R-149, R-155); the opt-in to more detail in a notice is not built. The daemon uses a real chip only when started with `--tpm-device` (docs/threat-model.md, M-156, M-157, R-145 to R-147). The key holder also gives up the keys and unmaps their memory before the machine sleeps, listening to systemd-logind, so the vault needs an unlock after a resume; a locked screen alone does not do this (M-158, R-144). The root helper can load a BPF-LSM guard (a build feature and a flag, off in the shipped unit): only the daemon opens the shards, and attaching to or unmounting a protected program, or a crash signal from a stranger, is refused; `crypthix status` says `full` only while the helper's heartbeat shows the guard whole, and the exec-time record that would let the daemon drop the inspector's `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` has no reader yet (docs/threat-model.md, M-141 to M-147, R-125 to R-142, W70 to W73). Remote backends and the rest of the guard are not built yet: the sections below that describe them describe the planned product. Unaudited cryptography is experimental until the external audit that gates 1.0.

## What it is

Encryption today is either **strong but unusable** (vaults you unlock by hand, files you decrypt before every edit) or **usable but blind** (disk encryption that unlocks everything for every program the moment you log in).

CryptHix closes that gap. It is an open-source Rust engine that stores data the way a living organism stores DNA: encoded, redundant, self-checking, self-repairing and constantly renewing. On top of it sits an access layer that hands plaintext **only to the programs you trust**:

- VS Code, vim, Word, gcc, Python, Node and git read and write the vault as a normal folder.
- Malware, malicious npm or PyPI packages, and AI coding agents get `permission denied` on the files you marked private.
- Keys rotate on their own, damaged data repairs itself, and every action is recorded in a signed log you can verify.

CryptHix does not invent new cryptography. Every primitive is standard and vetted. What changes is **how** they are used: continuously, automatically, per program, and with proof.

## The problems it solves

| Problem | What happens today | What CryptHix does |
| --- | --- | --- |
| **AI agents read your secrets** | Claude Code, Cursor and Codex can read `.env` files and keys, even when told not to, and send them to remote services. | Agent profiles match the whole agent process tree. The agent can read and edit code but is denied secrets at the file layer, whatever command it runs. |
| **Everything-or-nothing unlock** | Disk encryption, Cryptomator and gocryptfs unlock files for every process you run. Malware running as you reads everything. | Per-program policy: `~/.ssh/**` readable only by `ssh` and `git`, `.env` only by your app runtime. |
| **Plaintext secrets on disk** | `.env` files, SSH keys and cloud credentials sit in plaintext and leak through backups, sync and theft. | Secrets live encrypted in the vault, readable only by the program that needs them. No app changes. |
| **Stale keys** | Rotation is manual, or only re-wraps the outer key, so one leaked old key opens years of data. | Daily key rotation plus background re-encryption that retires and destroys old keys. |
| **Unknown attacks** | Signature-based tools miss new infostealers, malicious packages and ransomware strains. | A behaviour-based guard on the vault itself: canary files, honey keys, per-program baselines and an automatic response playbook. |
| **Fragile storage** | Bit rot, a dead disk, a banned cloud account or ransomware can wipe data with no automatic repair. | Erasure-coded shards across disks and clouds, continuous scrubbing, automatic repair and time-locked snapshots. |
| **Unverifiable security** | You cannot prove keys were rotated or data stayed intact. | A hash-chained, signed "genome log" of every rotation, repair, alert and restore. |

## How it helps you

- **Developers and freelancers** keep client code, API keys and SSH keys on one laptop without trusting every tool they install.
- **Developers using AI coding agents** let the agent see the code but never the secrets.
- **Open-source maintainers** protect npm, PyPI and GitHub tokens, the prime targets of supply-chain attacks.
- **Small teams** get shared encrypted folders where removing a member actually locks them out of old data.
- **Privacy-sensitive professionals** (lawyers, journalists, researchers) work in Word or LibreOffice on documents that stay encrypted everywhere else.
- **Teams with compliance duties** (SOC 2, PCI DSS, HIPAA) get provable key rotation and integrity records.

## How it works

```mermaid
flowchart TB
    subgraph APPS["Apps (unchanged)"]
        ED["Editors, compilers, git"]
        AG["AI agents"]
        BAD["Untrusted programs"]
    end
    subgraph ACCESS["Access layer: Workspace"]
        FUSE["FUSE mount"]
        POL["Per-program policy"]
        GUARD["Guard: canaries, baselines"]
    end
    subgraph ENGINE["Engine: Genome"]
        PIPE["Chunk, compress, pad, encrypt, shard, sign"]
        KEYS["Key hierarchy + rotation"]
        META["Scrub + self-repair"]
        LOG["Signed genome log"]
    end
    BACK["Backends: local disks, S3, Drive, git (ciphertext only)"]

    ED & AG & BAD --> FUSE --> POL
    POL -- allowed --> PIPE
    POL -- denied --> GUARD
    PIPE <--> KEYS
    PIPE --> BACK
    META --> BACK
    KEYS & META & GUARD --> LOG
```

Every write goes through a fixed pipeline: **chunk (FastCDC) → compress (zstd) → pad → encrypt (XChaCha20-Poly1305) → pack → Reed-Solomon shards → Merkle hash and Ed25519-signed manifest**. Backends only ever see ciphertext, and a read still succeeds when shards are lost, while a repair job rebuilds them.

| Biology | CryptHix |
| --- | --- |
| DNA / genome | Signed object manifests and the hash-chained genome log |
| Redundancy | Reed-Solomon erasure coding across disks and clouds |
| Metabolism | Continuous scrubbing and repair from parity |
| Cell renewal | Key rotation and epoch retirement |
| Immune system | The guard: canaries, anomaly detection, automatic response |
| Cell membrane | The access layer: only trusted programs get through |

### Example policy

```toml
[[rule]]
path = "~/vault/.ssh/**"
allow = ["/usr/bin/ssh", "/usr/bin/git"]   # git reads them only for fetch, push and clone

[[rule]]
path = "~/vault/**/.env*"
allow = ["/usr/bin/python3", "/usr/bin/node"]
deny_under_agents = true

# An [[agent]] table grants code only to a tree the launcher's scope or a `hash:` proves.
[[agent]]
name = "claude-code"
match_ancestor = ["claude"]
deny = ["**/.env*", "**/*.pem", "~/vault/.ssh/**"]
allow = ["~/vault/projects/**"]
```

Built-in patterns make `.env*`, `.ssh/**`, key files, cloud credentials and package-manager tokens secret class. Five presets (SSH, GnuPG, Kubernetes, Docker and PostgreSQL's `.pgpass`) name the programs that read their files and no others, never under a package-manager lifecycle script or a build backend; the other secrets have no built-in reader, so a rule names the program. A rule may add a program to a preset and never lowers it. `[[mcp]]` profiles give one program named secrets, never a glob.

`crypthix secrets import [--root=DIR] <file>...` moves existing secret files into the vault: each is read once, stored as a secret-class object, read back and checked, and only then overwritten and removed (a file that changed meanwhile is left alone). It works on a vault you own, not on one the daemon user owns. An overwrite cannot reach an SSD's old blocks, a copy-on-write file system, a backup or git history, and the command says so; change a secret that sat in any of them.

## Planned features

| Area | Highlights | Stage |
| --- | --- | --- |
| Workspace | Transparent encrypted folder, per-program policy, first-use prompts, deny log, VS Code extension | MVP (0.1) |
| Core use cases | AI coding agent guard, secrets never on disk in plaintext | MVP (0.1) |
| Engine | Chunking, compression, padding, authenticated encryption, signed manifests, automatic KEK rotation | MVP (0.1) |
| Immune system | Canaries, behaviour detection, response playbook, incident workflow, ransomware rollback | Beta (0.5) |
| Hardening | `memfd_secret` key memory, Landlock and seccomp sandbox, BPF-LSM injection blocking and eBPF telemetry for the guard (built; the shipped unit does not turn them on), TPM sealing (the sealing library is built, the commands that use it are not) | MVP to beta |
| Durability | Erasure coding, self-repair, immutable cloud copies, anti-rollback, restore drills | 1.0 |
| Sync | Encrypted git remote, multi-device vault, t-of-n emergency access, disaster recovery | 1.0 |
| Teams and platforms | Team folders with revocation, RabbitMQ event bus, Windows, macOS, KMS plugins, S3 gateway | After 1.0 |

The full list, with IDs and dependencies, is in [docs/project-vision.md](docs/project-vision.md#6-feature-list).

## How CryptHix compares

Researched in October 2026. "Partial" means the feature exists in a limited form, explained in the notes. The CryptHix column describes the **planned** design, not shipped software.

| Capability | Cryptomator, gocryptfs, CryFS | VeraCrypt, LUKS, BitLocker | Tresorit, Proton Drive | Thales CipherTrust (CTE) | restic, Borg | Storj, Tahoe-LAFS | AI agent hooks (Arcjet, HOL Guard, Failproof AI) | **CryptHix** |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Open source | Yes | Yes | Partial [1] | No | Yes | Yes | Partial | **Yes (AGPL-3.0, commercial licence available)** |
| Unmodified apps work on the data | Yes | Yes | Yes (sync folder) | Yes | No (backup tool) | No (object storage) | Not applicable | **Yes** |
| Per-program access control | No | No | No | Yes | No | No | Agent tools only [2] | **Yes** |
| Blocks AI agents from secrets at the file layer | No | No | No | No agent profiles | No | No | Partial [2] | **Yes** |
| Automatic key rotation with re-encryption | No [3] | No [3] | Partial [4] | Yes | No | No | Not applicable | **Yes** |
| Self-repair from redundancy | No | No | Provider-managed | No | No (detects only) | Yes | Not applicable | **Yes** |
| Ransomware detection and rollback | No | No | Manual version restore | Detection and blocking | Manual restore | No | Not applicable | **Yes, automatic freeze and rollback** |
| Signed, verifiable audit log | No | No | Activity logs | Audit logs | No | No | Hook logs | **Yes, hash-chained and signed** |
| Works offline, no server or account | Yes | Yes | No | No (needs key manager) | Yes | No | Yes | **Yes** |
| Cost | Free [5] | Free | Subscription | Enterprise licence | Free | Pay per use / self-host | Free to paid | **Free** |

Notes:

1. Proton Drive publishes its client source; Tresorit is closed source.
2. Hooks deny reads only through the tool calls each agent harness exposes. A script the agent writes and runs can still read the file. CryptHix enforces at the filesystem, so any process in the agent's tree is covered.
3. Changing the password re-wraps the master or header key; the data keys themselves never change.
4. Tresorit generates new keys when files change, but there is no scheduled re-encryption of existing data.
5. Cryptomator desktop is free; its Android app is paid.

Other tools in the same space:

- **dotenvx, 1Password `op run`, SOPS, Klavex** inject secrets at runtime, but each app or command must opt in, and anything running as your user can still read the process environment.
- **CryptoFS** ([geekychris/cryptfs](https://github.com/geekychris/cryptfs)) is a new open-source Linux kernel module with per-process policies modelled on Thales CTE. It has no key rotation, repair, guard or agent profiles.
- **SentinelOne and NetApp ARP** offer ransomware rollback, but they are closed, enterprise products, and SentinelOne's rollback relies on Windows shadow copies.
- **git-crypt and git-remote-gcrypt** encrypt git repositories, but without rotation, repair or policy.

### What makes CryptHix different

No single tool today combines these. CryptHix aims to be the **only open-source product that pairs per-program decryption with real key rotation, self-repair and automatic attack response, in one workspace that ordinary apps use unchanged**. It is also the only one designed around AI coding agents from day one, enforcing at the filesystem rather than trusting each agent's hooks.

## Cryptography

| Purpose | Choice |
| --- | --- |
| Chunk encryption | XChaCha20-Poly1305 with key commitment |
| Key derivation / passphrase | HKDF-SHA-256 / Argon2id |
| Hashing and signatures | BLAKE3 Merkle trees, Ed25519 with one signing key per device |
| Key wrapping | X-Wing hybrid X25519 + ML-KEM-768 (post-quantum) |
| Root key | Shamir t-of-n shares (passphrase, TPM, second device) |
| Durability | Reed-Solomon erasure coding |

Only one crate, `crypthix-crypto`, may touch cryptography libraries, so an audit covers one place.

## Roadmap

| Phase | Scope | Release |
| --- | --- | --- |
| 0. Foundations | Threat model, on-disk format spec, Cargo workspace, CI, fuzzing | |
| 1. Engine core | Encryption pipeline, key hierarchy, KEK rotation, local backend, CLI | |
| 2. Workspace MVP | FUSE mount, per-program policy, AI agent guard, secrets vault, VS Code extension | 0.1 alpha |
| 3. Immune system | Genome log, snapshots, guard, ransomware rollback, OS hardening | 0.5 beta |
| 4. Durability and sync | Re-encryption, erasure coding, multi-cloud, git sync, multi-device, disaster recovery | |
| Audit | External cryptography and security audit | 1.0 |
| 5. Teams and platforms | Team folders, RabbitMQ, Windows, macOS, KMS, S3 gateway | after 1.0 |

Linux comes first. Details are in [docs/backlog.md](docs/backlog.md).

## Honest limits

- **Allowed programs see plaintext.** Malware inside an allowed program can read what that program may read.
- **Root malware can eventually win** without confidential-computing hardware; hardening only raises the bar.
- **Much of the protection is access control.** Encryption adds safety for stolen disks, backups and cloud sync.
- **FUSE adds overhead**, and re-encryption costs I/O, kept in the background by rate budgets.
- **Metadata leaks remain**: shard counts, timing and approximate sizes.
- **Alerts to a webhook or a SIEM go to a service you chose**, over HTTPS, with the notifier's sandbox only tried over loopback so far; a process of yours can neither redirect the alerts nor reach the daemon-owned list to stop them; one that runs as the daemon's user or as root can stop them (by deleting the list), and so can anyone who stops the daemon.

## Development

The repository ships a dev container with the latest stable Rust, Python, and code-server (VS Code in the browser).

```bash
# VS Code: "Dev Containers: Reopen in Container"
# or with the CLI:
npx @devcontainers/cli up --workspace-folder .
```

code-server listens on <http://127.0.0.1:8080>. The login password is in `~/.config/code-server/config.yaml` inside the container.

## Documentation

- [Product vision](docs/project-vision.md): architecture, threat model, data formats and interfaces
- [Threat model](docs/threat-model.md): assets, adversaries, trust boundaries, threats and what each phase defends
- [On-disk format spec](docs/format-spec.md): key files, packs, shards, manifests, the signed vault root and the test-vector plan
- [Backlog](docs/backlog.md): features in implementation order and the crate layout rules

## License

CryptHix is dual-licensed.

- **Open source: [GNU AGPL-3.0](LICENSE).** Free for everyone, including companies, as long as you follow the AGPL: keep the copyright and licence notices that credit this project, and if you modify CryptHix or offer it to others over a network, publish your full source under the AGPL too.
- **Commercial licence.** If you want to use CryptHix in a closed-source product or service, or without the AGPL's source-sharing obligations, you need a commercial licence. See [COMMERCIAL.md](docs/COMMERCIAL.md) or email **arpankumar1119@gmail.com**.

Contributions are accepted under a Contributor License Agreement so the project can keep offering both licences. See [CONTRIBUTING.md](docs/CONTRIBUTING.md).

## Sources

Comparison research, October 2026:
[Cryptomator vs VeraCrypt](https://cryptomator.org/comparisons/veracrypt-alternative/) ·
[CryFS comparison](https://www.cryfs.org/comparison) ·
[Local encrypted volume comparison](https://dataswamp.org/~solene/2026-02-19-local-encrypted-volume-comparison.html) ·
[Thales CipherTrust Transparent Encryption](https://cpl.thalesgroup.com/encryption/transparent-encryption) ·
[Tresorit review](https://www.techradar.com/reviews/tresorit) ·
[Proton Drive privacy policy](https://proton.me/drive/privacy-policy) ·
[Best encrypted cloud storage 2026](https://blog.internxt.com/best-encrypted-cloud-storage) ·
[Restic](https://en.wikipedia.org/wiki/Restic) ·
[Storj durability discussion](https://forum.storj.io/t/does-storj-io-backup-its-data/23388) ·
[CryptoFS](https://github.com/geekychris/cryptfs) ·
[Arcjet: stopping agents reading secrets](https://arcjet.com/learn/stop-coding-agents-reading-secrets) ·
[HOL Guard](https://hol.org/guard/guides/protect-secrets-from-ai-coding-agents) ·
[Failproof AI](https://befailproof.ai/ai-coding-agent-admin/keep-ai-agents-away-from-secrets/) ·
[Keeping keys from AI agents](https://www.developersdigest.tech/blog/keep-secrets-away-from-ai-coding-agents-2026) ·
[SentinelOne ransomware rollback](https://www.sentinelone.com/cybersecurity-101/cybersecurity/what-is-ransomware-rollback)

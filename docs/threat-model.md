# CryptHix: Threat Model

> **What we protect, who we protect it from, where the trust boundaries are, and what each phase of the roadmap actually defends.**

| | |
| --- | --- |
| Status | v0.8, Phase 1 in progress: Phase 0 baseline after persona review and the format spec; `crypthix-types`, `crypthix-crypto`, protected key memory (O1) and chunking, compression and padding (E1, E2, E3) landed |
| Owner | Arpan ([@thearpankumar](https://github.com/thearpankumar)) |
| Date | 2026-10-29 |
| Covers | Phases 1–4 in detail, Phase 5 in outline ([roadmap](project-vision.md#14-roadmap)) |
| Next review | End of Phase 1 (see [section 15](#15-did-we-do-a-good-job)) |
| Related | [Vision section 8](project-vision.md#8-threat-model) (summary) · [Backlog](backlog.md) · [Format spec](format-spec.md) · [Style guide](style-guide.md) |

## Contents

1. [How to read this document](#1-how-to-read-this-document)
2. [What we protect (assets)](#2-what-we-protect-assets)
3. [System and trust boundaries](#3-system-and-trust-boundaries)
4. [Adversaries](#4-adversaries)
5. [Assumptions and non-goals](#5-assumptions-and-non-goals)
6. [Security properties](#6-security-properties)
7. [What can go wrong (threat catalogue)](#7-what-can-go-wrong-threat-catalogue)
8. [Attack trees](#8-attack-trees)
9. [Key compromise table](#9-key-compromise-table)
10. [Metadata and privacy](#10-metadata-and-privacy)
11. [What we do about it (mitigations and traceability)](#11-what-we-do-about-it-mitigations-and-traceability)
12. [What each phase defends](#12-what-each-phase-defends)
13. [Residual and accepted risks](#13-residual-and-accepted-risks)
14. [Open questions](#14-open-questions)
15. [Did we do a good job?](#15-did-we-do-a-good-job)
16. [Compliance notes](#16-compliance-notes)
17. [References](#17-references)

---

## 1. How to read this document

**Scope.** CryptHix on Linux: one user on one laptop first (Phases 1–3), then several devices and cloud backends (Phase 4). Teams, the RabbitMQ bus, Windows and macOS (Phase 5) are covered in outline only and get a full pass before they are built.

**Method.** The document follows Adam Shostack's four questions, the core of the [Threat Modeling Manifesto](https://www.threatmodelingmanifesto.org):

| Question | Sections |
| --- | --- |
| What are we working on? | 2 assets, 3 system and trust boundaries, 4 adversaries, 5 assumptions, 6 properties |
| What can go wrong? | 7 threat catalogue (STRIDE per data flow across each trust boundary), 8 attack trees, 9 key compromise, 10 metadata (a light LINDDUN pass) |
| What are we going to do about it? | 11 mitigations and traceability, 12 what each phase defends, 13 residual risks |
| Did we do a good enough job? | 14 open questions, 15 review rules and log |

**Why it exists before code.** Phase 1 fixes the on-disk format and the key hierarchy. Several threats below (T-32, T-34, T-35, T-36) can only be fixed cheaply in the format. The 2017 audit of gocryptfs traced part of its findings to the lack of a written threat model.

### 1.1 Identifiers

IDs are stable. They are never reused; a removed item is marked *withdrawn*. Code comments, tests and issues cite them (for example `// mitigates T-03`).

| Prefix | Meaning | Prefix | Meaning |
| --- | --- | --- | --- |
| A- | Asset | SP-C / SP-B | Security property: cryptographic tier / access-control tier |
| TB- | Trust boundary | T- | Threat |
| F | Data flow (F1, F2, …) | M- | Mitigation that has no feature ID yet (a design requirement) |
| ADV- | Adversary | W | Window of exposure (W1, W2, …): a gap that a later phase closes |
| AS- | Assumption | R- | Residual or accepted risk |
| NG- | Non-goal | OQ- | Open question |

Feature IDs (E, A, U, M, O) are the ones in [vision section 6](project-vision.md#6-feature-list). The hyphen matters: **M-1** is a mitigation here, **M1** is the embedded event queue feature. Phases are written P1–P5. Every item is owned by the maintainer until the project has more people.

### 1.2 Status and response words

| Status | Meaning |
| --- | --- |
| **Defended** | The attack fails, with the shipped features, under the stated assumptions |
| **Partial** | Some variants fail, or it is only detected, or only in Full hardening mode |
| **Open** | Not defended yet; a later phase closes it (see the windows in 12.2) |
| **Out of scope** | A non-goal (NG-) |
| **N/A** | The attack surface does not exist yet in that phase |

Every threat gets one response: **Mitigate** (reduce it), **Eliminate** (remove the feature or flow), **Accept** (record it as R-), **Transfer** (to the OS, the user or a provider) or **Defer** (open question, with an owner phase).

---

## 2. What we protect (assets)

| ID | Asset | Where it lives | Most important | First exists |
| --- | --- | --- | --- | --- |
| A-1 | Ordinary file plaintext (code, documents) | Memory of allowed programs, kernel page cache, FUSE buffers in the daemon | Confidentiality, integrity | P1 (CLI), P2 (mount) |
| A-2 | Secret-class plaintext: `.env*`, SSH keys, `*.pem`, cloud credentials, tokens | As A-1; afterwards often in environment variables of the program that read it | **Confidentiality, highest** | P2 |
| A-3 | Root key and its shares (passphrase share, TPM share, device share, recovery shares) | Recombined only in daemon key memory; shares in TPM, on devices, on paper, with trusted people | Confidentiality, availability | P1 (passphrase only) |
| A-4 | Epoch KEKs and per-object DEKs | Daemon key memory; wrapped copies in `keys/` and in manifests | Confidentiality | P1 |
| A-5 | Signing keys (manifests, genome log) | Daemon key memory | Integrity | P1 |
| A-6 | Device and member keypairs (X25519 + ML-KEM-768) | Each device | Confidentiality, integrity | P4 |
| A-7 | Capability tokens (Biscuit) | Devices, collaborators, git clients | Confidentiality, integrity | P4 |
| A-8 | Policy and guard configuration (`policy.toml`, `guard.toml`, approvals) | Daemon-owned config (see M-15) | **Integrity** | P2 |
| A-9 | Files that steer allowed programs and agents: `.git/config`, `.git/hooks/`, `~/.ssh/config`, `package.json` scripts, `.npmrc`, `build.rs`, `.cargo/config.toml`, `Makefile`, `.envrc`, `.pre-commit-config.yaml`, `.vscode/tasks.json` and `settings.json`, `.devcontainer/`, agent configs (`.claude/settings.json`, `.mcp.json`, `.cursor/mcp.json`, `.codex/config.toml`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`), shell rc files | Inside the vault and in the home folder | Integrity | P2 |
| A-10 | Shards, manifests, wrapped-key files | Local store, later cloud and git backends | Integrity, availability | P1 |
| A-11 | Genome log, log heads and the anti-rollback counter | Store, every device, optionally TPM NV and a public log | Integrity | P3 (E12), P4 (E18) |
| A-12 | Snapshots | Store, later backends | Availability, integrity | P3 |
| A-13 | Metadata: logical paths, sizes, timing, access patterns, deny log, process trees, incident reports | Daemon, deny log, webhooks, backends (sizes and timing only) | Confidentiality (privacy) | P2 |
| A-14 | Canary and honey-key seeds and the list of canary paths | Derived from the root; guard state | Confidentiality (a known canary is avoided) | P3 |
| A-15 | Backend credentials (S3 keys, OAuth tokens) | Daemon-owned config, encrypted under the vault | Confidentiality, integrity | P4 |
| A-16 | The protection itself: daemon binary, service unit, mount, API socket, M1 queue, root helper | Install paths, `/etc/systemd`, runtime directory | Integrity, availability | P1/P2 |
| A-17 | The approval channel: prompts and user-presence checks | Desktop notifications, VS Code extension, later FIDO2 key or second device | Integrity | P2 |
| A-18 | Release-signing keys, CI secrets, crates.io, VS Code Marketplace and Open VSX publisher accounts | Maintainer devices, CI | Integrity | P0 |

---

## 3. System and trust boundaries

The architecture is described in [vision section 5](project-vision.md#5-architecture). This section draws it the way an attacker sees it: as flows that cross boundaries.

### 3.1 Daemon model

Decided for this threat model (2026-10-29): **`crypthixd` runs as its own system user** (for example `crypthix`), not as the logged-in user.

- The store (`shards/`, `manifests/`, `keys/`, `log/`, `snapshots/`), the policy and guard config and the M1 queue are owned by that user. Malware running as the human user cannot delete, edit or read them directly.
- Key memory lives in a process the human user cannot `ptrace` or read through `/proc/<pid>/mem`.
- The FUSE mount uses `allow_other`, because the mounting user differs from the user who reads. The daemon therefore **checks the caller's UID on every request** and serves only the vault owner (T-10).
- A small **root helper** is the only root component. It does three narrow jobs:
  - it mounts the vault and hands the `/dev/fuse` descriptor to the daemon, so `user_allow_other` is never enabled for the whole machine (M-21, T-62);
  - it loads and pins the BPF-LSM programs (O4, M-28);
  - in Full mode, its BPF programs record each process's identity at `exec` time for the daemon to read (M-20, T-61).
- A process running as another non-root user cannot read `/proc/<pid>/exe` or `environ` of the human user's processes. In Degraded mode the daemon therefore needs `CAP_SYS_PTRACE`, granted by the service manager and nothing more. Which capabilities it holds, and whether there is one daemon user per human, is OQ-7.
- Inside the daemon, key material sits in a small key-holder process, separate from the FUSE and API code that parses untrusted input (M-29, T-74).
- The per-user parts are thin clients: the CLI, the VS Code extension and the prompt UI. They talk to the daemon over the API socket.

This replaces the per-user daemon and the old per-user paths in the first vision draft. The layout is in [format spec 18](format-spec.md#18-directory-layout).

### 3.2 Hardening modes

| Mode | When | What changes |
| --- | --- | --- |
| **Full** | BPF-LSM is available (`CONFIG_BPF_LSM=y` and `bpf` in the active LSM list) and the root helper is installed | O4 blocks `ptrace`, `process_vm_readv` and `/proc/<pid>/mem` into allowed programs, blocks foreign unmounts and direct shard access |
| **Degraded** | BPF-LSM missing (for example stock Ubuntu, which builds it but does not enable it) | Relies on Yama `ptrace_scope ≥ 1`, Landlock and seccomp for the daemon, and the separate daemon user; the daemon holds `CAP_SYS_PTRACE` to read caller identity from `/proc`. Injection and forced crash dumps of allowed programs stay open (W1, W11) |

`crypthix status` and the VS Code status bar always show the mode (M-13). Every Tier B claim in [section 6](#6-security-properties) states which mode it needs.

### 3.3 Data-flow diagram

Dashed boxes are trust boundaries. Edge labels are flow IDs from 3.5.

```mermaid
flowchart LR
    HUMAN(["User"])

    subgraph TB1["TB-1: processes of the human user (same UID)"]
        ALLOWED["Allowed program<br/>vim, python, git, ssh"]
        UNTRUSTED["Untrusted program<br/>infostealer, postinstall.js"]
        AGENT["AI agent tree<br/>claude, cursor, codex"]
        CLIENTS["CLI, VS Code extension,<br/>prompt UI"]
    end

    subgraph TB9["TB-9: kernel (trusted floor)"]
        VFS["VFS and page cache"]
        FUSEK["FUSE driver"]
        LSM["BPF-LSM, Landlock, Yama"]
    end

    subgraph TB2["TB-2 and TB-3: crypthixd (own system user)"]
        IDR["Identity resolver"]
        POL["Policy engine"]
        ENG["Engine pipeline"]
        KEYM[("Key memory<br/>memfd_secret")]
        GRD["Guard"]
        API["API server"]
    end

    subgraph TB5["TB-5: daemon-owned local store"]
        SH[("Shards, manifests,<br/>wrapped keys")]
        LOGS[("Genome log,<br/>snapshots")]
        CFG[("Policy, guard,<br/>backends config")]
        QUEUE[("M1 queue")]
    end

    TPM["TB-8: TPM chip"]
    HELPER["Root helper<br/>loads BPF-LSM"]
    INSTALL["TB-12: binary, unit,<br/>release pipeline"]

    subgraph TB6["TB-6 and TB-7: remote"]
        CLOUD[("Cloud and git backends")]
        HOOK["Webhook, SIEM"]
        BROKER["Broker, other devices"]
    end

    NET(["TB-10: Internet"])
    SHARES(["TB-11: recovery-share holders"])

    ALLOWED & UNTRUSTED & AGENT -->|F1| VFS
    VFS --> FUSEK -->|F1| IDR
    IDR -->|F2 proc and pidfd| POL
    POL --> ENG
    ENG <--> KEYM
    ENG -->|F5| SH
    GRD -->|F5| LOGS
    POL -->|F6| CFG
    GRD <-->|F14| QUEUE
    POL --> GRD
    CLIENTS <-->|F3 socket| API
    API --> POL
    HUMAN <-->|F4 prompts, presence| CLIENTS
    KEYM <-->|F7 TPM bus| TPM
    SH <-->|F8| CLOUD
    GRD -->|F10| HOOK
    QUEUE <-->|F9| BROKER
    ALLOWED -->|F11| NET
    HUMAN <-->|F12| SHARES
    INSTALL -->|F13 start| IDR
    HELPER --> LSM
    VFS -.->|F15 cached pages| UNTRUSTED

    style TB1 stroke-dasharray: 5 5
    style TB9 stroke-dasharray: 5 5
    style TB2 stroke-dasharray: 5 5
    style TB5 stroke-dasharray: 5 5
    style TB6 stroke-dasharray: 5 5
```

### 3.4 Trust boundaries

| ID | Boundary | Why it matters | Flows |
| --- | --- | --- | --- |
| TB-1 | Between processes of the same UID | The OS does not separate them; CryptHix creates this boundary through policy. Most of the product lives here | F1, F15 |
| TB-2 | Kernel FUSE ↔ `crypthixd` | Every plaintext decision is made here, from what the kernel and `/proc` say about the caller | F1, F2 |
| TB-3 | API socket: CLI, extension, prompt UI ↔ daemon | Admin actions and approvals cross it | F3 |
| TB-4 | Human ↔ prompt and user-presence UI | The user is the final authority, and can be tricked | F4 |
| TB-5 | Daemon ↔ its local store, config and queue | Owned by the daemon user, not the human user (M-15) | F5, F6, F14 |
| TB-6 | Device ↔ cloud, git hosts and webhooks | Backends are untrusted for confidentiality and integrity | F8, F10 |
| TB-7 | Device ↔ broker and other devices | Other devices are trusted only through signed state | F9 |
| TB-8 | Daemon ↔ TPM chip | The bus between CPU and a discrete TPM can be sniffed | F7 |
| TB-9 | User space ↔ kernel and root | Trusted (AS-1); the floor of the model | all |
| TB-10 | Allowed program ↔ network | After decryption; outside CryptHix control (NG-3) | F11 |
| TB-11 | Device ↔ recovery-share holders | Paper shares and trusted people | F12 |
| TB-12 | Install and start path: binary, service unit, root helper and its BPF programs, update channel, release pipeline | Whoever controls it controls the daemon | F13 |

### 3.5 Data flows

| ID | From → to | Carries | Boundaries |
| --- | --- | --- | --- |
| F1 | Program → kernel VFS → FUSE → daemon | open, read, write, rename, unlink, mmap requests with the caller's PID, UID and GID | TB-1, TB-2 |
| F2 | Daemon → `/proc`, pidfd | Caller exe, binary hash, parent chain, cgroup, start time, environment | TB-2 |
| F3 | CLI, extension, prompt UI ↔ daemon socket | Status, approvals, admin actions, the passphrase at unlock | TB-3 |
| F4 | Human ↔ prompt UI | "Allow python3 to read project/.env?", user-presence checks | TB-4 |
| F5 | Daemon ↔ store | Shards, manifests, wrapped keys, log, snapshots | TB-5 |
| F6 | Daemon ↔ config | Policy, guard thresholds, backend list | TB-5 |
| F7 | Daemon ↔ TPM | Unseal the TPM root share | TB-8 |
| F8 | Store ↔ cloud and git backends | Ciphertext shards, manifests, log heads | TB-6 |
| F9 | Queue ↔ broker and other devices | Signed control events (P5) | TB-7 |
| F10 | Guard → webhook or SIEM | Alerts and reports | TB-6 |
| F11 | Allowed program → Internet | Whatever the program sends, including plaintext it was allowed to read | TB-10 |
| F12 | User ↔ recovery-share holders | Shamir shares (U7) | TB-11 |
| F13 | Service manager → daemon start | Binary, unit file, environment | TB-12 |
| F14 | Daemon ↔ M1 queue | Rotation, scrub, repair, re-encryption jobs | TB-5 |
| F15 | Kernel page cache → another process | **Bypass edge**: cached plaintext served without asking the daemon | TB-1 |

---

## 4. Adversaries

Ordered from weakest to strongest, in the style of the gocryptfs threat model. "Cannot" lists what the design must keep true.

| ID | Adversary | Can | Cannot (by design) | Scope | Example |
| --- | --- | --- | --- | --- | --- |
| ADV-1 | Passive backend or provider | Read every shard, name, size and upload time | Decrypt; link shards to paths beyond what timing and sizes reveal | In | Cloud provider scanning stored data |
| ADV-2 | Active malicious backend (or anyone holding backend credentials) | Serve old, altered, mixed or forked data; delete; supply key material or KDF parameters | Forge manifests, log entries or wrapped keys without signing keys | In (P4) | Compromised S3 account; hostile git host |
| ADV-3 | Network or git-host observer | See pushes, sizes, timing | Read content | In (P4, U4) | GitHub reading a repo pushed through U4 |
| ADV-4 | Offline thief (powered-off laptop, disk, discarded drive) | Unlimited offline guessing; read and change the disk; probe or glitch the TPM | Get past Argon2id, TPM and the Shamir threshold unless a share is weak or extractable | In | Stolen laptop |
| ADV-5 | Thief of a running or suspended laptop | Cold boot, DMA, TPM bus sniffing, fTPM fault injection | Get keys that were wiped on suspend (M-11); DMA past an IOMMU | Partial | Laptop taken from a café table, lid closed |
| ADV-6 | Untrusted program running as the user | Everything the UID can do: read `/proc`, call the API socket, edit files in the home folder, start allowed programs with its own arguments and environment, `ptrace` its own children | Open protected paths through the mount; touch the daemon-owned store or config; read daemon memory; with O4, `ptrace` any allowed program | In | Infostealer, fake tool in `~/Downloads` |
| ADV-7 | Malicious code inside an allowed program | Read everything the host program may read; send it over the network | Read paths the host program is not allowed | In, partial | `postinstall.js` under `node`, a git hook, an editor plugin |
| ADV-8 | AI coding agent, curious or prompt-injected | Run commands; try to leave its process tree; write code and config that the user's allowed programs run later; ask the user to run commands; send data out by fetch or DNS | Read secret classes through the mount while it is recognised as an agent | In, best effort | Claude Code, Cursor, Codex reading `.env` |
| ADV-9 | Ransomware running as the user | Rewrite files through any program the policy allows; wait out delays | Delete time-locked snapshots (E17); delete the daemon-owned store; delete compliance-mode cloud copies (E19) | In | Mass-encrypting malware |
| ADV-10 | Malware that targets CryptHix itself | Kill or unmount the client side, mount a fake vault, fake prompts, call the API socket, inject into the user's CLI | Pass protected admin actions (A14) without real user presence, once M-5 lands | In | Malware running `crypthix policy allow` or `snapshot delete` |
| ADV-11 | Removed member or revoked device | Keep old shards, wrapped keys and plaintext copied earlier | Read data written after the new epoch; read old shards after E8 retirement, unless it kept the old keys and a copy of the old ciphertext (T-87) | In (P4, P5) | Departed contractor |
| ADV-12 | Old-key finder | Use a leaked old KEK or DEK | Use it after the epoch is retired, except on ciphertext copies that outlive retirement (T-87) | In | Old backup of a key file |
| ADV-13 | Compromised broker | Drop, delay, reorder or replay events | Forge signed events (M3, M-12) | In (P5) | Hijacked RabbitMQ server |
| ADV-14 | Malicious team insider | Craft ciphertext that opens under two keys; substitute keys; probe for partitioning oracles | Pass key commitment (M-9) and authenticated keys | In (P5) | Hostile team member |
| ADV-15 | Root, kernel rootkit, eBPF rootkit, hostile OS | Everything | Read RAM inside a confidential VM (O7) | **Out** (bar raised only) | Kernel rootkit |
| ADV-16 | Supply-chain attacker against CryptHix | Ship malicious code in a dependency, CI or a release | Pass reproducible builds, signed releases and review unnoticed (1.0) | In (process) | Malicious crate update |
| ADV-17 | Quantum adversary, harvest now and decrypt later | Record wrapped keys and key exchanges today, break X25519 later | Break 256-bit symmetric keys or ML-KEM-768 | In (P4) | Nation-state archive |

---

## 5. Assumptions and non-goals

### 5.1 Assumptions

If an assumption fails, the properties that depend on it fail too. Section 6 names the dependencies.

| ID | Assumption |
| --- | --- |
| AS-1 | The kernel, root and firmware are not compromised (ADV-15 is out of scope). The IOMMU is on. |
| AS-2 | One human per UID, and that human is not the adversary. |
| AS-3 | The audited primitives and crates (XChaCha20-Poly1305, HKDF-SHA256, Argon2id, Ed25519, X25519, ML-KEM-768, BLAKE3, SHA-256) and the kernel random number generator (`getrandom`) are correct and unbroken. No user-space RNG is used for keys or nonces (M-36). |
| AS-4 | The daemon's per-request UID check (M-15) is correct. Other UIDs reach the mount at all only because it uses `allow_other` (see 3.1). |
| AS-5 | The user reads a prompt before answering it. Prompt fatigue weakens this (T-11). |
| AS-6 | Swap is encrypted or off, and hibernation images are encrypted. If not, A9 warns and SP-B6 and SP-B7 are downgraded. `memfd_secret` blocks hibernation while it holds keys, so M-11 drops them first. |
| AS-7 | For freshness (from P4) at least one honest device or one published log head exists that the attacker cannot roll back. |
| AS-8 | The clock is roughly right. Time is used only for expiry and delays, never as the only proof of freshness. |
| AS-9 | Degraded mode: Yama `ptrace_scope ≥ 1`. Full mode: BPF-LSM is active. |
| AS-10 | Until reproducible builds exist (1.0), the build and release pipeline is honest. |
| AS-11 | Fewer than t recovery-share holders collude. |

### 5.2 Non-goals

| ID | We do not protect against |
| --- | --- |
| NG-1 | Root or kernel attackers without a confidential VM (O7). |
| NG-2 | Someone sitting at the unlocked, running session. |
| NG-3 | What an allowed program does with plaintext it was allowed to read: sending it over the network, pasting it, logging it. CryptHix is not a DLP product. |
| NG-4 | Secrets that already live outside the vault: environment variables, shell history, clipboard, desktop keyrings, files outside the mount. |
| NG-5 | Malware on the rest of the machine. CryptHix is not an antivirus or EDR. |
| NG-6 | Hiding that a vault exists (deniability). |
| NG-7 | Traffic analysis beyond what padding buckets (E3) give. |
| NG-8 | Availability when every backend fails at the same time. |
| NG-9 | Microarchitectural side channels (Spectre-class, cache timing). |
| NG-10 | A user coerced into unlocking. |
| NG-11 | Plaintext copies made by a member or device while it still had access. |
| NG-12 | Secrets forwarded out of the vault's reach on purpose: SSH agent and git credential forwarding into containers or remote hosts. |
| NG-13 | Cloud agents and browser agents. They never call the mount, or call it from inside a browser that cannot be told apart from the user (T-69). |

---

## 6. Security properties

Two tiers, following the Keybase KBFS split:

- **Tier C (cryptographic)** holds even if every backend, the broker and the network are fully hostile.
- **Tier B (access control)** holds only while the kernel, the daemon and the user session are intact. Tier B is honest best effort; it is where most of the product's value is, and where most of the residual risk is.

### 6.1 Tier C: cryptographic

| ID | Property | Holds from | Breaks when |
| --- | --- | --- | --- |
| SP-C1 | Contents are confidential at rest and on every backend | P1 | Root threshold reached (section 9); host compromised while unlocked |
| SP-C2 | Each object's integrity and authenticity is checked (AEAD tag, signed manifest); tampering returns an error, never wrong plaintext | P1 | Signing key stolen (T-34) |
| SP-C3 | Chunks and objects cannot be swapped, reordered, truncated, replayed from another version or spliced from another vault (M-8) | P1 ([format spec](format-spec.md#2-goals-leakage-and-limits): chunk AAD plus the signed manifest) | AAD incomplete (T-35) |
| SP-C4 | Key commitment: a ciphertext opens under only one key (M-9) | P1 format; matters from P4 | Not adopted |
| SP-C5 | Freshness: rollback, freeze and mix-and-match are detected; forks are detected when devices compare log heads (fork consistency) | Per-device monotonicity in P1 (`root_seq`); full in **P4** (E18) | All devices offline and no published head (AS-7); a device with no state in P1 |
| SP-C6 | Retirement: a retired epoch's keys decrypt nothing still stored | **P4** (E8) | Snapshots still pin the old epoch; old ciphertext and wrapped keys survive inside a retention window (T-87); KEKs can be re-derived from the root unless M-34 holds (T-79); kept key files plus a later root compromise, unless the root is rotated |
| SP-C7 | The genome log is tamper-evident (hash chain, signatures, per-device keys M-14) | P3 (E12) | Signing key stolen; rollback before E18 |
| SP-C8 | Recovering the root needs t of n shares | P4 (U7); before that the passphrase alone, or the printed recovery sheet alone, which is the root (format spec FS-42) | A share is weak or extractable (T-25, T-28); device-key path (T-32) without M-14 |
| SP-C9 | Key wrapping stays confidential against a future quantum adversary | P4 (E13) | ML-KEM-768 broken (the hybrid keeps X25519) |
| SP-C10 | Tree authenticity: no file can be silently removed, and no path remapped to another object (M-40) | P1 format; P3 with the log | Signing key stolen; rollback before E18 |
| SP-C11 | Backends learn nothing about contents from chunk sizes or boundaries (M-39) | P1 format | Manifests or shard headers stored in clear |

### 6.2 Tier B: access control

| ID | Property | Holds from | Full vs Degraded mode |
| --- | --- | --- | --- |
| SP-B1 | Only allowed (program, path) pairs receive plaintext through the mount | P2 | Degraded: injection and forced crash dumps of allowed programs are open (T-08, T-64) |
| SP-B2 | Processes recognised as an AI agent are denied secret classes | P2 | **Best effort in both modes** (T-05, T-14) |
| SP-B3 | Weakening protection needs real user presence | P2 (phishable), M-5 (not phishable) | Same in both |
| SP-B4 | Attacks on the vault are detected and answered (alert, throttle, freeze, rotate) | P3 | Evadable (T-23, T-48) |
| SP-B5 | Recovery points cannot be destroyed quickly | P3 locally (E17, daemon-owned store); P4 off-device (E19) | Same in both, thanks to M-15 |
| SP-B6 | Plaintext is not written to leak paths (swap files, caches, `/tmp`) | P3 (A9) | Partial in both |
| SP-B7 | Key material cannot be read by the human user's processes | P2 (O1 from P1, M-15 from P2; in P1 the CLI holds keys as the user). O1 landed in P1 as key memory protection levels (`secure_mem`); the boundary against the human user still needs M-15 | Same in both |
| SP-B8 | Fail closed: without a live, genuine daemon there is no plaintext | P2 | Fake mount (T-17) needs M-5 to detect |

---

## 7. What can go wrong (threat catalogue)

Columns: STRIDE letter(s) (**S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege), the flow it crosses, the adversaries, and a public precedent where one exists (links in [section 17](#17-references)). Mitigations, risk ratings and phases are in [section 11](#11-what-we-do-about-it-mitigations-and-traceability). Threats T-61 and above were added after the persona review in v0.2.

### 7.0 STRIDE by trust boundary

Generated from the tables below: each threat appears under every boundary its flows cross, once per STRIDE letter.

| Boundary | S | T | R | I | D | E |
| --- | --- | --- | --- | --- | --- | --- |
| TB-1 same-UID processes | T-15, T-17, T-66, T-69 | T-07 | T-23 | T-01, T-08, T-17, T-64, T-65, T-72 | T-16, T-23, T-48, T-75 | T-02, T-05, T-06, T-08, T-09, T-14, T-15, T-62, T-66–T-69, T-72, T-74 |
| TB-2 FUSE ↔ daemon | T-03, T-04, T-10, T-61, T-63, T-66 | T-04 |  |  |  | T-61, T-66 |
| TB-3 API socket | T-19 |  | T-76 |  | T-49, T-76 | T-19, T-74 |
| TB-4 human ↔ prompts | T-11, T-17, T-20, T-69 |  |  | T-17 | T-80 | T-11, T-69, T-71 |
| TB-5 daemon ↔ store | T-34, T-52, T-83 | T-21, T-22, T-24, T-26, T-35, T-38, T-52, T-77, T-81, T-83, T-94 | T-34, T-76 | T-32, T-38, T-79, T-81, T-94 | T-22, T-50, T-76 |  |
| TB-6 device ↔ backends | T-37, T-82, T-83, T-95 | T-26, T-35, T-36, T-39, T-41–T-44, T-47, T-78, T-83, T-86 |  | T-36, T-40, T-46, T-54–T-56, T-58, T-59, T-82, T-84, T-85, T-87, T-97 | T-39, T-45, T-46, T-88, T-89, T-92, T-93, T-98 | T-95 |
| TB-7 device ↔ broker | T-52, T-82, T-95 | T-36, T-52 |  | T-36, T-58, T-82 | T-53 | T-95 |
| TB-8 TPM bus |  | T-29 |  | T-27, T-28 | T-51 |  |
| TB-10 program ↔ network |  |  |  | T-12, T-70 |  |  |
| TB-11 share holders | T-33 | T-33 |  |  |  |  |
| TB-12 install and update path | T-96 | T-18, T-57, T-78, T-96 |  |  | T-73 | T-57, T-73 |
| No single flow (offline, hardware, crash, privacy) |  | T-90, T-91 |  | T-13, T-25, T-30, T-31, T-60 | T-90 | T-60 |

### 7.1 Access and identity

| ID | Threat | STRIDE | Flow | ADV | Precedent |
| --- | --- | --- | --- | --- | --- |
| T-01 | **Page cache and mmap reuse.** Once the kernel caches a file's pages, later reads and mmaps by *other* processes are served without asking the daemon | I | F15 | 6, 7, 8 | Kernel FUSE caching behaviour |
| T-02 | **File-descriptor passing.** An allowed process opens a secret and passes the descriptor (SCM_RIGHTS, inheritance across `exec`, reopen through `/proc/<pid>/fd`) to a denied one; the daemon never sees a second open | E | F1 | 7, 8 | — |
| T-03 | **Caller identity races.** The FUSE PID is the calling thread's TID; writeback and readahead arrive as PID 0 or a kernel thread; a PID can be reused or `exec` a different binary between check and use | S | F2 | 6 | PID-reuse races fixed by pidfd |
| T-04 | **Spoofed or swapped program identity.** `comm` and `argv` are set freely (`prctl(PR_SET_NAME)`), so name matching is worthless; an "allowed" binary in a user-writable path (`~/.local/bin`, nvm, a venv) can be replaced | S, T | F2 | 6 | — |
| T-05 | **Agent leaves its process tree.** Double fork and reparenting to init or a subreaper, `setsid`, `systemd-run --user`, a tmux or screen server, `at` or cron, D-Bus activation, VS Code tasks | E | F1 | 8 | — |
| T-06 | **An allowed interpreter runs anything.** Allowing `python3`, `node` or `bash` allows `python3 -c`, `node -e`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `LD_PRELOAD`; `git -c core.sshCommand=…`; ssh `ProxyCommand`. "Only binary X may read" falls to whoever drives X | E | F1 | 6, 7 | Chrome App-Bound Encryption bypass (2024–2026) |
| T-07 | **Steering configs rewritten.** An attacker edits A-9 files (git hooks, `core.hooksPath`, `~/.ssh/config`, `package.json` scripts, `tasks.json`, shell rc) so that an allowed program or agent later runs attacker code with its access. Agent configs in a cloned repo can run before any trust prompt | T | F1 | 6, 8 | Shai-Hulud lifecycle scripts; Claude Code CVE-2025-59536 and CVE-2026-21852; Codex CLI CVE-2025-61260; Cursor CurXecute and MCPoison |
| T-08 | **Injection into an allowed program.** `ptrace`, `process_vm_readv`, `/proc/<pid>/mem`, or `LD_PRELOAD` at launch. Yama level 1 still lets an attacker trace an allowed program it started itself | E, I | F1 | 6, 7 | Chrome ABE bypass; tj-actions read runner memory (as root on a CI runner, 2025) |
| T-09 | **Path tricks.** Symlinks, hard links, renaming a secret out of its class, server-side copies (`copy_file_range`) from a secret file into an ordinary path, case and Unicode normalisation tricks | E | F1 | 6, 8 | — |
| T-10 | **Callers from other UIDs and namespaces.** With `allow_other`, other UIDs reach the mount. PIDs from containers and Flatpak do resolve, but their exe and parent chain come from images the attacker may have chosen; portals proxy reads | S | F2 | 6 | — |
| T-11 | **Prompt fatigue and misleading prompts.** Too many prompts get "always allow"; an attacker names its binary like a trusted tool | S, E | F4 | 6, 8 | — |
| T-61 | **Cross-UID identity.** A daemon running as its own non-root user cannot read `/proc/<pid>/exe` or `environ` of the human user's processes (ptrace access check), so identity resolution fails or needs privilege | S, E | F2 | 6 | `proc_pid_exe(5)` access rules |
| T-62 | **Mount privileges.** A non-root daemon mounting with `allow_other` needs `user_allow_other` in `/etc/fuse.conf`, which lets every local user mount `allow_other` FUSE filesystems; the mountpoint belongs to the human user | E | F1 | 6 | `mount.fuse3(8)` |
| T-63 | **Namespace and bind-mount spoofing.** `unshare -Urm` plus a bind mount puts any binary at `/usr/bin/ssh`; a container ships its own `/usr/bin/python3`; mtime is user-settable, so a hash cache keyed on inode and mtime can be fooled | S | F2 | 6 | Ubuntu user-namespace restriction bypasses (Qualys, 2025) |
| T-64 | **Forced crash dump.** Same-UID malware sends a fatal signal to an allowed program after it read a secret; the core dump (for example via `coredumpctl`) is readable by the same user. Same result as `ptrace`, without touching ptrace hooks | I | F1 | 6, 7 | `core(5)` |
| T-65 | **Secret metadata without content.** Listing, `stat`, inotify or unprivileged fanotify on the mount, and `/proc/<pid>/fd` and `maps` of allowed programs, show which secret files exist and when they are used, and help tell canaries apart | I | F1 | 6, 8 | `fanotify(7)` |
| T-66 | **Containers, devcontainers and remote editors.** Inside rootful Docker, container UID 1000 is host UID 1000; the exe is inside the image and the parent chain ends at `containerd-shim`; Dev Containers forward the SSH agent and git credential helper; Remote-SSH extensions can reach the local machine | S, E | F1, F2 | 6, 7, 8 | VS Code credential sharing docs; Calif "vibe hacking" research |

### 7.2 AI agents, exfiltration and supply chain

| ID | Threat | STRIDE | Flow | ADV | Precedent |
| --- | --- | --- | --- | --- | --- |
| T-12 | **Exfiltration after a legitimate read.** Plaintext an allowed program or agent read leaves over DNS, web fetch or an MCP tool | I | F11 | 7, 8 | Claude Code CVE-2025-55284 (DNS), CVE-2026-54316 (WebFetch); GitHub MCP toxic agent flow |
| T-13 | **Secrets outside the mount.** Exported environment variables, shell history, clipboard | I | — | 6, 8 | Knostic and The Register on agents reading `.env` and `printenv` |
| T-14 | **Agents that do not descend from an agent binary.** MCP servers started by the editor, language servers, agents running inside the editor process (in-editor assistants) | E | F1 | 8 | In-editor assistants share the editor's process (see T-69) |
| T-15 | **Malware drives an installed AI CLI.** A `postinstall` script runs `claude`, `gemini` or `q` with permission checks disabled to search for secrets; the agent is a *child* of `node`, and may only list paths while the parent script reads them (T-68) | S, E | F1 | 7, 8 | nx/s1ngularity (Aug 2025) |
| T-67 | **Confused deputy through agent-written code.** The agent edits `app.py`, a test, `conftest.py`, `build.rs`, a `Makefile` or a lockfile (possibly adding a hallucinated package); the user later runs it, and the allowed `python`, `cargo` or `node` reads `.env` and sends it out | E | F1 | 8 | Slopsquatting (2025–2026); CVE-2025-59536 |
| T-68 | **Interpreter grants under package managers.** A rule that lets `node` or `python` read `.env*` also applies inside `npm install`, pip or uv build backends and `cargo` build scripts | E | F1 | 7 | nx/s1ngularity |
| T-69 | **Editor extension host.** Every extension and in-editor assistant (Copilot, Cline, Continue, Amazon Q, CryptHix's own A5) runs in one extension-host process with the editor's exe; allowing the editor allows them all, and a malicious extension can fake CryptHix's feed and prompts. Browser agents behave the same inside an allowed browser | E, S | F1, F4 | 7, 8 | GlassWorm Open VSX worm (2025); Amazon Q extension wiper prompt (2025) |
| T-70 | **Plaintext copies outside the vault.** Agent transcripts and file history (`~/.claude/projects`, `~/.codex/sessions`, `~/.cursor`), VS Code Local History and backups keep full copies of secrets the user opened or pasted | I | F11 | 6 | Claude Code `.claude` directory docs |
| T-71 | **Social escape and carve-outs.** The agent asks the user to run a command, or the user exempts the agent from rules for `git` or `gh`, after which `git -c credential.helper=…` or `core.sshCommand` runs anything | E | F4 | 8 | — |
| T-72 | **Malicious MCP servers and their tokens.** A malicious or compromised MCP package runs outside the agent tree and needs tokens, which users then allow or store in plain `.mcp.json` | I, E | F1 | 7, 8 | postmark-mcp (2025); mcp-remote CVE-2025-6514 |

### 7.3 Attacks on CryptHix itself

| ID | Threat | STRIDE | Flow | ADV | Precedent |
| --- | --- | --- | --- | --- | --- |
| T-16 | **Kill or unmount.** Stop the client side or unmount the vault so the user works without protection, or simply deny service | D | F1 | 10 | EDR killers |
| T-17 | **Fake mount or fake UI.** A process mounts its own FUSE filesystem at `~/vault`, or draws a lookalike prompt, to capture plaintext writes or the passphrase | S, I | F1, F4 | 10 | — |
| T-18 | **Swap the daemon or its unit.** Replace the binary, unit file or environment so the next start is hostile | T | F13 | 10, 16 | — |
| T-19 | **API socket abuse.** Same-UID code calls admin methods directly, or impersonates the CLI | S, E | F3 | 6, 10 | — |
| T-20 | **Phishing user presence.** Fake polkit or zenity dialog, captured passphrase, `sudo` alias in a shell rc file | S | F4 | 10 | Linux sudo-password stealers (2025–2026) |
| T-21 | **Edit policy directly.** Change `policy.toml` or `guard.toml` on disk instead of through A14 | T | F6 | 6, 10 | — |
| T-22 | **Delete or corrupt the store.** Remove shards, wrapped keys or the log so the vault cannot be read | D, T | F5 | 9, 10 | Ransomware deleting shadow copies |
| T-23 | **Evade the guard.** Tell canaries from real files, stay under rate thresholds, train learning mode (A16) to accept bad behaviour | R, D | F1 | 7, 9, 10 | — |
| T-24 | **Queue injection.** Put a forged job in the M1 queue, for example "retire epoch now" | T | F14 | 10 | — |
| T-73 | **Silent BPF-LSM detach and helper misuse.** BPF-LSM programs stay attached only while a link or pin holds them; a crashed helper silently drops the system to Degraded mode. A compromised daemon that writes the BPF maps controls kernel policy | D, E | F13 | 10 | — |
| T-74 | **Compromise of the daemon itself.** Memory-safety bugs in FUSE, API or TOML parsing, or in `unsafe` code in dependencies (`fuser`, `aya`), give an attacker the process that holds every key | E | F1, F3 | 6, 10 | — |
| T-75 | **The guard turned against the user.** Any same-UID process (or an indexer) touches a canary to freeze the vault again and again, or to force repeated full re-encryption (egress, upload limits, locked copies doubling storage); the user then switches the guard off | D | F1 | 6, 9, 10 | — |
| T-76 | **Repudiation and log flooding.** Approvals are not signed, so nobody can show who allowed what; the local log tail can be cut before E18; floods of denied requests fill the disk | R, D | F3, F5 | 10 | — |
| T-77 | **Clock manipulation.** Moving the clock (or NTP) shortens the E17 deletion delay, guard windows and token expiry | T | F14 | 10 | — |

### 7.4 Keys, memory and hardware

| ID | Threat | STRIDE | Flow | ADV | Precedent |
| --- | --- | --- | --- | --- | --- |
| T-25 | **Offline passphrase guessing.** Before TPM and Shamir, the passphrase is the whole root | I | — | 4 | — |
| T-26 | **KDF parameter downgrade.** A tampered key file asks for weak Argon2id parameters | T | F5, F8 | 2, 4 | Seafile KDF downgrade (2024) |
| T-27 | **TPM bus sniffing.** The unsealed TPM share is read off the LPC or SPI bus | I | F7 | 4, 5 | BitLocker key sniffed with a Raspberry Pi Pico |
| T-28 | **Firmware TPM fault injection.** Voltage glitching extracts everything an AMD fTPM sealed, so "2 of 3" becomes "passphrase only" for a stolen laptop | I | F7 | 4 | faulTPM (2023) |
| T-29 | **Weak or brittle PCR policy.** Sealing to PCR 7 alone is bypassable; sealing to many PCRs breaks on every firmware update and users switch it off | T | F7 | 4 | systemd-cryptenroll discussions |
| T-30 | **Cold boot, suspend and DMA.** Keys stay in RAM while the lid is closed | I | — | 5 | Cold boot attacks on sleeping laptops |
| T-31 | **Memory hygiene.** Keys or plaintext leak through core dumps, swap, hibernation, or derived keys and buffers kept outside protected memory | I | — | 4, 6 | `memfd_secret` limits (LWN) |
| T-32 | **Device key bypasses the threshold.** [Vision 5.4](project-vision.md#54-key-hierarchy) wraps the active epoch KEK to each device key, so one stolen device key opens current data without the 2-of-3 root | I | F5 | 4, 11 | — |
| T-33 | **Shamir share tampering.** Forged, substituted or mixed-version shares (plain Shamir shares are malleable) | S, T | F12 | 4, 11 | — |
| T-34 | **One signing key for the whole vault.** [Vision 5.4](project-vision.md#54-key-hierarchy) derives a single Ed25519 key from the root; entries cannot be tied to a device and one device can forge the whole log | R, S | F5 | 10, 11 | — |
| T-79 | **Retired keys can be re-derived.** The first vision draft derived each epoch KEK from the root with HKDF (fixed by format spec FS-33), so "keys destroyed" is impossible: whoever gets the root later re-derives every retired KEK | I | F5 | 4, 12 | — |
| T-80 | **Forgotten passphrase before U7.** In P1–P3 the passphrase is the whole root, so forgetting it loses the vault; [vision 5.8](project-vision.md#58-restore-and-recovery) promises U7, which only arrives in P4 | D | F4 | — (accident) | — |
| T-81 | **Repeated randomness.** A VM snapshot restore or a forked process with a user-space RNG repeats nonces and IDs. The kernel reseeds after a restore only when the hypervisor exposes `vmgenid`; without it, randomness replays. Every nonce is hedged with the key, AAD and plaintext, so a replay repeats a nonce only for an identical seal; random IDs and fresh keys can still repeat, and the root's compare-and-swap rejects a colliding commit (residual risk, [format spec FS-01, FS-29](format-spec.md#4-identifiers-primitives-and-randomness)) | I, T | F5 | 2 | vmgenid reseeding (LWN) |

### 7.5 Cryptography and formats

| ID | Threat | STRIDE | Flow | ADV | Precedent |
| --- | --- | --- | --- | --- | --- |
| T-35 | **Weak binding.** AAD of only object ID, chunk index and epoch ([vision 5.3](project-vision.md#53-write-and-read-data-flow)) allows truncation (no final-chunk marker), replay of an older version, and splicing from another vault | T | F5, F8 | 2 | MEGA (2022), Nextcloud E2EE (2024), Sync, pCloud, Icedrive, Seafile, Tresorit (2024) |
| T-36 | **No key commitment.** A ciphertext crafted to decrypt validly under two keys (invisible salamanders, partitioning oracles) | T, I | F8, F9 | 2, 14 | Len, Grubbs, Ristenpart (USENIX Security 2021) |
| T-37 | **Key substitution.** A backend or insider supplies its own public key or wrapped key and the client trusts it | S | F8 | 2, 14 | 2024 E2EE cloud storage breaks |
| T-38 | **Nonce misuse.** XChaCha's 192-bit nonces, hedged with the key, AAD and plaintext (format spec FS-29), are safe. Per-object DEKs rarely reach AES-GCM's usage limits; the real AES-GCM risks are nonce repetition after a VM restore or fork (T-81) and no key commitment (T-36) | I, T | F5 | 2 | — |
| T-39 | **Parser bugs on hostile input.** Malformed manifests, shards, log entries or tokens from a backend crash or confuse the daemon | T, D | F8 | 2 | — |
| T-40 | **Compression size oracle.** Compressing attacker-influenced data together with secrets leaks the secret through ciphertext size | I | F8 | 1, 2 | CRIME, BREACH; injection attacks on E2EE backups (Fábrega et al., IEEE S&P 2024) |
| T-78 | **Downgrade.** A backend rewrites objects with an older format version or a weaker suite ("XChaCha or AES-GCM", "SHA-256 or BLAKE3") to drop AAD fields; or the user is moved to an older, vulnerable CryptHix release | T | F8, F13 | 2, 16 | Seafile downgrade (2024) |
| T-82 | **Hybrid KEM pitfalls.** A naive combiner of X25519 and ML-KEM shared secrets; KEM wraps that do not authenticate the sender (anyone can wrap a KEK to a device); timing leaks in ML-KEM code | S, I | F8, F9 | 2, 14 | KyberSlash (2024) |
| T-83 | **Ambiguous encodings.** Non-canonical encodings, one signing key across manifests, log entries and events without a context label, non-strict Ed25519 verification, and a Merkle tree without leaf and node separation allow type confusion and second preimages | T, S | F5, F8 | 2 | RUSTSEC-2022-0093; RFC 6962 |
| T-84 | **Chunk-boundary fingerprinting.** The sequence of FastCDC chunk sizes, and `plaintext_len` and `chunk_index` in clear, fingerprint file contents; padding hides sizes but not count or order. Keyed chunkers have been broken from observed sizes | I | F8 | 1, 2 | Chunking attacks (ePrint 2025/558, 2025/532) |
| T-85 | **Deduplication oracle.** A content-derived chunk ID, or whether an upload happens at all, confirms that a file is already stored | I | F8 | 1, 14 | Harnik et al. (2010) |

### 7.6 Storage and freshness

Named in the terms used by TUF and SUNDR.

| ID | Threat | What the attacker does | STRIDE | ADV |
| --- | --- | --- | --- | --- |
| T-41 | Rollback | Serves an older, validly signed vault, object or log | T | 2 |
| T-42 | Freeze | Serves the same stale state forever | T | 2 |
| T-43 | Mix-and-match | Combines manifests from different points in time | T | 2 |
| T-44 | Fork | Shows different histories to different devices | T | 2 |
| T-45 | Deletion with stolen credentials | Deletes the cloud copies. S3 Object Lock in *governance* mode can be bypassed by anyone with `s3:BypassGovernanceRetention`. Google Drive and Dropbox offer only admin-controlled retention (Google Vault, Dropbox Data Governance) or revision pinning the owner can undo; none resists the account's own credentials | D | 2, 9 |
| T-46 | Backend credential theft | Reads metadata, deletes data, uploads junk | I, D | 6, 2 |
| T-47 | Shard poisoning | A corrupted shard silently corrupts Reed-Solomon reconstruction | T | 2 |
| T-86 | Tree tampering | Drops a manifest so a file vanishes, or swaps the path mapping between objects; each manifest alone still verifies | T | 2 |
| T-87 | Retention outlives retirement | Object Lock, snapshots and replicated wrapped keys keep old-epoch ciphertext and keys readable after "retirement"; crypto-shredding for GDPR fails while any locked key copy exists | I | 2, 11, 12 |
| T-88 | Retention-policy edits and long dwell | Lifecycle rules, versioning suspension or SSE-C re-encryption on the backend get around E17; attackers dwelling longer than the delay (median 11–14 days) outwait it | D | 2, 9 |
| T-89 | Repair amplification | Reports shards as missing or bad so metabolism rebuilds them, burning egress and API quota; a lost backend triggers a rebuild storm on the rest | D | 2 |
| T-90 | Concurrent writers and crashes | Two devices write the same object; a crash in the middle of rotation, repair or a multipart upload leaves torn state | T, D | — |
| T-91 | Corruption before encryption | Non-ECC RAM, a faulty CPU, or a bug in the compression or erasure-coding library corrupts data before it is hashed, so every shard is "valid" | T | — |
| T-92 | Losing a backend for non-technical reasons | OAuth refresh tokens expire or are silently revoked; a provider suspends the account or the whole CryptHix app (Drive API terms restrict sharding tools); legal compulsion freezes data | D | 2 |
| T-93 | Compliance-mode lock-in and locked junk | No one can delete or shorten locked data; a wrong retention or a stolen put-only key uploading junk costs money for the whole term | D | 2, 9 |

### 7.7 Ransomware and destruction

| ID | Threat | STRIDE | Flow | ADV | Precedent |
| --- | --- | --- | --- | --- | --- |
| T-48 | **Detection evasion.** Intermittent encryption (every N bytes), base64-encoded output with low entropy, slow encryption under rate baselines; legitimate high-entropy writers (compilers, archivers, git packs) cause false positives | D | F1 | 9 | LockFile, BlackCat, PLAY, Black Basta; PromptLock (2025) |
| T-49 | **Snapshot exhaustion or waiting out the delay.** Fill the quota so old snapshots are pruned, or schedule deletion and wait 7 days unnoticed | D | F3 | 9, 10 | restic `forget` abuse |
| T-50 | **Make the vault unrecoverable.** Destroy wrapped keys or the log, not the data | D | F5 | 9, 10 | — |
| T-51 | **TPM lockout.** A TPM clear, firmware update or motherboard swap before emergency access (U7) exists leaves no way back in | D | F7 | — (accident) | — |
| T-94 | **Restoring malware or leaking plaintext during recovery.** The "last clean snapshot" already contains a dormant payload or poisoned steering files; a restore drill writes plaintext to a scratch area | T, I | F5 | 9 | — |

### 7.8 Bus, devices and key lifecycle

| ID | Threat | STRIDE | Flow | ADV | Precedent |
| --- | --- | --- | --- | --- | --- |
| T-52 | **Event replay or misdelivery.** A valid signed event (`rotation`, `revoke`) is replayed, reordered or sent to the wrong vault or device | S, T | F9, F14 | 13 | — |
| T-53 | **Dropped or delayed events.** The broker hides a revocation or an alert | D | F9 | 13 | — |
| T-54 | **Revocation lag.** With KEK-only rotation (E7), a revoked device that cached DEKs reads existing data until DEK rotation (E8) finishes | I | F8 | 11 | — |
| T-55 | **Old key leak.** A KEK or DEK found in an old backup decrypts data of its epoch | I | F8 | 12 | — |
| T-56 | **Removed member keeps copies.** Old shards plus old wrapped keys | I | F8 | 11 | — |
| T-95 | **Token theft and stale revocation.** Biscuit tokens stored in `.git-credentials` or similar are stolen; holders attenuate tokens offline; revocation lists reach verifiers late | S, E | F8, F9 | 6, 11 | — |

### 7.9 Releases, post-quantum and metadata

| ID | Threat | STRIDE | Flow | ADV | Precedent |
| --- | --- | --- | --- | --- | --- |
| T-57 | **Compromised CryptHix dependency, build or release.** A malicious crate (runtime payload, `build.rs` or proc macro), or a hijacked GitHub Action tag | T, E | F13 | 16 | `faster_log` and `async_println` crates (2025); trivy-action tag hijack (2026) |
| T-58 | **Harvest now, decrypt later** on X25519-wrapped keys | I | F8, F9 | 17 | NIST IR 8547 timeline |
| T-59 | **Metadata leaks** through webhooks, the deny log, incident reports, shard sizes and timing (section 10) | I | F8, F10 | 1, 3 | — |
| T-60 | **Root or kernel compromise** reads keys and plaintext from memory | I, E | all | 15 | eBPF rootkits (LinkPro) |
| T-96 | **Impersonating CryptHix.** Typosquatted crates, extensions or packages; a stolen release-signing key or publisher account (A-18) | S, T | F13 | 16 | — |
| T-97 | **Personal data in monitoring.** In teams, the deny log, process trees, baselines and telemetry are employee monitoring; shard placement can move personal data across borders | I | F10 | — (privacy) | — |
| T-98 | **Oversized or lopsided tree node.** A tree node limited only by its entry count grows with entry size: anyone who can create files (long paths, long symlink targets, unknown keys a newer or hostile writer adds, located refs of 255 shard IDs) makes a node of tens of MiB that no pack or CBOR document can hold, so every later index build, rebuild and commit fails (denial of service of all commits), and a hostile backend or writer can hand a reader a node of any size to decode. The cure for rewriting every node on a small change (content-defined node boundaries) opens a second way to hurt: whoever picks names (and so index keys) and can predict where nodes end can make chains of tiny nodes, deep trees, or runs of nodes cut at the size bounds, so that small changes rewrite large runs of a tree, as Dolt's unkeyed chunker hash allows | D | F8 | 2 | Dolt prolly-tree chunkers, restic tree blobs, Breaking and Fixing Content-Defined Chunking (ePrint 2025/558) |

---

## 8. Attack trees

Three goals are worth a tree because they combine many threats. **OR** means any child is enough; **AND** means every child is needed. Threat IDs are in brackets.

### 8.1 Read secret plaintext without approval

```mermaid
flowchart TD
    G1["GOAL: read a secret-class file without approval"] --> OR1{OR}
    OR1 --> M["Through the mount"]
    OR1 --> MEM["From memory"]
    OR1 --> OFF["Offline, from a stolen device"]
    OR1 --> BK["From a backend"]
    OR1 --> POST["After a legitimate read<br/>(T-12, T-13: non-goal NG-3, NG-4)"]
    M --> ORM{OR}
    ORM --> M1["Spoof identity<br/>T-03, T-04, T-10, T-61, T-63, T-66"]
    ORM --> M2["Leave the agent tree<br/>T-05, T-14, T-15"]
    ORM --> M3["Drive an allowed program<br/>T-06, T-07, T-67, T-68, T-69, T-71"]
    ORM --> M4["Reuse cache or descriptor<br/>T-01, T-02"]
    ORM --> M5["Path trick<br/>T-09"]
    ORM --> M6["Get the user to approve<br/>T-11, T-17, T-20"]
    MEM --> ORX{OR}
    ORX --> X1["Inject into or crash-dump<br/>an allowed program T-08, T-64"]
    ORX --> X2["Dump, swap or transcript leak<br/>T-31, T-70"]
    ORX --> X3["Cold boot or DMA<br/>T-30"]
    OFF --> ORO{OR}
    ORO --> O1["Guess passphrase<br/>T-25, T-26"]
    ORO --> O2["Attack TPM<br/>T-27, T-28, T-29"]
    ORO --> O3["Use a device key or old key<br/>T-32, T-79"]
    BK --> ORB{OR}
    ORB --> BK2["Binding or commitment flaw<br/>T-35, T-36"]
    ORB --> BK3["Key substitution<br/>T-37, T-82"]
    ORB --> BK4["Fingerprint chunks or dedup<br/>T-84, T-85"]
```

### 8.2 Destroy data beyond recovery

Each phase removes a branch: the daemon-owned store (M-15) from P2, snapshots and their lock (E11, E17) in P3, immutable off-device copies (E19) in P4.

```mermaid
flowchart TD
    G2["GOAL: destroy vault data beyond recovery"] --> AND1{AND}
    AND1 --> L["Destroy the live files<br/>T-48 via an allowed program"]
    AND1 --> S["Destroy local recovery points<br/>T-22, T-49, T-50, T-94"]
    AND1 --> R["Destroy off-device copies<br/>T-45, T-46, T-88, T-92"]
    AND1 --> N["Keep the user from noticing<br/>T-16, T-20, T-23, T-75, T-77"]
    S -.-> S1["Blocked by M-15 from P2,<br/>E11 and E17 from P3"]
    R -.-> R1["Blocked by E19 compliance mode<br/>in a separate account, P4"]
```

### 8.3 Forge or roll back the genome log

```mermaid
flowchart TD
    G3["GOAL: forge history or hide an event"] --> OR3{OR}
    OR3 --> K["Steal a signing key<br/>T-31, T-34"]
    OR3 --> RB["Roll back the store or a backend<br/>T-41, T-42, T-43"]
    OR3 --> FK["Fork devices<br/>T-44"]
    OR3 --> Q["Inject a queue job<br/>T-24"]
    OR3 --> RP["Deny or cut history<br/>T-76, T-77"]
    OR3 --> AMB["Exploit ambiguous encodings<br/>T-83, T-86"]
    OR3 --> EV["Replay or drop events<br/>T-52, T-53"]
```

---

## 9. Key compromise table

What an attacker gets for each combination of shares or keys, in the style of the Sigstore threat model. "2-of-3" is the default root scheme from [vision 5.4](project-vision.md#54-key-hierarchy).

| Compromised | Effect | Recovery |
| --- | --- | --- |
| Passphrase only | **P1–P3: everything**, because the passphrase is the whole root (W6). From P4: nothing on its own | Change the passphrase; from P4, re-share |
| TPM share only (for example faulTPM) | Nothing on its own | Re-share |
| Passphrase and TPM share (stolen laptop, weak or observed passphrase) | Full root key | Revoke the device (U9), emergency rotation (E8) |
| One device private key | Without M-14: current-epoch data (T-32). With M-14: nothing without the device's TPM and PIN | Revoke, then rotate (E8) |
| One recovery share | Nothing | Re-share with a new share-set version (M-18) |
| A signing key | Forge manifests and log entries for that device; no decryption | Revoke the device key; heads compared across devices |
| An old KEK or DEK | Data of that epoch until it is retired (T-55), and afterwards any copy kept inside a retention window (T-87) | Rotation and retirement (E8), M-41 |
| The root key, at a later date | Without M-34: every retired epoch, because KEKs are re-derived (T-79). With M-34: current and unretired epochs only | Emergency rotation, re-share |
| Backend credentials | Delete data (unless E19 compliance mode), read metadata | Rotate the credentials, rebuild from other backends (U8) |
| A member key (P5) | Epochs wrapped to that member | Remove the member, emergency rotation (U6) |

---

## 10. Metadata and privacy

A light LINDDUN pass (linkability, identifiability, detectability, disclosure). Contents are protected by SP-C1; this table covers what is left.

| Metadata | Who sees it | Risk | Mitigation or residual |
| --- | --- | --- | --- |
| Number of shards, size buckets, upload times | Backends, network (ADV-1, ADV-3) | Detectability, linkability of edits | E3 padding; rest is R-5 |
| Stable path names across versions | Backends | Links versions of the same file over time | No path hash on any backend; paths only inside encrypted index nodes, re-encrypted on every change ([format spec FS-70](format-spec.md#12-path-index)) |
| Genome log entry kinds and timing | Anyone holding the log (backends from P4) | Activity patterns | Log has no plaintext paths and encrypts entry kinds ([format spec 15](format-spec.md#15-genome-log-entry)); rest is R-5 |
| Deny log, incident reports, process trees | Local only | Reveal project names and tools | Stored inside the vault; never leaves without redaction |
| Webhook and SIEM payloads | Third-party services | Disclosure of paths and process names | Redact by default (T-59), opt in to detail |
| Git push size and timing | Git host | Activity patterns | R-5 |
| Commit count and times, the signing device of each root, device count, epochs, rotations and per-file size in single-file commits | Backends | Activity patterns, working hours per person in teams | Listed in [format spec 2.1](format-spec.md#21-what-a-backend-learns); R-5, and R-25 for teams |
| Broker routing keys (P5) | Broker operator | Who works with whom | Opaque IDs in routing keys; reviewed in Phase 5 |
| Behaviour baselines | Local only | A profile of the user's work habits | Stored encrypted; only alerts leave through M4, redacted |
| Chunk sizes, chunk order and dedup hits | Backends | Fingerprinting and confirmation of known files (T-84, T-85) | M-39, OQ-9 |
| `created_at` and `author_device_id` in manifests | Backends | Which device wrote what, and when | Encrypt all manifest fields except routing data (M-39) |
| Directory listings, `stat`, inotify and fanotify on the mount | Same-UID processes | Which secret files exist and when they are used (T-65) | M-23; `/proc` leaks are R-23 |
| Deny log, process trees and telemetry in teams (P5) | Team admins | Employee monitoring (T-97) | M-49; DPIA before U6 |
| Shard placement across regions | Providers, regulators | Personal data moved across borders | Region constraints in placement (M-49) |

---

## 11. What we do about it (mitigations and traceability)

### 11.1 New mitigations (design requirements)

These have no feature ID. They attach to existing backlog items and are checked in each phase review.

| ID | Mitigation | Addresses | Lands with |
| --- | --- | --- | --- |
| M-1 | **Direct I/O for secret classes.** Open secret-class files with `FOPEN_DIRECT_IO` and no `keep_cache`; never advertise `FUSE_DIRECT_IO_ALLOW_MMAP`; never use FUSE passthrough at all (it needs a plaintext backing file); invalidate cached pages when policy changes; a file handle stays bound to the identity that opened it; server-side copies check the class of both source and destination | T-01, T-02, T-09 | A1 (P2) |
| M-2 | **Race-free caller identity.** Resolve TID to TGID, take a pidfd, read `/proc`, check the process start time and exe device and inode before and after the decision; PID 0 only allowed for writeback on an already-open handle | T-03 | Program identity (P2) |
| M-3 | **Identify programs by exe, never by name or path.** Match on mount namespace, device, inode and hash of the executable (ctime or `i_version`, or the fs-verity digest, guards the hash cache; never mtime); hash through the `/proc/<pid>/exe` descriptor taken at decision time; refuse or warn on rules for binaries in user-writable paths unless pinned by hash; never trust `comm` or `argv`; callers in a non-initial mount or user namespace are denied secret classes unless a container profile allows them (OQ-3) | T-04, T-11, T-63, T-66 | Program identity, A2 (P2) |
| M-4 | **Agent launcher and own-exe matching.** `crypthix agent run claude …` starts the agent in its own cgroup (systemd scope); agent profiles match the cgroup, the ancestor chain **and** the process's own exe, so an AI CLI started by `node` is still matched | T-05, T-14, T-15 | U1 (P2) |
| M-5 | **Unphishable user presence.** A14 confirmation through a FIDO2 touch or a second device that shows the action being approved; the passphrase is never accepted from arbitrary socket callers | T-17, T-20 | A14 (P2 passphrase/polkit, then M-5) |
| M-6 | **Protect steering files.** Files in A-9 inside the vault, agent configs included, are writable only by programs the user approved for them, never by agent trees; writes to them, and to lockfiles and dependency manifests, are a guard signal | T-07, T-67 | A2, U1 (P2); guard (P3) |
| M-7 | **Policy owned by the daemon.** Policy and guard config change only through the A14 API; every change is logged (E12 from P3); files edited outside the API are ignored and raise signal S7 | T-21 | A2, A14 (P2) |
| M-8 | **Full AAD.** Bind format version, suite, vault ID, object ID, object version, chunk index, final-chunk flag (or chunk count) and epoch, either in the chunk AAD or in the signed manifest that orders the chunks. Format 0 puts vault, object, DEK and blob ID in the chunk AAD and binds version, order, count and the final chunk through the manifest's Merkle tree, so unchanged chunks can be reused (E1) | T-35 | Format spec v0, E4 (P1); [spec FS-50, FS-55–FS-57, FS-66–FS-68](format-spec.md#21-traceability) |
| M-9 | **Key commitment.** CMT-4 commitment (to the key, nonce and AAD), for example a value derived by HKDF from the DEK and nonce and checked in constant time, in every wrapped key and every blob (format 0: CX-AEAD) | T-36 | Format spec v0 (P1); CX-AEAD in `crypthix-crypto` (P1, TV-05); [spec FS-27–FS-29](format-spec.md#21-traceability) |
| M-10 | **Argon2id floor and authenticated parameters.** Calibrated to at least 1 s and well above the OWASP minimum (target 256 MiB–1 GiB); minimums enforced in code; parameters bound into the AAD of the wrapped share; passphrase strength meter at `init` | T-25, T-26 | E6 (P1); [spec FS-40, FS-41](format-spec.md#21-traceability) |
| M-11 | **Key wipe on suspend and lock.** Drop the root key and KEKs on suspend, hibernate and screen lock, and release the `memfd_secret` mappings before hibernation (which they otherwise block); re-unlock on resume | T-30 | O3 (P3) |
| M-12 | **Event envelope.** Every queue job and bus event is authenticated (a MAC under a daemon key for M1, a device signature for M3) and carries sender ID, per-sender sequence number, issue and expiry time, audience (vault, recipient) and epoch; receivers keep a replay window; destructive jobs re-check signed state before acting | T-24, T-52 | M1 (P1), M3 (P5); [spec FS-86](format-spec.md#21-traceability) |
| M-13 | **Hardening mode detection.** Detect Full vs Degraded mode at start and show it in `crypthix status` and the extension | T-08 (W11) | Daemon (P2), O4 (P3) |
| M-14 | **Per-device keys.** Each device signs with its own Ed25519 key, certified by the vault; device private keys are wrapped under the root in P1 and sealed by the TPM with a PIN once the device receives KEKs (P4) | T-32, T-34 | Format spec v0 (P1), U9 (P4); [spec FS-37, FS-49, FS-75–FS-77](format-spec.md#21-traceability) |
| M-15 | **Daemon as its own system user.** Store, keys, config and queue owned by that user; API socket checks the peer with `SO_PEERPIDFD` (Linux 6.5+; `SO_PEERCRED` plus pidfd before that) and verifies its exe through that pidfd; per-request UID check on the mount; fail closed when the daemon is gone; root helper only loads BPF-LSM | T-10, T-16, T-18, T-19, T-21, T-22, T-31 | Daemon (P2) |
| M-16 | **Recovery key at TPM enrolment.** Enrolling a TPM share prints a recovery share that works without the TPM | T-51 | O3 (P3) |
| M-17 | **Launch-environment check.** Treat an allowed program as untrusted when it runs with `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `GCONV_PATH`, `NODE_OPTIONS`, `PYTHONSTARTUP` or similar, with `-c` config overrides (`git -c`), is being traced, or its exe is `ld.so`, a memfd or a deleted file. In Full mode the environment and interpreter are recorded at `exec` by BPF hooks (M-20); in Degraded mode `/proc/<pid>/environ` can be rewritten after start, so the check is best effort | T-06, T-08, T-71 | Program identity (P2) |
| M-18 | **Verifiable, versioned shares.** Shares are random; the passphrase only encrypts its share (Argon2id, AEAD with the share-set ID as AAD), so changing it does not reissue paper shares. Feldman-verifiable shares (`vsss-rs`) or a MAC per share, share-set ID and version, constant-time field arithmetic, reject x=0 and duplicate x | T-33 | U7 (P4); passphrase share format in P1; [spec FS-42–FS-45](format-spec.md#21-traceability) |
| M-19 | **Hardened TPM use.** Salted, parameter-encrypted TPM sessions; TPM PIN with dictionary-attack lockout; signed PCR policy (systemd-pcrlock style) | T-27, T-29 | O3 (P3) |
| M-20 | **Identity broker.** In Full mode, BPF programs loaded by the root helper record each task's exe (device, inode, fs-verity digest), cgroup, interpreter and launch environment at `exec` time, and the daemon reads that record per request. In Degraded mode the daemon reads `/proc` with `CAP_SYS_PTRACE` only | T-61, T-17, T-03 | Program identity (P2), O4 (P3) |
| M-21 | **Root helper mounts.** The root helper mounts the vault and passes the `/dev/fuse` descriptor to the daemon; `user_allow_other` is never set | T-62 | Daemon (P2) |
| M-22 | **Crash-dump guard.** A BPF-LSM `task_kill` hook refuses fatal signals from non-ancestor same-UID processes to programs holding secret handles; `PR_SET_DUMPABLE=0` where possible; documented `systemd-coredump` settings (`Storage=none` for allowed programs) | T-64 | O4 (P3) |
| M-23 | **Gate metadata too.** `lookup`, `readdir`, `getattr` and `getxattr` follow the class policy, so denied programs do not learn which secret files exist; canaries match real files in timing and attributes | T-65, T-23 | A1, A2 (P2); A6 (P3) |
| M-24 | **Agent-write taint.** The daemon marks objects written by agent trees; the first secret-class read by any process in a project with unreviewed agent changes becomes *ask*, and the prompt lists the files the agent changed; `crypthix review` clears the taint | T-67 | U1 (P2) |
| M-25 | **Context-bound interpreter grants.** Interpreter rules are scoped to a project root and an interactive launch (shell or IDE run configuration) and are denied under package-manager lifecycle scripts and build backends (`npm_lifecycle_event`, pip and uv backends, `cargo` build scripts) | T-68, T-15 | A2, U2 (P2) |
| M-26 | **No secrets to editors and browsers by default.** Editor, Electron and browser exes are never allowed secret classes by default; approvals are never accepted from the VS Code extension alone, only from the daemon's own prompt or M-5 | T-69, T-17 | A2, A3, A5 (P2) |
| M-27 | **Leak-store hygiene.** A9 scans and warns about agent and editor stores (transcripts, Local History, backups); `crypthix agent run` sets agent options that keep secrets out of history; docs ship editor settings (`workbench.localHistory.exclude`) | T-70 | U1 (P2), A9 (P3) |
| M-28 | **Pinned BPF-LSM with a heartbeat.** Links are pinned in bpffs; the daemon re-checks the mode every few seconds and alerts or fails closed on a silent detach; the helper validates every map update from the daemon | T-73 | O4 (P3) |
| M-29 | **Privilege separation and fuzzing in the daemon.** A small key-holder process separate from FUSE, API and config parsing; `unsafe` only where the style guide allows it; `cargo-fuzz` targets for FUSE requests, API messages and TOML | T-74, T-39 | Daemon (P2), fuzzing harness (P0: targets for the `crypthix-types` parsers, TOML included, in `tests/fuzz`; FUSE and API targets come with those items in P2) |
| M-30 | **Guard DoS budget.** A freeze first applies to the offending process tree only, and to the whole vault only on corroborating signals; one unfreeze suppresses re-freezing for the same identity for a while; guard triggers rotate the KEK and revoke approvals only; full DEK re-encryption needs A14 presence and shows a cost estimate; one rotation in flight at a time | T-75 | A8 (P3), E8 (P4) |
| M-31 | **Signed approvals and log quotas.** Every approval and policy change is a signed log entry with the approving identity and presence method; deny-log entries are rate-limited and aggregated; the log has its own storage quota | T-76 | A3, A4 (P2), E12 (P3) |
| M-32 | **Monotonic time for delays.** Deletion delays and guard windows count with a boot-aware monotonic counter stored in signed state, not the wall clock; expiry checks tolerate skew and fail closed when far off | T-77 | E17 (P3), E14 (P4) |
| M-33 | **No downgrade.** One cipher suite per format version; the suite ID sits in the AAD and the signed header; the minimum format version is kept in signed state; updates of CryptHix itself are signed and refuse older versions (TUF-style) | T-78 | Format spec v0 (P1), 1.0; [spec FS-05, FS-12, FS-13, FS-16–FS-19](format-spec.md#21-traceability) |
| M-34 | **Retirable epoch keys.** Epoch KEKs are random (or a one-way ratchet whose old state is erased), wrapped by the root, never re-derivable from it | T-79 | Format spec v0, E6 (P1); [spec FS-33, FS-39, FS-47](format-spec.md#21-traceability) |
| M-35 | **Recovery key at `init`.** `crypthix init` prints a recovery share that works without the passphrase, until U7 replaces it | T-80 | CLI v0 (P1) |
| M-36 | **Kernel randomness only.** Keys, IDs and the randomness of every nonce come straight from `getrandom`, which the kernel reseeds after a VM restore where the hypervisor exposes `vmgenid`; no forked user-space RNG (cargo-deny bans `rand` outside test tools); every nonce hedged with the key, AAD and plaintext, synthetic for shard headers | T-81, T-38 | Crypto wrappers (P1: `crypthix_crypto::random`, hedged and synthetic nonces; the seeded `test-rng` stream only in the `tests/` workspace, checked by `cargo xtask check-features`); [spec FS-01, FS-29](format-spec.md#21-traceability) |
| M-37 | **Domain separation and canonical encoding.** A registry of HKDF `info` labels (`u8 len ‖ crypthix/v0/kdf/<purpose> ‖ context`); signatures over a context prefix (`crypthix/v<format>/sig/<type>`) and deterministic CBOR; Ed25519 `verify_strict` and rejection of small-order and mixed-order keys; Merkle leaves and nodes prefixed `0x00` and `0x01`, with the leaf count committed | T-83 | Format spec v0 (P1); label registry, `H`, `KDF` and strict signatures in `crypthix-crypto` (P1, TV-04); [spec FS-08, FS-12–FS-14, FS-25, FS-26, FS-66](format-spec.md#21-traceability) |
| M-38 | **Sound hybrid KEM.** X-Wing as the combiner; every wrap signed by an admin or device key; the `ml-kem` crate with the FIPS 203 encapsulation-key check; constant-time tests | T-82, T-37 | E13 (P4); [spec FS-46](format-spec.md#21-traceability) |
| M-39 | **Hide chunk structure.** Manifests and shard headers are encrypted apart from routing fields; chunks are packed into size-class packs; chunking parameters are secret per vault, assuming they may still leak | T-84, T-59 | Format spec v0 (P1); [spec FS-52, FS-54, FS-57, FS-59, FS-60, FS-62, FS-65, FS-70](format-spec.md#21-traceability) |
| M-40 | **Signed vault root.** Every commit signs a Merkle root over the path index (path, object ID, version, class) with the root sequence number `root_seq` | T-86, T-43 | Format spec v0 (P1), E12 (P3); [spec FS-72, FS-73, FS-78–FS-80](format-spec.md#21-traceability) |
| M-41 | **Retention and retirement together.** Wrapped keys are never locked longer than the E8 grace period; the root's wrapping key rotates at retirement; retirement waits for the later of lock expiry and the grace period; claims about retirement and crypto-shredding name the retention window | T-87 | E8, E19 (P4); [spec FS-39, FS-47, FS-48](format-spec.md#21-traceability) |
| M-42 | **Backend policy hardening.** Put-only credentials with explicit denies on lifecycle, versioning and SSE-C changes; changes to backend retention are guard signal S8; deletion delay default 14–30 days; short Object Lock retention extended daily instead of long fixed terms; size and rate quotas on upload credentials; `crypthix doctor` shows the committed storage cost | T-88, T-93, T-45 | E17 (P3), E19 (P4) |
| M-43 | **Repair budget.** Repair runs within a daily budget per backend, lazily until redundancy drops below a threshold; a backend that keeps failing verification is quarantined rather than rebuilt from | T-89 | E10 (P4) |
| M-44 | **Crash-consistent commits.** Content-addressed, immutable shards; the signed vault root is committed last with a no-replace link (compare-and-swap); files and directories are fsynced first; crash-injection tests | T-90 | Local backend (P1), E8 (P4); crash-point harness `crypthix-testkit` (P0), TV-20 with the commit path (P1); [spec FS-63, FS-87, FS-89, FS-91](format-spec.md#21-traceability) |
| M-45 | **Read-after-write check.** After writing, decode and decompress and compare with the plaintext hash; library versions pinned with test vectors | T-91 | Encrypt pipeline (P1); [spec FS-69, FS-88](format-spec.md#21-traceability) Landed (encrypt pipeline item, part 7): every pack is read back with an uncached read through the real read code and every blob opened and compared with what was written (data blobs with the source plaintext held in protected memory, meta blobs with the CBOR sealed, manifests with the manifest written), then the new trees and every new file are read whole with `plaintext_mac`, and the root is put only after all of it; tests show the read-back catching a fault in each stage and each kind of lie of the store. Since part 7d3 the final check also looks up every change the commit gave the four tree edits in the new trees and compares each root's count with the base root's and the changes, so an edit that loses, replaces or adds an entry stops the commit by itself, and since part 7d4 it compares every entry of a new leaf with the commit's change or the base tree's entry, so an entry altered, swapped or invented without a change naming it stops it too (the bytes of a kept node are still left to a scrub). Since part 7e the final check's readers use a cache of packs and a cache of verified nodes made for the check and empty when it starts, and the read-back, `verify_trees` and a scrub use none, so nothing an earlier read of the commit kept can answer them (a test puts a lie in the store after the commit's own reads) |
| M-46 | **Backend liveness.** A probe per backend; alert when one is unreachable for more than a day; unreachable backends count against the redundancy margin; no provider holds more than m shards of an object | T-92 | U8 (P4) |
| M-47 | **Safe restores and drills.** Drills verify ciphertext and MACs, or restore only inside the mount; restored executables and steering files are flagged for review | T-94 | U3 (P3), E20 (P4) |
| M-48 | **Release hygiene.** `cargo-vet`, Actions pinned by commit SHA, crates.io trusted publishing, builds without secrets, reserved package and extension names, signed extensions and installers, a `SECURITY.md` with a disclosure process and a plan for a stolen signing key | T-57, T-96 | P0 onwards, 1.0 |
| M-49 | **Privacy limits.** Retention limits on the deny log, baselines and incident data; region constraints in shard placement; DPIA guidance before team folders | T-97 | E9 (P4), U6 (P5) |
| M-50 | **Bounded tree nodes.** One fixed size for every node of all five trees (2 MiB of CBOR) beside the 4,096 entries, a deterministic split rule that counts the exact encoded size and cuts at keyed boundaries (a keyed hash `K_split_e` of the names, a minimum of 16 items between natural cuts, forced cuts at the bounds whatever the keys are, so the depth and the shrinking of every level hold with no assumption about the key and only the length of a stretch of nodes rests on it, FS-95), a cap of 1,024 bytes on the unknown keys an entry keeps, the size checked from the length before a node is decrypted or decoded, and writers that refuse what readers reject, so no sequence of valid entries can stop a build and no hostile node costs more than 2 MiB of plaintext | T-98, T-39 | Format spec v0 (P1), encrypt pipeline part 5b and part 7c; [spec FS-95](format-spec.md#21-traceability) |

### 11.2 Traceability matrix

"Risk" is a rough rating of likelihood × impact for the product as designed: **H** high, **M** medium, **L** low. It sets the order of work and review inside each phase. "Test" names the row in [vision section 15](project-vision.md#15-testing-and-assurance) that must cover the threat. Every threat starts as **Planned**; the phase reviews update the status.

| T | Risk | Property | Response | Mitigation | Test | Phase |
| --- | --- | --- | --- | --- | --- | --- |
| T-01 | H | SP-B1 | Mitigate | M-1 | Access policy | P2 |
| T-02 | M | SP-B1 | Mitigate, accept rest (R-10) | M-1 | Access policy | P2 |
| T-03 | M | SP-B1 | Mitigate | M-2 | Access policy | P2 |
| T-04 | H | SP-B1 | Mitigate | M-3, O5 | Access policy | P2, P3 |
| T-05 | H | SP-B2 | Mitigate, accept rest (R-2) | M-4 | Access policy | P2 |
| T-06 | H | SP-B1 | Mitigate, accept rest (R-1) | M-17, narrow rules, policy guidance | Access policy | P2 |
| T-07 | H | SP-B1 | Mitigate | M-6, A6–A8 | Access policy | P2, P3 |
| T-08 | H | SP-B1 | Mitigate (Full mode), accept in Degraded (R-3) | O4, M-17 | Hardening | P3 |
| T-09 | M | SP-B1 | Mitigate | Class stored per object in the manifest; renaming or copying out of a class is an A14 action; M-1 copy checks | Access policy | P2 |
| T-10 | M | SP-B1 | Mitigate | M-15 UID check; M-3 namespace rule (OQ-3) | Access policy | P2 |
| T-11 | H | SP-B3 | Mitigate, accept rest (R-14) | Prompts show exe path, hash and tree; "always" scoped to a path; agents never prompted for secret classes | Access policy | P2 |
| T-12 | H | — | Accept (R-6, NG-3) | O6 telemetry detects some cases | Guard | P3 |
| T-13 | M | — | Transfer (R-7, NG-4) | U2 import tooling and docs | — | P2 |
| T-14 | H | SP-B2 | Mitigate, accept rest (R-2) | M-4 for known MCP launchers | Access policy | P2 |
| T-15 | H | SP-B2 | Mitigate, accept rest (R-16) | M-4 own-exe matching, M-25 | Access policy | P2 |
| T-16 | M | SP-B8 | Mitigate, accept DoS (R-8) | M-15 fail closed, O4 blocks foreign unmount, restart alert | Hardening | P2, P3 |
| T-17 | M | SP-B8 | Mitigate | Prompt UI verifies the daemon by socket peer; M-20, M-26, M-5 | Hardening | P2, M-5 |
| T-18 | M | SP-B8 | Mitigate | M-15 root-owned install and unit; O5 self-check | Hardening | P2, P3 |
| T-19 | H | SP-B3 | Mitigate | M-15 peer check; read and admin methods split; admin needs A14 | Hardening | P2 |
| T-20 | H | SP-B3 | Mitigate (W3), accept rest (R-14) | M-5 | Hardening | P2 partial, M-5 |
| T-21 | H | SP-B1 | Mitigate | M-7, M-15 | Hardening | P2 |
| T-22 | H | SP-B5 | Mitigate | M-15, O4, E19 | Restore | P2, P3, P4 |
| T-23 | M | SP-B4 | Mitigate, accept rest (R-13) | Canaries indistinguishable, seeds secret; learning mode never auto-allows unknown programs | Guard | P3 |
| T-24 | L | SP-B4 | Mitigate | M-12 authenticated jobs | Rotation safety | P1 |
| T-25 | H | SP-C1 | Mitigate (W6) | M-10, O3, U7 | Crypto and formats | P1, P3, P4 |
| T-26 | M | SP-C1 | Mitigate | M-10 | Crypto and formats | P1 |
| T-27 | M | SP-C8 | Mitigate | M-19 | Hardening | P3 |
| T-28 | M | SP-C8 | Accept (R-4) | Recommend a device or recovery share as the second factor | — | P3 |
| T-29 | M | SP-C8 | Mitigate | M-19, M-16 | Hardening | P3 |
| T-30 | M | SP-C1 | Mitigate | M-11; IOMMU (AS-1) | Hardening | P3 |
| T-31 | H | SP-B7 | Mitigate | O1 (landed in P1, `crypthix-crypto::secure_mem`): every key in `memfd_secret` pages where the kernel has them (refused to `PTRACE_PEEKDATA`, `process_vm_readv` and `/proc/<pid>/mem`, though a process allowed to `ptrace` can still inject code), else `mlock`ed, else dump-excluded, never below the app's minimum; opened plaintext, passphrases and Argon2id memory `mlock`ed, else dump-excluded, never on the heap on Linux and never in secret pages (pinned-page I/O such as `O_DIRECT` and FUSE `splice` refuses them with `EFAULT`; full reasons in the [`secure_mem` module docs](../crates/foundation/crypto/src/secure_mem/mod.rs)); all of it `MADV_DONTDUMP` and `MADV_DONTFORK`, behind guard pages and wiped on free; libzstd's contexts too, through a `ZSTD_customMem` allocator (R-26, encrypt pipeline item), and so are the decrypted tree nodes (path names, wrapped keys) that the caches of verified nodes keep: one locked buffer for each node, between guard pages and wiped when it leaves, charged to one share of the buffers' part of `RLIMIT_MEMLOCK` that all node caches of the process draw on together, counted in `crypthix-crypto` and reserved before the mapping is locked, given back when the buffer is freed, and leaving `WORKING_RESERVE` (4 MiB) for the working buffers of a normal size, while a larger working buffer (Argon2id's blocks, 256 MiB to 4 GiB) that the budget refuses makes the caches give back the nodes no reader holds, and is charged again before any lower level is used (`secure_mem::register_reclaimer`; a node a reader still holds frees nothing and stays, which is what the guarantee does not cover); a node that cannot be locked within that share (a small or zero limit, a limit below the reserve, a spent share, a system that cannot lock) is read and not cached, so nothing in a cache is ever below `Locked` and `status` never claims more than a buffer has (encrypt pipeline item, parts 7e and 7f). `MADV_DONTDUMP` is what keeps it out of piped `core_pattern` dumps, which ignore `RLIMIT_CORE`. Keys and buffers lock separate shares of `RLIMIT_MEMLOCK`, with a reserve for every key page, so plaintext cannot starve keys; that reserve is fixed before anything locks, by `init` or else the defaults at the first key or buffer, after which `init` fails rather than get less, and `status` never sets it; secret pages are faulted in through the raw `getrandom` system call (not glibc's, which may write from the vDSO in user mode), so a kernel that charges them past a per-user limit makes the key arena fall back a level rather than raise `SIGBUS`; this relies on copying system calls reaching secret pages, and an `EFAULT` there is reported as `LockLimit`. Kernels with the CVE-2026-93243 fix charge secret pages to the user when they are faulted in, and development and CI runner kernels predate it, so that path is checked by the `kernel-test` CI job ([`kernel-test.yml`](../.github/workflows/kernel-test.yml)), which boots a kernel with the fix (Ubuntu mainline 7.3.3) and one without it (6.12.112) and runs the `crypthix-crypto` tests in each. Keys do not survive `fork` without `exec`: on Linux the child cannot read them (told by a `MADV_WIPEONFORK` generation marker, not its pid) and starts its own pool and lock budget. Off Linux (until A11, A12) and under Miri it is all plain heap, wiped on free. Key arenas are never unmapped, so a process with a key in secret memory blocks hibernation until it exits. Left: `PR_SET_DUMPABLE=0`, `LimitMEMLOCK` and the minimum level (OQ-18) with the daemon; copies left by moves and stack spills, short-lived and not reliably wiped; the working state of the cipher and MAC code on the stack, wiped on drop: CX-AEAD's `K_enc` in the XChaCha20-Poly1305 state for a whole seal or open, `K_n` in the keyed BLAKE3 state for a seal's nonce, the HKDF PRK in its HMAC state, and the expanded Ed25519 key; hibernation images of locked pages (AS-6, M-11); zstd's stack variables and registers, which an allocator cannot reach (R-26; its contexts' working memory is protected, `ZstdCctx` and `ZstdDctx` in `secure_mem`, as the other buffers are); M-15, M-29 | Crypto (O1), Hardening | P1, P2 |
| T-32 | H | SP-C8 | Mitigate | M-14 | Crypto and formats | P1 format, P4 |
| T-33 | M | SP-C8 | Mitigate | M-18 | Crypto and formats | P4 |
| T-34 | M | SP-C7 | Mitigate | M-14 | Crypto and formats | P1 format, P4 |
| T-35 | H | SP-C3 | Mitigate | M-8 | Crypto and formats | P1 |
| T-36 | M | SP-C4 | Mitigate | M-9 | Crypto and formats | P1 |
| T-37 | H | SP-C2 | Mitigate | `vault_id` pins the master key (format spec FS-02); every public and wrapped key signed back to the vault or admin root; key material from a backend never trusted | Crypto and formats | P1, P4, P5 |
| T-38 | L | SP-C1 | Mitigate | Hedged XChaCha nonces with a per-nonce subkey (CX-AEAD); synthetic nonces for shard headers | Crypto and formats | P1 |
| T-39 | M | SP-C2 | Mitigate | `cargo-fuzz` target on every parser | Crypto and formats | P0, P1 |
| T-40 | L | SP-C1 | Mitigate, accept rest (R-5) | Per-chunk compression with E3 padding. E2 (landed in P1, `crypthix-core`): each chunk is its own zstd frame, with no dictionary and no history from other chunks, padded with Padmé (E3); chunks of secret-class objects are never compressed, and a reader rejects a compressed one as `Padding` ([format spec FS-53, FS-54](format-spec.md#102-compression)). That keeps attacker data and secrets out of one compression context only when every secret is in a secret-class object. Left: an ordinary object whose content mixes trust levels (a mail store, a chat or app SQLite database, a browser profile) can hold injected data and a secret in one chunk, the setting of the injection attacks of [Fábrega et al. (IEEE S&P 2024)](https://arxiv.org/abs/2411.09228), whose fix in the application is view-based partitioning ([USENIX Security 2025](https://www.usenix.org/conference/usenixsecurity25/presentation/fabrega-partitioning)). Padmé only raises the number of injections such an attack needs; size-class packs (encrypt pipeline item, FS-59) are what hide the sizes it reads. The recourse is a per-path policy (P2) that makes such paths secret class or stores them uncompressed. The rating stays L: the attack needs both a way to inject into a synced file and a view of the backend, many injections and observed commits per guessed secret, and the write path of the encrypt pipeline item now stores every blob inside a size-class pack, so a backend reads pack sizes and not the Padmé step of each chunk (R-5) | Crypto and formats | P1, P2 |
| T-41 | H | SP-C5 | Mitigate (W5) | E18 counter and log heads | Restore | P4 |
| T-42 | M | SP-C5 | Mitigate | E18, maximum head age per backend | Restore | P4 |
| T-43 | M | SP-C5 | Mitigate | Signed vault root commits to every tree (format spec FS-78); snapshot roots and log head later | Restore | P1, P3, P4 |
| T-44 | M | SP-C5 | Mitigate, accept rest (R-11) | Heads compared across devices, optional public head | Restore | P4 |
| T-45 | H | SP-B5 | Mitigate, accept rest (R-12) | E19 *compliance* mode in a separate account, put-only credentials | Restore | P4 |
| T-46 | M | SP-C1 | Mitigate | Credentials encrypted under the vault, held by the daemon | Restore | P4 |
| T-47 | M | SP-C2 | Mitigate | Shard IDs and pack hashes checked before decoding (format spec FS-63, FS-64; E9) | Durability | P1, P4 |
| T-48 | H | SP-B4 | Mitigate, accept rest (R-13) | Snapshots (E11, E17) are the real control; canary renames and overwrites, format-magic changes and per-block entropy as signals | Guard | P3 |
| T-49 | M | SP-B5 | Mitigate | Pinned and incident snapshots never pruned; quota alerts; pending deletions shown at every unlock | Restore | P3 |
| T-50 | M | SP-B5 | Mitigate | M-15; wrapped keys and log replicated with shards (E9); U7 | Restore | P2, P4 |
| T-51 | M | SP-C8 | Mitigate | M-16 | Restore | P3 |
| T-52 | M | SP-C2 | Mitigate | M-12, M3 | Rotation safety | P1, P5 |
| T-53 | L | SP-B4 | Mitigate, accept rest (R-9) | Devices poll log heads; token expiry | Restore | P5 |
| T-54 | M | SP-C6 | Mitigate (W4) | E8, E14 | Rotation safety | P4 |
| T-55 | M | SP-C6 | Mitigate (W4) | E8 two-phase retirement | Rotation safety | P4 |
| T-56 | M | SP-C6 | Mitigate, accept copies (NG-11) | U6, E8, E14 | Rotation safety | P4, P5 |
| T-57 | H | — | Mitigate | `cargo-deny`, lockfile, few crypto dependencies, M-48, reproducible signed releases, audit | Release | P0, 1.0 |
| T-58 | L | SP-C9 | Mitigate | E13 X25519 + ML-KEM-768 from the first multi-device release; ML-DSA hybrid for long-lived signing keys later | Crypto and formats | P4 |
| T-59 | M | — | Mitigate, accept rest (R-5) | Redaction, no plaintext paths in the log, padding | Guard | P2, P3 |
| T-60 | M | — | Out of scope (NG-1, R-15) | O2–O5 raise the bar; O7 | Hardening | P3, P5 |
| T-61 | H | SP-B1 | Mitigate | M-20 | Access policy | P2 |
| T-62 | H | SP-B8 | Mitigate | M-21 | Hardening | P2 |
| T-63 | H | SP-B1 | Mitigate | M-3, O5 | Access policy | P2, P3 |
| T-64 | H | SP-B1 | Mitigate (Full mode), accept in Degraded (R-24) | M-22 | Hardening | P3 |
| T-65 | M | SP-B1 | Mitigate, accept `/proc` leaks (R-23) | M-23 | Access policy | P2 |
| T-66 | H | SP-B1 | Mitigate | M-3 namespace rule, container profiles (OQ-3); NG-12 for forwarding | Access policy | P2 |
| T-67 | H | SP-B2 | Mitigate, accept rest (R-16) | M-24, M-6 | Access policy | P2 |
| T-68 | H | SP-B1 | Mitigate | M-25 | Access policy | P2 |
| T-69 | H | SP-B1 | Mitigate, accept rest (R-17) | M-26 | Access policy | P2 |
| T-70 | H | SP-B6 | Mitigate | M-27 | Access policy | P2, P3 |
| T-71 | M | SP-B2 | Accept (R-18) | M-17 treats `-c` overrides as untrusted; guidance | Access policy | P2 |
| T-72 | M | SP-B2 | Mitigate | MCP profiles get named secrets through U2 only, never `.env*` globs; M-4 | Access policy | P2 |
| T-73 | M | SP-B1 | Mitigate | M-28, M-13 | Hardening | P3 |
| T-74 | H | SP-B7 | Mitigate | M-29 | Hardening | P2 |
| T-75 | H | SP-B4 | Mitigate | M-30 | Guard | P3 |
| T-76 | M | SP-C7 | Mitigate | M-31 | Guard | P2, P3 |
| T-77 | M | SP-B5 | Mitigate | M-32 | Restore | P3 |
| T-78 | M | SP-C3 | Mitigate | M-33 | Crypto and formats | P1, 1.0 |
| T-79 | H | SP-C6 | Mitigate | M-34 | Rotation safety | P1 |
| T-80 | H | SP-C8 | Mitigate | M-35 | Restore | P1 |
| T-81 | M | SP-C1 | Mitigate | M-36 | Crypto and formats | P1 |
| T-82 | M | SP-C9 | Mitigate | M-38 | Crypto and formats | P4 |
| T-83 | M | SP-C2 | Mitigate | M-37 | Crypto and formats | P1 |
| T-84 | H | SP-C11 | Mitigate, accept rest (R-5) | M-39. E1 (landed in P1, `crypthix-core`): FastCDC with a gear table keyed per vault from `chunker_seed` ([format spec FS-52](format-spec.md#101-chunking)). A keyed gear table alone does not hide boundaries: such tables have been recovered from observed chunk sizes, Bupstash's keyed gear included ([ePrint 2025/558](https://eprint.iacr.org/2025/558), Truong, Merz, Scarlata, Günther and Paterson, CCS 2025; [ePrint 2025/532](https://eprint.iacr.org/2025/532)). The design therefore assumes the seed may leak. It keeps the gear table in a `SecretBuf` (plaintext memory, wiped on free and on Linux locked where the limit allows, not the secret pages keys use). Size-class packs (encrypt pipeline item, FS-59) are what hide the sizes those attacks need; Padmé on every chunk (E3, FS-54) does not hide them but coarsens them: a 256 KiB chunk rounds to 8 KiB steps and a 1 MiB one to 32 KiB, so about 7 bits of each chunk's length stay visible (5 significant bits and the octave: 129 padded lengths between 64 KiB and 1 MiB). Secret-class objects are not cut with the gear table at all but at fixed 1 MiB steps ([format spec FS-52](format-spec.md#101-chunking)): the FastCDC loop indexes the table with plaintext bytes and exits early at a cut, which a process sharing the CPU cache can time, and their lengths would feed table recovery, while they never deduplicate. A chunker built on a PRF (Chk-PHTE, ePrint 2025/558) was considered and not taken for format 0; whether a later suite adopts one is OQ-19. Packs landed with the write path of the encrypt pipeline item (part 7): every blob is stored inside a pack of one of seven size classes and no chunk boundary, chunk count or per-chunk Padmé size is visible on a backend. Left: whatever pack sizes, shard counts and commit patterns still show, in particular that a commit which changes one file shows that file's approximate size and its set of packs (R-5) | Crypto and formats | P1 |
| T-85 | M | SP-C11 | Mitigate, accept rest (R-5) | Blob IDs keyed per object; no deduplication for secret files (format spec FS-55). Landed in P1 (`crypthix-core`, reuse in part 7: the writer looks a keyed ID up in the new blobs of this version and in the previous version of the same object, DEK and class only, and uses a hit from the previous version only if its blob reads back uncached with the manifest's length and hash and opens to the chunk being written; never across objects, DEKs, for secret-class or one-chunk objects, or from a version whose manifest did not verify): an ID is keyed exactly for an ordinary object of two or more chunks and random for secret-class and single-chunk objects, so nothing of theirs is reused; the writer derives the kind from the chunker's shape, seals only the chunker's chunks of that shape, in order, and records the chunk count its sealer's `finish` gives, which fails if the chunks sealed contradict the shape; the reader derives it from the manifest's class and chunk count and recomputes keyed IDs ([format spec FS-55, FS-56](format-spec.md#104-blobs)). Left: inside one ordinary object of two or more chunks whose content mixes trust levels (a mail store, a chat database, a log), reuse is an injection oracle: an attacker who injects a chunk of 64 KiB or more equal to an existing chunk with a guessed secret sees fewer new blobs, and steering boundaries to make such a chunk is easier once the gear seed leaks (T-84). The recourse is the per-path policy (P2) that makes such paths secret class, as for T-40 | Crypto and formats | P1 |
| T-86 | H | SP-C10 | Mitigate | M-40 | Restore | P1, P3 |
| T-87 | H | SP-C6 | Mitigate, accept rest (R-19) | M-41 | Rotation safety | P4 |
| T-88 | H | SP-B5 | Mitigate, accept rest (R-20) | M-42 | Restore | P3, P4 |
| T-89 | M | — | Mitigate | M-43 | Durability | P4 |
| T-90 | H | SP-C2 | Mitigate (OQ-11) | M-44 | Rotation safety | P1, P4 |
| T-91 | M | SP-C2 | Mitigate | M-45 | Durability | P1 |
| T-92 | M | — | Mitigate, accept rest (R-22) | M-46, OQ-10 | Durability | P4 |
| T-93 | M | — | Accept (R-21) | M-42 cost display and quotas | Restore | P4 |
| T-94 | M | SP-B5 | Mitigate | M-47 | Restore | P3, P4 |
| T-95 | M | SP-B1 | Mitigate (OQ-12) | Tokens stored inside the vault; short expiry; fail closed on stale revocation lists | Access policy | P4 |
| T-96 | M | — | Mitigate | M-48 | Release | P0, 1.0 |
| T-97 | M | — | Mitigate, accept rest (R-25) | M-49 | Guard | P4, P5 |
| T-98 | H | SP-C2 | Mitigate | M-50 | Crypto and formats | P1 |

### 11.3 Mapping from vision section 8

Each row of the summary table in [vision section 8](project-vision.md#8-threat-model) maps to adversaries and threats here.

| Vision attacker | ADV | Threats |
| --- | --- | --- |
| Disk or laptop thief | ADV-4, ADV-5 | T-25–T-32, T-79–T-81 |
| Untrusted program as the same user | ADV-6 | T-01–T-11, T-61–T-66 |
| Malicious dependency inside an allowed program | ADV-7 | T-06, T-07, T-12, T-68, T-72 |
| AI coding agent | ADV-8 | T-05, T-12–T-15, T-67–T-72 |
| Ransomware | ADV-9 | T-22, T-48–T-50, T-75, T-88, T-94 |
| Cloud or backup provider | ADV-1, ADV-2 | T-35–T-47, T-82–T-93 |
| Network / git host | ADV-3 | T-59 |
| Old key leak | ADV-12 | T-55, T-79, T-87 |
| Removed member or contractor | ADV-11 | T-54, T-56, T-87, T-95 |
| Malware abusing CryptHix itself | ADV-10 | T-16–T-24, T-73–T-77 |
| Malicious or compromised backend | ADV-2 | T-41–T-47, T-78, T-86–T-89 |
| Compromised broker | ADV-13 | T-52, T-53 |
| Root malware / hostile OS | ADV-15 | T-60 |
| Quantum adversary | ADV-17 | T-58 |

---

## 12. What each phase defends

### 12.1 Adversary by phase

**D** defended · **P** partial · **O** open · **N/A** surface not shipped yet · **Out** out of scope.

| Adversary | P1 engine | P2 (0.1 alpha) | P3 (0.5 beta) | P4 durability and sync | 1.0 and P5 |
| --- | --- | --- | --- | --- | --- |
| ADV-1 passive backend | N/A (local disk only) | N/A | N/A | D with M-39 (metadata R-5) | D |
| ADV-2 active backend | P: signatures, per-device monotonicity (`root_seq`), no freshness for new devices | P | P: log, no E18 | **D**: E18, E19, authenticated keys | D |
| ADV-3 git host | N/A | N/A | N/A | D (U4; sizes and timing R-5) | D |
| ADV-4 offline thief | P: passphrase only (W6) | P (W6) | P: TPM added, no U7 yet | D with a discrete TPM or device share; P with an fTPM (R-4) | Same |
| ADV-5 running-laptop thief | O | O | P: M-11, M-19 | P | P |
| ADV-6 untrusted same-UID program | N/A | **P**: policy and daemon user, injection and crash dumps open (W1) | P: injection and crash dumps blocked in Full mode; R-1, R-10, R-23 remain | Same | Same |
| ADV-7 malicious dependency | N/A | P: per-path rules | P: plus canaries and behaviour | P | P (R-1) |
| ADV-8 AI agent | N/A | P, best effort (R-2, R-16, R-17) | P: plus canaries, telemetry | P | P |
| ADV-9 ransomware | N/A (no mount) | **O**: no snapshots (W2) | P: E11, E17, O4 on the same disk | D with S3-style compliance-mode backends; P otherwise (R-12, R-13, R-20) | Same |
| ADV-10 CryptHix-aware malware | N/A | P: M-15, A14 phishable (W3) | P: plus O4, O5, M-30 | P+ once M-5 lands | P+ (DoS stays, R-8) |
| ADV-11 revoked device or member | N/A | N/A | N/A | P until re-encryption ends and retention expires (T-87), then D | Same, plus U6 |
| ADV-12 old-key finder | O: KEK re-wrap only (W4) | O | O | D with M-34 and M-41, except copies inside a retention window (R-19) | Same |
| ADV-13 broker | N/A | N/A | N/A | N/A | D forgery, P delay |
| ADV-14 team insider | N/A | N/A | N/A | N/A | D if M-9 and T-37 hold |
| ADV-15 root | Out | Out | Out (bar raised) | Out | P with O7 |
| ADV-16 supply chain | P: `cargo-deny`, M-48 | P | P | P | P+: reproducible, signed, audited; a malicious upstream crate can still pass |
| ADV-17 quantum | N/A | N/A | N/A | D (E13 from the start) | D |

### 12.2 Windows of exposure

A window is a known gap between when a feature ships and when the feature that protects it ships. Each window must be stated in the release notes of the phase where it opens.

| ID | Window | Opens | Closes | What to tell users |
| --- | --- | --- | --- | --- |
| W1 | Per-program policy ships before injection blocking (O4) and binary integrity (O5) | P2 | P3, Full mode only | Same-user malware can inject into an allowed program |
| W2 | The mount ships before snapshots (E11, E17) | P2 | P3 | Not ransomware-safe; keep another backup |
| W3 | A14 presence is passphrase or polkit, which same-user code can fake | P2 | P4 (M-5, with the second device from U9) | Approve only prompts you triggered |
| W4 | "Rotation" means KEK re-wrap only; old DEKs stay valid, an old KEK still opens DEK wraps in retained roots, and revocation does not cut off existing data | P1 | P4 (E8) | Treat a leaked DEK as a leak of that data |
| W5 | Only per-device anti-rollback from P1 (none for a device without state, no freeze detection); the deny log (from P2) is unsigned until E12 | P1 | P3 (log), P4 (E18) | Do not use untrusted backends |
| W6 | The root is the passphrase or the printed recovery sheet alone (1-of-2), so a leaked sheet needs a root rotation; in P3 the TPM share arrives before U7 | P1 | P4 (U7); M-35 (P1) and M-16 (P3) cover lockout | Use a long passphrase; keep the recovery share |
| W7 | Learning mode (A16) only alerts for its first 7 days | P3 | Per install | Canary and BPF-LSM triggers still act |
| W8 | *Release gate*: cloud backends before E18 and E19 | P4 | P4 | Cloud backends are off by default until E18 and E19 are in |
| W9 | *Release gate*: multi-device before per-device keys (M-14) | P4 | P4 | M-14 must land before U9 |
| W10 | *Release gate*: team folders before signed events and a DPIA (M-49) | P5 | P5 | M3 must land before U6 |
| W11 | Degraded mode wherever BPF-LSM is off (stock Ubuntu today) | P2 | Never fully | `crypthix status` shows the mode |
| W12 | Build pipeline trusted (AS-10) before reproducible builds | P0 | 1.0 | Verify release signatures; M-48 reduces the window |
| W13 | *Release gate*: retirement and crypto-shredding claims while Object Lock retention runs | P4 | Per backend, at lock expiry | Retired data stays readable to old-key holders until locks expire |

### 12.3 Claims we may make per release

| Release | We may say | We must not say |
| --- | --- | --- |
| 0.1 alpha | Keeps secrets away from unknown programs and from AI agents CryptHix recognises; files are encrypted at rest; protection cannot be switched off by editing config | Ransomware-safe; safe against malware that targets CryptHix; safe against injection into allowed programs; safe against code an agent wrote that you then run; safe for the only copy of your data |
| 0.5 beta | Adds local ransomware rollback and canary detection; in Full mode, blocks injection into allowed programs | Safe on stock Ubuntu without BPF-LSM against injection |
| Phase 4 | Adds rollback and deletion resistance across S3-style compliance-mode backends, retired keys that decrypt nothing once retention windows expire, t-of-n recovery | Protects metadata; erases data instantly from locked backends |
| 1.0 | All of the above, externally audited | Protects against root |

---

## 13. Residual and accepted risks

| ID | Risk | From threat | Vision reference |
| --- | --- | --- | --- |
| R-1 | Allowing an interpreter or a program with hooks allows any code it runs | T-06, T-07 | [§17](project-vision.md#17-non-goals-and-honest-limits) "Allowed programs see plaintext" |
| R-2 | Agent detection is best effort; a determined agent or an in-editor assistant can avoid it | T-05, T-14 | §8 AI agent row |
| R-3 | In Degraded mode, injection into allowed programs stays possible | T-08 | §17 "Root malware can eventually win" |
| R-4 | A firmware TPM can be fault-attacked; a stolen laptop then depends on the passphrase or a second share | T-28 | §8 thief row |
| R-5 | Shard counts, sizes, timing and push sizes leak; a commit that touches one file shows that file's approximate size by its new packs; per-blob Padmé sizes (about 7 bits of each chunk's length) are no longer visible, since the write path stores every blob in a size-class pack (FS-59, encrypt pipeline item, part 7); a commit's manifests and the nodes of the path index, key table and location tree share meta packs and the nodes of the pack table have packs of their own (encrypt pipeline item, part 7d1, FS-58): a commit whose nodes fit one pack stores two meta packs whatever the depth of any tree or the place of the change, and what a backend sees of the nodes is their total volume by size class; since part 7d2 a commit writes the nodes its changes touch and their paths (release-build probe: one new directory or removal stores 2 packs of class 18, 512 KiB, one new small file 3 packs, 768 KiB, at 100, 2,000 and 8,000 files and at the front, middle and end of the key order, where the code before edits stored 512, 1,280 and 4,352 KiB for a directory; what still grows with the vault is the reading of the whole pack table, at most 2^20 packs, part 7e), except that the nodes in a pack with a candidate shard of the root's garbage-collection list are written again (every node, when the commit changes the list: part 7d4); node boundaries and node sizes stay hidden inside packs of 256 KiB or more and behind a keyed hash, as long as an observer cannot tell whether one inserted name made a node split (the review rows of part 7c, "corrections: an oracle for whoever picks names, and the readers' keys", and of part 7d1, "tree nodes that share packs", both dated 2026-12-01) | T-40, T-59, T-84 | §17 "Metadata leaks remain" |
| R-6 | Plaintext an allowed program read can be sent anywhere | T-12 | §17 "Allowed programs see plaintext" |
| R-7 | Secrets in environment variables, history or clipboard are outside the vault | T-13 | — (new in §17) |
| R-8 | Killing or unmounting CryptHix denies service; it fails closed but work stops | T-16 | §8 malware row |
| R-9 | A broker can delay events until devices compare log heads | T-53 | §8 broker row |
| R-10 | A descriptor already passed to another process stays usable | T-02 | — |
| R-11 | Forks go unnoticed while every device stays offline and no head is published | T-44 | §8 backend row |
| R-12 | Google Drive and Dropbox offer only admin-controlled retention or owner-revocable revision pinning; only S3-style compliance-mode Object Lock resists the account's own credentials | T-45 | §8 backend row |
| R-13 | Patient or low-entropy ransomware and careful malware can stay under guard thresholds; snapshots, not detection, are the safety net | T-23, T-48 | §8 ransomware row |
| R-14 | A user who approves a fake or misleading prompt | T-11, T-20 | §8 "User approving a fake prompt" |
| R-15 | Root and kernel attackers | T-60 | §17 "Root malware can eventually win" |
| R-16 | Code an agent wrote, and the user then runs, inherits the user's access; taint (M-24) only asks | T-15, T-67 | §8 AI agent row |
| R-17 | An allowed editor or browser allows every extension and in-editor assistant inside it | T-69 | §8 AI agent row |
| R-18 | Users can grant agents carve-outs or run what an agent suggests | T-71 | §17 "Allowed programs see plaintext" |
| R-19 | Old-epoch ciphertext and keys stay readable to old-key holders while retention windows run | T-87 | §5.5, §5.9 |
| R-20 | Attackers who dwell longer than the deletion delay outwait snapshots | T-88 | §8 ransomware row |
| R-21 | Compliance-mode retention cannot be shortened, even to fix a mistake; its cost runs for the whole term | T-93 | — |
| R-22 | A provider can suspend the account or the app, and metadata can be disclosed under legal compulsion | T-92 | §17 "Metadata leaks remain" |
| R-23 | `/proc/<pid>/fd` and `maps` of allowed programs show which secret paths are open to same-UID processes | T-65 | — |
| R-24 | In Degraded mode, forced crash dumps of allowed programs stay possible | T-64 | §17 BPF-LSM limit |
| R-25 | In teams, guard data is personal data about members | T-97 | — |
| R-26 | zstd's working memory, which holds pieces of chunk plaintext (the compression context keeps literals and match-finder hash tables, the decompression context decoded literals in its `litExtraBuffer`), was on the C heap: not wiped, not excluded from core dumps, not locked and not `MADV_DONTFORK`. Mitigated in the encrypt pipeline item (part 6): `crypthix-crypto::secure_mem` gives libzstd a `ZSTD_customMem` allocator (`ZstdCctx`, `ZstdDctx`), so every allocation of a context is its own mapping, locked where the buffers' share of `RLIMIT_MEMLOCK` allows and else dump-excluded, `MADV_DONTDUMP` and `MADV_DONTFORK`, between guard pages, never in `memfd_secret`, wiped when libzstd frees it, and wiped heap with `Fallback::Platform` where there is no such memory. A failed allocation is `MemError`, never a wrong result. **Still open:** libzstd's stack variables and registers, and compiler spills in the calling code, which hold pieces of plaintext for a moment and are not wiped; a live context keeps its last chunk's bytes in its protected memory until they are overwritten or the context is freed (libzstd frees nothing when a session ends, so only a drop, a replaced workspace that no longer fits or has been too large for 128 resets, or `Compressor::wipe` and `Decompressor::wipe`, which free the context for the write and read path to call when it pauses, wipe it; wiping after every chunk was measured at 5 to 20 times the time of a small compressible chunk and is not done); a block locked only below the buffers' share is dump-excluded but can be swapped out; hibernation images of locked pages (AS-6). The daemon should still be non-dumpable (`PR_SET_DUMPABLE` 0, `RLIMIT_CORE` 0), now as defence in depth for these and the other residuals | T-31 | Crypto (O1) |
| R-27 | The memory of one `RemoveTree` or `Rename` of a folder no longer grows with the entries it covers (encrypt pipeline item, part 7g: the commit keeps a few ranges of the base index and the changes are streamed in key order to the edit and again to the final check), but it is not a fixed amount and a target is missed, so this is **open, not accepted**. Measured (release build, a backend on disk, one change in one commit, resident memory above the process before it; a commit of one new directory in brackets): removal 25, 38, 43 and 72 MiB and rename 33, 54, 64 and 102 MiB at 65,000, 130,000, 200,000 and 500,000 small entries (7, 5, 11 and 15 MiB); 65,000 and 32,500 entries of about 4,000 bytes of path and as many of target: 72 and 70 MiB (removal), 105 and 102 MiB (rename) (18 and 12), the same for half the size, so the peak does not follow the total size; before (647aeec and 106ee01): 229 MiB for a removal of 130,000, 224 for a rename of 65,000, 341 and 670 for 200,000. What is left: the rename of 500,000 entries is 87 MiB above a new directory against a target of 64 MiB, and the growth of the rename from 200,000 to 500,000 entries is 127 bytes an entry against a target of 100 (the removal: 57 MiB above and 97 bytes; at 1,000,000 entries the removal is 79 MiB and the rename 131 MiB (a new directory 16), so from 500,000 to 1,000,000 they grew 14 and 58 bytes an entry, under 100; the figure rises with size until the caches are full because three caches of verified packs of 16 MiB each, an old-node cache of 2 MiB of CBOR (several times that held) and about one KiB of records for each node the change writes fill as the folder grows; a smaller cache costs time, since it fetches a pack again for each node it reads: caches of 8 MiB were 6 times slower). The time of a change still follows its entries (every entry is read, and for a rename written and read back: 500,000 entries took 70 s for a rename and 30 s for a removal on a machine that was also running other work). Anyone who can create files can still make a folder whose removal or rename takes the memory above and that long, which is the threat of T-39 and T-98 in a mild form, and a rename of a folder is atomic, so splitting it is no answer; a cap would refuse changes that work, and nobody with the right to accept the risk has accepted one | T-39, T-98 | Crypto and formats (the encrypt pipeline item) |

---

## 14. Open questions

| ID | Question | Decide by |
| --- | --- | --- |
| OQ-1 | Where does the anti-rollback counter live: a TPM NV index, gossip between devices, a published log head (Rekor), or all three? What maximum head age per backend? *Partly answered (v0.3):* the counter is the vault root's `root_seq`, kept in each device's state; anchor fields reserved ([format spec FS-82](format-spec.md#14-signed-vault-root-and-monotonicity)) | E18 (P4) |
| OQ-2 | *Answered (v0.3):* there is no `path_hash` on any backend; paths live only inside encrypted index nodes ([format spec FS-70](format-spec.md#12-path-index)) | — |
| OQ-3 | Callers from containers, Flatpak and other namespaces: default is deny for secret classes (M-3). Open: the format of container profiles and how devcontainers are supported | Program identity (P2) |
| OQ-4 | *Answered (v0.2):* in-editor assistants cannot be told apart from the editor; recorded as R-17 with M-26 | — |
| OQ-5 | *Answered (v0.3):* XChaCha20-Poly1305 inside the committing CX-AEAD, the only suite of format 0 ([format spec FS-05](format-spec.md#42-suite-0x0001)) | — |
| OQ-6 | Which FIDO2 or second-device flow closes W3? | Phase 4 backlog item "Unphishable user presence" |
| OQ-7 | Exactly which capabilities does `crypthixd` hold in Degraded mode, and is there one daemon user per human or one shared user? | Daemon (P2) |
| OQ-8 | How does CryptHix work with agent sandboxes (Claude Code bubblewrap, Codex Landlock and seccomp)? Does cgroup matching survive them, and how are their PIDs mapped? Recommended split: the sandbox handles writes and network, CryptHix handles reads | U1 (P2) |
| OQ-9 | *Answered (v0.3):* deduplication only inside one object for ordinary files, with blob IDs keyed per object; none for secret files ([format spec FS-55](format-spec.md#104-blobs)) | — |
| OQ-10 | Can Google Drive be a shard backend under its API terms and restricted-scope review (`drive.file` scope, user-supplied OAuth client), or is it dropped? | Cloud backends (P4) |
| OQ-11 | Conflict policy for concurrent edits from two devices | U9 (P4); format fields reserved ([format spec FS-89](format-spec.md#17-commit-rotation-and-garbage-collection)) |
| OQ-12 | How stale may a token revocation list be before devices fail closed, and is every revocation tied to an emergency rotation? | E14 (P4) |
| OQ-13 | Is there a FIPS mode (AES-256-GCM, validated modules) for compliance users? *Answered (v0.5):* no FIPS mode in format 0. XChaCha20, BLAKE3 and Argon2id are not FIPS-approved, so a FIPS mode would be a new suite on a validated module (for example aws-lc-rs in FIPS mode: AES-256-GCM with the same HKDF commitment, HMAC-SHA-256 for `H` and `MAC`, PBKDF2 for passphrases, the module's DRBG), planned after 1.0 as the FIPS suite item in Phase 5 of the [backlog](backlog.md) ([format spec 4.2](format-spec.md#42-suite-0x0001)) | — |
| OQ-14 | Does `getxattr` on secret classes leak class labels or canary markers? | A1 (P2), with M-23 |
| OQ-15 | Pack size classes and packing policy for small commits ([format spec 22](format-spec.md#22-open-items)) | MVP benchmarks (P2) |
| OQ-16 | Recovery text: whether to offer an optional QR code. *Partly answered (v0.4):* the wordlist is SLIP-39 ([format spec FS-45](format-spec.md#92-share-plaintext-and-recovery-text)) | CLI v0 (P1) |
| OQ-17 | Should text strings also forbid other invisible characters (U+2028, U+2029, U+200B, U+FEFF, tag characters), or all of Unicode category Cf ([format spec 22](format-spec.md#22-open-items))? | Format 1 freeze at the external audit |
| OQ-18 | Which minimum protection level should the daemon require of `secure_mem::init`: `Locked` everywhere, or `Secret` with a refusal to start on kernels without `memfd_secret` (off by default before Linux 6.5, so on Ubuntu 22.04 GA and Debian 12)? And should it raise `RLIMIT_MEMLOCK` itself or rely on `LimitMEMLOCK=` in its unit? | Daemon (P2) |
| OQ-19 | Should a later suite adopt a provably secure keyed chunker built on a PRF ([ePrint 2025/558](https://eprint.iacr.org/2025/558)), so that T-84 does not rest on packs alone? R-5 stays open, since pack sizes and counts still show | Next suite, after packs (FS-59) land with the encrypt pipeline item |

Decisions already taken (2026-10-29): the daemon runs as its own system user (M-15), with a root helper that mounts, loads BPF-LSM and brokers identity (M-20, M-21); A14 uses passphrase or polkit in 0.1 and moves to M-5; per-device signing keys and TPM-protected device keys are format requirements (M-14); new mitigations stay as M- IDs attached to existing backlog items.

---

## 15. Did we do a good job?

### 15.1 Review rules

- **Phase gate.** A phase cannot be ticked off in the [backlog](backlog.md) until this document has been reviewed for it: update section 12, move closed windows and answered questions to Defended or to an R- entry, add T- rows for every new feature, flow or boundary, and add a review-log row.
- **Out-of-cycle review** when any of these happens: a new backend or platform (A11, A12), an external audit finding, a new public attack in a class listed here, or a change to the format spec.
- **In code.** Tests and comments that implement a mitigation name the T- or M- ID, so `grep T-03` finds both the threat and its defence.

### 15.2 Review checklist

1. Does every new data flow appear in 3.5 and cross a named boundary?
2. Has every new flow had a STRIDE pass, with each finding in section 7?
3. Does every threat have a response, a mitigation or an R- entry, a test row and a phase?
4. Is every claim in 12.3 still true in both hardening modes?
5. Do the vision's §8 and §17 still agree with this document?

### 15.3 Review log

| Date | Phase | Reviewer | Summary |
| --- | --- | --- | --- |
| 2026-10-29 | P0 | Arpan, with research assistance | Baseline. 60 threats, 19 mitigations, 11 windows. Daemon user, presence and per-device key decisions recorded |
| 2026-10-29 | P0 | Five persona reviews: Linux red team, applied cryptographer, AI-agent and supply-chain researcher, storage and resilience engineer, threat-model and compliance auditor | Added T-61–T-97, M-20–M-49, R-16–R-25, OQ-7–OQ-14, risk ratings and compliance notes; fixed precedent citations, phase-matrix over-claims and the Drive/Dropbox retention claim. Found that epoch KEKs as designed cannot be retired (T-79) |
| 2026-10-29 | P0 | Out-of-cycle review for the format spec, with four persona reviews (applied cryptographer, parser engineer, storage engineer, auditor) | Format spec v0.3 written after two rounds of persona review (round two: malicious-server cryptanalyst, Rust implementer, plan-conformance auditor, privacy and recovery engineer); M-8, M-9, M-14, M-37, M-39, M-40 and M-44 reworded; AS-3, T-79, SP-C8, W6 and section 10 updated; OQ-2, OQ-5 and OQ-9 answered, OQ-1 partly; OQ-15 and OQ-16 added; SP-C3, SP-C5, SP-C6, W4, W5, T-37, T-38, T-43, T-47 and T-85 updated |
| 2026-10-30 | P0 | Out-of-cycle review for format spec v0.4 and v0.5 and the fuzzing and test-harness item | No new threats or flows. M-29 and M-44 now name what landed in P0 (fuzz targets for the `crypthix-types` parsers, the `crypthix-testkit` crash-point harness) and what waits for P1 and P2; OQ-16 partly answered (SLIP-39). Backlog checked against 11.1, 12.2 and 14: every M-, window and open question is cited by the item it lands with |
| 2026-10-30 | P1 | Out-of-cycle review for the crypto wrappers item and format spec v0.6 | No new threats; T-81 and M-36 now state that reseeding after a VM restore needs `vmgenid`, so every random nonce becomes hedged (format spec FS-29), leaving only repeated random IDs and keys as residual risk. Key wraps and data seals use separate AAD labels, so a wrapped key cannot be read out or forged through the data API (rule 9). Checklist 15.2: (1) no new data flow or boundary, the crate runs inside the daemon's existing boundaries; (2) no new STRIDE findings; (3) T-36, T-38, T-81 and T-83 keep their mitigations, tests (TV-01, TV-04, TV-05, fuzz targets `cx_open` and `verifying_key`) and phase; (4) 12.3 is unchanged, crypto does not depend on the hardening mode; (5) vision 8 and 17 still agree. M-9, M-36 and M-37 now name what landed in `crypthix-crypto`; M-37 and FS-14 also reject mixed-order Ed25519 keys, which `verify_strict` alone accepts (Wycheproof tcId 160 to 180, speccheck case 3). OQ-13 answered: no FIPS mode in format 0. TV-04 and TV-05 are computed by a second implementation in the vector generator |
| 2026-11-08 | P1 | Out-of-cycle review for the protected key memory item (O1) | No new threats. T-31 now names what O1 landed and what is left: keys in `memfd_secret` pages (unreadable through `PTRACE_PEEKDATA`, `process_vm_readv` and `/proc/<pid>/mem`, though a process allowed to `ptrace` can still inject code), falling back to `mlock`ed and then dump-excluded memory, with the level reported by `secure_mem::status` for the hardening mode (M-13); plaintext never in secret pages, since pinned-page I/O (`O_DIRECT`, FUSE `splice`) fails on them with `EFAULT` and each costs direct-map and `RLIMIT_MEMLOCK` pages; copying calls such as `write` do reach them. Checklist 15.2: (1) no new data flow; key memory stays inside the daemon boundary (TB-2/3), as the diagram already shows; (2) no new STRIDE findings; `memfd_secret` blocks hibernation, already in AS-6 and M-11; (3) T-31 keeps its risk and phase, with tests for each level (smaps flags, `/proc/self/mem`, a zero `RLIMIT_MEMLOCK`); (4) 12.3 unchanged; (5) vision 8 and 17 still agree. OQ-18 added: the daemon's minimum level. A multi-agent review (security, tests, code quality, scenario coverage, Windows and macOS) then changed the code before it landed: separate lock shares for keys and buffers, prefaulting through the raw `getrandom` system call instead of plain writes that could `SIGBUS`, the fork rule with a `MADV_WIPEONFORK` generation marker instead of the pid, no heap fallback for plaintext on Linux, errors instead of aborts when no buffer can be mapped (`OpenError::Memory`, `VerifyError::Memory`, `MemError::TooLarge`), an `init` that keeps its minimum when it fails and is refused after the first key or buffer (which set up the defaults) rather than silently get less, a `status` that sets up nothing, and `Fallback` reasons for keys and buffers in `status`; T-31 says so. Format spec v0.7: FS-31's protected memory is the `secure_mem` key pool |
| 2026-11-10 | P1 | Out-of-cycle review for the chunking, compression and padding item (E1, E2, E3) | No new threats. T-84 now says that a keyed gear table alone has been broken from observed chunk sizes (ePrint 2025/558, which includes Bupstash's keyed gear, and ePrint 2025/532), so the seed is assumed to leak, packs hide the sizes and Padmé only coarsens them; a PRF chunker (Chk-PHTE) was considered and not taken for format 0. T-40 and T-85 name what landed: one zstd frame per chunk with no dictionary, no compression for the secret class, and blob IDs keyed only for ordinary objects of two or more chunks. R-26 added: zstd's working memory is on the C heap, not wiped and not dump-excluded, since `zstd-safe` has no way to give it a workspace without `unsafe`; the encrypt pipeline item moves it to protected memory. Checklist 15.2: (1) no new data flow; chunking and compression run inside the daemon boundary before encryption (F8); (2) no new STRIDE findings; (3) T-40, T-84 and T-85 keep their risk; T-40 adds phase P2 for the per-path policy and T-84 now accepts the rest (R-5); all three are tested by TV-07 and the fuzz targets `inner_plaintext`, `decompress`, `data_blob_open` and `chunker`; (4) 12.3 unchanged; (5) vision 8 and 17 still agree, and vision E1 now says deduplication stays inside one object. Format spec v0.8: the FastCDC cut rule, the reader's zstd frame checks, the inner-plaintext and data-blob check order, and keyed blob IDs exactly for ordinary objects of two or more chunks. After review: secret-class objects are cut at fixed 1 MiB steps with no gear-table lookup (FS-52), since the FastCDC loop leaks bits of plaintext bytes through cache timing and secret chunk lengths would feed T-84's table recovery while secret objects never deduplicate; T-84 says Padmé only coarsens chunk sizes (about 7 bits per chunk: 5 significant bits and the octave) and packs hide them, and R-5 adds per-blob Padmé sizes until packs land; T-40 names ordinary objects of mixed trust (mail stores, chat and app databases, browser profiles) as a residual in the setting of Fábrega et al.'s injection attacks, with a per-path policy (P2) as the recourse, keeping risk L; R-26 adds that zstd's contexts are neither locked nor `MADV_DONTFORK`, with a `ZSTD_customMem` allocator over `secure_mem` planned. After a second review: T-85 names in-object reuse as an injection oracle for ordinary objects of mixed trust, with the per-path policy (P2) as the recourse; R-26 adds that freed contexts go back to the allocator unwiped and that the daemon should be non-dumpable with no core limit until the allocator lands; OQ-19 asks whether a later suite adopts a provably secure PRF-based chunker |
| 2026-11-29 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), first part: packs, k = 1 shards, manifests, the Merkle root and the path rules | No new threats. M-39 (packs): `build_pack` and `open_pack_header` write and read the size-class pack of FS-59 and FS-60 with the header offsets checked in u64 arithmetic before any use (T-47 and the restic-style pack-header bugs); a shard is hashed against its ID before it is decoded and its pack against `pack_hash` before a blob opens (T-47, FS-63, FS-64). M-8 and M-9 (manifests): signed by a certified device over the labelled input of FS-13, sealed under `K_man`, with the Merkle tree of FS-66 over the chunk list and the count (T-35, T-83); the certificate chain itself is an input from the key hierarchy item, not checked here. FS-71 paths are validated in `crypthix_core::index`. T-47 and FS-64 are kept by the types: a pack header or blob is read only from a `VerifiedPack`, which only a shard that passed its hash checks yields. Manifest writers refuse what readers reject (T-35, T-83), so a manifest that no reader would accept is never sealed. Reading on memory: the manifest body and envelope and the pack header plaintext (chunk lists, `loc_key`s, keyed blob IDs, the keyed plaintext MAC) are built by the CBOR encoder in ordinary heap memory and not wiped; they are hidden from backends (M-39) but not from a memory dump of the daemon, which holds file plaintext anyway; the signature input, keys and file plaintext stay in protected memory. The rest of M-8, M-39, M-40, M-45 and T-43 to T-47 (tables, the index tree, the signed root, read-after-write, chunk reuse) and R-26 (zstd memory) are still open and stay with this item. Checklist 15.2: (1) no new data flow yet; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 still agree. New fuzz targets: `pack_header`, `shard_open`, `manifest_open`, `index_path` |
| 2026-11-29 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), second part: the vector sets for packs, k = 1 shards, manifests and paths | No new threats. The negative vectors of TV-11 (pack and header layout, T-39 and T-47), TV-12 (shard hash before decoding, T-47; erasure parameters refused until P4), TV-13 (binding, signature and Merkle checks, M-8, M-37, T-35, T-83; the largest manifest) and TV-21 (path rules, T-83) now pin what the first part implemented, computed by a second implementation in the generator, so M-8, M-39, T-35 and T-47 are checked against an independent reading and not only by tests written beside the code. They found two defects in code that had landed, both fixed: a pack header whose last blob length ends in zero bytes was misread as padding, so a header with an entry of 2^24 bytes failed as a decoding error instead of `Layout` (T-39: the checks of FS-60 must give one error, and a header must be read as one item before its padding is judged); and a manifest version of 0 was `Schema`, not `ZeroValue` (FS-04). Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 still agree. The fuzz targets `pack_header`, `shard_open`, `manifest_open` and `index_path` now start from the vectors. |
| 2026-11-29 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), third part: the storage tables, references and their trees | No new threats. T-86, M-40, T-43 (tree tampering, mix-and-match): one tree code reads the key table, location tree and pack table, and part 4 will read the path index with it; before it trusts a node it checks `blob_hash` (`Binding`, T-47), the level against the parent's minus one, the width (4,096), strictly increasing keys, each child's first key and leaf count and the root's total (`Merkle`, FS-72), with checked arithmetic and a key range handed down so a node listed under two parents cannot repeat keys; a loop cannot be read because the level falls by one per step, and the depth is at most 16. T-39 (hostile parsers): work and memory are bounded by the limits and never by a declared count (a node's width is decided from its array head, a lookup fetches one node per level, a pack record's shard list is checked against `k + m` before an ID is read), and the three structures and the node have fuzz targets. T-47, T-35, M-8 (FS-58 cross-checks): a pack header must name the pack and kind of the record, list the blob once and at the offset and length of the reference, and a located ref's inline pack record must equal the pack table's, so a location tree that names another pack, or a header that disagrees with the record, is `Binding` (TV-10). FS-30, FS-50: a missed lookup is `MissingKey` and no stand-in key is made; DEK wraps and pack-key wraps open only for their object, DEK, salt, pack and epoch. Reading on memory: DEKs and pack keys are unwrapped into protected memory; node plaintexts, pack records (which hold pack and shard IDs) and the pack table read whole sit in ordinary heap memory, hidden from backends but not from a memory dump of the daemon, as for manifests (part 1). Left open and with this item: the signed root that commits to the trees (T-43, M-40), the path index tree, caching of opened packs and nodes (each node read opens its pack again), and the write and read path. R-5 is unchanged. Checklist 15.2: (1) no new data flow yet; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 still agree. New fuzz targets: `table_structure`, `tree_node`, `tree_read` |
| 2026-11-29 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), fourth part: the path index tree, its entries, lookups, listings and walks | No new threats. T-86, M-40, T-43 (dropping a file, hiding one, pointing a path at another object): the index is the tree of part 3 with its leaf entry of FS-73, so a node is checked as every tree's is (`blob_hash` before decryption, level, width, strictly increasing paths, first keys, leaf counts, the root's total). A miss is never assumed: `get` reads the leaf that would hold the key, also for a key below the first child's first key (a lookup used to answer from the parent's claim there; the vectors found it, `Merkle` now), and a leaf that lost an entry is `Merkle`, not "not found". A node swapped for one that points a path at another object changes its hash (`Binding`), and a file entry is held against its opened manifest (object, DEK, version, class, blob ID, blob hash: `Binding`, FS-65, FS-73). T-83 (ambiguous paths): FS-71 is applied wherever a path is written or read, including a child's first key (`TreeEntry::check_child_key`), a lookup's path and a listing's directory; a path is a byte string and two byte strings are two paths. Listings are exact where byte order puts names between a directory and its children (`a`, `a-b`, `a/b`); they jump past the run of a child instead of reading it, so a directory of any size costs one path of nodes for its first entry and at most 16 nodes of memory (a node is bounded only by the 16 MiB of FS-11, so the bound is a count of nodes and not a small size; part 7's caching must count bytes). Symlink targets are stored data (<= 4,096 bytes, any bytes) and nothing resolves, joins or follows them, which is where the extraction bugs of Borg (CVE-2026-62268) and restic's restorer came from; a consumer that creates a link owes the checks of a restore. M-39 and R-5 (names): paths and targets never appear in `Debug`, in an error (the error types hold no data), in a panic message or a log line (style guide, CryptHix addition 5); `IndexPath`, `SymlinkTarget`, `IndexChanges` and a tree's child entries print without them. Reading on memory, decided from the docs: decoded paths and targets live in ordinary heap `Vec`s, as manifest bodies and node plaintexts do (parts 1 and 3). They are metadata hidden from backends (M-39, FS-70), not file content or keys, which the style guide puts in protected memory; a node holds up to 4,096 of them and a `SecretBuf` is one mapping each; `crypthix-core` may not depend on a wiping crate and a `Vec` copy made by growth cannot be wiped anyway. They stay in a memory dump of the daemon, which holds file plaintext anyway. Copies are kept few: one `IndexPath` per entry, the first keys of the nodes of one walk (at most 16 nodes), and the bound of an iterator. Open (recorded, no rule invented): the spec does not say whether a parent must have an entry or a file may have entries below it (format spec v0.13); readers enforce neither and show what lies below a missing parent, so a hidden subtree is not possible; the builders check no parent, and the writer rule is decided with the write path. FS-20: `rebuild_index` keeps the unknown non-critical keys from 0 to 4,095 of every entry it carries over, so an older writer does not erase authenticated data it does not understand. Left open and with this item: the signed root that commits to the index (T-43, M-40), the write and read path, caching of packs and nodes (a listing costs depth × (location depth + 1) pack opens per node read until part 7 caches), and R-26. R-5 is unchanged. Checklist 15.2: (1) no new data flow yet; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 still agree. New fuzz targets: `index_entry`, `index_read`; `tree_node` also reads index nodes |
| 2026-11-29 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), fifth part: the signed vault root | No new threats. T-41, T-44, T-43, T-86, M-40, M-33, M-37 (rollback, fork, mix-and-match, tree tampering, downgrade, confusion between files and signatures): a root is read through three types, `ParsedRoot`, `VerifiedRoot` and `OpenedRoot`, each made only from the one before, so no field of the sealed part and no tree root reaches a caller before the signature, the binding to the config, device set, certificate and epoch, and monotonicity passed (FS-79: nothing in the sealed part is trusted before step 5). The signature is `sig/root` over the preamble of type 0x09 and the raw body; a manifest, config or device-set signature, or one made under another context, does not verify as a root's (tested for each pairing), and a file of another type is `NameMismatch` before anything else is read. The signer is found by key ID and the certificate must be of the vault and hold `sign-root`; the device set must list it as active with that certificate hash; the config, device set and active epoch file are bound by hash, so a root cannot be paired with another time's config, device set or epoch file (`Binding`), and the sealed part is sealed under a key and AAD of its own `root_seq` and vault, so one root's sealed part pasted into another signed root is `Decrypt` (T-43). Monotonicity is a pure check against the last accepted root and a device that holds none is an explicit case (`LastAccepted::Nothing`), never a sequence of 0 (go-tuf CVE-2022-29173, whose clients compared against a missing state as if it were 0): older is `Rollback`, another root at the accepted sequence is `Fork`, the next root must name the accepted hash, and roots a reader skipped are `Chain::Gap`, whose link stays unchecked until the missing roots are read (W5 until E18: a device with no state accepts any validly signed root, and no device detects a freeze). The writer takes the predecessor as `First` (for `init` only) or `After` the accepted root, so a caller that lost its state cannot silently start a second chain, sets the sequence and chain hash itself, refuses an unknown `ro_compat` or `incompat` bit, the config's included, and reads its file back through every check. A key ID with two certificates in the inputs is refused (`CertChain`), so a stale certificate cannot shadow a newer one (FS-76), and the file hash that the root commits to for an epoch other than the active one is checked by `OpenedRoot::check_epoch_file` (T-43). Constant time (FS-15): signer key IDs, hashes and chain hashes are compared as `Hash32`; the other comparisons are of public values. Errors depend on no secret: a sealed part that does not open is `Decrypt` whatever the cause. Reserved fields (`expires_at`, `log_head`, `snapshot_set`, `counter_anchors`) are ignored by this reader and stay signed; with it a freeze is not detected (T-42, E18). Reading on memory: the sealed plaintext (tree roots, epoch set, device names) is opened into a `SecretBuf` and the decoded copy sits in ordinary heap memory, as other metadata do (parts 1, 3 and 4); device names never appear in `Debug`. The certificate, device set, config and epoch file are inputs from E6 that this crate cannot check: their `from_verified` constructors say what the caller owes. Left open and with this item: the write and read path, caching, R-26. R-5 unchanged. Checklist 15.2: (1) no new data flow yet; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 still agree. New fuzz target: `root_open` |
| 2026-11-29 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 5b: every tree node bounded by its size | New threat T-98 and mitigation M-50. T-98 (oversized tree node, denial of service): a node was limited only to 4,096 entries, but a valid index entry takes up to 9,229 bytes and a location or pack-table child up to 9,016, so 4,096 files with 4,096-byte paths (or links with 4,096-byte targets, or unknown keys kept on rewrite) made a node of 17 to 38 MiB over the limit of one CBOR document and one pack, and every later build and rebuild failed: anyone who can create files could stop all commits, and the index, location tree and pack table could not be written either with 255-shard located refs. M-50 (FS-95): all five trees (key table, location tree, pack table, path index, GC candidates) use one bound of 2,097,152 bytes of CBOR plus the 4,096 entries; the split rule counts the exact size with the array head, only from the items in front of it, so the same content gives the same nodes whatever its history; the unknown keys an index entry keeps are capped at 1,024 bytes on read and on write (the only structure that keeps them; the others drop them on rewrite, FS-90), so a reader never accepts an entry a writer cannot write back; the arithmetic is exact: the largest entry or child is 9,229 bytes, so a node holds at least 227 of them and 9 levels hold any count below 2^64, far under the limit of 16. Memory (T-39): a reader checks the size from the length after the hash and before it decrypts, so a hostile node costs at most 2 MiB of plaintext (2,097,224 sealed), and a lookup, listing or walk holds at most 16 nodes, 32 MiB of plaintext and a few times that with the sealed and decoded copies, where it was 16 MiB a node; the decoded entries (paths and targets in ordinary heap memory, as before) are bounded by the same size. Part 7's caches must count bytes. Properties checked by tests: build and rebuild equal a simple model of the rule for mixed sizes and small bounds, every written tree reads back, no valid entry is refused, and the largest entries of every tree fit twice; vectors TV-10 and TV-21 pin it independently; the fuzz targets `tree_node` and `index_entry` check the size and the cap. Other count-limited parts of the signed root, left as they were, with their worst case (the sealed part of a root and the whole file are at most 1 MiB, FS-07): the epoch set (about 40 bytes an epoch, no cap on epochs: about 26,000 before a root is refused, one every day by E7 is 70 years), the device names (no limit on a name or on the number of devices other than the file), the superseded share sets (about 30 bytes each, one more for every passphrase change, no cap) and, in a pack header, the entries of a pack (bounded by the pack size). A root over 1 MiB is `Limit` when written, so each of them can stop commits if it grows past the file limit; they grow only by the owner's own actions (rotation, adding devices, changing a passphrase) and not by anyone who can create files, so the risk stays low and a cap (or a tree) belongs to the key hierarchy item (E6, E7). Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings beyond T-98; (3) no other threat changes its risk; T-39 now cites FS-95; (4) 12.3 unchanged; (5) vision 8 and 17 still agree. Fuzz targets `tree_node` (size check, a node of exactly 2 MiB and one byte more) and `index_entry` (a written entry cannot be refused) updated and re-seeded from the vectors |
| 2026-11-29 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 6: zstd's working memory in protected memory (R-26) | No new threats. R-26 and T-31 (memory hygiene): libzstd's compression and decompression contexts held pieces of chunk plaintext on the C heap, unwiped, unlocked, in core dumps and copied into forked children, and a freed context went back to the C allocator with its bytes. `crypthix-crypto::secure_mem` now gives libzstd a `ZSTD_customMem` allocator: every allocation (context, workspace, stream buffers) is its own mapping, locked where the buffers' share of `RLIMIT_MEMLOCK` allows, else dump-excluded, `MADV_DONTDUMP` and `MADV_DONTFORK`, between guard pages, never in `memfd_secret` (pinned-page I/O and direct-map costs as for plaintext buffers), wiped before it is freed on every path, and wiped heap with `Fallback::Platform` off Linux and under Miri. A failed allocation is returned to libzstd as null and reported as `MemError` (`WriteError::Memory`, `ReadError::Memory`), never a zstd or format error and never a chunk stored raw; output is byte for byte that of libzstd's own allocator (TV-07). The new `unsafe` code, called back from C with plaintext, is in a few small modules of `crypthix-crypto`: callbacks are `extern "C"` and panic-free by construction (a panic aborts, never unwinds into C), the size is found from a header at the start of the block's own mapping, memory is 64-byte aligned, size arithmetic is checked, contexts are `Send` and not `Sync`, unusable in a forked child (`ZstdFailure::Forked`; drop frees nothing) and made only after the version check; a test found and fixed a panic in the free path during thread-local destruction. Supply chain: `zstd-sys` becomes a direct dependency of `crypthix-crypto` with no feature (its `experimental` feature, which binds the functions, stays banned); the three declarations are written by hand against the vendored `zstd.h` of libzstd 1.5.7 with compile-time layout and version asserts and a test that reads the header; `deny.toml` and `tests/deny.toml` add `crypthix-crypto` as a wrapper of `zstd-sys`; `check-zstd-link` still sees one static, vendored libzstd. Left open, now written down: libzstd's stack variables and registers and compiler spills in the callers; a live context keeps its last chunk in its protected memory until overwritten, wiped (`Compressor::wipe`, `Decompressor::wipe`) or dropped; a block below the buffers' lock share can be swapped out; hibernation (AS-6); libzstd's `ZSTD_customCalloc` writes through a null allocation result in code this crate never reaches (dictionaries, multithreading). The part was then changed: a refusal's cause is kept (`TooLarge` or `MapFailed`) instead of always `MapFailed`; a context used in a forked child is an error (`ZstdFailure::Forked`), not a panic, since a panic on a data path could lose data (style guide addition 4); `Compressor::wipe` and `Decompressor::wipe` wipe a kept context when work pauses, with marker scans of `/proc/self/mem` for both contexts after a drop, a replaced workspace and a wipe, and a test that states what a reset leaves; one test of the key share (zstd blocks spend the buffers' share of `RLIMIT_MEMLOCK`, and keys still lock); the probe tracks live blocks for the whole process. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) R-26 changes from open to mitigated with the residuals above, T-31 keeps its risk; (4) 12.3 unchanged; (5) vision 8 and 17 still agree. |
| 2026-11-30 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7: the whole write and read path, read-after-write, chunk reuse, the pack cache and the writer's directory rules | No new threats. M-45, T-91, T-90, M-44 (read-after-write and crash safety): the writer follows FS-87 (data packs, then manifests and nodes, then the location tree and pack table, the root last with `IfAbsent`), reads every pack back through `PackReader` with `ReadMode::Uncached` and a cache made for that one pack (so a pack is fetched once and nothing earlier can answer it), opens every blob (data blobs with FS-56 and a comparison of the rebuilt plaintext with the source held in one reused `SecretBuf`, never more than the bound of `WriterLimits`; meta blobs with their key and the CBOR that was sealed; manifests with signature and the manifest written), and before the root reads the new trees and every new file whole, with `plaintext_mac` computed from the source as received. A fault in the chunker or compressor (a valid blob of the wrong plaintext), in sealing (another key or ID) or in storage (a flipped, short, empty, missing, stale or replayed read, a failed put) is an error before the root is put, tested for every kind of lie at every read of a commit and for each stored shard and the root; a put answered `AlreadyExists` is read back like a new one; a root put that fails but landed is told from a lost race by reading it (the same bytes are the commit, other bytes are `LostRace`, never overwritten). Crash tests (`for_each_crash_point_shaped`, which compares operations by kind and file kind since shard names are hashes of random bytes) crash the first commit, a commit that changes a vault, one that reuses chunks and a removal after every operation: the old root is current, complete and readable, or the new one is, and the commit runs again. T-85, T-84 (reuse): chunks are reused only inside one object, DEK and class, only for keyed IDs, and a hit from the previous version must read back and open to the chunk being written, so a forged or damaged previous manifest or blob cannot make the writer reference wrong data (a reuse is dropped for a fresh blob); the plaintext comparison of a reuse and the manifest's `ct_hash` check on read are defence in depth behind the keyed blob ID of FS-56 and the AEAD, which no behaviour test can tell apart. T-39 (hostile sizes): a read checks every `plain_len` and `ct_len` of the whole chunk list against the format's limits when it opens the manifest, before it fetches, decrypts or allocates for any chunk (decided at first use: no format change); memory of a read is one chunk and the packs, of a write the chunker window, one chunk, one pack and the manifests of the commit, each bounded by counted bytes (`WriterLimits`), and an object past the manifest budget is `Limit` before it stores more. T-39 (the pack cache): a cache of verified packs (the shard file and its header entries, ciphertext only, never plaintext) bounded in bytes with every entry's weight counted, keyed by the vault and every field of the pack record the checks compared, filled only after every check passed, an item over the bound read and not kept; a hit still runs the pack-key unwrap, so no keyring that cannot open a pack is answered from the cache; the read-back and a reader asked to read uncached never get one. Measured: three DEK lookups cost 6 shard fetches without a cache and 0 with a warm one, and a whole read of a 23-chunk file 50 and 2 (`cargo test -p crypthix-core --test cache -- --nocapture`). Reusing unchanged tree nodes was weighed and left out: a reused blob must not be a garbage-collection candidate (FS-91), which the local storage item implements. T-86, M-40 (parents): FS-96 is a writer rule, enforced when an index is built or rebuilt and when a commit applies its changes; readers still accept and list any index, so a hostile device with a signing key can write one that breaks it and nothing is hidden. T-31, R-26 (wipe): the plaintext held for read-back is one `SecretBuf` wiped after every pack and when the writer is dropped, the compressor and decompressor are wiped when a commit or a read ends, on success, on an error and when a reader is dropped early (no idle state exists to wipe), and no path, plaintext or key appears in an error or a `Debug`. Reading on memory: measured with `cargo bench -p crypthix-core --bench pipeline`, one `SecretBuf` mapping per chunk costs 10.8 µs, 37 µs and 451 µs at 4 KiB, 64 KiB and 1 MiB against 0.06, 1.5 and 29 µs for a reused buffer; the write path reuses one buffer for all the plaintext it holds, and the read path keeps one mapping per chunk, which is 0.5 % of reading a small file and 5 % of a 1 MiB chunk, so it is not pooled (a pool would need a decoder that writes into a caller's buffer). Left open: R-5 (pack sizes and counts), E6 (keys and certificates are inputs), the local storage item (real I/O, locking, device state, garbage collection) and the manifests of one commit held in memory (bounded by `pending_meta_bytes`, 128 MiB by default, past which a commit fails with `Limit`). Checklist 15.2: (1) no new data flow: the commit is the flow of format spec section 17 and vision 5.3, now implemented; (2) no new STRIDE findings; (3) no threat changes its risk; R-5 text corrected; (4) 12.3 unchanged; (5) vision 8 and 17 agree (17 gains the object size limit). |
| 2026-11-30 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7, corrections: reuse, the previous version, the writer's memory and the cost of a commit | No new threats. T-85, T-84, M-44 (reuse and garbage collection): FS-91 says a writer that reuses a blob whose pack is a candidate must first remove the candidate in its commit; this crate neither reads nor changes candidates, so it reuses no chunk of an earlier version while the root names any (a pack marked a candidate would be swept after `gc_grace` and the new root would reference missing data); the local storage item adds the sweep and lifts this. T-35, M-8, FS-68 (a previous version that does not verify): a version whose manifest fails a check or is not in the store is no longer continued: the file becomes a new object with no chain to it and nothing reused, so a chain never runs through an unverified manifest and a hostile backend cannot bury a version under a valid-looking chain; a failing backend or memory fails the commit and is never hidden as "nothing to reuse" (a backend that fails reads cannot make a writer rewrite whole files without a sign); a forged `ct_hash` or length in a previous manifest, a damaged blob and a manifest of an uncertified signer each give a commit that references only what it verified (tests). A path put twice in one commit is one new object (no key-table entry for an object the commit dropped, no second version chained to one that has no committed predecessor). T-39: a pack entry's length is compared with the signed `ct_len` before the blob is copied out of the pack, so a header that disagrees costs no allocation; the rule is normative text in FS-67 (v0.17). Memory, T-31 (the write path's plaintext area): it is mapped at the first chunk (a commit with no file maps nothing) and is 4 MiB by default, one pack of the default class, where the buffers it replaced held one chunk of at most 1 MiB; this is a larger share of the buffers' lock limit, recorded in the backlog with how to lower it (`held_plaintext` down to 1 MiB), and the read path still keeps one mapping per chunk. T-39, D (cost of a commit): a commit rewrites every node of the four trees and the whole pack table, so its work grows with the number of objects and packs and not with the change, and its last check reads every new node and written file through the new root (which is what shows that every reference resolves); a hostile or slow backend can stretch a commit but not make it accept wrong data; that check now uses one pack cache made for it alone and filled by uncached reads, so a pack of many nodes is fetched once (the read-back test of faults went from 89 s to 25 s). Node reuse and an incremental pack table belong with the local storage item and garbage collection (FS-91). Node work for reads was first measured (`cargo bench -p crypthix-core --bench pipeline -- path/read`) at most about a fifth of a cached read of a 256-chunk file, in a vault of a few files; that figure is withdrawn: it does not hold in larger vaults (part 7e measured a cold read without caches at 1.4 ms a chunk at 50,000 files against 0.14 ms warm), and a cache of verified nodes was built. Testing: every kind of lie of a store is `Fault::ReadLieAt` of `crypthix-testkit`, with the reordered answer as the replayed one, and `for_each_crash_point_shaped` also compares the length of each put, so a workload that reorders its writes is told from its dry run. Left open: the local storage item (real I/O, locking, device state, garbage collection), E6 inputs, R-5. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7b, no silent loss of history | No new threats. T-35, M-8, FS-68, T-86 (history): the part 7 reading that a previous version that does not verify is not continued, so the file becomes a new object, is withdrawn: it let a hostile or failing backend (a missing, damaged or substituted manifest, or a manifest whose signer the caller does not list) make the next write of a file silently start a new object with no chain to its history, and the caller was not told. A put of a path that holds a file of the same class now continues that object and fails the commit with the read error before any shard is written; replacing a file is the explicit `Remove` then put, and a change of class is refused the same way and needs the `Remove` too (a class change that chained to nothing ended a committed object's history without opening its manifest; format spec v0.19). An unreferenced manifest of a version replaced in the same commit is garbage: the index entry's `blob_hash` alone names a version. A path put more than once in one commit continues the version the path held before the commit (version + 1, chained to the committed manifest) and no longer starts a new object at version 1, so no sequence of puts drops a committed version's history. Tested: a missing manifest and a damaged one, each with its exact error and no shard written, every lie of the store at every read of the commit, an unlisted signer, the explicit replacement in one commit and in two, and puts twice of base files, new files, renames and class changes. Left open for the rest of part 7b: see the backlog item. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7c: the split rule that keeps a change local | T-98 and M-50 extended, no other new threat. FS-95 rule 2 changed (format 0 is a draft, format spec v0.20): tree nodes end at keyed content-defined boundaries, so one commit writes the nodes on its paths and not the whole tree. T-98 (lopsided nodes, hostile names): the boundary of an item is the first 8 bytes of a keyed BLAKE3 MAC of its level and key under `K_split_e` (`KDF(KEK_e, -, kdf/tree-split-key, vault_id ‖ u32be(e) ‖ u8 kind)`, one MAC key per tree and epoch, registered in 7.1, derived only with `crypthix-crypto`'s KDF and held in `MetaKey` next to the seal key, used for nothing else, FS-25, FS-38, TV-04), so whoever picks names and does not know the key cannot place or avoid a boundary; the unkeyed hash that Dolt uses (xxh3 of the key with a salt from the level) would let them, and the GF(2)-linear hashes of the chunkers broken in ePrint 2025/558 show what a leak of boundaries gives away: here a boundary is a bit string of a PRF over names, never of data and never linear in the key. What holds with no assumption about the key: the bounds of 4,096 items and 2 MiB (forced cuts), the minimum of 16 items between natural cuts, so every level above the leaves has at least 16 times fewer nodes (less one), at most 16 levels for any count below 2^64, no level that does not shrink (a short tail node of a level may hold one child, and only the tail can), and that a change moves natural cuts only within 15 items of it, so a change of one entry changes at most 4 nodes of a level (tests: a model of the rule, keys under which every item or none is a candidate, a bound on the nodes that differ level by level, the stretch between natural cuts as the unit a forced cut cannot leave; TV-10, TV-21 from a second implementation). What is probable: that a stretch with no natural cut is short (8 × 10^-4 for the 227 largest items that a size cut needs, 3 × 10^-57 for 4,096), which needs the key to be unknown to whoever picks names; with the key (a KEK leak) an adversary can make runs of forced cuts and so rewrite long runs of nodes for small changes, bounded by the stretch and never by more than the tree, and cannot break a bound or a read, since readers check no cut. Boundary does not depend on values or sizes, so a changed value (every file save) moves no boundary. KEK rotation (FS-90, E7): `K_split_e` changes with the epoch, so a tree is cut under one epoch's key; the re-seal is a rebuild through the rule and the first commit after a rotation writes every node once (the cost E7's re-seal already has), later commits can be local once part 7d reuses unchanged nodes; a node whose reference names another epoch is not reused (item 9 of FS-95, part 7d). What a backend learns (R-5): what the rule allows is a number of new meta packs per commit that grows with the depth of the trees, 2 to 4 nodes per tree for 100 to 1,000,000 files, where the old rule showed a number that grew with the vault; until part 7d reuses unchanged nodes a commit still rewrites every node, so today the number still grows with the vault; a small edit shows that a path of nodes changed and not where, every path having one node per level; node sizes (3 to 15 KB, mean 4 to 11 KB) sit inside packs of at least 256 KiB, so neither boundaries nor entry counts are visible, and the secret key never leaves protected memory (`MacKey`), is in no log, error or `Debug`. Reading on memory: keys are in protected memory; the words are 8 bytes of a MAC and are not secrets once used. Left open: part 7d (edits that reuse nodes, sharing of packs between the nodes of one commit, FS-91), part 7e (node cache, bounds of the pack table in memory), part 7f (history rules and missing tests). Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings beyond the extension of T-98; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7c, corrections: an oracle for whoever picks names, and the readers' keys | No new threats; T-98 and R-5 refined. T-98, T-84 (an adaptive attacker): the claim that whoever picks names without `K_split_e` can neither place nor avoid a boundary holds for an attacker that cannot observe whether one inserted name made a node split. One that can (the count or class of the new meta packs of a commit, its timing, a process on the host) learns one bit per name it probes, whether the name is a candidate (1/32), and then fills a range of keys with candidates, so that no natural cut falls in the range (a candidate within 16 items of the last one cuts nothing) and nodes there close only at 4,096 items or 2 MiB, which makes one change in the range rewrite the run of nodes it holds, up to the hard bounds: the cost of the old rule for that range, bought with about 32 created files per name that works. No bound breaks (4,096 items, 2 MiB, the shrinking and the depth of FS-95 item 5 hold with no assumption), a reader reads every tree, and a PRF gives no key from such bits (AS-3). The pack classes of 256 KiB or more hide single nodes from a backend, and part 7d's rule for sharing packs between the nodes of a commit must keep one node's change from altering the number or class of a commit's packs; recorded in FS-95 item 7 and 2.1. R-5 and the earlier row said a commit already writes one node per level: it does not until part 7d (edits that reuse unchanged nodes), because `rebuild` still reads and writes the whole tree; the rule only allows it, and the text now says so. Memory and keys: every `EpochKeys` derives the four split keys with the epoch's other keys, readers included, though a reader never uses them: four 32-byte slots of the key pool (not four mappings) and about 1.6 µs per epoch, measured; deriving them on demand would need the KEK kept, which is worse. T-98, T-84 are otherwise as in the row above; T-85 and M-50 unchanged. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7d1: tree nodes that share packs | T-98, T-39, T-47, T-86, M-39, R-5 extended, no new threat. FS-58 changed (format 0 is a draft, format spec v0.22): a child of an inner node of the location tree or the pack table may be a `short-ref`, a blob in the pack its node was read from without the pack record, so the nodes of a commit share packs. T-47, T-86, M-8 (a reference that resolves against the wrong pack, T-86 confusion between nodes): a short reference has a meaning only with the record of the pack its node was read from; the reader resolves it when it decodes the node, with the node's own resolved reference, and passes on, caches and compares only the full reference, never the short form, so no cache, retry or root can hold one; a short reference in a root, an index, key-table or GC-candidate node or with no node to resolve it is `Schema`; the same bytes under a parent in another pack resolve in that pack and fail the header check (`Binding`), a copied or swapped pack fails the shard or pack hash, and `blob_hash` still commits to the child's bytes, so a node cannot be made to resolve to a blob other than the one its parent's hash names. T-39 (loops, unbounded reads, git's OFS_DELTA lesson, Dulwich GHSA-35mr-4567-66vg: a base at offset 0 is its own base): a child must lie strictly before its node in the pack (`Layout`, checked before the child is fetched), so a child at its parent's own place or after it, an offset and length that overflow and a child under 72 bytes have a defined result, and the depth stays at most 16 (the level falls by one per step, a loop would need a hash that contains itself) with the counts bounded as before. T-98 (sizes): the cut rule counts a located ref in its widest full form whichever form is written, so no cut depends on how packs were filled or on a hostile order of packs, and the node as written is never longer than counted (vectors from the generator's own count). M-45, T-91, M-44 (read-back and crashes): every pack is still read back uncached through the real reader and every node opened and compared before anything refers to the pack, and the nodes whose children lie in the same pack are checked against the pack's blobs, each read back and compared (each child must be a blob of it, before the node, at the offset and length its reference names, with the hash it carries; the blobs are the bytes held, each read back and compared at the offset its header gives it); a pack that holds the manifests, the index and key-table nodes and the nodes of the location tree is written once, before the pack table is built, the pack table's own nodes go in packs it does not list, and the root is put last, so a crash at any step leaves the previous root whole (crash tests with trees of many nodes in one pack). E7 and E9: a rewrap of pack keys changes the pack table's record, so only the full references that name the pack and their ancestors are written again, never the nodes inside it (fewer than when every child carried the record); a node that moves to another pack has its short children written full with the record of the pack they stay in (the rule is in FS-58 and `LocatedRef::write_child`). What a backend learns (R-5, 2.1): a commit whose nodes fit one pack stores two meta packs whatever the depth of the trees or the place of the change, and the class of the shared pack follows the total volume of the commit's nodes; until part 7d2 every commit still writes every node, so that volume grows with the vault, which is stated and not hidden (one new directory: 513, 1,281 and 4,353 KiB in 2 packs at 100, 2,000 and 8,000 files). The count of packs no longer shows a node split, the oracle that FS-95 item 7 warned of, while the nodes fit one pack. The oracle is reduced, not removed: the class of the shared pack follows the volume, so an observer who can bring a vault's meta volume just under a size-class edge (256 KiB, 512 KiB and so on) and sees the class change after one inserted name learns whether it made a split, one bit per name as before; format 0 accepts this, and padding a commit's meta volume to fixed classes would close it. Left open and with the following parts: edits of the paths and reuse of unchanged nodes (7d2), the node cache and the bounds of the pack table in memory (7e), the history rules and the missing tests (7f). Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; R-5 text updated; (4) 12.3 unchanged; (5) vision 8 and 17 agree. New negative vectors and the fuzz target `tree_node` with a parent. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7d2 (partly landed): edits of the four trees and reuse of unchanged nodes | No new threats; T-98, T-86, T-43, M-44, M-45, R-5 extended. A commit now edits the path index, key table, location tree and pack table (`crypthix_core::tree::edit`, FS-95 item 9) and keeps old nodes. T-86, T-43 (a node of another tree, kind, level, epoch or count linked into the new tree): a node is kept only if it comes from the base root's own tree as the reader verified it (hash before decryption, level, first key and count against its verified parent, the key of its kind), by its resolved reference, and only if it names the active epoch: a tree whose root names another epoch is rebuilt whole and a node below a root of the active epoch that names another makes the tree be rebuilt whole (the nodes the failed attempt stored are unreferenced), so nothing is looked up by hash elsewhere or in a cache. The tree an edit makes equals a build from nothing of the same content (property tests against a sorted-map model and a fresh build, with natural cuts, forced cuts only, every item or no item a candidate, size cuts, deep trees, ranges, the empty tree and the right edge), so a hostile order of names cannot make an edit diverge from a rebuild beyond what FS-95 item 7 says. FS-91, T-85, M-44 (reuse of data that garbage collection may delete: the restic 0.7.0 and Kopia lessons of research): the candidate tree (kind 0x08) cannot be read, since its nodes have no location key in format 0 (10.5, FS-60), so while the root names any candidate (count above 0) the commit keeps no node and reuses no chunk, and writes every tree whole: the safe reading, at the cost of the old behaviour, until the format gives candidate nodes a location key (reported). An edit that fails after it stored lower levels leaves unreferenced nodes and no root, as any failed commit. What a backend learns (R-5, 2.1): a commit writes the nodes its changes touch and their paths, so the volume of new nodes follows the change and the depth and no longer the vault; the row for the final check below gives the measured packs and volume. Not done here: the candidate reader (blocked by the missing location key of kind 0x08) and the removal of location entries (the row for the final check). Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7d2, the final check: reuse that is safe next to garbage collection, epochs and the growth of the location tree | No new threats; T-86, T-43, T-91, M-45, T-85, M-44, R-5 extended. **Final check (M-45, T-91, T-86, T-43, FS-88):** the commit no longer reads every node of every tree before it puts the root. It reads, uncached and through the real reader, every node it wrote, every new file with its `plaintext_mac`, and every link from a new node to a kept node, and it requires the walk from each new root to reach exactly the nodes it stored; a link to a kept node must be a node of the verified base tree with the same reference, level, first key and count, name the active epoch, for the location tree carry the record the new pack table holds, and not reach past the new bound (the child's bytes are read only when the new parent ends it earlier than the base did); every new location entry and pack record is found by a lookup in the new trees and every removed entry is gone. What an unread kept node can hide is its own bytes: no new object reads through it (a new file is read whole through the new roots, which pass through kept nodes only by their verified links) and a scrub reads it, so the check keeps FS-88 (every NEW blob) and T-91 (corruption before encryption of what is written now) and drops only a re-read of what an earlier commit verified. The tests (`tree/new_walk_tests.rs`, `read/verify_new.rs`, `faults.rs`, `crash.rs`) show each stop before the root is put: a stored node the walk does not reach, a kept node of another tree, kind or epoch, a changed reference, count, first key, level or order of a link, a key inside a kept node's range, a root that is neither new nor the base's, a location entry that is wrong, missing or not removed, a pack record that is missing or different, and every kind of lie of the store at every read of a commit that edits a vault of 300 files and keeps its nodes, with the old root read whole afterwards. **Epochs (E7, T-86):** a tree with a node below its root that names another epoch than the active one (a re-seal part way) was refused with `Binding`, which looked like tampering and stopped every commit until the re-seal ended; the tree is now rebuilt whole through the rule, the nodes the failed attempt stored are unreferenced and no root names them. **Garbage collection (FS-91, T-85, M-44):** the gate that stops node and chunk reuse now reads the candidate count of the verified base root and of the root being written, no longer only the caller's copy, so a hand-built `RootExtras` over a base that names candidates cannot turn reuse on or drop the candidates unseen by the reuse check (test `the_candidates_of_the_base_root_stop_reuse_whatever_the_extras_say`). The exact rule needs the candidate tree to be readable, which needs a location key for kind 0x08 nodes (format change, reported to the maintainer: allow 0x08 in `loc_key`, pack headers and the location tree); what the local storage item must do is in the backlog text (marking only shards no retained root references, the lock that keeps a sweep and a commit apart, a second check against every retained root before it deletes, and removal of a candidate by any commit that reuses its pack). **Growth (item 4):** nothing is removed from the location tree or the pack table by a commit. Replaced index and key-table nodes could be removed from the new location tree (their blob IDs are random and no root after the commit names them) but each removal sits at a random leaf and would double the location nodes a commit writes, and the entries of manifests and chunks cannot be told from live ones without reading the manifests; the growth is the entries of the blobs a commit stored (a test pins at most 8 location entries and 3 packs for a commit of one small file, none for a commit that changes nothing), about 71 bytes an entry and about 221 bytes of CBOR a pack record (about 270 bytes held in memory), and no read fails because of it, since a reader looks up only blobs its root names. Compaction in the local storage item must drop the entries of blobs no retained root references and the records of packs it deletes. **Tests of crashes:** `crypthix_testkit::for_each_crash_point_reads_vary` crashes a commit after every operation when the number of reads differs between runs (which packs the final check fetches depends on the random blob IDs of new location and key-table entries), still requires the same writes in the same order, and a third commit that edits trees an earlier edit wrote is crashed at every step. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; R-5 text updated with measured figures; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7d3: correct tree edits and a final check that catches a change that was lost | No new threats; T-86, T-43, T-91, M-40, M-44 and M-45 extended. **A lost change is a lost deletion (T-86, M-40):** the part 7d2 edit answered `Unchanged` when removals left the tree one kept node of a level below the old root, so a commit succeeded and put a signed root whose index still listed every file the user had removed, and its final check, which read the new nodes and the links to kept ones, found a well-formed tree and nothing missing. For a user who deleted a file this meant the file was not deleted and, on a root that holds it, stayed readable to whoever holds the root, with no error; the same fault in the other direction loses an addition, which is a file the user believes is saved. Both are silent loss of a signed commitment, which is what T-86 and T-43 (a root that does not hold what was committed) are about, now by the writer's own bug and not by a hostile backend. The edit is fixed (`Unchanged` only if the new tree is the old tree; a kept lower node is the new root), and the check no longer trusts the edit: it looks every change the commit gave the four tree edits up in the new trees from the medium, uncached (the whole entry, or gone), and compares each new root's count with the base root's count and the changes, counting a key as added or removed only if a lookup in the verified base tree says so (T-91, M-45: corruption before the root, now of the structure and not only of the bytes). It stops, by itself and with no root put, an edit that loses, repeats, replaces or adds an entry in any of the four trees, one that returns the old root, a stored node that no link reaches, and a root that is not new, not the base root and not exactly a node of the verified base tree in the active epoch (tests with a seam that breaks only the edit, and a break of each comparison one at a time against all tests of the crate). What it cannot catch, and who does: an entry the edit changed in place that no change names (no count moves and no lookup reaches it) and the bytes of a kept node, which a scrub reads (`VaultReader::verify_trees`) and the tests run after every commit. **M-44, T-90 (crash safety):** an edit that gives up after it stored nodes (a re-seal part way) no longer stops the commit with `Merkle`: the nodes it stored are recorded exactly, are blobs in packs that no root names (unreferenced, as after a crash) and get no location entry, so a node lost afterwards is still found. **Cost (T-39):** the check costs the lookups of the changes, a path of nodes each in the new tree and in the base tree (a run in key order reads each leaf once): a removal of a missing path costs two lookups more, 5 ms at 8,000 files and 7 ms at 50,000, and the first 50,000 files took 216 s against 201 s; the cost follows the changes and the depth, not the vault, except for the pack table, which a reader still reads whole (part 7e). A change that changes nothing is dropped before the edit's regions start, so it costs the nodes of its own path and an edit of such changes returns the old root. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7d4: garbage-collection candidates readable, the exact reuse rule, the final check of every new entry and the vectors | T-43, T-85, T-86, T-91, M-40, M-44, M-45, M-50 and R-5 extended; no new threat. **Format change (format spec v0.25, a draft):** kind 0x08 (the GC-candidate node) is allowed in the meta `loc_key`, in meta pack headers and in the location tree, and nowhere else, so a writer can read the list it is told to check (before, a candidate node had no location and every candidate stopped all reuse). Older drafts cannot read what a new writer produces. **Can a candidate node be taken for another kind, or another kind for it (T-86, M-8)?** 10.4 seals kind 0x08 under `K_loc_e`, the location tree's key, so the key alone does not separate them; the separation is the kind byte in the AAD of every meta blob (FS-57) under a committing AEAD (a node opens under exactly one key, nonce and AAD: M-9), the kind a reader asks for (each tree's source builds `kind ‖ blob_id` from its own kind), the pack header's entry for the blob (a different kind there is `Binding`), and the split key, which is derived per kind. Vectors of the generator (TV-22) and unit tests open a node sealed as 0x05 (the same key), as 0x04 and under another epoch as a candidate node and refuse each (`Decrypt`), and the loc-key matrix (TV-10, TV-11) refuses 0x07, 0x09 and every other byte, 0x08 in a data pack and in the 49-byte form. No confusion was found and none is accepted. **Reuse (T-85, M-44, FS-91):** a wrong yes loses a file with no error, so the rule is what a commit decides itself from verified nodes: it reads the base root's candidate tree before writing a shard (every check of the other trees, a bound of 262,144 entries and about 17 MB, an exact error otherwise), and keeps a node, reuses a chunk of the previous version or keeps a manifest a rename carries only if its pack has no candidate shard, else it stores again (nodes: the tree is written whole) or refuses the rename (`Candidate`). A list a device signed that marks live packs is covered for everything the commit touches; for what it does not touch (kept subtrees, files not changed) the commit cannot check, bounded, and says so: the sweep must check again, against every retained root and every root written since the mark, that a candidate is unreferenced, and remove the candidate instead of deleting when it is not (a root signed with such a list is unsafe from the moment any sweep leaves that second check out; the commit's own checks are not a substitute for it). A commit that changes the list keeps the safe rule (nothing reused, every tree whole); a list the commit did not write that differs from the base's is read first and an unreadable one is refused before any shard is written (`MissingKey`, `Limit`, `Merkle`: a root that names a list nobody can read would stop every later commit). The marking writer exists only with the test-only `vectors` feature: the local storage item builds the real one, and a root signed with a hostile list is its concern as much as the commit's. Residual for E7: a candidate tree sealed under an epoch whose key a reader no longer holds makes every commit that carries the list over fail with `MissingKey`, so FS-90 re-seals it with the other trees and FS-47 must not retire an epoch the root's candidate tree names. Lessons applied (research, Kopia's TLA+ model, restic's lock, Borg's check): no ordering or time margin is relied on, and the lock that keeps a sweep and a commit apart is the local storage item's. **The final check of every new entry (T-86, M-40, M-45, T-91, FS-88):** while it walks a new leaf of any of the four trees, each entry must equal the commit's own change under its key, else the base tree's entry under it, so an entry an edit alters in place, swaps for another or invents (with another dropped, the count kept) without a change naming it is refused (`Binding`), where part 7d3's check could not see it; FS-88 states the proof (kept nodes are exact nodes of the verified base tree, every change is looked up, keys are unique and in order, the count is worked out from the base: the new tree is the base tree with the changes applied). Tests: `an_entry_no_change_names_that_the_edit_alters_stops_the_commit_in_every_tree` for the four trees and three faults, each of which commits when the check is broken, and the second lookup of the location entries and pack records that part 7d3 had is gone (the new comparison covers it). Still not caught: the bytes of a node the commit kept (a scrub reads them). **What the checks cost (release build, memory backend, one change on a vault built in commits of 4,000 files of 64 bytes; before 6ee82ac, after this part; single runs):** with no candidate one mkdir, small put and removal store the same 2 or 3 packs (512 or 768 KiB) at 100, 2,000, 8,000 and 50,000 files and take 5.2, 10.6, 19.9 and 37.2 ms before and 5.8, 11.9, 21.6 and 39.2 ms after for a mkdir, 11.7, 18.8, 36.9 and 62.7 ms before and 11.7, 23.3, 36.2 and 73.9 ms after for a put (the base lookups of the final check: at 50,000 files 2 more reads and 10 MiB more, a removal 6 ms more), so the check added up to a fifth to a small commit (part 7e measured the commits again, backlog text); with one unrelated candidate in the root the old rule wrote every node again (1,280 KiB at 2,000 files, 4,352 at 8,000, 24,833 KiB in 7 packs and 2.1 s at 50,000) and the exact rule stores 512 KiB in 2 packs in 15.5, 25.8 and 58.1 ms (the lookup of the pack of each node a commit keeps: 19 ms at 50,000 files over a commit with none, which the verified-node cache of part 7e is to remove); with 10,000 candidates it takes 24, 47, 58 and 86 ms for a mkdir (the read and check of the list, 17 MB at most) and still 2 packs, where the old rule took 2.1 s at 50,000. Reading the list is bounded in bytes and in entries before it starts. **Not done here (open):** the cache of verified nodes and the memory bounds (7e), a path put twice and the rest of the tests (7f), marking, the sweep and the lock (local storage item), E7's re-seal of the candidate tree. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7e: a safe lookup error, a cache of verified nodes, bounded memory for commits of any size and measured costs | T-31, T-43, T-86, T-91, M-40, M-44, M-45, M-50 and R-5 extended; one new asset in memory (the decrypted nodes of the cache), no new threat. **A lookup error that meant "safe" (T-86, M-44, FS-91):** `blob_pack_has_candidate` read every `MissingKey` of the location lookup as "this commit stored the blob itself, in a new pack", but the same error also comes from a keyring that does not hold the epoch of a location node, so a failed read counted as safe and allowed reuse of a pack that garbage collection may delete (and a base node or manifest that the location tree does not list counted as safe too). Fixed: the lookup has three answers that stay three (found, not found, an error), every error is passed on, not found is safe only for a blob the commit's own record of what it wrote holds exactly, an exact error (`Binding`) for a base node or manifest, and a pack the table does not list is a candidate; the chunk path passes a missing key on instead of storing the chunk again. Tested for an epoch not held in each caller (index node, key-table node, manifest on rename, chunk), a base node and a base manifest without an entry, an unlisted pack, and a file put and renamed in one commit with an open gate, a carried list and a changed list. The gate of each tree is tested on its own in both cases through whole commits (a gate bypassed for one tree, an avoid answer that is always no, a wrong kind), a rename of a directory checks every file's manifest, and a commit that marks reuses nothing; a redundant branch of the pack table's write was removed. **What the commit does not check and the sweep must (T-85, M-44):** a commit checks the links it makes, not the nodes below a kept node nor the manifests and chunks of files it does not touch: a test pins the boundary exactly. FS-91 now says the sweep MUST prove, for each candidate immediately before it deletes the shard, under the lock that keeps commits out, by a complete verified walk, that no retained root, snapshot or window and no root since the mark references the pack, any error meaning nothing is deleted; the marking step MUST never write a list longer than a reader accepts, and a vault whose root lists more recovers by a marking commit (which never reads the old list). **The cache of verified nodes (T-31, M-37, T-43, T-86):** it keeps nodes that passed every check, keyed by the vault, kind, blob ID, hash and epoch; level, leaf count, first key, upper bound, and for a located ref its pack record, offset and length are checked again on every hit, the keyring must still hold the epoch's key, the source confirms where the blob lies and the pack key of the node's pack must still unwrap for this keyring, as a read does for a pack (a hit that skipped that unwrap was an error of the first version of the cache; a test pins it). Decrypted nodes hold path names and wrapped keys, so they live in protected memory (locked `SecretBuf`s behind guard pages within one share of the lock limit that `crypthix-crypto` counts for all node caches together, so the caches, which live as long as a reader, cannot take the memory that file plaintext and zstd's contexts use, and a node that cannot be locked there is not cached; the first version of this part held the nodes unlocked, which was weaker and is replaced (see the part 7f row); clamped to 2,048 entries so its memory areas cannot use up `vm.max_map_count`; wiped when the entry leaves, also on drop and on an error, with a marker scan in a test; a hit that a reader still holds when its entry is evicted lives until the reader lets go, at most one node for each reader thread beyond the bound); what stays in ordinary memory is the offsets of the items, the pack record of a located ref and the decoded entry a lookup returns, as before: it is bounded by one entry or one node and is not wiped, as the decoded nodes of every read always were. The bound counts pages, guard pages, offsets, the record and a fixed overhead for each entry; an entry over it is read and not kept; eviction is least recently used and only when an entry that passed every check is kept, so a failed read evicts nothing and a reader that picks what to read can only replace the content; a failure to get protected memory is never an error of a read or a commit. A hit returns what was verified even if the store has since lost or changed the pack, which is what the signed root commits to; nothing that looks at the store uses it: the read-back, `verify_trees` and a scrub use none, the final check uses caches made for it that start empty, and a commit's own cache starts empty in the commit, so what decides reuse is read and verified in it (a reader told the final check began but given no cache of its own reads the medium, never the commit's). A test that puts a lie in the store after the commit's own reads found that the final check's lookups in the base trees were answered by the commit's pack cache: fixed. No `Debug` output or error shows a node. **Memory and keys (T-31, M-44, T-39):** one commit of 50,000 new objects failed with `Memory(PoolExhausted)` at about 16,300 objects, since each manifest held until the last data pack held two key slots; the DEK is now held wrapped and opened again for the check, no plain key is held for a manifest, nothing is used for two purposes and every key is wiped when its check is done. What grows with a commit is bounded by named limits with exact errors (changes, counting the entries that a removal or rename of a directory expands to, which part 7f withdrew: those entries are no longer counted or limited; packs in the pack table, refused before the pack that would pass the limit is stored; with the reader's own limit on the table's count before any node is read); a measured 9.2 KiB of resident memory for each object remains and the chunker window is one for the commit, wiped after each object. **Cost (T-39, R-5):** the figures of reads and commits are measured by a repeatable benchmark and counter tests and the earlier claims (at most 0.15 ms a chunk, a fifth of a read) are withdrawn; the numbers are in the backlog text and format spec 2.1. Checklist 15.2: (1) one new data flow inside the process (nodes kept in protected memory); (2) no new STRIDE findings beyond T-31's asset; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. Open: part 7f and the local storage item (marking, the sweep and its walk, the lock). |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7f: the memory of the node caches, the chunker window, the pack table and large folder changes | T-31, T-39, T-86, M-40 and R-5 extended; no new threat. **Cached nodes are locked again (T-31, AS-6):** part 7e's first version held the decrypted nodes of the cache (path names, wrapped keys) in memory that is never locked, left them out of `secure_mem::status()` and changed this document to say they may be swapped: weaker than before, and not needed. Now every cached node is a locked buffer between guard pages, taken from one share of the buffers' part of `RLIMIT_MEMLOCK` that all node caches of the process (readers', a commit's, every thread) draw on together: the share is counted in `crypthix-crypto` (`Budget::Cache`), reserved before the mapping is locked, given back when the buffer is freed (eviction, `clear`, drop, a failed insertion, the last `Arc` of a hit a reader still holds), and is the buffers' share less `WORKING_RESERVE` (4 MiB, for plaintext, the chunker window, zstd's contexts and passphrases: it does not cover Argon2id's 256 MiB to 4 GiB, which part 7g covers by making the caches give memory back, not by a reserve), at most half of it and at most 32 MiB however large the limit (so 8,192 entries of one page at most, 24,576 of the `vm.max_map_count` areas); a node that cannot be locked within it is read and not cached, slower and never weaker, and no working buffer or node is ever lowered a level to make room. With this machine's 8 MiB the share is 2.5 MiB; with 64 KiB, with a limit below the reserve and with 0 nothing is cached and reads and commits work; off Linux and under Miri nothing can be locked, so nothing is cached, and `status()` reports `cache_share` and `cache_locked` as 0 there (the levels it reports are those of buffers that exist: a cache buffer is `Locked` or does not exist, so `status` never claims more than is true). A fork starts its own counts (a child holds none of the parent's locks); a limit lowered at run time stops caching at once and the counts of what is held fall as it is freed, never below 0; an unlimited limit is the 32 MiB cap; two caches that compete share what there is, and a cache whose share is spent by others lets go of its own oldest nodes to keep its newest. Tests run in processes of their own with `RLIMIT_MEMLOCK` set for the child alone: with 8 MiB, after more than one cache is filled, a working buffer of the stated reserve is `Locked` and every cached node is `Locked`; with 64 KiB, below the reserve and with 0, nothing is cached, reads and commits succeed and `status()` is right; eviction, `clear`, drop and a failed insertion give the share back exactly; sixteen threads never pass it. **Page sizes (T-39):** the cache counted 4 KiB pages; it now takes the size the system maps (data pages and both guard pages) from `crypthix-crypto`, with checked arithmetic, tested at 4, 16 and 64 KiB and against the kernel's own count on this machine. **The chunker window (T-31):** the window that serves every object of a commit was wiped only up to what the reader reported, but a `Read` may write all it is lent and report less, nothing or an error, so the next object's reader could be lent bytes of the last one's (they never reached sealed data: chunks are cut only from what was reported). The chunker now wipes what it lent (at most 64 KiB at a time, so a small file wipes 64 KiB and not 2 MiB), a window can only be passed in as a `WipedWindow` that `into_window` or `WipedWindow::new` makes, and a count past the slice is an exact error; tested with a reader that fills its buffer and reports less, returns 0, is interrupted, fails, reports too much and panics, and through a commit of two objects. **The pack table in bytes (T-39, T-98):** the count limit (2^20) did not bound memory, since a record lists `k + m` shard IDs; the table is now bounded in bytes by one rule applied by readers and writers (records at most 2^28 bytes of encoding, inline records of located refs at most 2^28, each charged before it is kept), with figures corrected and room shown for the layouts planned for E9 (FS-87). **Large folder changes (T-86, M-40):** part 7e's cap (a rename of at most 65,535 entries, a removal of at most 131,071) refused changes that worked before and is removed; the memory of a removal or rename of a directory grows with its entries (about 1.2 KB and 3 KB each), is not limited, and the answers do not change (the final check of FS-88 and every order of FS-96 are untouched); `has_below` stops at the first entry that survives the changes and the folders a commit makes are counted with its changes. Not done here: a design that bounds those two changes in memory (ranges applied lazily over a walk of the base, with edits and a final check that stream) is analysed in the backlog and not built; the next part and the local storage item carry the rest. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk, the weaker reading of T-31 of part 7e is withdrawn; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |
| 2026-12-01 | P1 | Out-of-cycle review for the encrypt pipeline item (E4, E5), part 7g: the release order of the lock budget, locked memory for Argon2id beside the caches, and removals and renames of folders in memory that does not follow their entries | T-31, T-39, T-86, T-98, M-40, M-45, R-26, R-27 extended; no new threat. **Lock budget (T-31):** a release of cache bytes took them off the caches' count first and the buffers' count second, so another thread could charge the freed cache room before the buffers' count dropped, and the buffers' count held the old and the new bytes at once: a working buffer charged in that moment could be refused room its reserve left and stay swappable for its whole life. The release now takes bytes off the buffers' count first and the caches' count second, a charge adds to the caches' count first, a refused charge takes back the caches' count only, and a fork resets the buffers' then the caches' count, so the caches' part of the buffers' count never passes the caches' count at any point between two steps (a test stops between the two steps). **Argon2id and the caches (T-31, F-057):** the 4 MiB reserve (`WORKING_RESERVE`) leaves room for working buffers of a normal size, but Argon2id needs 256 MiB to 4 GiB, charged to the buffers: a limit that fits it alone but not beside 32 MiB of caches would have pushed it, derived from the passphrase, to memory that can be swapped. A refused working charge now asks the registered caches for the shortfall (`secure_mem::register_reclaimer`, only when it would fit with the caches empty) and tries once more before any lower level is used: the node caches let go of nodes no reader holds. It guarantees that a working buffer is never given a lower level because of memory a cache could give back; it does not cover nodes a reader still holds (they free nothing and stay), locked memory of other working buffers or keys, or a limit below the buffer. Safety: the callback runs only on the thread whose working charge was refused, never in a `Drop`, never in the fork handler (which only stores zeros) and never for a cache charge; the registry lock is held only to copy the list; a callback that asks for a working buffer finds the thread already reclaiming; a child made by fork skips its parent's caches (the registration records the fork generation); the cache locks its state while it frees and wipes outside it. Tested in child processes with `RLIMIT_MEMLOCK` of 8 MiB (the smallest sizes that show it: a 6 MiB buffer beside 2.5 MiB of full caches: locked, also from a second thread, not locked while every entry is in use, locked again after the readers let go, no reclaim for a buffer that fits or that cannot fit, none in a forked child), and the arithmetic at the real sizes (256 MiB to 4 GiB, a 270 MiB limit with 32 MiB of caches needs 19.5 MiB back); the real derivation cannot be locked here (the limit is 8 MiB). **Folder changes (T-39, T-86, T-98, M-40, M-45; F-053, F-058, F-037):** a removal or rename of a folder is now a few ranges of the base index and a stream of changes (FS-87), not a map with an entry for each entry covered and for each rename. The result is the one of applying the changes one after the other, with the same errors, which a reference model and a property test check on random sequences (renames there and back, of renamed folders, names that sort between a folder and its children (`a`, `a-`, `a/`, `a0`), changes inside a moved or removed folder before and after it, removals in a moved folder, a folder removed and made again, puts and links over removed entries, missing parents, refusals each with the exact error and no root put). The final check (FS-88) works the changes out again from its own fresh reader of the base and stays as strong: one fault at a time in each kind of change of a folder (a change lost, an entry replaced or added, the old root returned, a node stored that no link reaches, an old entry altered, swapped or invented in a new leaf) stops the commit before the root is put. What it trusts and does not check twice is said in FS-88: the code that turns ranges into entries is the edit's and the check's alike. Speed: the changes read the base in batches of 64 entries and a lookup of a key below the first key of a tree reads its leaf once (found because a rename of 65,000 entries took 88 s, where the old code took 27 s and 106ee01 100 s); measured as in R-27 (rename of 65,000 6.4 s, removal of 130,000 5.6 s, rename of 200,000 23 s, against 23 s, 16 s and 477 s). R-27 is no longer an accepted risk (nobody with the right to accept had done so): it is open, with the figures and the targets that are missed. Checklist 15.2: (1) no new data flow; (2) no new STRIDE findings; (3) no threat changes its risk; (4) 12.3 unchanged; (5) vision 8 and 17 agree. |

### 15.4 Changelog

| Version | Date | Change |
| --- | --- | --- |
| v0.1 | 2026-10-29 | First version |
| v0.2 | 2026-10-29 | Persona review merged (see review log) |
| v0.3 | 2026-10-29 | Format spec cross-references (see review log) |
| v0.4 | 2026-10-30 | Format spec v0.4 and v0.5 and the fuzzing and test-harness item (see review log) |
| v0.5 | 2026-10-30 | Crypto wrappers item and format spec v0.6 (see review log) |
| v0.6 | 2026-11-08 | Protected key memory item and format spec v0.7 (see review log) |
| v0.7 | 2026-11-10 | Chunking, compression and padding item and format spec v0.8 (see review log) |
| v0.8 | 2026-11-29 | Encrypt pipeline item, first part, and format spec v0.9 (see review log) |

---

## 16. Compliance notes

The vision names compliance teams as users ([vision 3](project-vision.md#3-who-it-is-for)). These notes say what the design supports today and what still has to be argued. They are not legal advice.

| Framework | What it asks | Where CryptHix stands |
| --- | --- | --- |
| PCI DSS 4.0, req. 3.6–3.7 | Key management procedures, cryptoperiods, split knowledge and dual control, protection against key substitution | E7, E8 give cryptoperiods; Shamir (U7) gives split knowledge from P4; M-14, T-37 cover substitution. Must be written up as procedures |
| PCI DSS 4.0, req. 3.5.1.2 | Disk or partition encryption alone is not enough for stored card data, because it decrypts automatically on a running system | Per-program access (A2) may count as more than disk encryption; this needs an assessor's view |
| HIPAA breach safe harbor | Encryption consistent with NIST SP 800-111, typically FIPS-validated modules | XChaCha20 and non-validated builds do not fit, and there is a FIPS suite comes after 1.0 (OQ-13) |
| SOC 2 | Evidence that controls operated: logs, retention, export | Genome log (E12) and signed approvals (M-31); needs a log export and retention story |
| GDPR | Erasure (Art. 17), data protection by design, impact assessment for monitoring (Art. 35), transfers (Chapter V) | Crypto-shredding works only after retention windows expire (T-87, M-41); team monitoring needs M-49 and a DPIA; shard placement needs region constraints |
| US export control (EAR 5D002) | Publicly available open-source code using standard cryptography needs no BIS notification since the March 2021 rule; non-standard cryptography still does | CryptHix uses only standard primitives. Re-check if any custom construction is added |

## 17. References

**Method**

- [Shostack: The Four Question Framework](https://shostack.org/files/papers/The_Four_Question_Framework.pdf) · [Threat Modeling Manifesto](https://www.threatmodelingmanifesto.org)
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) · [LINDDUN](https://linddun.org) · [NIST SP 800-154 (draft)](https://csrc.nist.gov/pubs/sp/800/154/ipd)

**Comparable threat models**

- [gocryptfs threat model](https://nuetzlich.net/gocryptfs/threat_model/) · [gocryptfs audit, Defuse 2017](https://defuse.ca/audits/gocryptfs.htm)
- [restic threat model (rustic copy)](https://rustic.cli.rs/dev-docs/design/threat_model.html) · [Borg security internals](https://borgbackup.readthedocs.io/en/latest/internals/security.html)
- [Cryptomator security target](https://docs.cryptomator.org/security/security-target/) · [Keybase KBFS crypto](https://book.keybase.io/docs/crypto/kbfs) · [Bitwarden security principles](https://contributing.bitwarden.com/architecture/security/principles/servers-are-zero-knowledge)
- [TUF specification](https://github.com/theupdateframework/specification/blob/master/tuf-spec.md) · [Sigstore threat model](https://docs.sigstore.dev/about/threat-model/) · [CryFS](https://www.cryfs.org/howitworks) · [Tahoe-LAFS](https://tahoe-lafs.readthedocs.io/en/stable/about-tahoe.html)
- [SUNDR: secure untrusted data repository (OSDI 2004)](https://static.usenix.org/event/osdi04/tech/li_j.html) · [1Password security design](https://1password.com/files/1password-white-paper.pdf) · [SLSA threats](https://slsa.dev/spec/v1.1/threats)

**Identity and injection**

- [pidfd and PID reuse (LWN)](https://lwn.net/Articles/789316/) · [PR_SET_NAME](https://man7.org/linux/man-pages/man2/pr_set_name.2const.html) · [PR_SET_CHILD_SUBREAPER](https://man7.org/linux/man-pages/man2/pr_set_child_subreaper.2const.html) · [Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html)
- [Infostealers bypass Chrome App-Bound Encryption (SpyCloud)](https://spycloud.com/blog/infostealers-bypass-new-chrome-security-feature) · [VoidStealer (Gen Digital)](https://www.gendigital.com/blog/insights/research/voidstealer-abe-bypass)

**AI agents and supply chain**

- [Knostic: Claude loads secrets without permission](https://knostic.ai/blog/claude-loads-secrets-without-permission) · [The Register, Jan 2026](https://www.theregister.com/2026/01/28/claude_code_ai_secrets_files/)
- [CVE-2025-55284](https://vibegraveyard.ai/story/claude-code-dns-data-exfiltration/) · [CVE-2026-21852](https://osv.dev/vulnerability/CVE-2026-21852) · [CVE-2026-54316](https://www.sentinelone.com/vulnerability-database/cve-2026-54316/)
- [Cursor CurXecute and MCPoison (Tenable)](https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison) · [GitHub MCP toxic agent flow (Invariant Labs)](https://invariantlabs.ai/blog/mcp-github-vulnerability)
- [nx/s1ngularity (Wiz)](https://wiz.io/blog/s1ngularity-supply-chain-attack) · [Shai-Hulud 2.0 (Datadog)](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/) · [tj-actions/changed-files (CISA)](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-github-action-cve-2025-30066)

**Keys and hardware**

- [TPM sniffing BitLocker with a Pico (Tom's Hardware)](https://tomshardware.com/pc-components/cpus/youtuber-breaks-bitlocker-encryption-in-less-than-43-seconds-with-sub-dollar10-raspberry-pi-pico) · [TPM sniffing beyond BitLocker (Bureau Veritas)](https://cybersecurity.bureauveritas.com/blog/tpm-sniffing-attacks-against-non-bitlocker-targets) · [faulTPM](https://arxiv.org/pdf/2304.14717)
- [Cold boot attacks (F-Secure)](https://blog.f-secure.com/cold-boot-attacks) · [memfd_secret(2)](https://man7.org/linux/man-pages/man2/memfd_secret.2.html) · [memfd_secret review (LWN)](https://lwn.net/Articles/865256) · [secretmem on by default, Linux 6.5 (b758fe6df50d)](https://git.kernel.org/linus/b758fe6df50d) · [secretmem charged per user, CVE-2026-93243 (97d34aa65c29)](https://git.kernel.org/linus/97d34aa65c29) · [memfd_secret selftest](https://github.com/torvalds/linux/blob/master/tools/testing/selftests/mm/memfd_secret.c)
- [RFC 9106 Argon2](https://www.rfc-editor.org/rfc/rfc9106) · [Partitioning oracle attacks (USENIX Security 2021)](https://www.usenix.org/conference/usenixsecurity21/presentation/len) · [Invisible salamanders / key commitment](https://eprint.iacr.org/2020/1491) · [XChaCha20 draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha)

**Storage**

- [MEGA: malleable encryption goes awry](https://eprint.iacr.org/2022/959) · [Nextcloud E2EE attacks](https://eprint.iacr.org/2024/546) · [E2EE cloud storage in practice (2024)](https://eprint.iacr.org/2024/1616)
- [S3 Object Lock modes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) · [git-remote-gcrypt](https://manpages.opensuse.org/Tumbleweed/git-remote-gcrypt/git-remote-gcrypt.1.en.html)

**Ransomware and attacks on security tools**

- [Intermittent encryption (SentinelOne)](https://www.sentinelone.com/labs/crimeware-trends-ransomware-developers-turn-to-intermittent-encryption-to-evade-detection/) · [Entropy-based detection limits](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC8871499/) · [PromptLock (ESET)](https://eset.com/us/about/newsroom/research/eset-discovers-promptlock-the-first-ai-powered-ransomware)
- [Linux sudo-password theft](https://blog.gridinsoft.com/linux-sudo-password-theft-sysgorat/) · [EDR killers](https://thehackernews.com/2026/03/54-edr-killers-use-byovd-to-exploit-34.html) · [eBPF rootkit (Wiz)](https://threats.wiz.io/all-incidents/ebpf-rootkit-targeting-aws-and-linux-environments)

**Post-quantum**

- [NIST IR 8547 (draft)](https://csrc.nist.gov/pubs/ir/8547/ipd) · [X-Wing KEM draft](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html) · [KyberSlash](https://kyberslash.cr.yp.to/)

**Added in the v0.2 persona review**

- Linux: [proc_pid_exe(5)](https://man7.org/linux/man-pages/man5/proc_pid_exe.5.html) · [mount.fuse3(8)](https://man7.org/linux/man-pages/man8/mount.fuse3.8.html) · [FUSE I/O modes](https://docs.kernel.org/filesystems/fuse/fuse-io.html) · [FUSE passthrough](https://docs.kernel.org/filesystems/fuse/fuse-passthrough.html) · [core(5)](https://man7.org/linux/man-pages/man5/core.5.html) · [fanotify(7)](https://man7.org/linux/man-pages/man7/fanotify.7.html) · [unix(7) SO_PEERPIDFD](https://man7.org/linux/man-pages/man7/unix.7.html) · [Qualys: Ubuntu user-namespace restriction bypasses](https://blog.qualys.com/vulnerabilities-threat-research/2025/03/27/qualys-tru-discovers-three-bypasses-of-ubuntu-unprivileged-user-namespace-restrictions) · [vmgenid RNG reseeding (LWN)](https://lwn.net/Articles/887207/)
- Agents and editors: [Check Point: CVE-2025-59536 and Claude Code project files](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/) · [Check Point: Codex CLI CVE-2025-61260](https://research.checkpoint.com/2025/openai-codex-cli-command-injection-vulnerability/) · [CVE-2025-55284 write-up](https://jmason.ie/2025/08/25/161304a.html) · [GlassWorm (Truesec)](https://www.truesec.com/hub/blog/glassworm-self-propagating-vscode-extension) · [Amazon Q extension prompt (TechRadar)](https://www.techradar.com/pro/hacker-adds-potentially-catastrophic-prompt-to-amazons-ai-coding-service-to-prove-a-point) · [Dev Containers credential sharing](https://code.visualstudio.com/remote/advancedcontainers/sharing-git-credentials) · [Calif: abusing developer trust](https://blog.calif.io/p/vibe-hacking-abusing-developer-trust) · [Claude Code `.claude` directory](https://code.claude.com/docs/en/claude-directory) · [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing) · [postmark-mcp](https://thehackernews.com/2025/09/first-malicious-mcp-server-found.html) · [Slopsquatting (CSA)](https://labs.cloudsecurityalliance.org/research/csa-research-note-slopsquatting-ai-supply-chain-20260419/)
- Supply chain: [crates.io malicious crates faster_log and async_println](https://blog.rust-lang.org/2025/09/24/crates.io-malicious-crates-fasterlog-and-asyncprintln) · [Compromised GitHub Actions (2026)](https://thehackernews.com/2026/09/compromised-github-actions-came-back.html)
- Cryptography: [Breaking and Fixing Content-Defined Chunking (ePrint 2025/558, CCS 2025)](https://eprint.iacr.org/2025/558) · [Chunking Attacks on File Backup Services using Content-Defined Chunking (ePrint 2025/532)](https://eprint.iacr.org/2025/532) · [Injection attacks against E2EE applications (Fábrega et al., IEEE S&P 2024)](https://arxiv.org/abs/2411.09228) · [View-based partitioning (Fábrega et al., USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/fabrega-partitioning) · [Harnik et al.: side channels in deduplication](https://doi.org/10.1109/MSP.2010.187) · [Ed25519 validation criteria](https://eprint.iacr.org/2020/1244) · [RUSTSEC-2022-0093](https://rustsec.org/advisories/RUSTSEC-2022-0093.html) · [RFC 6962 Merkle hashing](https://www.rfc-editor.org/rfc/rfc6962#section-2.1) · [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869#section-3.2) · [Key commitment CMT-4](https://eprint.iacr.org/2022/268) · [X-Wing paper](https://eprint.iacr.org/2024/039) · [Trail of Bits: Shamir pitfalls](https://blog.trailofbits.com/2021/12/21/disclosing-shamirs-secret-sharing-vulnerabilities-and-announcing-zkdocs/) · [Biscuit specification](https://doc.biscuitsec.org/reference/specifications) · [Wycheproof](https://github.com/C2SP/wycheproof)
- Storage: [Dropbox data governance](https://help.dropbox.com/accounts-billing/plans-upgrades/data-governance) · [Google Drive revisions](https://developers.google.com/drive/manage-revisions) · [Google Drive API terms](https://developers.google.com/drive/terms) · [Restricted-scope verification](https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification) · [Drive API limits](https://developers.google.com/drive/api/guides/limits) · [Backblaze B2 Object Lock](https://www.backblaze.com/docs/cloud-storage-enable-and-manage-lock-features) · [M-Trends 2025](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2025/) · [Codefinger S3 ransomware](https://www.bleepingcomputer.com/news/security/ransomware-abuses-amazon-aws-feature-to-encrypt-s3-buckets/) · [Meta on silent data corruption](https://engineering.fb.com/2025/07/22/data-infrastructure/how-meta-keeps-its-ai-hardware-reliable/) · [S3 no charges for unauthorised errors](https://aws.amazon.com/about-aws/whats-new/2024/08/amazon-s3-no-charges-several-http-error-codes)
- Compliance: [PCI DSS 4.0 new requirements (BDO)](https://www.bdo.com/getmedia/7a423c2a-ec5d-45c1-b2d0-8a5030d0fa80/ASSR-ASP-PCI-4-0-New-Requirements.pdf) · [HHS HITECH guidance](https://www.foulston.com/uploads/HHS_Issues_HITECH_Guidance.pdf) · [EAR 2021 encryption rule (Goodwin)](https://www.goodwinlaw.com/en/insights/publications/2021/03/03_31-spring-cleaning-us-department-of-commerce) · [OpenSSF Best Practices: cryptography criteria](https://www.bestpractices.dev/en/criteria/0)
